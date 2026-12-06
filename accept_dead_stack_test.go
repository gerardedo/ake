// SPDX-License-Identifier: Apache-2.0

// The scan reads the stack below its own frame, as laid out by the gc
// compiler on the two architectures CI runs; the race detector and the
// sanitizers add calls of their own there, and check the reads. Built with
// -gcflags=all=-d=checkptr=2 the test faults: checkptr at that level moves
// the locals it converts to the heap, so the scan reads below a heap object.

//go:build (amd64 || 386) && !race && !asan && !msan

package ake

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// acceptScanWindow is how many bytes below a local of its own
// scanBelowAccept reads: more than the frames of an Accept reach.
const acceptScanWindow = 262144

// acceptScanRun is how many bytes in a row of a secret partsInDump looks
// for in a scan.
const acceptScanRun = 8

// acceptPlantDepth is how far the bounded noinline frames of
// plantBelowAcceptAt put the planted bytes below the caller: deeper than the
// frames of an Accept reach, and inside acceptScanWindow. Each frame stays
// below the compiler's maximum size for an explicit stack variable.
const (
	acceptPlantFrameSize = 32768
	acceptPlantFrames    = 7
	acceptPlantDepth     = acceptPlantFrameSize * acceptPlantFrames
)

// acceptStackSink keeps the stores of plantBelowAccept and growAcceptStack.
var acceptStackSink byte

// plantBelowAccept leaves the 32 bytes of p, complemented, in the deepest of
// several bounded stack frames, below where the frames of a call made after
// it reach.
//
//go:noinline
func plantBelowAccept(p *[32]byte) {
	acceptStackSink ^= plantBelowAcceptAt(p, acceptPlantFrames-1)
}

//go:noinline
func plantBelowAcceptAt(p *[32]byte, depth int) byte {
	var local [acceptPlantFrameSize]byte
	local[len(local)-1] = byte(depth)
	if depth == 0 {
		for i := range p {
			local[i] = ^p[i]
		}
		for i := range p {
			acceptStackSink ^= local[i]
		}
		return local[len(local)-1]
	}
	return plantBelowAcceptAt(p, depth-1) ^ local[len(local)-1]
}

// growAcceptStack calls itself n times, each with a frame of 2 KiB, so that
// the goroutine's stack is large enough for a scan and is not moved during
// one.
//
//go:noinline
func growAcceptStack(n int) byte {
	var buf [2048]byte
	buf[n%len(buf)] = byte(n)
	if n == 0 {
		return buf[7]
	}
	return growAcceptStack(n-1) ^ buf[(n*13)%len(buf)]
}

// scanBelowAccept plants control, makes the call run, and copies into dst,
// each byte complemented, the bytes below a local of its own: what the
// frames of the two calls, returned by then, left there.
//
//go:noinline
func scanBelowAccept(control *[32]byte, run func(), dst []byte) {
	var marker [16]byte
	marker[0] = 1
	plantBelowAccept(control)
	run()
	for i := range dst {
		dst[i] = ^*(*byte)(unsafe.Add(unsafe.Pointer(&marker), i-len(dst)))
	}
}

// scanAfterAccept runs run on a goroutine of its own and returns the bytes
// below the caller after run has returned, each complemented, and whether a
// random value planted deeper than run reaches is among them: a scan that
// does not find it read nothing that run left.
func scanAfterAccept(t *testing.T, run func()) (dump []byte, planted bool) {
	t.Helper()
	if acceptPlantDepth >= acceptScanWindow {
		t.Fatal("the planted control is not inside the scan window")
	}
	var control [32]byte
	if _, err := rand.Read(control[:]); err != nil {
		t.Fatal(err)
	}
	dump = make([]byte, acceptScanWindow)
	done := make(chan struct{})
	go func() {
		defer close(done)
		growAcceptStack(160)
		scanBelowAccept(&control, run, dump)
	}()
	<-done
	return dump, bytes.Contains(dump, control[:])
}

// complementedBytes returns b with every byte complemented, as a scan of a
// complemented dump looks for it.
func complementedBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = ^b[i]
	}
	return out
}

// partsInDump returns the names of the secrets of which some acceptScanRun
// bytes in a row are in dump, a complemented scan: a part of a secret is
// found as well as the whole of it.
func partsInDump(dump []byte, secrets map[string][]byte) []string {
	var found []string
	for name, secret := range secrets {
		target := complementedBytes(secret)
		for i := 0; i+acceptScanRun <= len(target); i++ {
			if bytes.Contains(dump, target[i:i+acceptScanRun]) {
				found = append(found, name)
				break
			}
		}
	}
	slices.Sort(found)
	return found
}

// responderSecrets returns the secrets of the fixture's responder that an
// Accept handles: the signed prekey scalar and the three independent
// long-term identity inputs. Accept uses only the independent X25519 scalar;
// the two signing seeds remain behind Identity's lock.
func responderSecrets(t *testing.T, f *protocolFixture) map[string][]byte {
	t.Helper()
	spk, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	private, err := f.b.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	return map[string][]byte{
		"the signed prekey's scalar": bytes.Clone(spk[:]),
		"the ML-DSA seed":            bytes.Clone(private[:32]),
		"the Ed25519 seed":           bytes.Clone(private[32:64]),
		"the identity X25519 scalar": bytes.Clone(private[64:96]),
	}
}

// losingStore finds the record and then loses the take, as a store does
// when another Accept of the same message took the one-time prekey first.
type losingStore struct{ record OneTimePreKey }

func (s *losingStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	return s.record, nil
}

func (s *losingStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	return nil, ErrOneTimePreKeyUnavailable
}

// cancellingStore ends the context of the Accept that looks the record up,
// as the caller of an Accept whose context ends while it verifies the
// message does.
type cancellingStore struct {
	record OneTimePreKey
	cancel context.CancelFunc
}

func (s *cancellingStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	s.cancel()
	return s.record, nil
}

func (s *cancellingStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	return nil, ErrOneTimePreKeyUnavailable
}

// An Accept that refuses leaves on the stack below its caller no part of
// the signed prekey's scalar, either identity signing seed or the independent
// identity X25519 scalar. Accept copies the two X25519 scalars through
// pointers into memory it clears and never reads either signing seed. Three
// refusals are scanned: of a
// message whose application info is not the expected one, which anyone can
// send and which is refused before the store is asked; of a message whose
// one-time prekey another Accept took first, which a path that delivers one
// message twice at once causes; and of a message whose context ended while
// it was verified. The test fails unless, for each refusal, one of three
// scans finds the value planted below it. The garbage collector is off, so
// that the stack is not moved or shrunk during a scan.
func TestAcceptThatRefusesLeavesNoPrivateKeyOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	refusals := []string{
		"an Accept of a message with another application info",
		"an Accept that loses the take of the one-time prekey",
		"an Accept whose context ended during the lookup",
	}
	scanned := map[string]int{}
	for pass := range 3 {
		f := newProtocolFixture(t)
		_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
		if err != nil {
			t.Fatal(err)
		}
		secrets := responderSecrets(t, f)
		otherAppInfo := *msg
		otherAppInfo.AppInfo = "another-session-v1"
		ctx, cancel := context.WithCancel(context.Background())
		calls := []struct {
			run  func() error
			want error
		}{
			{func() error {
				_, err := Accept(context.Background(), f.b, f.spk, f.store, &otherAppInfo, protocolAcceptOptions(f))
				return err
			}, ErrKeyMismatch},
			{func() error {
				_, err := Accept(context.Background(), f.b, f.spk, &losingStore{record: f.otk.Public()}, msg, protocolAcceptOptions(f))
				return err
			}, ErrOneTimePreKeyUnavailable},
			{func() error {
				_, err := Accept(ctx, f.b, f.spk, &cancellingStore{record: f.otk.Public(), cancel: cancel}, msg, protocolAcceptOptions(f))
				return err
			}, context.Canceled},
		}
		for i, call := range calls {
			name := refusals[i]
			var err error
			dump, planted := scanAfterAccept(t, func() { err = call.run() })
			if !errors.Is(err, call.want) {
				t.Fatalf("%s returned %v, want %v", name, err, call.want)
			}
			if !planted {
				continue
			}
			scanned[name]++
			for _, secret := range partsInDump(dump, secrets) {
				t.Errorf("pass %d: %s left part of %s on the stack below its caller", pass, name, secret)
			}
		}
		cancel()
	}
	for _, name := range refusals {
		if scanned[name] == 0 {
			t.Fatalf("a value planted on the stack is not found in any of three scans of %s: the search finds nothing", name)
		}
		t.Logf("%d of 3 scans of %s found the planted value", scanned[name], name)
	}
}

// The package documentation and section 17 of the specification state
// what TestAcceptThatRefusesLeavesNoPrivateKeyOnTheDeadStack scans: how
// many bytes below the caller, after which three refusals, on which
// architectures, and how many bytes in a row of which secrets it looks
// for. The figures each sentence states are the ones the scan uses, and the
// architectures are the ones this file builds on.
func TestDocumentsStateWhatTheScanBelowAcceptReads(t *testing.T) {
	source, err := os.ReadFile("accept_dead_stack_test.go")
	if err != nil {
		t.Fatal(err)
	}
	build := regexp.MustCompile(`(?m)^//go:build \((\w+) \|\| (\w+)\) `).FindSubmatch(source)
	if build == nil {
		t.Fatal("accept_dead_stack_test.go has no build constraint that names two architectures")
	}
	refusals := " that refuses a message whose application info is not the expected one, of one that loses " +
		"the take of the one-time prekey and of one whose context ends during the lookup, on "
	secrets := " bytes in a row of the signed prekey scalar, either signing seed or the independent identity X25519 scalar."
	for document, caller := range map[string]string{
		"doc.go":  "The package's tests scan ",
		"SPEC.md": "The implementation's tests scan ",
	} {
		accept := "Accept"
		if document == "SPEC.md" {
			accept = "`Accept`"
		}
		pattern := regexp.QuoteMeta(caller) + `([\d,]+)` + regexp.QuoteMeta(" bytes of the stack below the caller of an "+accept+refusals) +
			`(\w+) and on (\w+)` + regexp.QuoteMeta(", and find there no ") + `(\d+)` + regexp.QuoteMeta(secrets)
		said := readSentence(t, document, foldDocument(t, document), pattern)
		if window := strings.ReplaceAll(said[0], ",", ""); window != strconv.Itoa(acceptScanWindow) {
			t.Errorf("%s says the scan reads %s bytes, and it reads %d", document, said[0], acceptScanWindow)
		}
		if said[1] != string(build[1]) || said[2] != string(build[2]) {
			t.Errorf("%s says the scan runs on %s and %s, and it builds on %s and %s", document, said[1], said[2], build[1], build[2])
		}
		if said[3] != strconv.Itoa(acceptScanRun) {
			t.Errorf("%s says the scan looks for %s bytes in a row, and it looks for %d", document, said[3], acceptScanRun)
		}
	}
}
