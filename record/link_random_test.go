// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// callerRecordingReader is a LinkOptions.Rand that records, for each read,
// the exported method of Link the read was made in, and counts the reads
// made while the lock of the Link it watches was free.
type callerRecordingReader struct {
	link    func() *Link
	reads   map[string]int
	outside int
}

func (r *callerRecordingReader) Read(p []byte) (int, error) {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	method := "no method of Link"
	for {
		f, more := frames.Next()
		if name, ok := strings.CutPrefix(f.Function, "edo.dev/ake/record.(*Link)."); ok && name != "" && 'A' <= name[0] && name[0] <= 'Z' {
			method = name
			break
		}
		if !more {
			break
		}
	}
	r.reads[method]++
	if l := r.link(); l != nil && l.mu.TryLock() {
		l.mu.Unlock()
		r.outside++
	}
	for i := range p {
		p[i] = byte(7 * i)
	}
	return len(p), nil
}

// The package documentation says which calls read LinkOptions.Rand and
// that they read it while the Link's lock is held. A pair comes up, and
// every other exported method of the Link is called on the channel, Rebuild
// last and on a Link that does not seek; the peer gives the channel up,
// which has Receive draw the delay that follows; a start that no request
// of the Link's precedes is that request, drawn in
// StartChannel; and beside that attempt a handshake of the peer's is
// offered and accepted and the calls that act on a seek are made. The calls
// that read the reader are the ones the sentence names, and none read it
// with the lock free.
func TestLinkReadsItsReaderInTheCallsItsDocumentationNames(t *testing.T) {
	n := newLinkSim(t)
	r := &callerRecordingReader{link: func() *Link { return n.a.l }, reads: map[string]int{}}
	n.a.options = func(o LinkOptions) LinkOptions {
		o.Rand = r
		return o
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	a := n.a.l
	// The calls the sentence does not name, made where each can act: on the
	// channel that is up, and, below, beside the attempt that follows.
	zero := new(ake.Session)
	_, _ = a.Probe(n.now)
	_, _ = a.ReceiveHint(n.now)
	_, _ = a.ResetBackoff(n.now)
	_, _ = a.Seal([]byte("sealed beside"))
	_, _, _ = a.SealNumbered([]byte("sealed beside"))
	_, _, _, _ = a.SealPurpose(zero, PurposeNewChannel)
	_, _, _, _ = a.SealPurpose(zero, PurposeRekey)
	_, _ = a.StartRekey(n.now, zero, a.Status().Tag, []byte("rekey"))
	_, _ = a.StartRekey(n.now, nil, a.Status().Tag, []byte("rekey"))
	_ = a.Status()
	_ = a.Wake()
	// Rebuild comes last: on a Link that holds its channel and does not
	// seek, it starts the request step over and makes the Link seek.
	if s := a.Status(); !s.Up || s.Seeking {
		t.Fatalf("Rebuild would act on a Link that does not hold its channel or that seeks: %s", statusString(s))
	}
	_, _ = a.Rebuild(n.now)

	var given LinkOutput
	withLock(n.b.l, func() { n.b.l.sendInner(n.b.l.current, driverAbandoned, nil, &given) })
	if len(given.Send) != 1 {
		t.Fatalf("the peer sealed %d frames for the record that gives the channel up", len(given.Send))
	}
	out, err := a.Receive(n.now, given.Send[0])
	if err != nil || !slices.Contains(out.Events, LinkDown) {
		t.Fatalf("the peer's abandoned record: %v, events %v", err, out.Events)
	}
	start := n.now
	if after := a.Status().StartAfter; after.After(start) {
		start = after
	}
	session, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, a.optDigest)
	before := r.reads["StartChannel"]
	if _, err := a.StartChannel(start, session, []byte("handshake")); err != nil {
		session.Zero()
		t.Fatal(err)
	}
	if r.reads["StartChannel"] == before {
		t.Fatal("a start that no request preceded read nothing: the test shows nothing")
	}
	// A handshake of the peer's offered and accepted beside the attempt,
	// and then the calls that act on a seek.
	offered, h := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, n.b.l.optDigest)
	offered.Zero()
	_, _ = a.OfferHandshake(start, h.digest, h.nonce, h.ciphertext)
	if pending, err := h.accept(); err == nil {
		if _, consumed, _ := a.AcceptHandshake(start, pending, h.digest, h.nonce, h.ciphertext); !consumed {
			pending.Zero()
		}
	}
	_, _ = a.Probe(start)
	_, _ = a.CannotInitiate(start)
	_, _ = a.ResetBackoff(start)
	_, _ = a.Rebuild(start)
	_ = a.Status()
	_ = a.Wake()

	if r.outside != 0 {
		t.Errorf("%d reads were made while the Link's lock was free", r.outside)
	}
	order := []string{"Tick", "Receive", "StartChannel", "StartRekey", "OfferHandshake", "AcceptHandshake", "CannotInitiate", "ReceiveHint", "Probe", "Rebuild", "ResetBackoff", "Seal", "SealNumbered", "SealPurpose", "Status", "Wake", "Zero"}
	var read []string
	for _, name := range order {
		if r.reads[name] > 0 {
			read = append(read, name)
		}
	}
	if len(read) != 3 || len(r.reads) != 3 {
		t.Fatalf("the reader was read in %v; the documentation names three calls", r.reads)
	}
	checkStatedNumbers(t, "record/doc.go", foldDocument(t, "doc.go"), []statedNumber{{
		`When LinkOptions\.Rand is set, (\w+), (\w+) and (\w+) read it while the Link's lock is held`,
		read,
	}})
}

// constantReader returns one byte value for ever.
type constantReader byte

func (c constantReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c)
	}
	return len(p), nil
}

// withConstantSystemReader runs f with crypto/rand.Reader assigned a reader
// of zero bytes, as other code in a program could assign it, and puts the
// reader back. No test of this package runs beside the one that calls it:
// those that run in parallel start when the others are done.
func withConstantSystemReader(f func()) {
	saved := rand.Reader
	rand.Reader = io.Reader(constantReader(0))
	defer func() { rand.Reader = saved }()
	f()
}

// scriptedReader answers each Read with its next step, writing 0xa5 into
// as many bytes as the step reports and the buffer holds, and answers
// every Read after the last step with no bytes and no error.
type scriptedReader struct {
	steps []struct {
		n   int
		err error
	}
}

func (r *scriptedReader) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, nil
	}
	s := r.steps[0]
	r.steps = r.steps[1:]
	for i := range p[:min(max(s.n, 0), len(p))] {
		p[i] = 0xa5
	}
	return s.n, s.err
}

// The system generator fails closed: an error that comes with the bytes
// that fill a salt fails the draw, as does an end before it is filled, a
// reader that stops making progress, and one that claims more than it was
// given, and systemRandom panics for each. An end that comes with the last
// byte succeeds.
func TestSystemRandomFailsClosed(t *testing.T) {
	failed := errors.New("the reader failed")
	type step = struct {
		n   int
		err error
	}
	for _, c := range []struct {
		name  string
		steps []step
		fails bool
	}{
		{"an error with the bytes that fill it", []step{{32, failed}}, true},
		{"an end joined with an error", []step{{32, errors.Join(io.EOF, failed)}}, true},
		{"an end with the last byte", []step{{32, io.EOF}}, false},
		{"an end before it is filled", []step{{10, io.EOF}}, true},
		{"empty reads up to the limit", make([]step, maxIdleRandomReads), true},
		{"more bytes than it was given", []step{{33, nil}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			saved := systemReader
			systemReader = &scriptedReader{steps: c.steps}
			defer func() { systemReader = saved }()
			if err := fillSystemRandom(make([]byte, 32)); (err != nil) != c.fails {
				t.Fatalf("fillSystemRandom: %v, want a failure: %v", err, c.fails)
			}
			systemReader = &scriptedReader{steps: c.steps}
			panicked := func() (p bool) {
				defer func() { p = recover() != nil }()
				systemRandom(make([]byte, 32))
				return false
			}()
			if panicked != c.fails {
				t.Errorf("systemRandom panicked: %v, want %v", panicked, c.fails)
			}
		})
	}
}

// A non-EOF error is a failure even when it accompanies the last bytes the
// jitter draw asked for. The Link discards those bytes and uses the system
// generator for that draw, as LinkOptions documents.
func TestLinkJitterFallsBackAfterCallerReaderFailure(t *testing.T) {
	failed := errors.Join(io.EOF, errors.New("the jitter reader failed"))
	saved := systemReader
	systemReader = constantReader(0)
	defer func() { systemReader = saved }()

	l := &Link{linkState: &linkState{rand: &linkRandom{reader: &scriptedReader{steps: []struct {
		n   int
		err error
	}{{8, failed}}}}}}
	if got := l.jitter(2 * time.Nanosecond); got != 2*time.Nanosecond {
		t.Fatalf("jitter after a caller-reader failure = %v, want the system reader's 2ns", got)
	}
}

// The salt of an answer and the nonce of an echo come from the system
// generator as it was when the program started. LinkOptions.Rand is for the
// jitter of the delays alone, and a reader assigned to crypto/rand.Reader
// later is not followed: with a constant reader in both places, two answers
// of one Link still differ in their salts, and two probes in their nonces.
func TestLinkSaltsAndNoncesIgnoreTheCallersReaderAndALaterSystemReader(t *testing.T) {
	n := newLinkSim(t)
	constant := func(o LinkOptions) LinkOptions {
		o.Rand = constantReader(0x5a)
		return o
	}
	n.a.options, n.b.options = constant, constant
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	a, b := n.a, n.b

	// Two handshakes of the peer's, made and accepted before the system
	// reader is replaced, and answered after.
	var salts [][]byte
	for i := range 2 {
		session, h := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, b.l.optDigest)
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		var out LinkOutput
		var consumed bool
		withConstantSystemReader(func() {
			out, consumed, err = b.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
		})
		if !consumed {
			pending.Zero()
		}
		if err != nil || len(out.Send) != 1 || len(out.Send[0]) <= ChannelTagSize+1+linkSaltSize || out.Send[0][ChannelTagSize] != frameAnswer {
			t.Fatalf("handshake %d: %d frames, %v; want its answer", i, len(out.Send), err)
		}
		salts = append(salts, out.Send[0][ChannelTagSize+1:ChannelTagSize+1+linkSaltSize])
	}
	if bytes.Equal(salts[0], salts[1]) {
		t.Fatalf("two answers carry the same salt, %x", salts[0])
	}

	// Two probes, each started while the system reader is replaced.
	var nonces [][linkNonceSize]byte
	for i := range 2 {
		if after := a.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		var out LinkOutput
		var err error
		withConstantSystemReader(func() { out, err = a.l.Probe(n.now) })
		if err != nil || len(out.Send) != 1 {
			t.Fatalf("probe %d: %d frames, %v", i, len(out.Send), err)
		}
		a.l.mu.Lock()
		nonces = append(nonces, a.l.probeNonce)
		a.l.mu.Unlock()
		n.handle(a, out)
		n.run(2 * linkResend)
		if s := a.l.Status(); s.Probing || s.Seeking {
			t.Fatalf("probe %d did not pass: %s", i, statusString(s))
		}
	}
	if nonces[0] == nonces[1] {
		t.Fatalf("two probes carry the same nonce, %x", nonces[0])
	}
}
