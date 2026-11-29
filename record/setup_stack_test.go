// SPDX-License-Identifier: Apache-2.0

// The scans of this file read the stack as ratchet_stack_test.go's do, and
// build where those build.

//go:build (amd64 || 386) && !race && !asan && !msan

package record

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

// setupScans is how many times each test of this file runs each call it
// scans.
const setupScans = 20

// deadStackHolds reports whether any aligned 16-byte component of a known
// 32- or 48-byte value occurs in the complemented scan.
func deadStackHolds(dump []byte, key []byte) bool {
	c := complementBytes(key)
	for i := 0; i < len(c); i += 16 {
		if bytes.Contains(dump, c[i:i+16]) {
			return true
		}
	}
	return false
}

// deadStackTally counts, for each call a test scans, its scans, those that
// found the value planted below it, and among these those that found each
// secret looked for.
type deadStackTally struct {
	calls []string
	runs  map[string]int
	scans map[string]int
	found map[string]map[string]int
}

func newDeadStackTally() *deadStackTally {
	return &deadStackTally{runs: map[string]int{}, scans: map[string]int{}, found: map[string]map[string]int{}}
}

// add counts one scan of call: dump and planted are what scanDeadStack
// returned, and secrets the keys looked for, by name.
func (s *deadStackTally) add(call string, dump []byte, planted bool, secrets map[string][]byte) {
	if _, ok := s.found[call]; !ok {
		s.calls = append(s.calls, call)
		s.found[call] = map[string]int{}
	}
	s.runs[call]++
	if !planted {
		return
	}
	s.scans[call]++
	for name, key := range secrets {
		if deadStackHolds(dump, key) {
			s.found[call][name]++
		}
	}
}

// check fails the test for each secret found below the caller of a call,
// and for a call whose scans found the planted value in none of them.
func (s *deadStackTally) check(t *testing.T) {
	t.Helper()
	for _, call := range s.calls {
		if s.scans[call] == 0 {
			t.Fatalf("a value planted on the stack is not found in any of %d scans of %s: the search finds nothing", s.runs[call], call)
		}
		names := make([]string, 0, len(s.found[call]))
		for name := range s.found[call] {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			t.Errorf("%s is on the stack below the caller of %s in %d of %d scans", name, call, s.found[call][name], s.scans[call])
		}
		t.Logf("%d of %d scans of %s found the planted value", s.scans[call], s.runs[call], call)
	}
}

// NewChannel leaves on the stack below its caller no copy of the record
// root it consumes, epoch 0's root, nor of the two chain keys and first
// rekey secret it derives from it. The seam writes the root into memory
// NewChannel holds and clears, and each derivation from it writes its key
// through a pointer into memory that is cleared once the key has been moved
// into the Channel; the test holds what is on the stack after the call,
// whatever else overwrites it there, and not that clearing alone keeps the
// root off it. The peer's Session of the same handshake gives the same
// export, which the test takes after the scan. The garbage collector is off,
// so that the stack is not moved or shrunk during a scan.
func TestNewChannelLeavesNoRecordRootOnTheDeadStack(t *testing.T) {
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	tally := newDeadStackTally()
	for range setupScans {
		aSession, bSession := testSessions(t)
		var c *Channel
		var err error
		dump, planted := scanDeadStack(t, func() { c, err = NewChannel(aSession, ChannelOptions{}) })
		if err != nil {
			t.Fatal(err)
		}
		root, err := bSession.ConsumeExport(labels.RecordRootExport)
		if err != nil {
			t.Fatal(err)
		}
		send, receive, rekey := c.sendChain, c.recv.chain, c.rekeySecret
		tally.add("NewChannel", dump, planted, map[string][]byte{
			"the record root":         root[:],
			"the sending chain key":   send[:],
			"the receiving chain key": receive[:],
			"the first rekey secret":  rekey[:],
		})
		clear(root[:])
		clear(send[:])
		clear(receive[:])
		clear(rekey[:])
		c.Zero()
	}
	tally.check(t)
}

// StartChannel and the responder's AcceptHandshake leave on the stack below
// their caller no copy of the link-root export, the secret a Link's channel
// root is derived from, nor of the refusal key, and AcceptHandshake none of
// the salted channel root: the seam writes the exports into memory the Link
// holds, and the root is derived into memory that is cleared before the
// call returns. The garbage collector is off, so that the stack is not
// moved or shrunk during a scan.
func TestLinkSetupLeavesNoLinkRootOnTheDeadStack(t *testing.T) {
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	tally := newDeadStackTally()
	for range setupScans {
		p := newRefusalPair(t)
		now := linkStart
		p.tick(p.a, now)
		session, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
		var err error
		dump, planted := scanDeadStack(t, func() { _, err = p.a.StartChannel(now, session, []byte("handshake")) })
		if err != nil {
			t.Fatal(err)
		}
		var base, refusal [32]byte
		withLock(p.a, func() {
			base = p.a.attempt.base.key
			refusal = *p.a.attempt.refusalKey
		})
		tally.add("StartChannel", dump, planted, map[string][]byte{
			"the link-root export": base[:],
			"the refusal key":      refusal[:],
		})

		p.tick(p.b, now)
		if _, err := p.b.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
			t.Fatal(err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		var out LinkOutput
		dump, planted = scanDeadStack(t, func() { out, _, err = p.b.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext) })
		if err != nil || len(out.Send) != 1 {
			t.Fatalf("AcceptHandshake: %v, %d frames", err, len(out.Send))
		}
		salt := out.Send[0][ChannelTagSize+1 : ChannelTagSize+1+linkSaltSize]
		info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
		if err != nil {
			t.Fatal(err)
		}
		var root [32]byte
		hkdfSHA384(&base, info, &root)
		tally.add("AcceptHandshake", dump, planted, map[string][]byte{
			"the link-root export":    base[:],
			"the refusal key":         refusal[:],
			"the salted channel root": root[:],
		})
	}
	tally.check(t)
}

// One pass of the record layer's expansion clears both HMAC pads of the key
// it runs under and its copies of the inner hash, which would otherwise stay
// on the stack below its caller after it returns; what sha512.Sum384 leaves
// of the inner hash stays. The test calls the pass alone: hkdfSHA384
// follows it with a pass under a public key through the same frame, which
// overwrites the same arrays and would hide a clear that is missing. So this
// test holds the clears, and not what the public pass adds.
func TestExpansionPassLeavesNoPadOfItsKeyOnTheDeadStack(t *testing.T) {
	skipUnlessOptimized(t)
	key := randomSecret(t)
	info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), []byte("the test's salt"))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New384, make([]byte, sha512.Size384))
	mac.Write(key[:])
	prk := mac.Sum(nil)
	requireNoPadOrInnerHashOnTheDeadStack(t, "the expansion PRK", prk,
		[]string{"the info and the block counter"},
		[][]byte{complementedInnerDigest(prk, string(info)+"\x01")},
		func([]byte) { hkdfSHA384Pass(&key, info, &deadStackMAC) })
}

// The whole expansion, its secret pass followed by the pass under a public
// key through the same frame, leaves in the selected 16 KiB stack window no
// aligned 16-byte third of the secret pass's 48-byte Expand inner hash, from
// which with the outer pad the output follows.
// TestExpansionPassLeavesNoPadOfItsKeyOnTheDeadStack calls the secret pass
// alone and allows copies sha512.Sum384 leaves there; on the measured amd64
// and 386 builds the public pass overwrites the searched fragments. The
// garbage collector is off, so that the stack is not moved or shrunk during
// a scan.
func TestExpansionLeavesNoInnerHashOfItsKeyOnTheDeadStack(t *testing.T) {
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	key := randomSecret(t)
	info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), []byte("the test's salt"))
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha512.New384, make([]byte, sha512.Size384))
	mac.Write(key[:])
	prk := mac.Sum(nil)
	inner := complementBytes(complementedInnerDigest(prk, string(info)+"\x01"))
	tally := newDeadStackTally()
	for range setupScans {
		k := key
		dump, planted := scanDeadStack(t, func() { hkdfSHA384(&k, info, &deadStackMAC) })
		tally.add("hkdfSHA384", dump, planted, map[string][]byte{"the inner hash of the expansion": inner})
	}
	tally.check(t)
}

// The steps of a rekey, from StageRekey and AddRekeyCandidate to the
// activation at both ends, leave on the stack below their caller no copy of
// the epoch root a staging step derives; StageRekey and AddRekeyCandidate
// none of the rekey-input export they consume, of the carried rekey secret,
// or of the values the rekey combiner computes from the two, the shares
// and the combined key, and StageRekey none of the two commitments either;
// and the initiator's StageRekey none of the keys it derives, its two
// pending chain keys and its next rekey secret. The seam writes the export
// into memory the step holds, the combiner's HMACs run in arrays they
// clear, and the derivations read and write their keys through pointers
// into memory that is cleared before the step returns, once the pending
// keys have been moved into the Channel, and AddRekeyCandidate none of the
// candidate's two chain keys and its next rekey secret either. On 386,
// SHA-384 can leave one half of that next rekey secret below StageRekey
// and below AddRekeyCandidate, as the package documentation and SPEC
// section 17 state, so there the test does not look for it; on amd64, the
// other architecture the test is built for, it does.
// The initiator's rekey input is taken after the scan from the responder's
// Session of the same handshake, on a pair whose responder does not take
// that Session; the responder's from a second candidate, whose initiator's
// Session gives it. The values of the combiner are recomputed from the two
// inputs as SPEC.md section 11 writes them. The garbage collector is off,
// so that the stack is not moved or shrunk during a scan.
func TestRekeyLeavesNoEpochRootOnTheDeadStack(t *testing.T) {
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	tally := newDeadStackTally()
	for range setupScans {
		// The initiator's staging step, with the rekey input it consumes.
		c, d := testChannels(t, ChannelOptions{}, ChannelOptions{})
		hc, hd := testSessions(t)
		current := c.rekeySecret
		var err error
		dump, planted := scanDeadStack(t, func() { _, err = c.StageRekey(hc) })
		if err != nil {
			t.Fatal(err)
		}
		var input [32]byte
		if err := linkseam.ConsumeRekeyInput(hd, &input); err != nil {
			t.Fatal(err)
		}
		trace := referenceCombiner(&current, &input, c.binding, 1)
		pendingSend, pendingReceive, pendingRekeySecret := c.pendingSend, c.pendingRecv.chain, c.pendingRekeySecret
		derived := map[string][]byte{
			"the carried rekey secret":        current[:],
			"the rekey input":                 input[:],
			"the carried secret's commitment": trace.cq[:],
			"the rekey input's commitment":    trace.ch[:],
			"the carried secret's share":      trace.tq[:],
			"the rekey input's share":         trace.th[:],
			"the combined key":                trace.p[:],
			"the epoch root":                  trace.epochRoot[:],
			"the pending sending chain key":   pendingSend[:],
			"the pending receiving chain key": pendingReceive[:],
		}
		if runtime.GOARCH != "386" {
			derived["the pending next rekey secret"] = pendingRekeySecret[:]
		}
		tally.add("StageRekey", dump, planted, derived)
		clear(pendingSend[:])
		clear(pendingReceive[:])
		clear(pendingRekeySecret[:])
		c.Zero()
		d.Zero()

		// A whole rekey, each of its steps scanned.
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		fa, fb := testSessions(t)
		var confirmation, reply RekeyConfirmation
		staged, plantedStage := scanDeadStack(t, func() { confirmation, err = a.StageRekey(fa) })
		if err != nil {
			t.Fatal(err)
		}
		added, plantedAdd := scanDeadStack(t, func() { err = b.AddRekeyCandidate(fb) })
		if err != nil {
			t.Fatal(err)
		}
		root := b.candidates[0].root
		tally.add("StageRekey", staged, plantedStage, map[string][]byte{"the epoch root": root[:]})
		tally.add("AddRekeyCandidate", added, plantedAdd, map[string][]byte{"the epoch root": root[:]})

		ga, gb := testSessions(t)
		qb := b.rekeySecret
		dump, planted = scanDeadStack(t, func() { err = b.AddRekeyCandidate(gb) })
		if err != nil {
			t.Fatal(err)
		}
		var other [32]byte
		if err := linkseam.ConsumeRekeyInput(ga, &other); err != nil {
			t.Fatal(err)
		}
		otherTrace := referenceCombiner(&qb, &other, b.binding, 1)
		otherRoot := b.candidates[1].root
		if otherRoot != otherTrace.epochRoot {
			t.Fatal("the combiner recomputed for the second candidate does not give its epoch root")
		}
		candidateSend, candidateReceive := b.candidates[1].send, b.candidates[1].receive
		candidateRekeySecret := b.candidates[1].rekeySecret
		candidate := map[string][]byte{
			"the epoch root":                      otherRoot[:],
			"the rekey input":                     other[:],
			"the carried rekey secret":            qb[:],
			"the carried secret's share":          otherTrace.tq[:],
			"the rekey input's share":             otherTrace.th[:],
			"the combined key":                    otherTrace.p[:],
			"the candidate's sending chain key":   candidateSend[:],
			"the candidate's receiving chain key": candidateReceive[:],
		}
		if runtime.GOARCH != "386" {
			candidate["the candidate's next rekey secret"] = candidateRekeySecret[:]
		}
		tally.add("AddRekeyCandidate", dump, planted, candidate)
		clear(candidateSend[:])
		clear(candidateReceive[:])
		clear(candidateRekeySecret[:])

		var record []byte
		steps := []struct {
			call string
			run  func()
		}{
			{"AcceptRekeyConfirmation", func() { reply, err = b.AcceptRekeyConfirmation(confirmation) }},
			{"VerifyRekeyConfirmation", func() { err = a.VerifyRekeyConfirmation(reply) }},
			{"the initiator's ActivateRekey", func() { _, err = a.ActivateRekey() }},
			{"Seal", func() { record, err = a.Seal([]byte("first record of the new epoch"), nil) }},
			{"Open", func() { _, err = b.Open(record, nil) }},
			{"the responder's ActivateRekey", func() { _, err = b.ActivateRekey() }},
		}
		for _, step := range steps {
			dump, planted := scanDeadStack(t, step.run)
			if err != nil {
				t.Fatalf("%s: %v", step.call, err)
			}
			tally.add(step.call, dump, planted, map[string][]byte{
				"the epoch root":                        root[:],
				"the epoch root of the other candidate": otherRoot[:],
			})
		}
		clear(input[:])
		clear(current[:])
		clear(other[:])
		clear(qb[:])
		a.Zero()
		b.Zero()
	}
	tally.check(t)
}
