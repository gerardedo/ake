// SPDX-License-Identifier: Apache-2.0

// The scan reads the stack below its own frame, as laid out by the gc
// compiler on the two architectures CI runs; the race detector and the
// sanitizers add calls of their own there, and check the reads. Built with
// -gcflags=all=-d=checkptr=2 the test faults: checkptr at that level moves
// the locals it converts to the heap, so the scan reads below a heap object.

//go:build (amd64 || 386) && !race && !asan && !msan

package record

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"runtime/debug"
	"testing"
	"unsafe"
)

// deadStackWindow is how many bytes below a local of its own
// scanDeadStackAfter reads.
const deadStackWindow = 16384

// plantedDepth is the size of plantOnTheStack's array, at whose low end the
// planted bytes lie: deeper than the frames of a ratchet step or a refusal
// reach, and inside deadStackWindow.
const plantedDepth = 8192

// deadStackSink keeps the stores of plantOnTheStack and growStack.
var deadStackSink byte

// The outputs of the calls a scan runs, kept so that the calls are made.
var (
	deadStackMessage, deadStackNext, deadStackMAC [32]byte
	deadStackCode                                 []byte
	deadStackDigest                               [48]byte
)

// plantOnTheStack leaves the 32 bytes of p, complemented, at the low end of
// a local array of its own, below where the frames of a call made after it
// reach.
//
//go:noinline
func plantOnTheStack(p *[32]byte) {
	var local [plantedDepth]byte
	for i := range p {
		local[i] = ^p[i]
	}
	for i := range p {
		deadStackSink ^= local[i]
	}
}

// growStack calls itself n times, each with a frame of 2 KiB, so that the
// goroutine's stack is large enough for a scan and is not moved during one.
//
//go:noinline
func growStack(n int) byte {
	var buf [2048]byte
	buf[n%len(buf)] = byte(n)
	if n == 0 {
		return buf[7]
	}
	return growStack(n-1) ^ buf[(n*13)%len(buf)]
}

// scanDeadStackAfter plants control, makes the call run, and copies into
// dst, each byte complemented, the bytes below a local of its own: what the
// frames of the two calls, returned by then, left there.
//
//go:noinline
func scanDeadStackAfter(control *[32]byte, run func(), dst []byte) {
	var marker [16]byte
	marker[0] = 1
	plantOnTheStack(control)
	run()
	for i := range dst {
		dst[i] = ^*(*byte)(unsafe.Add(unsafe.Pointer(&marker), i-len(dst)))
	}
}

// complementedInnerDigest returns the inner hash of HMAC-SHA-384 under key
// of label, SHA-384 of the inner pad and the label, with every byte
// complemented, as a scan of a complemented dump looks for it.
func complementedInnerDigest(key []byte, label string) []byte {
	inner := make([]byte, hmacLabelBlock, hmacLabelBlock+len(label))
	for i := range inner {
		inner[i] = 0x36
	}
	for i := range key {
		inner[i] ^= key[i]
	}
	inner = append(inner, label...)
	digest := sha512.Sum384(inner)
	clear(inner)
	for i := range digest {
		digest[i] = ^digest[i]
	}
	return digest[:]
}

// complementedFieldInnerDigest returns the inner hash of HMAC-SHA-384 under
// key of label followed by field, as hmacSHA384Field computes it, with
// every byte complemented.
func complementedFieldInnerDigest(key *[32]byte, label string, field *[48]byte) []byte {
	inner := make([]byte, hmacLabelBlock, hmacLabelBlock+len(label)+len(field))
	for i := range inner {
		inner[i] = 0x36
	}
	for i := range key {
		inner[i] ^= key[i]
	}
	inner = append(inner, label...)
	inner = append(inner, field[:]...)
	digest := sha512.Sum384(inner)
	clear(inner)
	for i := range digest {
		digest[i] = ^digest[i]
	}
	return digest[:]
}

// outerBlock is the size of the message the outer hash of an HMAC-SHA-384
// under a key of one block hashes: the outer pad and the inner hash.
const outerBlock = hmacLabelBlock + sha512.Size384

// hashOuterBlock hashes a copy of block, as hmacSHA384Label hashes its
// outer pad and inner hash, in an array of its own that it clears before it
// returns: what is left of the block on the stack below its caller is what
// sha512.Sum384 leaves there.
//
//go:noinline
func hashOuterBlock(block *[outerBlock]byte) {
	var local [outerBlock]byte
	copy(local[:], block[:])
	deadStackDigest = sha512.Sum384(local[:])
	clear(local[:])
}

// copiesSHA384Leaves returns how many copies of the last 48 bytes of the
// block it hashes sha512.Sum384 leaves on the stack below the caller of
// hashOuterBlock, as a scan finds them, and whether the scan found the
// value planted below it.
func copiesSHA384Leaves(t *testing.T) (int, bool) {
	t.Helper()
	block := new([outerBlock]byte)
	if _, err := rand.Read(block[:]); err != nil {
		t.Fatal(err)
	}
	last := complementBytes(block[hmacLabelBlock:])
	dump, planted := scanDeadStack(t, func() { hashOuterBlock(block) })
	return bytes.Count(dump, last), planted
}

// The SHA-384 call may retain a build-dependent number of copies of its
// input. Measure it on this build as the control for the pad-erasure tests.
func TestSHA384LastBlockControl(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for range 20 {
		if copies, planted := copiesSHA384Leaves(t); planted {
			t.Logf("the SHA-384 control left %d copies of its final digest-sized input", copies)
			return
		}
	}
	t.Fatal("none of the 20 scans found the planted control")
}

// requireNoPadOnTheDeadStack runs call on a goroutine of its own and fails
// the test where the first 32 bytes of either HMAC-SHA-384 pad of key, the
// bytes that depend on the key, are on the stack below the caller after it
// returns, or where the inner hash of an HMAC under key of one of labels,
// from which with the outer pad that HMAC follows, is there more often than
// sha512.Sum384 leaves the end of the block it hashes, as it does the inner
// hash at the end of an HMAC's outer block. Each scan first plants a random
// value deeper than call reaches, and a scan counts only where it finds
// that value, so the search cannot pass by reading nothing; the test fails
// unless one of three scans does. The garbage collector is off, so that the
// stack is not moved or shrunk during a scan.
func requireNoPadOnTheDeadStack(t *testing.T, name string, key *[32]byte, labels []string, call func(*[32]byte)) {
	t.Helper()
	digests := make([][]byte, len(labels))
	for i, label := range labels {
		digests[i] = complementedInnerDigest(key[:], label)
	}
	requireNoPadOrInnerHashOnTheDeadStack(t, name, key[:], labels, digests, func(k []byte) { call((*[32]byte)(k)) })
}

// requireNoPadOrInnerHashOnTheDeadStack is requireNoPadOnTheDeadStack for
// inner hashes given complemented, as complementedInnerDigest and
// complementedFieldInnerDigest return them, each named by what it is the
// inner hash of.
func requireNoPadOrInnerHashOnTheDeadStack(t *testing.T, name string, key []byte, labels []string, digests [][]byte, call func([]byte)) {
	t.Helper()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	pads := [][]byte{complementedPad(key, 0x36)[:len(key)], complementedPad(key, 0x5c)[:len(key)]}
	scanned := 0
	for range 3 {
		left, planted := copiesSHA384Leaves(t)
		if !planted {
			continue
		}
		var control [32]byte
		if _, err := rand.Read(control[:]); err != nil {
			t.Fatal(err)
		}
		dump := make([]byte, deadStackWindow)
		done := make(chan struct{})
		go func() {
			defer close(done)
			growStack(64)
			var copied [48]byte
			copy(copied[:], key)
			scanDeadStackAfter(&control, func() { call(copied[:len(key)]) }, dump)
		}()
		<-done
		if !bytes.Contains(dump, control[:]) {
			continue
		}
		scanned++
		for i, pad := range pads {
			if bytes.Contains(dump, pad) {
				t.Errorf("pad %d of 2 of %s is on the stack below the caller", i+1, name)
			}
		}
		for i, digest := range digests {
			if n := bytes.Count(dump, digest); n > left {
				t.Errorf("the inner hash under %s of the label %q is on the stack below the caller %d times, and sha512.Sum384 leaves %d copies of the end of the block it hashes", name, labels[i], n, left)
			}
		}
	}
	if scanned == 0 {
		t.Fatal("a value planted on the stack is not found in any of three scans: the search finds nothing")
	}
	t.Logf("%d of 3 scans found the planted value", scanned)
}

// A ratchet step clears both HMAC pads of the chain key it steps from,
// which would otherwise stay on the stack below its caller after it
// returns, and from which that key and every message key after it would
// follow, and its copy of the inner hash of each of its two HMACs, from
// which with the outer pad the message key and the next chain key follow.
// What sha512.Sum384 leaves of the second HMAC's inner hash stays.
func TestRatchetStepLeavesNoPadOfTheChainKeyOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	var chain [32]byte
	if _, err := rand.Read(chain[:]); err != nil {
		t.Fatal(err)
	}
	requireNoPadOnTheDeadStack(t, "the chain key", &chain, []string{messageLabel, nextLabel}, func(chain *[32]byte) {
		ratchetStep(chain, &deadStackMessage, &deadStackNext)
	})
}

// scanDeadStack runs run on a goroutine of its own, as
// requireNoPadOnTheDeadStack runs its call, and returns the bytes below the
// caller after run has returned, each complemented, and whether a random
// value planted deeper than run reaches is among them: a scan that does not
// find it read nothing that run left.
func scanDeadStack(t *testing.T, run func()) (dump []byte, planted bool) {
	t.Helper()
	var control [32]byte
	if _, err := rand.Read(control[:]); err != nil {
		t.Fatal(err)
	}
	dump = make([]byte, deadStackWindow)
	done := make(chan struct{})
	go func() {
		defer close(done)
		growStack(64)
		scanDeadStackAfter(&control, run, dump)
	}()
	<-done
	return dump, bytes.Contains(dump, control[:])
}

// Seal and Open leave on the stack below their caller no copy of the
// message key of the record they seal or open, the next chain key, the chain
// key those were derived from, or the first 32 bytes of either HMAC pad of
// that chain key: the ratchet step writes both outputs through its caller's
// pointers, follows them with a public overwrite through the same HMAC frame,
// and Seal and Open clear their own temporary copies before they return.
// Each pass seals one record and opens it, on a Channel that takes records
// out of order and on one in strict order, and looks for the keys of that
// record. The test fails unless, for each call on each
// Channel, one of three scans finds the value planted below it. The garbage
// collector is off, so that the stack is not moved or shrunk during a scan.
func TestSealAndOpenLeaveNoRatchetKeyOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	names := []string{"the message key", "the next chain key", "the chain key they were derived from", "the inner pad of that chain key", "the outer pad of that chain key"}
	for _, strict := range []bool{false, true} {
		mode := "a Channel that takes records out of order"
		if strict {
			mode = "a Channel in strict order"
		}
		aSession, bSession := testSessions(t)
		a, err := NewChannel(aSession, ChannelOptions{StrictOrder: strict})
		if err != nil {
			t.Fatal(err)
		}
		b, err := NewChannel(bSession, ChannelOptions{StrictOrder: strict})
		if err != nil {
			t.Fatal(err)
		}
		scanned := map[string]int{}
		for pass := range 3 {
			chain := a.sendChain
			var message, next [32]byte
			ratchetStep(&chain, &message, &next)
			keys := [][]byte{complemented(&message), complemented(&next), complemented(&chain), complementedPad(chain[:], 0x36)[:32], complementedPad(chain[:], 0x5c)[:32]}
			clear(chain[:])
			clear(message[:])
			clear(next[:])
			var record []byte
			calls := []struct {
				name string
				run  func()
			}{
				{"Seal", func() { record, err = a.Seal([]byte("one record"), nil) }},
				{"Open", func() { _, err = b.Open(record, nil) }},
			}
			for _, call := range calls {
				dump, planted := scanDeadStack(t, call.run)
				if err != nil {
					t.Fatalf("%s of pass %d on %s: %v", call.name, pass, mode, err)
				}
				if !planted {
					continue
				}
				scanned[call.name]++
				for i, key := range keys {
					if bytes.Contains(dump, key) {
						t.Errorf("pass %d on %s: %s is on the stack below the caller of %s", pass, mode, names[i], call.name)
					}
				}
			}
		}
		for _, call := range []string{"Seal", "Open"} {
			if scanned[call] == 0 {
				t.Fatalf("on %s, a value planted on the stack is not found in any of three scans of %s: the search finds nothing", mode, call)
			}
			t.Logf("on %s, %d of 3 scans of %s found the planted value", mode, scanned[call], call)
		}
		a.Zero()
		b.Zero()
	}
}

// The HMAC that gives the code of an options refusal, hmacSHA384Label of
// linkRefusalMACLabel under the refusal key as refusalMAC calls it, clears
// both pads of that key and its copy of the inner hash, which would
// otherwise stay on the stack below its caller after it returns; what
// sha512.Sum384 leaves of the inner hash stays. The scan follows that call
// and not refusalMAC, whose copy of the code into a new slice reuses part
// of the same stack.
func TestRefusalLeavesNoPadOfTheRefusalKeyOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	requireNoPadOnTheDeadStack(t, "the refusal key", &key, []string{linkRefusalMACLabel}, func(key *[32]byte) {
		hmacSHA384Label(key[:], linkRefusalMACLabel, &deadStackMAC)
	})
}

// refusalMAC follows its HMAC under the refusal key with one under a public
// zero key through the same frame, which overwrites what SHA-384 left there
// of the first. The stack below the caller of refusalMAC then holds no
// midstate of either pad of the refusal key, in digest or in native byte
// order (the two midstates give the code of any frame), no pad block, and
// neither the key nor the whole HMAC, of which a refusal sends only the
// first linkRefusalMACSize bytes. Each scan first plants a
// random value deeper than the call reaches, and the test fails unless one
// of the scans finds it. The garbage collector is off, so that the stack is
// not moved or shrunk during a scan.
func TestRefusalMACLeavesNoMidstateOfTheRefusalKeyOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	key := randomSecret(t)
	var mac [32]byte
	hmacSHA384Label(key[:], linkRefusalMACLabel, &mac)
	names := []string{
		"the refusal key",
		"the inner pad block", "the inner midstate in digest byte order", "the inner midstate in native byte order",
		"the outer pad block", "the outer midstate in digest byte order", "the outer midstate in native byte order",
		"the whole HMAC",
	}
	forms := append(complementedExpansionForms(&key, true), complemented(&mac))
	clear(mac[:])
	if len(forms) != len(names) {
		t.Fatalf("%d forms for %d names", len(forms), len(names))
	}
	scanned := 0
	found := make([]int, len(forms))
	for range setupScans {
		dump, planted := scanDeadStack(t, func() { deadStackCode = refusalMAC(&key) })
		if !planted {
			continue
		}
		scanned++
		for i, form := range forms {
			if bytes.Contains(dump, form) {
				found[i]++
			}
		}
	}
	if scanned == 0 {
		t.Fatalf("a value planted on the stack is not found in any of %d scans: the search finds nothing", setupScans)
	}
	for i, n := range found {
		if n > 0 {
			t.Errorf("%s is on the stack below the caller of refusalMAC in %d of %d scans", names[i], n, scanned)
		}
	}
	t.Logf("%d of %d scans found the planted value", scanned, setupScans)
}

// The rekey combiner clears both pads of each key its HMACs run under, the
// carried rekey secret, the rekey input and the combined key, and its copy
// of the inner hash of each of those HMACs, which would otherwise stay on
// the stack below its caller after it returns; what sha512.Sum384 leaves of
// an inner hash stays.
func TestRekeyCombinerLeavesNoPadOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	q, h, binding := randomSecret(t), randomSecret(t), randomDigest(t)
	tr := referenceCombiner(&q, &h, binding, 1)
	run := func(q, h *[32]byte) {
		if err := deriveRekeyMaterial(q, h, binding, 1, &deadStackMessage, &deadStackNext); err != nil {
			t.Error(err)
		}
	}
	requireNoPadOrInnerHashOnTheDeadStack(t, "the carried rekey secret", q[:],
		[]string{rekeyCQLabel + " and X", rekeyTQLabel + " and C_H"},
		[][]byte{complementedFieldInnerDigest(&q, rekeyCQLabel, &tr.x), complementedFieldInnerDigest(&q, rekeyTQLabel, &tr.ch)},
		func(k []byte) { run((*[32]byte)(k), &h) })
	requireNoPadOrInnerHashOnTheDeadStack(t, "the rekey input", h[:],
		[]string{rekeyCHLabel + " and X", rekeyTHLabel + " and C_Q"},
		[][]byte{complementedFieldInnerDigest(&h, rekeyCHLabel, &tr.x), complementedFieldInnerDigest(&h, rekeyTHLabel, &tr.cq)},
		func(k []byte) { run(&q, (*[32]byte)(k)) })
	digests := [][]byte{complementedInnerDigest(tr.p[:], rekeyERLabel), complementedInnerDigest(tr.p[:], rekeyRSLabel)}
	requireNoPadOrInnerHashOnTheDeadStack(t, "the combined key", tr.p[:], rekeyOutputLabels, digests, func([]byte) { run(&q, &h) })
}
