// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"encoding"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"

	"edo.dev/ake/internal/linkseam"
)

// complementedPad returns the HMAC-SHA-384 pad of a key of at most one
// block, the key XORed with the constant c, with every byte complemented:
// the test's own copy then never matches what a search of a complemented
// heap dump looks for.
func complementedPad(key []byte, c byte) []byte {
	out := make([]byte, sha512.BlockSize)
	for i := range out {
		var k byte
		if i < len(key) {
			k = key[i]
		}
		out[i] = ^(k ^ c)
	}
	return out
}

// complemented returns key with every byte complemented, as a scan of a
// complemented dump looks for it.
func complemented(key *[32]byte) []byte {
	out := make([]byte, len(key))
	for i := range key {
		out[i] = ^key[i]
	}
	return out
}

// complementedHMACForms returns, complemented, the forms of key that a
// heap-backed HMAC-SHA-384 can retain: both complete pad blocks and each
// pad's midstate in native and digest byte order. When whole is true it also
// returns the key itself. The originals live only in local arrays, which are
// cleared before this function returns; the returned complements cannot make
// a search of a complemented heap dump find a value planted by the test.
func complementedHMACForms(key []byte, whole bool) [][]byte {
	forms := make([][]byte, 0, 7)
	if whole {
		forms = append(forms, complementBytes(key))
	}
	for _, c := range []byte{0x36, 0x5c} {
		var block [sha512.BlockSize]byte
		for i := range block {
			block[i] = c
		}
		for i := range key {
			block[i] ^= key[i]
		}
		forms = append(forms, complementBytes(block[:]))
		h := sha512.New384()
		if _, err := h.Write(block[:]); err != nil {
			panic(err)
		}
		state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			panic(err)
		}
		// crypto/sha512's documented BinaryMarshaler form starts with a
		// four-byte identifier, followed by the eight state words in digest
		// byte order. Search both that order and the native little-endian
		// order used by the generic implementation.
		midBE := state[4 : 4+8*8]
		forms = append(forms, complementBytes(midBE))
		var midLE [8 * 8]byte
		for i := range 8 {
			for j := range 8 {
				midLE[8*i+j] = midBE[8*i+7-j]
			}
		}
		forms = append(forms, complementBytes(midLE[:]))
		clear(midLE[:])
		clear(state)
		h.Reset()
		clear(block[:])
	}
	return forms
}

// complementedExpansionForms is the 32-byte HMAC-key form used by the
// refusal-MAC dead-stack test. Record-root HKDF tests use
// complementedRootExpansionForms instead, because their Expand key is the
// 48-byte PRK extracted from the root.
func complementedExpansionForms(key *[32]byte, whole bool) [][]byte {
	return complementedHMACForms(key[:], whole)
}

// complementedRootExpansionForms returns the complemented forms that the
// record HKDF can retain for a 32-byte root: the root itself, then the
// 48-byte PRK produced by zero-salt Extract and the PRK's HMAC pads and
// midstates used by Expand. The PRK is computed independently in fixed stack
// arrays rather than through hash.Hash, so the test does not plant the value
// it is about to search for on the heap. Every private array is cleared before
// this helper returns.
//
//go:noinline
func complementedRootExpansionForms(root *[32]byte) [][]byte {
	forms := [][]byte{complemented(root)}
	var inner [sha512.BlockSize + 32]byte
	var outer [sha512.BlockSize + sha512.Size384]byte
	for i := range sha512.BlockSize {
		inner[i], outer[i] = 0x36, 0x5c
	}
	copy(inner[sha512.BlockSize:], root[:])
	innerHash := sha512.Sum384(inner[:])
	copy(outer[sha512.BlockSize:], innerHash[:])
	prk := sha512.Sum384(outer[:])
	forms = append(forms, complementedHMACForms(prk[:], true)...)
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
	clear(prk[:])
	return forms
}

func complementBytes(value []byte) []byte {
	out := make([]byte, len(value))
	for i := range value {
		out[i] = ^value[i]
	}
	return out
}

// complementedHeapDump writes a dump of the heap and returns it with every
// byte complemented.
func complementedHeapDump(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "heap")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(file.Fd())
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range dump {
		dump[i] = ^dump[i]
	}
	return dump
}

// plantedPad keeps a pad on the heap while the dump is written.
var plantedPad []byte

// A ratchet step leaves on the heap no HMAC pad of the chain key it steps
// from, nor a copy of the chain key it derives: after a Channel has sealed
// three records, its peer has opened them, and both have been zeroed,
// neither the inner nor the outer pad of the first sending chain key is in
// a dump of the heap, from which that key and every message key after it
// would follow, and neither are the second and third sending chain keys,
// which the first two steps derive.
// The garbage collector is off while the records are sealed and opened, so
// that whatever was allocated stays where a dump finds it; a pad planted on
// the heap shows that the search finds one.
func TestRatchetLeavesNoPadOfAChainKeyOnTheHeap(t *testing.T) {
	skipUnlessOptimized(t)
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	aSession, bSession := testSessions(t)
	a, err := NewChannel(aSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewChannel(bSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pads := [][]byte{complementedPad(a.sendChain[:], 0x36), complementedPad(a.sendChain[:], 0x5c)}
	// The first sending chain key and the keys the first two steps derive,
	// each read where the Channel holds it and complemented.
	chains := [][]byte{complemented(&a.sendChain)}
	for i := range 3 {
		record, err := a.Seal([]byte("record"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			chains = append(chains, complemented(&a.sendChain))
		}
		if _, err := b.Open(record, nil); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	a.Zero()
	b.Zero()
	requireNoPadOnTheHeap(t, "the first sending chain key, after Zero", pads)
	requireNoPadOnTheHeap(t, "the first three sending chain keys, after Zero", chains)
}

// Seal and Open clear the message key they derive, which is on the heap,
// since the cipher they make takes it as a slice. The key schedule of that
// cipher stays on the heap (doc.go, "The package erases the keys it
// holds"), and whether it holds the message key as its bytes depends on
// the AES code the build uses: with AES-NI it does, and with the generic
// code, as on 386 or with the purego tag, a dump holds no copy of the key
// as its bytes. So the test does not look for the absence of a message
// key: once a Channel has sealed three records, its peer has opened them,
// and both have been zeroed, it counts the copies of each record's message
// key that a dump of the heap holds, and compares them with the copies
// left by one cipher that crypto/aes and crypto/cipher make under another
// key, as the package makes its own, none where the schedule keeps no such
// copy. That cipher is not made by the package's code, so a copy
// of the key the package makes beside the cipher is counted against it.
// Each message key made two ciphers, Seal's and Open's. The garbage
// collector is off from before the first cipher.
func TestSealAndOpenLeaveNoMessageKeyOnTheHeapBeyondTheirCiphers(t *testing.T) {
	skipUnlessOptimized(t)
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	other := new([32]byte)
	if _, err := rand.Read(other[:]); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(other[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cipher.NewGCMWithRandomNonce(block); err != nil {
		t.Fatal(err)
	}
	baseline := complemented(other)
	clear(other[:])
	left := heapCopies(t, baseline)[0]
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	var keys [][]byte
	for i := range 3 {
		keys = append(keys, complementedMessageKey(&a.sendChain))
		record, err := a.Seal([]byte("record"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Open(record, nil); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	a.Zero()
	b.Zero()
	for i, copies := range heapCopies(t, keys...) {
		if copies > 2*left {
			t.Errorf("the heap holds %d copies of the message key of record %d; each of the two ciphers made under it leaves %d", copies, i, left)
		}
		t.Logf("the heap holds %d copies of the message key of record %d, and one cipher leaves %d", copies, i, left)
	}
}

// complementedMessageKey returns, complemented, the message key the next
// step from chain derives. It derives the key in a frame of its own, which
// has returned by the time the heap is dumped, so that a copy the
// derivation leaves in a frame is not among those the dump holds.
//
//go:noinline
func complementedMessageKey(chain *[32]byte) []byte {
	var message [32]byte
	hmacSHA384Label(chain[:], messageLabel, &message)
	defer clear(message[:])
	return complemented(&message)
}

// A rekey leaves on the heap no copy of its epoch root once both Channels
// have been zeroed: the initiator's staging step clears the array it
// derives the root into, which escapes to the heap, and the responder's
// candidate is cleared when it is committed. Nor is there a copy of the new
// epoch's admission key, staged, in the candidate or promoted. The epoch
// root is the output
// of an HMAC of the package's own, run on the stack. Nor is there a pad of
// the carried rekey secret, of the
// rekey input or of the combined key the rekey combiner computes from them,
// or that combined key itself, after a staging step: the combiner's HMACs
// run in arrays on the stack. The test computes the combined key with the
// package's own HMAC, which leaves no pad on the heap either. The
// garbage collector is off from before the rekey.
func TestRekeyLeavesNoEpochRootOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	fa, fb := testSessions(t)
	confirmation, err := a.StageRekey(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(fb); err != nil {
		t.Fatal(err)
	}
	roots := complementedRootExpansionForms(&b.candidates[0].root)
	roots = append(roots,
		complemented(&b.candidates[0].send),
		complemented(&b.candidates[0].receive),
		complemented(&b.candidates[0].rekeySecret),
		complemented(&b.candidates[0].admitKey),
		complemented(&a.pendingAdmitKey),
	)

	// A second staging step, whose rekey input the test takes from the
	// responder's Session of the same handshake.
	c, d := testChannels(t, ChannelOptions{}, ChannelOptions{})
	hc, hd := testSessions(t)
	q := c.rekeySecret
	if _, err := c.StageRekey(hc); err != nil {
		t.Fatal(err)
	}
	var h [32]byte
	if err := linkseam.ConsumeRekeyInput(hd, &h); err != nil {
		t.Fatal(err)
	}
	combiner := complementedCombinerKeys(&q, &h, c.binding, 1)
	clear(q[:])
	clear(h[:])

	verifyRekeyPair(t, a, b, confirmation)
	activateRekeyPair(t, a, b)
	roots = append(roots, complemented(&a.admitKey), complemented(&b.admitKey))
	a.Zero()
	b.Zero()
	c.Zero()
	d.Zero()
	requireNoPadOnTheHeap(t, "the epoch root, its extracted PRK, the PRK's pad blocks and midstates, and the staged keys of the rekey, after Zero", roots)
	requireNoPadOnTheHeap(t, "a pad of the carried rekey secret, of the rekey input or of the combined key, or the combined key, after Zero", combiner)
}

// An in-band rekey leaves on the heap, once both Channels have been zeroed,
// no copy of the rekey input its exchange gives, of its epoch root and that
// root's expansion forms, or of the keys it stages and promotes, and no pad
// of the carried rekey secret, of that rekey input or of the combined key
// the combiner computes from them, nor that combined key: the rekey input
// is derived on the stack, and from there the rekey takes the path of a
// full-handshake rekey. The shared secrets of the exchange are not looked
// for: the standard library's X25519 and ML-KEM keep copies of values of
// their own computation in memory the package cannot reach;
// TestChannelInbandReleasesEphemerals holds that the package clears the
// buffers it is handed. The garbage collector is off from before the rekey.
func TestInbandRekeyLeavesNoEpochRootOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	a, b := signedChannels(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	q := b.rekeySecret
	combiner := complementedInbandInputForms(t, a, &q, offer, answer)
	clear(q[:])
	roots := complementedRootExpansionForms(&b.inband.root)
	roots = append(roots,
		complemented(&b.inband.send),
		complemented(&b.inband.receive),
		complemented(&b.inband.rekeySecret),
		complemented(&b.inband.admitKey),
	)
	confirmation, err := a.CompleteInbandRekey(answer)
	if err != nil {
		t.Fatal(err)
	}
	roots = append(roots,
		complemented(&a.pendingSend),
		complemented(&a.pendingRecv.chain),
		complemented(&a.pendingRekeySecret),
		complemented(&a.pendingAdmitKey),
	)
	verifyRekeyPair(t, a, b, confirmation)
	activateRekeyPair(t, a, b)
	roots = append(roots, complemented(&a.admitKey), complemented(&b.admitKey))
	a.Zero()
	b.Zero()
	requireNoPadOnTheHeap(t, "the epoch root of an in-band rekey, its extracted PRK, the PRK's pad blocks and midstates, and the staged keys of the rekey, after Zero", roots)
	requireNoPadOnTheHeap(t, "the in-band rekey input, a pad of it, of the carried rekey secret or of the combined key, or the combined key, after Zero", combiner)
}

// complementedInbandInputForms returns, complemented, the rekey input of
// the exchange of offer and answer, which the initiator a has offered and
// not completed, and what complementedCombinerKeys returns for the carried
// rekey secret q and that input. It computes the input in a frame of its
// own, which has returned by the time the heap is dumped.
//
//go:noinline
func complementedInbandInputForms(t *testing.T, a *Channel, q *[32]byte, offer InbandOffer, answer InbandAnswer) [][]byte {
	input, prk := inbandInputOf(t, a, offer, answer)
	defer clear(input[:])
	defer clear(prk[:])
	return append(complementedCombinerKeys(q, &input, a.binding, 1), complemented(&input))
}

// complementedCombinerKeys returns, complemented, both pads of the carried
// rekey secret q, of the rekey input h and of the combined key the rekey
// combiner computes from them, and that combined key. It computes the
// combined key in a frame of its own, which has returned by the time the
// heap is dumped, so that a copy the computation leaves in a frame is not
// among those the dump holds.
//
//go:noinline
func complementedCombinerKeys(q, h *[32]byte, binding [48]byte, epoch uint32) [][]byte {
	p := stackCombinedKey(q, h, binding, epoch)
	defer clear(p[:])
	return [][]byte{
		complementedPad(q[:], 0x36), complementedPad(q[:], 0x5c),
		complementedPad(h[:], 0x36), complementedPad(h[:], 0x5c),
		complementedPad(p[:], 0x36), complementedPad(p[:], 0x5c),
		complementBytes(p[:]),
	}
}

// requireNoPadOnTheHeap writes a dump of the heap and fails the test where
// one of pads, complemented as complementedPad returns them, is in it; the
// tests of chain keys and of an epoch root give the keys themselves,
// complemented, as pads.
// A pad planted on the heap first shows that the search finds one.
func requireNoPadOnTheHeap(t *testing.T, key string, pads [][]byte) {
	t.Helper()
	var other [32]byte
	if _, err := rand.Read(other[:]); err != nil {
		t.Fatal(err)
	}
	control := complementedPad(other[:], 0x36)
	plantedPad = make([]byte, len(control))
	for i := range control {
		plantedPad[i] = ^control[i]
	}
	defer func() { plantedPad = nil }()
	dump := complementedHeapDump(t)
	defer clear(dump)
	if !bytes.Contains(dump, control) {
		t.Fatal("a pad planted on the heap is not in the dump: the search finds nothing")
	}
	for i, pad := range pads {
		if bytes.Contains(dump, pad) {
			t.Errorf("value %d of %d looked for, of %s, is on the heap", i+1, len(pads), key)
		}
	}
}

// The code of an options refusal leaves on the heap no HMAC pad of the
// refusal key: after a Link with other options has refused alice's
// handshake, alice has checked the refusal under the key her attempt held,
// and both Links have been zeroed, neither pad of that key is in a dump of
// the heap. The garbage collector is off from before the handshake.
func TestRefusalLeavesNoPadOfTheRefusalKeyOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	p := newRefusalPair(t)
	h := p.start(p.a, linkStart)
	var pads [][]byte
	withLock(p.a, func() {
		key := p.a.attempt.refusalKey
		pads = [][]byte{complementedPad(key[:], 0x36), complementedPad(key[:], 0x5c)}
	})
	p.refuse(linkStart, h)
	p.a.Zero()
	p.other.Zero()
	requireNoPadOnTheHeap(t, "the refusal key", pads)
}
