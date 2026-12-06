// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/rand"
	"runtime"
	"runtime/debug"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// The calls that set a channel up have the seam write each export they take
// from an ake Session into memory of their own, which is on the heap, since
// the seam is called through a function value, and clear it before they
// return. Package ake's owned-state HKDF writes directly into that memory and
// publicly overwrites its digest state. These tests look for the whole export,
// its HMAC pads and midstates, and the record-layer keys derived from it after
// the owning Channel or Link is zeroed. The garbage collector is disabled so
// abandoned objects remain visible to the dump.

// heapCopies writes a dump of the heap and returns how many times each of
// values, complemented as complemented returns them, is in it. A value
// planted on the heap first shows that the search finds one.
func heapCopies(t *testing.T, values ...[]byte) []int {
	t.Helper()
	var other [32]byte
	if _, err := rand.Read(other[:]); err != nil {
		t.Fatal(err)
	}
	control := complemented(&other)
	plantedPad = make([]byte, len(control))
	for i := range control {
		plantedPad[i] = ^control[i]
	}
	defer func() { plantedPad = nil }()
	dump := complementedHeapDump(t)
	defer clear(dump)
	if !bytes.Contains(dump, control) {
		t.Fatal("a value planted on the heap is not in the dump: the search finds nothing")
	}
	counts := make([]int, len(values))
	for i, value := range values {
		counts[i] = bytes.Count(dump, value)
	}
	return counts
}

// consumedRecordRoot takes the record-root export of session through the
// seam NewChannel takes it by, and returns it complemented, with the memory
// the seam wrote it into cleared.
func consumedRecordRoot(t *testing.T, session *ake.Session) []byte {
	t.Helper()
	root := new([32]byte)
	defer clear(root[:])
	if err := linkseam.ConsumeRecordRoot(session, root); err != nil {
		t.Fatal(err)
	}
	return complemented(root)
}

// expansionFormsFromComplement returns complemented searches for a root, the
// zero-salt HKDF-SHA384 PRK extracted from it, and the PRK's HMAC pad blocks
// and midstates.
func expansionFormsFromComplement(value []byte) [][]byte {
	var key [32]byte
	for i := range key {
		key[i] = ^value[i]
	}
	defer clear(key[:])
	return complementedRootExpansionForms(&key)
}

// consumedRekeyInput takes the rekey-input export of session through the
// seam the steps of a rekey take it by, and returns it complemented, with
// the memory the seam wrote it into cleared.
func consumedRekeyInput(t *testing.T, session *ake.Session) []byte {
	t.Helper()
	input := new([32]byte)
	defer clear(input[:])
	if err := linkseam.ConsumeRekeyInput(session, input); err != nil {
		t.Fatal(err)
	}
	return complemented(input)
}

// consumedLinkMaterial takes a Link's material from session through the
// seam StartChannel and AcceptHandshake take it by, and returns the
// link-root export and the refusal key complemented, with the material
// cleared.
func consumedLinkMaterial(t *testing.T, session *ake.Session) (root, refusal []byte) {
	t.Helper()
	m := new(linkseam.Material)
	defer m.Zero()
	if err := linkseam.Consume(session, m); err != nil {
		t.Fatal(err)
	}
	return complemented(&m.Root), complemented(&m.Refusal)
}

// NewChannel clears the memory the record root is written into: once the
// Channel has been zeroed, the heap holds no copy of the root, its expansion
// state or the epoch-0 keys derived from it, the admission key among them.
func TestNewChannelLeavesNoRecordRootOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	aSession, bSession := testSessions(t)
	root := consumedRecordRoot(t, bSession)
	c, err := NewChannel(aSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	forms := expansionFormsFromComplement(root)
	derived := [][]byte{complemented(&c.sendChain), complemented(&c.recv.chain), complemented(&c.rekeySecret), complemented(&c.admitKey)}
	c.Zero()
	requireNoPadOnTheHeap(t, "the record root, its extracted PRK, the PRK's pad blocks and midstates, and the derived epoch-0 keys, after Zero", append(forms, derived...))
}

// A staging step clears the memory the rekey-input export is written into:
// once both Channels have been zeroed, the heap holds no copy of that export.
// AddRekeyCandidate stages through the same code.
func TestStageRekeyLeavesNoRekeyInputOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	fa, fb := testSessions(t)
	input := consumedRekeyInput(t, fb)
	if _, err := a.StageRekey(fa); err != nil {
		t.Fatal(err)
	}
	a.Zero()
	b.Zero()
	requireNoPadOnTheHeap(t, "the rekey input after StageRekey and Zero", [][]byte{input})
}

// StartChannel clears the material the seam writes into memory of its own,
// once the attempt has its copies: after the Link has been zeroed, the
// heap holds no copy of the attempt's link-root export or refusal key.
func TestStartChannelLeavesNoLinkRootOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	p := newRefusalPair(t)
	now := linkStart
	p.tick(p.a, now)
	session, _ := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(now, session, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	var root, refusal []byte
	withLock(p.a, func() {
		root = complemented(&p.a.attempt.base.key)
		refusal = complemented(p.a.attempt.refusalKey)
	})
	p.a.Zero()
	requireNoPadOnTheHeap(t, "the link-root export and refusal key after StartChannel and Zero", [][]byte{root, refusal})
}

// The responder's AcceptHandshake clears the material the seam writes into
// memory of its own once the channel root is derived: after the Link has
// been zeroed, the heap holds no copy of the handshake's link-root export or
// refusal key.
func TestAcceptHandshakeLeavesNoLinkRootOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	p := newRefusalPair(t)
	now := linkStart
	p.tick(p.b, now)
	session, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	root, refusal := consumedLinkMaterial(t, session)
	if out := p.offer(p.b, now, h); len(out.Send) != 1 {
		t.Fatalf("AcceptHandshake sent %d frames; want the answer", len(out.Send))
	}
	p.b.Zero()
	requireNoPadOnTheHeap(t, "the link-root export and refusal key after AcceptHandshake and Zero", [][]byte{root, refusal})
}

// A Link's salted channel-root expansion uses no heap-backed HMAC state, at
// the responder that derives it in AcceptHandshake and at the initiator that
// derives it when it receives the answer. Once both Links are zeroed, a dump
// holds no copy, pad block or midstate of the link-root export or of the
// salted root, and no copy of the keys derived from that root: the two
// epoch-0 chain keys, as the salted root gives them, and the chain keys,
// first rekey secret and admission key each end's channel holds.
func TestAcceptHandshakeLeavesNoExpansionStateOnTheHeap(t *testing.T) {
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	p := newRefusalPair(t)
	now := linkStart
	p.tick(p.b, now)
	initiatorSession, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(now, initiatorSession, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.b.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
		t.Fatal(err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := p.b.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
	if err != nil || len(out.Send) != 1 {
		t.Fatalf("AcceptHandshake: %v, %d frames", err, len(out.Send))
	}

	var linkRoot [32]byte
	withLock(p.a, func() { linkRoot = p.a.attempt.base.key })
	forms := complementedRootExpansionForms(&linkRoot)
	salt := out.Send[0][ChannelTagSize+1 : ChannelTagSize+1+linkSaltSize]
	info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
	if err != nil {
		t.Fatal(err)
	}
	var saltedRoot [32]byte
	hkdfSHA384(&linkRoot, info, &saltedRoot)
	forms = append(forms, complementedRootExpansionForms(&saltedRoot)...)
	// The responder's epoch-0 chains as the salted root gives them. The
	// answer has stepped the sending chain once, so its SendChain_0 is
	// searched as derived here; the receiving chain is still RecvChain_0.
	// The initiator's two epoch-0 chains are the same two keys.
	var send0, recv0 [32]byte
	if err := deriveChains(&saltedRoot, ake.RoleResponder, initialEpoch, &send0, &recv0); err != nil {
		t.Fatal(err)
	}
	withLock(p.b, func() {
		ch := p.b.candidates[len(p.b.candidates)-1].drv.ch
		if ch.recv.chain != recv0 {
			t.Error("the salted root recomputed from the Link root and the salt does not give the responder's receiving chain")
		}
		forms = append(forms, complemented(&ch.sendChain), complemented(&ch.recv.chain), complemented(&ch.rekeySecret), complemented(&ch.admitKey))
	})
	forms = append(forms, complemented(&send0), complemented(&recv0))
	clear(send0[:])
	clear(recv0[:])

	received, err := p.a.Receive(now, out.Send[0])
	if err != nil || received.Dropped != nil || len(received.Send) != 1 {
		t.Fatalf("Receive answer: %v, dropped %v, %d frames", err, received.Dropped, len(received.Send))
	}
	withLock(p.a, func() {
		ch := p.a.attempt.ch.drv.ch
		forms = append(forms, complemented(&ch.sendChain), complemented(&ch.recv.chain), complemented(&ch.rekeySecret), complemented(&ch.admitKey))
	})
	clear(linkRoot[:])
	clear(saltedRoot[:])
	p.a.Zero()
	p.b.Zero()
	requireNoPadOnTheHeap(t, "the Link root and the salted root, their extracted PRKs, the PRKs' pad blocks and midstates, and the keys derived from the salted root at both ends, after Zero", forms)
}
