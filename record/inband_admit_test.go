// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/labels"
)

// wantAdmitKey returns the admission key of epoch as deriveAdmitKey derives
// it from root.
func wantAdmitKey(t *testing.T, root *[32]byte, binding ake.SessionBinding, epoch uint32) [32]byte {
	t.Helper()
	var key [32]byte
	if err := deriveAdmitKey(root, binding, epoch, &key); err != nil {
		t.Fatal(err)
	}
	if key == ([32]byte{}) {
		t.Fatal("deriveAdmitKey gave the zero key")
	}
	return key
}

// Both ends of a Channel pair, and of a Link's channel, hold the admission
// key of epoch 0, derived from that epoch's root; a full-handshake rekey
// gives both the key of epoch 1, derived from the new epoch's root, which
// each end holds staged beside its pending transition until its first
// direction enters epoch 1, and a second rekey the key of epoch 2. Of two
// candidates, the one the confirmation names gives the key both ends take.
func TestAdmitKeyMatchesAcrossEnds(t *testing.T) {
	t.Run("Channel at epoch 0", func(t *testing.T) {
		initiator, responder := testSessions(t)
		root, err := initiator.ConsumeExport(labels.RecordRootExport)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(root[:])
		c, err := NewChannel(responder, ChannelOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Zero()
		if c.admitKey != wantAdmitKey(t, &root, c.binding, initialEpoch) {
			t.Fatal("NewChannel holds an admission key other than epoch 0's")
		}

		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		if a.admitKey == ([32]byte{}) || a.admitKey != b.admitKey {
			t.Fatal("the two ends of a Channel pair hold different admission keys")
		}
	})

	t.Run("Link at epoch 0", func(t *testing.T) {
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
		var base [32]byte
		withLock(p.a, func() { base = p.a.attempt.base.key })
		defer clear(base[:])
		salt := out.Send[0][ChannelTagSize+1 : ChannelTagSize+1+linkSaltSize]
		info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
		if err != nil {
			t.Fatal(err)
		}
		var saltedRoot [32]byte
		defer clear(saltedRoot[:])
		hkdfSHA384(&base, info, &saltedRoot)

		var responderKey, initiatorKey [32]byte
		var binding ake.SessionBinding
		withLock(p.b, func() {
			ch := p.b.candidates[len(p.b.candidates)-1].drv.ch
			responderKey, binding = ch.admitKey, ch.binding
		})
		if received, err := p.a.Receive(now, out.Send[0]); err != nil || received.Dropped != nil {
			t.Fatalf("Receive answer: %v, dropped %v", err, received.Dropped)
		}
		withLock(p.a, func() { initiatorKey = p.a.attempt.ch.drv.ch.admitKey })
		want := wantAdmitKey(t, &saltedRoot, binding, initialEpoch)
		if responderKey != want || initiatorKey != want {
			t.Fatal("a Link's channel holds an admission key other than that of its salted root's epoch 0")
		}
	})

	t.Run("Channel after a rekey", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		epoch0 := a.admitKey
		freshA, freshB := testSessions(t)
		confirmation, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		root := b.candidates[0].root
		want := wantAdmitKey(t, &root, b.binding, 1)
		clear(root[:])
		if want == epoch0 {
			t.Fatal("epoch 1's admission key equals epoch 0's")
		}
		if b.candidates[0].admitKey != want || a.pendingAdmitKey != want {
			t.Fatal("the candidate and the staged transition do not hold epoch 1's admission key")
		}
		if a.admitKey != epoch0 || b.admitKey != epoch0 {
			t.Fatal("staging changed the admission key of the current epoch")
		}
		verifyRekeyPair(t, a, b, confirmation)
		if b.pendingAdmitKey != want || b.admitKey != epoch0 {
			t.Fatal("the committed responder does not hold epoch 1's key staged beside epoch 0's")
		}
		if epoch := activateRekeyPair(t, a, b); epoch != 1 {
			t.Fatalf("the rekey reached epoch %d", epoch)
		}
		exchangeCurrentEpochRecords(t, a, b)
		for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
			if c.admitKey != want || c.pendingAdmitKey != ([32]byte{}) {
				t.Errorf("%s after the rekey: does not hold epoch 1's admission key alone", name)
			}
		}

		// A second rekey derives epoch 2's key from epoch 2's root.
		secondA, secondB := testSessions(t)
		confirmation, err = a.StageRekey(secondA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(secondB); err != nil {
			t.Fatal(err)
		}
		root2 := b.candidates[0].root
		want2 := wantAdmitKey(t, &root2, b.binding, 2)
		clear(root2[:])
		if want2 == want || want2 == epoch0 {
			t.Fatal("epoch 2's admission key equals an earlier epoch's")
		}
		verifyRekeyPair(t, a, b, confirmation)
		if epoch := activateRekeyPair(t, a, b); epoch != 2 {
			t.Fatalf("the second rekey reached epoch %d", epoch)
		}
		exchangeCurrentEpochRecords(t, a, b)
		for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
			if c.admitKey != want2 || c.pendingAdmitKey != ([32]byte{}) {
				t.Errorf("%s after the second rekey: does not hold epoch 2's admission key alone", name)
			}
		}
	})

	t.Run("Channel with two candidates", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		// The responder stages the handshake of an attempt the initiator
		// withdraws, then that of the initiator's next attempt; the next
		// attempt's confirmation names the second candidate.
		firstA, firstB := testSessions(t)
		if _, err := a.StageRekey(firstA); err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(firstB); err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		nextA, nextB := testSessions(t)
		confirmation, err := a.StageRekey(nextA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(nextB); err != nil {
			t.Fatal(err)
		}
		if len(b.candidates) != 2 {
			t.Fatalf("the responder holds %d candidates, want 2", len(b.candidates))
		}
		first, second := b.candidates[0], b.candidates[1]
		root := second.root
		want := wantAdmitKey(t, &root, b.binding, 1)
		clear(root[:])
		withdrawn := first.admitKey
		if second.admitKey != want || withdrawn == ([32]byte{}) || withdrawn == want {
			t.Fatal("the two candidates do not hold distinct admission keys of their own roots")
		}
		if a.pendingAdmitKey != want {
			t.Fatal("the initiator's staged admission key is not that of its current attempt")
		}
		verifyRekeyPair(t, a, b, confirmation)
		if b.pendingAdmitKey != want {
			t.Fatal("the responder committed to an admission key other than the named candidate's")
		}
		if *second != (rekeyCandidate{}) || len(b.candidates) != 1 || b.candidates[0] != first {
			t.Fatal("committing did not erase the named candidate alone")
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		if *first != (rekeyCandidate{}) || len(b.candidates) != 0 {
			t.Fatal("the withdrawn attempt's candidate outlived the transition")
		}
		if a.admitKey != want || b.admitKey != want {
			t.Fatal("the pair does not hold the named candidate's admission key")
		}
	})

	t.Run("Link after a rekey", func(t *testing.T) {
		n := upLinkSim(t)
		before := n.a.l.current.drv.ch.admitKey
		if before == ([32]byte{}) || before != n.b.l.current.drv.ch.admitKey {
			t.Fatal("the two ends of a Link hold different admission keys")
		}
		if err := n.rekey(); err != nil {
			t.Fatal(err)
		}
		n.run(3 * linkResend)
		for _, e := range []*simEnd{n.a, n.b} {
			if s := e.l.Status(); s.Epoch != 1 || s.ReceiveEpoch != 1 || s.Rekeying {
				t.Fatalf("%s after the rekey: %+v", e.name, s)
			}
		}
		after := n.a.l.current.drv.ch.admitKey
		if after == ([32]byte{}) || after == before || after != n.b.l.current.drv.ch.admitKey {
			t.Fatal("after a rekey the two ends of a Link do not hold one new admission key")
		}
	})
}

// The admission key lives and dies with its epoch: Zero erases the current
// and the staged key, and every candidate's; an aborted transition erases
// the staged key and leaves the current one; and the first local direction
// to enter a new epoch erases the old epoch's key as it takes the new one.
func TestAdmitKeyErasedWithEpoch(t *testing.T) {
	t.Run("Zero", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		if _, err := a.StageRekey(freshA); err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		candidate := b.candidates[0]
		if a.admitKey == ([32]byte{}) || a.pendingAdmitKey == ([32]byte{}) || candidate.admitKey == ([32]byte{}) {
			t.Fatal("nothing to erase: an admission key is zero before Zero")
		}
		a.Zero()
		b.Zero()
		if a.admitKey != ([32]byte{}) || b.admitKey != ([32]byte{}) {
			t.Error("Zero left the admission key")
		}
		if a.pendingAdmitKey != ([32]byte{}) {
			t.Error("Zero left the staged admission key")
		}
		if *candidate != (rekeyCandidate{}) {
			t.Error("Zero left the candidate's keys")
		}
	})

	t.Run("aborted transition", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		current := a.admitKey
		freshA, freshB := testSessions(t)
		if _, err := a.StageRekey(freshA); err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		candidate := b.candidates[0]
		if a.pendingAdmitKey == ([32]byte{}) {
			t.Fatal("the staged transition holds no admission key")
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		if a.pendingAdmitKey != ([32]byte{}) {
			t.Error("the initiator's abort left the staged admission key")
		}
		if a.admitKey != current {
			t.Error("the initiator's abort changed the current admission key")
		}
		if err := b.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		if *candidate != (rekeyCandidate{}) {
			t.Error("the responder's abort left the candidate's keys")
		}
		if b.admitKey != current {
			t.Error("the responder's abort changed the current admission key")
		}
	})

	t.Run("old epoch", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		old := a.admitKey
		freshA, freshB := testSessions(t)
		stageRekeyPair(t, a, b, freshA, freshB)
		staged := a.pendingAdmitKey
		if staged == ([32]byte{}) || staged == old || b.pendingAdmitKey != staged {
			t.Fatal("the two ends do not hold one new admission key staged")
		}
		// The initiator's sending direction enters epoch 1 first.
		if _, err := a.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		if a.admitKey != staged || a.pendingAdmitKey != ([32]byte{}) {
			t.Error("the initiator's ActivateRekey did not replace epoch 0's admission key with epoch 1's")
		}
		// The responder's receiving direction enters epoch 1 first.
		first, err := a.Seal([]byte("first record of epoch 1"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if b.admitKey != old {
			t.Fatal("the responder left epoch 0's admission key before entering epoch 1")
		}
		if _, err := b.Open(first, nil); err != nil {
			t.Fatal(err)
		}
		if b.admitKey != staged || b.pendingAdmitKey != ([32]byte{}) {
			t.Error("the responder's promotion did not replace epoch 0's admission key with epoch 1's")
		}
	})
}

// An epoch's admission key is none of that epoch's other keys: not either
// chain and not the rekey secret, at epoch 0, staged for epoch 1 on the
// initiator, and in the responder's candidate.
func TestAdmitKeyDistinctFromChains(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
		if c.admitKey == ([32]byte{}) {
			t.Fatalf("%s holds no admission key", name)
		}
		if c.admitKey == c.sendChain || c.admitKey == c.recv.chain || c.admitKey == c.rekeySecret {
			t.Errorf("%s: epoch 0's admission key equals a chain or the rekey secret", name)
		}
	}
	freshA, freshB := testSessions(t)
	if _, err := a.StageRekey(freshA); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	if a.pendingAdmitKey == ([32]byte{}) || b.candidates[0].admitKey == ([32]byte{}) {
		t.Fatal("the staged transition or the candidate holds no admission key")
	}
	if k := a.pendingAdmitKey; k == a.pendingSend || k == a.pendingRecv.chain || k == a.pendingRekeySecret {
		t.Error("the initiator's staged admission key equals a staged chain or the staged rekey secret")
	}
	candidate := b.candidates[0]
	if k := candidate.admitKey; k == candidate.send || k == candidate.receive || k == candidate.rekeySecret || k == candidate.root {
		t.Error("the candidate's admission key equals its root, a chain or its rekey secret")
	}
}
