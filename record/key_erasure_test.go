// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// skippedPointers and aheadPointers return the allocations that currently
// hold out-of-order key material, so a test can look at them after the
// Channel has let go of them.
func skippedPointers(state *receiveState) map[uint64]*[32]byte {
	held := make(map[uint64]*[32]byte, len(state.skipped))
	for sequence, key := range state.skipped {
		held[sequence] = key
	}
	return held
}

func aheadPointers(state *receiveState) map[uint64]*derivedKey {
	held := make(map[uint64]*derivedKey, len(state.ahead))
	for sequence, key := range state.ahead {
		held[sequence] = key
	}
	return held
}

// Out-of-order key material is erased in place on every path that drops it:
// when a derived-ahead step is committed, when a skipped key is used, when
// the replay window moves past it, and when the Channel is zeroed. The maps
// that index it hold pointers only, so a map that grows leaves no key bytes
// behind.
func TestOutOfOrderKeysAreErasedInPlace(t *testing.T) {
	const window = 8
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{ReplayWindow: window, MaxSkip: window})
	sealed := sealMany(t, a, 6) // sequence numbers 0..5

	// A forged record at sequence 4 makes the receiver derive five steps
	// ahead of authentication and keep them.
	forged := append([]byte(nil), sealed[4]...)
	forged[len(forged)-1] ^= 1
	if _, err := b.Open(forged, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged record = %v, want ErrAuthentication", err)
	}
	ahead := aheadPointers(&b.recv)
	if len(ahead) != 5 {
		t.Fatalf("%d derived-ahead steps kept, want 5", len(ahead))
	}
	for sequence, key := range ahead {
		if *key == (derivedKey{}) {
			t.Fatalf("derived-ahead step %d holds no key material", sequence)
		}
	}

	// The genuine record commits them: every derived-ahead step is erased,
	// and the four below it become skipped keys in allocations of their own.
	if _, err := b.Open(sealed[4], nil); err != nil {
		t.Fatal(err)
	}
	for sequence, key := range ahead {
		if *key != (derivedKey{}) {
			t.Errorf("derived-ahead step %d was not erased when committed", sequence)
		}
	}
	skipped := skippedPointers(&b.recv)
	if len(skipped) != 4 || len(b.recv.ahead) != 0 {
		t.Fatalf("after the commit: %d skipped keys and %d derived-ahead steps, want 4 and 0", len(skipped), len(b.recv.ahead))
	}
	for sequence, key := range skipped {
		if *key == ([32]byte{}) {
			t.Fatalf("skipped key %d holds no key material", sequence)
		}
	}

	// Using a skipped key erases it.
	if _, err := b.Open(sealed[1], nil); err != nil {
		t.Fatal(err)
	}
	if *skipped[1] != ([32]byte{}) {
		t.Error("skipped key 1 was not erased when used")
	}
	if _, held := b.recv.skipped[1]; held {
		t.Error("skipped key 1 is still indexed after use")
	}

	// Moving the replay window past a skipped key erases it. Sequence 5 is
	// the next record. The window covers the highest sequence number and
	// window below it, so sequence window+3 then puts the floor at 3, above
	// sequence numbers 0 and 2.
	if _, err := b.Open(sealed[5], nil); err != nil {
		t.Fatal(err)
	}
	later := sealMany(t, a, window-2) // sequence numbers 6..window+3
	if _, err := b.Open(later[len(later)-1], nil); err != nil {
		t.Fatal(err)
	}
	if floor := b.recv.replaySeen.floor(); floor != 3 {
		t.Fatalf("replay floor is %d, want 3", floor)
	}
	for _, sequence := range []uint64{0, 2} {
		if *skipped[sequence] != ([32]byte{}) {
			t.Errorf("skipped key %d was not erased when the window moved past it", sequence)
		}
		if _, held := b.recv.skipped[sequence]; held {
			t.Errorf("skipped key %d is still indexed below the window", sequence)
		}
	}
	if *skipped[3] == ([32]byte{}) {
		t.Fatal("skipped key 3 was erased although it is still inside the window")
	}

	// Zero erases whatever is left, including steps derived ahead again.
	forged = append([]byte(nil), sealMany(t, a, 3)[2]...)
	forged[len(forged)-1] ^= 1
	if _, err := b.Open(forged, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("second forged record = %v, want ErrAuthentication", err)
	}
	remainingSkipped, remainingAhead := skippedPointers(&b.recv), aheadPointers(&b.recv)
	if len(remainingSkipped) == 0 || len(remainingAhead) == 0 {
		t.Fatalf("nothing left to erase: %d skipped keys, %d derived-ahead steps", len(remainingSkipped), len(remainingAhead))
	}
	b.Zero()
	for sequence, key := range remainingSkipped {
		if *key != ([32]byte{}) {
			t.Errorf("Zero left skipped key %d", sequence)
		}
	}
	for sequence, key := range remainingAhead {
		if *key != (derivedKey{}) {
			t.Errorf("Zero left derived-ahead step %d", sequence)
		}
	}
}

// Zero erases the Session binding the Channel kept for its rekeys, together
// with the secret the next rekey would be derived from and the chain keys
// of both directions.
func TestZeroErasesTheBindingAndTheRekeySecret(t *testing.T) {
	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	if a.binding == ([48]byte{}) || a.rekeySecret == ([32]byte{}) {
		t.Fatal("a new Channel holds no binding or no rekey secret")
	}
	if a.sendChain == ([32]byte{}) || a.recv.chain == ([32]byte{}) {
		t.Fatal("a new Channel holds no sending or no receiving chain")
	}
	a.Zero()
	if a.binding != ([48]byte{}) {
		t.Error("Zero left the Session binding")
	}
	if a.rekeySecret != ([32]byte{}) {
		t.Error("Zero left the rekey secret")
	}
	if a.sendChain != ([32]byte{}) {
		t.Error("Zero left the sending chain")
	}
	if a.recv.chain != ([32]byte{}) {
		t.Error("Zero left the receiving chain")
	}
}

// A purpose record that opens under its handshake's Session and is not a
// purpose record is refused as malformed, and the Session it opened under
// is zeroed: the peer holds that key and did not follow the framing, so
// nothing is kept of it. A purpose record that is one leaves the Session
// open and the caller's.
func TestAMalformedPurposeRecordZeroesItsSession(t *testing.T) {
	a, b := testSessions(t)
	t.Cleanup(a.Zero)
	t.Cleanup(b.Zero)
	malformed := linkPurposeRecord(HandshakePurpose(9), ChannelTag{}, LinkOptionsDigest{})
	if session, _, _, _, err := takeLinkPurpose(a, malformed); session != nil || !errors.Is(err, ErrMalformed) {
		t.Fatalf("a record that is not a purpose record: %v, %v; want no Session and ErrMalformed", session, err)
	}
	if _, err := a.Export("still-live"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the Session a malformed purpose record opened under: Export %v, want ake.ErrSessionClosed", err)
	}
	wellFormed := linkPurposeRecord(PurposeRekey, ChannelTag{8}, LinkOptionsDigest{9})
	session, purpose, tag, options, err := takeLinkPurpose(b, wellFormed)
	if err != nil || session != b || purpose != PurposeRekey || tag != (ChannelTag{8}) || options != (LinkOptionsDigest{9}) {
		t.Fatalf("a purpose record: %v, %v %v %v, %v", session == b, purpose, tag, options, err)
	}
	if _, err := b.Export("still-live"); err != nil {
		t.Fatalf("the Session of a purpose record: Export %v", err)
	}
}

// Entering a new epoch discards the old receiving state. Its out-of-order
// keys are erased in place, not only dropped with the maps that indexed them.
func TestPromotionErasesOldEpochOutOfOrderKeys(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	sealed := sealMany(t, a, 4)
	if _, err := b.Open(sealed[2], nil); err != nil { // skips 0 and 1
		t.Fatal(err)
	}
	forged := append([]byte(nil), sealMany(t, a, 3)[2]...) // sequence 6
	forged[len(forged)-1] ^= 1
	if _, err := b.Open(forged, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged record = %v, want ErrAuthentication", err)
	}
	oldSkipped, oldAhead := skippedPointers(&b.recv), aheadPointers(&b.recv)
	if len(oldSkipped) != 2 || len(oldAhead) == 0 {
		t.Fatalf("old epoch holds %d skipped keys and %d derived-ahead steps", len(oldSkipped), len(oldAhead))
	}

	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	// The gap in the old epoch would stop the confirmation record, so the
	// values are handed over directly here; the subject is promotion.
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(sealMany(t, a, 1)[0], nil); err != nil {
		t.Fatalf("first record of the new epoch: %v", err)
	}
	if receive, _ := b.ReceiveEpoch(); receive != 1 {
		t.Fatalf("responder receive epoch %d, want 1", receive)
	}
	for sequence, key := range oldSkipped {
		if *key != ([32]byte{}) {
			t.Errorf("promotion left old-epoch skipped key %d", sequence)
		}
	}
	for sequence, key := range oldAhead {
		if *key != (derivedKey{}) {
			t.Errorf("promotion left old-epoch derived-ahead step %d", sequence)
		}
	}
}
