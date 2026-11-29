// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
)

// The example store refuses a consumed one-time prekey for good. After a
// handshake consumed the key, a restore puts the same record and its private
// halves back among the keys while the tombstone stays: the store answers
// that the key is unavailable, to a lookup and to a take, and the recorded
// first message is refused instead of being accepted a second time.
func TestExampleStoreRefusesATombstonedKeyThatIsPresentAgain(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	params := ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: now}
	spk, err := bob.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	keys, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	key := keys[0]
	defer key.Zero()
	record := key.Public()
	spkPublic, _ := spk.Public()
	// What a backup of the store holds of the key before it is consumed.
	x25519Private, kemSeed, err := key.Private()
	if err != nil {
		t.Fatal(err)
	}
	restore := func() *ake.OneTimePreKeyPair {
		t.Helper()
		pair, err := bob.OneTimePreKeyFromPrivate(ake.OneTimePreKeyRestoreParams{
			SignParams: params, SignedPreKeyPublic: spkPublic, ID: record.ID,
			ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
			X25519Private: x25519Private, MLKEMSeed: kemSeed, Signature: record.Signature,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pair.Zero)
		return pair
	}

	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now.Add(time.Second), MaxAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiedOTK, err := record.Verify(verified)
	if err != nil {
		t.Fatal(err)
	}
	session, initial, err := ake.Initiate(alice, verified, verifiedOTK, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	accept := func(store *exampleStore) (*ake.PendingSession, error) {
		return ake.Accept(ctx, bob, spk, store, initial, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "example-session-v1",
		})
	}

	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{key.ID(): key},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	pending, err := accept(store)
	if err != nil {
		t.Fatalf("the first message is not accepted: %v", err)
	}
	pending.Zero()
	if _, consumed := store.dead[record.ID]; !consumed {
		t.Fatal("the store kept no tombstone for the consumed key")
	}

	// The restore: the record is among the keys again, and the tombstone is
	// still there.
	store.keys[record.ID] = restore()
	if _, err := store.Lookup(ctx, record.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("Lookup of a tombstoned key that is present again: %v, want ErrOneTimePreKeyUnavailable", err)
	}
	if pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest()); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
		t.Errorf("TakeAndTombstone of a tombstoned key that is present again: a pair %v, error %v; want none and ErrOneTimePreKeyUnavailable", pair != nil, err)
	}
	if pending, err := accept(store); !errors.Is(err, ake.ErrAuthentication) || pending != nil {
		t.Errorf("the recorded first message after the restore: accepted %v, error %v; want ErrAuthentication", pending != nil, err)
	}

	// The same record in a store that has no tombstone for it is taken: the
	// refusal above is the tombstone's doing.
	fresh := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{record.ID: restore()},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	pending, err = accept(fresh)
	if err != nil {
		t.Fatalf("the first message with a store that never consumed the key: %v", err)
	}
	pending.Zero()
}
