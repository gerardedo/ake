// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// A lookup in the example backend serves a sender that nothing has
// authenticated, and it does the same steps for every id: it reads one
// entry and copies one record, for the first prekey of the epoch, the last,
// one in the middle, one that is not stored, one of an epoch that is not
// stored, one of an epoch that is staged and not published, and one that
// was consumed. The test measures no time. It holds
// the steps in three ways:
//
//   - the backend's counts of the entries read and of the records copied
//     rise by one each in every lookup, whatever the id. A lookup that
//     answered an absent id before it copied a record would copy none for
//     it, and the copy it spared would tell the sender of a forged message
//     that the id is not stored;
//   - the record copied for an absent id is the placeholder's, whose
//     signature has the length of a stored one;
//   - the entry is found by the index and never by the ids the entries
//     hold. The count of entries read is the backend's own account, and a
//     search written beside it would not show there, so the test exchanges
//     the ids two stored entries hold and gives a third an id that nothing
//     indexes: the lookup of an indexed id returns the entry at the place
//     the index names, and the lookup of the id nothing indexes finds no
//     entry. A lookup that went through the entries until one held its id
//     would return the other entry for the first and an entry for the
//     second; it would read one entry for the first prekey, sixty-four for
//     the last and for an absent id, and its time would tell which ids are
//     stored and where.
//
// A stored id returns the record that was published, with a signature of
// its own; every other returns errNoOneTimePreKey and no record.
func TestExampleBackendLooksUpAStoredAndAnAbsentPreKeyInTheSameSteps(t *testing.T) {
	const count = 64
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	rotation, err := manager.PrepareRotation(ake.SignParams{
		Context: "example-lookup-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second),
	}, count)
	if err != nil {
		t.Fatal(err)
	}
	public := rotation.Public()
	if err := rotation.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	absent, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	otherEpoch, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	// counts returns how many entries the backend has read and how many
	// records it has copied for a caller.
	counts := func() (reads, copies int) {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		return backend.reads, backend.copies
	}
	reads := func() int {
		read, _ := counts()
		return read
	}
	if stored, placeholder := len(public.OneTimePreKeys[0].Signature), len(absentOneTimePreKey.Record.Signature); stored == 0 || placeholder != stored {
		t.Errorf("the placeholder's signature has %d bytes and a stored record's %d: the copy made for an absent id is not the size of one made for a stored id", placeholder, stored)
	}
	lookup := func(what string, epoch ake.SignedPreKeyID, id ake.OneTimePreKeyID, want *ake.OneTimePreKey) {
		t.Helper()
		readBefore, copiedBefore := counts()
		record, err := backend.lookupOneTimePreKey(epoch, id)
		readAfter, copiedAfter := counts()
		if read, copied := readAfter-readBefore, copiedAfter-copiedBefore; read != 1 || copied != 1 {
			t.Errorf("the lookup of %s read %d entries and copied %d records, want 1 and 1 whatever the id", what, read, copied)
		}
		if want == nil {
			if !errors.Is(err, errNoOneTimePreKey) || record.ID != (ake.OneTimePreKeyID{}) || record.Signature != nil {
				t.Errorf("the lookup of %s returned record %s and %v, want no record and errNoOneTimePreKey", what, record.ID, err)
			}
			return
		}
		if err != nil || record.Digest() != want.Digest() || !bytes.Equal(record.Signature, want.Signature) {
			t.Fatalf("the lookup of %s returned record %s and %v, want the record that was published", what, record.ID, err)
		}
		// The returned signature is the caller's: writing to it leaves the
		// stored record as it was.
		record.Signature[0] ^= 0xff
		if again, err := backend.lookupOneTimePreKey(epoch, id); err != nil || !bytes.Equal(again.Signature, want.Signature) {
			t.Errorf("the lookup of %s returned a signature that shares memory with the stored record (%v)", what, err)
		}
	}
	keys := public.OneTimePreKeys
	lookup("the first prekey of the epoch", public.ID, keys[0].ID, &keys[0])
	lookup("a prekey in the middle of the epoch", public.ID, keys[count/2].ID, &keys[count/2])
	lookup("the last prekey of the epoch", public.ID, keys[count-1].ID, &keys[count-1])
	lookup("an id that is not stored", public.ID, absent, nil)
	lookup("a stored id under an epoch that is not stored", otherEpoch, keys[0].ID, nil)

	// A prekey of an epoch that is staged and not published is stored and
	// not served; its lookup does the same steps.
	unpublished, err := manager.PrepareRotation(ake.SignParams{
		Context: "example-lookup-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second).Add(time.Second),
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := unpublished.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	lookup("a prekey of an epoch that is staged and not published", unpublished.Public().ID, unpublished.Public().OneTimePreKeys[0].ID, nil)
	if err := unpublished.Abort(ctx); err != nil {
		t.Fatal(err)
	}

	// A prekey consumed from the middle moves the later entries down, and
	// each is still found in one read; the consumed one is absent.
	pair, err := backend.takeOneTimePreKey(identity, public.ID, keys[1].ID, keys[1].Digest())
	if err != nil {
		t.Fatal(err)
	}
	pair.Zero()
	lookup("a prekey that was consumed", public.ID, keys[1].ID, nil)
	lookup("the first prekey after a consumption", public.ID, keys[0].ID, &keys[0])
	lookup("the prekey after the consumed one", public.ID, keys[2].ID, &keys[2])
	lookup("the last prekey after a consumption", public.ID, keys[count-1].ID, &keys[count-1])

	// One added by a replenishment is found the same way.
	more, err := manager.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	added := more.Public()
	if err := more.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	lookup("a prekey added by a replenishment", public.ID, added[1].ID, &added[1])
	lookup("the last staged prekey after a replenishment", public.ID, keys[count-1].ID, &keys[count-1])

	// And a restore, which a store runs inside TakeAndTombstone, reads one
	// entry as well.
	before := reads()
	restored, err := backend.restoreOneTimePreKey(identity, public.ID, keys[count-1].ID)
	if err != nil {
		t.Fatal(err)
	}
	restored.Zero()
	if read := reads() - before; read != 1 {
		t.Errorf("restoring the last prekey read %d entries, want 1", read)
	}

	// The index decides which entry a lookup reads, not the ids the entries
	// hold. Two stored entries exchange the ids they hold, and a third is
	// given an id that nothing indexes; the index is left as it was.
	const first, second, renamed = 3, 5, 7
	unindexed, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000002")
	if err != nil {
		t.Fatal(err)
	}
	// held returns the id field of the entry that the index names for the
	// staged prekey at place i of the published list.
	held := func(i int) *ake.OneTimePreKeyID {
		place, indexed := backend.index[public.ID][keys[i].ID]
		if !indexed {
			t.Fatalf("the index holds no place for staged prekey %d", i)
		}
		return &backend.staged[public.ID].OneTimePreKeys[place].Record.ID
	}
	backend.mu.Lock()
	*held(first), *held(second) = *held(second), *held(first)
	*held(renamed) = unindexed
	backend.mu.Unlock()
	for _, tc := range []struct{ asked, holds int }{{first, second}, {second, first}} {
		record, err := backend.lookupOneTimePreKey(public.ID, keys[tc.asked].ID)
		if err != nil || record.X25519 != keys[tc.asked].X25519 || record.ID != keys[tc.holds].ID {
			t.Errorf("with the ids of two entries exchanged, the lookup of prekey %d returned the entry of key %x holding id %s and %v, want the entry the index names, of key %x, which holds id %s: the lookup went by the ids in the entries",
				tc.asked, record.X25519[:4], record.ID, err, keys[tc.asked].X25519[:4], keys[tc.holds].ID)
		}
	}
	if record, err := backend.lookupOneTimePreKey(public.ID, unindexed); !errors.Is(err, errNoOneTimePreKey) || record.ID != (ake.OneTimePreKeyID{}) {
		t.Errorf("the lookup of an id that an entry holds and nothing indexes returned record %s and %v, want no record and errNoOneTimePreKey: the lookup went by the ids in the entries", record.ID, err)
	}
	if record, err := backend.lookupOneTimePreKey(public.ID, keys[renamed].ID); err != nil || record.X25519 != keys[renamed].X25519 {
		t.Errorf("the lookup of an indexed id whose entry holds another id returned %v, want the entry the index names", err)
	}
	backend.mu.Lock()
	*held(first), *held(second) = *held(second), *held(first)
	*held(renamed) = keys[renamed].ID
	backend.mu.Unlock()
	lookup("a prekey whose entry holds its own id again", public.ID, keys[first].ID, &keys[first])
}

// The example backend records the Timestamp of each bundle it publishes as
// the floor a restart hands to RestoreManager, as the Backend contract
// requires of every Publish that commits. The floor is the newest of them:
// it is zero before the first Publish, rises with a later epoch, and is
// kept when the grace epoch is retired and when the backend is closed, with
// the context and party of the epochs recorded beside it.
func TestExampleBackendRecordsTheTimestampFloorAtPublish(t *testing.T) {
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := new(memoryBackend)
	manager, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	if floor := backend.timestampFloor(); !floor.IsZero() {
		t.Fatalf("a backend that published nothing has the floor %v, want the zero time", floor)
	}
	params := ake.SignParams{
		Context: "example-floor-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second).Add(-time.Minute),
	}
	publish := func() prekey.PublicEpoch {
		t.Helper()
		rotation, err := manager.PrepareRotation(params, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := rotation.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		if floor := backend.timestampFloor(); floor.Equal(params.Timestamp) {
			t.Fatalf("staging an epoch moved the floor to its timestamp %v: the floor is recorded at Publish", floor)
		}
		if err := rotation.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		return rotation.Public()
	}
	first := publish()
	if floor := backend.timestampFloor(); !floor.Equal(first.Bundle.Timestamp) || !floor.Equal(params.Timestamp) {
		t.Fatalf("after the first Publish the floor is %v, want the bundle's timestamp %v", floor, first.Bundle.Timestamp)
	}
	params.Timestamp = params.Timestamp.Add(30 * time.Second)
	second := publish()
	if floor := backend.timestampFloor(); !floor.Equal(second.Bundle.Timestamp) || !floor.After(first.Bundle.Timestamp) {
		t.Fatalf("after a later epoch the floor is %v, want its timestamp %v", floor, second.Bundle.Timestamp)
	}
	// A bundle with an earlier timestamp, published again by a retry that
	// arrives late, does not lower it.
	if err := backend.Publish(ctx, first); err != nil {
		t.Fatal(err)
	}
	if floor := backend.timestampFloor(); !floor.Equal(second.Bundle.Timestamp) {
		t.Fatalf("publishing the earlier bundle again moved the floor to %v, want %v kept", floor, second.Bundle.Timestamp)
	}
	if err := manager.RetirePrevious(ctx); err != nil {
		t.Fatal(err)
	}
	backend.Close()
	if floor := backend.timestampFloor(); !floor.Equal(second.Bundle.Timestamp) {
		t.Fatalf("after Retire and Close the floor is %v, want %v kept", floor, second.Bundle.Timestamp)
	}
	// The floor is what RestoreManager takes, with the context and party
	// recorded beside it: with them, a manager made after a restart refuses
	// an epoch that is not newer, and one for another party.
	state := backend.restoreFloor()
	if !state.TimestampFloor.Equal(second.Bundle.Timestamp) || state.Context != params.Context || state.PartyID != params.PartyID {
		t.Fatalf("the backend keeps the floor %v, context %q and party %q beside its tombstones, want %v, %q and %q",
			state.TimestampFloor, state.Context, state.PartyID, second.Bundle.Timestamp, params.Context, params.PartyID)
	}
	restarted, err := prekey.RestoreManager(identity, new(memoryBackend), state)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if _, err := restarted.PrepareRotation(params, 1); err == nil {
		t.Fatal("a manager restored with the backend's floor prepared an epoch at the floor's own timestamp")
	}
	other := params
	other.PartyID, other.Timestamp = "carol", params.Timestamp.Add(time.Second)
	if _, err := restarted.PrepareRotation(other, 1); !errors.Is(err, prekey.ErrEpochRollback) {
		t.Fatalf("a manager restored with the backend's floor, context and party prepared an epoch for another party: %v", err)
	}
}

// Stage repeated for one id is an exact retry and leaves the durable copy in
// place. In particular, a delayed retry cannot replace an epoch whose
// inventory may have been replenished since the original Stage.
func TestExampleBackendTreatsRepeatedStageAsRetry(t *testing.T) {
	epochID, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000002")
	if err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0xa5}, 64)
	epoch := func() *prekey.PrivateEpoch {
		p := &prekey.PrivateEpoch{
			ID:                    epochID,
			SignedPreKeySignature: bytes.Repeat([]byte{0x5a}, ake.SignatureSize),
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{{
				Record:    ake.OneTimePreKey{ID: keyID, SignedPreKeyID: epochID, Signature: bytes.Repeat([]byte{0x3c}, ake.SignatureSize)},
				MLKEMSeed: bytes.Clone(secret),
			}},
		}
		copy(p.SignedPreKeyPrivate[:], secret)
		copy(p.OneTimePreKeys[0].X25519Private[:], secret)
		return p
	}
	backend := new(memoryBackend)
	defer backend.Close()
	if err := backend.Stage(context.Background(), epoch()); err != nil {
		t.Fatal(err)
	}
	first := backend.staged[epochID]
	seed := first.OneTimePreKeys[0].MLKEMSeed
	if !bytes.Equal(first.SignedPreKeyPrivate[:], secret[:32]) || !bytes.Equal(seed, secret) {
		t.Fatal("the first Stage did not store the private keys it was given")
	}
	if err := backend.Stage(context.Background(), epoch()); err != nil {
		t.Fatal(err)
	}
	second := backend.staged[epochID]
	if second != first {
		t.Fatal("the repeated Stage replaced the durable candidate instead of treating it as an exact retry")
	}
	if !bytes.Equal(second.SignedPreKeyPrivate[:], secret[:32]) || !bytes.Equal(second.OneTimePreKeys[0].X25519Private[:], secret[:32]) || !bytes.Equal(seed, secret) {
		t.Errorf("the repeated Stage changed the durable candidate: signed prekey %x, one-time prekey %x, ML-KEM seed %x",
			second.SignedPreKeyPrivate[:4], second.OneTimePreKeys[0].X25519Private[:4], seed[:4])
	}
	// The store serves the epoch's prekeys once it is published.
	if record, err := backend.lookupOneTimePreKey(epochID, keyID); !errors.Is(err, errNoOneTimePreKey) || record.ID != (ake.OneTimePreKeyID{}) {
		t.Errorf("before the epoch is published the lookup of the prekey returned %s and %v, want no record and errNoOneTimePreKey", record.ID, err)
	}
	if err := backend.Publish(context.Background(), prekey.PublicEpoch{ID: epochID}); err != nil {
		t.Fatal(err)
	}
	if record, err := backend.lookupOneTimePreKey(epochID, keyID); err != nil || record.ID != keyID {
		t.Errorf("after the repeated Stage the lookup of the prekey returned %s and %v, want the record", record.ID, err)
	}
}

// The store of the example backend serves the one-time prekeys of the
// published epoch and of the grace epoch, and not those of an epoch that is
// staged and not published, as the Backend contract requires: a lookup and
// a take of a prekey of the staged epoch find no prekey and consume
// nothing, the same prekey is served once its epoch is published, the
// prekeys of the epoch before it are served until Retire names it, and an
// Abort that discards the staged epoch leaves the published one served.
func TestExampleStoreServesOnlyThePublishedAndTheGraceEpoch(t *testing.T) {
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	params := ake.SignParams{
		Context: "example-served-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second).Add(-time.Minute),
	}
	staged := func() (*prekey.Rotation, prekey.PublicEpoch) {
		t.Helper()
		rotation, err := manager.PrepareRotation(params, 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := rotation.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		params.Timestamp = params.Timestamp.Add(time.Second)
		return rotation, rotation.Public()
	}
	served := func(what string, public prekey.PublicEpoch, want bool) {
		t.Helper()
		record, err := backend.lookupOneTimePreKey(public.ID, public.OneTimePreKeys[0].ID)
		if got := err == nil; got != want || (want && record.ID != public.OneTimePreKeys[0].ID) {
			t.Errorf("the lookup of a prekey of %s returned %s and %v; served: %v, want %v", what, record.ID, err, got, want)
		}
		if !want && !errors.Is(err, errNoOneTimePreKey) {
			t.Errorf("the lookup of a prekey of %s = %v, want errNoOneTimePreKey", what, err)
		}
	}

	first, firstPublic := staged()
	served("an epoch that is staged and not published", firstPublic, false)
	if pair, err := backend.takeOneTimePreKey(identity, firstPublic.ID, firstPublic.OneTimePreKeys[1].ID, firstPublic.OneTimePreKeys[1].Digest()); !errors.Is(err, errNoOneTimePreKey) || pair != nil {
		t.Fatalf("the take of a prekey of an epoch that is staged and not published = a pair %v, %v; want none and errNoOneTimePreKey", pair != nil, err)
	}
	if err := first.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	served("the published epoch", firstPublic, true)
	pair, err := backend.takeOneTimePreKey(identity, firstPublic.ID, firstPublic.OneTimePreKeys[1].ID, firstPublic.OneTimePreKeys[1].Digest())
	if err != nil {
		t.Fatalf("the take of a prekey of the published epoch, which a take before its publication left unconsumed: %v", err)
	}
	pair.Zero()

	second, secondPublic := staged()
	served("an epoch that is staged and not published beside a published one", secondPublic, false)
	served("the published epoch while another is staged", firstPublic, true)
	if err := second.Abort(ctx); err != nil {
		t.Fatal(err)
	}
	served("the published epoch after a staged one was discarded", firstPublic, true)

	third, thirdPublic := staged()
	if err := third.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	served("the newly published epoch", thirdPublic, true)
	served("the grace epoch", firstPublic, true)
	if err := manager.RetirePrevious(ctx); err != nil {
		t.Fatal(err)
	}
	served("the retired epoch", firstPublic, false)
	served("the published epoch after the grace epoch was retired", thirdPublic, true)
}
