// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

func TestPartyBackendContract(t *testing.T) {
	t.Run("completed batch precedes epoch and key state", func(t *testing.T) {
		dir := NewDirectory()
		party, err := NewParty("receiver", dir)
		if err != nil {
			t.Fatal(err)
		}
		defer party.Close()
		if err := party.Publish(2); err != nil {
			t.Fatal(err)
		}
		epochID := party.prekeys.CurrentID()
		batch, err := party.prekeys.PrepareReplenishment(1)
		if err != nil {
			t.Fatal(err)
		}
		public := batch.Public()
		if err := batch.Commit(context.Background()); err != nil {
			t.Fatal(err)
		}
		record, err := party.backend.Lookup(context.Background(), public[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		pair, err := party.backend.TakeAndTombstone(context.Background(), record.ID, record.Digest())
		if err != nil {
			t.Fatal(err)
		}
		pair.Zero()
		party.backend.mu.Lock()
		var batchID prekey.BatchID
		for id, completedEpoch := range party.backend.completed {
			if completedEpoch == epochID {
				batchID = id
				break
			}
		}
		party.backend.mu.Unlock()
		if batchID == (prekey.BatchID{}) {
			t.Fatal("backend did not retain the completed replenishment id")
		}
		if err := party.RotateSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		retry := &prekey.PrivateReplenishment{
			EpochID: epochID,
			BatchID: batchID,
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{
				{Record: record},
			},
		}
		if err := party.backend.Replenish(context.Background(), retry); err != nil {
			t.Fatalf("completed batch retry during grace = %v", err)
		}
		if err := party.DropPreviousSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		if err := party.backend.Replenish(context.Background(), retry); !errors.Is(err, prekey.ErrNotReplenished) {
			t.Fatalf("completed batch retry after retirement = %v, want ErrNotReplenished", err)
		}
	})

	t.Run("stage rejects tombstoned id", func(t *testing.T) {
		identity, err := ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer identity.Zero()
		backend := newPartyBackend("receiver", NewDirectory(), identity)
		defer backend.destroy()
		private := makePrivateEpoch(t, identity, "receiver")
		defer clearTestPrivateEpoch(&private)
		keyID := private.OneTimePreKeys[0].Record.ID
		backend.tombstones[keyID] = struct{}{}
		if err := backend.Stage(context.Background(), &private); err == nil {
			t.Fatal("Stage accepted a tombstoned one-time-prekey id")
		}
		if backend.epochs[private.ID] != nil {
			t.Fatal("failed Stage retained the candidate epoch")
		}
	})

	t.Run("stage rejects active id", func(t *testing.T) {
		identity, err := ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer identity.Zero()
		backend := newPartyBackend("receiver", NewDirectory(), identity)
		defer backend.destroy()
		staged := makePrivateEpoch(t, identity, "receiver")
		defer clearTestPrivateEpoch(&staged)
		if err := backend.Stage(context.Background(), &staged); err != nil {
			t.Fatal(err)
		}
		active := backend.otks[staged.OneTimePreKeys[0].Record.ID]
		if active == nil {
			t.Fatal("the staged one-time prekey is not active")
		}
		// A second epoch arrives whose one-time prekey has an id that an
		// active key already holds.
		private := makePrivateEpoch(t, identity, "receiver")
		defer clearTestPrivateEpoch(&private)
		keyID := private.OneTimePreKeys[0].Record.ID
		backend.otks[keyID] = active
		defer delete(backend.otks, keyID)
		if err := backend.Stage(context.Background(), &private); err == nil {
			t.Fatal("Stage accepted a one-time-prekey id that is already active")
		}
		if backend.epochs[private.ID] != nil {
			t.Fatal("failed Stage retained the candidate epoch")
		}
		if backend.otks[keyID] != active {
			t.Fatal("failed Stage replaced the active key")
		}
		if _, _, err := active.Private(); err != nil {
			t.Fatalf("failed Stage scrubbed the active key: %v", err)
		}
	})

	t.Run("replenish rejects active id", func(t *testing.T) {
		party, err := NewParty("receiver", NewDirectory())
		if err != nil {
			t.Fatal(err)
		}
		defer party.Close()
		if err := party.Publish(1); err != nil {
			t.Fatal(err)
		}
		party.backend.mu.Lock()
		epoch := party.backend.epochs[party.backend.currentID]
		party.backend.mu.Unlock()
		keys, err := party.identity.NewOneTimePreKeys(epoch.spk, 1)
		if err != nil {
			t.Fatal(err)
		}
		private := privateOneTimePreKey(t, keys[0])
		keys[0].Zero()
		defer clearTestPrivateOneTimePreKey(&private)
		first := &prekey.PrivateReplenishment{
			EpochID:        party.prekeys.CurrentID(),
			BatchID:        prekey.BatchID{1},
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{private},
		}
		if err := party.backend.Replenish(context.Background(), first); err != nil {
			t.Fatal(err)
		}
		party.backend.mu.Lock()
		active := party.backend.otks[private.Record.ID]
		party.backend.mu.Unlock()
		if active == nil {
			t.Fatal("the replenished key is not active")
		}
		// The same key offered again as another batch is not a retry: its id
		// is active, and the batch is refused whole.
		second := &prekey.PrivateReplenishment{
			EpochID:        party.prekeys.CurrentID(),
			BatchID:        prekey.BatchID{2},
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{private},
		}
		if err := party.backend.Replenish(context.Background(), second); !errors.Is(err, prekey.ErrNotReplenished) {
			t.Fatalf("Replenish with an active id = %v, want ErrNotReplenished", err)
		}
		party.backend.mu.Lock()
		_, completed := party.backend.completed[second.BatchID]
		still := party.backend.otks[private.Record.ID]
		party.backend.mu.Unlock()
		if completed {
			t.Fatal("the refused batch was recorded as completed")
		}
		if still != active {
			t.Fatal("the refused batch replaced the active key")
		}
		if _, _, err := active.Private(); err != nil {
			t.Fatalf("the refused batch scrubbed the active key: %v", err)
		}
		// One batch holds an id twice: the second occurrence is refused too.
		more, err := party.identity.NewOneTimePreKeys(epoch.spk, 1)
		if err != nil {
			t.Fatal(err)
		}
		repeated := privateOneTimePreKey(t, more[0])
		more[0].Zero()
		defer clearTestPrivateOneTimePreKey(&repeated)
		twice := &prekey.PrivateReplenishment{
			EpochID:        party.prekeys.CurrentID(),
			BatchID:        prekey.BatchID{3},
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{repeated, repeated},
		}
		if err := party.backend.Replenish(context.Background(), twice); !errors.Is(err, prekey.ErrNotReplenished) {
			t.Fatalf("Replenish with one id twice = %v, want ErrNotReplenished", err)
		}
		if _, err := party.backend.Lookup(context.Background(), repeated.Record.ID); err == nil {
			t.Fatal("the refused batch made its key active")
		}
	})

	t.Run("replenish rejects tombstoned id", func(t *testing.T) {
		party, err := NewParty("receiver", NewDirectory())
		if err != nil {
			t.Fatal(err)
		}
		defer party.Close()
		if err := party.Publish(1); err != nil {
			t.Fatal(err)
		}
		party.backend.mu.Lock()
		epoch := party.backend.epochs[party.backend.currentID]
		party.backend.mu.Unlock()
		keys, err := party.identity.NewOneTimePreKeys(epoch.spk, 1)
		if err != nil {
			t.Fatal(err)
		}
		private := privateOneTimePreKey(t, keys[0])
		keys[0].Zero()
		defer clearTestPrivateOneTimePreKey(&private)
		party.backend.mu.Lock()
		party.backend.tombstones[private.Record.ID] = struct{}{}
		party.backend.mu.Unlock()
		batch := &prekey.PrivateReplenishment{
			EpochID:        party.prekeys.CurrentID(),
			BatchID:        prekey.BatchID{1},
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{private},
		}
		if err := party.backend.Replenish(context.Background(), batch); !errors.Is(err, prekey.ErrNotReplenished) {
			t.Fatalf("Replenish with tombstoned id = %v, want ErrNotReplenished", err)
		}
		if _, err := party.backend.Lookup(context.Background(), private.Record.ID); err == nil {
			t.Fatal("failed replenishment made the tombstoned key active")
		}
	})

	t.Run("take checks digest", func(t *testing.T) {
		party, err := NewParty("receiver", NewDirectory())
		if err != nil {
			t.Fatal(err)
		}
		defer party.Close()
		if err := party.Publish(1); err != nil {
			t.Fatal(err)
		}
		party.backend.mu.Lock()
		var id ake.OneTimePreKeyID
		for keyID := range party.backend.otks {
			id = keyID
			break
		}
		party.backend.mu.Unlock()
		record, err := party.backend.Lookup(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		wrong := record.Digest()
		wrong[0] ^= 0xff
		if _, err := party.backend.TakeAndTombstone(context.Background(), id, wrong); err == nil {
			t.Fatal("TakeAndTombstone accepted a mismatched digest")
		}
		if _, err := party.backend.Lookup(context.Background(), id); err != nil {
			t.Fatalf("digest mismatch consumed the key: %v", err)
		}
	})

	t.Run("unpublished epoch is unavailable", func(t *testing.T) {
		identity, err := ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer identity.Zero()
		backend := newPartyBackend("receiver", NewDirectory(), identity)
		defer backend.destroy()
		private := makePrivateEpoch(t, identity, "receiver")
		defer clearTestPrivateEpoch(&private)
		if err := backend.Stage(context.Background(), &private); err != nil {
			t.Fatal(err)
		}
		record := private.OneTimePreKeys[0].Record
		if _, err := backend.Lookup(context.Background(), record.ID); err == nil {
			t.Fatal("Lookup exposed an OTK from an unpublished epoch")
		}
		pair, err := backend.TakeAndTombstone(context.Background(), record.ID, record.Digest())
		if pair != nil {
			pair.Zero()
		}
		if err == nil {
			t.Fatal("TakeAndTombstone returned an OTK from an unpublished epoch")
		}
	})
}

func makePrivateEpoch(t *testing.T, identity *ake.Identity, partyID string) prekey.PrivateEpoch {
	t.Helper()
	spk, err := identity.NewSignedPreKey(ake.SignParams{
		Context: SignContext, PartyID: partyID, Timestamp: time.Now().UTC().Truncate(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	otks, err := identity.NewOneTimePreKeys(spk, 1)
	if err != nil {
		spk.Zero()
		t.Fatal(err)
	}
	spkPrivate, err := spk.Private()
	if err != nil {
		spk.Zero()
		otks[0].Zero()
		t.Fatal(err)
	}
	spkPublic, signature := spk.Public()
	private := prekey.PrivateEpoch{
		ID:                    spk.ID(),
		SignParams:            spk.Params(),
		SignedPreKeyPublic:    spkPublic,
		SignedPreKeyPrivate:   spkPrivate,
		SignedPreKeySignature: signature,
		OneTimePreKeys:        []prekey.PrivateOneTimePreKey{privateOneTimePreKey(t, otks[0])},
	}
	spk.Zero()
	otks[0].Zero()
	return private
}

func privateOneTimePreKey(t *testing.T, pair *ake.OneTimePreKeyPair) prekey.PrivateOneTimePreKey {
	t.Helper()
	x25519, seed, err := pair.Private()
	if err != nil {
		t.Fatal(err)
	}
	return prekey.PrivateOneTimePreKey{
		Record: pair.Public(), X25519Private: x25519, MLKEMSeed: seed,
	}
}

func clearTestPrivateEpoch(p *prekey.PrivateEpoch) {
	clear(p.SignedPreKeyPrivate[:])
	clear(p.SignedPreKeySignature)
	for i := range p.OneTimePreKeys {
		clearTestPrivateOneTimePreKey(&p.OneTimePreKeys[i])
	}
}

func clearTestPrivateOneTimePreKey(p *prekey.PrivateOneTimePreKey) {
	clear(p.X25519Private[:])
	clear(p.MLKEMSeed)
	clear(p.Record.Signature)
}
