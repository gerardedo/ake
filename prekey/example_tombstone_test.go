// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// A tombstoned one-time prekey is refused when an entry for it is stored
// again. The stored epoch is copied before anything is consumed, a first
// message is accepted, which consumes its prekey and records the tombstone,
// and then the copy replaces the stored epoch while the tombstones stay:
// what a restore from a backup does, which merges the tombstones recorded
// since and never replaces them. The entry of the consumed prekey is there
// again, with its private half.
//
// The example store refuses it all the same. Lookup reports it as
// unavailable, TakeAndTombstone returns no pair, and the recorded first
// message, accepted once, is refused as a forged one is. The lookup of the
// tombstoned id reads one entry and copies one record, as the lookup of a
// stored id does. The prekey beside it, which was not consumed, is served.
func TestExampleStoreRefusesATombstonedPreKeyThatARestorePutBack(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	record, other := p.public.OneTimePreKeys[0], p.public.OneTimePreKeys[1]
	verified, err := record.Verify(p.peer)
	if err != nil {
		t.Fatal(err)
	}
	session, initial, err := ake.Initiate(p.alice, p.peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-store-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	// accept has the responder accept the one recorded first message.
	accept := func() error {
		return p.manager.WithSignedPreKey(initial.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
			pending, err := ake.Accept(ctx, p.bob, spk, store, initial, ake.AcceptOptions{
				ExpectedInitiatorID: "alice", ExpectedIdentity: p.alice.Public(), ExpectedAppInfo: "example-store-v1",
			})
			if err != nil {
				return err
			}
			pending.Zero()
			return nil
		})
	}

	p.backend.mu.Lock()
	snapshot := copyPrivateEpoch(*p.backend.staged[p.public.ID])
	p.backend.mu.Unlock()
	if err := accept(); err != nil {
		t.Fatalf("Accept of the first message = %v", err)
	}

	// The restore: the copy replaces the stored epoch, and the tombstones
	// recorded since are kept.
	p.backend.mu.Lock()
	_, tombstoned := p.backend.tombstones[record.ID]
	p.backend.staged[p.public.ID] = &snapshot
	p.backend.indexEpoch(p.public.ID)
	place, indexed := p.backend.index[p.public.ID][record.ID]
	private := indexed && snapshot.OneTimePreKeys[place].X25519Private != [32]byte{}
	reads, copies := p.backend.reads, p.backend.copies
	p.backend.mu.Unlock()
	if !tombstoned || !indexed || !private {
		t.Fatalf("after the restore the consumed prekey has a tombstone %v, an entry in the index %v and a private half %v: want all three, or the test restores nothing", tombstoned, indexed, private)
	}

	if got, err := store.Lookup(ctx, record.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || got.ID != (ake.OneTimePreKeyID{}) || got.Signature != nil {
		t.Errorf("Lookup of a tombstoned prekey whose entry a restore put back = record %s, %v; want no record and ErrOneTimePreKeyUnavailable", got.ID, err)
	}
	p.backend.mu.Lock()
	read, copied := p.backend.reads-reads, p.backend.copies-copies
	p.backend.mu.Unlock()
	if read != 1 || copied != 1 {
		t.Errorf("the lookup of the tombstoned prekey read %d entries and copied %d records, want one of each, as for a stored one", read, copied)
	}
	if pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest()); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
		t.Errorf("TakeAndTombstone of a tombstoned prekey whose entry a restore put back = a pair %v, %v; want none and ErrOneTimePreKeyUnavailable", pair != nil, err)
	}
	if err := accept(); !errors.Is(err, ake.ErrAuthentication) {
		t.Errorf("Accept of the recorded first message a second time, after the restore = %v, want ErrAuthentication: its one-time prekey is tombstoned", err)
	}
	if err := p.accept(t, store, other); err != nil {
		t.Errorf("Accept with the prekey that was not consumed = %v", err)
	}
}

// The backend holds no index of an epoch it removed. After Discard, after
// Retire and after Close, the index has nothing for the epoch, and a lookup
// and a take of a prekey that was stored in it report that there is none:
// an index that outlived its epoch would have the lookup read an entry of
// an epoch that is not there.
func TestExampleBackendRemovesTheIndexWithTheEpoch(t *testing.T) {
	ctx := context.Background()
	for name, remove := range map[string]func(p *exampleStoreParties) error{
		"Discard": func(p *exampleStoreParties) error { return p.backend.Discard(ctx, p.public.ID) },
		"Retire":  func(p *exampleStoreParties) error { return p.backend.Retire(ctx, p.public.ID) },
		"Close":   func(p *exampleStoreParties) error { p.backend.Close(); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := newExampleStoreParties(t)
			record := p.public.OneTimePreKeys[0]
			if got, err := p.backend.lookupOneTimePreKey(p.public.ID, record.ID); err != nil || got.ID != record.ID {
				t.Fatalf("before %s the lookup of a stored prekey = record %s, %v", name, got.ID, err)
			}
			if err := remove(p); err != nil {
				t.Fatal(err)
			}
			p.backend.mu.Lock()
			_, indexed := p.backend.index[p.public.ID]
			_, stored := p.backend.staged[p.public.ID]
			p.backend.mu.Unlock()
			if indexed || stored {
				t.Errorf("after %s the backend stores the epoch %v and holds an index of it %v, want neither", name, stored, indexed)
			}
			if got, err := p.backend.lookupOneTimePreKey(p.public.ID, record.ID); !errors.Is(err, errNoOneTimePreKey) || got.Signature != nil {
				t.Errorf("after %s the lookup of a prekey of the epoch = record %s, %v; want no record and errNoOneTimePreKey", name, got.ID, err)
			}
			if pair, err := p.backend.takeOneTimePreKey(p.bob, p.public.ID, record.ID, record.Digest()); !errors.Is(err, errNoOneTimePreKey) || pair != nil {
				t.Errorf("after %s the take of a prekey of the epoch = a pair %v, %v; want none and errNoOneTimePreKey", name, pair != nil, err)
			}
		})
	}
}
