// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// An entry whose own id is tombstoned is refused under whatever id the
// index names it. The stored epoch is copied before anything is consumed, a
// first message is accepted, which consumes the first prekey, records its
// tombstone and moves the second prekey into its place, and then the copy
// replaces the stored epoch while the tombstones and the index stay: an
// index written after the consumption over an epoch as it was before it,
// which a backend that stores the two apart can come to hold. The index
// names, for the id of the prekey that was not consumed, the place where
// the consumed one is again.
//
// The example store hands out nothing of the consumed prekey under that id:
// Lookup reports the id as unavailable and returns no record, and
// TakeAndTombstone returns no pair, also when it is passed the digest of
// the consumed prekey's record. The lookup reads one entry and copies one
// record, as the lookup of a stored id does. The consumed id itself stays
// unavailable.
func TestExampleStoreRefusesATombstonedEntryThatAStaleIndexNames(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	consumed, other := p.public.OneTimePreKeys[0], p.public.OneTimePreKeys[1]
	p.backend.mu.Lock()
	snapshot := copyPrivateEpoch(*p.backend.staged[p.public.ID])
	p.backend.mu.Unlock()
	if err := p.accept(t, store, consumed); err != nil {
		t.Fatalf("Accept with the first prekey = %v", err)
	}

	// The epoch is put back, and the index is not written again.
	p.backend.mu.Lock()
	p.backend.staged[p.public.ID] = &snapshot
	_, tombstoned := p.backend.tombstones[consumed.ID]
	place, indexed := p.backend.index[p.public.ID][other.ID]
	names := indexed && place < len(snapshot.OneTimePreKeys) && snapshot.OneTimePreKeys[place].Record.ID == consumed.ID
	reads, copies := p.backend.reads, p.backend.copies
	p.backend.mu.Unlock()
	if !tombstoned || !names {
		t.Fatalf("the consumed prekey has a tombstone %v, and the index names its entry for the other id %v: want both, or the test holds no stale index", tombstoned, names)
	}

	if got, err := store.Lookup(ctx, other.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || got.ID != (ake.OneTimePreKeyID{}) || got.Signature != nil {
		t.Errorf("Lookup of an id whose place holds a tombstoned entry = record %s, %v; want no record and ErrOneTimePreKeyUnavailable", got.ID, err)
	}
	p.backend.mu.Lock()
	read, copied := p.backend.reads-reads, p.backend.copies-copies
	p.backend.mu.Unlock()
	if read != 1 || copied != 1 {
		t.Errorf("that lookup read %d entries and copied %d records, want one of each, as for a stored id", read, copied)
	}
	for name, digest := range map[string]ake.OneTimePreKeyDigest{"the record asked for": other.Digest(), "the consumed record": consumed.Digest()} {
		pair, err := store.TakeAndTombstone(ctx, other.ID, digest)
		if pair != nil {
			pair.Zero()
		}
		if !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
			t.Errorf("TakeAndTombstone of that id with the digest of %s = a pair %v, %v; want none and ErrOneTimePreKeyUnavailable", name, pair != nil, err)
		}
	}
	if _, err := store.Lookup(ctx, consumed.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("Lookup of the consumed id = %v, want ErrOneTimePreKeyUnavailable", err)
	}
}
