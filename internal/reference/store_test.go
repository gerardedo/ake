// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"sync"
	"testing"

	"edo.dev/ake"
)

// publishedParty returns a party that has published n one-time prekeys, and
// their identifiers.
func publishedParty(t *testing.T, n int) (*Party, []ake.OneTimePreKeyID) {
	t.Helper()
	party, err := NewParty("receiver", NewDirectory())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = party.Close() })
	if err := party.Publish(n); err != nil {
		t.Fatal(err)
	}
	party.backend.mu.Lock()
	defer party.backend.mu.Unlock()
	ids := make([]ake.OneTimePreKeyID, 0, n)
	for id := range party.backend.otks {
		ids = append(ids, id)
	}
	if len(ids) != n {
		t.Fatalf("the store holds %d one-time prekeys, want %d", len(ids), n)
	}
	return party, ids
}

// SPEC section 16, for concurrent callers of one store in one process: of
// the calls for one identifier, TakeAndTombstone returns the pair to exactly
// one. Every other caller is told the key is unavailable and gets no pair,
// the identifier is tombstoned, and the store keeps no copy of the private
// pair it handed over.
func TestStoreConcurrentTakesHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	party, ids := publishedParty(t, 4)
	store := party.backend
	const callers = 32
	for _, id := range ids {
		record, err := store.Lookup(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		digest := record.Digest()
		start := make(chan struct{})
		pairs := make([]*ake.OneTimePreKeyPair, callers)
		errs := make([]error, callers)
		var takers sync.WaitGroup
		for i := range callers {
			takers.Add(1)
			go func() {
				defer takers.Done()
				<-start
				pairs[i], errs[i] = store.TakeAndTombstone(ctx, id, digest)
			}()
		}
		close(start)
		takers.Wait()

		won := 0
		for i := range callers {
			switch {
			case errs[i] == nil && pairs[i] != nil:
				won++
				if pairs[i].ID() != id {
					t.Errorf("a take of %s returned the pair of %s", id, pairs[i].ID())
				}
				if _, _, err := pairs[i].Private(); err != nil {
					t.Errorf("the pair handed over is not usable: %v", err)
				}
				pairs[i].Zero()
			case pairs[i] != nil:
				t.Errorf("a take returned a pair together with %v", errs[i])
				pairs[i].Zero()
			case !errors.Is(errs[i], ake.ErrOneTimePreKeyUnavailable):
				t.Errorf("a take that lost = %v, want ake.ErrOneTimePreKeyUnavailable", errs[i])
			}
		}
		if won != 1 {
			t.Fatalf("%d of %d concurrent takes of one identifier returned the pair, want 1", won, callers)
		}
		if !store.isTombstoned(id) {
			t.Fatal("the identifier taken is not tombstoned")
		}
		// The pair belongs to the caller that won. Neither the store's index
		// nor any epoch still holds it.
		store.mu.Lock()
		if _, held := store.otks[id]; held {
			t.Errorf("the store still indexes the private pair of %s after the take", id)
		}
		for epochID, epoch := range store.epochs {
			if _, held := epoch.otks[id]; held {
				t.Errorf("epoch %s still holds the private pair of %s after the take", epochID, id)
			}
		}
		store.mu.Unlock()
		if _, err := store.Lookup(ctx, id); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Fatalf("Lookup after the take = %v, want ake.ErrOneTimePreKeyUnavailable", err)
		}
	}
}

// SPEC section 16: a one-time prekey of the previous epoch that an initiator
// holds is served for as long as that epoch is kept, and once the epoch's
// retirement has committed a take of any of its keys fails. A key that was
// left is tombstoned, so that no later batch can bring its identifier back,
// and its private pair is zeroed. The calls are made one after another on
// one store.
func TestStoreTakeAfterRetirementFails(t *testing.T) {
	ctx := context.Background()
	party, ids := publishedParty(t, 3)
	store := party.backend
	digests := make(map[ake.OneTimePreKeyID]ake.OneTimePreKeyDigest, len(ids))
	for _, id := range ids {
		record, err := store.Lookup(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		digests[id] = record.Digest()
	}
	// Two initiators each fetch a key and have not used it yet.
	reserve := func() ake.OneTimePreKeyID {
		t.Helper()
		_, wire, err := party.dir.FetchForHandshake(party.ID)
		if err != nil {
			t.Fatal(err)
		}
		record, err := ake.UnmarshalOneTimePreKey(wire)
		if err != nil {
			t.Fatal(err)
		}
		return record.ID
	}
	usedInGrace, heldPastGrace := reserve(), reserve()

	first := party.prekeys.CurrentID()
	if err := party.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if party.prekeys.PreviousID() != first {
		t.Fatal("the first epoch is not kept as the previous one after the rotation")
	}

	// While the previous epoch is kept, a key an initiator holds is still
	// handed over.
	pair, err := store.TakeAndTombstone(ctx, usedInGrace, digests[usedInGrace])
	if err != nil || pair == nil {
		t.Fatalf("a take of a previous-epoch key before retirement = pair %v, %v; want the pair", pair != nil, err)
	}
	pair.Zero()
	if _, err := store.Lookup(ctx, heldPastGrace); err != nil {
		t.Fatalf("Lookup of a held previous-epoch key before retirement: %v", err)
	}

	// The private pairs the previous epoch still holds, kept here to see what
	// retirement does to them.
	store.mu.Lock()
	left := make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair)
	if epoch := store.epochs[first]; epoch != nil {
		for id, key := range epoch.otks {
			left[id] = key
		}
	}
	store.mu.Unlock()
	if _, held := left[heldPastGrace]; !held {
		t.Fatal("the previous epoch does not hold the key an initiator fetched and has not used")
	}
	for id, key := range left {
		if _, _, err := key.Private(); err != nil {
			t.Fatalf("the private pair of %s is not usable before retirement: %v", id, err)
		}
	}

	if err := party.DropPreviousSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if !party.prekeys.PreviousID().IsZero() {
		t.Fatal("the previous epoch was not retired")
	}
	for id, key := range left {
		if _, _, err := key.Private(); !errors.Is(err, ake.ErrZeroed) {
			t.Errorf("Private of the pair of %s after retirement = %v, want ake.ErrZeroed", id, err)
		}
	}
	for _, id := range ids {
		pair, err := store.TakeAndTombstone(ctx, id, digests[id])
		if pair != nil {
			pair.Zero()
		}
		if !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
			t.Errorf("a take after retirement = pair %v, %v; want no pair and ake.ErrOneTimePreKeyUnavailable", pair != nil, err)
		}
		if _, err := store.Lookup(ctx, id); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Errorf("Lookup after retirement = %v, want ake.ErrOneTimePreKeyUnavailable", err)
		}
		if !store.isTombstoned(id) {
			t.Errorf("one-time prekey %s of the retired epoch is not tombstoned", id)
		}
	}

	// The current epoch is served as before.
	store.mu.Lock()
	var current ake.OneTimePreKeyID
	for id := range store.otks {
		current = id
		break
	}
	store.mu.Unlock()
	if current.IsZero() {
		t.Fatal("the current epoch holds no one-time prekey")
	}
	record, err := store.Lookup(ctx, current)
	if err != nil {
		t.Fatalf("Lookup of a current-epoch key after the retirement: %v", err)
	}
	pair, err = store.TakeAndTombstone(ctx, current, record.Digest())
	if err != nil || pair == nil {
		t.Fatalf("a take of a current-epoch key after the retirement = %v, %v; want the pair", pair, err)
	}
	pair.Zero()
}
