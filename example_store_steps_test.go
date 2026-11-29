// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
)

// The example store reads its keys once and its tombstones once for every
// identifier it is asked about, in Lookup and in TakeAndTombstone: one that
// is stored, one it never held, one that was consumed, and one that was
// consumed and whose pair is among the keys again. Lookup also copies one
// same-sized public record for every identifier. A store that answered a
// consumed identifier from the tombstones alone would read one map for it
// and two for an absent one; one that returned before copying the placeholder
// would do less work for an unavailable identifier.
func TestExampleStoreReadsItsKeysAndItsTombstonesOnceForEveryIdentifier(t *testing.T) {
	absentExampleOneTimePreKey.Signature[0] = 0xa5
	absentQueueOneTimePreKey.Signature[0] = 0x5a
	defer func() {
		absentExampleOneTimePreKey.Signature[0] = 0
		absentQueueOneTimePreKey.Signature[0] = 0
	}()
	checkPlaceholderCopy := func(what string, got, template ake.OneTimePreKey) {
		t.Helper()
		if len(got.Signature) != ake.SignatureSize {
			t.Errorf("%s copied a record with a %d-byte signature, want %d bytes", what, len(got.Signature), ake.SignatureSize)
			return
		}
		if !bytes.Equal(got.Signature, template.Signature) {
			t.Errorf("%s did not copy the placeholder signature", what)
		}
		if &got.Signature[0] == &template.Signature[0] {
			t.Errorf("%s returned the shared placeholder signature instead of an independent copy", what)
		}
	}

	ctx := context.Background()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	keys, err := bob.NewOneTimePreKeys(spk, 4)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		defer key.Zero()
	}
	stored, absent, consumed, putBack := keys[0], keys[1], keys[2], keys[3]
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{stored.ID(): stored, consumed.ID(): consumed, putBack.ID(): putBack},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	for _, key := range []*ake.OneTimePreKeyPair{consumed, putBack} {
		record := key.Public()
		if pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest()); err != nil || pair != key {
			t.Fatalf("TakeAndTombstone of a stored key: %v", err)
		}
	}
	store.keys[putBack.ID()] = putBack

	// steps runs one call and returns how often it read each map and copied a
	// record.
	steps := func(call func()) [3]int {
		store.mu.Lock()
		keyReads, deadReads, recordCopies := store.keyReads, store.deadReads, store.recordCopies
		store.mu.Unlock()
		call()
		store.mu.Lock()
		defer store.mu.Unlock()
		return [3]int{store.keyReads - keyReads, store.deadReads - deadReads, store.recordCopies - recordCopies}
	}
	wantLookup := [3]int{1, 1, 1}
	wantTake := [3]int{1, 1, 0}
	cases := []struct {
		name string
		key  *ake.OneTimePreKeyPair
		held bool
	}{
		{"an absent identifier", absent, false},
		{"a consumed identifier", consumed, false},
		{"a consumed identifier whose pair is among the keys again", putBack, false},
		// Last, since the take consumes it.
		{"a stored identifier", stored, true},
	}
	for _, c := range cases {
		record := c.key.Public()
		var lookupErr, takeErr error
		var lookedUp ake.OneTimePreKey
		var pair *ake.OneTimePreKeyPair
		if got := steps(func() { lookedUp, lookupErr = store.Lookup(ctx, record.ID) }); got != wantLookup {
			t.Errorf("Lookup of %s read the keys %d times, read the tombstones %d times and copied %d records, want once each", c.name, got[0], got[1], got[2])
		}
		if !c.held {
			checkPlaceholderCopy("Lookup of "+c.name, lookedUp, absentExampleOneTimePreKey)
		}
		if got := steps(func() { pair, takeErr = store.TakeAndTombstone(ctx, record.ID, record.Digest()) }); got != wantTake {
			t.Errorf("TakeAndTombstone of %s read the keys %d times and the tombstones %d times, want once each", c.name, got[0], got[1])
		}
		if c.held {
			if lookupErr != nil || takeErr != nil || pair != c.key {
				t.Errorf("%s: Lookup = %v, TakeAndTombstone = %v; want the pair from both", c.name, lookupErr, takeErr)
			}
			continue
		}
		if !errors.Is(lookupErr, ake.ErrOneTimePreKeyUnavailable) || !errors.Is(takeErr, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
			t.Errorf("%s: Lookup = %v, TakeAndTombstone = %v; want ErrOneTimePreKeyUnavailable from both", c.name, lookupErr, takeErr)
		}
	}

	queue := &queueStore{}
	queued, err := queue.Lookup(ctx, absent.ID())
	if !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("queueStore.Lookup of an absent id returned %v, want ErrOneTimePreKeyUnavailable", err)
	}
	checkPlaceholderCopy("queueStore.Lookup of an absent id", queued, absentQueueOneTimePreKey)
}

// The queue example's in-memory store models the store's atomic single-winner
// take: concurrent deliveries cannot receive the same private pair twice, and
// the tombstone remains authoritative after the pair leaves the live map.
func TestQueueStoreTakeAndTombstoneHasOneWinner(t *testing.T) {
	ctx := context.Background()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0)})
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
	store := &queueStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{record.ID: key},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}

	const callers = 16
	results := make(chan struct {
		pair *ake.OneTimePreKeyPair
		err  error
	}, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			ready.Done()
			<-start
			pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest())
			results <- struct {
				pair *ake.OneTimePreKeyPair
				err  error
			}{pair, err}
		}()
	}
	ready.Wait()
	close(start)
	winners := 0
	for range callers {
		result := <-results
		switch {
		case result.err == nil && result.pair == key:
			winners++
		case errors.Is(result.err, ake.ErrOneTimePreKeyUnavailable) && result.pair == nil:
		default:
			t.Errorf("TakeAndTombstone = %p, %v; want the pair once or ErrOneTimePreKeyUnavailable", result.pair, result.err)
		}
	}
	if winners != 1 {
		t.Errorf("%d concurrent calls received the private pair, want one", winners)
	}
	if _, err := store.Lookup(ctx, record.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("Lookup after the take = %v, want ErrOneTimePreKeyUnavailable", err)
	}
	store.mu.Lock()
	store.keys[record.ID] = key // an old live-map snapshot restored beside the tombstones
	store.mu.Unlock()
	if _, err := store.Lookup(ctx, record.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("Lookup after restoring the consumed pair = %v, want ErrOneTimePreKeyUnavailable", err)
	}
	if pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest()); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
		t.Errorf("TakeAndTombstone after restoring the consumed pair = %p, %v; want nil, ErrOneTimePreKeyUnavailable", pair, err)
	}
}
