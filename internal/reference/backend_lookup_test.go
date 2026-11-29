// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// A lookup in the reference backend serves a sender that nothing has
// authenticated, and it does the same work for every id: for a stored
// one-time prekey of the published epoch, for an id that was never stored,
// for one of an epoch that is staged and not published, and for one that
// was consumed. The test measures no time. It holds the work in three ways:
//
//   - each lookup copies one record, whatever the id: the backend's count
//     of copied records rises by one. A lookup that answered an absent id
//     before it copied a record would copy none for it;
//   - each lookup makes as many allocations as the lookup of the stored id.
//     An answer that formatted the id into its error, or a record copied
//     twice for a stored id, allocates more on one path than on the other;
//   - the answer for every id it serves no record for is one error value,
//     made once, which matches ake.ErrOneTimePreKeyUnavailable, and the
//     placeholder copied for it has a signature of a stored record's
//     length.
//
// A stored id returns the record that was published, with a signature of
// its own; every other returns no record.
func TestPartyBackendLooksUpAStoredAndAnAbsentPreKeyWithTheSameWork(t *testing.T) {
	ctx := context.Background()
	f := newPartyBackendFixture(t)
	stored := f.active(t)
	absent := f.fresh(t)
	absentID := absent.Record.ID
	clearTestPrivateOneTimePreKey(&absent)
	unpublished := f.staged.OneTimePreKeys[0].Record.ID

	if have, placeholder := len(stored.Signature), len(absentOneTimePreKey.Signature); have == 0 || placeholder != have {
		t.Fatalf("the placeholder's signature has %d bytes and a stored record's %d: the copy made for an absent id is not the size of one made for a stored id", placeholder, have)
	}
	copies := func() int {
		f.b.mu.Lock()
		defer f.b.mu.Unlock()
		return f.b.lookupCopies
	}
	allocations := func(id ake.OneTimePreKeyID) float64 {
		return testing.AllocsPerRun(200, func() { _, _ = f.b.Lookup(ctx, id) })
	}
	storedAllocations := allocations(stored.ID)
	lookup := func(what string, id ake.OneTimePreKeyID, want *ake.OneTimePreKey) {
		t.Helper()
		before := copies()
		record, err := f.b.Lookup(ctx, id)
		if copied := copies() - before; copied != 1 {
			t.Errorf("the lookup of %s copied %d records, want 1 whatever the id", what, copied)
		}
		if got := allocations(id); got != storedAllocations {
			t.Errorf("the lookup of %s makes %v allocations and that of a stored id %v: want the same", what, got, storedAllocations)
		}
		if want == nil {
			if err != errOneTimePreKeyAbsent || !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || record.ID != (ake.OneTimePreKeyID{}) || record.Signature != nil {
				t.Errorf("the lookup of %s returned record %s and %v, want no record and errOneTimePreKeyAbsent", what, record.ID, err)
			}
			return
		}
		if err != nil || record.Digest() != want.Digest() || !bytes.Equal(record.Signature, want.Signature) {
			t.Fatalf("the lookup of %s returned record %s and %v, want the record that was published", what, record.ID, err)
		}
		// The returned signature is the caller's: writing to it leaves the
		// stored record as it was.
		record.Signature[0] ^= 0xff
		if again, err := f.b.Lookup(ctx, id); err != nil || !bytes.Equal(again.Signature, want.Signature) {
			t.Errorf("the lookup of %s returned a signature that shares memory with the stored record (%v)", what, err)
		}
	}
	lookup("a stored prekey of the published epoch", stored.ID, &stored)
	lookup("an id that was never stored", absentID, nil)
	lookup("a prekey of an epoch that is staged and not published", unpublished, nil)

	pair, err := f.b.TakeAndTombstone(ctx, stored.ID, stored.Digest())
	if err != nil {
		t.Fatal(err)
	}
	pair.Zero()
	lookup("a prekey that was consumed", stored.ID, nil)
	if absentOneTimePreKey.ID != (ake.OneTimePreKeyID{}) || !bytes.Equal(absentOneTimePreKey.Signature, make([]byte, len(absentOneTimePreKey.Signature))) {
		t.Error("a lookup wrote to the placeholder: the copy it hands out shares memory with it")
	}
}
