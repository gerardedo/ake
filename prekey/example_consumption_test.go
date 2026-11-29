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

// keptPrivateBytes returns every byte of a one-time prekey's private half
// that the example backend keeps: the X25519 private key and the ML-KEM
// seed of each entry of each stored epoch. It reads each slice to its
// capacity, so an entry that was cut off the end of a slice and left in its
// backing array is included.
func (b *memoryBackend) keptPrivateBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	var kept []byte
	for _, epoch := range b.staged {
		keys := epoch.OneTimePreKeys[:cap(epoch.OneTimePreKeys)]
		for i := range keys {
			kept = append(kept, keys[i].X25519Private[:]...)
			kept = append(kept, keys[i].MLKEMSeed[:cap(keys[i].MLKEMSeed)]...)
		}
	}
	return kept
}

// A one-time prekey the example backend has consumed is in nothing the
// backend keeps: its tombstone is recorded, and neither its X25519 private
// key nor its ML-KEM seed, nor any eight consecutive bytes of either, is in
// a stored epoch or in the memory a stored epoch's slices own. That holds
// for a prekey staged with its epoch and for one added by a replenishment,
// which the backend stores in the same epoch. The prekey is then served to
// no one, and the prekeys not consumed stay restorable.
//
// Two places are easy to leave a private key in, and the test looks at
// both. A replenishment makes the epoch's slice grow: the array the entries
// were in before is held here from before the replenishment, and it is zero
// afterwards. And an entry removed from the middle of the slice moves the
// later ones down: the last prekey is consumed after two earlier ones, so a
// copy of it left past the slice's length by either removal is found.
func TestExampleBackendKeepsNoPrivateHalfOfAConsumedOneTimePreKey(t *testing.T) {
	ctx := context.Background()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	rotation, err := manager.PrepareRotation(ake.SignParams{
		Context: "example-consumption-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second),
	}, 3)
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
	// The array the epoch's entries are in before the replenishment, to its
	// capacity, and the X25519 private keys it holds.
	backend.mu.Lock()
	earlier := backend.staged[public.ID].OneTimePreKeys
	earlier = earlier[:cap(earlier)]
	var stagedPrivate [][]byte
	for i := range earlier {
		stagedPrivate = append(stagedPrivate, bytes.Clone(earlier[i].X25519Private[:]))
	}
	backend.mu.Unlock()
	if len(earlier) != 3 {
		t.Fatalf("the epoch is stored in an array of %d entries before the replenishment, want the 3 staged", len(earlier))
	}
	more, err := manager.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	replenished := more.Public()
	if err := more.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// earlierPrivateBytes is what the array the epoch has left still holds.
	earlierPrivateBytes := func() []byte {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		var kept []byte
		for i := range earlier {
			kept = append(kept, earlier[i].X25519Private[:]...)
			kept = append(kept, earlier[i].MLKEMSeed[:cap(earlier[i].MLKEMSeed)]...)
		}
		return kept
	}
	backend.mu.Lock()
	moved := &backend.staged[public.ID].OneTimePreKeys[0] != &earlier[0]
	backend.mu.Unlock()
	if !moved {
		t.Fatal("the replenishment left the epoch in the array it was in: the test does not see an array that was left")
	}
	for i, private := range stagedPrivate {
		if bytes.Equal(private, make([]byte, 32)) {
			t.Fatalf("staged prekey %d is stored with a zero X25519 private key", i)
		}
		if bytes.Contains(earlierPrivateBytes(), private) {
			t.Errorf("the array the epoch was in before the replenishment still holds the X25519 private key of staged prekey %d", i)
		}
	}
	peer, err := public.Bundle.Verify(ake.VerifyOptions{
		Context: "example-consumption-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: time.Now(), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	store := &backendStore{backend: backend, identity: bob, epoch: public.ID}
	const stagedAndReplenished = 5

	// The middle prekey of the staged epoch and the first of the
	// replenishment: neither is the last entry of the stored slice, so the
	// entries after each move when it is removed. Then the last entry, which
	// both removals moved.
	for consumed, record := range []ake.OneTimePreKey{public.OneTimePreKeys[1], replenished[0], replenished[1]} {
		// The private half as the backend stores it before the handshake,
		// and the memory its seed is stored in.
		var x25519Private, seed, seedStorage []byte
		backend.mu.Lock()
		for _, key := range backend.staged[public.ID].OneTimePreKeys {
			if key.Record.ID == record.ID {
				x25519Private = bytes.Clone(key.X25519Private[:])
				seed = bytes.Clone(key.MLKEMSeed)
				seedStorage = key.MLKEMSeed
			}
		}
		backend.mu.Unlock()
		if len(x25519Private) != 32 || len(seed) != 64 || bytes.Equal(x25519Private, make([]byte, 32)) || bytes.Equal(seed, make([]byte, 64)) {
			t.Fatalf("prekey %s is stored with a private key of %d bytes and a seed of %d before it is consumed", record.ID, len(x25519Private), len(seed))
		}
		if kept := backend.keptPrivateBytes(); !bytes.Contains(kept, x25519Private) || !bytes.Contains(kept, seed) {
			t.Fatalf("prekey %s: the search does not find the private half while it is stored", record.ID)
		}

		verified, err := record.Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		session, initial, err := ake.Initiate(alice, peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-consumption-v1"})
		if err != nil {
			t.Fatal(err)
		}
		session.Zero()
		accept := func() error {
			return manager.WithSignedPreKey(initial.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
				pending, err := ake.Accept(ctx, bob, spk, store, initial, ake.AcceptOptions{
					ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "example-consumption-v1",
				})
				if err != nil {
					return err
				}
				pending.Zero()
				return nil
			})
		}
		if err := accept(); err != nil {
			t.Fatalf("Accept with prekey %s: %v", record.ID, err)
		}

		backend.mu.Lock()
		_, tombstoned := backend.tombstones[record.ID]
		left := len(backend.staged[public.ID].OneTimePreKeys)
		for _, key := range backend.staged[public.ID].OneTimePreKeys {
			if key.Record.ID == record.ID {
				t.Errorf("consumed prekey %s still has an entry in the stored epoch", record.ID)
			}
		}
		backend.mu.Unlock()
		if !tombstoned {
			t.Errorf("consumed prekey %s has no tombstone", record.ID)
		}
		if want := stagedAndReplenished - consumed - 1; left != want {
			t.Errorf("the stored epoch holds %d one-time prekeys after %d were consumed, want %d", left, consumed+1, want)
		}
		if !bytes.Equal(seedStorage, make([]byte, len(seedStorage))) {
			t.Errorf("the memory that stored the seed of consumed prekey %s is not zero", record.ID)
		}
		kept := append(backend.keptPrivateBytes(), earlierPrivateBytes()...)
		for name, secret := range map[string][]byte{"X25519 private key": x25519Private, "ML-KEM seed": seed} {
			for i := 0; i+8 <= len(secret); i++ {
				if bytes.Contains(kept, secret[i:i+8]) {
					t.Errorf("the backend still stores bytes %d to %d of the %s of consumed prekey %s", i, i+7, name, record.ID)
					break
				}
			}
		}

		// The consumed prekey is served to no one.
		if _, err := store.Lookup(ctx, record.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Errorf("Lookup of consumed prekey %s = %v, want ErrOneTimePreKeyUnavailable", record.ID, err)
		}
		if pair, err := store.TakeAndTombstone(ctx, record.ID, record.Digest()); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
			t.Errorf("TakeAndTombstone of consumed prekey %s = a pair %v, %v; want none and ErrOneTimePreKeyUnavailable", record.ID, pair != nil, err)
		}
		if err := accept(); !errors.Is(err, ake.ErrAuthentication) {
			t.Errorf("Accept of the same message again = %v, want ErrAuthentication", err)
		}
	}

	// The prekeys not consumed are restored from what the backend kept.
	for _, record := range []ake.OneTimePreKey{public.OneTimePreKeys[0], public.OneTimePreKeys[2]} {
		pair, err := backend.restoreOneTimePreKey(bob, public.ID, record.ID)
		if err != nil {
			t.Errorf("prekey %s, not consumed, does not restore: %v", record.ID, err)
			continue
		}
		if restored := pair.Public(); restored.Digest() != record.Digest() {
			t.Errorf("prekey %s, not consumed, restores as another record", record.ID)
		}
		pair.Zero()
	}

	// A digest that is not the stored record's consumes nothing.
	other := public.OneTimePreKeys[0]
	if pair, err := store.TakeAndTombstone(ctx, other.ID, public.OneTimePreKeys[2].Digest()); err == nil || pair != nil || errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("TakeAndTombstone with another record's digest = a pair %v, %v; want none and the backend's own error", pair != nil, err)
	}
	if _, err := store.Lookup(ctx, other.ID); err != nil {
		t.Errorf("Lookup after a refused TakeAndTombstone = %v, want the prekey still served", err)
	}
}
