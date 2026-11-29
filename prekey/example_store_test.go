// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// exampleStoreParties is a responder with one published epoch of two
// one-time prekeys in the example backend, and an initiator.
type exampleStoreParties struct {
	bob, alice *ake.Identity
	backend    *memoryBackend
	manager    *prekey.Manager
	public     prekey.PublicEpoch
	peer       *ake.VerifiedBundle
}

func newExampleStoreParties(t *testing.T) *exampleStoreParties {
	t.Helper()
	ctx := context.Background()
	p := &exampleStoreParties{backend: new(memoryBackend)}
	var err error
	if p.bob, err = ake.NewIdentity(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.bob.Zero)
	if p.alice, err = ake.NewIdentity(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.alice.Zero)
	t.Cleanup(p.backend.Close)
	if p.manager, err = prekey.NewManager(p.bob, p.backend, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.manager.Close() })
	rotation, err := p.manager.PrepareRotation(ake.SignParams{
		Context: "example-store-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second),
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	p.public = rotation.Public()
	if err := rotation.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	p.peer, err = p.public.Bundle.Verify(ake.VerifyOptions{
		Context: "example-store-v1", ExpectedPartyID: "bob", ExpectedIdentity: p.bob.Public(),
		Now: time.Now(), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// accept has the initiator build an honest first message for one one-time
// prekey and the responder accept it through store.
func (p *exampleStoreParties) accept(t *testing.T, store ake.OneTimePreKeyStore, record ake.OneTimePreKey) error {
	t.Helper()
	verified, err := record.Verify(p.peer)
	if err != nil {
		t.Fatal(err)
	}
	session, initial, err := ake.Initiate(p.alice, p.peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-store-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	return p.manager.WithSignedPreKey(initial.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
		pending, err := ake.Accept(context.Background(), p.bob, spk, store, initial, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: p.alice.Public(), ExpectedAppInfo: "example-store-v1",
		})
		if err != nil {
			return err
		}
		pending.Zero()
		return nil
	})
}

// A stored one-time prekey whose private key does not match its record is
// a fault of the store, and the example store says so: Accept of an
// honest first message for it fails with ake.ErrStore. It is not reported
// as ake.ErrOneTimePreKeyUnavailable, which the store contract keeps for a
// prekey that is definitely absent or tombstoned and which Accept would
// answer as it answers a forged message. Nothing is consumed: no tombstone
// is recorded and the entry stays, and the prekey beside it is accepted.
func TestExampleStoreReportsADamagedStoredOneTimePreKeyAsAStoreFailure(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	damaged, sound := p.public.OneTimePreKeys[0], p.public.OneTimePreKeys[1]

	p.backend.mu.Lock()
	p.backend.staged[p.public.ID].OneTimePreKeys[0].X25519Private[0] ^= 0xff
	p.backend.mu.Unlock()

	if pair, err := store.TakeAndTombstone(ctx, damaged.ID, damaged.Digest()); err == nil || pair != nil || errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("TakeAndTombstone of a stored prekey that does not restore = a pair %v, %v; want none and an error of the backend's own", pair != nil, err)
	}
	err := p.accept(t, store, damaged)
	if !errors.Is(err, ake.ErrStore) || errors.Is(err, ake.ErrAuthentication) || errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Errorf("Accept of an honest first message for a stored prekey that does not restore = %v, want ErrStore", err)
	}
	p.backend.mu.Lock()
	_, tombstoned := p.backend.tombstones[damaged.ID]
	left := len(p.backend.staged[p.public.ID].OneTimePreKeys)
	p.backend.mu.Unlock()
	if tombstoned || left != 2 {
		t.Errorf("the refused Accept left a tombstone %v and %d stored prekeys, want none and 2", tombstoned, left)
	}
	if err := p.accept(t, store, sound); err != nil {
		t.Errorf("Accept with the prekey beside the damaged one = %v", err)
	}
}

// Lookup of the example store returns the record that was staged and
// rebuilds no private key, since the sender is not authenticated when
// Accept calls it: it answers with the published record for an entry
// neither of whose private keys restores.
func TestExampleStoreLookupReturnsTheStoredRecordAndRestoresNoPrivateKey(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	want := p.public.OneTimePreKeys[0]

	p.backend.mu.Lock()
	p.backend.staged[p.public.ID].OneTimePreKeys[0].X25519Private[0] ^= 0xff
	p.backend.staged[p.public.ID].OneTimePreKeys[0].MLKEMSeed[0] ^= 0xff
	p.backend.mu.Unlock()

	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	got, err := store.Lookup(ctx, want.ID)
	if err != nil {
		t.Fatalf("Lookup = %v, want the stored record", err)
	}
	if got.Digest() != want.Digest() {
		t.Error("Lookup returned another record than the one published")
	}
	// The record is the caller's: changing it changes nothing stored.
	got.Signature[0] ^= 0xff
	again, err := store.Lookup(ctx, want.ID)
	if err != nil || again.Digest() != want.Digest() {
		t.Errorf("Lookup after the caller changed the record it was returned = a record equal to the published one %v, %v", err == nil && again.Digest() == want.Digest(), err)
	}
}

func TestExampleBackendPublishRetryPreservesReplenishedInventory(t *testing.T) {
	p := newExampleStoreParties(t)
	ctx := context.Background()
	replenishment, err := p.manager.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := replenishment.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(p.backend.publishedEpoch().OneTimePreKeys); got != 3 {
		t.Fatalf("inventory after replenishment = %d, want 3", got)
	}
	if err := p.backend.Publish(ctx, p.public); err != nil {
		t.Fatal(err)
	}
	if got := len(p.backend.publishedEpoch().OneTimePreKeys); got != 3 {
		t.Fatalf("inventory after exact Publish retry = %d, want 3", got)
	}
}

func TestExampleBackendDelayedStageRetryPreservesReplenishedInventory(t *testing.T) {
	p := newExampleStoreParties(t)
	ctx := context.Background()
	p.backend.mu.Lock()
	delayed := copyPrivateEpoch(*p.backend.staged[p.public.ID])
	p.backend.mu.Unlock()
	defer clearPrivateEpoch(&delayed)

	replenishment, err := p.manager.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := replenishment.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	p.backend.mu.Lock()
	if len(p.backend.replenished) != 1 {
		p.backend.mu.Unlock()
		t.Fatal("replenishment did not record its completed BatchID")
	}
	p.backend.mu.Unlock()

	if err := p.backend.Stage(ctx, &delayed); err != nil {
		t.Fatal(err)
	}
	p.backend.mu.Lock()
	stored := len(p.backend.staged[p.public.ID].OneTimePreKeys)
	completed := len(p.backend.replenished)
	p.backend.mu.Unlock()
	if stored != 3 || completed != 1 {
		t.Fatalf("delayed Stage retry left %d private keys and %d completed BatchIDs, want 3 and 1", stored, completed)
	}
	if got := len(p.backend.publishedEpoch().OneTimePreKeys); got != 3 {
		t.Fatalf("delayed Stage retry left %d public keys, want 3", got)
	}
}

func TestExampleBackendRejectsAnActiveOneTimePreKeyIDInAnotherEpoch(t *testing.T) {
	p := newExampleStoreParties(t)
	ctx := context.Background()
	p.backend.mu.Lock()
	candidate := copyPrivateEpoch(*p.backend.staged[p.public.ID])
	p.backend.mu.Unlock()
	defer clearPrivateEpoch(&candidate)
	id, err := ake.ParseSignedPreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	candidate.ID = id
	if err := p.backend.Stage(ctx, &candidate); err == nil {
		t.Fatal("Stage accepted one-time-prekey ids active in another epoch")
	}
}

func TestExampleBackendDropsCompletedBatchIDsWithTheirRetiredEpoch(t *testing.T) {
	epoch, err := ake.ParseSignedPreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	batch := prekey.BatchID{1}
	backend := &memoryBackend{replenished: map[prekey.BatchID]ake.SignedPreKeyID{batch: epoch}}
	if err := backend.Retire(context.Background(), epoch); err != nil {
		t.Fatal(err)
	}
	if _, ok := backend.replenished[batch]; ok {
		t.Fatal("Retire kept the completed BatchID of the retired epoch")
	}
}

// Lookup of the example store verifies nothing: it returns a stored record
// that the identity did not sign, and the record of an epoch whose stored
// signed prekey does not verify, byte for byte as they are stored and with
// no error. Accept calls Lookup for a sender that is not authenticated, and
// a Lookup that verified what it read would do that work, under the
// backend's lock, for anyone, and only for a prekey that is stored.
func TestExampleStoreLookupVerifiesNothingAndReturnsADamagedRecordAsItIsStored(t *testing.T) {
	ctx := context.Background()
	for name, damage := range map[string]func(epoch *prekey.PrivateEpoch){
		"the record's X25519 public key":   func(epoch *prekey.PrivateEpoch) { epoch.OneTimePreKeys[0].Record.X25519[0] ^= 0xff },
		"the record's ML-KEM public key":   func(epoch *prekey.PrivateEpoch) { epoch.OneTimePreKeys[0].Record.MLKEM[5] ^= 0xff },
		"the record's signature":           func(epoch *prekey.PrivateEpoch) { epoch.OneTimePreKeys[0].Record.Signature[0] ^= 0xff },
		"the signed prekey's signature":    func(epoch *prekey.PrivateEpoch) { epoch.SignedPreKeySignature[0] ^= 0xff },
		"the signed prekey's public key":   func(epoch *prekey.PrivateEpoch) { epoch.SignedPreKeyPublic[0] ^= 0xff },
		"the context the epoch was signed": func(epoch *prekey.PrivateEpoch) { epoch.SignParams.Context += "x" },
	} {
		t.Run(name, func(t *testing.T) {
			p := newExampleStoreParties(t)
			store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}

			p.backend.mu.Lock()
			damage(p.backend.staged[p.public.ID])
			stored := p.backend.staged[p.public.ID].OneTimePreKeys[0].Record
			stored.Signature = bytes.Clone(stored.Signature)
			p.backend.mu.Unlock()

			got, err := store.Lookup(ctx, p.public.OneTimePreKeys[0].ID)
			if err != nil {
				t.Fatalf("Lookup of a stored record with damage to %s = %v, want the record as it is stored", name, err)
			}
			if got.ID != stored.ID || got.SignedPreKeyID != stored.SignedPreKeyID || got.X25519 != stored.X25519 ||
				got.MLKEM != stored.MLKEM || !bytes.Equal(got.Signature, stored.Signature) {
				t.Errorf("Lookup with damage to %s returned another record than the stored one", name)
			}
		})
	}
}

// countingStore counts the calls Accept makes on a store.
type countingStore struct {
	ake.OneTimePreKeyStore
	lookups, takes int
}

func (s *countingStore) Lookup(ctx context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.lookups++
	return s.OneTimePreKeyStore.Lookup(ctx, id)
}

func (s *countingStore) TakeAndTombstone(ctx context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.takes++
	return s.OneTimePreKeyStore.TakeAndTombstone(ctx, id, expected)
}

// A first message whose signature does not verify is answered in the same
// way through the example store whether the one-time prekey it names is
// stored or absent: ake.ErrAuthentication after one Lookup and no
// TakeAndTombstone, and nothing consumed. The stored record's signature is
// damaged for the run: the refusal of the message naming it is still
// ake.ErrAuthentication and no failure of the store, so the store verified
// nothing for a sender that was not authenticated.
func TestExampleStoreServesAForgedMessageAlikeForAStoredAndAnAbsentOneTimePreKey(t *testing.T) {
	p := newExampleStoreParties(t)
	named := p.public.OneTimePreKeys[0]
	verified, err := named.Verify(p.peer)
	if err != nil {
		t.Fatal(err)
	}
	session, honest, err := ake.Initiate(p.alice, p.peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-store-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	absentID, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	forgedStored := *honest
	forgedStored.InitiatorSignature = bytes.Clone(honest.InitiatorSignature)
	forgedStored.InitiatorSignature[0] ^= 0xff
	forgedAbsent := forgedStored
	forgedAbsent.OneTimePreKeyID = absentID

	p.backend.mu.Lock()
	p.backend.staged[p.public.ID].OneTimePreKeys[0].Record.Signature[0] ^= 0xff
	p.backend.mu.Unlock()

	type outcome struct {
		lookups, takes int
		authentication bool
	}
	run := func(msg *ake.InitialMessage) outcome {
		store := &countingStore{OneTimePreKeyStore: &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}}
		err := p.manager.WithSignedPreKey(msg.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
			pending, err := ake.Accept(context.Background(), p.bob, spk, store, msg, ake.AcceptOptions{
				ExpectedInitiatorID: "alice", ExpectedIdentity: p.alice.Public(), ExpectedAppInfo: "example-store-v1",
			})
			if err == nil {
				pending.Zero()
			}
			return err
		})
		if err == nil {
			t.Fatal("Accept of a forged first message succeeded")
		}
		return outcome{store.lookups, store.takes, errors.Is(err, ake.ErrAuthentication) && !errors.Is(err, ake.ErrStore)}
	}
	stored, absent := run(&forgedStored), run(&forgedAbsent)
	if want := (outcome{lookups: 1, takes: 0, authentication: true}); stored != want || absent != want {
		t.Errorf("Accept of a forged message naming a stored prekey: %+v; naming an absent one: %+v; want %+v for both", stored, absent, want)
	}
	p.backend.mu.Lock()
	tombstones, left := len(p.backend.tombstones), len(p.backend.staged[p.public.ID].OneTimePreKeys)
	p.backend.mu.Unlock()
	if tombstones != 0 || left != 2 {
		t.Errorf("the forged messages left %d tombstones and %d stored prekeys, want 0 and 2", tombstones, left)
	}
}

// What an honest sender is answered when the entry of the one-time prekey
// it used is damaged in the example backend depends on the part that is
// damaged, as the comment of backendStore lists: ake.ErrStore where Accept
// or the consumption meets the damage, ake.ErrAuthentication where the
// stored record is not the one the sender signed or is not found, and an
// accepted message where the damage leaves the pair as it was or is to a
// field the store does not read. A refusal consumes nothing.
func TestExampleStoreAnswersAnHonestSenderByThePartOfTheStoredEntryThatIsDamaged(t *testing.T) {
	otherEpoch, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	const (
		storeFailure   = "ErrStore"
		authentication = "ErrAuthentication"
		accepted       = "accepted"
	)
	for _, c := range []struct {
		name   string
		damage func(epoch *prekey.PrivateEpoch)
		want   string
		// epochWide: the damage is to what every record of the epoch was
		// signed under, so the prekey beside the damaged one fails too.
		epochWide bool
	}{
		{name: "the record's signature", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].Record.Signature[0] ^= 0xff }, want: storeFailure},
		{name: "the X25519 private key", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].X25519Private[5] ^= 0xff }, want: storeFailure},
		{name: "byte 0 of the ML-KEM seed", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].MLKEMSeed[0] ^= 0xff }, want: storeFailure},
		{name: "byte 31 of the ML-KEM seed", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].MLKEMSeed[31] ^= 0xff }, want: storeFailure},
		{name: "the signed prekey's public key", damage: func(e *prekey.PrivateEpoch) { e.SignedPreKeyPublic[0] ^= 0xff }, want: storeFailure, epochWide: true},
		{name: "the context the epoch was signed for", damage: func(e *prekey.PrivateEpoch) { e.SignParams.Context += "x" }, want: storeFailure, epochWide: true},
		{name: "the party the epoch was signed for", damage: func(e *prekey.PrivateEpoch) { e.SignParams.PartyID += "x" }, want: storeFailure, epochWide: true},
		{name: "the timestamp the epoch was signed at", damage: func(e *prekey.PrivateEpoch) { e.SignParams.Timestamp = e.SignParams.Timestamp.Add(time.Second) }, want: storeFailure, epochWide: true},
		// The entry is found by the index, under the id it was staged
		// with, and the record in it names another: Accept refuses a
		// record that is not the one it asked for.
		{name: "the record's id", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].Record.ID = otherKey }, want: storeFailure},

		{name: "the record's X25519 public key", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].Record.X25519[0] ^= 0xff }, want: authentication},
		{name: "the record's ML-KEM public key", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].Record.MLKEM[5] ^= 0xff }, want: authentication},
		{name: "the record's signed-prekey id", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].Record.SignedPreKeyID = otherEpoch }, want: authentication},

		{name: "byte 32 of the ML-KEM seed", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].MLKEMSeed[32] ^= 0xff }, want: accepted},
		{name: "byte 63 of the ML-KEM seed", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].MLKEMSeed[63] ^= 0xff }, want: accepted},
		{name: "the low three bits of the X25519 private key", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].X25519Private[0] ^= 0x07 }, want: accepted},
		{name: "the high two bits of the X25519 private key", damage: func(e *prekey.PrivateEpoch) { e.OneTimePreKeys[0].X25519Private[31] ^= 0xc0 }, want: accepted},
		{name: "the signed prekey's private key", damage: func(e *prekey.PrivateEpoch) { e.SignedPreKeyPrivate[0] ^= 0xff }, want: accepted},
		{name: "the signed prekey's signature", damage: func(e *prekey.PrivateEpoch) { e.SignedPreKeySignature[0] ^= 0xff }, want: accepted},
		{name: "the epoch's ID field", damage: func(e *prekey.PrivateEpoch) { e.ID = otherEpoch }, want: accepted},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newExampleStoreParties(t)
			store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
			damaged, sound := p.public.OneTimePreKeys[0], p.public.OneTimePreKeys[1]

			p.backend.mu.Lock()
			c.damage(p.backend.staged[p.public.ID])
			p.backend.mu.Unlock()

			err := p.accept(t, store, damaged)
			got := accepted
			switch {
			case errors.Is(err, ake.ErrStore):
				got = storeFailure
			case errors.Is(err, ake.ErrAuthentication):
				got = authentication
			case err != nil:
				got = err.Error()
			}
			if got != c.want {
				t.Errorf("Accept of an honest first message with damage to %s = %s (%v), want %s", c.name, got, err, c.want)
			}
			p.backend.mu.Lock()
			tombstones, left := len(p.backend.tombstones), len(p.backend.staged[p.public.ID].OneTimePreKeys)
			p.backend.mu.Unlock()
			if err != nil && (tombstones != 0 || left != 2) {
				t.Errorf("the refused Accept left %d tombstones and %d stored prekeys, want 0 and 2", tombstones, left)
			}
			if err == nil && (tombstones != 1 || left != 1) {
				t.Errorf("the accepted message left %d tombstones and %d stored prekeys, want 1 and 1", tombstones, left)
			}
			// Damage to one entry leaves the prekey beside it usable; damage
			// to what the epoch's records were signed under does not.
			soundErr := p.accept(t, store, sound)
			if c.epochWide {
				if !errors.Is(soundErr, ake.ErrStore) {
					t.Errorf("Accept with the other prekey of an epoch with damage to %s = %v, want ErrStore", c.name, soundErr)
				}
			} else if soundErr != nil {
				t.Errorf("Accept with the prekey beside the one with damage to %s = %v", c.name, soundErr)
			}
		})
	}
}

// A reader of what the example backend publishes takes its copy under the
// backend's lock (publishedEpoch), because a consumption removes a record
// from the published list in place. A copy taken before a consumption is
// whole after it: the same records, each of which verifies. And a reader
// running while every prekey is consumed sees only whole lists; under the
// race detector the test also reports a reader that used the backend's own
// slice outside the lock.
func TestExampleBackendPublishedEpochIsACopyTakenUnderTheLock(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	more, err := p.manager.PrepareReplenishment(6)
	if err != nil {
		t.Fatal(err)
	}
	if err := more.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	whole := func(epoch prekey.PublicEpoch) error {
		seen := make(map[ake.OneTimePreKeyID]bool)
		for i, record := range epoch.OneTimePreKeys {
			if seen[record.ID] {
				return errors.New("a record is in the list twice")
			}
			seen[record.ID] = true
			if _, err := record.Verify(p.peer); err != nil {
				return fmt.Errorf("record %s, in place %d of %d, does not verify: %v", record.ID, i, len(epoch.OneTimePreKeys), err)
			}
		}
		return nil
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	defer func() {
		close(stop)
		readers.Wait()
	}()
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := whole(p.backend.publishedEpoch()); err != nil {
					t.Errorf("a list read while prekeys were being consumed: %v", err)
					return
				}
			}
		}()
	}
	all := p.backend.publishedEpoch()
	if len(all.OneTimePreKeys) != 8 {
		t.Fatalf("the backend publishes %d one-time prekeys, want 8", len(all.OneTimePreKeys))
	}
	// From the first to the last, so that every later record moves down.
	for i, record := range all.OneTimePreKeys {
		before := p.backend.publishedEpoch()
		if err := p.accept(t, store, record); err != nil {
			t.Fatalf("Accept with published prekey %d: %v", i, err)
		}
		if len(before.OneTimePreKeys) != 8-i || before.OneTimePreKeys[0].ID != record.ID {
			t.Errorf("the copy taken before consumption %d holds %d records, the first of them the consumed one %v; want %d and true",
				i, len(before.OneTimePreKeys), len(before.OneTimePreKeys) > 0 && before.OneTimePreKeys[0].ID == record.ID, 8-i)
		}
		if err := whole(before); err != nil {
			t.Errorf("the copy taken before consumption %d, read after it: %v", i, err)
		}
		if after := p.backend.publishedEpoch(); len(after.OneTimePreKeys) != 8-i-1 {
			t.Errorf("after consumption %d the backend publishes %d one-time prekeys, want %d", i, len(after.OneTimePreKeys), 8-i-1)
		}
	}
	if err := whole(all); err != nil {
		t.Errorf("the copy taken before any consumption, read after all: %v", err)
	}
}

// What the example backend publishes is what a directory hands out. Every
// published record verifies, those of a replenishment as those staged with
// the epoch, and shares no memory with the private epoch the backend
// stores, whose signatures are cleared when a prekey is consumed. A
// consumed prekey's record leaves the published list in the step that
// consumes it, so the directory hands out no prekey whose handshake the
// store would refuse, and the records that stay still verify.
func TestExampleBackendPublishesItsOwnCopiesAndStopsServingAConsumedOneTimePreKey(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	more, err := p.manager.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	replenished := more.Public()
	if err := more.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	all := append(append([]ake.OneTimePreKey(nil), p.public.OneTimePreKeys...), replenished...)

	// published returns the backend's published record of one prekey, with
	// the signature slice the backend holds.
	published := func(id ake.OneTimePreKeyID) (ake.OneTimePreKey, bool) {
		p.backend.mu.Lock()
		defer p.backend.mu.Unlock()
		for _, record := range p.backend.published.OneTimePreKeys {
			if record.ID == id {
				return record, true
			}
		}
		return ake.OneTimePreKey{}, false
	}
	checkServed := func(when string, want []ake.OneTimePreKey) {
		t.Helper()
		p.backend.mu.Lock()
		served := len(p.backend.published.OneTimePreKeys)
		p.backend.mu.Unlock()
		if served != len(want) {
			t.Errorf("%s the backend publishes %d one-time prekeys, want %d", when, served, len(want))
		}
		for _, record := range want {
			got, found := published(record.ID)
			if !found {
				t.Errorf("%s prekey %s, not consumed, is not published", when, record.ID)
				continue
			}
			if got.Digest() != record.Digest() {
				t.Errorf("%s the published record of prekey %s is not the one the manager made", when, record.ID)
			}
			if _, err := got.Verify(p.peer); err != nil {
				t.Errorf("%s the published record of prekey %s does not verify: %v", when, record.ID, err)
			}
			p.backend.mu.Lock()
			for _, key := range p.backend.staged[p.public.ID].OneTimePreKeys {
				if key.Record.ID == record.ID && &key.Record.Signature[0] == &got.Signature[0] {
					t.Errorf("%s the published record of prekey %s shares its signature with the stored private epoch", when, record.ID)
				}
			}
			p.backend.mu.Unlock()
		}
	}
	checkServed("before any consumption", all)

	// One prekey staged with the epoch and one of the replenishment.
	for name, record := range map[string]ake.OneTimePreKey{"staged": p.public.OneTimePreKeys[0], "replenished": replenished[0]} {
		held, _ := published(record.ID)
		if err := p.accept(t, store, record); err != nil {
			t.Fatalf("Accept with the %s prekey: %v", name, err)
		}
		if _, found := published(record.ID); found {
			t.Errorf("the %s prekey is consumed and its record is still published: an initiator handed it would be refused", name)
		}
		// The record a directory had read before the consumption is whole.
		if _, err := held.Verify(p.peer); err != nil {
			t.Errorf("the record of the %s prekey that was published before it was consumed does not verify afterwards: %v", name, err)
		}
	}
	rest := []ake.OneTimePreKey{p.public.OneTimePreKeys[1], replenished[1]}
	checkServed("after two were consumed", rest)
	for _, record := range rest {
		got, _ := published(record.ID)
		if err := p.accept(t, store, got); err != nil {
			t.Errorf("Accept with published prekey %s = %v", record.ID, err)
		}
	}
	checkServed("after all were consumed", nil)
}

// The one answer the example store reports as
// ake.ErrOneTimePreKeyUnavailable is that the backend holds no entry: for a
// prekey that was never staged and for an epoch that is not stored.
func TestExampleStoreReportsOnlyAMissingEntryAsUnavailable(t *testing.T) {
	ctx := context.Background()
	p := newExampleStoreParties(t)
	unknownKey, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	unknownEpoch, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	stored := p.public.OneTimePreKeys[0]
	for name, c := range map[string]struct {
		epoch ake.SignedPreKeyID
		id    ake.OneTimePreKeyID
	}{
		"a prekey that was never staged": {p.public.ID, unknownKey},
		"an epoch that is not stored":    {unknownEpoch, stored.ID},
	} {
		store := &backendStore{backend: p.backend, identity: p.bob, epoch: c.epoch}
		if _, err := store.Lookup(ctx, c.id); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Errorf("Lookup of %s = %v, want ErrOneTimePreKeyUnavailable", name, err)
		}
		if pair, err := store.TakeAndTombstone(ctx, c.id, stored.Digest()); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) || pair != nil {
			t.Errorf("TakeAndTombstone of %s = a pair %v, %v; want none and ErrOneTimePreKeyUnavailable", name, pair != nil, err)
		}
	}
	// The stored prekey is served, and was not consumed by the calls above.
	store := &backendStore{backend: p.backend, identity: p.bob, epoch: p.public.ID}
	if err := p.accept(t, store, stored); err != nil {
		t.Errorf("Accept with the stored prekey = %v", err)
	}
}
