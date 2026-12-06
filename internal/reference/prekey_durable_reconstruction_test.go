// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
	"testing"

	"edo.dev/ake"
)

// durablePreKeyTarget is public material that identifies one private prekey.
// A signed prekey has no ML-KEM half.
type durablePreKeyTarget struct {
	name    string
	oneTime bool
	x25519  *ake.X25519PublicKey
	mlkem   *ake.MLKEMEncapsulationKey
}

func durableSignedPreKeyTarget(name string, public ake.X25519PublicKey) durablePreKeyTarget {
	return durablePreKeyTarget{name: name, x25519: &public}
}

func durableOneTimePreKeyTargets(name string, record ake.OneTimePreKey) []durablePreKeyTarget {
	x25519, mlkem := record.X25519, record.MLKEM
	return []durablePreKeyTarget{
		{name: name + " X25519 private key", oneTime: true, x25519: &x25519},
		{name: name + " ML-KEM private key", oneTime: true, mlkem: &mlkem},
	}
}

// durablePreKeyMatches reports which public targets a private pair can
// reconstruct. The public derivations are the oracle: the search does not
// compare a candidate with a retained copy of its private bytes.
func durablePreKeyMatches(t *testing.T, oneTime bool, x25519 ake.X25519PrivateKey, mlkemSeed ake.MLKEMSeed, targets []durablePreKeyTarget) map[string]struct{} {
	t.Helper()
	matches := make(map[string]struct{})
	xkey, err := ecdh.X25519().NewPrivateKey(x25519[:])
	if err != nil {
		t.Fatalf("rebuild X25519 private key: %v", err)
	}
	xpublic := xkey.PublicKey().Bytes()
	var mlkemPublic []byte
	if mlkemSeed != nil {
		dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
		if err != nil {
			t.Fatalf("rebuild ML-KEM private key: %v", err)
		}
		mlkemPublic = dk.EncapsulationKey().Bytes()
	}
	for _, target := range targets {
		if target.oneTime != oneTime {
			continue
		}
		if target.x25519 != nil && !bytes.Equal(xpublic, target.x25519[:]) {
			continue
		}
		if target.mlkem != nil && !bytes.Equal(mlkemPublic, target.mlkem[:]) {
			continue
		}
		matches[target.name] = struct{}{}
	}
	return matches
}

// durableBackendMatches rebuilds public keys from every private key the
// backend can still reach. It visits both indexes deliberately: the same pair
// normally occurs in an epoch and in otks, and a stale entry in either is a
// durable copy for this in-memory reference backend.
func durableBackendMatches(t *testing.T, backend *partyBackend, targets []durablePreKeyTarget) map[string]struct{} {
	t.Helper()
	backend.mu.Lock()
	defer backend.mu.Unlock()
	matches := make(map[string]struct{})
	merge := func(found map[string]struct{}) {
		for name := range found {
			matches[name] = struct{}{}
		}
	}
	readOneTime := func(key *ake.OneTimePreKeyPair) {
		x25519, seed, err := key.Private()
		if err != nil {
			if errors.Is(err, ake.ErrZeroed) {
				return
			}
			t.Fatalf("read stored one-time prekey: %v", err)
		}
		defer clear(x25519[:])
		defer clear(seed)
		merge(durablePreKeyMatches(t, true, x25519, seed, targets))
	}
	for _, epoch := range backend.epochs {
		if epoch.spk != nil {
			private, err := epoch.spk.Private()
			if err != nil {
				if !errors.Is(err, ake.ErrZeroed) {
					t.Fatalf("read stored signed prekey: %v", err)
				}
			} else {
				merge(durablePreKeyMatches(t, false, private, nil, targets))
				clear(private[:])
			}
		}
		for _, key := range epoch.otks {
			readOneTime(key)
		}
	}
	for _, key := range backend.otks {
		readOneTime(key)
	}
	return matches
}

// durableBackendRetains reports old pair objects that remain reachable from
// either backend index. This structural check complements the public-key
// reconstruction oracle: OneTimePreKeyPair.Private fails closed if either
// private half was cleared, so an accidentally retained other half would not
// be observable through that method. At these lifecycle boundaries the
// reference backend keeps no pair object at all, zeroed or otherwise.
func durableBackendRetains(backend *partyBackend, targets []durablePreKeyTarget) map[string]struct{} {
	backend.mu.Lock()
	defer backend.mu.Unlock()
	retained := make(map[string]struct{})
	checkSigned := func(key *ake.SignedPreKeyPair) {
		if key == nil {
			return
		}
		public, _ := key.Public()
		for _, target := range targets {
			if !target.oneTime && target.x25519 != nil && public == *target.x25519 {
				retained[target.name] = struct{}{}
			}
		}
	}
	checkOneTime := func(key *ake.OneTimePreKeyPair) {
		if key == nil {
			return
		}
		public := key.Public()
		for _, target := range targets {
			if !target.oneTime {
				continue
			}
			if target.x25519 != nil && public.X25519 == *target.x25519 {
				retained[target.name] = struct{}{}
			}
			if target.mlkem != nil && public.MLKEM == *target.mlkem {
				retained[target.name] = struct{}{}
			}
		}
	}
	for _, epoch := range backend.epochs {
		checkSigned(epoch.spk)
		for _, key := range epoch.otks {
			checkOneTime(key)
		}
	}
	for _, key := range backend.otks {
		checkOneTime(key)
	}
	return retained
}

func requireDurableTargetsPresent(t *testing.T, backend *partyBackend, targets []durablePreKeyTarget) {
	t.Helper()
	found := durableBackendMatches(t, backend, targets)
	retained := durableBackendRetains(backend, targets)
	for _, target := range targets {
		if _, ok := found[target.name]; !ok {
			t.Errorf("the positive-control durable state cannot reconstruct %s", target.name)
		}
		if _, ok := retained[target.name]; !ok {
			t.Errorf("the positive-control durable state cannot locate the pair that holds %s", target.name)
		}
	}
}

func requireDurableTargetsAbsent(t *testing.T, backend *partyBackend, targets []durablePreKeyTarget) {
	t.Helper()
	for name := range durableBackendMatches(t, backend, targets) {
		t.Errorf("durable state still reconstructs %s", name)
	}
	for name := range durableBackendRetains(backend, targets) {
		t.Errorf("durable state still retains the pair that held %s", name)
	}
}

// A consumed one-time prekey, an unreserved key removed during publication, a
// retired epoch, a discarded unpublished candidate and a closed backend leave
// no private key in the durable state of the reference backend that
// reconstructs their authenticated public prekeys. Each case first proves
// that the same public-only oracle finds the live key.
func TestDurableStateCannotReconstructOldPreKeys(t *testing.T) {
	t.Run("consumed one-time prekey", func(t *testing.T) {
		dir := NewDirectory()
		alice := newTestParty(t, "alice", dir)
		bob := newTestParty(t, "bob", dir)
		trustPair(t, alice, bob)
		if err := alice.Publish(1); err != nil {
			t.Fatal(err)
		}
		if err := bob.Publish(2); err != nil {
			t.Fatal(err)
		}
		envelope, err := alice.Send("bob", []byte("durable-state reconstruction probe"))
		if err != nil {
			t.Fatal(err)
		}
		initial, err := ake.UnmarshalInitialMessage(envelope.InitialMessage)
		if err != nil {
			t.Fatal(err)
		}
		record, err := bob.backend.Lookup(context.Background(), initial.OneTimePreKeyID)
		if err != nil {
			t.Fatal(err)
		}
		targets := durableOneTimePreKeyTargets("the consumed one-time prekey's", record)
		requireDurableTargetsPresent(t, bob.backend, targets)

		plaintext, err := bob.Receive(envelope)
		if err != nil || string(plaintext) != "durable-state reconstruction probe" {
			t.Fatalf("Receive = %q, %v", plaintext, err)
		}
		requireDurableTargetsAbsent(t, bob.backend, targets)
		if !bob.backend.isTombstoned(initial.OneTimePreKeyID) {
			t.Fatal("the consumed one-time prekey has no tombstone")
		}
	})

	t.Run("unreserved key removed during publication", func(t *testing.T) {
		party, _ := publishedParty(t, 2)
		oldID := party.prekeys.CurrentID()
		party.backend.mu.Lock()
		old := party.backend.epochs[oldID]
		if old == nil {
			party.backend.mu.Unlock()
			t.Fatal("the published epoch is not stored")
		}
		var targets []durablePreKeyTarget
		var ids []ake.OneTimePreKeyID
		for id, key := range old.otks {
			name := fmt.Sprintf("unreserved old-epoch one-time prekey %v's", id)
			targets = append(targets, durableOneTimePreKeyTargets(name, key.Public())...)
			ids = append(ids, id)
		}
		party.backend.mu.Unlock()
		requireDurableTargetsPresent(t, party.backend, targets)
		if err := party.RotateSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsAbsent(t, party.backend, targets)
		for _, id := range ids {
			if !party.backend.isTombstoned(id) {
				t.Errorf("unreserved old-epoch one-time prekey %s has no tombstone", id)
			}
		}
	})

	t.Run("retired epoch", func(t *testing.T) {
		party, _ := publishedParty(t, 3)
		oldID := party.prekeys.CurrentID()
		party.backend.mu.Lock()
		old := party.backend.epochs[oldID]
		if old == nil {
			party.backend.mu.Unlock()
			t.Fatal("the published epoch is not stored")
		}
		targets := []durablePreKeyTarget{durableSignedPreKeyTarget("the retired signed prekey", old.bundle.SignedPreKey)}
		party.backend.mu.Unlock()

		// Fetch reserves one old-epoch OTK, so publication of the successor
		// leaves it live through the grace window and retirement, rather than
		// publication itself, is the boundary under test.
		_, wire, err := party.dir.FetchForHandshake(party.ID)
		if err != nil {
			t.Fatal(err)
		}
		record, err := ake.UnmarshalOneTimePreKey(wire)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, durableOneTimePreKeyTargets("the retired epoch's reserved one-time prekey's", *record)...)
		if err := party.RotateSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsPresent(t, party.backend, targets)
		if err := party.DropPreviousSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsAbsent(t, party.backend, targets)
		if !party.backend.isTombstoned(record.ID) {
			t.Fatal("the retired one-time prekey has no tombstone")
		}
	})

	t.Run("discarded unpublished candidate", func(t *testing.T) {
		party, err := NewParty("receiver", NewDirectory())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := party.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
		params, err := party.nextSignParams()
		if err != nil {
			t.Fatal(err)
		}
		rotation, err := party.prekeys.PrepareRotation(params, 2)
		if err != nil {
			t.Fatal(err)
		}
		public := rotation.Public()
		targets := []durablePreKeyTarget{durableSignedPreKeyTarget("the discarded signed prekey", public.Bundle.SignedPreKey)}
		for i, record := range public.OneTimePreKeys {
			targets = append(targets, durableOneTimePreKeyTargets("discarded one-time prekey "+string(rune('1'+i))+"'s", record)...)
		}
		if err := rotation.Stage(context.Background()); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsPresent(t, party.backend, targets)
		if err := rotation.Abort(context.Background()); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsAbsent(t, party.backend, targets)
		party.backend.mu.Lock()
		_, kept := party.backend.epochs[public.ID]
		party.backend.mu.Unlock()
		if kept {
			t.Fatal("the backend kept the discarded epoch")
		}
	})

	t.Run("closed backend", func(t *testing.T) {
		party, _ := publishedParty(t, 2)
		backend := party.backend
		id := party.prekeys.CurrentID()
		backend.mu.Lock()
		epoch := backend.epochs[id]
		if epoch == nil {
			backend.mu.Unlock()
			t.Fatal("the published epoch is not stored")
		}
		targets := []durablePreKeyTarget{durableSignedPreKeyTarget("the closed backend's signed prekey", epoch.bundle.SignedPreKey)}
		for keyID, key := range epoch.otks {
			name := fmt.Sprintf("the closed backend's one-time prekey %v's", keyID)
			targets = append(targets, durableOneTimePreKeyTargets(name, key.Public())...)
		}
		backend.mu.Unlock()
		requireDurableTargetsPresent(t, backend, targets)
		if err := party.Close(); err != nil {
			t.Fatal(err)
		}
		requireDurableTargetsAbsent(t, backend, targets)
	})
}
