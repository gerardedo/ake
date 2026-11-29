// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// backendStore serves ake.Accept from the same backend the Manager stages
// into, for one signed-prekey epoch.
//
// memoryBackend, used here and by ExampleManager, is not shown on this page:
// it is this package's in-memory example of a prekey.Backend, in
// example_test.go in the repository. It keeps each staged epoch's private
// records in a map, and an index of where each one-time prekey is by its
// id; lookupOneTimePreKey finds the entry through the index, in the same
// steps for an id that is stored and for one that is not, and returns a
// copy of the public record of a stored one-time prekey, as it is stored,
// and takeOneTimePreKey
// consumes one: under the backend's lock it rebuilds the private pair,
// records the tombstone and removes the prekey's X25519 private key and
// ML-KEM seed from the stored epoch, so a consumed prekey is in nothing the
// backend keeps. A production backend is durable, encrypts what it stores,
// and does the same in one transaction.
//
// Both methods report ake.ErrOneTimePreKeyUnavailable for one answer of the
// backend only: it holds no entry for the prekey, which errNoOneTimePreKey
// says. Every other error is passed on as it is, and Accept reports it as
// ake.ErrStore.
//
// Lookup does no work on the record it returns. Accept calls it before the
// sender is authenticated. For same-shape inputs, Accept builds the same
// transcript shape and calls both signature-component verifiers whether the
// named prekey is stored or absent, but it does not promise equal work or
// timing; a
// Lookup that verified what it read would undo that, and would do it under
// the backend's lock for any sender. What an honest sender is answered when
// a stored entry is damaged therefore depends on which part is damaged:
//
//   - a record whose signature is not the identity's: ake.ErrStore, from
//     Accept, which verifies the record once the sender's signature has
//     verified;
//   - a record whose own id field is not the id its entry is indexed
//     under: ake.ErrStore, from Accept, which was handed a record that is
//     not the one it asked for;
//   - a stored X25519 private key or ML-KEM seed that does not rebuild the
//     pair of the record, or a stored public key, context, party or
//     timestamp of the signed prekey under which the record does not
//     restore: ake.ErrStore, from TakeAndTombstone, which also refuses, by
//     its digest, a record that is not the one Lookup returned;
//   - a record whose X25519 or ML-KEM public key or signed-prekey id is not
//     the one that was published: ake.ErrAuthentication, as for a forgery.
//     The sender signed the published record, and Accept checks that
//     signature against the stored one first;
//   - an entry that is lost, or that the index does not name:
//     ake.ErrAuthentication. An entry that is not found reads as a prekey
//     that was consumed, and only the durable tombstones tell the two
//     apart;
//   - damage that leaves the pair as it was is not noticed, and the message
//     is accepted: bytes 32 to 63 of the ML-KEM seed, which the public key
//     does not depend on, and the bits of the X25519 private key that
//     clamping sets. The stored private key and signature of the signed
//     prekey and the ID field of the stored epoch are not read by the
//     store at all: they serve a restart, not a message.
//
// So the store reports part of the damage and answers an honest sender as
// a forger for another part. A store that is to detect damage to what it
// keeps protects its integrity at rest, with an authenticated encryption
// of each entry or a checksum the storage engine verifies when it reads,
// and does not verify signatures for each message.
type backendStore struct {
	backend  *memoryBackend
	identity *ake.Identity
	epoch    ake.SignedPreKeyID
}

// Lookup returns the stored public record as it is stored. The sender is
// not authenticated when Accept calls it, so it verifies nothing and
// rebuilds no private key: Accept verifies the record after the sender's
// signature.
func (s *backendStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	record, err := s.backend.lookupOneTimePreKey(s.epoch, id)
	if errors.Is(err, errNoOneTimePreKey) {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return record, err
}

// TakeAndTombstone consumes the prekey and returns its private pair.
func (s *backendStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	pair, err := s.backend.takeOneTimePreKey(s.identity, s.epoch, id, expected)
	if errors.Is(err, errNoOneTimePreKey) {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	return pair, err
}

// A handshake built before a rotation names the previous signed prekey. The
// responder selects the key by the id in the message and runs ake.Accept
// inside the callback, which keeps that epoch alive until Accept returns.
func ExampleManager_WithSignedPreKey() {
	ctx := context.Background()
	bob, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer bob.Zero()
	alice, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		panic(err)
	}
	defer manager.Close()

	publish := func(params ake.SignParams) prekey.PublicEpoch {
		rotation, err := manager.PrepareRotation(params, 2)
		if err != nil {
			panic(err)
		}
		public := rotation.Public()
		if err := rotation.Stage(ctx); err != nil {
			panic(err)
		}
		if err := rotation.Publish(ctx); err != nil {
			panic(err)
		}
		return public
	}
	params := ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second)}
	first := publish(params)

	// Alice builds her handshake from the first epoch.
	peer, err := first.Bundle.Verify(ake.VerifyOptions{
		Context: "example-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: time.Now(), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	otk, err := first.OneTimePreKeys[0].Verify(peer)
	if err != nil {
		panic(err)
	}
	session, initial, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-session-v1"})
	if err != nil {
		panic(err)
	}
	defer session.Zero()

	// Bob rotates before her message arrives.
	params.Timestamp = params.Timestamp.Add(time.Second)
	second := publish(params)
	fmt.Println("message names the current epoch:", initial.SignedPreKeyID == second.ID)

	accept := func() error {
		return manager.WithSignedPreKey(initial.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
			store := &backendStore{backend: backend, identity: bob, epoch: initial.SignedPreKeyID}
			pending, err := ake.Accept(ctx, bob, spk, store, initial, ake.AcceptOptions{
				ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "example-session-v1",
			})
			if err != nil {
				return err
			}
			pending.Zero() // a real responder keeps it and opens the first record
			return nil
		})
	}
	fmt.Println("accepted with the previous epoch:", accept() == nil)

	// Once the previous epoch is retired, a message that names it can no
	// longer be accepted. Answer the peer as for any failed authentication.
	if err := manager.RetirePrevious(ctx); err != nil {
		panic(err)
	}
	fmt.Println("after retirement:", errors.Is(accept(), prekey.ErrEpochUnavailable))

	// Output:
	// message names the current epoch: false
	// accepted with the previous epoch: true
	// after retirement: true
}
