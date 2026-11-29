// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// purposeStore holds the responder's single one-time prekey for this
// example. A production store commits the consumption durably, as the
// ake.OneTimePreKeyStore contract requires.
type purposeStore struct{ key *ake.OneTimePreKeyPair }

func (s *purposeStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	if s.key == nil || s.key.ID() != id {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return s.key.Public(), nil
}

func (s *purposeStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	if s.key == nil || s.key.ID() != id {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	if public := s.key.Public(); public.Digest() != expected {
		return nil, errors.New("one-time prekey changed before consumption")
	}
	key := s.key
	s.key = nil
	return key, nil
}

// The first record of a handshake says what the handshake is for, so that a
// responder which already has a Channel for this peer knows whether to add a
// rekey candidate to it or to make a new one. The handshake's own key
// authenticates the statement, and opening it is the handshake's key
// confirmation.
func ExampleSealHandshakePurpose() {
	now := time.Unix(1_800_000_000, 0).UTC()
	alice, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer bob.Zero()

	// Bob publishes a signed prekey and a one-time prekey; Alice verifies
	// them against the identity she trusts for Bob.
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		panic(err)
	}
	defer spk.Zero()
	otks, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		panic(err)
	}
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		panic(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: "example-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	public := otks[0].Public()
	otk, err := public.Verify(peer)
	if err != nil {
		panic(err)
	}

	// Initiator: the handshake, then its purpose as the first record. Both
	// go to the responder together.
	session, initial, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "example-channel-v1"})
	if err != nil {
		panic(err)
	}
	defer session.Zero()
	nonce, ciphertext, err := record.SealHandshakePurpose(session, record.PurposeRekey)
	if err != nil {
		panic(err)
	}

	// Responder: accept the handshake, then open the purpose.
	pending, err := ake.Accept(context.Background(), bob, spk, &purposeStore{key: otks[0]}, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "example-channel-v1",
	})
	if err != nil {
		panic(err)
	}
	defer pending.Zero()
	confirmed, purpose, err := record.OpenHandshakePurpose(pending, nonce, ciphertext)
	if err != nil {
		panic(err)
	}
	defer confirmed.Zero()
	switch purpose {
	case record.PurposeRekey:
		fmt.Println("rekey: give the Session to Driver.AddHandshake")
	case record.PurposeNewChannel:
		fmt.Println("new channel: make a Channel from the Session")
	}

	// Output:
	// rekey: give the Session to Driver.AddHandshake
}
