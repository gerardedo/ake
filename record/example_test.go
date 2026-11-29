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

// exampleOneTimeStore is the minimum in-memory handoff needed to construct
// confirmed ake Sessions for these record-layer examples. Production stores
// must implement the durable tombstone contract documented by ake.
type exampleOneTimeStore struct {
	key        *ake.OneTimePreKeyPair
	tombstones map[ake.OneTimePreKeyID]struct{}
}

func (s *exampleOneTimeStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	if _, dead := s.tombstones[id]; dead {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	if s.key == nil || s.key.ID() != id {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return s.key.Public(), nil
}

func (s *exampleOneTimeStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, digest ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	if s.key == nil || s.key.ID() != id {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	public := s.key.Public()
	if public.Digest() != digest {
		return nil, errors.New("example store: one-time prekey changed before consumption")
	}
	key := s.key
	if s.tombstones == nil {
		s.tombstones = make(map[ake.OneTimePreKeyID]struct{})
	}
	s.tombstones[id] = struct{}{} // a production store commits this durably
	s.key = nil
	return key, nil
}

func exampleSessionPairWithIdentities(alice, bob *ake.Identity, appInfo string) (initiator, responder *ake.Session, cleanup func(), err error) {
	var spk *ake.SignedPreKeyPair
	var otk *ake.OneTimePreKeyPair
	cleanup = func() {
		if initiator != nil {
			initiator.Zero()
		}
		if responder != nil {
			responder.Zero()
		}
		if otk != nil {
			otk.Zero()
		}
		if spk != nil {
			spk.Zero()
		}
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	now := time.Unix(1_800_000_000, 0).UTC()
	params := ake.SignParams{Context: "record-example-v1", PartyID: "bob", Timestamp: now}
	spk, err = bob.NewSignedPreKey(params)
	if err != nil {
		return nil, nil, cleanup, err
	}
	otks, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		return nil, nil, cleanup, err
	}
	otk = otks[0]
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		return nil, nil, cleanup, err
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID,
		ExpectedIdentity: bob.Public(), Now: now.Add(time.Second),
		MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	record := otk.Public()
	verifiedOTK, err := record.Verify(peer)
	if err != nil {
		return nil, nil, cleanup, err
	}
	initiator, initial, err := ake.Initiate(alice, peer, verifiedOTK, ake.InitiateOptions{
		InitiatorID: "alice", AppInfo: appInfo,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	pending, err := ake.Accept(context.Background(), bob, spk, &exampleOneTimeStore{
		key: otk, tombstones: make(map[ake.OneTimePreKeyID]struct{}),
	}, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	defer pending.Zero()
	nonce, ciphertext, err := initiator.Seal([]byte("confirm"), nil)
	if err != nil {
		return nil, nil, cleanup, err
	}
	responder, _, err = pending.Open(nonce, ciphertext, nil)
	if err != nil {
		return nil, nil, cleanup, err
	}
	replyNonce, replyCiphertext, err := responder.Seal([]byte("confirmed"), nil)
	if err != nil {
		return nil, nil, cleanup, err
	}
	if _, err = initiator.Open(replyNonce, replyCiphertext, nil); err != nil {
		return nil, nil, cleanup, err
	}
	return initiator, responder, cleanup, nil
}

// exampleSessionPair performs the root package's confirmed handshake. It keeps
// the record examples focused on the handoff from authenticated Sessions; see
// ake.Example for the same setup with the persistence decisions explained.
func exampleSessionPair(appInfo string) (initiator, responder *ake.Session, cleanup func(), err error) {
	alice, err := ake.NewIdentity()
	if err != nil {
		return nil, nil, nil, err
	}
	bob, err := ake.NewIdentity()
	if err != nil {
		alice.Zero()
		return nil, nil, nil, err
	}
	initiator, responder, sessionCleanup, err := exampleSessionPairWithIdentities(alice, bob, appInfo)
	cleanup = func() {
		if sessionCleanup != nil {
			sessionCleanup()
		}
		alice.Zero()
		bob.Zero()
	}
	if err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	return initiator, responder, cleanup, nil
}

// Example shows the confirmed Session handoff and bidirectional record use.
// NewChannel consumes each Session so the same root cannot restart at epoch
// zero.
func Example() {
	aliceSession, bobSession, cleanup, err := exampleSessionPair("record-example/channel-7")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer bob.Zero()

	aad := []byte("channel-7")
	wire, err := alice.Seal([]byte("hello"), aad)
	if err != nil {
		panic(err)
	}
	plaintext, err := bob.Open(wire, aad)
	if err != nil {
		panic(err)
	}
	reply, err := bob.Seal([]byte("hello back"), aad)
	if err != nil {
		panic(err)
	}
	replyPlaintext, err := alice.Open(reply, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	fmt.Println(string(replyPlaintext))

	// Output:
	// hello
	// hello back
}
