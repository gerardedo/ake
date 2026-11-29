// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
)

// queueStore is the recipient's one-time prekey store. A production store is
// durable: it commits the tombstone before it returns the private key, and
// never lets a restore bring a consumed key back. The mutex serializes access
// to the maps and keeps the digest check, deletion and tombstone insertion
// atomic.
type queueStore struct {
	mu   sync.Mutex
	keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
	dead map[ake.OneTimePreKeyID]struct{}
}

var absentQueueOneTimePreKey = ake.OneTimePreKey{Signature: make([]byte, ake.SignatureSize)}

func copyAbsentQueueOneTimePreKey() ake.OneTimePreKey {
	record := absentQueueOneTimePreKey
	record.Signature = bytes.Clone(record.Signature)
	return record
}

func (s *queueStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	_, consumed := s.dead[id]
	if key == nil || consumed {
		return copyAbsentQueueOneTimePreKey(), ake.ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s *queueStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	_, consumed := s.dead[id]
	if key == nil || consumed {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	if public := key.Public(); public.Digest() != expected {
		return nil, errors.New("one-time prekey changed before consumption")
	}
	delete(s.keys, id)
	s.dead[id] = struct{}{} // a production store commits this durably first
	return key, nil
}

// One message to a recipient that is not running: the sender needs only the
// recipient's published bundle and one of its one-time prekeys, and the
// envelope waits in a queue as bytes.
func ExampleSealEnvelope() {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	const expectedAppInfo = "example-notices-v1"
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

	// Bob published these before he stopped.
	bobSPK, err := bob.NewSignedPreKey(ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		panic(err)
	}
	defer bobSPK.Zero()
	bobOTKs, err := bob.NewOneTimePreKeys(bobSPK, 1)
	if err != nil {
		panic(err)
	}
	bobBundle, err := ake.NewBundle(bob, bobSPK)
	if err != nil {
		panic(err)
	}
	store := &queueStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{bobOTKs[0].ID(): bobOTKs[0]},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}

	// Alice verifies what she fetched against the identity she trusts.
	peer, err := bobBundle.Verify(ake.VerifyOptions{
		Context: "example-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now.Add(time.Minute), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	record := bobOTKs[0].Public()
	otk, err := record.Verify(peer)
	if err != nil {
		panic(err)
	}

	// The second argument of the sealed record is associated data: Bob has
	// to supply the same value, here the name of the queue.
	envelope, err := ake.SealEnvelope(alice, peer, otk,
		ake.InitiateOptions{InitiatorID: "alice", AppInfo: expectedAppInfo},
		[]byte("config changed"), []byte("queue-7"))
	if err != nil {
		panic(err)
	}
	queued, err := envelope.Marshal()
	if err != nil {
		panic(err)
	}

	// Later, Bob is back. He reads who the envelope claims to be from and
	// which application info it carries, looks up the identity key he trusts
	// for that name, and selects the signed prekey the message names. None
	// of what he read is authenticated until OpenEnvelope succeeds.
	received, err := ake.UnmarshalEnvelope(queued)
	if err != nil {
		panic(err)
	}
	fmt.Println("claims to be from:", received.Message.InitiatorID)
	// Bob compares the unauthenticated route value with his locally configured
	// value. He never authorizes a sender-selected application info merely
	// because it came from the envelope.
	appInfo := received.AppInfo()
	if appInfo != expectedAppInfo {
		fmt.Println("not an envelope: refused")
		return
	}
	fmt.Println("application info:", appInfo)
	fmt.Println("names Bob's signed prekey:", received.Message.SignedPreKeyID == bobSPK.ID())
	open := func() ([]byte, error) {
		return ake.OpenEnvelope(ctx, bob, bobSPK, store, received, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: expectedAppInfo,
		}, []byte("queue-7"))
	}
	plaintext, err := open()
	if err != nil {
		panic(err)
	}
	fmt.Printf("opened: %s\n", plaintext)

	// A second delivery of the same bytes does not open.
	_, err = open()
	fmt.Println("second copy refused:", errors.Is(err, ake.ErrAuthentication))

	// Output:
	// claims to be from: alice
	// application info: example-notices-v1
	// names Bob's signed prekey: true
	// opened: config changed
	// second copy refused: true
}
