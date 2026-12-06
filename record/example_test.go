// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// exampleOneTimeStore is the one-time prekey store of every example in this
// package: the store of one endpoint, in the memory of this one process. Its
// lock is the one authority over the keys and the tombstones. Every lookup
// and every take reads both under it, and a take compares the digest and
// records the tombstone under it too, so two Accepts of one handshake on two
// goroutines consume its one-time prekey once: the second take finds the
// tombstone. That holds within this process and nowhere else. Receivers
// that run in several processes, or restart, keep the keys and the
// tombstones in one durable store that every one of them uses, and the take
// commits the tombstone there before it returns the pair, as the
// ake.OneTimePreKeyStore contract requires.
//
// A tombstone decides: an id in dead is unavailable to Lookup and to
// TakeAndTombstone even where keys still holds a pair for it, as after a
// restore that brought an older copy of the keys back and kept the
// tombstones. Lookup answers a sender that nothing has authenticated yet,
// so a miss costs what a hit costs: the same two map reads, then a copy of a
// record of the same size.
type exampleOneTimeStore struct {
	mu   sync.Mutex
	keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
	dead map[ake.OneTimePreKeyID]struct{}
}

// newExampleOneTimeStore returns a store that holds keys and owns them until
// a take hands one over or Zero destroys them.
func newExampleOneTimeStore(keys ...*ake.OneTimePreKeyPair) *exampleOneTimeStore {
	s := &exampleOneTimeStore{
		keys: make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair, len(keys)),
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	s.add(keys...)
	return s
}

// add gives the store more one-time prekeys to own.
func (s *exampleOneTimeStore) add(keys ...*ake.OneTimePreKeyPair) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		s.keys[key.ID()] = key
	}
}

// absentExampleOneTimePreKey stands in for the record of an id the store
// does not hold. Its signature has the length every stored record's has.
var absentExampleOneTimePreKey = ake.OneTimePreKey{Signature: make([]byte, ake.SignatureSize)}

// live returns the pair stored for id, or nil when there is none or id is
// tombstoned. It reads keys once and dead once before it chooses, whatever
// the answer. The caller holds s.mu.
func (s *exampleOneTimeStore) live(id ake.OneTimePreKeyID) *ake.OneTimePreKeyPair {
	key := s.keys[id]
	_, dead := s.dead[id]
	if dead {
		return nil
	}
	return key
}

func (s *exampleOneTimeStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.live(id)
	// The copy is made before the answer is chosen, so that a miss costs it
	// too.
	var record ake.OneTimePreKey
	if key != nil {
		record = key.Public()
	} else {
		record = absentExampleOneTimePreKey
		record.Signature = bytes.Clone(record.Signature)
	}
	if key == nil {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return record, nil
}

func (s *exampleOneTimeStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.live(id)
	if key == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	if public := key.Public(); public.Digest() != expected {
		return nil, errors.New("example store: one-time prekey changed before consumption")
	}
	s.dead[id] = struct{}{} // a durable store commits the tombstone first
	delete(s.keys, id)
	return key, nil
}

// Zero destroys every one-time prekey the store still holds, those that no
// take handed over, and keeps the tombstones.
func (s *exampleOneTimeStore) Zero() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, key := range s.keys {
		key.Zero()
		delete(s.keys, id)
	}
}

// examplePendingPairWithIdentities runs the handshake shown in the package
// example of package ake up to the responder's Accept, between two
// identities the caller keeps: alice initiates toward bob's signed prekey and
// one of his one-time prekeys. It returns Alice's Session and Bob's
// PendingSession, which the first record Alice seals confirms, and a cleanup
// that zeroes them and the prekeys, whatever the caller has consumed. On an
// error it has zeroed everything already and returns no cleanup.
func examplePendingPairWithIdentities(alice, bob *ake.Identity, appInfo string) (*ake.Session, *ake.PendingSession, func(), error) {
	// Each handle is registered as soon as it is made, in a list of its own,
	// so a failure at any later step releases what came before it.
	var owned []func()
	cleanup := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			owned[i]()
		}
	}
	fail := func(err error) (*ake.Session, *ake.PendingSession, func(), error) {
		cleanup()
		return nil, nil, nil, err
	}

	now := time.Unix(1_800_000_000, 0).UTC()
	params := ake.SignParams{Context: "record-example-v1", PartyID: "bob", Timestamp: now}
	spk, err := bob.NewSignedPreKey(params)
	if err != nil {
		return fail(err)
	}
	owned = append(owned, spk.Zero)
	otks, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		return fail(err)
	}
	store := newExampleOneTimeStore(otks...)
	owned = append(owned, store.Zero)
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		return fail(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID,
		ExpectedIdentity: bob.Public(), Now: now.Add(time.Second),
		MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		return fail(err)
	}
	record := otks[0].Public()
	verifiedOTK, err := record.Verify(peer)
	if err != nil {
		return fail(err)
	}
	initiator, initial, err := ake.Initiate(alice, peer, verifiedOTK, ake.InitiateOptions{
		InitiatorID: "alice", AppInfo: appInfo,
	})
	if err != nil {
		return fail(err)
	}
	owned = append(owned, initiator.Zero)
	pending, err := ake.Accept(context.Background(), bob, spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		return fail(err)
	}
	owned = append(owned, pending.Zero)
	return initiator, pending, cleanup, nil
}

// exampleSessionPairWithIdentities runs the confirmed handshake shown in the
// package example of package ake, between two identities the caller keeps:
// Bob opens Alice's first record and Alice opens Bob's reply, so each end
// has confirmed the other. The cleanup and the errors are those of
// examplePendingPairWithIdentities.
func exampleSessionPairWithIdentities(alice, bob *ake.Identity, appInfo string) (*ake.Session, *ake.Session, func(), error) {
	initiator, pending, pendingCleanup, err := examplePendingPairWithIdentities(alice, bob, appInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	var responder *ake.Session
	cleanup := func() {
		responder.Zero()
		pendingCleanup()
	}
	fail := func(err error) (*ake.Session, *ake.Session, func(), error) {
		cleanup()
		return nil, nil, nil, err
	}
	nonce, ciphertext, err := initiator.Seal([]byte("confirm"), nil)
	if err != nil {
		return fail(err)
	}
	opened, _, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		return fail(err)
	}
	responder = opened
	replyNonce, replyCiphertext, err := responder.Seal([]byte("confirmed"), nil)
	if err != nil {
		return fail(err)
	}
	if _, err := initiator.Open(replyNonce, replyCiphertext, nil); err != nil {
		return fail(err)
	}
	return initiator, responder, cleanup, nil
}

// exampleSessionPair is exampleSessionPairWithIdentities between two
// identities of its own, which its cleanup also zeroes. It keeps the record
// examples focused on the handoff from authenticated Sessions; see
// ake.Example for the same setup with the persistence decisions explained.
func exampleSessionPair(appInfo string) (*ake.Session, *ake.Session, func(), error) {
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
	if err != nil {
		alice.Zero()
		bob.Zero()
		return nil, nil, nil, err
	}
	cleanup := func() {
		sessionCleanup()
		alice.Zero()
		bob.Zero()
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
