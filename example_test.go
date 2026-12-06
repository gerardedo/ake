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
	"edo.dev/ake/record"
)

// exampleStore keeps one-time prekeys in memory. A tombstone decides: an
// identifier in dead is unavailable to Lookup and to TakeAndTombstone even
// when keys holds a record for it, as it does after a restore that brought
// an older copy of the keys back and kept the tombstones.
//
// Its lock is the one authority over the keys and the tombstones: a lookup
// and a take read both under it, and a take compares the digest and records
// the tombstone under it too, so two Accepts of one message on two
// goroutines consume its one-time prekey once. That holds within this
// process and nowhere else. Receivers that run in several processes, or
// restart, keep the keys and the tombstones in one durable store that every
// one of them uses, and the take commits the tombstone there before it
// returns the pair.
type exampleStore struct {
	mu   sync.Mutex
	keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
	dead map[ake.OneTimePreKeyID]struct{}
	// keyReads and deadReads count the reads of the two maps, for the test
	// that compares the steps of a lookup. recordCopies counts the
	// same-sized record copies made after those reads.
	keyReads, deadReads, recordCopies int
}

var absentExampleOneTimePreKey = ake.OneTimePreKey{Signature: make([]byte, ake.SignatureSize)}

func copyAbsentExampleOneTimePreKey() ake.OneTimePreKey {
	record := absentExampleOneTimePreKey
	record.Signature = bytes.Clone(record.Signature)
	return record
}

// live returns the pair for id, or nil when there is none or id was
// consumed. It reads keys once and dead once before it chooses, so that an
// id that is stored, one that is absent and one that was consumed cost the
// same two reads: Lookup answers a sender that nothing has authenticated
// yet, who could otherwise tell the three apart by the time it takes. The
// caller holds s.mu.
func (s *exampleStore) live(id ake.OneTimePreKeyID) *ake.OneTimePreKeyPair {
	key := s.keys[id]
	s.keyReads++
	_, consumed := s.dead[id]
	s.deadReads++
	if consumed {
		return nil
	}
	return key
}

func (s *exampleStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.live(id)
	s.recordCopies++
	if key == nil {
		return copyAbsentExampleOneTimePreKey(), ake.ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s *exampleStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.live(id)
	if key == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	public := key.Public()
	if public.Digest() != expected {
		return nil, errors.New("example: one-time prekey changed before consumption")
	}
	delete(s.keys, id)
	s.dead[id] = struct{}{} // a production store commits this durably first
	return key, nil
}

func Example() {
	ctx := context.Background()
	publicationContext := "example-spk-v1"
	sessionInfo := "example-session-v1"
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
	bobSPK, err := bob.NewSignedPreKey(ake.SignParams{
		Context: publicationContext, PartyID: "bob", Timestamp: now,
	})
	if err != nil {
		panic(err)
	}
	defer bobSPK.Zero()
	bobOTKs, err := bob.NewOneTimePreKeys(bobSPK, 2)
	if err != nil {
		panic(err)
	}
	defer func() {
		for _, key := range bobOTKs {
			key.Zero()
		}
	}()
	bobBundle, err := ake.NewBundle(bob, bobSPK)
	if err != nil {
		panic(err)
	}

	// The application already trusts Bob's identity key. Verification also
	// enforces party binding and bundle freshness, then returns an immutable
	// handshake input.
	verifiedBundle, err := bobBundle.Verify(ake.VerifyOptions{
		Context: publicationContext, ExpectedPartyID: "bob",
		ExpectedIdentity: bob.Public(), Now: now.Add(time.Second),
		MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	bobOTK := bobOTKs[0].Public()
	verifiedOTK, err := bobOTK.Verify(verifiedBundle)
	if err != nil {
		panic(err)
	}

	aliceSession, initial, err := ake.Initiate(alice, verifiedBundle, verifiedOTK, ake.InitiateOptions{InitiatorID: "alice", AppInfo: sessionInfo})
	if err != nil {
		panic(err)
	}
	defer aliceSession.Zero()
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{
			bobOTKs[0].ID(): bobOTKs[0],
			bobOTKs[1].ID(): bobOTKs[1],
		},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	// Bob has independently resolved and trusted Alice's identity key before
	// asking ake to authenticate the initial message against that binding.
	pending, err := ake.Accept(ctx, bob, bobSPK, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: sessionInfo,
	})
	if err != nil {
		panic(err)
	}
	defer pending.Zero()

	nonce, ciphertext, err := aliceSession.Seal([]byte("hello"), []byte("example-first-record-v1"))
	if err != nil {
		panic(err)
	}
	bobSession, plaintext, err := pending.Open(nonce, ciphertext, []byte("example-first-record-v1"))
	if err != nil {
		panic(err)
	}
	defer bobSession.Zero()
	fmt.Println(string(plaintext))

	// Replaying the initial message cannot recover the consumed private key.
	_, replayErr := ake.Accept(ctx, bob, bobSPK, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: sessionInfo,
	})
	fmt.Println(errors.Is(replayErr, ake.ErrAuthentication))

	replyNonce, replyCiphertext, err := bobSession.Seal([]byte("confirmed"), nil)
	if err != nil {
		panic(err)
	}
	reply, err := aliceSession.Open(replyNonce, replyCiphertext, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(bytes.Equal(reply, []byte("confirmed")))

	// A confirmed Session can be consumed by the record layer. Each Seal
	// advances and erases a directional message key. The default receive policy
	// accepts bounded reordering but rejects a record the second time.
	aliceRecords, err := record.NewChannel(aliceSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer aliceRecords.Zero()
	bobRecords, err := record.NewChannel(bobSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer bobRecords.Zero()
	firstRecord, err := aliceRecords.Seal([]byte("one"), []byte("example-record-v1"))
	if err != nil {
		panic(err)
	}
	secondRecord, err := aliceRecords.Seal([]byte("two"), []byte("example-record-v1"))
	if err != nil {
		panic(err)
	}
	second, err := bobRecords.Open(secondRecord, []byte("example-record-v1"))
	if err != nil {
		panic(err)
	}
	first, err := bobRecords.Open(firstRecord, []byte("example-record-v1"))
	if err != nil {
		panic(err)
	}
	_, recordReplayErr := bobRecords.Open(secondRecord, []byte("example-record-v1"))
	fmt.Println(string(second), string(first), errors.Is(recordReplayErr, record.ErrReplay))

	// This rekey starts from a fresh authenticated handshake, which
	// consumes another of Bob's one-time prekeys. The record channel mixes
	// that handshake's export with a secret carried from the current epoch.
	// Channels given an in-band signer (record.ChannelOptions.Signer) can
	// also rekey from a signed exchange inside the channel, which needs
	// neither a handshake nor a prekey.
	bobOTK2 := bobOTKs[1].Public()
	verifiedOTK2, err := bobOTK2.Verify(verifiedBundle)
	if err != nil {
		panic(err)
	}
	freshAlice, freshInitial, err := ake.Initiate(alice, verifiedBundle, verifiedOTK2, ake.InitiateOptions{InitiatorID: "alice", AppInfo: sessionInfo})
	if err != nil {
		panic(err)
	}
	defer freshAlice.Zero()
	freshPending, err := ake.Accept(ctx, bob, bobSPK, store, freshInitial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: sessionInfo,
	})
	if err != nil {
		panic(err)
	}
	defer freshPending.Zero()
	// The first record of this handshake states what it is for. Bob reads
	// the purpose from that record, which the handshake's key
	// authenticates, and acts on it: a handshake meant for a new channel is
	// never added to this one as a rekey.
	freshNonce, freshCiphertext, err := record.SealHandshakePurpose(freshAlice, record.PurposeRekey)
	if err != nil {
		panic(err)
	}
	freshBob, purpose, err := record.OpenHandshakePurpose(freshPending, freshNonce, freshCiphertext)
	if err != nil {
		panic(err)
	}
	defer freshBob.Zero()
	if purpose != record.PurposeRekey {
		panic("not a rekey handshake")
	}
	confirmNonce, confirmCiphertext, err := freshBob.Seal([]byte("ready"), []byte("rekey-v1"))
	if err != nil {
		panic(err)
	}
	if _, err := freshAlice.Open(confirmNonce, confirmCiphertext, []byte("rekey-v1")); err != nil {
		panic(err)
	}
	aliceStaged, err := aliceRecords.StageRekey(freshAlice)
	if err != nil {
		panic(err)
	}
	if err := bobRecords.AddRekeyCandidate(freshBob); err != nil {
		panic(err)
	}
	// Alice, the channel initiator, decides the rekey. Her confirmation and
	// Bob's reply are public values that prove themselves. This example
	// hands them over directly; a distributed application carries them
	// between the two endpoints, and the record package recommends carrying
	// them outside the record sequence, unsealed, as a Driver does ("Carrying
	// the confirmations" in its documentation). Her confirmation carries the
	// number of this attempt, and his reply repeats it. Bob releases his
	// reply only after checking her confirmation, and she activates only
	// after verifying his reply.
	bobReply, err := bobRecords.AcceptRekeyConfirmation(aliceStaged)
	if err != nil {
		panic(err)
	}
	if err := aliceRecords.VerifyRekeyConfirmation(bobReply); err != nil {
		panic(err)
	}
	aliceEpoch, err := aliceRecords.ActivateRekey()
	if err != nil {
		panic(err)
	}
	// Her first record on the new epoch is what lets Bob follow.
	postRekey, err := aliceRecords.Seal([]byte("new epoch"), nil)
	if err != nil {
		panic(err)
	}
	postRekeyPlaintext, err := bobRecords.Open(postRekey, nil)
	if err != nil {
		panic(err)
	}
	bobEpoch, err := bobRecords.ActivateRekey()
	if err != nil {
		panic(err)
	}
	fmt.Println("rekeyed:", aliceStaged.Epoch == 1 && aliceEpoch == 1 && bobEpoch == 1)
	fmt.Println(string(postRekeyPlaintext))
	postRekeyReply, err := bobRecords.Seal([]byte("new epoch reply"), nil)
	if err != nil {
		panic(err)
	}
	postRekeyReplyPlaintext, err := aliceRecords.Open(postRekeyReply, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(postRekeyReplyPlaintext))

	// Output:
	// hello
	// true
	// true
	// two one true
	// rekeyed: true
	// new epoch
	// new epoch reply
}
