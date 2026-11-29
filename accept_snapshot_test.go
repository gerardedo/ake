// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"testing"
)

type reentrantMutationStore struct {
	base     *memoryPreKeyStore
	message  *InitialMessage
	envelope *Envelope
	replace  PublicIdentity
	// releaseLookup models a backend whose Lookup result borrows storage that
	// TakeAndTombstone retires after the CAS digest has matched.
	releaseLookup bool
	borrowed      *OneTimePreKey
}

func (s *reentrantMutationStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	record, err := s.base.Lookup(ctx, id)
	if err == nil && s.releaseLookup {
		s.borrowed = &record
	}
	return record, err
}

func (s *reentrantMutationStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	if s.message != nil {
		s.message.IdentityKey = s.replace
	}
	if s.envelope != nil {
		s.envelope.Nonce[0] ^= 1
		s.envelope.Ciphertext[0] ^= 1
	}
	pair, err := s.base.TakeAndTombstone(ctx, id, digest)
	if s.borrowed != nil {
		clear(s.borrowed.Signature)
		s.borrowed.Signature = nil
	}
	return pair, err
}

func TestAcceptUsesCapturedDigestAfterStoreReleasesLookupRecord(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	store := &reentrantMutationStore{base: f.store, releaseLookup: true}
	pending, err := Accept(context.Background(), f.b, f.spk, store, message, protocolAcceptOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Zero()
	nonce, ciphertext, err := initiator.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "first" {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	responder.Zero()
}

func TestAcceptSnapshotsAuthenticatedMessageAcrossStoreCallback(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	third, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer third.Zero()
	store := &reentrantMutationStore{base: f.store, message: message, replace: third.Public()}
	pending, err := Accept(context.Background(), f.b, f.spk, store, message, protocolAcceptOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Zero()
	nonce, ciphertext, err := initiator.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "first" {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	defer responder.Zero()
	want, err := initiator.Binding()
	if err != nil {
		t.Fatal(err)
	}
	got, err := responder.Binding()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("store callback changed authenticated binding: initiator %x, responder %x", want, got)
	}
}

func TestOpenEnvelopeSnapshotsSignedRecordAcrossStoreCallback(t *testing.T) {
	f := newProtocolFixture(t)
	envelope, err := SealEnvelope(f.a, f.peer, f.peerOTK,
		InitiateOptions{InitiatorID: "alice", AppInfo: "test-envelope-v1"},
		[]byte("first"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	store := &reentrantMutationStore{base: f.store, envelope: envelope}
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = "test-envelope-v1"
	plaintext, err := OpenEnvelope(context.Background(), f.b, f.spk, store, envelope,
		opts, []byte("aad"))
	if err != nil || string(plaintext) != "first" {
		t.Fatalf("OpenEnvelope = %q, %v", plaintext, err)
	}
}
