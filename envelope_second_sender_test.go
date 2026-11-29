// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"testing"
)

// resignedBySecondSender takes the public parts of env, names a second
// sender in the handshake and signs the result with that sender's key. The
// second sender holds no secret of the handshake. The signature covers the
// public record of the one-time prekey env names, which env does not carry:
// record is what the second sender signs in its place.
func resignedBySecondSender(t *testing.T, f *protocolFixture, env *Envelope, aad []byte, id string, second *Identity, record OneTimePreKey) *Envelope {
	t.Helper()
	m := *env.Message
	m.InitiatorID = id
	m.IdentityKey = second.Public()
	hc, err := handshakeCommitment(f.spk.params.Context, m.AppInfo, m.InitiatorID, m.ResponderID,
		m.IdentityKey, f.b.Public(), m.SignedPreKeyID, f.spk.x25519Pub, record, m.EphemeralKey, m.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	effective, err := envelopeAAD(aad)
	if err != nil {
		t.Fatal(err)
	}
	input, err := envelopeSignatureInput(hc, &envelopeRecord{aad: effective, nonce: env.Nonce, ciphertext: env.Ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	m.InitiatorSignature, err = second.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := (&Envelope{Message: &m, Nonce: env.Nonce, Ciphertext: env.Ciphertext}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	copied, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	return copied
}

// A one-time prekey is not bound to a sender. A second sender that has the
// one-time prekey's public record and signs a copy of another's envelope in
// its own name is refused with ErrKeyMismatch, and nothing consumed, by a
// recipient that expects the first sender; the genuine envelope then opens.
func TestOpenEnvelopeCopySignedBySecondSenderIsRefusedWhenTheFirstIsExpected(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	aad := []byte("queue-7")
	payload := []byte("payload")
	env := sealTestEnvelope(t, f, payload, aad)
	second, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	copied := resignedBySecondSender(t, f, env, aad, "second", second, f.otk.Public())

	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, store, copied, protocolAcceptOptions(f), aad); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("a copy signed by a second sender, for a recipient that expects the first = %v, want ErrKeyMismatch", err)
	}
	if n := store.takes.Load(); n != 0 || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatalf("the refused copy consumed the one-time prekey (store asked %d times)", n)
	}
	got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("the genuine envelope after the refused copy: %q, %v", got, err)
	}
}

// A second accepted sender that has only the envelope, and not the public
// record of the one-time prekey it names, cannot sign a copy the recipient
// verifies: signed over a record that holds the two identifiers and nothing
// else, the copy is refused with ErrAuthentication by a recipient that
// expects that sender, nothing is consumed, and the genuine envelope then
// opens.
func TestOpenEnvelopeCopySignedWithoutTheOneTimePreKeyRecordConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	aad := []byte("queue-7")
	payload := []byte("payload")
	env := sealTestEnvelope(t, f, payload, aad)
	second, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	blind := OneTimePreKey{ID: env.Message.OneTimePreKeyID, SignedPreKeyID: env.Message.SignedPreKeyID}
	copied := resignedBySecondSender(t, f, env, aad, "second", second, blind)

	opts := protocolAcceptOptions(f)
	opts.ExpectedInitiatorID = "second"
	opts.ExpectedIdentity = second.Public()
	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, store, copied, opts, aad); err != ErrAuthentication {
		t.Fatalf("a copy signed without the one-time prekey's record = %v, want ErrAuthentication itself", err)
	}
	if n := store.takes.Load(); n != 0 || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatalf("the refused copy consumed the one-time prekey (store asked %d times)", n)
	}
	got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("the genuine envelope after the refused copy: %q, %v", got, err)
	}
}

// A recipient that opens the copy as the second sender's consumes the
// one-time prekey the genuine envelope names, when the second sender has
// that prekey's public record: the signature is that sender's own, and the
// record does not open under a key the second sender cannot compute. The
// genuine envelope cannot open afterwards.
func TestOpenEnvelopeCopySignedBySecondSenderSpendsTheOneTimePreKeyWhenThatSenderIsExpected(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	aad := []byte("queue-7")
	env := sealTestEnvelope(t, f, []byte("payload"), aad)
	second, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	copied := resignedBySecondSender(t, f, env, aad, "second", second, f.otk.Public())

	opts := protocolAcceptOptions(f)
	opts.ExpectedInitiatorID = "second"
	opts.ExpectedIdentity = second.Public()
	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, store, copied, opts, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("the copy opened as the second sender's: %v, want ErrAuthentication", err)
	}
	if n := store.takes.Load(); n != 1 || !f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatalf("the store was asked %d times, want the one-time prekey consumed once", n)
	}
	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad); err != ErrAuthentication {
		t.Fatalf("the genuine envelope after its one-time prekey was consumed = %v, want ErrAuthentication itself", err)
	}
}
