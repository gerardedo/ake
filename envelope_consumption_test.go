// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// takeCountingStore counts the calls that can consume a one-time prekey.
type takeCountingStore struct {
	*memoryPreKeyStore
	takes atomic.Int64
}

func (s *takeCountingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.takes.Add(1)
	return s.memoryPreKeyStore.TakeAndTombstone(ctx, id, digest)
}

// A second randomized composite-signature witness over exactly the same
// envelope content is an equivalent delivery: either copy may open, and the
// shared one-time prekey still permits only one of them to do so.
func TestOpenEnvelopeEquivalentSignatureWitnessesHaveOneWinner(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	aad := []byte("queue-7")
	env := sealTestEnvelope(t, f, []byte("payload"), aad)
	m := *env.Message
	hc, err := handshakeCommitment(f.spk.params.Context, m.AppInfo, m.InitiatorID, m.ResponderID,
		m.IdentityKey, f.b.Public(), m.SignedPreKeyID, f.spk.x25519Pub, f.otk.Public(), m.EphemeralKey, m.MLKEMCiphertext)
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
	m.InitiatorSignature, err = f.a.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(m.InitiatorSignature, env.Message.InitiatorSignature) {
		t.Fatal("randomized ML-DSA signing reproduced the original witness")
	}
	alternate := &Envelope{Message: &m, Nonce: bytes.Clone(env.Nonce), Ciphertext: bytes.Clone(env.Ciphertext)}

	got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, alternate, protocolAcceptOptions(f), aad)
	if err != nil || string(got) != "payload" {
		t.Fatalf("alternate witness = %q, %v", got, err)
	}
	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad); err != ErrAuthentication {
		t.Fatalf("original witness after equivalent delivery = %v, want ErrAuthentication itself", err)
	}
	if n := store.takes.Load(); n != 1 {
		t.Fatalf("TakeAndTombstone was called %d times, want once", n)
	}
}

// A copy of an envelope with one changed ciphertext byte, delivered before
// the envelope itself, is refused without the store being asked to consume
// anything. The envelope then opens, once.
func TestOpenEnvelopeAnAlteredCopyDeliveredFirstConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	open := func(env *Envelope) ([]byte, error) {
		return OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), nil)
	}
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	wire, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Clone(wire)
	altered[len(altered)-1] ^= 1
	copyOnTheQueue, err := UnmarshalEnvelope(altered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := open(copyOnTheQueue); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("the altered copy = %v, want ErrAuthentication", err)
	}
	if n := store.takes.Load(); n != 0 || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatalf("the altered copy reached TakeAndTombstone %d times", n)
	}
	genuine, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(genuine); err != nil || string(got) != "payload" {
		t.Fatalf("the envelope after the altered copy = %q, %v", got, err)
	}
	// Opened once: the same bytes again, and the altered copy again, fail.
	for name, again := range map[string]*Envelope{"the envelope": genuine, "the altered copy": copyOnTheQueue} {
		if _, err := open(again); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("%s after the envelope opened = %v, want ErrAuthentication", name, err)
		}
	}
	if n := store.takes.Load(); n != 1 {
		t.Fatalf("TakeAndTombstone was called %d times, want once", n)
	}
}

// Every change of one bit, anywhere in the encoded envelope, is refused by
// the decoder or by OpenEnvelope, and none of them has the store asked to
// consume the one-time prekey. The envelope opens after all of them.
func TestOpenEnvelopeRefusesEveryOneBitChangeWithNothingConsumed(t *testing.T) {
	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	aad := []byte("queue-7")
	open := func(env *Envelope) ([]byte, error) {
		return OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad)
	}
	env := sealTestEnvelope(t, f, []byte("payload"), aad)
	wire, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded := 0
	for bit := range 8 * len(wire) {
		changed := bytes.Clone(wire)
		changed[bit/8] ^= 1 << (bit % 8)
		candidate, err := UnmarshalEnvelope(changed)
		if err != nil {
			continue
		}
		decoded++
		if got, err := open(candidate); err == nil {
			t.Fatalf("bit %d of byte %d changed: the envelope opened as %q", bit%8, bit/8, got)
		}
		if n := store.takes.Load(); n != 0 {
			t.Fatalf("bit %d of byte %d changed: TakeAndTombstone was called", bit%8, bit/8)
		}
	}
	// Most changes are well-formed encodings: the keys, the KEM ciphertext,
	// the signature and the record have no structure for the decoder to
	// refuse, so OpenEnvelope is what refused them.
	if least := 8 * (publicIdentitySize + 32 + MLKEMCiphertextSize + SignatureSize + len(env.Nonce) + len(env.Ciphertext)); decoded < least {
		t.Fatalf("only %d changed encodings reached OpenEnvelope, want at least %d", decoded, least)
	}
	if f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatal("a refused envelope consumed the one-time prekey")
	}
	received, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := open(received); err != nil || string(got) != "payload" {
		t.Fatalf("the envelope after %d refused changes = %q, %v", decoded, got, err)
	}
	if n := store.takes.Load(); n != 1 {
		t.Fatalf("TakeAndTombstone was called %d times, want once", n)
	}
}

// A ciphertext, a nonce or associated data that is not what the sender
// signed is refused before anything is consumed, and the intact envelope
// opens afterwards.
func TestOpenEnvelopeARecordTheSenderDidNotSignConsumesNothing(t *testing.T) {
	for name, damage := range map[string]func(env *Envelope, aad *[]byte){
		"altered ciphertext": func(env *Envelope, _ *[]byte) { env.Ciphertext[0] ^= 1 },
		"altered tag":        func(env *Envelope, _ *[]byte) { env.Ciphertext[len(env.Ciphertext)-1] ^= 1 },
		"longer ciphertext":  func(env *Envelope, _ *[]byte) { env.Ciphertext = append(env.Ciphertext, 0) },
		"shorter ciphertext": func(env *Envelope, _ *[]byte) { env.Ciphertext = env.Ciphertext[:len(env.Ciphertext)-1] },
		"no ciphertext":      func(env *Envelope, _ *[]byte) { env.Ciphertext = nil },
		"altered nonce":      func(env *Envelope, _ *[]byte) { env.Nonce[0] ^= 1 },
		"short nonce":        func(env *Envelope, _ *[]byte) { env.Nonce = env.Nonce[:8] },
		"other aad":          func(_ *Envelope, aad *[]byte) { *aad = []byte("another queue") },
		"no aad":             func(_ *Envelope, aad *[]byte) { *aad = nil },
		"aad with its label": func(_ *Envelope, aad *[]byte) { *aad, _ = envelopeAAD(*aad) },
		"ciphertext of another envelope": func(env *Envelope, _ *[]byte) {
			other := newProtocolFixture(t)
			env.Ciphertext = sealTestEnvelope(t, other, []byte("payload"), []byte("queue-7")).Ciphertext
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			store := &takeCountingStore{memoryPreKeyStore: f.store}
			aad := []byte("queue-7")
			env := sealTestEnvelope(t, f, []byte("payload"), aad)
			damaged := &Envelope{
				Message:    env.Message,
				Nonce:      append([]byte(nil), env.Nonce...),
				Ciphertext: append([]byte(nil), env.Ciphertext...),
			}
			offered := aad
			damage(damaged, &offered)
			_, err := OpenEnvelope(context.Background(), f.b, f.spk, store, damaged, protocolAcceptOptions(f), offered)
			if !errors.Is(err, ErrAuthentication) || errors.Is(err, ErrWire) {
				t.Fatalf("damaged record = %v, want ErrAuthentication only", err)
			}
			if n := store.takes.Load(); n != 0 || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
				t.Fatalf("the damaged record reached TakeAndTombstone %d times", n)
			}
			if got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad); err != nil || string(got) != "payload" {
				t.Fatalf("the intact envelope after a damaged copy = %q, %v", got, err)
			}
		})
	}
}

// The signature of an envelope's handshake is not the signature of a
// Session's handshake over the same fields, and the reverse. Each is refused
// where the other is expected, even by a responder that expects the
// envelope's application info, with nothing consumed, and each still works
// where it belongs.
func TestEnvelopeSignatureAndSessionSignatureDoNotVerifyAsEachOther(t *testing.T) {
	aad := []byte("shared")
	prefixed := func(f *protocolFixture) AcceptOptions {
		opts := protocolAcceptOptions(f)
		opts.ExpectedAppInfo = envelopeAppInfoPrefix + opts.ExpectedAppInfo
		return opts
	}

	f := newProtocolFixture(t)
	store := &takeCountingStore{memoryPreKeyStore: f.store}
	env := sealTestEnvelope(t, f, []byte("an envelope"), aad)
	_, err := acceptWithPrimitive(context.Background(), f.b, f.spk, store, env.Message, prefixed(f), (*kemPrivate).decapsulate)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("an envelope's handshake accepted as a Session's = %v, want ErrAuthentication", err)
	}
	if n := store.takes.Load(); n != 0 {
		t.Fatalf("an envelope's handshake accepted as a Session's reached TakeAndTombstone %d times", n)
	}
	if got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad); err != nil || string(got) != "an envelope" {
		t.Fatalf("the envelope afterwards = %q, %v", got, err)
	}

	g := newProtocolFixture(t)
	store = &takeCountingStore{memoryPreKeyStore: g.store}
	session, msg, err := initiateWithPrimitives(g.a, g.peer, g.peerOTK,
		InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"}, newX25519KeyPair, kemEncapsulate)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	effective, err := envelopeAAD(aad)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := session.Seal([]byte("a first record"), effective)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &Envelope{Message: msg, Nonce: nonce, Ciphertext: ciphertext}
	if _, err := OpenEnvelope(context.Background(), g.b, g.spk, store, wrapped, protocolAcceptOptions(g), aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("a Session's handshake opened as an envelope = %v, want ErrAuthentication", err)
	}
	if n := store.takes.Load(); n != 0 {
		t.Fatalf("a Session's handshake opened as an envelope reached TakeAndTombstone %d times", n)
	}
	pending, err := acceptWithPrimitive(context.Background(), g.b, g.spk, store, msg, prefixed(g), (*kemPrivate).decapsulate)
	if err != nil {
		t.Fatalf("the Session's handshake afterwards: %v", err)
	}
	defer pending.Zero()
	if _, got, err := pending.Open(nonce, ciphertext, effective); err != nil || string(got) != "a first record" {
		t.Fatalf("the first record afterwards = %q, %v", got, err)
	}
}

// What the holder of the sender's identity key signs is consumed, whatever
// it is. A sender that signs a record which does not open under the key of
// its own handshake spends the one-time prekey it was given and delivers
// nothing.
func TestOpenEnvelopeARecordItsSenderSealedWronglySpendsTheOneTimePreKey(t *testing.T) {
	f := newProtocolFixture(t)
	effective, err := envelopeAAD(nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed := &envelopeRecord{
		plaintext: []byte("payload"),
		aad:       effective,
		seal: func(s *Session, plaintext, aad []byte) ([]byte, []byte, error) {
			nonce, ciphertext, err := s.Seal(plaintext, aad)
			if err == nil {
				ciphertext[0] ^= 1
			}
			return nonce, ciphertext, err
		},
	}
	session, msg, err := initiateHandshake(f.a, f.peer, f.peerOTK,
		InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"}, newX25519KeyPair, kemEncapsulate, sealed)
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	env := &Envelope{Message: msg, Nonce: sealed.nonce, Ciphertext: sealed.ciphertext}
	if _, err := openTestEnvelope(f, env, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("a record its sender sealed wrongly = %v, want ErrAuthentication", err)
	}
	if !f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("the sender's own signed record did not consume the one-time prekey")
	}
}
