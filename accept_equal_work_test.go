// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// countingStore counts the calls a handshake makes to its store.
type countingStore struct {
	inner   OneTimePreKeyStore
	lookups int
	takes   int
}

func (s *countingStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.lookups++
	return s.inner.Lookup(ctx, id)
}

func (s *countingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.takes++
	return s.inner.TakeAndTombstone(ctx, id, digest)
}

// otherEpochStore returns every record it holds as one of another
// signed-prekey epoch than it was stored under.
type otherEpochStore struct {
	OneTimePreKeyStore
	epoch SignedPreKeyID
}

func (s *otherEpochStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	record, err := s.OneTimePreKeyStore.Lookup(ctx, id)
	record.SignedPreKeyID = s.epoch
	return record, err
}

// verification is one call of the signature verifier: the key and the
// signature it was given, and the length of the message.
type verification struct {
	key, signature []byte
	message        int
}

// For a message it refuses, the responder invokes exactly one composite
// signature verification whether the one-time prekey the message names is
// stored, is absent, or is stored under another signed-prekey epoch. It uses
// a message of the same length and the sender's own key and signature bytes.
// This test pins calls and shapes, not equal execution time; store access,
// transcript bytes and verifier execution time may differ. The same holds
// for the handshake of an Envelope.
func TestAcceptVerifiesOneSignatureWhetherThePrekeyIsStoredAbsentOrOfAnotherEpoch(t *testing.T) {
	for _, envelope := range []bool{false, true} {
		name := "session"
		if envelope {
			name = "envelope"
		}
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			opts := protocolAcceptOptions(f)
			var msg *InitialMessage
			var sealed *envelopeRecord
			if envelope {
				env := sealTestEnvelope(t, f, []byte("payload"), nil)
				aad, err := envelopeAAD(nil)
				if err != nil {
					t.Fatal(err)
				}
				msg = env.Message
				sealed = &envelopeRecord{aad: aad, nonce: env.Nonce, ciphertext: env.Ciphertext}
				opts.ExpectedAppInfo = envelopeAppInfoPrefix + opts.ExpectedAppInfo
			} else {
				session, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
				if err != nil {
					t.Fatal(err)
				}
				session.Zero()
				msg = message
			}
			// The sender holds no accepted identity key: its signature is not
			// the expected initiator's.
			forged := *msg
			forged.InitiatorSignature = bytes.Clone(msg.InitiatorSignature)
			forged.InitiatorSignature[40] ^= 1

			other, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			var seen []verification
			for _, path := range []struct {
				name  string
				store OneTimePreKeyStore
			}{
				{"stored", f.store},
				{"absent", newMemoryPreKeyStore()},
				{"of another epoch", &otherEpochStore{f.store, other.ID()}},
			} {
				store := &countingStore{inner: path.store}
				var calls []verification
				exchanges := 0
				pending, err := acceptVerified(context.Background(), f.b, f.spk, store, &forged, opts, (*kemPrivate).decapsulate, sealed,
					func(scalar, point []byte) ([]byte, error) { exchanges++; return dh(scalar, point) },
					func(public PublicIdentity, message, signature []byte) bool {
						calls = append(calls, verification{bytes.Clone(public[:]), bytes.Clone(signature), len(message)})
						return verifyCompositeSignature(public, message, signature)
					})
				if err != ErrAuthentication || pending != nil {
					t.Fatalf("%s: a forged message = %v, %v; want ErrAuthentication itself", path.name, pending, err)
				}
				if len(calls) != 1 {
					t.Fatalf("%s: %d signature verifications for a refused message, want 1", path.name, len(calls))
				}
				if store.lookups != 1 || store.takes != 0 || exchanges != 0 {
					t.Fatalf("%s: %d lookups, %d takes, %d exchanges; want 1, 0, 0", path.name, store.lookups, store.takes, exchanges)
				}
				seen = append(seen, calls[0])
			}
			for i, call := range seen {
				if !bytes.Equal(call.key, forged.IdentityKey[:]) || !bytes.Equal(call.signature, forged.InitiatorSignature) {
					t.Errorf("path %d verified with another key or signature than the sender's own", i)
				}
				if call.message != seen[0].message || call.message == 0 {
					t.Errorf("path %d verified a message of %d bytes, the stored path one of %d", i, call.message, seen[0].message)
				}
			}
			if f.store.wasConsumed(msg.OneTimePreKeyID) {
				t.Fatal("a refused message consumed the one-time prekey")
			}

			// The message as it was signed is accepted afterwards, after one
			// verification of the initiator's signature.
			initiator := 0
			pending, err := acceptVerified(context.Background(), f.b, f.spk, f.store, msg, opts, (*kemPrivate).decapsulate, sealed, dh,
				func(public PublicIdentity, message, signature []byte) bool {
					initiator++
					return verifyCompositeSignature(public, message, signature)
				})
			if err != nil {
				t.Fatalf("the message as signed: %v", err)
			}
			pending.Zero()
			if initiator != 1 {
				t.Fatalf("%d verifications of the initiator's signature for an accepted message, want 1", initiator)
			}
		})
	}
}

// An envelope whose sender signed a nonce that is not 12 bytes, or a
// ciphertext shorter than the tag, is refused before the store is asked for
// anything. Such a record cannot open, so consuming a one-time prekey for it
// would let any accepted sender spend the recipient's one-time prekeys on
// records that carry nothing.
func TestOpenEnvelopeRefusesARecordOfTheWrongSizeBeforeTheStore(t *testing.T) {
	for _, tc := range []struct {
		name          string
		nonce, sealed int
	}{
		{"a nonce of 11 bytes", 11, 32},
		{"a nonce of 13 bytes", 13, 32},
		{"no nonce", 0, 32},
		{"a ciphertext of 15 bytes", 12, 15},
		{"no ciphertext", 12, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			aad, err := envelopeAAD(nil)
			if err != nil {
				t.Fatal(err)
			}
			// The sender signs the record it is handed here, whatever its size.
			env, err := sealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"},
				[]byte("payload"), aad, func(*Session, []byte, []byte) ([]byte, []byte, error) {
					return make([]byte, tc.nonce), make([]byte, tc.sealed), nil
				})
			if err != nil {
				t.Fatal(err)
			}
			store := &countingStore{inner: f.store}
			plaintext, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), nil)
			if err != ErrAuthentication || plaintext != nil {
				t.Fatalf("OpenEnvelope = %q, %v; want ErrAuthentication itself", plaintext, err)
			}
			if store.lookups != 0 || store.takes != 0 {
				t.Fatalf("%d lookups and %d takes for a record that cannot open, want none", store.lookups, store.takes)
			}
			if f.store.wasConsumed(env.Message.OneTimePreKeyID) {
				t.Fatal("a record that cannot open consumed the one-time prekey")
			}
		})
	}
}
