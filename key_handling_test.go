// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Initiate scrubs the ephemeral private key and the ML-KEM shared secret it
// worked with before it returns, when it succeeds and on every way out after
// the key exists.
func TestInitiateZeroesTheEphemeralPrivateKey(t *testing.T) {
	failed := errors.New("injected failure")
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	for _, tc := range []struct {
		name           string
		ephemeralErr   error
		encapsulateErr error
	}{
		{name: "a handshake that succeeds"},
		{name: "a key returned together with an error", ephemeralErr: failed},
		{name: "an encapsulation that fails", encapsulateErr: failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			var ephemeral, shared []byte
			session, message, err := initiateWithPrimitives(f.a, f.peer, f.peerOTK, opts,
				func() ([32]byte, []byte, error) {
					public, private, err := newX25519KeyPair()
					if err != nil {
						t.Fatal(err)
					}
					ephemeral = private
					return public, private, tc.ephemeralErr
				},
				func(key []byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
					secret, ciphertext, err := kemEncapsulate(key)
					if err != nil {
						t.Fatal(err)
					}
					shared = secret
					return secret, ciphertext, tc.encapsulateErr
				},
			)
			if want := errors.Join(tc.ephemeralErr, tc.encapsulateErr); want == nil {
				if err != nil {
					t.Fatal(err)
				}
				defer session.Zero()
				if message.EphemeralKey == ([32]byte{}) {
					t.Fatal("the message carries no ephemeral key")
				}
			} else if !errors.Is(err, failed) || session != nil || message != nil {
				t.Fatalf("Initiate = %v, %v, %v; want the injected failure alone", session, message, err)
			}
			if len(ephemeral) != 32 {
				t.Fatalf("the ephemeral private key is %d bytes, want 32", len(ephemeral))
			}
			if !isAllZero(ephemeral) {
				t.Error("Initiate left the ephemeral private key in memory")
			}
			if tc.ephemeralErr == nil {
				if len(shared) != kemSharedSize {
					t.Fatalf("the ML-KEM shared secret is %d bytes, want %d", len(shared), kemSharedSize)
				}
				if !isAllZero(shared) {
					t.Error("Initiate left the ML-KEM shared secret in memory")
				}
			}
		})
	}
}

// A batch of one-time prekeys that fails at its second key leaves no private
// key of the first: whichever step fails, the X25519 scalar already generated
// is scrubbed and the ML-KEM key is released, and so is whatever the second
// key had got as far as generating.
func TestNewOneTimePreKeysZeroesTheBatchAtEveryFailure(t *testing.T) {
	failed := errors.New("injected failure")
	for _, tc := range []struct {
		name string
		// The step of the second key that fails.
		random    func(dst []byte) (int, error)
		x25519Err error
		zeroID    bool
		want      error
	}{
		{name: "the random source fails", random: func([]byte) (int, error) { return 0, failed }, want: failed},
		{name: "the random source ends early", random: func(dst []byte) (int, error) { return len(dst) - 1, nil }, want: io.ErrUnexpectedEOF},
		{name: "X25519 generation fails", x25519Err: failed, want: failed},
		{name: "the identity is zeroed before it signs", zeroID: true, want: ErrZeroed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			var scalars [][]byte
			var kems []*kemPrivate
			reads := 0
			keys, err := f.b.newOneTimePreKeysWithPrimitives(f.spk, 2,
				func(dst []byte) (int, error) {
					reads++
					if reads == 2 && tc.random != nil {
						return tc.random(dst)
					}
					for i := range dst {
						dst[i] = byte(reads)
					}
					return len(dst), nil
				},
				func() ([32]byte, []byte, error) {
					public, private, err := newX25519KeyPair()
					if err != nil {
						t.Fatal(err)
					}
					scalars = append(scalars, private)
					if len(scalars) == 2 {
						if tc.zeroID {
							f.b.Zero()
						}
						if tc.x25519Err != nil {
							// Nothing is returned for the batch to own.
							zero(private)
							return [32]byte{}, nil, tc.x25519Err
						}
					}
					return public, private, nil
				},
				func() (*kemPrivate, error) {
					kem, err := newKEMPrivate()
					if err != nil {
						t.Fatal(err)
					}
					kems = append(kems, kem)
					return kem, nil
				},
			)
			if err == nil || keys != nil {
				t.Fatalf("the batch = %d keys, %v; want none and an error", len(keys), err)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("the batch failed with %v, want %v", err, tc.want)
			}
			if len(scalars) == 0 || len(kems) == 0 {
				t.Fatal("the first key was not generated before the failure")
			}
			for i, scalar := range scalars {
				if !isAllZero(scalar) {
					t.Errorf("the X25519 scalar of key %d was left in memory", i+1)
				}
			}
			for i, kem := range kems {
				if kem.dk != nil {
					t.Errorf("the ML-KEM key of key %d was not released", i+1)
				}
			}
		})
	}
}

// What Verify and the restore functions keep is their own copy of a
// signature: bytes the caller changes afterwards change nothing that was
// verified.
func TestVerifiedAndRestoredValuesDoNotShareTheCallersSignature(t *testing.T) {
	f := newProtocolFixture(t)
	scramble := func(b []byte) {
		for i := range b {
			b[i] ^= 0xff
		}
	}

	record := f.otk.Public()
	want := bytes.Clone(record.Signature)
	verified, err := record.Verify(f.peer)
	if err != nil {
		t.Fatal(err)
	}
	scramble(record.Signature)
	if !bytes.Equal(verified.record.Signature, want) {
		t.Error("the verified one-time prekey changed with the caller's signature bytes")
	}
	if verified.record.Digest() != f.peerOTK.record.Digest() {
		t.Error("the verified one-time prekey has another digest after the caller's bytes changed")
	}

	spkPublic, spkSignature := f.spk.Public()
	spkPrivate, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	restoredSPK, err := f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
		SignParams: f.spk.Params(), ExpectedX25519Public: spkPublic, X25519Private: spkPrivate,
		Signature: spkSignature, ExpectedID: f.spk.ID(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restoredSPK.Zero()
	scramble(spkSignature)
	if _, err := NewBundle(f.b, restoredSPK); err != nil {
		t.Errorf("the restored signed prekey changed with the caller's signature bytes: %v", err)
	}

	public := f.otk.Public()
	x25519Private, kemSeed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	restoredOTK, err := f.b.OneTimePreKeyFromPrivate(OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: spkPublic, ID: public.ID,
		ExpectedX25519Public: public.X25519, ExpectedMLKEMPublic: public.MLKEM,
		X25519Private: x25519Private, MLKEMSeed: kemSeed, Signature: public.Signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restoredOTK.Zero()
	scramble(public.Signature)
	scramble(kemSeed)
	if got := restoredOTK.Public(); !bytes.Equal(got.Signature, want) {
		t.Error("the restored one-time prekey changed with the caller's signature bytes")
	}
	if _, seed, err := restoredOTK.Private(); err != nil || bytes.Equal(seed, kemSeed) {
		t.Errorf("the restored one-time prekey changed with the caller's ML-KEM seed bytes (%v)", err)
	}
}

// A signature longer than SignatureSize is refused for its length, as a shorter
// one is: the error says how long it was, also when its first SignatureSize bytes are
// the valid signature.
func TestOverLongSignatureIsRefusedForItsLength(t *testing.T) {
	f := newProtocolFixture(t)
	detail := fmt.Sprintf("signature is %d bytes, want %d", SignatureSize+1, SignatureSize)

	record := f.otk.Public()
	record.Signature = append(record.Signature, 0)
	verified, err := record.Verify(f.peer)
	if !errors.Is(err, ErrInvalidSignature) || verified != nil {
		t.Fatalf("a one-time prekey with a 65-byte signature = %v, %v; want ErrInvalidSignature", verified, err)
	}
	if !strings.HasSuffix(err.Error(), detail) {
		t.Errorf("a one-time prekey with a 65-byte signature = %q, which does not end with %q", err, detail)
	}

	bundle := *f.bundle
	bundle.Signature = append(bytes.Clone(f.bundle.Signature), 0)
	peer, err := bundle.Verify(fixtureVerifyOptions(f))
	if !errors.Is(err, ErrInvalidSignature) || peer != nil {
		t.Fatalf("a bundle with a 65-byte signature = %v, %v; want ErrInvalidSignature", peer, err)
	}
	if !strings.HasSuffix(err.Error(), detail) {
		t.Errorf("a bundle with a 65-byte signature = %q, which does not end with %q", err, detail)
	}
}

// zeroingStore scrubs the responder's identity while Accept is inside the
// store's Lookup, as a shutdown on another goroutine can.
type zeroingStore struct {
	*memoryPreKeyStore
	identity *Identity
	took     bool
}

func (s *zeroingStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.identity.Zero()
	return s.memoryPreKeyStore.Lookup(ctx, id)
}

func (s *zeroingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.took = true
	return s.memoryPreKeyStore.TakeAndTombstone(ctx, id, digest)
}

// An Identity scrubbed after Accept began is reported as ErrZeroed, like one
// scrubbed before, and the one-time prekey is not consumed for a handshake
// that cannot be completed.
func TestAcceptReportsAnIdentityZeroedDuringTheStoreLookup(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	store := &zeroingStore{memoryPreKeyStore: f.store, identity: f.b}
	pending, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f))
	if err != ErrZeroed || pending != nil {
		t.Fatalf("Accept with an identity zeroed during Lookup = %v, %v; want ErrZeroed itself", pending, err)
	}
	if store.took || f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("Accept consumed the one-time prekey although the identity was gone")
	}
}
