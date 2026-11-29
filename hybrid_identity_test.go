// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestInvalidPrivateIdentityIsRejectedBeforeMLDSAExpansion(t *testing.T) {
	mlSeed := bytes.Repeat([]byte{1}, mldsa.PrivateKeySize)
	edSeed := bytes.Repeat([]byte{2}, ed25519.SeedSize)
	xPrivate := bytes.Repeat([]byte{3}, 32) // Not canonically clamped.
	called := false
	state, err := newIdentityStateUsing(mlSeed, edSeed, xPrivate, func([]byte) (*mldsa.PrivateKey, error) {
		called = true
		return nil, errors.New("expansion must not run")
	})
	if state != nil || err == nil {
		t.Fatalf("newIdentityStateUsing = %v, %v; want nil state and an error", state, err)
	}
	if called {
		t.Fatal("ML-DSA expansion ran before structural private-identity validation")
	}
}

func TestHybridPublicIdentityHasThePinnedLayoutAndIsReturnedByValue(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	public := id.Public()
	if len(public) != mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize+32 {
		t.Fatalf("public identity is %d bytes, not the sum of its components", len(public))
	}
	if len(public) != 2656 {
		t.Fatalf("public identity is %d bytes, want the pinned width 2656", len(public))
	}
	ml, ed, _ := identityPublicParts(public)
	if len(ml) != mldsa.MLDSA87PublicKeySize || len(ed) != ed25519.PublicKeySize {
		t.Fatalf("component widths = %d, %d, 32", len(ml), len(ed))
	}
	public[0] ^= 1
	public[ed25519PublicOffset] ^= 1
	public[x25519PublicOffset] ^= 1
	if id.Public() == public {
		t.Fatal("changing the returned public identity changed the Identity")
	}
}

// testIdentityFromSeed deterministically derives three independent test-only
// inputs from seed. Production identities never use this derivation.
func testIdentityFromSeed(t testing.TB, seed []byte) *Identity {
	t.Helper()
	mlSeed := sha256.Sum256(append([]byte("ake-test-mldsa-v1"), seed...))
	edSeed := sha256.Sum256(append([]byte("ake-test-ed25519-v1"), seed...))
	xSeed := sha256.Sum256(append([]byte("ake-test-x25519-v1"), seed...))
	xSeed[0] &= 248
	xSeed[31] &= 127
	xSeed[31] |= 64
	state, err := newIdentityState(mlSeed[:], edSeed[:], xSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	return &Identity{state: state}
}

func testSignDeterministic(t testing.TB, id *Identity, message []byte) []byte {
	t.Helper()
	state, err := id.lockPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer state.mu.RUnlock()
	signature, err := signComposite(state, message, true)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestIdentityZeroOverwritesOwnedMLDSAKey(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	state := id.state
	state.mu.RLock()
	owned := state.mlDSAPriv
	if owned == nil || isAllZero(owned.Bytes()) {
		state.mu.RUnlock()
		t.Fatal("generated ML-DSA key is absent or zero")
	}
	state.mu.RUnlock()

	id.Zero()
	if !isAllZero(owned.Bytes()) {
		t.Fatal("Identity.Zero left the owned opaque ML-DSA key populated")
	}
}

// refusedMLDSAComponent checks, each on its own, every public surface that
// validates an expected identity, for an identity whose ML-DSA component
// change has altered: the validation, Accept, Bundle.Verify and
// IdentityFromPrivate, each with the error kind the validation maps to.
func refusedMLDSAComponent(t *testing.T, what string, change func(*PublicIdentity)) {
	t.Helper()
	f := newProtocolFixture(t)
	defer f.a.Zero()
	defer f.b.Zero()
	defer f.spk.Zero()
	defer f.otk.Zero()
	initiator := f.a.Public()
	change(&initiator)
	if err := validatePublicIdentity(initiator); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("validatePublicIdentity of an identity with %s = %v, want ErrInvalidKey", what, err)
	}
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	opts := protocolAcceptOptions(f)
	opts.ExpectedIdentity = initiator
	if pending, err := Accept(t.Context(), f.b, f.spk, f.store, msg, opts); pending != nil || !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) {
		t.Errorf("Accept expecting an identity with %s = %v, want ErrUsage", what, err)
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Errorf("Accept expecting an identity with %s consumed the one-time prekey", what)
	}
	responder := f.b.Public()
	change(&responder)
	if verified, err := f.bundle.Verify(VerifyOptions{Context: f.spk.params.Context, ExpectedPartyID: f.bundle.PartyID,
		ExpectedIdentity: responder, Now: f.now, MaxAge: time.Hour}); verified != nil || !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) {
		t.Errorf("Bundle.Verify against an identity with %s = %v, want ErrUsage", what, err)
	}
	private, err := f.b.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	if restored, err := IdentityFromPrivate(private, responder); restored != nil || !errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrKeyMismatch) {
		t.Errorf("IdentityFromPrivate expecting an identity with %s = %v, want ErrInvalidKey", what, err)
	}
}

func TestIdentityWithAnAllZeroMLDSAComponentIsRefusedEverywhere(t *testing.T) {
	refusedMLDSAComponent(t, "an all-zero ML-DSA component", func(p *PublicIdentity) { clear(p[:ed25519PublicOffset]) })
}

// An ML-DSA component that keeps its rho and has t1 all zero is refused as
// the all-zero one is: under t1 = 0 anyone can sign, whatever rho is.
func TestIdentityWithAnMLDSAComponentOfZeroT1IsRefusedEverywhere(t *testing.T) {
	refusedMLDSAComponent(t, "an ML-DSA component of zero t1", func(p *PublicIdentity) { clear(p[32:ed25519PublicOffset]) })
}
