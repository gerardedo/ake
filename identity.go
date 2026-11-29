// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"fmt"
	"sync"
)

const (
	mlDSAPublicKeySize  = mldsa.MLDSA87PublicKeySize
	ed25519PublicOffset = mlDSAPublicKeySize
	x25519PublicOffset  = ed25519PublicOffset + ed25519.PublicKeySize
	publicIdentitySize  = x25519PublicOffset + 32
	identityPrivateSize = 3 * 32
)

// PublicIdentity is the fixed hybrid public identity. Its bytes are, in
// order, an ML-DSA-87 public key, an Ed25519 public key, and an independent
// X25519 public key. Its text form is lower-case hexadecimal.
type PublicIdentity [publicIdentitySize]byte

// IdentityPrivateKey is the persisted private identity encoding. Its 96
// bytes are, in order, the ML-DSA-87 seed, the Ed25519 seed, and the
// independent X25519 private scalar. It is a byte slice without a text form,
// so encoding/json and encoding/json/v2 write it as base64. The caller owns
// and must clear it.
// IdentityFromPrivate also requires the expected complete public identity,
// so a component change that alters the rederived public identity is refused.
// Two canonically clamped X25519 scalar encodings that rederive the same pinned
// base-point public value are both accepted. That restoration check does not
// claim that they act identically on every peer input.
type IdentityPrivateKey []byte

// Zero clears k. It is safe on nil and on a key of any length.
func (k IdentityPrivateKey) Zero() { clear(k) }

// Identity holds three independent long-term private keys: ML-DSA-87 and
// Ed25519 authenticate every signed statement together, while X25519
// contributes the identity terms of 4DH. There is no single-signature or
// signing-key-to-DH conversion path.
//
// Identity is safe for concurrent use, including with Zero, and must not be
// copied; always pass *Identity. New operations fail with ErrZeroed after
// Zero. Private exports the compact seeds and scalar for durable storage;
// the caller must protect and clear that copy.
type Identity struct {
	_     noCopy
	_     [0]func()
	state *identityState
}

type identityState struct {
	mu sync.RWMutex

	mlDSASeed *[mldsa.PrivateKeySize]byte
	mlDSAPriv *mldsa.PrivateKey
	edSeed    *[ed25519.SeedSize]byte
	edPriv    *[ed25519.PrivateKeySize]byte
	x25519    *[32]byte
	public    *PublicIdentity
}

func identityPublicParts(public PublicIdentity) (mlDSA []byte, ed ed25519.PublicKey, x [32]byte) {
	mlDSA = public[:ed25519PublicOffset]
	ed = public[ed25519PublicOffset:x25519PublicOffset]
	copy(x[:], public[x25519PublicOffset:])
	return mlDSA, ed, x
}

func makePublicIdentity(mlDSA []byte, ed ed25519.PublicKey, x [32]byte) (PublicIdentity, error) {
	var public PublicIdentity
	if len(mlDSA) != mldsa.MLDSA87PublicKeySize || len(ed) != ed25519.PublicKeySize {
		return public, fmt.Errorf("%w: invalid hybrid public identity component length", ErrInvalidKey)
	}
	copy(public[:ed25519PublicOffset], mlDSA)
	copy(public[ed25519PublicOffset:x25519PublicOffset], ed)
	copy(public[x25519PublicOffset:], x[:])
	if err := validatePublicIdentity(public); err != nil {
		return PublicIdentity{}, err
	}
	return public, nil
}

func newIdentityState(mlSeed, edSeed, xPrivate []byte) (*identityState, error) {
	return newIdentityStateUsing(mlSeed, edSeed, xPrivate, func(seed []byte) (*mldsa.PrivateKey, error) {
		return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	})
}

func newIdentityStateUsing(
	mlSeed, edSeed, xPrivate []byte,
	expand func([]byte) (*mldsa.PrivateKey, error),
) (*identityState, error) {
	if err := validatePrivateIdentityEncoding(mlSeed, edSeed, xPrivate); err != nil {
		return nil, err
	}
	mlPrivate, err := expand(mlSeed)
	if err != nil {
		return nil, fmt.Errorf("ake: restore ML-DSA-87 identity: %w", err)
	}
	return newIdentityStateWithMLDSA(mlPrivate, mlSeed, edSeed, xPrivate)
}

func validatePrivateIdentityEncoding(mlSeed, edSeed, xPrivate []byte) error {
	if len(mlSeed) != mldsa.PrivateKeySize || len(edSeed) != ed25519.SeedSize || len(xPrivate) != 32 {
		return fmt.Errorf("%w: private identity is not %d bytes", ErrInvalidKey, identityPrivateSize)
	}
	if isAllZero(mlSeed) || isAllZero(edSeed) || isAllZero(xPrivate) {
		return fmt.Errorf("%w: private identity contains an all-zero component", ErrInvalidKey)
	}
	if xPrivate[0]&7 != 0 || xPrivate[31]&0x80 != 0 || xPrivate[31]&0x40 == 0 {
		return fmt.Errorf("%w: X25519 identity scalar is not in canonical clamped form", ErrInvalidKey)
	}
	return nil
}

// newIdentityStateWithMLDSA takes ownership of mlPrivate, including on error.
// NewIdentity uses it to retain the key returned by GenerateKey rather than
// expanding a second opaque copy from the exported seed.
func newIdentityStateWithMLDSA(mlPrivate *mldsa.PrivateKey, mlSeed, edSeed, xPrivate []byte) (_ *identityState, retErr error) {
	if mlPrivate == nil {
		return nil, fmt.Errorf("%w: nil ML-DSA-87 private identity", ErrInvalidKey)
	}
	keepMLPrivate := false
	defer func() {
		if !keepMLPrivate {
			*mlPrivate = mldsa.PrivateKey{}
		}
	}()
	if err := validatePrivateIdentityEncoding(mlSeed, edSeed, xPrivate); err != nil {
		return nil, err
	}
	edPrivate := ed25519.NewKeyFromSeed(edSeed)
	defer zero(edPrivate)
	xPublic, err := derivedX25519Public(xPrivate)
	if err != nil {
		return nil, err
	}
	public, err := makePublicIdentity(mlPrivate.PublicKey().Bytes(), ed25519.PublicKey(edPrivate[ed25519.SeedSize:]), xPublic)
	if err != nil {
		return nil, err
	}

	mlSeedOwned := new([mldsa.PrivateKeySize]byte)
	edSeedOwned := new([ed25519.SeedSize]byte)
	edPrivateOwned := new([ed25519.PrivateKeySize]byte)
	xOwned := new([32]byte)
	publicOwned := new(PublicIdentity)
	copy(mlSeedOwned[:], mlSeed)
	copy(edSeedOwned[:], edSeed)
	copy(edPrivateOwned[:], edPrivate)
	copy(xOwned[:], xPrivate)
	*publicOwned = public
	state := &identityState{
		mlDSASeed: mlSeedOwned,
		mlDSAPriv: mlPrivate,
		edSeed:    edSeedOwned,
		edPriv:    edPrivateOwned,
		x25519:    xOwned,
		public:    publicOwned,
	}
	keepMLPrivate = true
	return state, nil
}

// NewIdentity generates independent ML-DSA-87, Ed25519, and X25519 keys.
// If any generator is unavailable or fails, no partial Identity is returned.
func NewIdentity() (*Identity, error) {
	mlPrivate, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("ake: generate ML-DSA-87 identity: %w", err)
	}
	keepMLPrivate := false
	defer func() {
		if !keepMLPrivate {
			*mlPrivate = mldsa.PrivateKey{}
		}
	}()
	mlSeed := mlPrivate.Bytes()
	defer zero(mlSeed)
	_, edPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("ake: generate Ed25519 identity: %w", err)
	}
	defer zero(edPrivate)
	edSeed := edPrivate.Seed()
	defer zero(edSeed)
	_, xPrivate, err := newX25519KeyPair()
	if err != nil {
		return nil, fmt.Errorf("ake: generate X25519 identity: %w", err)
	}
	defer zero(xPrivate)
	xPrivate[0] &= 248
	xPrivate[31] &= 127
	xPrivate[31] |= 64
	state, err := newIdentityStateWithMLDSA(mlPrivate, mlSeed, edSeed, xPrivate)
	if err != nil {
		return nil, fmt.Errorf("ake: generate identity: %w", err)
	}
	keepMLPrivate = true
	return &Identity{state: state}, nil
}

// IdentityFromPrivate restores a private identity and verifies it against
// expected. The private encoding is copied; the caller retains ownership of
// it. All three public components are re-derived and compared. A nil private
// key is ErrUsage; malformed stored private or public material is
// ErrInvalidKey, and a low-order expected X25519 component is
// ErrSmallOrderKey. A usable expected identity that differs from the one the
// private material derives is ErrKeyMismatch. These errors require repairing
// local persistence or its public pin, not rejecting a peer message. If the
// selected Go cryptographic module lacks ML-DSA, its module error is returned.
func IdentityFromPrivate(private IdentityPrivateKey, expected PublicIdentity) (*Identity, error) {
	if private == nil {
		return nil, fmt.Errorf("%w: nil private identity", ErrUsage)
	}
	if len(private) != identityPrivateSize {
		return nil, fmt.Errorf("%w: private identity is %d bytes, want %d", ErrInvalidKey, len(private), identityPrivateSize)
	}
	if err := validatePublicIdentity(expected); err != nil {
		return nil, err
	}
	state, err := newIdentityState(private[:32], private[32:64], private[64:96])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(state.public[:], expected[:]) != 1 {
		zeroIdentityState(state)
		return nil, ErrKeyMismatch
	}
	return &Identity{state: state}, nil
}

// Public returns the complete hybrid public identity. It returns the zero
// value after Zero.
func (id *Identity) Public() PublicIdentity {
	var p PublicIdentity
	_ = id.copyPublic(&p)
	return p
}

func (id *Identity) copyPublic(out *PublicIdentity) error {
	state, err := id.lockPrivate()
	if err != nil {
		return err
	}
	*out = *state.public
	state.mu.RUnlock()
	return nil
}

func (id *Identity) lockPrivate() (*identityState, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: nil Identity", ErrUsage)
	}
	if id.state == nil {
		return nil, ErrZeroed
	}
	state := id.state
	state.mu.RLock()
	if state.mlDSAPriv == nil || state.edPriv == nil || state.x25519 == nil || state.public == nil {
		state.mu.RUnlock()
		return nil, ErrZeroed
	}
	return state, nil
}

func (id *Identity) copyX25519(dst *[32]byte) error {
	state, err := id.lockPrivate()
	if err != nil {
		return err
	}
	*dst = *state.x25519
	state.mu.RUnlock()
	return nil
}

func zeroIdentityState(state *identityState) {
	if state.mlDSASeed != nil {
		clear(state.mlDSASeed[:])
	}
	if state.mlDSAPriv != nil {
		*state.mlDSAPriv = mldsa.PrivateKey{}
	}
	if state.edSeed != nil {
		clear(state.edSeed[:])
	}
	if state.edPriv != nil {
		clear(state.edPriv[:])
	}
	if state.x25519 != nil {
		clear(state.x25519[:])
	}
	if state.public != nil {
		clear(state.public[:])
	}
	state.mlDSASeed = nil
	state.mlDSAPriv = nil
	state.edSeed = nil
	state.edPriv = nil
	state.x25519 = nil
	state.public = nil
}

// Zero clears package-owned seeds and scalars and overwrites the opaque ML-DSA
// key value held by the Identity. The Identity is unusable afterwards. Go's
// cryptographic module does not expose inaccessible temporary copies made
// while generating or expanding the ML-DSA key.
func (id *Identity) Zero() {
	if id == nil || id.state == nil {
		return
	}
	id.state.mu.Lock()
	defer id.state.mu.Unlock()
	zeroIdentityState(id.state)
}
