// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/ecdh"
	"crypto/subtle"
	"fmt"
	"time"
)

func isAllZero(b []byte) bool {
	var acc byte
	for _, value := range b {
		acc |= value
	}
	return acc == 0
}

// derivedX25519Public returns the public key of a 32-byte X25519 private
// scalar. crypto/ecdh refuses only a scalar of another length, so its
// error is returned as it is.
func derivedX25519Public(private []byte) ([32]byte, error) {
	var out [32]byte
	key, err := x25519Operation(func() (*ecdh.PrivateKey, error) { return ecdh.X25519().NewPrivateKey(private) })
	if err != nil {
		return out, fmt.Errorf("ake: derive public key: %w", err)
	}
	copy(out[:], key.PublicKey().Bytes())
	return out, nil
}

// Private returns the compact ML-DSA seed, Ed25519 seed, and independent
// X25519 private scalar for durable storage. The caller owns and must clear
// the returned bytes. The result is not for a log.
func (id *Identity) Private() (IdentityPrivateKey, error) {
	state, err := id.lockPrivate()
	if err != nil {
		return nil, err
	}
	private := make(IdentityPrivateKey, 0, identityPrivateSize)
	private = append(private, state.mlDSASeed[:]...)
	private = append(private, state.edSeed[:]...)
	private = append(private, state.x25519[:]...)
	state.mu.RUnlock()
	return private, nil
}

// Private returns a copy of the signed prekey's X25519 private scalar, of
// the type SignedPreKeyRestoreParams holds it in. The caller owns and must
// clear the returned value. String, log/slog and fmt with every verb but %p
// and %w show none of its bytes; MarshalText writes them, for a store.
func (k *SignedPreKeyPair) Private() (X25519PrivateKey, error) {
	var out X25519PrivateKey
	err := k.copyPrivate((*[32]byte)(&out))
	return out, err
}

// copyPrivate copies the signed prekey's X25519 private scalar into dst,
// which the caller holds and clears, and returns the errors Private
// returns; it writes nothing on an error. It writes through dst, so the
// scalar is not returned by value through a result on the stack: Accept
// copies the scalar this way.
func (k *SignedPreKeyPair) copyPrivate(dst *[32]byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil SignedPreKeyPair", ErrUsage)
	}
	if k.state == nil {
		return ErrZeroed
	}
	k.state.mu.RLock()
	defer k.state.mu.RUnlock()
	if k.state.x25519Priv == nil {
		return ErrZeroed
	}
	*dst = *k.state.x25519Priv
	return nil
}

// Private returns copies of both one-time private contributions, of the
// types OneTimePreKeyRestoreParams holds them in. The caller owns and must
// clear the returned scalar and ML-KEM seed. String, log/slog and fmt with
// every verb but %p and %w show none of their bytes; MarshalText writes the
// scalar, and encoding/json the seed as base64, for a store.
func (k *OneTimePreKeyPair) Private() (x25519 X25519PrivateKey, kemSeed MLKEMSeed, err error) {
	if k == nil {
		return x25519, nil, fmt.Errorf("%w: nil OneTimePreKeyPair", ErrUsage)
	}
	if k.state == nil {
		return x25519, nil, ErrZeroed
	}
	k.state.mu.RLock()
	defer k.state.mu.RUnlock()
	if k.state.x25519Priv == nil || k.state.kem == nil || k.state.kem.dk == nil {
		return x25519, nil, ErrZeroed
	}
	seed, err := k.state.kem.seed()
	if err != nil {
		return x25519, nil, err
	}
	x25519 = *k.state.x25519Priv
	return x25519, seed, nil
}

// SignedPreKeyRestoreParams contains the persisted signed-prekey material and
// expected public values required for fail-closed restoration.
type SignedPreKeyRestoreParams struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	SignParams           SignParams
	ExpectedX25519Public X25519PublicKey
	X25519Private        X25519PrivateKey
	Signature            []byte
	ExpectedID           SignedPreKeyID
}

// SignedPreKeyFromPrivate restores a signed-prekey pair after re-deriving its
// public key and validating its identity signature and expected identifier.
// The pair keeps the public identity key of id, whose signature it checked:
// Accept and OpenEnvelope refuse it with another Identity.
//
// Everything it is given is local input, and its errors say which part is
// at fault. The checks run in the order of this list, and the first that
// fails gives the error:
//   - ErrUsage: a nil Identity.
//   - ErrZeroed: the Identity was zeroed.
//   - ErrUsage: a SignParams that NewSignedPreKey would refuse, with a
//     Context or a PartyID that is empty, too long or not valid UTF-8, or a
//     Timestamp that is zero, falls within the first second of the year 1
//     or falls outside the years 1 to 9999 UTC; then an ExpectedID that is
//     unset.
//   - ErrInvalidKey: an X25519 private scalar of all zero bytes.
//   - ErrKeyMismatch: an X25519 private scalar that does not give
//     ExpectedX25519Public. No scalar gives a value of small order or one
//     that is not canonically encoded, so such an expected value is reported
//     as this mismatch and not as ErrSmallOrderKey or ErrInvalidKey.
//   - ErrInvalidSignature: a Signature that is not SignatureSize bytes, or that the
//     Identity did not make over ExpectedX25519Public for this SignParams.
//   - ErrKeyMismatch: an ExpectedID that is not the identifier of this
//     Identity, SignParams and ExpectedX25519Public.
//
// The parameters arrive by value, so the function holds its own copy of the
// private scalar: it clears that copy before it returns. The caller's value
// is the caller's to clear.
func (id *Identity) SignedPreKeyFromPrivate(restore SignedPreKeyRestoreParams) (*SignedPreKeyPair, error) {
	return id.signedPreKeyFromPrivate(&restore)
}

// signedPreKeyFromPrivate restores a signed-prekey pair from restore and
// clears restore.X25519Private, whatever it returns.
func (id *Identity) signedPreKeyFromPrivate(restore *SignedPreKeyRestoreParams) (*SignedPreKeyPair, error) {
	defer clear(restore.X25519Private[:])
	var identity PublicIdentity
	if err := id.copyPublic(&identity); err != nil {
		return nil, err
	}
	p := restore.SignParams
	if err := p.validateForSigning(); err != nil {
		return nil, err
	}
	if !restore.ExpectedID.valid() {
		return nil, fmt.Errorf("%w: expected signed prekey id is not canonical", ErrUsage)
	}
	p.Timestamp = time.Unix(p.Timestamp.Unix(), 0).UTC()
	if isAllZero(restore.X25519Private[:]) {
		return nil, fmt.Errorf("%w: X25519 private key is all zero", ErrInvalidKey)
	}
	derived, err := derivedX25519Public(restore.X25519Private[:])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(derived[:], restore.ExpectedX25519Public[:]) != 1 {
		return nil, ErrKeyMismatch
	}
	computedID, err := verifySignedPreKeyAndID(identity, restore.ExpectedX25519Public, restore.Signature, p)
	if err != nil {
		return nil, err
	}
	if computedID != restore.ExpectedID {
		return nil, ErrKeyMismatch
	}
	return &SignedPreKeyPair{
		state:     &signedPreKeyState{x25519Priv: privateScalar(restore.X25519Private[:])},
		x25519Pub: restore.ExpectedX25519Public,
		params:    p,
		signature: append([]byte(nil), restore.Signature...),
		id:        computedID,
		signer:    identity,
	}, nil
}

// OneTimePreKeyRestoreParams contains both persisted one-time private
// contributions and the public values required for fail-closed restoration.
type OneTimePreKeyRestoreParams struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	SignParams           SignParams
	SignedPreKeyPublic   X25519PublicKey
	ID                   OneTimePreKeyID
	ExpectedX25519Public X25519PublicKey
	ExpectedMLKEMPublic  MLKEMEncapsulationKey
	X25519Private        X25519PrivateKey
	MLKEMSeed            MLKEMSeed
	Signature            []byte
}

// OneTimePreKeyFromPrivate restores and validates both one-time private
// halves, the full signed-prekey epoch binding, and the identity signature. It
// cannot determine whether a tombstone
// already consumed this record; the authoritative store must refuse such a
// restore.
//
// Everything it is given is local input, and its errors say which part is
// at fault. The checks run in the order of this list, and the first that
// fails gives the error:
//   - ErrUsage: a nil Identity.
//   - ErrZeroed: the Identity was zeroed.
//   - ErrUsage: a SignParams that NewSignedPreKey would refuse, with a
//     Context or a PartyID that is empty, too long or not valid UTF-8, or a
//     Timestamp that is zero, falls within the first second of the year 1
//     or falls outside the years 1 to 9999 UTC; then an ID that is unset.
//   - ErrInvalidKey: an X25519 private scalar of all zero bytes.
//   - ErrKeyMismatch: an X25519 private scalar that does not give
//     ExpectedX25519Public. No scalar gives a value of small order or one
//     that is not canonically encoded, so such an expected value is reported
//     as this mismatch and not as ErrSmallOrderKey or ErrInvalidKey.
//   - ErrInvalidKey: an MLKEMSeed that is not a 64-byte ML-KEM-1024 seed.
//   - ErrKeyMismatch: a seed that does not give ExpectedMLKEMPublic, an
//     expected encapsulation key that ML-KEM refuses included.
//   - ErrInvalidKey: a SignedPreKeyPublic that is not canonically encoded.
//   - ErrSmallOrderKey: a SignedPreKeyPublic of small order.
//   - ErrInvalidSignature: a Signature that is not SignatureSize bytes, or that the
//     Identity did not make over this record for this SignParams and signed
//     prekey.
//
// The parameters arrive by value, so the function holds its own copy of the
// X25519 private scalar: it clears that copy before it returns. The caller's
// value and the MLKEMSeed slice are the caller's to clear.
func (id *Identity) OneTimePreKeyFromPrivate(restore OneTimePreKeyRestoreParams) (*OneTimePreKeyPair, error) {
	return id.oneTimePreKeyFromPrivate(&restore)
}

// oneTimePreKeyFromPrivate restores a one-time prekey pair from restore and
// clears restore.X25519Private, whatever it returns.
func (id *Identity) oneTimePreKeyFromPrivate(restore *OneTimePreKeyRestoreParams) (*OneTimePreKeyPair, error) {
	defer clear(restore.X25519Private[:])
	var identity PublicIdentity
	if err := id.copyPublic(&identity); err != nil {
		return nil, err
	}
	p := restore.SignParams
	if err := p.validateForSigning(); err != nil {
		return nil, err
	}
	if !restore.ID.valid() {
		return nil, fmt.Errorf("%w: one-time prekey id is not set", ErrUsage)
	}
	p.Timestamp = time.Unix(p.Timestamp.Unix(), 0).UTC()
	if isAllZero(restore.X25519Private[:]) {
		return nil, fmt.Errorf("%w: X25519 private key is all zero", ErrInvalidKey)
	}
	derived, err := derivedX25519Public(restore.X25519Private[:])
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(derived[:], restore.ExpectedX25519Public[:]) != 1 {
		return nil, ErrKeyMismatch
	}
	kem, err := kemPrivateFromSeed(restore.MLKEMSeed)
	if err != nil {
		return nil, err
	}
	mlkem, err := kem.encapsPublic()
	if err != nil {
		kem.zero()
		return nil, err
	}
	if subtle.ConstantTimeCompare(mlkem[:], restore.ExpectedMLKEMPublic[:]) != 1 {
		kem.zero()
		return nil, ErrKeyMismatch
	}
	record := OneTimePreKey{
		ID:             restore.ID,
		X25519:         restore.ExpectedX25519Public,
		MLKEM:          restore.ExpectedMLKEMPublic,
		Signature:      restore.Signature,
		SignedPreKeyID: signedPreKeyID(p, identity, restore.SignedPreKeyPublic),
	}
	if err := verifyOneTimePreKey(identity, restore.SignedPreKeyPublic, p, &record); err != nil {
		kem.zero()
		return nil, err
	}
	record.Signature = append([]byte(nil), restore.Signature...)
	return &OneTimePreKeyPair{
		state: &oneTimePreKeyState{
			x25519Priv: privateScalar(restore.X25519Private[:]),
			kem:        kem,
		},
		record: record,
	}, nil
}
