// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/mlkem"
	"fmt"
)

// Fixed ML-KEM-1024 sizes, per FIPS 203, for the values this package carries
// in exported types: the encapsulation (public) key carried by a signed hybrid
// one-time prekey, and the ciphertext carried on an initial message.
const (
	// MLKEMEncapsulationKeySize is the length of an ML-KEM-1024 encapsulation
	// (public) key, as carried in OneTimePreKey.MLKEM.
	MLKEMEncapsulationKeySize = mlkem.EncapsulationKeySize1024
	// MLKEMCiphertextSize is the length of an ML-KEM-1024 ciphertext, as carried
	// in InitialMessage.MLKEMCiphertext.
	MLKEMCiphertextSize = mlkem.CiphertextSize1024
)

// Internal ML-KEM-1024 sizes: the decapsulation-key seed (the 64-byte d‖z pair
// that crypto/mlkem uses to encode and restore a private key) and the shared
// secret produced by both Encapsulate and Decapsulate. Neither appears in an
// exported signature — the seed crosses the API as a length-checked []byte.
const (
	kemSeedSize   = 64
	kemSharedSize = 32
)

// kemPrivate wraps an ML-KEM-1024 decapsulation (private) key. It is the
// production KEM used by Initiate, Accept, the wire format, and prekey
// persistence: OneTimePreKeyPair's private state holds one, Accept
// decapsulates against it, and its seed is what persistence.go must store
// under authenticated encryption. This wrapper itself carries no session,
// transcript, or wire-format semantics of its own — those live in agree.go,
// session.go, and wire.go.
//
// kemPrivate is not safe for concurrent use with zero.
type kemPrivate struct {
	dk *mlkem.DecapsulationKey1024
}

// newKEMPrivate generates a fresh ML-KEM-1024 key pair. crypto/mlkem draws the
// seed from the generator of Go's cryptographic module (its SP 800-90A DRBG
// in FIPS mode, the operating system's generator otherwise); an assignment
// to crypto/rand.Reader does not change where it comes from.
func newKEMPrivate() (*kemPrivate, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("ake: generate ML-KEM-1024 key: %w", err)
	}
	return &kemPrivate{dk: dk}, nil
}

// kemPrivateFromSeed restores a key pair from its 64-byte d‖z seed. The
// seed is not copied into the wrapper; the caller keeps ownership (and
// zeroing responsibility) of the slice it passes in.
func kemPrivateFromSeed(seed []byte) (*kemPrivate, error) {
	if len(seed) != kemSeedSize {
		return nil, fmt.Errorf("%w: ML-KEM-1024 seed is %d bytes, want %d", ErrInvalidKey, len(seed), kemSeedSize)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-1024 seed rejected: %v", ErrInvalidKey, err)
	}
	return &kemPrivate{dk: dk}, nil
}

// encapsPublic returns the ML-KEM-1024 encapsulation (public) key, a fresh
// copy owned by the caller.
func (k *kemPrivate) encapsPublic() ([MLKEMEncapsulationKeySize]byte, error) {
	var out [MLKEMEncapsulationKeySize]byte
	if k == nil || k.dk == nil {
		return out, ErrZeroed
	}
	pub := k.dk.EncapsulationKey().Bytes()
	if len(pub) != MLKEMEncapsulationKeySize {
		return out, fmt.Errorf("%w: ML-KEM-1024 encapsulation key is %d bytes, want %d", ErrInvalidKey, len(pub), MLKEMEncapsulationKeySize)
	}
	copy(out[:], pub)
	return out, nil
}

// seed returns the 64-byte d‖z seed that reconstructs this key pair via
// kemPrivateFromSeed, a fresh copy owned by the caller.
func (k *kemPrivate) seed() ([]byte, error) {
	if k == nil || k.dk == nil {
		return nil, ErrZeroed
	}
	// Bytes already returns a fresh caller-owned copy. Returning it directly
	// avoids creating a second secret seed buffer that this package cannot
	// reliably scrub after the copy.
	return k.dk.Bytes(), nil
}

// decapsulate recovers the shared secret encapsulated in ct.
//
// A ciphertext of the correct length never causes an error return: FIPS 203
// decapsulation is total over correctly-sized input by design (implicit
// rejection substitutes a pseudorandom secret for a ciphertext that does not
// correspond to a real encapsulation, rather than failing). Only the length
// check below can reject an input.
func (k *kemPrivate) decapsulate(ct []byte) ([]byte, error) {
	if k == nil || k.dk == nil {
		return nil, ErrZeroed
	}
	if len(ct) != MLKEMCiphertextSize {
		return nil, fmt.Errorf("%w: ML-KEM-1024 ciphertext is %d bytes, want %d", ErrInvalidKey, len(ct), MLKEMCiphertextSize)
	}
	ss, err := k.dk.Decapsulate(ct)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-1024 decapsulate: %v", ErrInvalidKey, err)
	}
	return ss, nil
}

// zero scrubs this wrapper's own state and unlinks the decapsulation key.
// It is best-effort: crypto/mlkem.DecapsulationKey1024 keeps its private
// material (matrix, decompressed vectors, sampled polynomials) in
// unexported fields with no Zero method of its own, so this cannot scrub
// the stdlib's internal copy — only drop this wrapper's reference to it,
// leaving that memory to the garbage collector. zero is idempotent and
// safe on a nil receiver.
func (k *kemPrivate) zero() {
	if k == nil {
		return
	}
	k.dk = nil
}

// parseKEMPublic parses pub as an ML-KEM-1024 encapsulation key.
// NewEncapsulationKey1024 validates the FIPS 203 polynomial encoding, so a
// right-size but structurally invalid key (non-canonical coefficients) is
// rejected here — size alone is not sufficient. It exists as a standalone
// seam so the signed-prekey verifier and the wire decoder can reject a
// malformed ML-KEM key on a directly-constructed struct, not only during
// encapsulation.
func parseKEMPublic(pub []byte) (*mlkem.EncapsulationKey1024, error) {
	if len(pub) != MLKEMEncapsulationKeySize {
		return nil, fmt.Errorf("%w: ML-KEM-1024 encapsulation key is %d bytes, want %d", ErrInvalidKey, len(pub), MLKEMEncapsulationKeySize)
	}
	ek, err := mlkem.NewEncapsulationKey1024(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-KEM-1024 encapsulation key rejected: %v", ErrInvalidKey, err)
	}
	return ek, nil
}

// kemEncapsulate parses pub as an ML-KEM-1024 encapsulation key and
// encapsulates a fresh shared secret against it. As in newKEMPrivate, the
// randomness is that of Go's cryptographic module, whatever
// crypto/rand.Reader holds.
func kemEncapsulate(pub []byte) (ss []byte, ct [MLKEMCiphertextSize]byte, err error) {
	return kemEncapsulateWith(pub, systemEncapsulate)
}

// systemEncapsulate is crypto/mlkem's encapsulation, with the randomness of
// Go's cryptographic module.
func systemEncapsulate(ek *mlkem.EncapsulationKey1024) (sharedKey, ciphertext []byte, err error) {
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}

// kemEncapsulateWith is kemEncapsulate with the FIPS 203 encapsulation
// given as encapsulate. kemEncapsulate passes systemEncapsulate; a test
// passes the standard library's encapsulation with given randomness, which
// pins the ciphertext and the shared secret this function returns to the
// NIST vectors.
//
// The shared secret it returns is a copy in a 32-byte buffer of its own.
// Some releases of crypto/mlkem return the shared key as the first half of
// a 64-byte slice whose capacity also holds the encapsulation's randomness,
// from which, with the ciphertext, the key can be computed again; clearing
// the 32 bytes the caller sees would leave that randomness in place. So the
// slice encapsulate returns is cleared up to its capacity before this
// function returns, whatever it returns.
func kemEncapsulateWith(pub []byte, encapsulate func(*mlkem.EncapsulationKey1024) ([]byte, []byte, error)) (ss []byte, ct [MLKEMCiphertextSize]byte, err error) {
	ek, err := parseKEMPublic(pub)
	if err != nil {
		return nil, ct, err
	}
	sharedKey, ciphertext, err := encapsulate(ek)
	defer clear(sharedKey[:cap(sharedKey)])
	if err != nil {
		return nil, ct, fmt.Errorf("ake: ML-KEM-1024 encapsulate: %w", err)
	}
	if len(sharedKey) != kemSharedSize || len(ciphertext) != MLKEMCiphertextSize {
		return nil, ct, fmt.Errorf("ake: ML-KEM-1024 encapsulation gave a %d-byte secret and a %d-byte ciphertext", len(sharedKey), len(ciphertext))
	}
	ss = make([]byte, kemSharedSize)
	copy(ss, sharedKey)
	copy(ct[:], ciphertext)
	return ss, ct, nil
}
