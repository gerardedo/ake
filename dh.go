// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/rand"
	"crypto/subtle"
	"fmt"

	"filippo.io/edwards25519/field"
)

const maxX25519KeyGenerationAttempts = 8

// lowOrderPoints records Curve25519 u-coordinates historically rejected by
// common X25519 implementations. Five entries are canonical small-order
// points. Three are non-canonical aliases retained as documentation and
// defense in depth, although canonicalNonSmallOrder rejects them before this
// table is consulted.
//
// This table is not the complete input guard. Peer inputs first pass strict
// canonical decoding, and dh also checks the DH output. Any canonical input
// that reduces to a small-order output is therefore rejected even when its
// byte encoding is not listed here.
var lowOrderPoints = [8][32]byte{
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
	{0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00},
	{0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
		0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{0xcd, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
		0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x80},
}

// rejectSmallOrder returns ErrSmallOrderKey when p encodes one of the known
// small-order points, ErrInvalidKey when it is not 32 bytes. The comparison
// is constant-time per candidate.
func rejectSmallOrder(p []byte) error {
	if len(p) != 32 {
		return fmt.Errorf("%w: point is %d bytes, want 32", ErrInvalidKey, len(p))
	}
	for i := range lowOrderPoints {
		if subtle.ConstantTimeCompare(p, lowOrderPoints[i][:]) == 1 {
			return ErrSmallOrderKey
		}
	}
	return nil
}

// canonicalNonSmallOrder requires the unique canonical 32-byte encoding of an
// X25519 u-coordinate (u < 2^255-19 with bit 255 clear), rejects small-order
// points, and returns the validated encoding. RFC 7748 permits implementations
// to mask and reduce peer inputs, but this protocol signs raw public-key bytes;
// accepting aliases would disagree with SPEC.md's canonical-wire invariant.
func canonicalNonSmallOrder(key []byte) ([32]byte, error) {
	var out [32]byte
	if len(key) != 32 {
		return out, fmt.Errorf("%w: point is %d bytes, want 32", ErrInvalidKey, len(key))
	}
	if key[31]&0x80 != 0 {
		return out, fmt.Errorf("%w: non-canonical x25519 encoding", ErrInvalidKey)
	}
	var fe field.Element
	if _, err := fe.SetBytes(key); err != nil {
		return out, fmt.Errorf("%w: non-canonical x25519 encoding: %v", ErrInvalidKey, err)
	}
	canon := fe.Bytes()
	if subtle.ConstantTimeCompare(key, canon) != 1 {
		return out, fmt.Errorf("%w: non-canonical x25519 encoding", ErrInvalidKey)
	}
	if err := rejectSmallOrder(canon); err != nil {
		return out, err
	}
	copy(out[:], canon)
	return out, nil
}

// rejectSmallOrderCanonical is the error-only view of canonicalNonSmallOrder,
// for callers that do not need the canonical encoding.
func rejectSmallOrderCanonical(key []byte) error {
	_, err := canonicalNonSmallOrder(key)
	return err
}

// dh performs X25519 scalar multiplication with small-order rejection on
// both the input point and the resulting shared secret.
func dh(scalar, point []byte) ([]byte, error) {
	if len(scalar) != 32 {
		return nil, fmt.Errorf("%w: scalar is %d bytes, want 32", ErrInvalidKey, len(scalar))
	}
	canonical, err := canonicalNonSmallOrder(point)
	if err != nil {
		return nil, err
	}
	// The scalar and the point have passed the checks above, which include
	// every check crypto/ecdh makes of them, so neither constructor fails on
	// them; an error is returned as crypto/ecdh gives it.
	curve := ecdh.X25519()
	privateKey, err := x25519Operation(func() (*ecdh.PrivateKey, error) { return curve.NewPrivateKey(scalar) })
	if err != nil {
		return nil, fmt.Errorf("ake: x25519: %w", err)
	}
	publicKey, err := x25519Operation(func() (*ecdh.PublicKey, error) { return curve.NewPublicKey(canonical[:]) })
	if err != nil {
		return nil, fmt.Errorf("ake: x25519: %w", err)
	}
	out, err := x25519Operation(func() ([]byte, error) { return privateKey.ECDH(publicKey) })
	if err != nil {
		// X25519 ECDH only fails here on a low-order input that escaped the
		// explicit byte-list; classify it for callers.
		return nil, fmt.Errorf("%w: x25519 rejected point: %v", ErrSmallOrderKey, err)
	}
	if err := rejectSmallOrder(out); err != nil {
		zero(out)
		return nil, err
	}
	return out, nil
}

// newX25519KeyPair generates a Curve25519 key pair. crypto/ecdh draws the
// private scalar from the generator of Go's cryptographic module and ignores
// the reader it is given; with GODEBUG=cryptocustomrand=1 it reads that
// reader, crypto/rand.Reader as the variable is at the call, and an error
// that crypto/ecdh reports from the reader is returned wrapped. crypto/ecdh
// uses io.ReadFull, which accepts a full final read accompanied by a non-EOF
// error. That holds with fips140=only as well,
// on Go 1.26.2 and Go 1.27.2: the call runs outside the mode's enforcement,
// so the scalar is the bytes that reader gives, a combination SPEC.md
// section 17 forbids. The all-zero raw encoding is the persisted prekey
// sentinel for an erased scalar, so generation rejects it and retries a
// bounded number of times rather than producing a key that restoration would
// refuse. The caller owns and clears priv.
func newX25519KeyPair() (pub [32]byte, priv []byte, err error) {
	for range maxX25519KeyGenerationAttempts {
		key, err := x25519Operation(func() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) })
		if err != nil {
			return pub, nil, fmt.Errorf("ake: generate key: %w", err)
		}
		priv = key.Bytes()
		if !isAllZero(priv) {
			copy(pub[:], key.PublicKey().Bytes())
			return pub, priv, nil
		}
		zero(priv)
	}
	return pub, nil, fmt.Errorf("%w: random source repeatedly returned an all-zero X25519 private key", ErrInvalidKey)
}

// x25519Operation runs op, which makes one call of crypto/ecdh's X25519,
// outside the enforcement of FIPS 140-only mode, and returns what op
// returns. Each X25519 shared secret enters the key derivation of section 7
// of SPEC.md together with the ML-KEM-1024 shared secret; the "FIPS 140-3"
// section of the package documentation says what that derivation is and
// which of its algorithms are approved. op holds the X25519 call alone, so
// the checks of its inputs and output, and every other algorithm around it,
// run under the mode's enforcement.
func x25519Operation[T any](op func() (T, error)) (T, error) {
	var out T
	var err error
	fips140.WithoutEnforcement(func() { out, err = op() })
	return out, err
}
