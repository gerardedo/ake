// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"

	"filippo.io/edwards25519"
)

// lowOrderEd25519 lists the eight torsion-point encodings on edwards25519
// (orders 1, 2, 4, 4, 8, 8, 8, 8). An identity key that is one of these
// is not a real public key: the Ed25519 verifier accepts forged component
// signatures under the order-1 point, so admitting one would remove that
// component's assurance. ML-DSA verification would still be required.
// Identity validation rejects all eight, and
// signature verification refuses each of them as the R of a signature.
var lowOrderEd25519 = [8][32]byte{
	{0x01},
	{0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
	{},
	{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05},
	{0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a},
	{0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa},
}

// isLowOrderEd25519 reports whether encoded is one of the eight encodings in
// lowOrderEd25519. Its callers pass a public identity key or the R of a
// signature, neither of which is secret, so the comparison is not
// constant-time.
func isLowOrderEd25519(encoded [32]byte) bool {
	for i := range lowOrderEd25519 {
		if encoded == lowOrderEd25519[i] {
			return true
		}
	}
	return false
}

// orderMinusOne is L-1 (the edwards25519 prime group order minus one) in
// little-endian canonical scalar encoding, where
// L = 2^252 + 27742317777372353535851937790883648493. It exists so
// inPrimeOrderSubgroup can compute [L]P: a Scalar cannot hold L itself
// (SetCanonicalBytes rejects L as non-canonical, since scalars must be < L),
// but L-1 is canonical, so [L]P = [L-1]P + P.
var orderMinusOne = func() *edwards25519.Scalar {
	b := [32]byte{
		0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
		0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
	}
	s, err := edwards25519.NewScalar().SetCanonicalBytes(b[:])
	if err != nil {
		panic("ake: invalid L-1 scalar constant: " + err.Error())
	}
	return s
}()

// inPrimeOrderSubgroup reports whether p lies in the prime-order subgroup,
// i.e. [L]p == identity. L is prime and the identity point (order 1) is
// rejected separately, so this accepts exactly the order-L subgroup and
// rejects every mixed-order point (a prime-order point plus a torsion
// component). Computed as [L-1]p + p because a Scalar cannot represent L.
func inPrimeOrderSubgroup(p *edwards25519.Point) bool {
	q := new(edwards25519.Point).ScalarMult(orderMinusOne, p) // [L-1]p
	q.Add(q, p)                                               // [L]p
	return q.Equal(edwards25519.NewIdentityPoint()) == 1
}

// validateIdentityKey enforces that pub is a canonical edwards25519
// encoding, is not one of the eight pure low-order (torsion) points, and
// lies in the prime-order subgroup. filippo's SetBytes accepts non-canonical
// (y >= p), torsion, and mixed-order encodings, so each is checked
// explicitly here. Together these are a full prime-order subgroup membership
// test: a mixed-order point (prime plus torsion) is rejected, closing the
// low-order identities under which the ed25519 verifier accepts forged
// signatures as well as any cofactor-related malleability.
func validateIdentityKey(pub [32]byte) error {
	_, err := validatedIdentityPoint(pub)
	return err
}

// validatedIdentityPoint runs the same checks as validateIdentityKey and
// returns the parsed point.
func validatedIdentityPoint(pub [32]byte) (*edwards25519.Point, error) {
	p, err := new(edwards25519.Point).SetBytes(pub[:])
	if err != nil {
		return nil, fmt.Errorf("%w: not a valid ed25519 point: %v", ErrInvalidKey, err)
	}
	// These comparisons are on a public identity key, not secret material, so
	// they are intentionally non-constant-time (plain bytesEqual and ==).
	// Canonical: the re-encoding must match the input exactly.
	if !bytesEqual(p.Bytes(), pub[:]) {
		return nil, fmt.Errorf("%w: non-canonical ed25519 encoding", ErrInvalidKey)
	}
	if isLowOrderEd25519(pub) {
		return nil, fmt.Errorf("%w: low-order ed25519 identity", ErrInvalidKey)
	}
	if !inPrimeOrderSubgroup(p) {
		return nil, fmt.Errorf("%w: ed25519 identity not in the prime-order subgroup", ErrInvalidKey)
	}
	return p, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
