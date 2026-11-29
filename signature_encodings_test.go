// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

// Section 17 of the specification counts the strings of 32 bytes that fail a
// condition of the canonical Ed25519 encoding, how many of them a decoder
// that does not apply the conditions reads as a point, and of what order
// those points are, and concludes that none is a point of order L. The
// counts are the ones found by going through every such string, and each is
// refused as an identity key for its encoding.
func TestEd25519EncodingsThatAreNotCanonical(t *testing.T) {
	// A y-coordinate that is not below p: the nineteen numbers from p to
	// 2^255 - 1, each with the sign bit clear and set.
	var encodings [][32]byte
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	p.Sub(p, big.NewInt(19))
	for excess := range int64(19) {
		var encoded [32]byte
		for i, b := range new(big.Int).Add(p, big.NewInt(excess)).FillBytes(make([]byte, 32)) {
			encoded[31-i] = b
		}
		encodings = append(encodings, encoded)
		encoded[31] |= 0x80
		encodings = append(encodings, encoded)
	}
	// The sign bit set where x = 0, on a y-coordinate below p: x is zero
	// for y = 1 and for y = p - 1 only, the points of order 1 and 2.
	for _, row := range []int{0, 1} {
		encoded := lowOrderEd25519[row]
		point, err := new(edwards25519.Point).SetBytes(encoded[:])
		if err != nil {
			t.Fatal(err)
		}
		if negated := new(edwards25519.Point).Negate(point); negated.Equal(point) != 1 {
			t.Fatalf("the small-order point %x is not its own negative, so its x is not zero", encoded)
		}
		encoded[31] |= 0x80
		encodings = append(encodings, encoded)
	}
	if highY, signBit := identityWithHighY(), identityWithSignBit(); encodings[2] != highY || encodings[len(encodings)-2] != signBit {
		t.Fatalf("the encodings %x and %x of the vector file are not where this test builds them", highY, signBit)
	}

	identity := edwards25519.NewIdentityPoint()
	seen := map[[32]byte]bool{}
	points, small, mixed := 0, 0, 0
	for _, encoded := range encodings {
		if seen[encoded] {
			t.Fatalf("%x is built twice", encoded)
		}
		seen[encoded] = true
		err := validateIdentityKey(encoded)
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%x as an identity key = %v, want ErrInvalidKey", encoded, err)
		}
		point, decodeErr := new(edwards25519.Point).SetBytes(encoded[:])
		if decodeErr != nil {
			continue
		}
		points++
		if canonicalPoint(t, encoded[:]) {
			t.Errorf("%x is the canonical encoding of a point", encoded)
		}
		if err == nil || !strings.Contains(err.Error(), "non-canonical") {
			t.Errorf("%x as an identity key = %v, want it refused for its encoding", encoded, err)
		}
		cleared := new(edwards25519.Point).MultByCofactor(point)
		switch {
		case cleared.Equal(identity) == 1:
			small++
		case inPrimeOrderSubgroup(point):
			t.Errorf("%x decodes to a point of order L", encoded)
		case !inPrimeOrderSubgroup(cleared):
			t.Errorf("%x decodes to a point whose multiple by 8 is not of order L", encoded)
		default:
			mixed++
		}
	}

	spec := foldDocument(t, "SPEC.md")
	stated := regexp.MustCompile("Of the (\\d+) strings of 32 bytes that fail a condition of the canonical encoding, " +
		"(\\d+) decode to a point when the conditions are not applied: (\\d+) to a point of small order, " +
		"and (\\d+) to the sum of a point of order `L` and a point of small order other than the identity\\. " +
		"None decodes to a point of order `L`\\.").FindStringSubmatch(spec)
	if stated == nil {
		t.Fatal("section 17 does not count the encodings that are not canonical in the form this test reads")
	}
	for i, want := range []int{len(encodings), points, small, mixed} {
		if stated[i+1] != strconv.Itoa(want) {
			t.Errorf("section 17 counts %s where going through the encodings gives %d (all, points, of small order, sums: %d, %d, %d, %d)",
				stated[i+1], want, len(encodings), points, small, mixed)
		}
	}
	again := regexp.MustCompile(`Such an .R. is one of the (\d+) encodings above`).FindStringSubmatch(spec)
	if again == nil || again[1] != strconv.Itoa(mixed) {
		t.Errorf("section 17 does not say that an R that is not canonically encoded and not of small order is one of the %d encodings: %v", mixed, again)
	}
}
