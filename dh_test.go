// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"testing"
)

func nonCanonicalX25519AliasOfOne() [32]byte {
	alias := [32]byte{1}
	alias[31] = 0x80
	return alias
}

func TestDHRejectsAllSmallOrderInputs(t *testing.T) {
	t.Parallel()
	_, priv, err := newX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for i := range lowOrderPoints {
		want := error(ErrSmallOrderKey)
		if i >= 5 {
			want = ErrInvalidKey
		}
		if _, err := dh(priv, lowOrderPoints[i][:]); !errors.Is(err, want) {
			t.Errorf("point %d: want %v, got %v", i, want, err)
		}
	}
}

func TestDHRejectsNonCanonicalEncoding(t *testing.T) {
	t.Parallel()
	_, priv, err := newX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	nonCanonical := nonCanonicalX25519AliasOfOne()
	if _, err := dh(priv, nonCanonical[:]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("non-canonical point: want ErrInvalidKey, got %v", err)
	}
}

func TestDHRejectsBadSizes(t *testing.T) {
	t.Parallel()
	_, priv, _ := newX25519KeyPair()
	if _, err := dh(priv[:31], make([]byte, 32)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short scalar: want ErrInvalidKey, got %v", err)
	}
	if _, err := dh(priv, make([]byte, 31)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short point: want ErrInvalidKey, got %v", err)
	}
}

func TestDHAgreement(t *testing.T) {
	t.Parallel()
	pubA, privA, _ := newX25519KeyPair()
	pubB, privB, _ := newX25519KeyPair()
	ab, err := dh(privA, pubB[:])
	if err != nil {
		t.Fatal(err)
	}
	ba, err := dh(privB, pubA[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, ba) {
		t.Fatal("DH not commutative")
	}
}

func TestZero(t *testing.T) {
	t.Parallel()
	b := []byte{1, 2, 3}
	zero(b)
	if !bytes.Equal(b, []byte{0, 0, 0}) {
		t.Fatal("not zeroed")
	}
	zero(nil) // must not panic
}
