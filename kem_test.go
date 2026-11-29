// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/mlkem"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A crypto/mlkem that returns the shared key as the first 32 bytes of a
// 64-byte slice, whose other 32 bytes hold the encapsulation's randomness,
// leaves the randomness to whoever clears only the key. kemEncapsulateWith,
// given such a slice, returns the key in a buffer of its own, equal to the
// first 32 bytes, and has cleared all 64 bytes when it returns, as it has
// when it refuses what encapsulate returned.
func TestKEMEncapsulationClearsTheWholeSliceItIsGiven(t *testing.T) {
	priv, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.zero()
	pub, err := priv.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	given := make([]byte, 2*kemSharedSize)
	for i := range given {
		given[i] = byte(i + 1)
	}
	want := bytes.Clone(given[:kemSharedSize])
	ciphertext := bytes.Repeat([]byte{0x5c}, MLKEMCiphertextSize)
	ss, ct, err := kemEncapsulateWith(pub[:], func(*mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
		return given[:kemSharedSize], ciphertext, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss, want) || !bytes.Equal(ct[:], ciphertext) {
		t.Fatalf("kemEncapsulateWith returned %x and a ciphertext equal %v, want %x and the ciphertext it was given", ss, bytes.Equal(ct[:], ciphertext), want)
	}
	if cap(ss) != kemSharedSize {
		t.Errorf("the returned secret has a capacity of %d bytes, want %d", cap(ss), kemSharedSize)
	}
	if !isAllZero(given) {
		t.Errorf("the slice crypto/mlkem returned is %x after kemEncapsulateWith returned, want all 64 bytes zero", given)
	}

	// An encapsulation that fails, or returns a key of another length, is
	// refused, and the slice it returned is cleared all the same.
	for _, c := range []struct {
		name   string
		length int
		err    error
	}{
		{"an encapsulation that returns an error", kemSharedSize, errors.New("encapsulation failed")},
		{"a key one byte short", kemSharedSize - 1, nil},
		{"a key one byte long", kemSharedSize + 1, nil},
	} {
		given := make([]byte, 2*kemSharedSize)
		for i := range given {
			given[i] = byte(i + 1)
		}
		ss, _, err := kemEncapsulateWith(pub[:], func(*mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
			return given[:c.length], ciphertext, c.err
		})
		if err == nil || ss != nil {
			t.Errorf("%s: a secret %x and %v, want a refusal and no secret", c.name, ss, err)
		}
		if !isAllZero(given) {
			t.Errorf("%s: the slice crypto/mlkem returned is %x after kemEncapsulateWith returned, want all 64 bytes zero", c.name, given)
		}
	}
}

func TestKEMRoundTrip(t *testing.T) {
	t.Parallel()
	priv, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := priv.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	ss1, ct, err := kemEncapsulate(pub[:])
	if err != nil {
		t.Fatal(err)
	}
	if len(ss1) != kemSharedSize {
		t.Fatalf("shared secret is %d bytes, want %d", len(ss1), kemSharedSize)
	}
	ss2, err := priv.decapsulate(ct[:])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss1, ss2) {
		t.Fatal("encapsulate/decapsulate shared secrets differ")
	}
}

func TestKEMRejectsBadSizes(t *testing.T) {
	t.Parallel()
	priv, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}

	// A seed of any other length, a longer one included, is refused for its
	// length, which the error states, before ML-KEM is given it.
	for _, size := range []int{0, kemSeedSize - 1, kemSeedSize + 1, 2 * kemSeedSize} {
		_, err := kemPrivateFromSeed(make([]byte, size))
		if !errors.Is(err, ErrInvalidKey) || !strings.Contains(err.Error(), fmt.Sprintf("seed is %d bytes, want %d", size, kemSeedSize)) {
			t.Errorf("a seed of %d bytes: %v; want ErrInvalidKey for its length", size, err)
		}
	}

	if _, err := priv.decapsulate(make([]byte, MLKEMCiphertextSize-1)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short ciphertext: want ErrInvalidKey, got %v", err)
	}
	if _, err := priv.decapsulate(make([]byte, MLKEMCiphertextSize+1)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("long ciphertext: want ErrInvalidKey, got %v", err)
	}

	if _, _, err := kemEncapsulate(make([]byte, MLKEMEncapsulationKeySize-1)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short public key: want ErrInvalidKey, got %v", err)
	}
	if _, _, err := kemEncapsulate(make([]byte, MLKEMEncapsulationKeySize+1)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("long public key: want ErrInvalidKey, got %v", err)
	}
}

// A right-size but structurally invalid encapsulation key (every byte 0xFF)
// decodes to polynomial coefficients that are not canonical mod q=3329;
// crypto/mlkem's own ByteDecode validation must reject it — size alone is
// not sufficient to accept a peer-supplied public key.
func TestKEMRejectsMalformedPublic(t *testing.T) {
	t.Parallel()
	bad := bytes.Repeat([]byte{0xFF}, MLKEMEncapsulationKeySize)
	if _, _, err := kemEncapsulate(bad); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("malformed public key: want ErrInvalidKey, got %v", err)
	}
}

func TestKEMSeedRestore(t *testing.T) {
	t.Parallel()
	priv, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := priv.seed()
	if err != nil {
		t.Fatal(err)
	}
	if len(seed) != kemSeedSize {
		t.Fatalf("seed is %d bytes, want %d", len(seed), kemSeedSize)
	}
	wantPub, err := priv.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}

	restored, err := kemPrivateFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := restored.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	if gotPub != wantPub {
		t.Fatal("restored key's encapsulation public key does not match original")
	}

	// seed() must return a copy: mutating it must not affect the wrapper's
	// own state or a subsequently derived public key.
	seed[0] ^= 0xFF
	stillPub, err := priv.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	if stillPub != wantPub {
		t.Fatal("mutating the returned seed copy affected the wrapper's key")
	}
}

func TestKEMZeroFailsClosed(t *testing.T) {
	t.Parallel()
	priv, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}
	priv.zero()

	if _, err := priv.encapsPublic(); !errors.Is(err, ErrZeroed) {
		t.Errorf("encapsPublic after zero: want ErrZeroed, got %v", err)
	}
	if _, err := priv.seed(); !errors.Is(err, ErrZeroed) {
		t.Errorf("seed after zero: want ErrZeroed, got %v", err)
	}
	if _, err := priv.decapsulate(make([]byte, MLKEMCiphertextSize)); !errors.Is(err, ErrZeroed) {
		t.Errorf("decapsulate after zero: want ErrZeroed, got %v", err)
	}

	// zero must be idempotent and safe on a nil receiver.
	priv.zero()
	var nilPriv *kemPrivate
	nilPriv.zero()
	if _, err := nilPriv.encapsPublic(); !errors.Is(err, ErrZeroed) {
		t.Errorf("encapsPublic on nil receiver: want ErrZeroed, got %v", err)
	}
}
