// SPDX-License-Identifier: Apache-2.0

package xmss

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func testSeeds() (state, randomizer, public [N]byte) {
	for i := range state {
		state[i] = byte(i + 1)
		randomizer[i] = byte(0x40 + i)
		public[i] = byte(0x80 + i)
	}
	return state, randomizer, public
}

func TestGenerateSignAndVerifyAtTreeBoundaries(t *testing.T) {
	initial, randomizer, publicSeed := testSeeds()
	publicKey, tree, err := Generate(&initial, &publicSeed)
	if err != nil {
		t.Fatal(err)
	}
	if len(tree) != TreeSize {
		t.Fatalf("tree is %d bytes, want %d", len(tree), TreeSize)
	}
	if got := binary.BigEndian.Uint32(publicKey[:4]); got != OID {
		t.Fatalf("public-key OID = %d, want %d", got, OID)
	}

	wanted := map[uint32]bool{0: true, 1: true, 2: true, 511: true, 512: true, 1022: true, 1023: true}
	state := initial
	for index := uint32(0); index < LeafCount; index++ {
		var next, leafSeed [N]byte
		advanceInto(&state, &next, &leafSeed)
		clear(leafSeed[:])
		if wanted[index] {
			message := []byte("ake XMSS boundary statement")
			message = binary.BigEndian.AppendUint32(message, index)
			var signature Signature
			var gotNext [N]byte
			if err := Sign(&state, &randomizer, &publicKey, tree, index, message, &signature, &gotNext); err != nil {
				t.Fatalf("Sign at %d: %v", index, err)
			}
			if gotNext != next {
				t.Fatalf("Sign at %d returned the wrong next state", index)
			}
			if !Verify(publicKey[:], message, signature[:]) {
				t.Fatalf("Verify at %d failed", index)
			}
			if gotIndex, ok := Index(signature[:]); !ok || gotIndex != index {
				t.Fatalf("Index at %d = %d, %t", index, gotIndex, ok)
			}
			changed := signature
			changed[len(changed)-1] ^= 1
			if Verify(publicKey[:], message, changed[:]) {
				t.Fatalf("Verify at %d accepted a changed authentication path", index)
			}
			if Verify(publicKey[:], append(bytes.Clone(message), 0), signature[:]) {
				t.Fatalf("Verify at %d accepted a changed message", index)
			}
		}
		clear(state[:])
		state = next
	}
	clear(state[:])
	clear(tree)
}

func TestEverySignatureComponentIsAuthenticated(t *testing.T) {
	initial, randomizer, publicSeed := testSeeds()
	publicKey, tree, err := Generate(&initial, &publicSeed)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("component mutation")
	var signature Signature
	var next [N]byte
	if err := Sign(&initial, &randomizer, &publicKey, tree, 0, message, &signature, &next); err != nil {
		t.Fatal(err)
	}
	defer clear(next[:])
	for _, offset := range []int{0, 3, 4, 4 + N - 1, 4 + N, 4 + N + WOTSSignatureSize - 1, SignatureSize - 1} {
		changed := signature
		changed[offset] ^= 1
		if Verify(publicKey[:], message, changed[:]) {
			t.Errorf("changed signature byte %d verified", offset)
		}
	}
	for _, offset := range []int{0, 3, 4, 4 + N - 1, PublicKeySize - 1} {
		changed := publicKey
		changed[offset] ^= 1
		if Verify(changed[:], message, signature[:]) {
			t.Errorf("changed public-key byte %d verified", offset)
		}
	}
	if Verify(publicKey[:], message, signature[:SignatureSize-1]) || Verify(publicKey[:], message, append(signature[:], 0)) {
		t.Error("Verify accepted a signature of the wrong size")
	}
	clear(tree)
}

func TestForwardEvolutionCannotBeReversedByTheDocumentedOperation(t *testing.T) {
	state, _, _ := testSeeds()
	var next, output [N]byte
	advanceInto(&state, &next, &output)
	if next == state || output == state || next == output {
		t.Fatal("the two PRG branches or the prior state coincide")
	}
	zero := uint32Input(0)
	one := uint32Input(1)
	if next != prf(&state, &zero) || output != prf(&state, &one) {
		t.Fatal("advance does not use the documented zero and one branches")
	}
}

func TestSignRefusesAChangedCachedRootAndExhaustion(t *testing.T) {
	initial, randomizer, publicSeed := testSeeds()
	publicKey, tree, err := Generate(&initial, &publicSeed)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(tree)
	changed[len(changed)-1] ^= 1
	var signature Signature
	var next [N]byte
	if err := Sign(&initial, &randomizer, &publicKey, changed, 0, nil, &signature, &next); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Sign with changed root = %v, want ErrInvalidState", err)
	}
	if err := Sign(&initial, &randomizer, &publicKey, tree, LeafCount, nil, &signature, &next); !errors.Is(err, ErrExhausted) {
		t.Fatalf("Sign after exhaustion = %v, want ErrExhausted", err)
	}
}

func TestSignClearsNonnilOutputsBeforeRejectingNilInput(t *testing.T) {
	var state, randomizer, next [N]byte
	var signature Signature
	for i := range signature {
		signature[i] = 0xa5
	}
	for i := range next {
		next[i] = 0x5a
	}

	err := Sign(&state, &randomizer, nil, nil, 0, nil, &signature, &next)
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Sign with nil public key = %v, want ErrInvalidState", err)
	}
	if !allZero(signature[:]) || !allZero(next[:]) {
		t.Fatal("Sign left output after refusing nil input")
	}
}
