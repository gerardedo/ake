// SPDX-License-Identifier: Apache-2.0

package xmss

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzVerify(f *testing.F) {
	var state, publicSeed, randomizer [N]byte
	for i := range state {
		state[i] = byte(i + 1)
		publicSeed[i] = byte(i + 33)
		randomizer[i] = byte(i + 65)
	}
	public, tree, err := Generate(&state, &publicSeed)
	if err != nil {
		f.Fatal(err)
	}
	defer clear(tree)
	message := []byte("xmss verifier fuzz seed")
	var signature Signature
	var next [N]byte
	if err := Sign(&state, &randomizer, &public, tree, 0, message, &signature, &next); err != nil {
		f.Fatal(err)
	}
	clear(next[:])
	validPublic := bytes.Clone(public[:])
	validMessage := bytes.Clone(message)
	validSignature := bytes.Clone(signature[:])
	f.Add(validPublic, validMessage, validSignature)
	changed := signature
	changed[len(changed)-1] ^= 1
	f.Add(public[:], message, changed[:])
	f.Add([]byte(nil), []byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, public, message, signature []byte) {
		valid := Verify(public, message, signature)
		if bytes.Equal(public, validPublic) && bytes.Equal(message, validMessage) && bytes.Equal(signature, validSignature) && !valid {
			t.Fatal("Verify refused the valid seed")
		}
		if valid {
			if len(public) != PublicKeySize || binary.BigEndian.Uint32(public[:4]) != OID || len(signature) != SignatureSize {
				t.Fatal("Verify accepted structurally invalid input")
			}
			if index, ok := Index(signature); !ok || index >= LeafCount {
				t.Fatal("Verify accepted an invalid signature index")
			}
		}
		if bytes.Equal(public, validPublic) && bytes.Equal(message, validMessage) && bytes.Equal(signature, changed[:]) && valid {
			t.Fatal("Verify accepted the changed authentication path seed")
		}
	})
}

func FuzzSignFailsClosed(f *testing.F) {
	var state, publicSeed, randomizer [N]byte
	for i := range state {
		state[i] = byte(i + 1)
		publicSeed[i] = byte(i + 33)
		randomizer[i] = byte(i + 65)
	}
	public, tree, err := Generate(&state, &publicSeed)
	if err != nil {
		f.Fatal(err)
	}
	defer clear(tree)
	validTree := bytes.Clone(tree)
	f.Add(uint32(0), []byte("xmss signing fuzz seed"), validTree)
	f.Add(uint32(LeafCount), []byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, index uint32, message, cachedTree []byte) {
		var signature Signature
		var next [N]byte
		err := Sign(&state, &randomizer, &public, cachedTree, index, message, &signature, &next)
		if len(cachedTree) != TreeSize || !bytes.Equal(cachedTree[len(cachedTree)-N:], public[4:4+N]) || index >= LeafCount {
			if err == nil {
				t.Fatal("Sign accepted an invalid tree, root or index")
			}
		} else if index == 0 && bytes.Equal(cachedTree, validTree) && err != nil {
			t.Fatalf("Sign refused the valid state/index pair: %v", err)
		} else if index == 0 && bytes.Equal(cachedTree, validTree) && !Verify(public[:], message, signature[:]) {
			t.Fatal("Sign produced a signature that Verify refused")
		}
		if err != nil && (!allZero(signature[:]) || !allZero(next[:])) {
			t.Fatal("Sign left output after refusing input")
		}
		clear(signature[:])
		clear(next[:])
	})
}
