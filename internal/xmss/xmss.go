// SPDX-License-Identifier: Apache-2.0

package xmss

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrInvalidKey   = errors.New("xmss: invalid key")
	ErrInvalidState = errors.New("xmss: invalid state")
	ErrExhausted    = errors.New("xmss: signing key exhausted")
)

// Generate builds the complete public tree from initialState and returns the
// standard public key and the immutable public-node cache. The caller retains
// initialState as period zero and clears every secret argument when it no
// longer needs it.
func Generate(initialState, publicSeed *[N]byte) (PublicKey, []byte, error) {
	if initialState == nil || publicSeed == nil {
		return PublicKey{}, nil, ErrInvalidState
	}
	tree := make([]byte, TreeSize)
	cursor := *initialState
	for i := uint32(0); i < LeafCount; i++ {
		var next, leafSeed [N]byte
		advanceInto(&cursor, &next, &leafSeed)
		public := wotsPublic(&leafSeed, publicSeed, i)
		leaf := lTree(&public, publicSeed, i)
		copy(tree[int(i)*N:], leaf[:])
		clear(cursor[:])
		clear(leafSeed[:])
		clear(public[:])
		clear(leaf[:])
		copy(cursor[:], next[:])
		clear(next[:])
	}
	clear(cursor[:])

	for height := uint32(0); height < Height; height++ {
		childrenOffset := treeLevelOffset(height)
		parentsOffset := treeLevelOffset(height + 1)
		parentCount := uint32(LeafCount >> (height + 1))
		var addr address
		addr.setType(addressHashTree)
		addr.setTreeHeight(height)
		for i := uint32(0); i < parentCount; i++ {
			var left, right [N]byte
			leftAt := childrenOffset + int(2*i)*N
			rightAt := leftAt + N
			copy(left[:], tree[leftAt:leftAt+N])
			copy(right[:], tree[rightAt:rightAt+N])
			addr.setTreeIndex(i)
			parent := randomizedH(&left, &right, publicSeed, &addr)
			copy(tree[parentsOffset+int(i)*N:], parent[:])
			clear(left[:])
			clear(right[:])
			clear(parent[:])
		}
	}

	rootOffset := treeLevelOffset(Height)
	var publicKey PublicKey
	binary.BigEndian.PutUint32(publicKey[:4], OID)
	copy(publicKey[4:4+N], tree[rootOffset:rootOffset+N])
	copy(publicKey[4+N:], publicSeed[:])
	return publicKey, tree, nil
}

// Sign writes the standard signature for index and the next evolving secret
// state into caller-owned buffers. It does not modify state. On failure it
// leaves both outputs zero. The caller persists nextState before it releases
// signature and then clears state and both outputs.
func Sign(state, randomizer *[N]byte, publicKey *PublicKey, tree []byte, index uint32, message []byte, signature *Signature, nextState *[N]byte) error {
	if signature != nil {
		clear(signature[:])
	}
	if nextState != nil {
		clear(nextState[:])
	}
	if state == nil || randomizer == nil || publicKey == nil || signature == nil || nextState == nil {
		return ErrInvalidState
	}
	root, publicSeed, ok := parsePublicKey(publicKey[:])
	if !ok || len(tree) != TreeSize {
		return ErrInvalidKey
	}
	if index >= LeafCount {
		return ErrExhausted
	}
	rootOffset := treeLevelOffset(Height)
	if subtle.ConstantTimeCompare(root[:], tree[rootOffset:rootOffset+N]) != 1 {
		return fmt.Errorf("%w: cached tree root differs from public key", ErrInvalidState)
	}

	var leafSeed [N]byte
	advanceInto(state, nextState, &leafSeed)
	if allZero(nextState[:]) {
		clear(leafSeed[:])
		clear(nextState[:])
		return ErrInvalidState
	}
	indexInput := uint32Input(index)
	var random [N]byte
	prfInto(randomizer, &indexInput, &random)
	digest := hashMessage(&random, &root, index, message)
	var wots [WOTSSignatureSize]byte
	wotsSignInto(&leafSeed, &publicSeed, &digest, index, &wots)

	binary.BigEndian.PutUint32(signature[:4], index)
	copy(signature[4:4+N], random[:])
	copy(signature[4+N:4+N+WOTSSignatureSize], wots[:])
	authAt := 4 + N + WOTSSignatureSize
	for height := uint32(0); height < Height; height++ {
		node := (index >> height) ^ 1
		offset := treeLevelOffset(height) + int(node)*N
		copy(signature[authAt+int(height)*N:], tree[offset:offset+N])
	}

	clear(leafSeed[:])
	clear(indexInput[:])
	clear(random[:])
	clear(digest[:])
	clear(wots[:])
	return nil
}

// Verify reports whether signature is a valid RFC 8391 signature for message
// under publicKey and the one supported parameter set.
func Verify(publicKey, message, signature []byte) bool {
	root, publicSeed, ok := parsePublicKey(publicKey)
	if !ok || len(signature) != SignatureSize {
		return false
	}
	index := binary.BigEndian.Uint32(signature[:4])
	if index >= LeafCount {
		return false
	}
	var random [N]byte
	copy(random[:], signature[4:4+N])
	digest := hashMessage(&random, &root, index, message)
	wotsAt := 4 + N
	wots, ok := wotsPublicFromSignature(signature[wotsAt:wotsAt+WOTSSignatureSize], &publicSeed, &digest, index)
	if !ok {
		return false
	}
	node := lTree(&wots, &publicSeed, index)
	authAt := wotsAt + WOTSSignatureSize
	var addr address
	addr.setType(addressHashTree)
	for height := uint32(0); height < Height; height++ {
		var sibling [N]byte
		copy(sibling[:], signature[authAt+int(height)*N:authAt+int(height+1)*N])
		addr.setTreeHeight(height)
		addr.setTreeIndex(index >> (height + 1))
		var parent [N]byte
		if ((index >> height) & 1) == 0 {
			parent = randomizedH(&node, &sibling, &publicSeed, &addr)
		} else {
			parent = randomizedH(&sibling, &node, &publicSeed, &addr)
		}
		clear(node[:])
		clear(sibling[:])
		node = parent
	}
	valid := subtle.ConstantTimeCompare(node[:], root[:]) == 1
	clear(random[:])
	clear(digest[:])
	clear(wots[:])
	clear(node[:])
	return valid
}

// Index returns the signature's leaf index when its encoding has the exact
// supported size.
func Index(signature []byte) (uint32, bool) {
	if len(signature) != SignatureSize {
		return 0, false
	}
	index := binary.BigEndian.Uint32(signature[:4])
	return index, index < LeafCount
}

// Advance writes the evolving state after count periods into caller-owned out
// without producing a signature. It is used only to burn otherwise-unused
// leaves before the root package signs a successor-key transition with the
// reserved final leaf. The input is not modified.
func Advance(state *[N]byte, count uint32, out *[N]byte) error {
	if state == nil || out == nil || count >= LeafCount {
		return ErrInvalidState
	}
	cursor := *state
	for i := uint32(0); i < count; i++ {
		var next, output [N]byte
		advanceInto(&cursor, &next, &output)
		clear(cursor[:])
		clear(output[:])
		copy(cursor[:], next[:])
		clear(next[:])
		if allZero(cursor[:]) {
			clear(cursor[:])
			clear(out[:])
			return ErrInvalidState
		}
	}
	copy(out[:], cursor[:])
	clear(cursor[:])
	return nil
}

func allZero(value []byte) bool {
	var combined byte
	for _, b := range value {
		combined |= b
	}
	return combined == 0
}

func parsePublicKey(encoded []byte) (root, publicSeed [N]byte, ok bool) {
	if len(encoded) != PublicKeySize || binary.BigEndian.Uint32(encoded[:4]) != OID {
		return root, publicSeed, false
	}
	copy(root[:], encoded[4:4+N])
	copy(publicSeed[:], encoded[4+N:])
	return root, publicSeed, true
}

func treeLevelOffset(height uint32) int {
	offset := 0
	for level := uint32(0); level < height; level++ {
		offset += (LeafCount >> level) * N
	}
	return offset
}
