// SPDX-License-Identifier: Apache-2.0

package xmss

import (
	"crypto/sha256"
	"encoding/binary"
)

const (
	paddingF    = byte(0)
	paddingH    = byte(1)
	paddingHash = byte(2)
	paddingPRF  = byte(3)
)

func domainPadding(value byte) (out [N]byte) {
	out[N-1] = value
	return out
}

func uint32Input(value uint32) (out [N]byte) {
	binary.BigEndian.PutUint32(out[N-4:], value)
	return out
}

func prf(key, input *[N]byte) (out [N]byte) {
	prfPass(key, input, &out)
	return out
}

// prfInto writes a secret PRF result into caller-owned memory. The public
// second pass overwrites the same non-inlined frame and SHA-256 call site
// before the function returns.
func prfInto(key, input, out *[N]byte) {
	prfPass(key, input, out)
	var zero, scrub [N]byte
	prfPass(&zero, input, &scrub)
	clear(scrub[:])
}

//go:noinline
func prfPass(key, input, out *[N]byte) {
	var block [3 * N]byte
	block[N-1] = paddingPRF
	copy(block[N:2*N], key[:])
	copy(block[2*N:], input[:])
	digest := sha256.Sum256(block[:])
	copy(out[:], digest[:])
	clear(block[:])
	clear(digest[:])
}

func hashFInto(key, input, out *[N]byte) {
	hashFPass(key, input, out)
	var zero, scrub [N]byte
	hashFPass(&zero, &zero, &scrub)
	clear(scrub[:])
}

//go:noinline
func hashFPass(key, input, out *[N]byte) {
	var block [3 * N]byte
	block[N-1] = paddingF
	copy(block[N:2*N], key[:])
	copy(block[2*N:], input[:])
	digest := sha256.Sum256(block[:])
	copy(out[:], digest[:])
	clear(block[:])
	clear(digest[:])
}

func hashH(key *[N]byte, left, right *[N]byte) (out [N]byte) {
	var block [4 * N]byte
	block[N-1] = paddingH
	copy(block[N:2*N], key[:])
	copy(block[2*N:3*N], left[:])
	copy(block[3*N:], right[:])
	out = sha256.Sum256(block[:])
	clear(block[:])
	return out
}

func hashMessage(randomizer, root *[N]byte, index uint32, message []byte) (out [N]byte) {
	h := sha256.New()
	padding := domainPadding(paddingHash)
	idx := uint32Input(index)
	_, _ = h.Write(padding[:])
	_, _ = h.Write(randomizer[:])
	_, _ = h.Write(root[:])
	_, _ = h.Write(idx[:])
	_, _ = h.Write(message)
	h.Sum(out[:0])
	clear(padding[:])
	clear(idx[:])
	return out
}

func randomizedFInto(input *[N]byte, publicSeed *[N]byte, addr *address, out *[N]byte) {
	addr.setKeyAndMask(0)
	encoded := addr.bytes()
	key := prf(publicSeed, &encoded)
	addr.setKeyAndMask(1)
	encoded = addr.bytes()
	mask := prf(publicSeed, &encoded)
	for i := range input {
		mask[i] ^= input[i]
	}
	hashFInto(&key, &mask, out)
	clear(encoded[:])
	clear(key[:])
	clear(mask[:])
}

func randomizedH(left, right *[N]byte, publicSeed *[N]byte, addr *address) (out [N]byte) {
	addr.setKeyAndMask(0)
	encoded := addr.bytes()
	key := prf(publicSeed, &encoded)
	addr.setKeyAndMask(1)
	encoded = addr.bytes()
	leftMask := prf(publicSeed, &encoded)
	addr.setKeyAndMask(2)
	encoded = addr.bytes()
	rightMask := prf(publicSeed, &encoded)
	for i := range left {
		leftMask[i] ^= left[i]
		rightMask[i] ^= right[i]
	}
	out = hashH(&key, &leftMask, &rightMask)
	clear(encoded[:])
	clear(key[:])
	clear(leftMask[:])
	clear(rightMask[:])
	return out
}

// advance is the forward-secure PRG from the original XMSS construction:
// the zero branch is the next state and the one branch is this period's
// WOTS+ seed. The old state is not modified; its owner clears it after the
// next state has been committed by the outer persistence protocol.
func advanceInto(state, next, output *[N]byte) {
	zero := uint32Input(0)
	one := uint32Input(1)
	prfInto(state, &zero, next)
	prfInto(state, &one, output)
	clear(zero[:])
	clear(one[:])
}
