// SPDX-License-Identifier: Apache-2.0

// Package hkdf32 implements the fixed-output HKDF-SHA384 forms used by
// ake. It is internal because its API is deliberately narrower than HKDF:
// its keys are 48 bytes, its outputs are 32 or 48 bytes, and its input keying
// material is at most 160 bytes.
package hkdf32

import (
	"crypto/sha512"
	"hash"
)

// MaxIKM is the longest input Key accepts. The handshake joins four 32-byte
// DH values and one 32-byte ML-KEM secret; the reference package uses less.
const MaxIKM = 5 * 32

// Expand computes HKDF-Expand-SHA384(prk, info, 32) into out. Unlike
// crypto/hkdf, it returns no secret-bearing slice and keeps one SHA-384
// object that it overwrites with a public all-zero-key computation before
// returning. info may have any length accepted by hash.Hash.Write.
func Expand(prk []byte, info []byte, out *[32]byte) {
	if len(prk) != sha512.Size384 {
		panic("ake: HKDF pseudorandom key is not 48 bytes")
	}
	if out == nil {
		panic("ake: nil HKDF output")
	}

	h := sha512.New384()
	var digest [sha512.Size384]byte
	hmac(h, prk, info, true, &digest)
	copy(out[:], digest[:])
	clear(digest[:])

	// Reuse the same digest object and HMAC call sites under a public key.
	// This replaces the digest's key-dependent state and buffer before its
	// reference is dropped. It also runs the standard library's Sum path a
	// second time so its dead stack holds the public computation last.
	var zero, scrub [sha512.Size384]byte
	hmac(h, zero[:], info, true, &scrub)
	clear(scrub[:])
}

// Key computes HKDF-SHA384(ikm, salt, info, 32) into out: Extract followed
// by the single Expand block. salt is exactly one SHA-384 key; ake uses the
// all-zero value required by its suite. ikm may be no longer than MaxIKM.
func Key(ikm []byte, salt *[sha512.Size384]byte, info []byte, out *[32]byte) {
	if out == nil {
		panic("ake: nil HKDF output")
	}
	key(ikm, salt, info, out[:])
}

// Key48 computes HKDF-SHA384(ikm, salt, info, 48) into out. The handshake
// uses this full-length output as the key for subsequent expansions.
func Key48(ikm []byte, salt *[sha512.Size384]byte, info []byte, out *[sha512.Size384]byte) {
	if out == nil {
		panic("ake: nil HKDF output")
	}
	key(ikm, salt, info, out[:])
}

func key(ikm []byte, salt *[sha512.Size384]byte, info, out []byte) {
	if len(ikm) > MaxIKM {
		panic("ake: HKDF input keying material is longer than 160 bytes")
	}
	if salt == nil {
		panic("ake: nil HKDF salt")
	}

	h := sha512.New384()
	var prk [sha512.Size384]byte
	hmac(h, salt[:], ikm, false, &prk)
	var digest [sha512.Size384]byte
	hmac(h, prk[:], info, true, &digest)
	copy(out, digest[:])
	clear(digest[:])

	// Repeat both stages through the same digest and HMAC frames with public
	// input of the same length. The real PRK and every scratch value owned by
	// this package are then cleared.
	var zeroSalt [sha512.Size384]byte
	var zeroIKM [MaxIKM]byte
	var publicPRK, scrub [sha512.Size384]byte
	hmac(h, zeroSalt[:], zeroIKM[:len(ikm)], false, &publicPRK)
	hmac(h, publicPRK[:], info, true, &scrub)
	clear(prk[:])
	clear(publicPRK[:])
	clear(scrub[:])
}

// hmac computes HMAC-SHA384(key, message || 0x01 when suffix is true). Its
// caller supplies one digest and reuses it for the secret and public passes.
// Reset followed by a complete public pass replaces the digest's logical
// state and its partial-block buffer. The fixed pads and inner hash are
// cleared before return.
//
//go:noinline
func hmac(h hash.Hash, key, message []byte, suffix bool, out *[sha512.Size384]byte) {
	if len(key) != sha512.Size384 {
		panic("ake: HMAC key is not 48 bytes")
	}

	var innerPad, outerPad [sha512.BlockSize]byte
	var innerHash [sha512.Size384]byte
	for i := range innerPad {
		innerPad[i] = 0x36
		outerPad[i] = 0x5c
	}
	for i := range key {
		innerPad[i] ^= key[i]
		outerPad[i] ^= key[i]
	}

	h.Reset()
	_, _ = h.Write(innerPad[:])
	_, _ = h.Write(message)
	if suffix {
		_, _ = h.Write([]byte{1})
	}
	h.Sum(innerHash[:0])

	h.Reset()
	_, _ = h.Write(outerPad[:])
	_, _ = h.Write(innerHash[:])
	h.Sum(out[:0])

	clear(innerPad[:])
	clear(outerPad[:])
	clear(innerHash[:])
}
