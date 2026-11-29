// SPDX-License-Identifier: Apache-2.0

package record

import "crypto/sha512"

// hkdfExpandMaxInfo is larger than every record-layer HKDF info. Keeping it
// fixed lets one complete HMAC input live in a stack array that this package
// clears.
const hkdfExpandMaxInfo = 128

// hkdfSHA384 derives a 32-byte key from a 32-byte record root using
// HKDF-SHA384. Extract uses the default 48-byte zero salt, and Expand
// writes the first 32 bytes of its single output block.
//
// The first call does the derivation. The second calls the same non-inlined
// function from the same frame with a public all-zero key and writes its
// public output into a local that is then cleared. Besides clearing its own
// arrays, this overwrites what SHA-384 left in the pass's stack frames.
// TestPackageDocumentationIVRatchetAndProbeSentences counts the calls of the
// pass in the package source, which holds the second call in place, and
// TestExpansionLeavesNoInnerHashOfItsKeyOnTheDeadStack holds its effect on
// amd64 and 386: in the measured optimized builds, the secret pass alone
// leaves searched 16-byte fragments of its Expand inner hash in the selected
// stack window, while the second call removes those observed fragments. It
// remains best-effort erasure rather than a language guarantee.
func hkdfSHA384(root *[32]byte, info []byte, out *[32]byte) {
	hkdfSHA384Pass(root, info, out)
	var zero, scrub [32]byte
	hkdfSHA384Pass(&zero, info, &scrub)
	clear(scrub[:])
}

// hkdfSHA384Pass is kept out of its callers so the secret and public
// passes use the same frame and the same SHA-384 call sites. It clears its
// arrays before it returns; TestExpansionPassLeavesNoPadOfItsKeyOnTheDeadStack
// calls it alone and holds those clears on amd64 and 386. An info longer
// than hkdfExpandMaxInfo is a fault of the package and panics.
//
//go:noinline
func hkdfSHA384Pass(root *[32]byte, info []byte, out *[32]byte) {
	if len(info) > hkdfExpandMaxInfo {
		panic("ake/record: HKDF info is longer than the package maximum")
	}

	var salt, prk, block [sha512.Size384]byte
	var message [hkdfExpandMaxInfo + 1]byte
	recordHMAC(salt[:], root[:], &prk)
	copy(message[:], info)
	message[len(info)] = 1
	recordHMAC(prk[:], message[:len(info)+1], &block)
	copy(out[:], block[:len(out)])
	clear(message[:])
	clear(prk[:])
	clear(block[:])
}

// recordHMAC is HMAC-SHA384 for a bounded message under a key of at most
// one block. The private and public HKDF passes use the same scratch frame.
//
//go:noinline
func recordHMAC(key, message []byte, out *[sha512.Size384]byte) {
	const blockSize = sha512.BlockSize
	var inner [blockSize + hkdfExpandMaxInfo + 1]byte
	var outer [blockSize + sha512.Size384]byte
	for i := range blockSize {
		inner[i], outer[i] = 0x36, 0x5c
	}
	for i, b := range key {
		inner[i] ^= b
		outer[i] ^= b
	}
	copy(inner[blockSize:], message)
	innerHash := sha512.Sum384(inner[:blockSize+len(message)])
	copy(outer[blockSize:], innerHash[:])
	*out = sha512.Sum384(outer[:])
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
}
