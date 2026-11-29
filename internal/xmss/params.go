// SPDX-License-Identifier: Apache-2.0

// Package xmss implements the one fixed XMSS profile used by ake statements.
// It is internal because its stateful signing API is not safe as a general
// purpose signature API; the root package supplies the persistence boundary.
package xmss

const (
	N                 = 32
	Height            = 10
	LeafCount         = 1 << Height
	WOTSWidth         = 16
	WOTSLogWidth      = 4
	WOTSLen1          = 8 * N / WOTSLogWidth
	WOTSLen2          = 3
	WOTSLen           = WOTSLen1 + WOTSLen2
	WOTSSignatureSize = WOTSLen * N

	// OID is the RFC 8391 identifier of XMSS-SHA2_10_256.
	OID = uint32(1)

	PublicKeySize = 4 + 2*N
	SignatureSize = 4 + N + WOTSSignatureSize + Height*N
	TreeNodes     = 2*LeafCount - 1
	TreeSize      = TreeNodes * N
)

const (
	addressOTS      = uint32(0)
	addressLTree    = uint32(1)
	addressHashTree = uint32(2)
)

// PublicKey is the RFC 8391 XDR public-key encoding: the four-byte OID,
// followed by the Merkle root and public seed.
type PublicKey [PublicKeySize]byte

// Signature is the RFC 8391 XMSS signature encoding for this profile.
type Signature [SignatureSize]byte
