// SPDX-License-Identifier: Apache-2.0

package ake

// Suite names the fixed set of primitives this build of the library
// implements, so a caller (or a future wire message) can pin an exact
// construction rather than a version number. Every handshake uses four
// X25519 DH contributions, an individually signed hybrid one-time prekey,
// an ML-KEM-1024 encapsulation to that one-time prekey, and an
// ML-DSA-87+Ed25519 composite signature over the complete handshake
// commitment. The identity's X25519 key is independent of both signing keys.
// There is no classical-only authentication, 3DH, or algorithm-negotiation
// fallback. Changing this string changes the construction and wire.
const Suite = "ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM"

// kdfInfoLabel, handshakeLabel and transcriptLabel are the domain-separation
// labels of the hybrid KDF, the handshake commitment and the transcript
// binding: kdfInfoLabel prefixes the HKDF info string (see deriveKey in
// agree.go), handshakeLabel is the first field of the handshake commitment
// HC (see handshakeCommitment in agree.go), and transcriptLabel
// domain-separates the transcript hash TH (see transcriptHash in agree.go).
// All three are load-bearing on every handshake and every AEAD operation, so
// none may change without a new Suite string and domain separator.
const (
	kdfInfoLabel    = "ake-kdf-v1"
	handshakeLabel  = "ake-handshake-v1"
	transcriptLabel = "ake-transcript-v1"
)

// MaxAppInfoLen bounds the public application info carried by InitialMessage
// and used in transcript binding and key derivation. An application info is
// valid UTF-8.
const MaxAppInfoLen = 255
