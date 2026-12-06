// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf8"

	"edo.dev/ake"
	"edo.dev/ake/internal/hkdf32"
)

// GroupKeyLen is the size of the shared symmetric group key.
const GroupKeyLen = 32

const (
	groupNonceSize       = 12
	groupTagSize         = 16
	groupGCMMaxPlaintext = uint64(1<<32-2) * 16
)

// groupSealable and groupCiphertextAllowed apply GCM's per-invocation bound
// and the platform-int allocation bound before the illustrative layer derives
// a sender key or asks random-nonce GCM to allocate its output.
func groupSealable(n int) bool {
	return uint64(n) <= groupGCMMaxPlaintext && n <= math.MaxInt-groupNonceSize-groupTagSize
}

func groupCiphertextAllowed(n int) bool {
	return n >= groupTagSize && uint64(n-groupTagSize) <= groupGCMMaxPlaintext && n <= math.MaxInt-groupNonceSize
}

// GroupMessage is a message sealed under the cluster's shared group key.
// KeyID names the group-key epoch it was sealed under, so a member holding
// a different epoch fails to open it (which is how a re-key after a member
// leaves excludes the departed member).
type GroupMessage struct {
	KeyID  string
	Sender string // member id; selects the per-sender subkey (see GroupSeal)
	// Nonce is the 12-byte AES-GCM nonce, drawn by Go's cryptographic module
	// (its SP 800-90A DRBG in FIPS mode, the operating system's generator
	// otherwise), never from crypto/rand.Reader.
	Nonce      []byte
	Ciphertext []byte // the ciphertext and its 16-byte tag
}

// setGroupKey installs (or replaces) this member's copy of the group key.
func (p *Party) setGroupKey(id string, key []byte) {
	if p.groupKey != nil {
		zeroBytes(p.groupKey)
	}
	p.groupKeyID = id
	p.groupKey = append([]byte(nil), key...)
}

// GroupKeyID returns the epoch of the group key this member currently
// holds (empty if none).
func (p *Party) GroupKeyID() string { return p.groupKeyID }

// stagePendingKey stores a candidate epoch without activating it (the
// prepare phase of a rotation). The member keeps using its current key
// until commitPending.
func (p *Party) stagePendingKey(id string, key []byte) {
	if p.pendingKey != nil {
		zeroBytes(p.pendingKey)
	}
	p.pendingKeyID = id
	p.pendingKey = append([]byte(nil), key...)
}

// commitPending activates the staged candidate epoch, but only if it is
// the epoch the decision names. A COMMIT for a different (stale, duplicate,
// or reordered) epoch is rejected — otherwise a delayed COMMIT for a
// superseded proposal would wrongly activate whatever candidate is now
// pending. Returns whether it committed.
func (p *Party) commitPending(epochID string) bool {
	if p.pendingKey == nil || p.pendingKeyID != epochID {
		return false
	}
	p.setGroupKey(p.pendingKeyID, p.pendingKey)
	zeroBytes(p.pendingKey)
	p.pendingKeyID, p.pendingKey = "", nil
	return true
}

// abortPending discards the staged candidate epoch, but only if it is the
// epoch the decision names — so a delayed ABORT for a superseded proposal
// cannot drop a newer, still-live candidate. Returns whether it discarded.
func (p *Party) abortPending(epochID string) bool {
	if p.pendingKey == nil || p.pendingKeyID != epochID {
		return false
	}
	zeroBytes(p.pendingKey)
	p.pendingKeyID, p.pendingKey = "", nil
	return true
}

// clearPending unconditionally discards any staged candidate epoch. Used
// during recovery, where the member abandons whatever in-flight proposal
// it may hold and re-syncs the committed epoch from a peer.
func (p *Party) clearPending() {
	if p.pendingKey != nil {
		zeroBytes(p.pendingKey)
	}
	p.pendingKeyID, p.pendingKey = "", nil
}

// setInitialKey installs the eternal recovery key (derived once from the
// cluster secret by NewCluster; identical on every member).
func (p *Party) setInitialKey(id string, key []byte) {
	if p.initialKey != nil {
		zeroBytes(p.initialKey)
	}
	p.initialKeyID = id
	p.initialKey = append([]byte(nil), key...)
}

// GroupSealFallback seals under the eternal initial key, which NewCluster
// derives once from the cluster secret and Join hands to every member. It
// is the trust-root-level recovery channel: a member that has fallen behind
// the current epoch can always read it, so it is used to signal "the epoch
// advanced, recover now", not to carry roster-confidential data.
//
// Because Join gives every member a copy of this key and Leave cannot take
// it back, anyone who ever joined — including a member that has since left
// the active roster — can read and produce fallback traffic. Do NOT put
// anything here that must stay confidential from former members;
// confidentiality from former members applies only to traffic sealed under a
// committed rotating epoch they do not hold (see Cluster). Old-epoch traffic
// from an unfenced straggler remains exposed to them, and true revocation
// requires replacing the initial key itself.
//
// NONCE BUDGET: the initial key is never rotated, so even under the per-sender
// subkey derivation below, a single sender's random-96-bit-nonce budget spans
// the cluster's whole lifetime. This channel is acceptable only for low-volume
// recovery signalling; a production fallback needs enforced key rotation plus
// durable aggregate invocation accounting, not just "low volume."
func (p *Party) GroupSealFallback(plaintext []byte) (*GroupMessage, error) {
	return p.groupSeal(p.initialKey, p.initialKeyID, plaintext)
}

// GroupSeal encrypts plaintext under a per-sender subkey of the member's
// current group epoch, binding the epoch id and the sender id as associated
// data.
//
// NONCE BUDGET: the NIST SP 800-38D random-nonce bound (2^32 per key) applies
// across every instance sharing a key. Rather than share one epoch key across
// all members — which would aggregate every member's nonces into a single
// budget — each member seals under groupSenderKey(epochKey, epochID, memberID).
// Each sender thus has its own key, so the (key, nonce) domains are separated:
// two members reusing the same nonce bytes under their different derived keys
// is harmless, and only a single sender's own nonces contend for its budget. A
// production group layer still needs enforced epoch rotation and durable
// per-sender aggregate accounting; the reference enforces neither.
//
// AUTHENTICATION SCOPE: the epoch key is symmetric and shared by every member,
// so every member can derive every other member's subkey. A successful
// GroupOpen therefore proves only that the sender held the selected epoch key,
// not which member sent it: the Sender field is a key selector, not an
// authenticated claim. A committed rotating epoch can support an application's
// current-membership policy, while the fallback key proves only past possession
// because every former member retains it. This layer provides group
// confidentiality and epoch-key-possession authentication, NOT per-sender
// authentication or non-repudiation. Attributing a message to an individual
// sender needs a per-sender signing key. The
// ExampleCluster_memberStatementSignatures example composes independent ake
// statement keys with this group layer: group encryption supplies
// confidentiality, while the statement signature supplies attribution.
func (p *Party) GroupSeal(plaintext []byte) (*GroupMessage, error) {
	return p.groupSeal(p.groupKey, p.groupKeyID, plaintext)
}

// groupSeal derives this member's per-sender subkey from the given epoch key
// and seals under it. The AES-GCM nonce is a random 96-bit value drawn
// inside Seal by Go's cryptographic module (its SP 800-90A DRBG in FIPS mode,
// the operating system's generator otherwise), never from
// crypto/rand.Reader; the message carries it in Nonce.
func (p *Party) groupSeal(epochKey []byte, epochID string, plaintext []byte) (*GroupMessage, error) {
	if err := p.checkOpen(); err != nil {
		return nil, err
	}
	if !groupSealable(len(plaintext)) {
		return nil, fmt.Errorf("reference: group plaintext is too large for one AES-GCM invocation")
	}
	k, err := groupSenderKey(epochKey, epochID, p.ID)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(k)
	g, err := groupAEAD(k)
	if err != nil {
		return nil, err
	}
	// Seal writes the nonce it drew before the ciphertext.
	sealed := g.Seal(nil, nil, plaintext, groupAAD(epochID, p.ID))
	return &GroupMessage{
		KeyID:      epochID,
		Sender:     p.ID,
		Nonce:      sealed[:groupNonceSize:groupNonceSize],
		Ciphertext: sealed[groupNonceSize:],
	}, nil
}

// groupSenderKey derives a per-sender subkey from an epoch key so each member
// encrypts under a distinct key (disjoint nonce domains). The epoch key is
// shared, so everyone can derive it — this removes cross-member nonce-budget
// aggregation, not adds authentication.
func groupSenderKey(epochKey []byte, epochID, sender string) ([]byte, error) {
	if len(epochKey) != GroupKeyLen {
		return nil, fmt.Errorf("reference: epoch key is %d bytes, want %d", len(epochKey), GroupKeyLen)
	}
	// The sender is a party id, attacker-supplied in GroupOpen, and is held
	// to the rule the library has for one: not empty, at most MaxPartyIDLen
	// bytes, which fits the uint16 length prefix, and valid UTF-8.
	if sender == "" || len(sender) > ake.MaxPartyIDLen {
		return nil, fmt.Errorf("reference: sender id is %d bytes, want 1 to %d", len(sender), ake.MaxPartyIDLen)
	}
	if !utf8.ValidString(sender) {
		return nil, fmt.Errorf("reference: sender id is not valid UTF-8")
	}
	info := groupLP(nil, []byte("ake-ref-group-sender-v1"))
	info = groupLP(info, []byte(epochID))
	info = groupLP(info, []byte(sender))
	out := make([]byte, GroupKeyLen)
	var salt [48]byte
	hkdf32.Key(epochKey, &salt, info, (*[GroupKeyLen]byte)(out))
	return out, nil
}

// groupAAD binds the epoch id and sender into the AEAD associated data, so a
// message cannot be relabeled to a different epoch or sender.
func groupAAD(epochID, sender string) []byte {
	aad := groupLP(nil, []byte(epochID))
	return groupLP(aad, []byte(sender))
}

// groupLP appends u16be(len(b)) ‖ b — the injective framing shared by
// groupSenderKey and groupAAD.
func groupLP(buf, b []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(b)))
	return append(buf, b...)
}

// GroupOpen decrypts a group message. It opens a message sealed under the
// member's current epoch, or one sealed under the eternal initial key (the
// recovery fallback). A message from any other epoch — for instance one
// sealed under a key rotated after this member left — does not open, which
// is what excludes a departed member from post-rotation traffic.
//
// A replay guard rejects a group message this member has already opened (an
// exact resend is byte-identical). This bounds replay within the process;
// a production system needs a durable, bounded replay window (and typically
// a per-sender sequence number). See GroupSeal for the per-sender
// authentication scope.
func (p *Party) GroupOpen(m *GroupMessage) ([]byte, error) {
	if err := p.checkOpen(); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("reference: group message is required")
	}
	if len(m.Nonce) != groupNonceSize {
		return nil, fmt.Errorf("reference: bad group nonce length")
	}
	if !groupCiphertextAllowed(len(m.Ciphertext)) {
		return nil, fmt.Errorf("reference: group ciphertext length is outside the AES-GCM bounds")
	}
	var epochKey []byte
	switch {
	case p.groupKeyID != "" && m.KeyID == p.groupKeyID:
		epochKey = p.groupKey
	case p.initialKeyID != "" && m.KeyID == p.initialKeyID:
		epochKey = p.initialKey
	default:
		return nil, fmt.Errorf("reference: group key epoch mismatch (have %q/%q, message %q)",
			p.groupKeyID, p.initialKeyID, m.KeyID)
	}
	if m.Sender == "" {
		return nil, fmt.Errorf("reference: group message has no sender")
	}
	k, err := groupSenderKey(epochKey, m.KeyID, m.Sender)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(k)
	g, err := groupAEAD(k)
	if err != nil {
		return nil, err
	}
	// Open reads the nonce from before the ciphertext, where Seal wrote it.
	sealed := make([]byte, 0, groupNonceSize+len(m.Ciphertext))
	sealed = append(append(sealed, m.Nonce...), m.Ciphertext...)
	pt, err := g.Open(nil, nil, sealed, groupAAD(m.KeyID, m.Sender))
	if err != nil {
		return nil, fmt.Errorf("reference: group open: %w", err)
	}
	fp := groupFingerprint(m)
	if p.groupSeen == nil {
		p.groupSeen = make(map[string]struct{})
	}
	if _, dup := p.groupSeen[fp]; dup {
		return nil, fmt.Errorf("reference: replayed group message rejected")
	}
	p.groupSeen[fp] = struct{}{}
	return pt, nil
}

// groupFingerprint is a collision-resistant hash over an injective
// (length-prefixed) encoding of a group message's epoch, sender, nonce, and
// ciphertext. A replayed message is byte-identical and reproduces it.
func groupFingerprint(m *GroupMessage) string {
	h := sha512.New384()
	for _, f := range [][]byte{[]byte(m.KeyID), []byte(m.Sender), m.Nonce, m.Ciphertext} {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(len(f)))
		h.Write(l[:])
		h.Write(f)
	}
	return string(h.Sum(nil))
}

// groupAEAD is the AES-GCM of a group message under a per-sender subkey.
// Its Seal draws the nonce and writes it before the ciphertext, and its Open
// reads it from there, so the group layer runs in FIPS 140-only mode, which
// refuses AES-GCM with a nonce of the caller's. The nonce is drawn by Go's
// cryptographic module (its SP 800-90A DRBG in FIPS mode, the operating
// system's generator otherwise), never from crypto/rand.Reader.
func groupAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != GroupKeyLen {
		return nil, fmt.Errorf("reference: group key is %d bytes, want %d", len(key), GroupKeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("reference: group aes: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// encodeGroupKey / decodeGroupKey frame a (keyID, key) pair for transport
// as the plaintext of a pairwise ake message.
func encodeGroupKey(id string, key []byte) []byte {
	out := make([]byte, 0, 2+len(id)+len(key))
	out = binary.BigEndian.AppendUint16(out, uint16(len(id)))
	out = append(out, id...)
	out = append(out, key...)
	return out
}

func decodeGroupKey(b []byte) (string, []byte, error) {
	if len(b) < 2 {
		return "", nil, fmt.Errorf("reference: short group-key payload")
	}
	n := int(binary.BigEndian.Uint16(b[:2]))
	if len(b) != 2+n+GroupKeyLen {
		return "", nil, fmt.Errorf("reference: malformed group-key payload")
	}
	id := string(b[2 : 2+n])
	key := append([]byte(nil), b[2+n:2+n+GroupKeyLen]...)
	return id, key, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
