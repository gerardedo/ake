// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"edo.dev/ake/internal/hkdf32"
	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

// Directional-subkey labels. Each direction gets its own AES-256-GCM key
// so the two endpoints never share a nonce space.
const (
	dirLabelInitiatorToResponder = "ake-dir-i2r-v1"
	dirLabelResponderToInitiator = "ake-dir-r2i-v1"
)

// exportLabelPrefix domain-separates Session.Export from the directional
// keys and from other applications, and is versioned so a future change to
// the export construction cannot collide with this one.
const exportLabelPrefix = "ake-export-v1"

// maxExportLabelLen is the longest label an export takes: the longest field
// BuildAAD frames, or, where an int has 32 bits, the longest that leaves the
// label and what is framed before it a length. Before the label come the
// export's own label, the suite and the transcript hash, each after its
// 4-byte length, and the label's own length.
const maxExportLabelLen = min(maxAADFieldLength, uint64(math.MaxInt)-(4+uint64(len(exportLabelPrefix))+4+uint64(len(Suite))+4+sha512.Size384+4))

// exportLabelTooLong reports whether a label of n bytes is longer than
// maxExportLabelLen, which an export refuses before it reads the label.
func exportLabelTooLong(n int) bool {
	return uint64(n) > maxExportLabelLen
}

const sessionBindingLabel = "ake-session-binding-v1"

// maxSessionSeals bounds how many messages one Session's send direction may
// Seal. Each Seal takes a fresh random 96-bit nonce, which Go's
// cryptographic module draws (cipher.NewGCMWithRandomNonce), so the risk is
// a birthday collision on the send key: for n nonces the collision
// probability is about n²/2^97, which at n = 2^32 is roughly 2^-33.
//
// This is a per-Session backstop, not the whole story. NIST SP 800-38D §8.3
// caps random-IV invocations at 2^32 per KEY, across every session that shares
// a directional key. This counter is per session state: value copies of a
// Session share it (the state lives behind a pointer), but two sessions that
// independently derive the same key do not. Meeting the per-key limit
// therefore also requires the caller to prevent key re-derivation with a
// durable one-time-prekey tombstone and to prevent rollback from recreating
// and resuming an old session. Past the budget Seal
// fails closed with ErrSessionExhausted rather than let a caller silently run
// into a collision, which would leak the XOR of two plaintexts and expose the
// GHASH authentication key. Open is not capped: it derives no nonces.
const maxSessionSeals = 1 << 32

// noCopy makes `go vet` flag any value copy of a Session or PendingSession: it
// implements sync.Locker without being a real lock, and the copylocks analyzer
// treats a struct containing one as uncopyable. Both types must be passed by
// pointer. Their mutable state lives behind a pointer, so an accidental copy
// aliases that state rather than forking it: it cannot fork the seal budget,
// continue using scrubbed key material, or consume a pending session twice.
// Copying nevertheless remains unsupported — it makes two handles with shared
// ownership and zeroization. go vet's copylocks detects copies, but only for
// callers who run it (it is not in the subset `go test` runs); the pointer
// indirection is what keeps a copy safe for callers who do not.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// PendingSession is the result of Accept. Accept has already matched the
// initiator against the caller's trusted identity and authenticated its
// signature over the complete handshake, but the receiver has not yet
// confirmed that the peer possesses the derived session key.
// PendingSession makes that state explicit: it has no Seal or raw-key access,
// so a caller cannot send secrets or grant session authority before the first
// authenticated record opens.
//
// Call Open with the initiator's first ciphertext to authenticate it and
// obtain a full Session. An integration whose external record layer performs
// key confirmation may instead call ExportUnconfirmed once, before any failed
// Open, to obtain one transcript-bound key and consume the pending state. The
// external protocol must confirm possession before acting on that key.
//
// A PendingSession must not be copied; always pass the *PendingSession. Its
// mutable state lives behind a pointer, so a value copy aliases the same
// consume-once slot, and go vet flags the copy. A PendingSession is not safe
// for concurrent use; serialize Open, ExportUnconfirmed, and Zero because
// each can transition or consume the pending state.
type PendingSession struct {
	_ noCopy
	// Keep PendingSession non-comparable: comparison and use as a map key
	// would quietly copy a key-bearing, consume-once handle.
	_     [0]func()
	state *pendingState
}

// pendingState keeps the consume-once slot behind a pointer. If a caller
// copies a PendingSession despite the noCopy marker, every copy observes the
// same promotion or zeroization instead of taking ownership of the Session a
// second time.
type pendingState struct {
	s          *Session
	openFailed bool
}

// Open authenticates the initiator by opening its first ciphertext under the
// derived key, and on success promotes to a full Session (returned alongside
// the plaintext). The caller then owns the returned Session: after a
// successful Open, Zero on this PendingSession is a no-op, so scrub the
// returned Session, not the pending one.
//
// A failed Open does not consume the PendingSession, but the only sound
// responses are to retry Open with valid input, or to Zero and discard. A
// transport that supports retransmission must retain this PendingSession under
// a bounded lifetime and route the same authenticated InitialMessage content
// back to it; calling Accept again finds the OTK tombstone and cannot
// reconstruct this state. Index by InitialMessage.Digest, which covers the
// wire-carried signed-content prefix but not the randomized composite-signature
// witness, not by its OTK id. A cache shared across receivers or deployments
// must also bind and validate its receiver, Context, and trust/prekey scope.
// Keep the entry for its bounded lifetime after a failed Open, neither dropping
// it nor extending it, so that replaying the message with a damaged record
// gains nothing. A PendingSession is not safe for concurrent use: when
// copies of one message can arrive on two paths, serialize Open on the held
// state. After any failed Open, ExportUnconfirmed is permanently disabled for
// this pending state: falling back to an unconfirmed external path would be
// an authentication bypass, not error handling.
//
// A failed Open is one in which the record was refused, with any of the
// errors of Session.Open: ErrAuthentication for a record that did not
// authenticate under this derivation, an error matching ErrWire for a nonce
// that is not 12 bytes, and one matching ErrUsage for an aad longer than
// BuildAAD accepts as the field after the 48-byte transcript hash, 2^32 - 1
// bytes, or 2^31 - 57 bytes on a platform whose int has 32 bits. Each of
// them ends the unconfirmed export. A record that arrives malformed is as
// much a sign of interference as one that fails to authenticate, and
// whoever can alter a record in transit must not be able to choose, by how
// they alter it, whether the caller is left with the unconfirmed path.
//
// A retransmission can also arrive after Open succeeded, when the
// responder's reply was lost. Accept then returns ErrAuthentication for it,
// as for any spent one-time prekey, and an initiator that hears nothing
// starts a new handshake. A responder that wants the initiator to recover
// without one remembers, for a bounded time, the digest of each confirmed
// InitialMessage together with a digest of the first record that confirmed
// it, and resends its original sealed reply only when both match. Matching
// both identifies the exchange the reply belongs to. It does not stop a
// replay: the first record is as public as the InitialMessage, so anyone who
// recorded the two can present them again and draw the same ciphertext,
// which tells them nothing new. The limit on how often such a reply is
// resent, for each message and overall, is therefore required, not optional.
// A different first record under a confirmed message is not a forgery; it is
// ordinary traffic for the established Session, which authenticates it.
func (p *PendingSession) Open(nonce, ciphertext, aad []byte) (*Session, []byte, error) {
	if p == nil {
		return nil, nil, errNilPendingSession
	}
	if p.state == nil || p.state.s == nil {
		return nil, nil, ErrSessionClosed
	}
	pt, err := p.state.s.Open(nonce, ciphertext, aad)
	if err != nil {
		// Every refusal of the record closes the unconfirmed path, the
		// malformed nonce and the over-long aad included: which error a
		// record draws is in the hands of whoever can alter it.
		p.state.openFailed = true
		return nil, nil, err
	}
	s := p.state.s
	p.state.s = nil // promoted; the caller owns the Session now
	return s, pt, nil
}

// ExportUnconfirmed derives one transcript-bound 32-byte key for a
// caller-owned external record layer, then scrubs and consumes the pending
// session. It is the narrow alternative for integrations that perform key
// confirmation outside Session.Open. Accept has authenticated the expected
// peer's identity signature, but the external protocol must still confirm
// possession before releasing secrets or granting authority.
//
// ExportUnconfirmed is unavailable after any failed Open, preventing a
// caller from treating failed built-in authentication as permission to fall
// back to an unauthenticated path. label is neither empty nor longer than
// Session.Export takes. External integrations must choose their own domain
// label; "ake-record-root-v1" is reserved for the package's record
// integration and is rejected here, and so are the labels of a record.Link
// and the rekey input listed at ConsumeExport. A label error does not
// consume the pending session. On success, every copy of this
// PendingSession is spent and the caller owns zeroization of the returned
// array.
//
// The error matches ErrUsage after a failed Open, for a nil PendingSession
// and for a label that is empty, longer than Session.Export takes or
// reserved, and is ErrSessionClosed for a PendingSession that Open
// promoted, that an earlier export spent or that was zeroed.
func (p *PendingSession) ExportUnconfirmed(label string) ([32]byte, error) {
	var out [32]byte
	if p == nil {
		return out, errNilPendingSession
	}
	if p.state == nil || p.state.s == nil {
		return out, ErrSessionClosed
	}
	if p.state.openFailed {
		return out, fmt.Errorf("%w: unauthenticated export unavailable after failed Open", ErrUsage)
	}
	if label == labels.RecordRootExport || linkseam.Reserved(label) {
		return out, fmt.Errorf("%w: export label is reserved", ErrUsage)
	}
	out, err := p.state.s.ConsumeExport(label)
	if err != nil {
		return [32]byte{}, err
	}
	p.state.s = nil
	return out, nil
}

// Zero scrubs the pending session's key material.
func (p *PendingSession) Zero() {
	if p == nil || p.state == nil || p.state.s == nil {
		return
	}
	p.state.s.Zero()
	p.state.s = nil
}

// A nil receiver is caller misuse, not a closed session: methods with an error
// result report it as ErrUsage.
var (
	errNilSession        = fmt.Errorf("%w: nil Session", ErrUsage)
	errNilPendingSession = fmt.Errorf("%w: nil PendingSession", ErrUsage)
)

// SessionRole is this endpoint's authenticated role in a Session.
//
// Each role has a name, which String returns and MarshalText writes, and
// the names are part of what a stored or logged SessionRole holds, so they
// stay as they are: "unknown" for RoleUnknown, "initiator" for
// RoleInitiator and "responder" for RoleResponder.
type SessionRole uint8

const (
	// RoleUnknown is the invalid zero value of SessionRole.
	RoleUnknown SessionRole = iota
	// RoleInitiator identifies the endpoint that created the initial message.
	RoleInitiator
	// RoleResponder identifies the endpoint that accepted the initial message.
	RoleResponder

	// sessionRoles is the number of roles that have a name.
	sessionRoles
)

// MarshalText returns the role as String gives it, so that a value holding
// a SessionRole encodes it as a name: encoding/json writes a string. A
// value that has no name is written as SessionRole(n).
func (r SessionRole) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// UnmarshalText reads what MarshalText wrote: a role's name, or
// SessionRole(n) for any n from 0 to 255, also one that has a name. It
// returns an error matching ErrWire for anything else, and one matching
// ErrUsage for a nil receiver, and leaves the role as it was. The error for
// a refused text gives its length and quotes at most its first 32 bytes, so
// that an error is not as long as whatever the caller was given to decode.
func (r *SessionRole) UnmarshalText(text []byte) error {
	if r == nil {
		return fmt.Errorf("%w: nil SessionRole", ErrUsage)
	}
	for known := RoleUnknown; known < sessionRoles; known++ {
		if string(text) == known.String() {
			*r = known
			return nil
		}
	}
	digits, found := strings.CutPrefix(string(text), "SessionRole(")
	if found {
		digits, found = strings.CutSuffix(digits, ")")
	}
	n, err := strconv.ParseUint(digits, 10, 8)
	if !found || err != nil || strconv.FormatUint(n, 10) != digits {
		if len(text) <= 32 {
			return fmt.Errorf("%w: unknown SessionRole of %d bytes, %q", ErrWire, len(text), text)
		}
		return fmt.Errorf("%w: unknown SessionRole of %d bytes, which begins %q", ErrWire, len(text), text[:32])
	}
	*r = SessionRole(n)
	return nil
}

// String returns the authenticated role name. Unknown numeric values are
// formatted as SessionRole(n) so logs do not silently collapse corrupted or
// future values into RoleUnknown.
func (r SessionRole) String() string {
	switch r {
	case RoleUnknown:
		return "unknown"
	case RoleInitiator:
		return "initiator"
	case RoleResponder:
		return "responder"
	default:
		return fmt.Sprintf("SessionRole(%d)", uint8(r))
	}
}

// Session is the authenticated channel established by a handshake. It
// holds the raw shared secret plus two directional AES-256-GCM keys
// derived from it — one this endpoint seals with, one it opens with — so
// the two peers never encrypt under the same key or share a nonce space.
// Every Seal/Open also binds the transcript hash TH (both party ids and
// identity keys, both prekey identifiers and public keys, the ephemeral and
// the KEM ciphertext) into the AEAD, so misbinding, reflection and substitution
// are prevented even when the caller passes no additional AAD. The composite
// signature
// authenticates that content during the handshake; its randomized signature
// witness is deliberately not part of TH.
//
// A Session must not be copied; always pass the *Session. Its mutable state
// lives behind a pointer, so a value copy would alias that state rather than
// duplicate it, and go vet flags the copy. Multiple Seal and Open calls may run
// concurrently on a live Session, including with each other. Zero may also run
// concurrently: operations already holding the session complete before its
// keys are scrubbed, and later operations return ErrSessionClosed. Seal takes
// a fresh random 96-bit nonce per message, drawn by Go's cryptographic
// module, and enforces a budget of 2^32 messages, after which
// it returns ErrSessionExhausted rather than risk a nonce collision; a
// long-lived, very-high-volume channel should layer a ratchet (see Export)
// rather than reuse one Session indefinitely.
type Session struct {
	_ noCopy
	// [0]func() keeps Session non-comparable: it cannot be a map key or
	// compared with ==, both of which would quietly copy or invite copying a
	// key-bearing handle.
	_     [0]func()
	state *sessionState
}

// sessionState holds the mutable, secret-bearing state of a Session behind a
// pointer. A value copy of a Session shares this one state, so the seal
// counter, the directional keys, and zeroization are common to every copy:
// sealing through any copy draws down the shared budget, and Zero through any
// copy closes them all, so no copy can ever Seal under a key another copy
// scrubbed.
//
// The keys sit behind a pointer of their own, nil once the Session is
// closed: fmt prints the fields of this struct when it follows the pointer
// to it from a Session held by value in a caller's field that is not
// exported, and shows an address in place of the keys.
type sessionState struct {
	mu            sync.RWMutex
	keys          *sessionKeyMaterial
	transcriptAAD [4 + sha512.Size384 + 4]byte // BuildAAD(TH, nil), reused for empty caller AAD
	binding       SessionBinding               // stable context/app/party/identity binding
	// local and peer are the two authenticated identity keys, this
	// endpoint's and the other's. They are set once, by Initiate and
	// Accept, before the Session is returned, and never change.
	local, peer PublicIdentity
	seals       atomic.Uint64
	role        SessionRole
}

// sessionKeyMaterial is the secret state of a live Session.
type sessionKeyMaterial struct {
	secret []byte // session secret retained for directional keys and exports
	send   []byte // directional key this endpoint Seals with
	recv   []byte // directional key this endpoint Opens with
}

func (s *sessionState) transcript() []byte {
	return s.transcriptAAD[4 : 4+sha512.Size384]
}

// newSession derives the directional keys (from the shared secret and the
// two direction labels) and stores the session transcript
// hash TH, which both sides computed identically. The input secret was already
// derived with TH, and TH is also bound directly into every AEAD operation and
// Export; directional expansion therefore inherits the transcript binding.
func newSession(secret []byte, role SessionRole, th []byte, binding SessionBinding) (*Session, error) {
	if len(th) != sha512.Size384 {
		return nil, fmt.Errorf("%w: transcript hash is %d bytes, want %d", ErrUsage, len(th), sha512.Size384)
	}
	if role != RoleInitiator && role != RoleResponder {
		return nil, fmt.Errorf("%w: invalid session role", ErrUsage)
	}
	i2r, err := expandKey(secret, dirLabelInitiatorToResponder)
	if err != nil {
		return nil, err
	}
	r2i, err := expandKey(secret, dirLabelResponderToInitiator)
	if err != nil {
		zero(i2r)
		return nil, err
	}
	keys := &sessionKeyMaterial{secret: secret}
	if role == RoleInitiator {
		keys.send, keys.recv = i2r, r2i
	} else {
		keys.send, keys.recv = r2i, i2r
	}
	st := &sessionState{keys: keys, role: role, binding: binding}
	binary.BigEndian.PutUint32(st.transcriptAAD[:4], sha512.Size384)
	copy(st.transcript(), th)
	return &Session{state: st}, nil
}

// Binding returns the stable channel binding authenticated by this handshake:
// SHA-384 over the suite, context, application label, both party ids, and both
// raw identity keys. It is identical at both endpoints and across fresh
// handshakes for the same logical channel, but excludes ephemeral/prekey state.
// Record rekeying uses it to reject a valid Session for another peer or use.
// It is a public value, which may be logged and printed; a closed Session
// returns ErrSessionClosed and the zero value.
func (s *Session) Binding() (SessionBinding, error) {
	var out SessionBinding
	if s == nil {
		return out, errNilSession
	}
	if s.state == nil {
		return out, ErrSessionClosed
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return out, ErrSessionClosed
	}
	return st.binding, nil
}

// Role returns this endpoint's role from the authenticated handshake that
// created the Session. Callers cannot override it when constructing a record
// channel, because doing so could collapse directional key and nonce domains.
func (s *Session) Role() (SessionRole, error) {
	if s == nil {
		return RoleUnknown, errNilSession
	}
	if s.state == nil {
		return RoleUnknown, ErrSessionClosed
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return RoleUnknown, ErrSessionClosed
	}
	if st.role != RoleInitiator && st.role != RoleResponder {
		return RoleUnknown, fmt.Errorf("%w: invalid session role", ErrUsage)
	}
	return st.role, nil
}

// expandKey derives a 32-byte directional key from the shared secret via
// HKDF-Expand-SHA384 with a label. The secret is already a uniform HKDF
// output, so it serves directly as the pseudorandom key.
func expandKey(secret []byte, label string) ([]byte, error) {
	k := make([]byte, 32)
	hkdf32.Expand(secret, []byte(label), (*[32]byte)(k))
	return k, nil
}

// sessionNonceSize is the length of the nonce of a Session record.
const sessionNonceSize = 12

// maxSessionCiphertextLen is the longest ciphertext Open hands to the
// cipher: the longest AES-GCM opens, 2^36 - 32 bytes of plaintext and its
// 16-byte tag, or, where an int has 32 bits, the longest that still fits an
// int once the nonce is joined to it. A longer one comes from the peer, and
// Open refuses it by its length before it copies any of it.
const maxSessionCiphertextLen = min(math.MaxInt-sessionNonceSize, 1<<36-16)

// sessionCiphertextTooLong reports whether a ciphertext of n bytes is longer
// than maxSessionCiphertextLen, which Open refuses without trying it.
func sessionCiphertextTooLong(n int) bool {
	return uint64(n) > maxSessionCiphertextLen
}

// maxSessionPlaintextLen is the longest plaintext Seal hands to the cipher:
// the longest AES-GCM seals, 2^36 - 32 bytes, or, where an int has 32 bits,
// the longest that still fits an int once the nonce and the 16-byte tag are
// joined to it. A longer one is the caller's mistake, and Seal refuses it by
// its length before it claims a seal from the budget.
const maxSessionPlaintextLen = min(math.MaxInt-sessionNonceSize-16, 1<<36-32)

// sessionPlaintextTooLong reports whether a plaintext of n bytes is longer
// than maxSessionPlaintextLen, which Seal refuses without encrypting it.
func sessionPlaintextTooLong(n int) bool {
	return uint64(n) > maxSessionPlaintextLen
}

// aead returns the AES-256-GCM of a directional key, as
// cipher.NewGCMWithRandomNonce gives it: its Seal draws a fresh 96-bit nonce
// inside Go's cryptographic module and puts it before the ciphertext, and its
// Open reads the nonce from there. Seal and Open split and join the two, so
// the record a caller handles is the nonce and the ciphertext apart.
func (s *Session) aead(key []byte) (cipher.AEAD, error) {
	if key == nil {
		return nil, ErrSessionClosed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("ake: aes: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// effectiveAAD combines the fixed transcript binding with the caller's
// AAD injectively via BuildAAD, so the boundary stays unambiguous even if
// a future transcript field becomes variable-length. Callers guard a nil
// state before reaching here.
func (s *Session) effectiveAAD(aad []byte) ([]byte, error) {
	if len(aad) == 0 {
		return s.state.transcriptAAD[:], nil
	}
	return BuildAAD(s.state.transcript(), aad)
}

// Seal encrypts plaintext with a fresh random nonce under this endpoint's
// send key, binding the transcript and the caller's aad. The nonce is drawn
// by Go's cryptographic module, as cipher.NewGCMWithRandomNonce draws it
// (from its SP 800-90A DRBG in FIPS mode, from the operating system's
// generator otherwise), and not from crypto/rand.Reader or another source
// this package or its caller supplies.
//
// A Session may Seal at most 2^32 messages; beyond that Seal returns
// ErrSessionExhausted without encrypting, because the random-nonce collision
// risk stops being negligible. The budget is per session state and bounds a
// single directional key only when that key lives in exactly one session:
// NIST SP 800-38D caps random-nonce use at 2^32 invocations per key, so the
// caller must also prevent re-deriving or resuming the same key through OTK
// reuse or state rollback. Re-handshake for a fresh Session, or use
// Export to seed a caller-owned ratchet.
//
// Seal refuses a plaintext longer than AES-GCM seals, more than 2^36 - 32
// bytes, or more than 2^31 - 29 bytes on a platform whose int has 32 bits,
// with an error matching ErrUsage. It refuses it by its length, before it
// counts the seal against the budget, and the Session seals on as before.
// An aad longer than BuildAAD accepts as the field after the 48-byte
// transcript hash, 2^32 - 1 bytes, or 2^31 - 57 bytes on a platform whose
// int has 32 bits, returns an error matching ErrUsage, also before the seal
// is counted against the budget.
func (s *Session) Seal(plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	if s == nil {
		return nil, nil, errNilSession
	}
	if s.state == nil {
		return nil, nil, ErrSessionClosed
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return nil, nil, ErrSessionClosed
	}
	// A plaintext the cipher cannot seal is refused before it costs a slot
	// of the budget: where an int has 32 bits the sealed length could
	// overflow it, and elsewhere the cipher would allocate the whole sealed
	// record and then panic.
	if sessionPlaintextTooLong(len(plaintext)) {
		return nil, nil, fmt.Errorf("%w: plaintext is %d bytes, maximum %d", ErrUsage, len(plaintext), maxSessionPlaintextLen)
	}
	effectiveAAD, err := s.effectiveAAD(aad)
	if err != nil {
		return nil, nil, err
	}
	// Claim a slot in the budget before encrypting. Compare-and-swap rather
	// than an unconditional add so the counter saturates at the cap instead of
	// eventually wrapping back into the safe range.
	for {
		n := st.seals.Load()
		if n >= maxSessionSeals {
			return nil, nil, ErrSessionExhausted
		}
		if st.seals.CompareAndSwap(n, n+1) {
			break
		}
	}
	g, err := s.aead(st.keys.send)
	if err != nil {
		return nil, nil, err
	}
	sealed := g.Seal(nil, nil, plaintext, effectiveAAD)
	return sealed[:sessionNonceSize:sessionNonceSize], sealed[sessionNonceSize:], nil
}

// Open decrypts and authenticates ciphertext under this endpoint's recv
// key. A message this endpoint sealed itself will not open (wrong
// directional key), so reflection is rejected. Cryptographic failure returns
// ErrAuthentication without exposing the underlying cipher error. So does a
// ciphertext longer than AES-GCM opens, more than 2^36 - 16 bytes, or more
// than 2^31 - 13 bytes on a platform whose int has 32 bits, which Open
// refuses by its length before it copies any of it.
//
// Two errors say that the record was not tried at all. A nonce that is not
// 12 bytes returns an error matching ErrWire: the nonce arrives with the
// record, and one of another length is a malformed record. An aad longer
// than BuildAAD accepts as the field after the 48-byte transcript hash,
// 2^32 - 1 bytes, or 2^31 - 57 bytes on a platform whose int has 32 bits,
// returns an error matching ErrUsage. On a PendingSession each of the two,
// like ErrAuthentication, is a failed Open and ends the unconfirmed export
// (see PendingSession.Open). Open checks the record before the aad: it
// returns the error for an aad only when the nonce is 12 bytes and the
// ciphertext is not longer than AES-GCM opens, and otherwise the error for
// the record, whatever the aad. A nil Session returns an error matching
// ErrUsage, and a Session that was scrubbed, or that no handshake returned,
// ErrSessionClosed.
func (s *Session) Open(nonce, ciphertext, aad []byte) ([]byte, error) {
	if s == nil {
		return nil, errNilSession
	}
	if s.state == nil {
		return nil, ErrSessionClosed
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return nil, ErrSessionClosed
	}
	g, err := s.aead(st.keys.recv)
	if err != nil {
		return nil, err
	}
	// The nonce arrives over the wire, and one of another length is a
	// malformed record, refused before it is joined to the ciphertext.
	if len(nonce) != sessionNonceSize {
		return nil, fmt.Errorf("%w: nonce is %d bytes, want %d", ErrWire, len(nonce), sessionNonceSize)
	}
	// A ciphertext the cipher cannot open is refused before the nonce is
	// joined to it: where an int has 32 bits the joined length could
	// overflow it, and elsewhere the copy would cost as much as the
	// ciphertext.
	if sessionCiphertextTooLong(len(ciphertext)) {
		return nil, ErrAuthentication
	}
	effectiveAAD, err := s.effectiveAAD(aad)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, 0, len(nonce)+len(ciphertext))
	sealed = append(append(sealed, nonce...), ciphertext...)
	pt, err := g.Open(nil, nil, sealed, effectiveAAD)
	if err != nil {
		return nil, ErrAuthentication
	}
	return pt, nil
}

// Export derives a 32-byte key from the session for a caller-named purpose
// (a ratchet root, a channel-binding value, an application subkey):
//
//	Export(label) = HKDF-Expand(SK, BuildAAD("ake-export-v1", Suite, TH, label))
//
// The derivation binds the session transcript hash TH (which itself binds
// both complete identities, both responder prekeys, the ephemeral, and the
// KEM contribution, but not the randomized signature witness) together with the suite and the
// caller's label in a framing that is injective, so the derivation separates
// exports by transcript, suite and label: keys exported under different
// peers or labels are independent, and equal only with negligible
// probability. Export is the integration seam for building on top of a
// session; the raw session secret is not exposed.
// label must not be empty, and it is at most 2^32 - 1 bytes, the longest
// field BuildAAD frames, or 2^31 - 170 bytes on a platform whose int has 32
// bits, so that the label and the 169 bytes framed before it are a length
// there. Export, ConsumeExport and ExportUnconfirmed refuse an empty or a
// longer label with an error matching ErrUsage. The result is a [32]byte
// value, so the caller owns zeroization: clear it in place when done, and
// avoid passing it around by value, since each copy is separate key
// material to scrub.
// The label "ake-record-root-v1" is reserved for the consuming record-layer
// integration and is rejected here so a reusable export cannot duplicate that
// record root. ConsumeExport accepts it because success closes the Session.
// The labels of a record.Link and the rekey input listed at ConsumeExport
// are rejected here too.
func (s *Session) Export(label string) ([32]byte, error) {
	var out [32]byte
	if s == nil {
		return out, errNilSession
	}
	if s.state == nil {
		return out, ErrSessionClosed
	}
	st := s.state
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return out, ErrSessionClosed
	}
	if label == labels.RecordRootExport || linkseam.Reserved(label) {
		return out, fmt.Errorf("%w: export label is reserved", ErrUsage)
	}
	return exportLocked(st, label)
}

func exportLocked(st *sessionState, label string) ([32]byte, error) {
	var out [32]byte
	if err := exportInto(st, label, &out); err != nil {
		return [32]byte{}, err
	}
	return out, nil
}

// exportInto derives the export for label into dst, memory its caller holds
// and clears, so that a caller that keeps the export no longer than a call
// of its own leaves no copy of it in a result slot on the stack. The
// record.Link seam, the record root of record.NewChannel and the rekey input
// of StageRekey and AddRekeyCandidate take their exports this way.
func exportInto(st *sessionState, label string, dst *[32]byte) error {
	clear(dst[:])
	if label == "" {
		return fmt.Errorf("%w: export label must not be empty", ErrUsage)
	}
	if exportLabelTooLong(len(label)) {
		return fmt.Errorf("%w: export label is %d bytes, maximum %d", ErrUsage, len(label), maxExportLabelLen)
	}
	framedInfo, err := BuildAAD([]byte(exportLabelPrefix), []byte(Suite), st.transcript(), []byte(label))
	if err != nil {
		return err
	}
	hkdf32.Expand(st.keys.secret, framedInfo, dst)
	return nil
}

// ConsumeExport atomically derives the same key as Export and then scrubs and
// closes the Session before returning it. Exactly one concurrent caller can
// succeed. Use it when the exported key initializes state whose counters or
// nonces would be unsafe to restart from the same Session; record.NewChannel
// uses this ownership-transfer operation.
//
// Four labels are reserved and are refused by Export, ConsumeExport and
// ExportUnconfirmed alike, with an error matching ErrUsage: three for a
// record.Link, "ake-record-channel-tag-v1", "ake-record-link-refusal-v1" and
// "ake-record-link-root-v1", and "ake-record-rekey-input-v1" for a Channel's
// rekey. A Link's channels and a rekey's keys are derived from them, and an
// application that could export under those labels would hold the same keys.
// A Link, Channel.StageRekey and Channel.AddRekeyCandidate take them in one
// step of their own that closes the Session.
//
// The fifth reserved label, "ake-record-root-v1", is refused by Export and
// ExportUnconfirmed and accepted here: only record.NewChannel takes its key
// from it through this call, which closes the Session, so no second Channel
// is keyed from one Session.
//
// Validation or derivation failure leaves the Session live. On success the
// returned [32]byte is the caller's key material and must be cleared when no
// longer needed.
func (s *Session) ConsumeExport(label string) ([32]byte, error) {
	var out [32]byte
	if err := s.consumeExportInto(label, &out); err != nil {
		return [32]byte{}, err
	}
	return out, nil
}

// consumeExportInto is ConsumeExport writing the export into dst, memory its
// caller holds and clears, rather than returning it. On error dst is clear
// and the Session is as ConsumeExport leaves it.
func (s *Session) consumeExportInto(label string, dst *[32]byte) error {
	clear(dst[:])
	if s == nil {
		return errNilSession
	}
	if s.state == nil {
		return ErrSessionClosed
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.keys == nil {
		return ErrSessionClosed
	}
	if linkseam.Reserved(label) {
		return fmt.Errorf("%w: export label is reserved", ErrUsage)
	}
	if err := exportInto(st, label, dst); err != nil {
		return err
	}
	st.zeroLocked()
	return nil
}

// Zero scrubs the shared secret and both directional keys. The Session is
// unusable afterwards. Because the state is shared, Zero through any copy of a
// Session closes every copy.
func (s *Session) Zero() {
	if s == nil || s.state == nil {
		return
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	st.zeroLocked()
}

func (st *sessionState) zeroLocked() {
	if st.keys != nil {
		zero(st.keys.secret)
		zero(st.keys.send)
		zero(st.keys.recv)
		st.keys = nil
	}
	clear(st.binding[:])
}
