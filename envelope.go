// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

const (
	kindEnvelope = 0x04

	envelopeNonceSize = 12
	envelopeTagSize   = 16

	// envelopeAADLabel separates an envelope's record from the first record
	// of a handshake that goes on to become a Session or a record Channel:
	// neither opens where the other is expected.
	envelopeAADLabel = "ake-envelope-v1"

	// envelopeAppInfoPrefix precedes the caller's application info in the
	// handshake of an envelope. Initiate and Accept refuse it, so the two
	// kinds of handshake cannot be exchanged for one another.
	envelopeAppInfoPrefix = "ake-envelope-v1/"

	// envelopeSignatureLabel begins what the initiator of an envelope signs:
	// the handshake commitment together with the sealed record. The
	// initiator of a Session signs the commitment alone, which begins with
	// another label, so neither signature verifies as the other.
	envelopeSignatureLabel = "ake-envelope-signature-v1"

	// envelopeTranscriptLabel begins what the transcript hash of an
	// envelope's handshake is taken over.
	envelopeTranscriptLabel = "ake-envelope-transcript-v1"
)

// MaxEnvelopeAppInfoLen bounds, in bytes, the application info given to
// SealEnvelope and OpenEnvelope. That application info is also non-empty
// and valid UTF-8. The bound is shorter than MaxAppInfoLen because the
// handshake of an envelope carries the application info behind a reserved
// 16-byte prefix, and the two together have to fit the same wire field.
const MaxEnvelopeAppInfoLen = 239

// The bound is MaxAppInfoLen less the prefix; this fails to compile if the
// two drift apart.
var _ [0]struct{} = [MaxEnvelopeAppInfoLen - (MaxAppInfoLen - len(envelopeAppInfoPrefix))]struct{}{}

// envelopeAppInfo returns the application info an envelope's handshake
// carries for the caller's value, and whether the caller's value is usable.
func envelopeAppInfo(appInfo string) (string, bool) {
	if appInfo == "" || len(appInfo) > MaxEnvelopeAppInfoLen || !isText(appInfo) || strings.HasPrefix(appInfo, envelopeAppInfoPrefix) {
		return "", false
	}
	return envelopeAppInfoPrefix + appInfo, true
}

// Envelope is one self-contained message: a handshake and a single record
// sealed under the key that handshake derives. The recipient needs nothing
// from the sender beforehand and keeps nothing afterwards, so an Envelope can
// wait in a queue while the recipient is offline, or while it restarts, as
// long as the recipient's signed prekey and one-time prekeys are durable.
//
// It cannot wait indefinitely. An Envelope opens only while the recipient
// still holds the signed prekey that Message.SignedPreKeyID names, the
// current one or the previous one until it is retired, and the sender may
// have used a bundle fetched just before a rotation. Keep queue retention
// shorter than the time the recipient keeps a previous signed prekey, less
// the age of the bundle the sender used. An Envelope that outlives its
// signed prekey is lost. Until the recipient consumes the one-time prekey, a
// later full compromise of the recipient's identity X25519 key and the named
// signed- and one-time-prekey private state exposes the plaintext. Compromise
// of the prekeys alone removes the post-quantum route but leaves DH2 against a
// classical attacker unless the recipient identity scalar or sender ephemeral
// scalar is compromised too.
//
// Use an Envelope for occasional messages and for anything that has to
// survive the recipient restarting. Each one costs a full handshake and one
// of the recipient's one-time prekeys, which the sender has to obtain first;
// sustained traffic between two running processes belongs on a record
// Channel instead.
//
// An Envelope authenticates its sender to the recipient and is opened at most
// once: the one-time prekey it names is destroyed on first use, so a second
// copy fails. The sender learns nothing about delivery. A recipient that
// answers confirms the key to the sender only by that answer.
//
// The sender's signature covers the Envelope's authenticated content: the
// handshake commitment, nonce, associated data and ciphertext. OpenEnvelope
// checks it before it consumes anything, so a copy whose authenticated
// content someone unable to make the sender's composite signature changed, or put together
// from parts of several envelopes, consumes no OTK and leaves the genuine
// Envelope able to open. It can still cost a lookup, hashing and composite
// verification. Another valid randomized composite
// signature over identical content is an equivalent delivery and may consume
// the same one-time prekey first. A queue that others can add to, but not remove from, is
// therefore enough to carry one, as long as the others are not senders the
// recipient also opens envelopes from: a one-time prekey is not bound to a
// sender, so any accepted sender can have the recipient consume one, with
// an Envelope of its own or with a copy of another's that it signed in its
// own name. For the copy it needs more than the Envelope: the signature
// covers the one-time prekey's X25519 and ML-KEM public keys, and an Envelope
// carries only their identifier. An accepted sender that does not have those
// public keys cannot sign a copy the recipient verifies; its attempt returns
// ErrAuthentication and consumes nothing.
//
// A composite literal of an Envelope must name its fields.
type Envelope struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Message is the handshake. Its InitiatorID, IdentityKey and
	// SignedPreKeyID are what the recipient reads, before any
	// authentication, to find the sender it expects and the signed prekey to
	// open with. Its InitiatorSignature is made over the handshake and over
	// Nonce, the associated data and Ciphertext.
	Message *InitialMessage
	// Nonce and Ciphertext are the sealed record.
	Nonce      []byte
	Ciphertext []byte
}

// EnvelopeDigest identifies one complete Envelope. Its text form is
// lower-case hexadecimal, 96 characters.
type EnvelopeDigest [sha512.Size384]byte

// AppInfo returns the unauthenticated application info the sender gave to
// SealEnvelope. A recipient may use it to select a locally configured route,
// but authorizes that route independently and passes the route's configured
// value to OpenEnvelope as ExpectedAppInfo; it does not trust this result by
// comparing it with itself. On the
// wire, Message.AppInfo carries it behind a reserved prefix that marks the
// handshake as an envelope's; AppInfo returns it without the prefix. It
// returns the empty string for a nil envelope, one without a Message, and a
// Message that is not an envelope's handshake: one whose application info
// lacks the prefix, or has behind it anything SealEnvelope would refuse,
// which is nothing at all, more than MaxEnvelopeAppInfoLen bytes, bytes that
// are not valid UTF-8, or the prefix again. A value AppInfo returns that is
// not empty is therefore syntactically valid as ExpectedAppInfo, whether the
// Envelope was decoded or built as a struct.
//
// An empty result means that this is not an envelope the recipient can
// open: refuse it without calling OpenEnvelope. The empty string is not a
// valid ExpectedAppInfo, and OpenEnvelope reports it with an error matching
// ErrUsage, the caller's mistake, although the envelope came from a peer.
// UnmarshalEnvelope refuses such a handshake, so a decoded Envelope does not
// give the empty result; one assembled as a struct from fields the
// application received in another form can.
//
// The value is public and unauthenticated until OpenEnvelope succeeds: use
// it to choose what to expect, not as a fact about the sender.
func (e *Envelope) AppInfo() string {
	if e == nil || e.Message == nil {
		return ""
	}
	appInfo, ok := strings.CutPrefix(e.Message.AppInfo, envelopeAppInfoPrefix)
	if !ok {
		return ""
	}
	if _, ok := envelopeAppInfo(appInfo); !ok {
		return ""
	}
	return appInfo
}

// envelopeLabelFraming is how many bytes longer the associated data under
// the envelope's label is than the caller's.
const envelopeLabelFraming = 4 + len(envelopeAADLabel) + 4

// maxInitialMessageLen is the length of the longest encoded InitialMessage:
// the version and kind, both party ids and the application info at their
// longest with their 2-byte lengths, the identity and ephemeral keys, both
// prekey identifiers with their lengths, the ML-KEM ciphertext and the
// signature.
const maxInitialMessageLen = 2 + 2 + MaxPartyIDLen + 2 + MaxPartyIDLen + 2 + MaxAppInfoLen + publicIdentitySize + 32 +
	2 + oneTimePreKeyIDLen + 2 + signedPreKeyIDLen + MLKEMCiphertextSize + SignatureSize

// maxEnvelopeFraming is the most an Envelope's encoding holds besides its
// ciphertext: the version and kind, the handshake's 4-byte length and the
// longest handshake, the nonce and the ciphertext's 4-byte length.
const maxEnvelopeFraming = 2 + 4 + maxInitialMessageLen + envelopeNonceSize + 4

func validEnvelopeRecordLengths(nonceLen, ciphertextLen uint64) bool {
	return nonceLen == envelopeNonceSize &&
		ciphertextLen >= envelopeTagSize && ciphertextLen <= math.MaxUint32
}

func envelopeEncodingFits(messageLen, nonceLen, ciphertextLen, maxInt uint64) bool {
	if !validEnvelopeRecordLengths(nonceLen, ciphertextLen) {
		return false
	}
	framing := uint64(2+4+4) + messageLen + nonceLen
	return framing <= maxInt && ciphertextLen <= maxInt-framing
}

// envelopeBounds returns the longest plaintext an Envelope carries and the
// longest associated data it is sealed and opened with, where an int holds
// at most maxInt. The wire gives the ciphertext, the plaintext and the
// 16-byte tag, a 32-bit length. The associated data under the envelope's
// label is one field of the associated data the handshake's session seals
// the record under, which holds at most maxAADFieldLength bytes. Where an
// int has 32 bits the bounds are lower: the encoding of the Envelope, the
// ciphertext with the longest framing, and that associated data framed
// with the 48-byte transcript hash, are lengths an int holds.
func envelopeBounds(maxInt uint64) (plaintext, aad uint64) {
	plaintext = min(math.MaxUint32-envelopeTagSize, maxInt-envelopeTagSize-maxEnvelopeFraming)
	aad = min(maxAADFieldLength, maxInt-uint64(4+sha512.Size384+4)) - uint64(envelopeLabelFraming)
	return plaintext, aad
}

// maxEnvelopePlaintextLen and maxEnvelopeAADLen are the bounds of
// envelopeBounds on this platform.
var maxEnvelopePlaintextLen, maxEnvelopeAADLen = envelopeBounds(math.MaxInt)

// envelopeLengthError returns an error matching ErrUsage when an Envelope
// cannot carry a plaintext of plaintextLen bytes or cannot be sealed and
// opened with associated data of aadLen bytes, and nil when it can. It
// takes lengths so that the bounds are tested without values of 4 GiB.
func envelopeLengthError(plaintextLen, aadLen uint64) error {
	if plaintextLen > maxEnvelopePlaintextLen {
		return fmt.Errorf("%w: envelope plaintext is %d bytes, maximum %d", ErrUsage, plaintextLen, maxEnvelopePlaintextLen)
	}
	if aadLen > maxEnvelopeAADLen {
		return fmt.Errorf("%w: envelope associated data is %d bytes, maximum %d", ErrUsage, aadLen, maxEnvelopeAADLen)
	}
	return nil
}

func envelopeAAD(aad []byte) ([]byte, error) {
	return BuildAAD([]byte(envelopeAADLabel), aad)
}

// envelopeRecord is the one record of an Envelope as its handshake sees it.
// The initiator sets plaintext, aad and seal, and its handshake sets nonce
// and ciphertext; the responder sets aad, nonce and ciphertext. aad is the
// associated data under the envelope's label, as envelopeAAD returns it.
type envelopeRecord struct {
	plaintext  []byte
	aad        []byte
	seal       func(s *Session, plaintext, aad []byte) (nonce, ciphertext []byte, err error)
	nonce      []byte
	ciphertext []byte
}

// envelopeTranscriptHash is the transcript hash of an envelope's handshake.
// It covers the commitment alone. The signature cannot be part of it,
// because the signature is made over the record that the key derived from
// this hash seals; the signature binds that record to the commitment
// instead.
func envelopeTranscriptHash(commitment []byte) []byte {
	h := sha512.Sum384(buildAAD([]byte(envelopeTranscriptLabel), commitment))
	return h[:]
}

// envelopeSignatureInput is what the initiator of an envelope signs: the
// handshake commitment, the nonce, and SHA-384 of the associated data and
// of the ciphertext.
func envelopeSignatureInput(commitment []byte, sealed *envelopeRecord) ([]byte, error) {
	aad, ciphertext := sha512.Sum384(sealed.aad), sha512.Sum384(sealed.ciphertext)
	return BuildAAD([]byte(envelopeSignatureLabel), commitment, sealed.nonce, aad[:], ciphertext[:])
}

// SealEnvelope performs a handshake toward a verified peer, seals plaintext
// as its only record, and signs the two together. id, peer, otk and opts
// are those of Initiate; aad is associated data the recipient must supply
// unchanged, and may be nil. The session the handshake derives is scrubbed
// before SealEnvelope returns: nothing further can be sent under it.
//
// The signature is made with id over the handshake, the nonce, aad and the
// ciphertext. The recipient refuses changed authenticated content before it
// consumes its one-time prekey unless the sender authenticated that content.
// Another valid randomized composite-signature witness over the same content
// is an equivalent delivery; whichever equivalent delivery opens first is the
// one durable take of the one-time prekey. OpenEnvelope describes the exception
// for another identity the recipient also accepts.
//
// opts.AppInfo is 1 to MaxEnvelopeAppInfoLen bytes. The handshake carries it
// behind a reserved prefix, so an envelope is never accepted as an ordinary
// handshake and an ordinary handshake is never opened as an envelope, even
// where an application uses one application info for both; either mistake is
// refused before the recipient's one-time prekey is touched. An application
// info that is empty, too long, not valid UTF-8, or already carries the
// prefix returns an error matching ErrUsage.
//
// plaintext is at most 2^32 - 17 bytes, so that the ciphertext, 16 bytes
// longer, fits the 32-bit length the wire gives it, and aad at most
// 2^32 - 24 bytes, so that aad under the envelope's label, 23 bytes longer,
// fits a field of BuildAAD as the session that seals the record frames it.
// On a platform whose int has 32 bits the bounds are lower, 2^31 - 9827 and
// 2^31 - 80 bytes, so that the Envelope's encoding, the ciphertext with the
// longest handshake and the rest of its framing, and the associated data
// the record is sealed under are lengths an int holds there. A longer
// plaintext or aad returns an error matching ErrUsage before any part of
// the handshake is done.
//
// otk is consumed as Initiate consumes it. A verified one-time prekey that
// already started a handshake returns ErrOneTimePreKeySpent; obtain a fresh
// one for every Envelope. The other errors are those listed on Initiate. A
// SealEnvelope that returns an error for its arguments leaves otk unspent.
func SealEnvelope(id *Identity, peer *VerifiedBundle, otk *VerifiedOneTimePreKey, opts InitiateOptions, plaintext, aad []byte) (*Envelope, error) {
	if err := envelopeLengthError(uint64(len(plaintext)), uint64(len(aad))); err != nil {
		return nil, err
	}
	effective, err := envelopeAAD(aad)
	if err != nil {
		return nil, err
	}
	// The handshake is made over the prefixed application info, which
	// Initiate and Accept refuse. An envelope's handshake therefore fails
	// Accept, and an ordinary handshake fails OpenEnvelope, at the
	// application-info comparison that precedes the one-time prekey.
	appInfo, ok := envelopeAppInfo(opts.AppInfo)
	if !ok {
		return nil, fmt.Errorf("%w: valid envelope application info required", ErrUsage)
	}
	opts.AppInfo = appInfo
	return sealEnvelope(id, peer, otk, opts, plaintext, effective, (*Session).Seal)
}

// sealEnvelope is SealEnvelope after its arguments were checked: opts
// carries the prefixed application info and aad is the associated data under
// the envelope's label. seal seals the one record under the session of the
// handshake, which is scrubbed before sealEnvelope returns.
func sealEnvelope(
	id *Identity,
	peer *VerifiedBundle,
	otk *VerifiedOneTimePreKey,
	opts InitiateOptions,
	plaintext, aad []byte,
	seal func(s *Session, plaintext, aad []byte) (nonce, ciphertext []byte, err error),
) (*Envelope, error) {
	sealed := &envelopeRecord{plaintext: plaintext, aad: aad, seal: seal}
	session, msg, err := initiateHandshake(id, peer, otk, opts, newX25519KeyPair, kemEncapsulate, sealed)
	if err != nil {
		return nil, err
	}
	session.Zero()
	return &Envelope{Message: msg, Nonce: sealed.nonce, Ciphertext: sealed.ciphertext}, nil
}

// OpenEnvelope authenticates the sender of env and the whole of env,
// consumes the one-time prekey it names, and returns the plaintext. ctx, id,
// spk, store and opts are those of Accept: spk must be the signed prekey
// that env.Message.SignedPreKeyID names, and opts carries the sender the
// caller expects, which it looks up from env.Message.InitiatorID. aad must
// equal the value given to SealEnvelope. The session is scrubbed before
// OpenEnvelope returns.
//
// opts.ExpectedAppInfo is the application info the sender gave to
// SealEnvelope, without the reserved prefix; Envelope.AppInfo reads it from
// a received envelope. When Envelope.AppInfo returns the empty string, env
// is not an envelope this recipient can open: refuse it as peer input
// without calling OpenEnvelope, which takes an empty ExpectedAppInfo for the
// caller's mistake and returns an error matching ErrUsage, with nothing
// consumed. The handshake of an ordinary Session, routed here by
// mistake or by someone on the path, is refused with ErrKeyMismatch and
// consumes nothing.
//
// OpenEnvelope keeps no state and needs none. The sender's signature covers
// the authenticated handshake content, nonce, aad and ciphertext, and it is verified
// before the store is asked to consume the one-time prekey. An envelope
// that is forged, that comes from another sender than the one expected, or
// whose authenticated handshake content, nonce or ciphertext is not what
// the sender signed, and a call with another aad, are refused with
// nothing consumed: the genuine envelope, offered afterwards with the right
// aad, still opens. A wrong nonce, ciphertext or aad returns
// ErrAuthentication, a nonce of the wrong length included.
//
// That holds while every identity the recipient accepts envelopes from has at
// least one uncompromised signing component. A caller that looks the expected sender up from
// env.Message.InitiatorID expects whichever accepted sender the envelope
// names, and a one-time prekey is not bound to a sender: a second accepted
// sender that has the public keys of the one-time prekey can sign a copy
// of another sender's envelope in its own name, and that copy consumes the
// one-time prekey and returns ErrAuthentication, and the genuine envelope
// cannot open afterwards. The type Envelope describes what that takes.
//
// What the holder of both sender signing components signed is consumed. A sender
// that signs a record which does not open under the key of its own
// handshake gets ErrAuthentication returned to the recipient with the
// one-time prekey spent; it can do that once for each one-time prekey it
// was given, as it can by sealing a message nobody wants.
//
// A second copy of an envelope that already opened returns
// ErrAuthentication, as any spent one-time prekey does. EnvelopeDigest lets
// a caller recognize a duplicate before calling. A copy that races the
// first, while that one is still being opened, returns
// ErrOneTimePreKeyUnavailable or ErrAuthentication, depending on how far the
// first had come: drop it.
//
// An error matching ErrStore means the store failed. If it failed while
// consuming the one-time prekey, the consumption may have committed, and
// then no copy of the envelope opens: a retry that returns
// ErrAuthentication says so, and the sender has to seal a new one. Such an
// error matches a context error as well when the store reported one, so
// test for ErrStore before testing for context.Canceled or
// context.DeadlineExceeded, as Accept describes.
//
// A directly constructed Envelope whose nonce or ciphertext cannot have the
// canonical wire form returns ErrAuthentication before any store lookup. The
// other errors are those listed on Accept, a nil ctx among them. A nil
// env, or one without a Message, returns an error matching ErrUsage, and so
// does an aad longer than 2^32 - 24 bytes, or 2^31 - 80 bytes on a platform
// whose int has 32 bits, which SealEnvelope refuses as well, and an
// opts.ExpectedAppInfo that is empty, longer than MaxEnvelopeAppInfoLen,
// not valid UTF-8 or begins with the reserved prefix.
func OpenEnvelope(ctx context.Context, id *Identity, spk *SignedPreKeyPair, store OneTimePreKeyStore, env *Envelope, opts AcceptOptions, aad []byte) ([]byte, error) {
	if env == nil || env.Message == nil {
		return nil, fmt.Errorf("%w: envelope required", ErrUsage)
	}
	if err := envelopeLengthError(0, uint64(len(aad))); err != nil {
		return nil, err
	}
	effective, err := envelopeAAD(aad)
	if err != nil {
		return nil, err
	}
	appInfo, ok := envelopeAppInfo(opts.ExpectedAppInfo)
	if !ok {
		return nil, fmt.Errorf("%w: valid expected envelope application info required", ErrUsage)
	}
	opts.ExpectedAppInfo = appInfo
	return openEnvelope(ctx, id, spk, store, env, opts, effective, (*PendingSession).Open)
}

// openEnvelope is OpenEnvelope after its arguments were checked: opts
// carries the prefixed application info and aad is the associated data under
// the envelope's label. open opens the one record under the pending session
// of the handshake. The deferred Zero owns the pending session until Open
// promotes it. The opener must return that promoted session to transfer
// ownership here for cleanup. OpenEnvelope passes PendingSession.Open directly.
func openEnvelope(
	ctx context.Context,
	id *Identity,
	spk *SignedPreKeyPair,
	store OneTimePreKeyStore,
	env *Envelope,
	opts AcceptOptions,
	aad []byte,
	open func(p *PendingSession, nonce, ciphertext, aad []byte) (*Session, []byte, error),
) ([]byte, error) {
	// acceptHandshake validates caller mistakes and all lengths, then snapshots
	// the signed record before its first application callback. The same snapshot
	// is used for the later open.
	sealed := &envelopeRecord{aad: aad, nonce: env.Nonce, ciphertext: env.Ciphertext}
	pending, err := acceptHandshake(ctx, id, spk, store, env.Message, opts, (*kemPrivate).decapsulate, sealed)
	if err != nil {
		return nil, err
	}
	defer pending.Zero()
	session, plaintext, err := open(pending, sealed.nonce, sealed.ciphertext, aad)
	if err != nil {
		// The sender signed this record, and it does not open under the key
		// of the sender's own handshake.
		return nil, ErrAuthentication
	}
	session.Zero()
	return plaintext, nil
}

// isEnvelopeAppInfo reports whether a handshake message's application info
// is an envelope's: the reserved prefix, then a value that is not empty and
// does not begin with the prefix again.
func isEnvelopeAppInfo(appInfo string) bool {
	rest, ok := strings.CutPrefix(appInfo, envelopeAppInfoPrefix)
	return ok && rest != "" && !strings.HasPrefix(rest, envelopeAppInfoPrefix)
}

// Marshal encodes the envelope in the canonical v1 wire format. It returns
// an error matching ErrUsage for a nil envelope, a missing or invalid
// Message, a Message that is not an envelope's handshake, a Nonce that is
// not 12 bytes, a Ciphertext shorter than the 16-byte authentication tag
// or longer than its 32-bit length holds, and an encoding longer than an
// int holds, which only a platform whose int has 32 bits can be given: an
// Envelope that SealEnvelope returns there always encodes.
func (e *Envelope) Marshal() ([]byte, error) {
	if e == nil || e.Message == nil || !isEnvelopeAppInfo(e.Message.AppInfo) {
		return nil, fmt.Errorf("%w: invalid envelope", ErrUsage)
	}
	if !validEnvelopeRecordLengths(uint64(len(e.Nonce)), uint64(len(e.Ciphertext))) {
		return nil, fmt.Errorf("%w: invalid envelope", ErrUsage)
	}
	message, err := e.Message.Marshal()
	if err != nil {
		return nil, err
	}
	// The length is counted in 64 bits: where an int has 32 bits, a
	// ciphertext that an int holds can make an encoding that it does not.
	length := uint64(2+4+len(message)+envelopeNonceSize+4) + uint64(len(e.Ciphertext))
	if !envelopeEncodingFits(uint64(len(message)), uint64(len(e.Nonce)), uint64(len(e.Ciphertext)), math.MaxInt) {
		return nil, fmt.Errorf("%w: envelope encoding is %d bytes, longer than an int holds", ErrUsage, length)
	}
	buf := make([]byte, 0, int(length))
	buf = append(buf, wireVersion, kindEnvelope)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(message)))
	buf = append(buf, message...)
	buf = append(buf, e.Nonce...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(e.Ciphertext)))
	buf = append(buf, e.Ciphertext...)
	return buf, nil
}

// UnmarshalEnvelope decodes one canonical v1 envelope and rejects trailing
// bytes. It checks the framing and decodes the handshake message; it
// authenticates nothing. The returned Envelope does not alias data.
//
// A handshake message that is not an envelope's is refused with an error
// matching ErrInvalidMessage: one whose application info lacks the reserved
// prefix, has nothing behind it, or has the prefix twice. What AppInfo
// returns for a decoded Envelope is therefore always a value OpenEnvelope
// takes as ExpectedAppInfo.
func UnmarshalEnvelope(data []byte) (*Envelope, error) {
	r := &wireReader{buf: data}
	if err := checkHeader(r, kindEnvelope); err != nil {
		return nil, err
	}
	block := func(what string) ([]byte, error) {
		length, err := r.bytes(4)
		if err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(length)
		if uint64(n) > uint64(len(r.buf)) {
			return nil, fmt.Errorf("%w: truncated %s", ErrWire, what)
		}
		return r.bytes(int(n))
	}
	messageWire, err := block("initial message")
	if err != nil {
		return nil, err
	}
	message, err := UnmarshalInitialMessage(messageWire)
	if err != nil {
		return nil, err
	}
	if !isEnvelopeAppInfo(message.AppInfo) {
		return nil, fmt.Errorf("%w: not an envelope's handshake", ErrInvalidMessage)
	}
	nonce, err := r.bytes(envelopeNonceSize)
	if err != nil {
		return nil, err
	}
	ciphertext, err := block("ciphertext")
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < envelopeTagSize {
		return nil, fmt.Errorf("%w: envelope ciphertext shorter than its tag", ErrWire)
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return &Envelope{
		Message:    message,
		Nonce:      append([]byte(nil), nonce...),
		Ciphertext: append([]byte(nil), ciphertext...),
	}, nil
}

// Digest returns SHA-384 over the canonical wire encoding of e, the bytes
// Marshal returns; for an envelope UnmarshalEnvelope accepted it equals
// SHA-384 of the bytes it was decoded from. It covers the handshake and the
// record, so it identifies these exact bytes; another valid signature over
// the same content gives another digest, which the spent one-time prekey
// refuses. A recipient that remembers
// the digests of envelopes it opened, for a bounded time, can drop a
// duplicate without a store lookup, composite verification or decryption;
// forgetting one is safe, because the spent one-time prekey still refuses it.
// Digest encodes and hashes every byte, so its time and temporary memory are
// linear in the envelope's size.
//
// The digest is public and unauthenticated. Digest returns the errors of
// Marshal.
func (e *Envelope) Digest() (EnvelopeDigest, error) {
	wire, err := e.Marshal()
	if err != nil {
		return EnvelopeDigest{}, err
	}
	return sha512.Sum384(wire), nil
}
