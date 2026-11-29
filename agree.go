// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"edo.dev/ake/internal/hkdf32"
)

// InitialMessage is the authenticated 4DH handshake message. AppInfo is public
// application/channel metadata carried on the wire. Both party ids, AppInfo,
// both identity keys, the selected signed and one-time prekeys, the ephemeral
// key and the ML-KEM ciphertext are covered by InitiatorSignature. In the
// handshake of an Envelope that signature covers the sealed record as well,
// under a label of its own, and verifies only there.
//
// InitiatorID, ResponderID and AppInfo are text: each is valid UTF-8, and a
// message in which one is not is refused by Marshal, by
// UnmarshalInitialMessage and by Accept. A composite literal of an
// InitialMessage must name its fields.
type InitialMessage struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	InitiatorID        string
	ResponderID        string
	AppInfo            string
	IdentityKey        PublicIdentity
	EphemeralKey       X25519PublicKey
	OneTimePreKeyID    OneTimePreKeyID
	SignedPreKeyID     SignedPreKeyID
	MLKEMCiphertext    MLKEMCiphertext
	InitiatorSignature []byte
}

// OneTimePreKeyStore is the receiver's rollback-sensitive persistence
// boundary. Lookup returns public material without consuming it, allowing ake
// to reject forged messages without burning keys. TakeAndTombstone atomically
// removes the matching private key and durably records its non-expiring
// tombstone before returning ownership of the pair. expectedDigest is a CAS
// guard against replacing the record between the two calls. A store should
// return a nil pair with every error. Accept defensively takes ownership of
// and zeroes a non-nil pair returned together with an error. Lookup and
// TakeAndTombstone must wrap ErrOneTimePreKeyUnavailable only when the named
// record is definitely absent or tombstoned. Other errors are backend
// failures; Accept reports ErrStore without exposing their text or sentinels,
// except for context.Canceled and context.DeadlineExceeded. A digest mismatch
// is a backend consistency failure and must return a backend-private error that
// does not wrap ErrKeyMismatch or another ake sentinel. A
// TakeAndTombstone error can be ambiguous: if the tombstone committed before
// the result was lost, retrying Accept finds it and returns ErrAuthentication.
// A consumed pair, returned or tombstoned without being returned, must leave
// no readable copy in any backup, replica, log or snapshot of the store, and
// across every replica of one store a pair goes to at most one caller: the
// forward secrecy of a first message depends on both (SPEC.md section 16).
//
// Lookup runs before the sender is authenticated. As far as the store can
// make it so, it must cost the same whether or not the record exists, and it
// must do no work that depends on what the record holds: it returns the
// record as it is kept and does not verify it against the identity
// (OneTimePreKey.Verify), parse its keys or rebuild a private key. For a
// message it refuses, Accept takes the same steps whether the named prekey
// is stored or absent: it builds the transcript around the stored record, or
// around a placeholder of the same size, and verifies the sender's signature
// over it once. A Lookup that verified what it read would take two signature
// verifications and an ML-KEM parse longer for a stored prekey than for an
// absent one, and tell an unauthenticated sender which prekeys are stored.
// The steps are not guaranteed to take equal time: component signature
// verification can depend on the public bytes it verifies, and the stored
// record's public keys and the placeholder's differ. Rate-limit this
// unauthenticated operation even when the store follows this contract.
//
// A store detects damage to what it keeps by its own integrity protection
// at rest, for example a checksum it verifies when it loads its state, or a
// verification of every record when it is restored, and not for each
// message. Where a store returns a damaged record as it is, an honest
// initiator's message that names it fails with ErrAuthentication when the
// damage is to the record's X25519 or ML-KEM public key, which the
// initiator's signature covers, and with an error matching ErrStore when it
// is to the record's own signature alone, which Accept verifies after the
// initiator's.
//
// Accept calls Lookup once and then, only for a message whose initiator
// signature verified, TakeAndTombstone once. It makes both calls on the
// caller's goroutine, with the caller's context and with no lock of this
// package held, so a method may block for as long as that context allows and
// may use the Identity, the signed prekey and any other value of this
// package.
//
// The context is the caller's limit on how long the call may take. A method
// that waits, for a lock, a disk or a network peer, is expected to stop
// waiting when the context is done and to return an error that wraps
// ctx.Err(), having changed nothing where it can still choose. Accept does
// not rely on that: it checks the context itself before each of the two
// calls and makes neither with a context that was done when the call began. A
// TakeAndTombstone that has committed returns the pair even when the
// context ended meanwhile; one that returns the context's error after
// committing is the ambiguous case above.
//
// What Accept returns for each answer of the store:
//
//   - Lookup returns an error that wraps ErrOneTimePreKeyUnavailable, or a
//     record of another signed-prekey epoch than the message names:
//     ErrAuthentication. The sender is not authenticated at that point, and
//     the answer does not tell it whether the key exists;
//   - TakeAndTombstone returns an error that wraps
//     ErrOneTimePreKeyUnavailable: ErrOneTimePreKeyUnavailable itself,
//     without the store's text. The message was authenticated and lost the
//     take, to another Accept of the same message or to the retirement of
//     the key's epoch;
//   - either method returns any other error: an error matching ErrStore,
//     which also matches context.Canceled or context.DeadlineExceeded when
//     the store's error did, and nothing else of it;
//   - Lookup returns a record with another id than the one asked for; or,
//     for a message whose initiator signature verified, Lookup returned a
//     record that the responder's identity did not sign, or TakeAndTombstone
//     returns no pair, a pair that is not the record's, or a pair whose
//     private keys were scrubbed: an error matching ErrStore.
//
// This interface will not gain methods. A capability added to the package
// later is a separate optional interface that a store may also implement and
// that Accept looks for with a type assertion, as prekey.Backend describes
// for its own additions, so an implementation of these two methods keeps
// compiling and keeps its behaviour.
type OneTimePreKeyStore interface {
	Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error)
	TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, expectedDigest OneTimePreKeyDigest) (*OneTimePreKeyPair, error)
}

// InitiateOptions supplies the initiator's local party identifier and the
// public application/channel binding carried in and authenticated by the
// initial message. Both fields must be non-empty, at most 255 bytes and
// valid UTF-8.
type InitiateOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	InitiatorID string
	AppInfo     string
}

// AcceptOptions supplies the receiver's external trust decision and the
// application-specific KDF label. A valid initiator signature proves control
// of a key; ExpectedInitiatorID, ExpectedIdentity, and ExpectedAppInfo pin the
// handshake to the peer and channel the application intended to authenticate.
// ExpectedInitiatorID and ExpectedAppInfo must be non-empty, at most 255
// bytes and valid UTF-8.
type AcceptOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	ExpectedInitiatorID string
	ExpectedIdentity    PublicIdentity
	ExpectedAppInfo     string
}

var kdfSalt [sha512.Size384]byte

func deriveKey(dhs [][]byte, kemSS []byte, contextLabel, appInfo string, th []byte) ([]byte, error) {
	if len(dhs) != 4 {
		return nil, fmt.Errorf("%w: v1 derivation needs exactly 4 DH values, got %d", ErrUsage, len(dhs))
	}
	for i, d := range dhs {
		if len(d) != 32 {
			return nil, fmt.Errorf("%w: DH value %d is %d bytes, want 32", ErrUsage, i, len(d))
		}
	}
	if len(kemSS) != kemSharedSize || len(th) != sha512.Size384 {
		return nil, fmt.Errorf("%w: invalid KEM secret or transcript hash size", ErrUsage)
	}
	if contextLabel == "" || len(contextLabel) > MaxContextLen || appInfo == "" || len(appInfo) > MaxAppInfoLen ||
		!isText(contextLabel) || !isText(appInfo) {
		return nil, fmt.Errorf("%w: valid context and appInfo required", ErrUsage)
	}
	// The input keying material is the five shared secrets and nothing
	// else, and the info, which names the protocol, the suite and the
	// handshake, is the derivation's other input: the "FIPS 140-3" section
	// of the package documentation says what construction that makes.
	var ikm [hkdf32.MaxIKM]byte
	offset := 0
	for _, d := range dhs {
		offset += copy(ikm[offset:], d)
	}
	offset += copy(ikm[offset:], kemSS)
	defer clear(ikm[:])
	info, err := BuildAAD([]byte(kdfInfoLabel), []byte(Suite), []byte(contextLabel), []byte(appInfo), th)
	if err != nil {
		return nil, err
	}
	key := make([]byte, sha512.Size384)
	hkdf32.Key48(ikm[:offset], &kdfSalt, info, (*[sha512.Size384]byte)(key))
	return key, nil
}

func handshakeCommitment(contextLabel, appInfo, initiatorID, responderID string,
	ikA, ikB PublicIdentity, spkID SignedPreKeyID, spk [32]byte, otk OneTimePreKey,
	ephemeral [32]byte, kemCT [MLKEMCiphertextSize]byte,
) ([]byte, error) {
	if initiatorID == "" || responderID == "" || len(initiatorID) > MaxPartyIDLen || len(responderID) > MaxPartyIDLen ||
		!isText(initiatorID) || !isText(responderID) {
		return nil, fmt.Errorf("%w: valid initiator and responder ids required", ErrUsage)
	}
	if !spkID.valid() || !otk.ID.valid() || otk.SignedPreKeyID != spkID {
		return nil, fmt.Errorf("%w: invalid prekey identifiers", ErrUsage)
	}
	return BuildAAD(
		[]byte(handshakeLabel), []byte(Suite), []byte(contextLabel), []byte(appInfo),
		[]byte(initiatorID), []byte(responderID), ikA[:], ikB[:],
		[]byte(spkID.value), spk[:], []byte(otk.ID.value), otk.X25519[:], otk.MLKEM[:], ephemeral[:], kemCT[:],
	)
}

func transcriptHash(commitment []byte) []byte {
	t := buildAAD([]byte(transcriptLabel), commitment)
	h := sha512.Sum384(t)
	return h[:]
}

// makeSessionBinding identifies the authenticated logical channel without
// including handshake-unique prekey or ephemeral material. Both endpoints
// therefore compute the same value, and a later handshake for the same
// parties and application computes it again. Record rekeying uses the value
// to reject an otherwise valid Session for a different peer or protocol use.
func makeSessionBinding(contextLabel, appInfo, initiatorID, responderID string, ikA, ikB PublicIdentity) (SessionBinding, error) {
	fields := [...][]byte{
		[]byte(sessionBindingLabel), []byte(Suite),
		[]byte(contextLabel), []byte(appInfo),
		[]byte(initiatorID), []byte(responderID),
		ikA[:], ikB[:],
	}
	const maxSize = 4*len(fields) + len(sessionBindingLabel) + len(Suite) +
		MaxContextLen + MaxAppInfoLen + 2*MaxPartyIDLen + 2*len(PublicIdentity{})
	var framed [maxSize]byte
	n, err := checkedAADSize(fields[:], maxAADFieldLength, uint64(len(framed)))
	if err != nil {
		return SessionBinding{}, err
	}
	encoded := framed[:0]
	for _, field := range fields {
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(field)))
		encoded = append(encoded, field...)
	}
	if len(encoded) != n {
		panic("ake: session binding framing size mismatch")
	}
	return sha512.Sum384(encoded), nil
}

// Initiate creates the only v1 handshake: signed, hybrid 4DH. peer and otk
// must be immutable verified values; there is no 3DH fallback.
//
// Every error leaves otk unspent except ErrOneTimePreKeySpent, which reports
// that it already was. Initiate returns:
//
//   - an error matching ErrUsage for a nil id, peer or otk, a peer or otk
//     that Verify did not return, an InitiatorID or AppInfo that is empty,
//     too long or not valid UTF-8, and an AppInfo that begins with the
//     prefix reserved for envelopes;
//   - ErrZeroed for an Identity that was scrubbed or that no constructor
//     returned;
//   - an error matching ErrKeyMismatch when otk was verified against another
//     bundle than peer;
//   - ErrOneTimePreKeySpent when otk already started a handshake, here or in
//     a concurrent call: one verified one-time prekey starts one handshake.
//
// The ephemeral key and the randomness of the encapsulation come from the
// generator of Go's cryptographic module, which does not fail. With
// GODEBUG=cryptocustomrand=1, crypto/ecdh draws the ephemeral key from
// crypto/rand.Reader instead, and Initiate wraps any reader error that
// crypto/ecdh reports, so that errors.Is finds it. crypto/ecdh uses
// io.ReadFull, which accepts a full final read accompanied by a non-EOF
// error. Repeated all-zero draws return an error matching ErrInvalidKey. Apart from that generation error,
// the key errors of the agreement itself, ErrInvalidKey and ErrSmallOrderKey,
// are not expected here, because Verify has already checked the keys Initiate
// uses.
func Initiate(id *Identity, peer *VerifiedBundle, otk *VerifiedOneTimePreKey, opts InitiateOptions) (*Session, *InitialMessage, error) {
	if strings.HasPrefix(opts.AppInfo, envelopeAppInfoPrefix) {
		return nil, nil, fmt.Errorf("%w: application info prefix is reserved for envelopes", ErrUsage)
	}
	return initiateWithPrimitives(id, peer, otk, opts, newX25519KeyPair, kemEncapsulate)
}

func initiateWithPrimitives(
	id *Identity,
	peer *VerifiedBundle,
	otk *VerifiedOneTimePreKey,
	opts InitiateOptions,
	newEphemeral func() ([32]byte, []byte, error),
	encapsulate func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error),
) (*Session, *InitialMessage, error) {
	return initiateHandshake(id, peer, otk, opts, newEphemeral, encapsulate, nil)
}

// initiateHandshake is initiateExchange with the package's X25519.
func initiateHandshake(
	id *Identity,
	peer *VerifiedBundle,
	otk *VerifiedOneTimePreKey,
	opts InitiateOptions,
	newEphemeral func() ([32]byte, []byte, error),
	encapsulate func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error),
	sealed *envelopeRecord,
) (*Session, *InitialMessage, error) {
	return initiateExchange(id, peer, otk, opts, newEphemeral, encapsulate, sealed, dh,
		func(state *identityState, message []byte) ([]byte, error) {
			return signComposite(state, message, false)
		})
}

// initiateExchange is the initiator's side of the handshake. With a nil
// sealed it is the handshake of a Session: the signature covers the
// commitment, and the transcript hash covers that authenticated content but
// not the randomized signature witness. With a sealed record it is the handshake of an Envelope: the
// transcript hash covers the commitment alone, the record is sealed under
// the key derived from it, and the signature, made last, covers the
// commitment and that sealed record together.
//
// exchange is the X25519 function. It is handed every private scalar of the
// agreement and returns every shared value, all of which are scrubbed before
// initiateExchange returns.
func initiateExchange(
	id *Identity,
	peer *VerifiedBundle,
	otk *VerifiedOneTimePreKey,
	opts InitiateOptions,
	newEphemeral func() ([32]byte, []byte, error),
	encapsulate func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error),
	sealed *envelopeRecord,
	exchange func(scalar, point []byte) ([]byte, error),
	sign func(state *identityState, message []byte) ([]byte, error),
) (*Session, *InitialMessage, error) {
	if id == nil {
		return nil, nil, fmt.Errorf("%w: identity required", ErrUsage)
	}
	var ikAPub PublicIdentity
	if err := id.copyPublic(&ikAPub); err != nil {
		return nil, nil, err
	}
	// A verified value that Verify did not return holds nothing to agree on.
	// It is the caller's mistake, like a nil one, and is reported before the
	// comparisons below can mistake it for a mismatch or a spent prekey.
	if peer == nil || otk == nil || peer.partyID == "" || otk.use == nil {
		return nil, nil, fmt.Errorf("%w: verified bundle and verified one-time prekey required", ErrUsage)
	}
	if opts.InitiatorID == "" || len(opts.InitiatorID) > MaxPartyIDLen || !isText(opts.InitiatorID) {
		return nil, nil, fmt.Errorf("%w: valid initiator id required", ErrUsage)
	}
	if opts.AppInfo == "" || len(opts.AppInfo) > MaxAppInfoLen || !isText(opts.AppInfo) {
		return nil, nil, fmt.Errorf("%w: valid info label required", ErrUsage)
	}
	if !otk.matches(peer) {
		return nil, nil, fmt.Errorf("%w: one-time prekey belongs to another verified bundle", ErrKeyMismatch)
	}
	// This load is only a fast rejection for an already-spent capability.
	// claim remains the authoritative decision after derivation, because two
	// concurrent callers can both observe false here.
	if otk.alreadySpent() {
		return nil, nil, ErrOneTimePreKeySpent
	}
	ephPub, ephPriv, err := newEphemeral()
	if ephPriv != nil {
		defer zero(ephPriv)
	}
	if err != nil {
		return nil, nil, err
	}
	kemSS, kemCT, err := encapsulate(otk.record.MLKEM[:])
	if kemSS != nil {
		defer zero(kemSS)
	}
	if err != nil {
		return nil, nil, err
	}

	identityState, err := id.lockPrivate()
	if err != nil {
		return nil, nil, err
	}
	defer identityState.mu.RUnlock()
	// The identity's X25519 scalar, computed when the Identity was made, is
	// copied into memory that is cleared on every path out.
	ikAPriv := new([32]byte)
	defer clear(ikAPriv[:])
	*ikAPriv = *identityState.x25519
	_, _, ikB := identityPublicParts(peer.identityKey)

	dhs := make([][]byte, 0, 4)
	defer func() {
		for _, d := range dhs {
			zero(d)
		}
	}()
	for i, operation := range []func() ([]byte, error){
		func() ([]byte, error) { return exchange(ikAPriv[:], peer.signedPreKey[:]) },
		func() ([]byte, error) { return exchange(ephPriv, ikB[:]) },
		func() ([]byte, error) { return exchange(ephPriv, peer.signedPreKey[:]) },
		func() ([]byte, error) { return exchange(ephPriv, otk.record.X25519[:]) },
	} {
		value, err := operation()
		if value != nil {
			dhs = append(dhs, value)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%w: DH%d", err, i+1)
		}
	}

	hc, err := handshakeCommitment(peer.params.Context, opts.AppInfo, opts.InitiatorID, peer.partyID,
		ikAPub, peer.identityKey, peer.id, peer.signedPreKey, otk.record, ephPub, kemCT)
	if err != nil {
		return nil, nil, err
	}
	var initSig, th []byte
	if sealed == nil {
		initSig, err = sign(identityState, hc)
		if err != nil {
			return nil, nil, err
		}
		th = transcriptHash(hc)
	} else {
		th = envelopeTranscriptHash(hc)
	}
	key, err := deriveKey(dhs, kemSS, peer.params.Context, opts.AppInfo, th)
	if err != nil {
		return nil, nil, err
	}
	binding, err := makeSessionBinding(peer.params.Context, opts.AppInfo, opts.InitiatorID, peer.partyID, ikAPub, peer.identityKey)
	if err != nil {
		zero(key)
		return nil, nil, err
	}
	sess, err := newSession(key, RoleInitiator, th, binding)
	if err != nil {
		zero(key)
		return nil, nil, err
	}
	// This call owns the derived session until it hands it to its caller.
	// An envelope still has to seal and sign while the keys are live.
	handedOff := false
	defer func() {
		if !handedOff {
			sess.Zero()
		}
	}()
	if sealed != nil {
		// An envelope's record is sealed under the derived key first, and
		// the signature is made over the commitment and that record.
		sealed.nonce, sealed.ciphertext, err = sealed.seal(sess, sealed.plaintext, sealed.aad)
		if err != nil {
			return nil, nil, err
		}
		signed, err := envelopeSignatureInput(hc, sealed)
		if err != nil {
			return nil, nil, err
		}
		initSig, err = sign(identityState, signed)
		if err != nil {
			return nil, nil, err
		}
	}
	msg := &InitialMessage{
		InitiatorID:        opts.InitiatorID,
		ResponderID:        peer.partyID,
		AppInfo:            opts.AppInfo,
		IdentityKey:        ikAPub,
		EphemeralKey:       ephPub,
		OneTimePreKeyID:    otk.record.ID,
		SignedPreKeyID:     peer.id,
		MLKEMCiphertext:    kemCT,
		InitiatorSignature: initSig,
	}
	if !otk.claim() {
		return nil, nil, ErrOneTimePreKeySpent
	}
	sess.state.local, sess.state.peer = ikAPub, peer.identityKey
	handedOff = true
	return sess, msg, nil
}

// Accept verifies every public input and the initiator signature before it
// asks the store to durably consume the selected one-time prekey. The returned
// PendingSession still requires first-record key confirmation through Open.
//
// spk must be the signed prekey that msg.SignedPreKeyID names, which is not
// always the newest one: after a rotation, messages built from the previous
// bundle are still in flight and name the previous key. Select by that id.
// A responder that manages rotation with the prekey package calls
// Manager.WithSignedPreKey(msg.SignedPreKeyID, ...) and calls Accept inside
// the callback. Accept cannot tell a signed prekey chosen wrongly by its
// caller from a forged message: both return ErrAuthentication.
//
// The caller's mistakes, the first two items below, are looked for before
// anything the message holds: what the message holds does not change the
// error that a call making one of them returns, and the store is not
// called. Accept returns:
//
//   - an error matching ErrUsage for a nil ctx, id, spk, store or msg, a signed
//     prekey that no constructor returned, a signed prekey that another
//     identity than id signed, an ExpectedAppInfo or
//     ExpectedInitiatorID that is empty, too long or not valid UTF-8, an
//     ExpectedAppInfo that begins with the prefix reserved for envelopes,
//     and an ExpectedIdentity that is not a usable identity key;
//   - ErrZeroed for an Identity or signed prekey that was scrubbed, and for
//     an Identity that no constructor returned;
//   - an error matching ErrInvalidMessage for a message whose application
//     info is empty, longer than MaxAppInfoLen or not valid UTF-8, whose
//     initiator or responder id is not valid UTF-8, or whose prekey
//     identifiers are not well formed;
//   - an error matching ErrKeyMismatch when the message's application info,
//     initiator id, initiator identity or responder id is not the expected
//     one. A message built in memory whose initiator or responder id is
//     empty or longer than MaxPartyIDLen is among these: no expected value
//     is either, so it is refused as naming another party and not as a
//     malformed message. This is decided before the signature is checked;
//   - ErrAuthentication for everything else a sender can cause: a signature
//     that does not verify, a one-time prekey that is unknown, already
//     consumed or of another signed-prekey epoch, and a signed-prekey id
//     that is not spk's;
//   - ErrSmallOrderKey, or an error matching ErrInvalidKey, for a signed
//     message whose ephemeral key is a small-order point or is not
//     canonically encoded;
//   - an error matching ErrInvalidSignature when the retained signed prekey
//     does not verify under id, which would mean local state is
//     inconsistent. Through this package's API it does not happen: a signed
//     prekey that another identity signed is the ErrUsage above, and one
//     that id signed keeps its signature;
//   - an error matching ErrStore when the store fails, returns a record or
//     key pair that is not the one asked for, or returns a key pair whose
//     private keys were scrubbed. Where the store reported a
//     context error, the result matches that as well;
//   - ErrOneTimePreKeyUnavailable when the message authenticated and another
//     Accept of the same message took the one-time prekey first, or the
//     key's epoch was retired before this call took it;
//   - ctx.Err() as it is, context.Canceled or context.DeadlineExceeded,
//     when ctx is done before the store is asked for the record or before
//     it is asked to consume it. The store is not called with such a
//     context, nothing is consumed, and the same message is accepted by a
//     later call with a live context. This error does not match ErrStore.
//
// Nothing is consumed by a call that fails before the store's
// TakeAndTombstone. An error from TakeAndTombstone itself, reported as
// ErrStore, leaves it unknown whether the one-time prekey was consumed: a
// retry then returns ErrAuthentication if it was. Such an error matches
// context.Canceled or context.DeadlineExceeded as well when the store
// reported the end of the context, so a caller that handles the two apart
// tests for ErrStore before it tests for a context error: only a context
// error that does not match ErrStore says that nothing was consumed.
func Accept(ctx context.Context, id *Identity, spk *SignedPreKeyPair, store OneTimePreKeyStore, msg *InitialMessage, opts AcceptOptions) (*PendingSession, error) {
	if strings.HasPrefix(opts.ExpectedAppInfo, envelopeAppInfoPrefix) {
		return nil, fmt.Errorf("%w: application info prefix is reserved for envelopes", ErrUsage)
	}
	return acceptWithPrimitive(ctx, id, spk, store, msg, opts, (*kemPrivate).decapsulate)
}

func acceptWithPrimitive(
	ctx context.Context,
	id *Identity,
	spk *SignedPreKeyPair,
	store OneTimePreKeyStore,
	msg *InitialMessage,
	opts AcceptOptions,
	decapsulate func(*kemPrivate, []byte) ([]byte, error),
) (*PendingSession, error) {
	return acceptHandshake(ctx, id, spk, store, msg, opts, decapsulate, nil)
}

// acceptHandshake is acceptExchange with the package's X25519.
func acceptHandshake(
	ctx context.Context,
	id *Identity,
	spk *SignedPreKeyPair,
	store OneTimePreKeyStore,
	msg *InitialMessage,
	opts AcceptOptions,
	decapsulate func(*kemPrivate, []byte) ([]byte, error),
	sealed *envelopeRecord,
) (*PendingSession, error) {
	return acceptExchange(ctx, id, spk, store, msg, opts, decapsulate, sealed, dh)
}

// acceptExchange is acceptVerified with the package's signature verifier.
func acceptExchange(
	ctx context.Context,
	id *Identity,
	spk *SignedPreKeyPair,
	store OneTimePreKeyStore,
	msg *InitialMessage,
	opts AcceptOptions,
	decapsulate func(*kemPrivate, []byte) ([]byte, error),
	sealed *envelopeRecord,
	exchange func(scalar, point []byte) ([]byte, error),
) (*PendingSession, error) {
	return acceptVerified(ctx, id, spk, store, msg, opts, decapsulate, sealed, exchange, verifyCompositeSignature)
}

// acceptVerified is the responder's side of the handshake. With a nil
// sealed it accepts the handshake of a Session. With a sealed record it
// accepts the handshake of an Envelope, whose signature covers the
// commitment and the sealed record together: a nonce, associated data or
// ciphertext other than what the initiator signed is refused where a forged
// signature is, before the store is asked to consume anything.
//
// exchange is the X25519 function. It is handed every private scalar of the
// agreement and returns every shared value; the shared values and the
// copies of the scalars made here are scrubbed before acceptVerified
// returns.
//
// verify checks the initiator's signature, and is called for nothing else:
// once for a message whose one-time prekey the store returned, and once,
// with its result discarded, for a message whose one-time prekey is absent
// or of another signed-prekey epoch.
func acceptVerified(
	ctx context.Context,
	id *Identity,
	spk *SignedPreKeyPair,
	store OneTimePreKeyStore,
	msg *InitialMessage,
	opts AcceptOptions,
	decapsulate func(*kemPrivate, []byte) ([]byte, error),
	sealed *envelopeRecord,
	exchange func(scalar, point []byte) ([]byte, error),
	verify func(public PublicIdentity, message, signature []byte) bool,
) (*PendingSession, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: identity required", ErrUsage)
	}
	var responderIdentity PublicIdentity
	if err := id.copyPublic(&responderIdentity); err != nil {
		return nil, err
	}
	// The context goes to the store unchanged, and a store is entitled to
	// use it without checking: a nil one is refused here.
	if ctx == nil || spk == nil || spk.state == nil || store == nil || msg == nil {
		return nil, fmt.Errorf("%w: context, signed prekey, store and initial message required", ErrUsage)
	}
	// Store methods are application callbacks. Pin every field of the
	// message before any of them is read, so that the values the checks below
	// compare are the values this call derives and records, and a reentrant
	// store cannot change them after the signature over the original value
	// has verified. The other fields copy with the struct; the signature, the
	// only slice in InitialMessage, is copied once its length is checked.
	message := *msg
	msg = &message
	// A scrubbed signed prekey is the caller's state, not the message's, and
	// is reported with the caller's other mistakes, before anything the
	// message holds is looked at and without a store call. The private
	// scalar is copied here, so a concurrent Zero after this point cannot
	// invalidate an Accept already in progress. It is copied through a
	// pointer into memory cleared on every path out, so a refusal leaves no
	// copy of it on the stack.
	spkPrivate := new([32]byte)
	defer clear(spkPrivate[:])
	if err := spk.copyPrivate(spkPrivate); err != nil {
		return nil, err
	}
	// A signed prekey of another identity is the caller's mistake, as it is
	// for NewBundle and NewOneTimePreKeys, and is refused with the others,
	// before anything the message holds is looked at and without a store
	// call.
	if subtle.ConstantTimeCompare(spk.signer[:], responderIdentity[:]) != 1 {
		return nil, fmt.Errorf("%w: signed prekey was signed by another identity", ErrUsage)
	}
	spkID := spk.ID()
	if opts.ExpectedAppInfo == "" || len(opts.ExpectedAppInfo) > MaxAppInfoLen || !isText(opts.ExpectedAppInfo) {
		return nil, fmt.Errorf("%w: valid expected application info required", ErrUsage)
	}
	if opts.ExpectedInitiatorID == "" || len(opts.ExpectedInitiatorID) > MaxPartyIDLen || !isText(opts.ExpectedInitiatorID) {
		return nil, fmt.Errorf("%w: valid expected initiator id required", ErrUsage)
	}
	// The expected identity is the caller's own trust decision, not peer
	// input: an unusable one is misuse, not a defect of the message, and is
	// reported before anything the message holds is looked at.
	if err := validatePublicIdentity(opts.ExpectedIdentity); err != nil {
		return nil, fmt.Errorf("%w: expected initiator identity is not a valid identity key", ErrUsage)
	}
	_, _, ikA := identityPublicParts(opts.ExpectedIdentity)
	if msg.AppInfo == "" || len(msg.AppInfo) > MaxAppInfoLen || !isText(msg.AppInfo) {
		return nil, fmt.Errorf("%w: invalid application info", ErrInvalidMessage)
	}
	// A message built in memory can hold a party identifier no decoder
	// returns. The expected values are text, so the comparisons below would
	// refuse it too; it is reported as the malformed message it is.
	if !isText(msg.InitiatorID) || !isText(msg.ResponderID) {
		return nil, fmt.Errorf("%w: invalid party identifier", ErrInvalidMessage)
	}
	if msg.AppInfo != opts.ExpectedAppInfo {
		return nil, fmt.Errorf("%w: application info does not match expected channel", ErrKeyMismatch)
	}
	if msg.InitiatorID != opts.ExpectedInitiatorID {
		return nil, fmt.Errorf("%w: initiator identifier does not match expected peer", ErrKeyMismatch)
	}
	if subtle.ConstantTimeCompare(msg.IdentityKey[:], opts.ExpectedIdentity[:]) != 1 {
		return nil, fmt.Errorf("%w: initiator identity does not match expected identity", ErrKeyMismatch)
	}
	if msg.ResponderID != spk.params.PartyID {
		return nil, fmt.Errorf("%w: responder identifier does not match local party", ErrKeyMismatch)
	}
	if !msg.SignedPreKeyID.valid() || !msg.OneTimePreKeyID.valid() {
		return nil, fmt.Errorf("%w: non-canonical prekey identifier", ErrInvalidMessage)
	}
	if len(msg.InitiatorSignature) != SignatureSize {
		return nil, ErrAuthentication
	}
	// A nonce or a ciphertext that no envelope has is refused like a
	// signature of the wrong size.
	if sealed != nil {
		if !envelopeEncodingFits(initialMessageWireLength(msg), uint64(len(sealed.nonce)), uint64(len(sealed.ciphertext)), math.MaxInt) {
			return nil, ErrAuthentication
		}
		// These slices belong to the caller's Envelope. Snapshot them at the
		// same boundary as the signature: after caller mistakes and cheap
		// length checks have their documented precedence, but before the first
		// application store callback.
		sealed.nonce = append([]byte(nil), sealed.nonce...)
		sealed.ciphertext = append([]byte(nil), sealed.ciphertext...)
	}
	// The signature's backing array is still the caller's: copy it now that
	// its length is checked and before the first callback.
	message.InitiatorSignature = append([]byte(nil), message.InitiatorSignature...)

	commitment := func(otk OneTimePreKey) ([]byte, error) {
		return handshakeCommitment(spk.params.Context, msg.AppInfo, msg.InitiatorID, msg.ResponderID,
			msg.IdentityKey, responderIdentity, msg.SignedPreKeyID, spk.x25519Pub, otk, msg.EphemeralKey, msg.MLKEMCiphertext)
	}
	// signed returns what the initiator's signature covers: the commitment
	// for a Session, the commitment and the sealed record for an Envelope.
	signed := func(hc []byte) ([]byte, error) {
		if sealed == nil {
			return hc, nil
		}
		return envelopeSignatureInput(hc, sealed)
	}
	// rejectUnavailable gives an OTK that cannot be used the same transcript
	// shape, built around a placeholder record of identical size, and invokes
	// the same composite verifier over the sender's key and signature bytes.
	// Store access, transcript bytes and verifier execution time may still
	// differ, as section 16 of the specification states. The result is
	// discarded; this path never accepts.
	rejectUnavailable := func() error {
		placeholder := OneTimePreKey{ID: msg.OneTimePreKeyID, SignedPreKeyID: msg.SignedPreKeyID}
		if hc, err := commitment(placeholder); err == nil {
			if input, err := signed(hc); err == nil {
				_ = verify(msg.IdentityKey, input, msg.InitiatorSignature)
			}
		}
		return ErrAuthentication
	}

	// A store may ignore its context, so a context that is already done is
	// answered here, before each call that hands it to the store.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := store.Lookup(ctx, msg.OneTimePreKeyID)
	if err != nil {
		if errors.Is(err, ErrOneTimePreKeyUnavailable) {
			return nil, rejectUnavailable()
		}
		return nil, newStoreError(err)
	}
	if record.ID != msg.OneTimePreKeyID {
		return nil, newStoreError(nil)
	}
	if record.SignedPreKeyID != msg.SignedPreKeyID {
		return nil, rejectUnavailable()
	}
	hc, err := commitment(record)
	if err != nil {
		return nil, err
	}
	input, err := signed(hc)
	if err != nil {
		return nil, err
	}
	if !verify(msg.IdentityKey, input, msg.InitiatorSignature) {
		return nil, ErrAuthentication
	}
	if msg.SignedPreKeyID != spkID {
		return nil, ErrAuthentication
	}
	if err := rejectSmallOrderCanonical(msg.EphemeralKey[:]); err != nil {
		return nil, err
	}
	if err := verifySignedPreKey(responderIdentity, spk.x25519Pub, spk.signature, spk.params); err != nil {
		return nil, fmt.Errorf("%w: retained signed prekey failed re-verification", err)
	}
	if err := verifyOneTimePreKey(responderIdentity, spk.x25519Pub, spk.params, &record); err != nil {
		return nil, newStoreError(nil)
	}
	// The identity's X25519 scalar, computed when the Identity was made, is
	// copied as the signed prekey's is: nothing on this path hashes the key.
	ikBPriv := new([32]byte)
	defer clear(ikBPriv[:])
	if err := id.copyX25519(ikBPriv); err != nil {
		return nil, err
	}
	digest := oneTimePreKeyDigest(&record)
	// The last point at which giving up consumes nothing: a context that
	// ended while the message was being verified stops here.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pair, err := store.TakeAndTombstone(ctx, msg.OneTimePreKeyID, digest)
	if err != nil {
		if pair != nil {
			pair.Zero()
		}
		if errors.Is(err, ErrOneTimePreKeyUnavailable) {
			return nil, ErrOneTimePreKeyUnavailable
		}
		return nil, newStoreError(err)
	}
	// The store may have retired, cleared or reused the borrowed record's
	// backing storage while committing TakeAndTombstone. Compare the returned
	// pair with the stable digest captured before that callback, not by
	// re-reading record here.
	if pair == nil || !pair.matchesDigest(digest) {
		if pair != nil {
			pair.Zero()
		}
		return nil, newStoreError(nil)
	}
	defer pair.Zero()

	pair.state.mu.RLock()
	defer pair.state.mu.RUnlock()
	// A pair the store scrubbed before handing it over cannot complete the
	// handshake. That is the store's failure, not the caller's key: the
	// Identity and the signed prekey are intact.
	if pair.state.x25519Priv == nil || pair.state.kem == nil || pair.state.kem.dk == nil {
		return nil, newStoreError(nil)
	}

	kemSS, err := decapsulate(pair.state.kem, msg.MLKEMCiphertext[:])
	if kemSS != nil {
		defer zero(kemSS)
	}
	if err != nil {
		return nil, err
	}
	dhs := make([][]byte, 0, 4)
	defer func() {
		for _, d := range dhs {
			zero(d)
		}
	}()
	for i, operation := range []func() ([]byte, error){
		func() ([]byte, error) { return exchange(spkPrivate[:], ikA[:]) },
		func() ([]byte, error) { return exchange(ikBPriv[:], msg.EphemeralKey[:]) },
		func() ([]byte, error) { return exchange(spkPrivate[:], msg.EphemeralKey[:]) },
		func() ([]byte, error) { return exchange(pair.state.x25519Priv[:], msg.EphemeralKey[:]) },
	} {
		value, err := operation()
		if value != nil {
			dhs = append(dhs, value)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: DH%d", err, i+1)
		}
	}
	th := transcriptHash(hc)
	if sealed != nil {
		th = envelopeTranscriptHash(hc)
	}
	key, err := deriveKey(dhs, kemSS, spk.params.Context, msg.AppInfo, th)
	if err != nil {
		return nil, err
	}
	binding, err := makeSessionBinding(
		spk.params.Context, msg.AppInfo,
		msg.InitiatorID, msg.ResponderID,
		msg.IdentityKey, responderIdentity,
	)
	if err != nil {
		zero(key)
		return nil, err
	}
	sess, err := newSession(key, RoleResponder, th, binding)
	if err != nil {
		zero(key)
		return nil, err
	}
	sess.state.local, sess.state.peer = responderIdentity, msg.IdentityKey
	return &PendingSession{state: &pendingState{s: sess}}, nil
}

func isLowerHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// isOneTimePreKeyIDString accepts only the canonical form emitted by
// NewOneTimePreKeys: 128 random bits encoded as 32 lowercase hexadecimal
// characters. Besides making identifiers unambiguous on the wire, this keeps
// untrusted InitialMessage values out of path-like backend namespaces.
func isOneTimePreKeyIDString(s string) bool {
	return isLowerHex32(s)
}
