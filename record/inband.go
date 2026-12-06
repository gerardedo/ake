// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"edo.dev/ake"
	"edo.dev/ake/internal/hextext"
	"edo.dev/ake/internal/linkseam"
)

// The layout of an offer and of an answer. The core is Epoch(4) ||
// Attempt(4) || XPub(32) || EK or CT(1568), 1608 bytes. A signed body is the
// core followed by the composite signature of the sender's identity, 6299
// bytes, and a signed frame that body followed by its AdmitTag(32), 6331
// bytes: 6332 under a Driver, which adds the frame kind, and 6340 under a
// Link, which adds the channel tag as well. inbandSignedBodySize is the
// longest body inbandTag takes.
const (
	inbandXPubAt          = 8
	inbandKeyAt           = inbandXPubAt + 32
	inbandCoreSize        = inbandKeyAt + ake.MLKEMEncapsulationKeySize
	inbandSignedBodySize  = inbandCoreSize + ake.SignatureSize
	inbandSignedFrameSize = inbandSignedBodySize + 32
	inbandDriverFrameSize = 1 + inbandSignedFrameSize
	inbandLinkFrameSize   = ChannelTagSize + inbandDriverFrameSize
)

// InbandOfferSize is the length of a marshaled InbandOffer and
// InbandAnswerSize that of a marshaled InbandAnswer: 6331 bytes each, a
// core of 1608 bytes, the sender's signature of ake.SignatureSize bytes and
// a tag of 32.
const (
	InbandOfferSize  = inbandCoreSize + ake.SignatureSize + 32
	InbandAnswerSize = inbandKeyAt + ake.MLKEMCiphertextSize + ake.SignatureSize + 32
)

// The signature of an offer or an answer follows its core, and the
// admission tag, over the core and the signature, follows the signature.
const (
	inbandSignatureAt = inbandCoreSize
	inbandTagAt       = inbandSignedBodySize
)

// The two frames have one layout.
var _ = [1]struct{}{}[InbandOfferSize-InbandAnswerSize]
var _ = [1]struct{}{}[InbandOfferSize-inbandSignedFrameSize]

// InbandOffer is the channel initiator's first message of an in-band rekey:
// the epoch it proposes, its attempt number, a fresh X25519 public key and
// a fresh ML-KEM-1024 encapsulation key, signed by the initiator's identity
// and under a tag keyed by the current epoch's admission key. It is public,
// and is carried as Marshal gives it. Its text form, which String returns,
// MarshalText writes and UnmarshalText reads back and nothing else, is its
// bytes in order as lower-case hexadecimal: encoding/json writes it as that
// string, and encoding/gob writes its bytes.
type InbandOffer struct {
	frame [InbandOfferSize]byte
}

// Marshal returns the offer's InbandOfferSize bytes, a copy the caller owns.
func (o InbandOffer) Marshal() []byte {
	return append([]byte(nil), o.frame[:]...)
}

// UnmarshalInbandOffer decodes a value produced by Marshal. It returns
// ErrMalformed unless data is exactly InbandOfferSize bytes, and checks
// nothing else: AnswerInbandRekey checks the rest.
func UnmarshalInbandOffer(data []byte) (InbandOffer, error) {
	var o InbandOffer
	if len(data) != InbandOfferSize {
		return o, fmt.Errorf("%w: in-band offer is %d bytes, want %d", ErrMalformed, len(data), InbandOfferSize)
	}
	copy(o.frame[:], data)
	return o, nil
}

// String returns the offer's text form: its bytes in order as lower-case
// hexadecimal, 12662 characters, two for each byte.
func (o InbandOffer) String() string { return hextext.String(o.frame[:]) }

// MarshalText returns the offer as String gives it, so that encoding/json
// writes it as that string.
func (o InbandOffer) MarshalText() ([]byte, error) {
	return hextext.Append(make([]byte, 0, 2*InbandOfferSize), o.frame[:]), nil
}

// MarshalBinary returns what Marshal returns. It is what encoding/gob uses
// to write an offer, so that gob writes its bytes.
func (o InbandOffer) MarshalBinary() ([]byte, error) { return o.Marshal(), nil }

// UnmarshalBinary reads what MarshalBinary wrote, as UnmarshalInbandOffer
// does, with an error matching ErrMalformed for any other length, or
// ake.ErrUsage for a nil receiver, and leaves the offer as it was.
func (o *InbandOffer) UnmarshalBinary(data []byte) error {
	if o == nil {
		return fmt.Errorf("%w: nil InbandOffer", ake.ErrUsage)
	}
	read, err := UnmarshalInbandOffer(data)
	if err != nil {
		return err
	}
	*o = read
	return nil
}

// UnmarshalText reads what MarshalText wrote: exactly 12662 characters, each
// a digit or a letter from a to f in lower case. It returns an error
// matching ErrMalformed for anything else, and one matching ake.ErrUsage
// for a nil receiver, and leaves the offer as it was. Like
// UnmarshalInbandOffer, it checks nothing else.
func (o *InbandOffer) UnmarshalText(text []byte) error {
	if o == nil {
		return fmt.Errorf("%w: nil InbandOffer", ake.ErrUsage)
	}
	if !hextext.Decode(o.frame[:], text) {
		return fmt.Errorf("%w: unknown InbandOffer %s", ErrMalformed, refusedText(text))
	}
	return nil
}

// InbandAnswer is the channel responder's reply to an InbandOffer: the
// offer's epoch and attempt number, a fresh X25519 public key and an
// ML-KEM-1024 ciphertext for the offer's encapsulation key, signed by the
// responder's identity together with the offer it answers, and under a tag
// keyed by the current epoch's admission key. It is public, and is carried
// as Marshal gives it. Its text form is an InbandOffer's: its bytes in order
// as lower-case hexadecimal.
type InbandAnswer struct {
	frame [InbandAnswerSize]byte
}

// Marshal returns the answer's InbandAnswerSize bytes, a copy the caller
// owns.
func (a InbandAnswer) Marshal() []byte {
	return append([]byte(nil), a.frame[:]...)
}

// UnmarshalInbandAnswer decodes a value produced by Marshal. It returns
// ErrMalformed unless data is exactly InbandAnswerSize bytes, and checks
// nothing else: CompleteInbandRekey checks the rest.
func UnmarshalInbandAnswer(data []byte) (InbandAnswer, error) {
	var a InbandAnswer
	if len(data) != InbandAnswerSize {
		return a, fmt.Errorf("%w: in-band answer is %d bytes, want %d", ErrMalformed, len(data), InbandAnswerSize)
	}
	copy(a.frame[:], data)
	return a, nil
}

// String returns the answer's text form: its bytes in order as lower-case
// hexadecimal, 12662 characters, two for each byte.
func (a InbandAnswer) String() string { return hextext.String(a.frame[:]) }

// MarshalText returns the answer as String gives it, so that encoding/json
// writes it as that string.
func (a InbandAnswer) MarshalText() ([]byte, error) {
	return hextext.Append(make([]byte, 0, 2*InbandAnswerSize), a.frame[:]), nil
}

// MarshalBinary returns what Marshal returns. It is what encoding/gob uses
// to write an answer, so that gob writes its bytes.
func (a InbandAnswer) MarshalBinary() ([]byte, error) { return a.Marshal(), nil }

// UnmarshalBinary reads what MarshalBinary wrote, as UnmarshalInbandAnswer
// does, with an error matching ErrMalformed for any other length, or
// ake.ErrUsage for a nil receiver, and leaves the answer as it was.
func (a *InbandAnswer) UnmarshalBinary(data []byte) error {
	if a == nil {
		return fmt.Errorf("%w: nil InbandAnswer", ake.ErrUsage)
	}
	read, err := UnmarshalInbandAnswer(data)
	if err != nil {
		return err
	}
	*a = read
	return nil
}

// UnmarshalText reads what MarshalText wrote, as InbandOffer.UnmarshalText
// reads an offer, and refuses everything else in the same way, with an
// error matching ErrMalformed, or ake.ErrUsage for a nil receiver.
func (a *InbandAnswer) UnmarshalText(text []byte) error {
	if a == nil {
		return fmt.Errorf("%w: nil InbandAnswer", ake.ErrUsage)
	}
	if !hextext.Decode(a.frame[:], text) {
		return fmt.Errorf("%w: unknown InbandAnswer %s", ErrMalformed, refusedText(text))
	}
	return nil
}

// outstandingOffer is the channel initiator's outstanding in-band offer:
// the frame it sent and the ephemeral secrets the answer is completed with,
// its X25519 scalar and its ML-KEM-1024 key. OfferInbandRekey installs one
// with no secrets and no frame, the reservation of its attempt; it draws
// the keys without the Channel's locks and moves them into the reservation,
// holding the locks, before the signer runs, so that a withdrawal from then
// on erases them at once; it signs without the locks and completes the
// reservation once it holds them again. signed is set from then on, and
// only then does CompleteInbandRekey take an answer to it. The frame does
// not change once signed is set.
type outstandingOffer struct {
	scalar []byte
	kem    linkseam.KEMKey
	frame  [InbandOfferSize]byte
	signed bool
}

// release clears the scalar and zeroes the KEM key. The standard library
// keeps copies of both that it does not clear (doc.go, "The package erases
// the keys it holds").
func (o *outstandingOffer) release() {
	clear(o.scalar)
	o.scalar = nil
	if o.kem != nil {
		o.kem.Zero()
		o.kem = nil
	}
}

// inbandCandidate is the channel responder's in-band candidate: the next
// epoch its answer derived, held as a rekeyCandidate is, with the attempt
// number the offer bound into its epoch root and the two frames, so that a
// repeated offer gets the same answer.
type inbandCandidate struct {
	rekeyCandidate
	attempt uint32
	offer   [InbandOfferSize]byte
	answer  [InbandAnswerSize]byte
}

func (r *inbandCandidate) destroy() {
	r.rekeyCandidate.destroy()
	r.attempt = 0
}

// releaseOffer withdraws the initiator's outstanding offer, if it has one,
// and releases its secrets. The caller holds rekeyMu.
func (c *Channel) releaseOffer() {
	if c.offer != nil {
		c.offer.release()
		c.offer = nil
	}
}

// destroyInband erases the responder's in-band candidate, if it holds one.
// The caller holds rekeyMu.
func (c *Channel) destroyInband() {
	if c.inband != nil {
		c.inband.destroy()
		c.inband = nil
	}
}

// inbandSigning is what an in-band rekey needs of the two identities: this
// endpoint's signer, and the identity key of the peer as the Session the
// Channel was made from authenticated it.
type inbandSigning struct {
	signer ake.InbandSigner
	peer   ake.PublicIdentity
}

// newInbandSigning returns the in-band signing of a Channel whose Session
// authenticated the identity keys local and peer, or an error wrapping
// ake.ErrUsage for a signer whose identity is not local.
func newInbandSigning(signer ake.InbandSigner, local, peer []byte) (*inbandSigning, error) {
	s := &inbandSigning{signer: signer}
	public := signer.Public()
	if len(peer) != len(s.peer) || !bytes.Equal(public[:], local) {
		return nil, fmt.Errorf("%w: the in-band signer is not the identity the Session authenticated for this endpoint", ake.ErrUsage)
	}
	copy(s.peer[:], peer)
	return s, nil
}

// errNoSigner refuses an in-band step of a Channel without a signer.
var errNoSigner = fmt.Errorf("%w: the Channel has no in-band signer (ChannelOptions.Signer)", ake.ErrUsage)

// ErrInbandSignature is what AnswerInbandRekey and CompleteInbandRekey
// return for an offer or an answer that passed its admission tag and whose
// signature is not that of the peer's identity over it. It matches
// ErrAuthentication, which is also what a failed admission tag returns, and
// a failed tag does not match it: the tag is checked first, and what gets
// past it is a message made with the current epoch's admission key, or a
// repeat of a genuine one. An error of the endpoint's own signer does not
// match it either, whatever that error wraps. An application that calls the
// two methods itself, without a Driver, bounds the verifications it makes
// by this error. It applies the limit before each in-band call and makes
// those calls on a Channel one at a time, so that each result is counted
// before the next call is admitted; it keeps the times of the calls that
// failed with this error; and while as many of them as its limit lie within
// the last resend interval, a window that slides, it makes no in-band call,
// a repeat of an answered offer included. AnswerInbandRekey says how such
// an application also bounds the answers it makes. Nothing changed, and the
// value is dropped.
var ErrInbandSignature = fmt.Errorf("%w: the in-band signature is not the peer's", ErrAuthentication)

// inbandView is what an in-band step copies from the Channel, holding its
// locks, for the work it does without them: the current epoch, the binding
// and the channel instance identifier, which Zero clears.
type inbandView struct {
	epoch    uint32
	binding  ake.SessionBinding
	instance [32]byte
}

// view returns the Channel's inbandView. The caller holds sendMu and recvMu.
func (c *Channel) view() inbandView {
	return inbandView{epoch: c.sendEpoch, binding: c.binding, instance: c.instanceID}
}

// placeSignature writes into frame, after its core, the signature a signer
// returned for what, "offer" or "answer", or returns err, the signer's error
// as signingError made it, or an error wrapping ake.ErrUsage for a signature
// that is not ake.SignatureSize bytes, which a signer that keeps its contract
// never returns. It calls no method of err, whoever calls it: a Link has it
// called under its lock, for an answer under its Driver's as well, and a
// Driver used by itself and the Channel's own in-band methods call it
// holding none of the package's locks.
func placeSignature(frame *[InbandOfferSize]byte, what string, signature []byte, err error) error {
	if err != nil {
		return err
	}
	if len(signature) != ake.SignatureSize {
		return fmt.Errorf("%w: the in-band signer returned %d bytes for the %s, want %d", ake.ErrUsage, len(signature), what, ake.SignatureSize)
	}
	copy(frame[inbandSignatureAt:inbandTagAt], signature)
	return nil
}

// signingError returns the error of a step whose signer returned err for
// what, "offer" or "answer", and nil for a nil err. It is called right after
// the signer, without any lock, and reads the signer's error there, once:
// the text of the error it returns does not change after that. The error an
// in-band step returns for a signer that failed is this one, and the package
// calls no method of the signer's error, and none that reaches it (Error,
// errors.Is, errors.As, Unwrap), while it holds a lock: a signer's error
// whose methods call the Channel, the Driver or the Link that had it sign
// holds nothing up. The error still matches what the signer's matches, for
// the caller (errors.Is, errors.As), except ErrInbandSignature and
// ErrInbandEncapsulated, which it never matches by itself, and it matches
// errInbandSigner.
func signingError(what string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("ake/record: in-band %s: signing: %w", what, signerError{err: err, text: err.Error()})
}

// errInbandSigner is matched by every error an in-band signer returned, as
// signingError passes it on: a signer's error that wraps ErrExhausted, for
// example, is not the Channel's exhaustion.
var errInbandSigner = errors.New("ake/record: the in-band signer failed")

// signerError is an error an in-band signer returned. Its text is the
// signer's as it was when the signer returned. It matches errInbandSigner
// and whatever the signer's error matches (Is, As), with two exceptions: it
// never matches ErrInbandSignature, which reports the peer's signature, nor
// ErrInbandEncapsulated, which the Channel alone decides, also where the
// signer's error wraps one of those values. It has no Unwrap, through which
// errors.Is would reach the signer's chain past those exceptions.
type signerError struct {
	err  error
	text string
}

func (e signerError) Error() string { return e.text }

func (e signerError) Is(target error) bool {
	switch target {
	case errInbandSigner:
		return true
	case ErrInbandSignature, ErrInbandEncapsulated:
		return false
	}
	return errors.Is(e.err, target)
}

func (e signerError) As(target any) bool { return errors.As(e.err, target) }

// inbandTagMatches reports whether the tag at the end of frame is the
// admission tag of its body, its core and signature, under the current
// epoch's admission key and label. The caller holds rekeyMu.
func (c *Channel) inbandTagMatches(label string, frame *[InbandOfferSize]byte) bool {
	tag := inbandTag(&c.admitKey, label, frame[:inbandTagAt])
	return subtle.ConstantTimeCompare(tag[:], frame[inbandTagAt:]) == 1
}

// setInbandTag writes the admission tag of frame's body under the current
// epoch's admission key and label at its end. The caller holds rekeyMu.
func (c *Channel) setInbandTag(label string, frame *[InbandOfferSize]byte) {
	tag := inbandTag(&c.admitKey, label, frame[:inbandTagAt])
	copy(frame[inbandTagAt:], tag[:])
}

// inbandEpochAttempt returns the Epoch and Attempt fields of a frame.
func inbandEpochAttempt(frame *[InbandOfferSize]byte) (epoch, attempt uint32) {
	return binary.BigEndian.Uint32(frame[0:4]), binary.BigEndian.Uint32(frame[4:8])
}

// OfferInbandRekey is the channel initiator's first step of an in-band
// rekey: a rekey whose input comes from a fresh X25519 and ML-KEM-1024
// exchange carried in two messages, instead of from a handshake, so that it
// needs no bundle and spends no one-time prekey. It takes the next attempt
// number, as StageRekey does, draws an X25519 key pair and an ML-KEM-1024
// key pair, has ChannelOptions.Signer sign the offer for the next epoch,
// and returns it tagged with the current epoch's admission key. The
// initiator sends it to the responder, which answers with
// AnswerInbandRekey, and resends the same bytes at intervals until an
// answer completes it or it withdraws the attempt with AbortRekey. From
// CompleteInbandRekey on, the procedure is StageRekey's.
//
// The signer runs without the Channel's locks, so Seal and Open go on while
// it signs, and ctx is passed to it: a signer returns ctx.Err() once ctx is
// done. The call has two steps that other calls can tell apart. It first
// reserves the attempt: it takes the attempt number and makes the attempt
// the Channel's outstanding offer, with no keys yet. From that moment
// another call sees the reservation: a second OfferInbandRekey is refused
// with ErrRekeyState, as for an outstanding offer, and AbortRekey, a
// StageRekey that succeeds or Zero withdraws it. The keys are then drawn
// without the locks and stored in the reservation before the signer runs,
// so that a withdrawal from then on erases them at once. The second step
// installs the signed offer in the reservation, if it still stands, and
// only from then on does CompleteInbandRekey take an answer to it. An attempt
// withdrawn before that ends the call with ErrRekeyState, or ErrClosed after
// Zero. A key that could not be drawn ends it with the draw's error, a signer
// that fails with an error made from the signer's, and a signature that is not
// ake.SignatureSize bytes with an error wrapping ake.ErrUsage, and each of the
// three comes first where the attempt was withdrawn as well. Every failure
// after the reservation uses up the attempt number, as AbortRekey does: a key
// that could not be drawn, the signer's error, a signature of the wrong length
// and a withdrawal alike. It leaves nothing else: the keys drawn are released
// and the reservation is withdrawn.
//
// The initiator has one offer at a time, and none while a transition is
// staged or while its two directions are not on one epoch: ErrRekeyState
// then. A new Channel, at epoch 0, can offer at once, before any record
// has passed. After an activation the initiator's receiving direction is
// on the new epoch only once it has authenticated a record of that epoch
// from its peer, so the next offer waits for that record, as the next
// StageRekey does. When the epoch counter or the attempt numbers are used
// up the call returns ErrExhausted before it draws anything, and the
// Channel pair must be rebuilt. The call returns ErrExhausted, ErrClosed
// and ErrRekeyState as they are, unwrapped. An error of the signer comes
// back inside an error of the call. That error matches (errors.Is) whatever
// the signer's error matches, except ErrInbandSignature and
// ErrInbandEncapsulated, and so may match ErrExhausted, ErrClosed,
// ErrRekeyState or ake.ErrUsage; it never equals any of them. Test for the
// Channel's own three with ==, as in err == ErrExhausted. A call on a
// responder Channel, on a Channel without a signer or with a nil ctx
// returns an error wrapping ake.ErrUsage, and one with a ctx that is
// already done returns ctx.Err(). Each of these errors, which come before
// the attempt is reserved, leaves the Channel as it was. The call reads
// ctx.Err() once, before it takes the Channel's locks, and calls no method
// of ctx while it holds one: a ctx whose methods call the Channel holds
// nothing up. What it read then is what the check above goes by.
func (c *Channel) OfferInbandRekey(ctx context.Context) (InbandOffer, error) {
	if c == nil {
		return InbandOffer{}, errNilChannel
	}
	if c.channelState == nil {
		return InbandOffer{}, ErrClosed
	}
	s, err := c.prepareOffer(ctx, false)
	if err != nil {
		return InbandOffer{}, err
	}
	// A signer that panics leaves no reservation; finishOffer withdraws it
	// by itself where it does not install the offer.
	signed := false
	defer func() {
		if !signed {
			c.dropReservation(s.held)
		}
	}()
	// Without the locks.
	signature, err := s.sign(ctx)
	signed = true
	return c.finishOffer(s, signature, err)
}

// offerSigning is an offer between the two steps the Channel makes of it
// around its signer: its attempt is reserved, its keys are drawn and in the
// reservation, and its core is built (prepareOffer); once the signer has
// signed the core, finishOffer installs it. It holds the signer, the
// Channel's view and the frame, so that the signer's call (sign) touches
// nothing of the Channel; the secrets are in the reservation held, which a
// withdrawal erases.
type offerSigning struct {
	signer ake.InbandSigner
	held   *outstandingOffer
	view   inbandView
	frame  [InbandOfferSize]byte
}

// prepareOffer is OfferInbandRekey up to its signer: it reserves the
// attempt (reserveOffer) and draws the keys without the locks and moves them
// into the reservation (drawOfferKeys). Every error, and a panic of the
// draw, leaves no reservation. owned says ctx is a Driver's own
// (contextState).
func (c *Channel) prepareOffer(ctx context.Context, owned bool) (*offerSigning, error) {
	// The frame holds the core the reservation made; the step alone holds it
	// until it installs the offer.
	s := &offerSigning{}
	held, view, err := c.reserveOffer(ctx, owned, &s.frame)
	if err != nil {
		return nil, err
	}
	s.signer, s.held, s.view = c.signing.signer, held, view
	drawn := false
	defer func() {
		if !drawn {
			c.dropReservation(held)
		}
	}()
	if err := c.drawOfferKeys(held, view, &s.frame); err != nil {
		return nil, err
	}
	drawn = true
	return s, nil
}

// sign has the signer sign the offer's core, and returns what it returned.
// It takes no lock and reads nothing but s, which no other call changes. The
// signer gets the core only, with no room beyond it.
func (s *offerSigning) sign(ctx context.Context) ([]byte, error) {
	signature, err := s.signer.SignInbandOffer(ctx, s.view.binding, s.view.instance[:], s.frame[:inbandCoreSize:inbandCoreSize])
	return signature, signingError("offer", err)
}

// finishOffer is OfferInbandRekey after its signer, which returned
// signature and err: it places the signature and installs the offer where
// the reservation still stands (installOffer). On every error it withdraws
// the reservation, if it is still the Channel's, and releases its keys.
func (c *Channel) finishOffer(s *offerSigning, signature []byte, err error) (InbandOffer, error) {
	installed := false
	defer func() {
		if !installed {
			c.dropReservation(s.held)
		}
	}()
	if err := placeSignature(&s.frame, "offer", signature, err); err != nil {
		return InbandOffer{}, err
	}
	if err := c.installOffer(s.held, s.view, &s.frame); err != nil {
		return InbandOffer{}, err
	}
	installed = true
	return InbandOffer{frame: s.frame}, nil
}

// drawOfferKeys draws the offer's X25519 key pair and ML-KEM-1024 key
// without the Channel's locks, writes the public keys into frame's core,
// and then, holding the locks, moves the secrets into the reservation held
// if it is still the Channel's outstanding offer: from then on a withdrawal
// erases them at once. Otherwise, or on any error, it releases them and
// returns ErrClosed after Zero or ErrRekeyState after a withdrawal.
func (c *Channel) drawOfferKeys(held *outstandingOffer, view inbandView, frame *[InbandOfferSize]byte) error {
	var drawn outstandingOffer
	defer drawn.release()
	xpub, scalar, err := linkseam.X25519Generate()
	drawn.scalar = scalar
	if err != nil {
		return err
	}
	if drawn.kem, err = linkseam.KEMGenerate(); err != nil {
		drawn.kem = nil
		return err
	}
	ek, err := drawn.kem.Public()
	if err != nil {
		return err
	}
	copy(frame[inbandXPubAt:inbandKeyAt], xpub[:])
	copy(frame[inbandKeyAt:inbandCoreSize], ek[:])
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	defer c.sendMu.Unlock()
	defer c.recvMu.Unlock()
	defer c.rekeyMu.Unlock()
	if !c.sendLive || !c.recvLive || !c.rekeyLive {
		return ErrClosed
	}
	if c.offer != held || c.sendEpoch != view.epoch {
		return ErrRekeyState
	}
	held.scalar, held.kem = drawn.scalar, drawn.kem
	drawn.scalar, drawn.kem = nil, nil
	return nil
}

// reserveOffer makes OfferInbandRekey's checks holding the Channel's locks
// and, when they pass, takes the next attempt number and installs an
// outstanding offer that holds no secret yet and is not signed: the
// reservation. It writes the head of the offer's core into frame and
// returns the reservation and the Channel's view. owned says ctx is a
// Driver's own (contextState).
func (c *Channel) reserveOffer(ctx context.Context, owned bool, frame *[InbandOfferSize]byte) (*outstandingOffer, inbandView, error) {
	given := contextBeforeLocks(ctx, owned)
	if inbandBeforeReservation != nil {
		inbandBeforeReservation()
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return nil, inbandView{}, ErrClosed
	}
	if c.role != ake.RoleInitiator {
		return nil, inbandView{}, fmt.Errorf("%w: OfferInbandRekey is for the channel initiator", ake.ErrUsage)
	}
	if err := c.inbandUsable(ctx, owned, given); err != nil {
		return nil, inbandView{}, err
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return nil, inbandView{}, ErrClosed
	}
	if c.sendEpoch != c.recv.epoch || c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive || c.offer != nil {
		return nil, inbandView{}, ErrRekeyState
	}
	if c.sendEpoch == maxEpoch || c.attempt == math.MaxUint32 {
		return nil, inbandView{}, ErrExhausted
	}
	held := &outstandingOffer{}
	c.attempt++
	binary.BigEndian.PutUint32(frame[0:4], c.sendEpoch+1)
	binary.BigEndian.PutUint32(frame[4:8], c.attempt)
	c.offer = held
	return held, c.view(), nil
}

// contextState is what an in-band step read of its context: whether there
// is one, and its error then.
//
// A step reads a caller's context once, before it takes the Channel's
// locks, and calls no method of it while it holds one, so a context whose
// Err calls the Channel holds nothing up. A Driver's own context, which the
// step is told it has (owned), is read under sendMu and recvMu instead,
// where the check is made (inbandUsable). A Driver that ends a step at its
// deadline, or as its channel is retired, ends its context first and then,
// under those locks, withdraws what the step reserved. Retirement withdraws
// at once. A Tick at the deadline withdraws at once as well, except for an
// answer on the responder where a handshake candidate's deadline is later:
// that is withdrawn when the candidate timer runs out at that later
// deadline. Read under them, the context is either seen ended, and the step
// reserves nothing, or the reservation is made before that withdrawal,
// which then removes it, so no reservation is left without a timer that
// withdraws it. Read before them, a Tick could end the step and withdraw
// between the read and the reservation, and leave a reservation that
// nothing withdraws. A successful StartRekey that supersedes a pending
// offer takes the other order: it releases the offer as it stages the
// handshake's transition, and ends the old step's context afterwards. There
// the staged transition keeps the old step from reserving after that
// release: reserveOffer refuses while one is staged, and the old step's
// context has ended before that transition is withdrawn. Where an answer
// has already staged its transition, StartRekey withdraws that transition
// and ends the step's context first, and only then stages its own. No
// caller code runs under the locks for it: a Driver makes each such context
// itself, with context.WithCancel and context.WithTimeout over
// context.Background, so its Err is the standard library's, which takes
// only the context's own lock and calls nothing else, and cancelling it
// takes no lock of the Channel.
type contextState struct {
	missing bool
	err     error
}

// inbandBeforeReservation, when it is set, runs in a step that may reserve
// an in-band offer or answer (reserveOffer, and checkOffer when it
// reserves), after a caller's context is read and just before the step
// takes the Channel's locks. The package's tests set it to end a Driver's
// step at that moment; nothing else sets it.
var inbandBeforeReservation func()

// readContext returns the state of ctx.
func readContext(ctx context.Context) contextState {
	if ctx == nil {
		return contextState{missing: true}
	}
	return contextState{err: ctx.Err()}
}

// contextBeforeLocks reads ctx, a caller's, before the step takes the
// Channel's locks, and reads nothing where ctx is a Driver's own (owned),
// which inbandUsable reads under them (contextState). The caller holds none
// of the Channel's locks.
func contextBeforeLocks(ctx context.Context, owned bool) contextState {
	if owned {
		return contextState{}
	}
	return readContext(ctx)
}

// inbandUsable refuses an in-band step of a Channel without a signer, or
// whose context is nil or done: a caller's as the step read it before the
// locks (given), a Driver's own (owned) as it is read here. The refusal
// keeps its place among the step's checks, after the Channel's life and role
// and before its rekey state. The caller holds sendMu and recvMu.
func (c *Channel) inbandUsable(ctx context.Context, owned bool, given contextState) error {
	if c.signing == nil {
		return errNoSigner
	}
	if owned {
		given = readContext(ctx)
	}
	if given.missing {
		return fmt.Errorf("%w: nil context", ake.ErrUsage)
	}
	return given.err
}

// installOffer completes the reservation held with the signed frame, after
// checking that the reservation is still the Channel's outstanding offer on
// the epoch view saw: ErrClosed after Zero, ErrRekeyState after any
// withdrawal, which has released the reservation's secrets already.
func (c *Channel) installOffer(held *outstandingOffer, view inbandView, frame *[InbandOfferSize]byte) error {
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return ErrClosed
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return ErrClosed
	}
	if c.offer != held || c.sendEpoch != view.epoch {
		return ErrRekeyState
	}
	c.setInbandTag(inbandOfferLabel, frame)
	held.frame = *frame
	held.signed = true
	return nil
}

// dropReservation withdraws held if it is still the Channel's outstanding
// offer. The attempt number stays taken.
func (c *Channel) dropReservation(held *outstandingOffer) {
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	if c.offer == held {
		c.releaseOffer()
	}
	c.rekeyMu.Unlock()
	c.recvMu.Unlock()
	c.sendMu.Unlock()
}

// AnswerInbandRekey is the channel responder's step of an in-band rekey. It
// checks offer, verifies the initiator's signature on it, encapsulates to
// its ML-KEM-1024 key, draws an X25519 key pair, derives the rekey input of
// the exchange, and from it and the current rekey secret the next epoch
// exactly as AddRekeyCandidate does from a handshake's, has
// ChannelOptions.Signer sign the answer, and keeps the result as its
// in-band candidate. It returns the answer to send back the way the offer
// came. From then on the procedure is AddRekeyCandidate's:
// AcceptRekeyConfirmation commits to the candidate a confirmation names,
// and AbortRekey and DiscardRekeyCandidates destroy it with the others.
//
// The checks come in this order, and each before the work that follows it:
// the responder's state (ErrRekeyState, ErrExhausted); the offer's
// admission tag under the current epoch's admission key
// (ErrAuthentication); its epoch, and its attempt number against a
// commitment (ErrRekeyConfirmation); an exact repeat of the offer the
// in-band candidate answered, which gets the same answer, byte for byte,
// without new work, so that a lost answer is recovered by the initiator's
// resend; its attempt number against the in-band candidate
// (ErrRekeyConfirmation); the signature of the initiator's identity, as the
// Session the Channel was made from authenticated it (ErrInbandSignature,
// which matches ErrAuthentication and which a failed tag does not match);
// then the offer's X25519 public key (an error wrapping
// ake.ErrSmallOrderKey or ake.ErrInvalidKey) and its encapsulation key
// (ake.ErrInvalidKey). Only an offer that passes all of them costs an
// encapsulation and the X25519 operations. The signer is called where the
// next epoch was then derived into the reservation: a failure of an X25519
// operation after the encapsulation, or a reservation that ended before
// that derivation, ends the call before any signature is asked for. Once
// the epoch is derived the signer is called, also where the reservation
// ends meanwhile, and its answer is then not kept; a signer whose context
// has ended returns none. ErrRekeyConfirmation means the offer can never
// apply: it names an epoch other than the next one, or an attempt number
// not higher than that of the in-band candidate the responder holds or of
// the transition it is committed to. The responder holds one in-band
// candidate beside its handshake candidates: an offer with a higher attempt
// number replaces it.
//
// The responder makes one answer at a time. Once the checks before the
// signature pass, the call reserves the offer: until it returns, another
// offer that passes those checks, and the same one again, gets
// ErrRekeyState without any further work, and is offered again later: the
// reserved offer may still fail its signature. An offer that fails one of
// those checks gets that check's error meanwhile, and an exact repeat of
// the offer the in-band candidate answered gets its answer. The signature
// is verified, and the answer signed, without the Channel's locks, so Seal
// and Open go on meanwhile; the next epoch is derived into the reservation,
// and the exchange's shared secrets erased, before the signer runs. ctx is
// passed to the signer: a signer returns ctx.Err() once ctx is done, and
// the call returns that error, or an error wrapping ake.ErrUsage for a
// signature that is not ake.SignatureSize bytes. AbortRekey,
// DiscardRekeyCandidates, Zero, and a commitment to an attempt not lower
// than the reserved one destroy the reservation, at once. The call then
// keeps no candidate and returns the error of whichever of its steps
// notices first: ErrRekeyState, or ErrClosed after Zero, where it checks
// the reservation again, before it derives the next epoch and before it
// keeps the candidate, or the error of a step that fails before that
// check, the signature's, a public value's or the signer's. At those two
// checks it also returns ErrRekeyState or ErrRekeyConfirmation if what it
// checked first has changed meanwhile.
//
// ErrRekeyState means the responder's receiving direction has entered a
// transition it has not activated, as for AddRekeyCandidate; ErrExhausted
// that the epoch counter is used up. A call on an initiator Channel, on a
// Channel without a signer or with a nil ctx returns an error wrapping
// ake.ErrUsage, and one with a ctx that is already done returns ctx.Err().
// The call reads ctx.Err() once, before it takes the Channel's locks, as
// OfferInbandRekey does, so a ctx whose methods call the Channel holds
// nothing up. Every error leaves the Channel as it was; none is a reason
// to abort, and the offer is dropped.
//
// A Channel used without a Driver has its caller keep two limits, each
// applied before a call, with the in-band calls of a Channel made one at a
// time and counted over the last resend interval, a window that slides.
// For failed verifications it counts the calls that return
// ErrInbandSignature (see that error) and makes no in-band call while as
// many as its limit lie within the window. For answers it makes no call of
// this method while one charged with an encapsulation lies within the
// window. It charges a call that returns an answer that is not, byte for
// byte, the last answer this Channel returned (a repeat gets the same
// bytes, and an answer made anew holds a new encapsulation), and one that
// returns an error matching ErrInbandEncapsulated, which every error after
// the encapsulation matches and none before it. It also charges every
// abnormal exit from this method, whatever raised it and whatever recover
// returns: a panic of the signer, or of a method of the error it returned,
// comes after the encapsulation, and nothing tells it from an exit before
// it, such as a panic of ctx as the call reads it. A party without the
// admission key draws the tag's refusal, which counts for neither limit.
// One that repeats genuine offers draws a refusal that matches neither
// error or the answer already made, except that each genuine offer of the
// epoch with an attempt number above the candidate held draws an answer
// made anew, as every one above the commitment does after an abort or a
// discard, and the same one does after a local failure ended its answer, a
// signer that failed or a key that could not be drawn: each fills one
// window, which delays the answer to the newest offer by as many windows as
// there are such offers beside it, and by one more for each such failure,
// each one on the same offer counted. What a local failure itself removes
// is the answer's reservation and nothing else: the candidate held before
// stays, unless something else ended it meanwhile, a commitment to its
// attempt number or a higher one, either direction entering the next epoch,
// or Zero. Where an abort, a discard, or a commitment to the answer's
// attempt number or a higher one ends an answer, it ends that candidate
// with it. SPEC.md section 11, "What the caller bounds", is the rule and
// names the residuals.
func (c *Channel) AnswerInbandRekey(ctx context.Context, offer InbandOffer) (InbandAnswer, error) {
	if c == nil {
		return InbandAnswer{}, errNilChannel
	}
	if c.channelState == nil {
		return InbandAnswer{}, ErrClosed
	}
	cached, s, err := c.prepareAnswer(ctx, false, &offer)
	if err != nil {
		return InbandAnswer{}, err
	}
	if cached != nil {
		return *cached, nil
	}
	// A signer that panics leaves no reservation; finishAnswer destroys it
	// by itself where it does not keep the candidate.
	signed := false
	defer func() {
		if !signed {
			c.dropAnswering(s.res)
		}
	}()
	// Without the locks.
	signature, err := s.sign(ctx)
	signed = true
	return c.finishAnswer(s, signature, err)
}

// answerSigning is an answer between the two steps the Channel makes of it
// around its signer: the offer is reserved and verified, the exchange is
// made, the next epoch is derived into the reservation and the answer's
// core is built (prepareAnswer); once the signer has signed, finishAnswer
// keeps the reservation as the in-band candidate. It holds the signer, the
// Channel's view and the two frames, so that the signer's call (sign)
// touches nothing of the Channel; the next epoch is in the reservation res,
// which whatever ends the reservation destroys.
type answerSigning struct {
	signer ake.InbandSigner
	res    *inbandCandidate
	view   inbandView
	offer  InbandOffer
	answer InbandAnswer
}

// prepareAnswer is AnswerInbandRekey up to its signer. It makes the checks
// before the signature and returns the cached answer for an exact repeat of
// the offer the in-band candidate answered. Otherwise it reserves the offer,
// verifies its signature and makes the exchange without the locks, but for
// stageAnswer, which derives the next epoch into the reservation. Every
// error, and a panic, ends the reservation. owned says ctx is a Driver's own
// (contextState).
func (c *Channel) prepareAnswer(ctx context.Context, owned bool, offer *InbandOffer) (*InbandAnswer, *answerSigning, error) {
	view, cached, res, err := c.checkOffer(ctx, owned, offer, true)
	if err != nil || cached != nil {
		return cached, nil, err
	}
	prepared := false
	defer func() {
		if !prepared {
			c.dropAnswering(res)
		}
	}()
	// The verifier gets the core and the signature only, with no room beyond
	// them.
	if !linkseam.VerifyInbandOffer(c.signing.peer[:], view.binding, view.instance, offer.frame[:inbandCoreSize:inbandCoreSize],
		offer.frame[inbandSignatureAt:inbandTagAt:inbandTagAt]) {
		return nil, nil, ErrInbandSignature
	}
	s := &answerSigning{signer: c.signing.signer, res: res, view: view, offer: *offer}
	if err := c.exchangeAnswer(res, view, &s.offer, &s.answer); err != nil {
		return nil, nil, err
	}
	prepared = true
	return nil, s, nil
}

// sign has the signer sign the answer's core together with the offer's, and
// returns what it returned. It takes no lock and reads nothing but s, which
// no other call changes. The signer gets the cores only, with no room beyond
// them.
func (s *answerSigning) sign(ctx context.Context) ([]byte, error) {
	signature, err := s.signer.SignInbandAnswer(ctx, s.view.binding, s.view.instance[:],
		s.offer.frame[:inbandCoreSize:inbandCoreSize], s.answer.frame[:inbandCoreSize:inbandCoreSize])
	return signature, signingError("answer", err)
}

// finishAnswer is AnswerInbandRekey after its signer, which returned
// signature and err: it places the signature and keeps the reservation as
// the in-band candidate where it still applies (installAnswer). On every
// error it destroys the reservation, if it is still the answer being made.
// Its errors come after the encapsulation, and say so.
func (c *Channel) finishAnswer(s *answerSigning, signature []byte, err error) (InbandAnswer, error) {
	installed := false
	defer func() {
		if !installed {
			c.dropAnswering(s.res)
		}
	}()
	if err := placeSignature(&s.answer.frame, "answer", signature, err); err != nil {
		return InbandAnswer{}, afterEncapsulation(err)
	}
	if err := c.installAnswer(s.res, s.view, &s.offer, &s.answer); err != nil {
		return InbandAnswer{}, afterEncapsulation(err)
	}
	installed = true
	return s.answer, nil
}

// errInbandAnswering refuses an offer while the responder is answering
// another, or the same, without its locks. It matches errInbandBusy, as the
// Driver reports such a frame, and ErrRekeyState.
var errInbandAnswering = fmt.Errorf("%w: an in-band answer is being made", errInbandBusy)

// exchangeAnswer is the responder's public-key work for the reserved offer:
// it checks the offer's X25519 public key, encapsulates to its ML-KEM-1024
// key, draws an X25519 key pair, writes the answer's core into answer and
// has stageAnswer derive the next epoch into the reservation res. The shared
// secrets and the scalar are cleared before it returns.
func (c *Channel) exchangeAnswer(res *inbandCandidate, view inbandView, offer *InbandOffer, answer *InbandAnswer) error {
	peerXPub := offer.frame[inbandXPubAt:inbandKeyAt]
	if err := linkseam.X25519CheckPublic(peerXPub); err != nil {
		return fmt.Errorf("ake/record: in-band offer: %w", err)
	}
	// Encapsulation parses the encapsulation key before it draws anything.
	ssK, ct, err := linkseam.KEMEncapsulate(offer.frame[inbandKeyAt:inbandCoreSize])
	defer clear(ssK)
	if err != nil {
		return fmt.Errorf("ake/record: in-band offer: %w", err)
	}
	// From here on the encapsulation is made, and every error says so.
	xpub, scalar, err := linkseam.X25519Generate()
	defer clear(scalar)
	if err != nil {
		return afterEncapsulation(err)
	}
	ssX, err := linkseam.X25519(scalar, peerXPub)
	defer clear(ssX)
	if err != nil {
		return afterEncapsulation(fmt.Errorf("ake/record: in-band offer: %w", err))
	}
	// The scalar has no further use.
	clear(scalar)
	copy(answer.frame[:inbandXPubAt], offer.frame[:inbandXPubAt])
	copy(answer.frame[inbandXPubAt:inbandKeyAt], xpub[:])
	copy(answer.frame[inbandKeyAt:inbandCoreSize], ct[:])
	return afterEncapsulation(c.stageAnswer(res, view, offer, answer, ssK, ssX))
}

// ErrInbandEncapsulated is matched by every error AnswerInbandRekey returns
// once it has encapsulated to the offer's key, and by no error it returns
// before: the call cost that work whatever refused it afterwards, the
// Channel's own X25519 step, the check of the reservation, the endpoint's
// signer or the installation. The match is the Channel's own and does not
// depend on what the error wraps: a signer's error that wraps this value
// does not match it where no encapsulation was made, as from
// OfferInbandRekey, and a signer's error from AnswerInbandRekey matches it
// whatever it wraps, since the signer runs after the encapsulation. It is
// never returned by itself. A Driver charges its limit on new answers by
// it, and an application that calls AnswerInbandRekey itself does the same
// (see that method).
var ErrInbandEncapsulated = errors.New("ake/record: the in-band answer's encapsulation was made")

// encapsulatedError is an error AnswerInbandRekey returned after it
// encapsulated. Its text and its chain are err's, and it also matches
// ErrInbandEncapsulated.
type encapsulatedError struct{ err error }

func (e encapsulatedError) Error() string        { return e.err.Error() }
func (e encapsulatedError) Unwrap() error        { return e.err }
func (e encapsulatedError) Is(target error) bool { return target == ErrInbandEncapsulated }

// afterEncapsulation marks err, if it is not nil, as an error that came
// after the encapsulation.
func afterEncapsulation(err error) error {
	if err == nil {
		return nil
	}
	return encapsulatedError{err}
}

// admitOffer makes AnswerInbandRekey's checks that come before the
// signature, holding the Channel's locks, and changes nothing. It returns
// the Channel's view, or the cached answer for an exact repeat of the offer
// the in-band candidate answered. Its one caller is a Driver, and ctx is the
// Driver's own (contextState).
func (c *Channel) admitOffer(ctx context.Context, offer *InbandOffer) (inbandView, *InbandAnswer, error) {
	view, cached, _, err := c.checkOffer(ctx, true, offer, false)
	return view, cached, err
}

// checkOffer is admitOffer and, when reserve is set and the checks pass
// with no cached answer, reserves offer: it installs an empty candidate for
// its attempt as the answer being made, and returns it. owned says ctx is a
// Driver's own (contextState).
func (c *Channel) checkOffer(ctx context.Context, owned bool, offer *InbandOffer, reserve bool) (inbandView, *InbandAnswer, *inbandCandidate, error) {
	given := contextBeforeLocks(ctx, owned)
	if reserve && inbandBeforeReservation != nil {
		inbandBeforeReservation()
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return inbandView{}, nil, nil, ErrClosed
	}
	if c.role != ake.RoleResponder {
		return inbandView{}, nil, nil, fmt.Errorf("%w: AnswerInbandRekey is for the channel responder", ake.ErrUsage)
	}
	if err := c.inbandUsable(ctx, owned, given); err != nil {
		return inbandView{}, nil, nil, err
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return inbandView{}, nil, nil, ErrClosed
	}
	if c.sendEpoch != c.recv.epoch {
		return inbandView{}, nil, nil, ErrRekeyState
	}
	if c.sendEpoch == maxEpoch {
		return inbandView{}, nil, nil, ErrExhausted
	}
	if !c.inbandTagMatches(inbandOfferLabel, &offer.frame) {
		return inbandView{}, nil, nil, ErrAuthentication
	}
	cached, err := c.offerEligible(&offer.frame, nil)
	if err != nil || cached != nil {
		return inbandView{}, cached, nil, err
	}
	var res *inbandCandidate
	if reserve {
		_, attempt := inbandEpochAttempt(&offer.frame)
		res = &inbandCandidate{attempt: attempt, offer: offer.frame}
		c.answering = res
	}
	return c.view(), nil, res, nil
}

// offerEligible checks the epoch and the attempt number of offer against the
// responder's state and changes nothing. It returns the cached answer for an
// exact repeat of the offer the in-band candidate answered, and
// ErrRekeyConfirmation for an offer that can never apply: one for another
// epoch than the next, with attempt number 0, or with an attempt number not
// higher than that of the transition the responder is committed to or of
// the in-band candidate it holds. While an answer other than own is being
// made, every other offer that passes those checks gets errInbandAnswering,
// to be offered again: the reserved offer, whatever its attempt number, may
// still fail its signature. The caller holds sendMu, recvMu and rekeyMu.
func (c *Channel) offerEligible(offer *[InbandOfferSize]byte, own *inbandCandidate) (*InbandAnswer, error) {
	epoch, attempt := inbandEpochAttempt(offer)
	if epoch != c.sendEpoch+1 || attempt == 0 || (c.peerConfirmationLive && attempt <= c.peerConfirmation.Attempt) {
		return nil, ErrRekeyConfirmation
	}
	if held := c.inband; held != nil {
		if attempt == held.attempt && *offer == held.offer {
			return &InbandAnswer{frame: held.answer}, nil
		}
		if attempt <= held.attempt {
			return nil, ErrRekeyConfirmation
		}
	}
	if res := c.answering; res != nil && res != own {
		return nil, errInbandAnswering
	}
	return nil, nil
}

// answerStillReserved checks, holding the Channel's locks, that res is still
// the answer being made on the epoch view saw and that its offer still
// applies: ErrClosed after Zero, ErrRekeyState after a withdrawal or a move
// of the epoch, and offerEligible's refusals.
func (c *Channel) answerStillReserved(res *inbandCandidate, view inbandView, offer *InbandOffer) error {
	if !c.sendLive || !c.recvLive || !c.rekeyLive {
		return ErrClosed
	}
	// The epoch decides the admission key and the rekey secret: unchanged,
	// they are those the offer was admitted under.
	if c.answering != res || c.sendEpoch != view.epoch || c.recv.epoch != view.epoch {
		return ErrRekeyState
	}
	cached, err := c.offerEligible(&offer.frame, res)
	if cached != nil {
		// The in-band candidate answered this offer: a second line, which
		// the reservation keeps any call from reaching.
		return ErrRekeyState
	}
	return err
}

// stageAnswer derives, holding the Channel's locks, the rekey input of the
// exchange from the shared secrets ssK and ssX, which are the caller's and
// which it clears, and the next epoch from it into the reservation res,
// after checking that res still applies. The answer has its core only.
func (c *Channel) stageAnswer(res *inbandCandidate, view inbandView, offer *InbandOffer, answer *InbandAnswer, ssK, ssX []byte) error {
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	defer c.sendMu.Unlock()
	defer c.recvMu.Unlock()
	defer c.rekeyMu.Unlock()
	defer clear(ssK)
	defer clear(ssX)
	if err := c.answerStillReserved(res, view, offer); err != nil {
		return err
	}
	epoch, attempt := inbandEpochAttempt(&offer.frame)
	// The rekey input is written through a pointer into this array, which is
	// cleared before the call returns, as StageRekey's is.
	var input [32]byte
	defer clear(input[:])
	if err := c.deriveInbandRekeyInput(epoch, attempt, &offer.frame, &answer.frame, ssK, ssX, &input); err != nil {
		return err
	}
	// The ephemeral secrets have no further use.
	clear(ssK)
	clear(ssX)
	_, err := c.stageFromInput(&input, epoch, attempt, &res.rekeyCandidate)
	return err
}

// installAnswer is AnswerInbandRekey's last step, holding the Channel's
// locks again: it checks that the reservation res still applies, tags the
// signed answer, and makes res, which holds the next epoch, the in-band
// candidate.
func (c *Channel) installAnswer(res *inbandCandidate, view inbandView, offer *InbandOffer, answer *InbandAnswer) error {
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	defer c.sendMu.Unlock()
	defer c.recvMu.Unlock()
	defer c.rekeyMu.Unlock()
	if err := c.answerStillReserved(res, view, offer); err != nil {
		return err
	}
	c.setInbandTag(inbandAnswerLabel, &answer.frame)
	res.answer = answer.frame
	c.destroyInband()
	c.inband = res
	c.answering = nil
	return nil
}

// dropAnswering destroys res and ends the reservation, if res is still the
// answer being made.
func (c *Channel) dropAnswering(res *inbandCandidate) {
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	if c.answering == res {
		res.destroy()
		c.answering = nil
	}
	c.rekeyMu.Unlock()
	c.recvMu.Unlock()
	c.sendMu.Unlock()
}

// CompleteInbandRekey is the channel initiator's step that completes its
// outstanding offer with the responder's answer. It checks answer,
// decapsulates its ciphertext, derives the rekey input of the exchange, and
// from it and the current rekey secret stages the next epoch exactly as
// StageRekey does from a handshake's, under the attempt number of the
// offer. It returns the confirmation, and the procedure goes on as after
// StageRekey: the initiator sends the confirmation, resending it until the
// reply verifies, and passes the reply to VerifyRekeyConfirmation. The
// offer's ephemeral secrets are released as soon as the decapsulation and
// the X25519 step have used them, before the rekey input is derived.
//
// The checks come in this order, and each before the work that follows it:
// the answer's admission tag under the current epoch's admission key
// (ErrAuthentication); its epoch and attempt number, which must be the
// outstanding offer's (ErrRekeyConfirmation: an answer to another offer);
// the signature of the responder's identity, as the Session the Channel was
// made from authenticated it, over the answer and the offer this Channel
// sent (ErrInbandSignature, which matches ErrAuthentication and which a
// failed tag does not match); then the answer's X25519 public key (an error
// wrapping ake.ErrSmallOrderKey or ake.ErrInvalidKey). Only then is the
// ciphertext decapsulated. A ciphertext has one length and no other check:
// one that is no encapsulation stages a transition no candidate of the
// responder matches, and the initiator aborts it on its timeout. The
// signature is verified without the Channel's locks, so Seal and Open go on
// meanwhile, and the call checks again that the offer is outstanding before
// it decapsulates. ErrRekeyState means no offer is outstanding, or the
// offer was withdrawn meanwhile. A call on a responder Channel or on a
// Channel without a signer returns an error wrapping ake.ErrUsage. Each of
// these refusals leaves the Channel and the offer as they were: drop the
// answer and keep waiting. Once the secrets are released the offer is
// withdrawn, as StageRekey consumes its Session, so a fault of the
// derivation after that point, which a valid answer does not cause, leaves
// no offer: start a new attempt.
func (c *Channel) CompleteInbandRekey(answer InbandAnswer) (RekeyConfirmation, error) {
	if c == nil {
		return RekeyConfirmation{}, errNilChannel
	}
	if c.channelState == nil {
		return RekeyConfirmation{}, ErrClosed
	}
	held, view, err := c.admitAnswer(&answer)
	if err != nil {
		return RekeyConfirmation{}, err
	}
	// Without the locks: the frame of an offer that is signed does not
	// change, and the answer is checked against the core this Channel sent.
	// The verifier gets the cores and the signature only, with no room
	// beyond them.
	if !linkseam.VerifyInbandAnswer(c.signing.peer[:], view.binding, view.instance, held.frame[:inbandCoreSize:inbandCoreSize],
		answer.frame[:inbandCoreSize:inbandCoreSize], answer.frame[inbandSignatureAt:inbandTagAt:inbandTagAt]) {
		return RekeyConfirmation{}, ErrInbandSignature
	}
	return c.completeOffer(held, view, &answer)
}

// admitAnswer makes CompleteInbandRekey's checks that come before the
// signature, holding the Channel's locks. It returns the outstanding offer
// and the Channel's view.
func (c *Channel) admitAnswer(answer *InbandAnswer) (*outstandingOffer, inbandView, error) {
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return nil, inbandView{}, ErrClosed
	}
	if c.role != ake.RoleInitiator {
		return nil, inbandView{}, fmt.Errorf("%w: CompleteInbandRekey is for the channel initiator", ake.ErrUsage)
	}
	if c.signing == nil {
		return nil, inbandView{}, errNoSigner
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return nil, inbandView{}, ErrClosed
	}
	held := c.offer
	// An outstanding offer excludes a staged transition: the second check is
	// a second line that no sequence of exported calls reaches.
	if held == nil || !held.signed || c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive {
		return nil, inbandView{}, ErrRekeyState
	}
	if !c.inbandTagMatches(inbandAnswerLabel, &answer.frame) {
		return nil, inbandView{}, ErrAuthentication
	}
	if [inbandXPubAt]byte(answer.frame[:inbandXPubAt]) != [inbandXPubAt]byte(held.frame[:inbandXPubAt]) {
		return nil, inbandView{}, ErrRekeyConfirmation
	}
	return held, c.view(), nil
}

// completeOffer is CompleteInbandRekey's last step, holding the Channel's
// locks again: it checks that held is still the outstanding offer on the
// epoch view saw, then the answer's public key, decapsulates, releases the
// offer's secrets and stages the next epoch.
func (c *Channel) completeOffer(held *outstandingOffer, view inbandView, answer *InbandAnswer) (RekeyConfirmation, error) {
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return RekeyConfirmation{}, ErrClosed
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return RekeyConfirmation{}, ErrClosed
	}
	// An outstanding offer keeps the epoch where it was: the epoch check is
	// a second line.
	if c.offer != held || c.sendEpoch != view.epoch || c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive {
		return RekeyConfirmation{}, ErrRekeyState
	}
	epoch, attempt := inbandEpochAttempt(&held.frame)
	peerXPub := answer.frame[inbandXPubAt:inbandKeyAt]
	if err := linkseam.X25519CheckPublic(peerXPub); err != nil {
		return RekeyConfirmation{}, fmt.Errorf("ake/record: in-band answer: %w", err)
	}
	ssK, err := held.kem.Decapsulate(answer.frame[inbandKeyAt:inbandCoreSize])
	defer clear(ssK)
	if err != nil {
		return RekeyConfirmation{}, fmt.Errorf("ake/record: in-band answer: %w", err)
	}
	ssX, err := linkseam.X25519(held.scalar, peerXPub)
	defer clear(ssX)
	if err != nil {
		return RekeyConfirmation{}, fmt.Errorf("ake/record: in-band answer: %w", err)
	}
	// The scalar and the KEM key have no further use: they are released
	// here, and the offer's public frame, which releasing leaves, serves the
	// transcript. From here on the offer is withdrawn whatever the
	// derivation returns.
	c.releaseOffer()
	var input [32]byte
	defer clear(input[:])
	if err := c.deriveInbandRekeyInput(epoch, attempt, &held.frame, &answer.frame, ssK, ssX, &input); err != nil {
		return RekeyConfirmation{}, err
	}
	clear(ssK)
	clear(ssX)
	return c.stageFromInput(&input, epoch, attempt, nil)
}

// inbandDerivationStarts, when it is set, runs as deriveInbandRekeyInput
// begins, holding the caller's locks. The package's tests set it to see
// what a step has released before it derives; nothing else sets it, and it
// is given no secret.
var inbandDerivationStarts func()

// deriveInbandRekeyInput writes into input, which its caller holds and
// clears, the rekey input of the exchange of the offer and the answer for
// epoch and attempt, from its two shared secrets.
func (c *Channel) deriveInbandRekeyInput(epoch, attempt uint32, offer, answer *[InbandOfferSize]byte, ssK, ssX []byte, input *[32]byte) error {
	if inbandDerivationStarts != nil {
		inbandDerivationStarts()
	}
	transcript := inbandTranscript(c.binding, &c.instanceID, epoch, attempt, offer[:inbandCoreSize], answer[:inbandCoreSize])
	return deriveInbandInput(ssK, ssX, &transcript, input)
}

// deriveChannelInstanceID writes the instance identifier of the channel
// whose epoch-0 root is root into out, which its caller holds; on error out
// is clear. The identifier is public and never sent. It separates channels
// that share a binding, which is stable across the handshakes of one pair
// for one use: the channels of later handshakes and, through the
// responder's salt in a Link's root, those of two lives of a responder that
// accept one handshake. Its derivation runs as the admission key's does, on
// the stack and then once more under a public zero key.
func deriveChannelInstanceID(root *[32]byte, binding ake.SessionBinding, out *[32]byte) error {
	clear(out[:])
	info, err := ake.BuildAAD([]byte(channelInstanceLabel), binding[:])
	if err != nil {
		return err
	}
	defer clear(info)
	hkdfSHA384(root, info, out)
	return nil
}

// deriveAdmitKey writes the admission key of epoch, derived from that
// epoch's root, into out, which its caller holds and clears; on error out is
// clear. The key authenticates the frames of an in-band rekey out of epoch
// and protects no secret.
func deriveAdmitKey(root *[32]byte, binding ake.SessionBinding, epoch uint32, out *[32]byte) error {
	clear(out[:])
	var encodedEpoch [4]byte
	binary.BigEndian.PutUint32(encodedEpoch[:], epoch)
	info, err := ake.BuildAAD([]byte(inbandAdmitLabel), binding[:], encodedEpoch[:])
	if err != nil {
		return err
	}
	defer clear(info)
	hkdfSHA384(root, info, out)
	return nil
}

// inbandTag returns the AdmitTag of a frame body without its tag: the
// leftmost 32 bytes of HMAC-SHA-384 under key of label followed by body,
// with the offer's label for an offer and the answer's for an answer. It is
// computed as the package's other HMACs are, in arrays that stay on the
// stack and are cleared, and then once more under a public zero key, so that
// the public computation occupies the frames last. A body longer than a
// signed body, inbandSignedBodySize, is a fault of the package and panics.
func inbandTag(key *[32]byte, label string, body []byte) [32]byte {
	var tag, scrub [32]byte
	inbandTagPass(key[:], label, body, &tag)
	var zero [32]byte
	inbandTagPass(zero[:], label, body, &scrub)
	clear(scrub[:])
	return tag
}

// inbandTagPass is kept out of its callers so the secret and public passes
// use the same frame. It clears its arrays before it returns. key is at
// most one block of the hash, hmacLabelBlock bytes, as the 32 bytes of an
// admission key are: a longer one is not hashed down first, as HMAC would,
// and is a fault of the package.
//
//go:noinline
func inbandTagPass(key []byte, label string, body []byte, out *[32]byte) {
	const blockSize = hmacLabelBlock
	if len(label) > blockSize || len(body) > inbandSignedBodySize {
		panic("ake/record: an in-band tag input longer than the package maximum")
	}
	var inner [blockSize + blockSize + inbandSignedBodySize]byte
	for i := range blockSize {
		inner[i] = 0x36
	}
	for i := range key {
		inner[i] ^= key[i]
	}
	n := blockSize + copy(inner[blockSize:], label)
	n += copy(inner[n:], body)
	innerHash := sha512.Sum384(inner[:n])

	var outer [blockSize + sha512.Size384]byte
	for i := range blockSize {
		outer[i] = 0x5c
	}
	for i := range key {
		outer[i] ^= key[i]
	}
	copy(outer[blockSize:], innerHash[:])
	digest := sha512.Sum384(outer[:])
	copy(out[:], digest[:len(out)])
	clear(digest[:])
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
}

// inbandTranscript is the hash of an in-band exchange: of the binding, the
// channel instance identifier, the epoch the rekey proposes (E+1, the Epoch
// field of both frames), the initiator's attempt number and the two cores,
// without their signatures and tags. All of it is public. A core that
// BuildAAD refuses is a fault of the package and panics.
func inbandTranscript(binding ake.SessionBinding, instance *[32]byte, epoch, attempt uint32, offerCore, answerCore []byte) [48]byte {
	var encodedEpoch, encodedAttempt [4]byte
	binary.BigEndian.PutUint32(encodedEpoch[:], epoch)
	binary.BigEndian.PutUint32(encodedAttempt[:], attempt)
	framed, err := ake.BuildAAD([]byte(inbandTranscriptLabel), binding[:], instance[:], encodedEpoch[:], encodedAttempt[:], offerCore, answerCore)
	if err != nil {
		panic("ake/record: an in-band transcript that cannot be framed")
	}
	return sha512.Sum384(framed)
}

// deriveInbandInput writes the rekey input of an in-band exchange into out,
// which its caller holds and clears: HKDF-SHA384 of the ML-KEM secret
// followed by the X25519 secret, salted with the transcript. ssK and ssX are
// the caller's and stay its to clear; the concatenation is made in an array
// that is cleared before it returns. The derivation runs in fixed arrays on
// the stack, as the package's other derivations do, and then once more with
// public zero inputs in the same frame. On error out is clear.
func deriveInbandInput(ssK, ssX []byte, transcript *[48]byte, out *[32]byte) error {
	clear(out[:])
	if len(ssK) != 32 || len(ssX) != 32 {
		return fmt.Errorf("%w: in-band shared secrets of %d and %d bytes", ake.ErrUsage, len(ssK), len(ssX))
	}
	var ikm [64]byte
	defer clear(ikm[:])
	copy(ikm[:32], ssK)
	copy(ikm[32:], ssX)
	inbandInputPass(transcript, &ikm, out)
	var zeroSalt [48]byte
	var zeroIKM [64]byte
	var scrub [32]byte
	inbandInputPass(&zeroSalt, &zeroIKM, &scrub)
	clear(scrub[:])
	return nil
}

// inbandInputPass is HKDF-SHA384 with salt, ikm and the rekey-input label,
// one output block cut to 32 bytes: Extract and Expand are two recordHMAC
// calls. It is kept out of its callers so the secret and public passes use
// the same frame, and it clears its arrays before it returns.
//
//go:noinline
func inbandInputPass(salt *[48]byte, ikm *[64]byte, out *[32]byte) {
	var prk, block [sha512.Size384]byte
	var message [len(inbandInputLabel) + 1]byte
	recordHMAC(salt[:], ikm[:], &prk)
	copy(message[:], inbandInputLabel)
	message[len(inbandInputLabel)] = 1
	recordHMAC(prk[:], message[:], &block)
	copy(out[:], block[:len(out)])
	clear(prk[:])
	clear(block[:])
	clear(message[:])
}
