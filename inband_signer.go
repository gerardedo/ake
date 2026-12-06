// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"fmt"
)

// The two messages of an in-band rekey of a record channel that an identity
// signs: the channel initiator's offer and the channel responder's answer.
// Each is the AAD framing of its own label, the session binding, the
// channel instance identifier and the cores it covers, and each is signed
// under its own composite label, which is also its ML-DSA context. The
// labels are used for nothing else: not by the handshake, prekeys or
// envelopes, whose label is compositeLabel, and not by statements.
const (
	inbandOfferMessageLabel  = "ake-record-inband-offer-sig-v1"
	inbandAnswerMessageLabel = "ake-record-inband-answer-sig-v1"

	inbandOfferCompositeLabel  = "AKE-RECORD-INBAND-OFFER-V1-MLDSA87-Ed25519-SHA512"
	inbandAnswerCompositeLabel = "AKE-RECORD-INBAND-ANSWER-V1-MLDSA87-Ed25519-SHA512"

	// inbandCoreSize is the length of an offer's or an answer's core:
	// Epoch(4) || Attempt(4) || XPub(32) || EK or CT(1568).
	inbandCoreSize = 4 + 4 + 32 + MLKEMEncapsulationKeySize
	// inbandHeadSize is the length of a core's Epoch and Attempt, which an
	// answer core repeats from its offer core.
	inbandHeadSize = 4 + 4
	// inbandInstanceSize is the length of a channel instance identifier.
	inbandInstanceSize = 32
)

// The two cores have one length.
var _ = [1]struct{}{}[MLKEMEncapsulationKeySize-MLKEMCiphertextSize]

// InbandSigner signs the two messages of an in-band rekey of a record
// channel, and nothing else: the channel initiator's offer and the channel
// responder's answer. Package record calls it, and verifies the peer's
// signatures against the identity its Session authenticated; *Identity
// implements it.
//
// Each method takes what its signature covers, never the bytes to sign: the
// session binding, the channel instance identifier (32 bytes, which package
// record derives for each channel) and the cores, each 1608 bytes, Epoch(4)
// || Attempt(4) || XPub(32) || EK or CT(1568). The offer's signature covers
// its core, the answer's the offer's core and its own; an answer core
// repeats the Epoch and Attempt of its offer core. The signer builds the
// message from them under the in-band rekey's own labels, so a signature it
// makes is valid as an in-band offer or answer and as nothing else, and no
// method signs bytes a caller chose under any label.
//
// Package record calls a signer outside the locks of the channel, and a
// signer may block: ctx bounds the wait, and a signer returns ctx.Err() once
// ctx is done. *Identity may call the methods of ctx while it holds the
// identity's read lock, so a ctx given to it must not use the same Identity.
// A signer that holds the key elsewhere, a key service for instance,
// implements the interface by carrying these arguments there, and
// the key service signs them with an *Identity of its own, which builds the
// message there: the service is asked for in-band signatures and can give
// nothing else.
//
// An implementation must be safe for concurrent use. Package record calls
// one signer from several goroutines at once wherever several channels
// share it, and it can do so for a single record.Link: the call that signs
// for a channel which has just replaced another can begin while the call
// that signs for the replaced one has not returned. A signer that keeps a
// buffer or other state between calls guards it itself.
//
// Public returns the identity whose key signs; a record channel refuses a
// signer whose identity is not the local identity of its Session. While the
// signer is in use, Public returns the same value at every call, without
// waiting for anything outside the process, a key service for one, and it
// may be called while the caller holds locks of its own. It may take a lock
// of the signer's for a moment. That of *Identity takes the identity's read
// lock, which waits only while a Zero of that Identity is under way, for as
// long as that Zero waits for the calls in progress, and it returns the
// zero PublicIdentity after Zero, which no channel accepts.
// Package record calls Public once, when a Channel or a Link is made.
// SignInbandOffer and SignInbandAnswer return a signature of SignatureSize
// bytes that the caller owns, or an error and no signature. The slices a
// signer is given are the caller's: it must not modify them or keep them
// past the call.
type InbandSigner interface {
	Public() PublicIdentity
	SignInbandOffer(ctx context.Context, binding SessionBinding, instance, offer []byte) ([]byte, error)
	SignInbandAnswer(ctx context.Context, binding SessionBinding, instance, offer, answer []byte) ([]byte, error)
}

var _ InbandSigner = (*Identity)(nil)

// SignInbandOffer signs the offer core of an in-band rekey of the record
// channel with binding and instance, as InbandSigner describes, under the
// identity's ML-DSA-87 and Ed25519 keys with fresh randomness. It returns an
// error wrapping ErrUsage for a nil Identity, a nil ctx, an instance
// identifier other than 32 bytes, a core other than 1608 bytes, or an
// all-zero binding or instance identifier, which no channel has; ErrZeroed
// after Zero; and ctx.Err() when ctx is done before it takes the identity's
// lock, once it holds it, or once it has signed, in which case the signature
// is cleared and not returned.
func (id *Identity) SignInbandOffer(ctx context.Context, binding SessionBinding, instance, offer []byte) ([]byte, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: nil Identity", ErrUsage)
	}
	message, err := inbandOfferMessage(binding, instance, offer)
	if err != nil {
		return nil, err
	}
	return id.signInband(ctx, inbandOfferCompositeLabel, message)
}

// SignInbandAnswer signs the answer core of an in-band rekey, with the offer
// core it answers, of the record channel with binding and instance, as
// InbandSigner describes. It refuses what SignInbandOffer refuses, an answer
// core other than 1608 bytes, and one whose first 8 bytes, its Epoch and
// Attempt, are not the offer core's.
func (id *Identity) SignInbandAnswer(ctx context.Context, binding SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: nil Identity", ErrUsage)
	}
	message, err := inbandAnswerMessage(binding, instance, offer, answer)
	if err != nil {
		return nil, err
	}
	return id.signInband(ctx, inbandAnswerCompositeLabel, message)
}

// The steps of signInband that its test hook sees.
type inbandStep int

const (
	// inbandStepLocking: ctx has been checked, and the identity's lock is
	// about to be taken.
	inbandStepLocking inbandStep = iota
	// inbandStepSigned: the signature is made, and ctx is about to be
	// checked again.
	inbandStepSigned
)

// inbandSigningStep, when it is set, runs at each step of signInband, with
// the signature once it is made. The package's tests set it to end a
// context at a chosen step; nothing else sets it.
var inbandSigningStep func(step inbandStep, signature []byte)

// signInband signs message under label with fresh randomness. ctx is checked
// before the identity's lock is taken, once it is held and once the
// signature is made: a ctx that is done by any of these ends the call with
// ctx.Err(), and a signature already made is cleared and not returned. The
// last two checks call ctx.Err() while the identity's read lock is held, so
// ctx must not use the same Identity: a call of it that takes the write
// lock, Zero for one, would wait for this call to return.
func (id *Identity) signInband(ctx context.Context, label string, message []byte) ([]byte, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrUsage)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if inbandSigningStep != nil {
		inbandSigningStep(inbandStepLocking, nil)
	}
	state, err := id.lockPrivate()
	if err != nil {
		return nil, err
	}
	defer state.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	signature, err := signCompositeFor(state, label, message, false)
	if err != nil {
		return nil, err
	}
	if inbandSigningStep != nil {
		inbandSigningStep(inbandStepSigned, signature)
	}
	if err := ctx.Err(); err != nil {
		clear(signature)
		return nil, err
	}
	return signature, nil
}

// inbandOfferMessage is the message an offer's signature covers:
// AAD("ake-record-inband-offer-sig-v1", binding, instance, offer).
func inbandOfferMessage(binding SessionBinding, instance, offer []byte) ([]byte, error) {
	if err := checkInbandFields(binding, instance, offer); err != nil {
		return nil, err
	}
	return buildAAD([]byte(inbandOfferMessageLabel), binding[:], instance, offer), nil
}

// inbandAnswerMessage is the message an answer's signature covers:
// AAD("ake-record-inband-answer-sig-v1", binding, instance, offer, answer).
func inbandAnswerMessage(binding SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	if err := checkInbandFields(binding, instance, offer); err != nil {
		return nil, err
	}
	if len(answer) != inbandCoreSize {
		return nil, fmt.Errorf("%w: in-band answer core is %d bytes, want %d", ErrUsage, len(answer), inbandCoreSize)
	}
	if !bytes.Equal(answer[:inbandHeadSize], offer[:inbandHeadSize]) {
		return nil, fmt.Errorf("%w: in-band answer core names another epoch or attempt than its offer", ErrUsage)
	}
	return buildAAD([]byte(inbandAnswerMessageLabel), binding[:], instance, offer, answer), nil
}

func checkInbandFields(binding SessionBinding, instance, offer []byte) error {
	if len(instance) != inbandInstanceSize {
		return fmt.Errorf("%w: channel instance identifier is %d bytes, want %d", ErrUsage, len(instance), inbandInstanceSize)
	}
	if len(offer) != inbandCoreSize {
		return fmt.Errorf("%w: in-band offer core is %d bytes, want %d", ErrUsage, len(offer), inbandCoreSize)
	}
	if isAllZero(binding[:]) || isAllZero(instance) {
		return fmt.Errorf("%w: all-zero session binding or channel instance identifier", ErrUsage)
	}
	return nil
}

// verifyInbandOffer reports whether signature is the composite signature of
// the identity peer, under the offer's composite label, over the offer core
// of the channel with binding and instance. Both components are verified,
// as verifyCompositeSignature does; a peer that is not a valid public
// identity, and inputs another length or all zero, verify nothing.
func verifyInbandOffer(peer []byte, binding SessionBinding, instance [32]byte, offer, signature []byte) bool {
	message, err := inbandOfferMessage(binding, instance[:], offer)
	if err != nil {
		return false
	}
	return verifyInband(peer, inbandOfferCompositeLabel, message, signature)
}

// verifyInbandAnswer is verifyInbandOffer for an answer core and the offer
// core it answers, under the answer's composite label; an answer core whose
// Epoch and Attempt are not the offer core's verifies nothing.
func verifyInbandAnswer(peer []byte, binding SessionBinding, instance [32]byte, offer, answer, signature []byte) bool {
	message, err := inbandAnswerMessage(binding, instance[:], offer, answer)
	if err != nil {
		return false
	}
	return verifyInband(peer, inbandAnswerCompositeLabel, message, signature)
}

func verifyInband(peer []byte, label string, message, signature []byte) bool {
	var public PublicIdentity
	if len(peer) != len(public) {
		return false
	}
	copy(public[:], peer)
	if validatePublicIdentity(public) != nil {
		return false
	}
	mlEncoding, edPublic, _ := identityPublicParts(public)
	return verifyCompositeParts(mlEncoding, edPublic, label, message, signature)
}
