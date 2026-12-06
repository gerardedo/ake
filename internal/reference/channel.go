// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

func channelContext(initiatorID, responderID, channelID string) (string, []byte, error) {
	aad, err := ake.BuildAAD(
		[]byte("ake-reference-channel-v1"),
		[]byte(initiatorID),
		[]byte(responderID),
		[]byte(channelID),
	)
	if err != nil {
		return "", nil, err
	}
	digest := sha512.Sum384(aad)
	return SessionInfo + ":" + hex.EncodeToString(digest[:]), aad, nil
}

// EstablishConfirmedSessions performs the reference handshake synchronously
// between two in-process parties. The channelID is bound through AppInfo and
// the returned AAD. The responder opens a fixed, non-sensitive challenge and
// the initiator authenticates its confirmation before either Session is
// returned.
//
// This helper demonstrates orchestration, not a transport. A real application
// sends the initial message, challenge, and confirmation over its own framed
// protocol while preserving the same checks and ownership transitions.
//
// The challenge states no purpose. EstablishRecordChannels and
// RekeyRecordChannels use this helper for a new channel and for a rekey
// alike, and the responder tells the two apart only because one call runs
// both ends. A responder that receives handshakes from another process reads
// the purpose from the first record instead, which the initiator seals with
// record.SealHandshakePurpose and the responder opens with
// record.OpenHandshakePurpose, as DriverLink does.
func EstablishConfirmedSessions(initiator, responder *Party, channelID string) (*ake.Session, *ake.Session, []byte, error) {
	if err := initiator.checkOpen(); err != nil {
		return nil, nil, nil, err
	}
	if err := responder.checkOpen(); err != nil {
		return nil, nil, nil, err
	}
	appInfo, aad, err := channelContext(initiator.ID, responder.ID, channelID)
	if err != nil {
		return nil, nil, nil, err
	}
	initiatorSession, initial, err := initiator.initiateSession(responder.ID, appInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	initialWire, err := initial.Marshal()
	if err != nil {
		initiatorSession.Zero()
		return nil, nil, nil, err
	}
	decoded, err := ake.UnmarshalInitialMessage(initialWire)
	if err != nil {
		initiatorSession.Zero()
		return nil, nil, nil, err
	}
	firstNonce, firstCiphertext, err := initiatorSession.Seal([]byte("channel-open"), aad)
	if err != nil {
		initiatorSession.Zero()
		return nil, nil, nil, err
	}
	pending, err := responder.acceptSession(decoded, appInfo)
	if err != nil {
		initiatorSession.Zero()
		return nil, nil, nil, err
	}
	responderSession, first, err := pending.Open(firstNonce, firstCiphertext, aad)
	pending.Zero()
	if err != nil {
		initiatorSession.Zero()
		return nil, nil, nil, err
	}
	if !bytes.Equal(first, []byte("channel-open")) {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, fmt.Errorf("reference: unexpected channel challenge")
	}
	replyNonce, replyCiphertext, err := responderSession.Seal([]byte("channel-confirmed"), aad)
	if err != nil {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, err
	}
	reply, err := initiatorSession.Open(replyNonce, replyCiphertext, aad)
	if err != nil {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, err
	}
	if !bytes.Equal(reply, []byte("channel-confirmed")) {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, fmt.Errorf("reference: unexpected channel confirmation")
	}
	return initiatorSession, responderSession, aad, nil
}

// EstablishRecordChannels confirms a fresh pair of Sessions and consumes them
// into matching process-lifetime record channels. The returned AAD includes
// channelID and should accompany every record in this illustrative channel.
func EstablishRecordChannels(initiator, responder *Party, channelID string) (*record.Channel, *record.Channel, []byte, error) {
	return establishRecordChannels(initiator, responder, channelID, nil, nil)
}

// EstablishInbandRecordChannels is EstablishRecordChannels for channels that
// run in-band rekeys: each channel has its party's identity as its in-band
// signer (record.ChannelOptions.Signer), which signs that endpoint's offers
// and answers. RekeyRecordChannelsInband rekeys such a pair. A Party.Restart
// zeroes the identity the channels were given, as a restart ends the
// process that held them: establish the channels again after it.
func EstablishInbandRecordChannels(initiator, responder *Party, channelID string) (*record.Channel, *record.Channel, []byte, error) {
	if err := initiator.checkOpen(); err != nil {
		return nil, nil, nil, err
	}
	if err := responder.checkOpen(); err != nil {
		return nil, nil, nil, err
	}
	return establishRecordChannels(initiator, responder, channelID, initiator.identity, responder.identity)
}

// establishRecordChannels is EstablishRecordChannels with the in-band signer
// of each channel, nil for none.
func establishRecordChannels(initiator, responder *Party, channelID string, initiatorSigner, responderSigner ake.InbandSigner) (*record.Channel, *record.Channel, []byte, error) {
	initiatorSession, responderSession, aad, err := EstablishConfirmedSessions(initiator, responder, channelID)
	if err != nil {
		return nil, nil, nil, err
	}
	initiatorRecords, err := record.NewChannel(initiatorSession, record.ChannelOptions{Signer: initiatorSigner})
	if err != nil {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, err
	}
	responderRecords, err := record.NewChannel(responderSession, record.ChannelOptions{Signer: responderSigner})
	if err != nil {
		initiatorRecords.Zero()
		responderSession.Zero()
		return nil, nil, nil, err
	}
	return initiatorRecords, responderRecords, aad, nil
}

// RekeyRecordChannels performs another confirmed handshake with the original
// channel initiator and runs one record rekey in which the initiator decides.
// Both channels stage the handshake. The initiator sends its confirmation
// over the existing authenticated channel; the responder checks it with
// AcceptRekeyConfirmation and only then sends its reply; the initiator
// verifies the reply, activates, and sends one fixed, non-sensitive record on
// the new epoch. The responder activates after that record authenticates and
// answers with a record of its own, so both receive directions have promoted
// and another rekey may begin when the helper returns.
//
// The helper is synchronous, so where a deployment's initiator would time
// out, it withdraws at once: if the responder cannot stage, or either value
// does not match, the initiator calls AbortRekey, and both channels stay
// usable on their current epoch. The initiator sends nothing about the
// withdrawal. A responder that had already answered stays committed to the
// withdrawn attempt until the confirmation of the next one, which carries a
// higher attempt number, supersedes that commitment; a responder that had
// not keeps the staged handshake as a candidate until a transition
// completes. Either way the next call simply succeeds. Each control message
// carries a one-byte message type that tells the receiver how to decode it.
// A failure of the withdrawal itself, or any failure after the initiator has
// activated, zeroes both channels: that transition can no longer be rolled
// back.
func RekeyRecordChannels(initiator, responder *Party, initiatorRecords, responderRecords *record.Channel, channelID string) (uint32, error) {
	return rekeyRecordChannels(initiator, responder, initiatorRecords, responderRecords, channelID, rekeyRecordChannelsHooks{})
}

// Message types of the rekey control messages the helper sends inside the
// authenticated record channel.
const (
	rekeyMessageConfirmation byte = iota + 1
	rekeyMessageReply
)

// rekeyRecordChannelsHooks makes otherwise unreachable reference-helper
// failures deterministic in package tests. Production calls pass zero hooks.
type rekeyRecordChannelsHooks struct {
	// stageResponder replaces the responder's AddRekeyCandidate call. It receives
	// the initiator's confirmation and the real staging step.
	stageResponder func(confirmation record.RekeyConfirmation, stage func() error) error
	// rewriteConfirmations alters the initiator's confirmation and the
	// responder's reply in transit.
	rewriteConfirmations func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation)
	afterActivation      func() error
}

// transferRekeyMessage carries one typed rekey control message from one
// channel to the other and returns the body the receiver opened.
func transferRekeyMessage(from, to *record.Channel, kind byte, body, aad []byte) ([]byte, error) {
	sealed, err := from.Seal(append([]byte{kind}, body...), aad)
	if err != nil {
		return nil, err
	}
	opened, err := to.Open(sealed, aad)
	if err != nil {
		return nil, err
	}
	if len(opened) == 0 || opened[0] != kind {
		return nil, fmt.Errorf("reference: unexpected rekey message type")
	}
	return opened[1:], nil
}

// transferRekeyValue carries a confirmation or a reply and returns the value
// the receiver decoded.
func transferRekeyValue(from, to *record.Channel, kind byte, value record.RekeyConfirmation, aad []byte) (record.RekeyConfirmation, error) {
	body, err := transferRekeyMessage(from, to, kind, value.Marshal(), aad)
	if err != nil {
		return record.RekeyConfirmation{}, err
	}
	return record.UnmarshalRekeyConfirmation(body)
}

func rekeyRecordChannels(initiator, responder *Party, initiatorRecords, responderRecords *record.Channel, channelID string, hooks rekeyRecordChannelsHooks) (uint32, error) {
	initiatorSession, responderSession, aad, err := EstablishConfirmedSessions(initiator, responder, channelID)
	if err != nil {
		return 0, err
	}
	confirmation, err := initiatorRecords.StageRekey(initiatorSession)
	if err != nil {
		initiatorSession.Zero()
		responderSession.Zero()
		return 0, err
	}
	rebuild := func(err error) (uint32, error) {
		initiatorRecords.Zero()
		responderRecords.Zero()
		return 0, err
	}
	// withdraw is the initiator's abort: it destroys its staged epoch and
	// sends nothing. Whatever the responder holds for this attempt, a
	// candidate or a commitment, neither blocks the next attempt nor needs
	// any action from the responder.
	withdraw := func(cause error) (uint32, error) {
		if err := initiatorRecords.AbortRekey(); err != nil {
			// The initiator's staged epoch cannot be withdrawn, so the pair can
			// no longer agree on its next transition: rebuild it.
			return rebuild(errors.Join(cause, fmt.Errorf("reference: abort initiator rekey: %w", err)))
		}
		return 0, cause
	}
	stageResponder := func() error {
		return responderRecords.AddRekeyCandidate(responderSession)
	}
	if hooks.stageResponder != nil {
		err = hooks.stageResponder(confirmation, stageResponder)
	} else {
		err = stageResponder()
	}
	if err != nil {
		// A responder that cannot stage destroys its Session; the initiator,
		// which would receive no reply, withdraws the attempt.
		responderSession.Zero()
		return withdraw(err)
	}
	confirmationsDiffer := func(cause error) error {
		return errors.Join(fmt.Errorf("reference: rekey confirmations differ"), cause)
	}
	rewrite := func(confirmation, reply record.RekeyConfirmation) (record.RekeyConfirmation, record.RekeyConfirmation) {
		if hooks.rewriteConfirmations == nil {
			return confirmation, reply
		}
		return hooks.rewriteConfirmations(confirmation, reply)
	}
	received, err := transferRekeyValue(initiatorRecords, responderRecords, rekeyMessageConfirmation, confirmation, aad)
	if err != nil {
		return withdraw(err)
	}
	received, _ = rewrite(received, record.RekeyConfirmation{})
	reply, err := responderRecords.AcceptRekeyConfirmation(received)
	if err != nil {
		// The responder sends nothing for a confirmation that matches none of
		// its candidates or is stale; the initiator, hearing nothing,
		// withdraws.
		return withdraw(confirmationsDiffer(err))
	}
	received, err = transferRekeyValue(responderRecords, initiatorRecords, rekeyMessageReply, reply, aad)
	if err != nil {
		return withdraw(err)
	}
	_, received = rewrite(record.RekeyConfirmation{}, received)
	if err := initiatorRecords.VerifyRekeyConfirmation(received); err != nil {
		return withdraw(confirmationsDiffer(err))
	}
	return activateRekey(initiatorRecords, responderRecords, confirmation.Epoch, aad, hooks.afterActivation)
}

// activateRekey is the end of a rekey whose reply has verified: the
// initiator activates and seals one constant record on the new epoch, the
// responder opens it and follows, and answers with a record of its own,
// which the initiator opens. Every failure zeroes both channels, since the
// initiator has activated or is about to, and returns the error. It returns
// epoch, which both channels activated. afterActivation, which tests set,
// runs once both have activated and fails the rekey with its error.
func activateRekey(initiatorRecords, responderRecords *record.Channel, epoch uint32, aad []byte, afterActivation func() error) (uint32, error) {
	rebuild := func(err error) (uint32, error) {
		initiatorRecords.Zero()
		responderRecords.Zero()
		return 0, err
	}
	// The initiator activates first; its first record lets the responder follow.
	activated, err := initiatorRecords.ActivateRekey()
	if err != nil {
		return rebuild(err)
	}
	if activated != epoch {
		return rebuild(fmt.Errorf("reference: activated rekey epochs differ"))
	}
	first, err := initiatorRecords.Seal([]byte("rekey-initiator-confirmed"), aad)
	if err != nil {
		return rebuild(err)
	}
	opened, err := responderRecords.Open(first, aad)
	if err != nil {
		return rebuild(err)
	}
	if !bytes.Equal(opened, []byte("rekey-initiator-confirmed")) {
		return rebuild(fmt.Errorf("reference: unexpected initiator rekey confirmation"))
	}
	followed, err := responderRecords.ActivateRekey()
	if err != nil {
		return rebuild(err)
	}
	if followed != epoch {
		return rebuild(fmt.Errorf("reference: activated rekey epochs differ"))
	}
	if afterActivation != nil {
		if err := afterActivation(); err != nil {
			return rebuild(err)
		}
	}
	answer, err := responderRecords.Seal([]byte("rekey-responder-confirmed"), aad)
	if err != nil {
		return rebuild(err)
	}
	opened, err = initiatorRecords.Open(answer, aad)
	if err != nil {
		return rebuild(err)
	}
	if !bytes.Equal(opened, []byte("rekey-responder-confirmed")) {
		return rebuild(fmt.Errorf("reference: unexpected responder rekey confirmation"))
	}
	return epoch, nil
}

// RekeyRecordChannelsInband runs one in-band rekey between two record
// channels that have in-band signers, as EstablishInbandRecordChannels makes
// them, and returns the new epoch. Its input comes from the exchange of the
// offer and the answer, not from a handshake: it needs no Party, no bundle
// and no one-time prekey. The initiator makes a signed offer
// (OfferInbandRekey); the responder checks its admission tag and its
// signature against the initiator's identity and answers with a signed
// answer of its own (AnswerInbandRekey), keeping the result as its in-band
// candidate; the initiator checks the answer the same way and stages the
// transition (CompleteInbandRekey). From there the steps are those of
// RekeyRecordChannels: the confirmation, the responder's reply, the
// initiator's activation and its first record on the new epoch, the
// responder's activation and its record in answer, so that both receive
// directions have promoted when the helper returns and the next rekey may
// begin.
//
// The helper is a synchronous script of those steps, each made once, in
// order, over an exchange that loses nothing. It is not what a deployment
// runs: record.Driver and record.Link carry out the same steps as a state
// machine on timers, which resends what is lost, times an attempt out and
// limits the work a peer can cause.
//
// Each message travels in its wire form and is decoded at the receiver. The
// offer and the answer carry their own admission tag and signature, and the
// confirmation and the reply prove themselves by their tags, so none of them
// is sealed: they are sent as a Driver sends them, outside the records. The
// two records that end the rekey are sealed with no associated data.
//
// Before the initiator activates, a failure is withdrawn as in
// RekeyRecordChannels: the initiator calls AbortRekey, which withdraws its
// offer or its staged transition, and both channels stay usable on their
// current epoch. A refused offer or answer is such a failure. The error then
// is the refusal: one matching record.ErrAuthentication for an admission
// tag that does not verify, as for a frame altered on the way, and
// record.ErrInbandSignature, which matches record.ErrAuthentication too, for
// a signature that is not the peer's identity's. A responder that has answered
// keeps its in-band candidate until the next offer, whose attempt number is
// higher, replaces it, so the next call simply succeeds. A CompleteInbandRekey
// that fails once it has released the offer, as a fault of its derivation
// would, has withdrawn the offer itself: AbortRekey then finds nothing
// (record.ErrRekeyState), and the helper returns the failure with both
// channels usable. Any other failure of the withdrawal, and any failure after
// the initiator has activated, zeroes both channels. Where a signer panics,
// whatever the value, or calls runtime.Goexit, the initiator's offer is
// withdrawn before the panic reaches the caller or the goroutine ends.
//
// The helper keeps none of the limits a caller of a Channel without a
// Driver keeps on in-band work (AnswerInbandRekey, and SPEC.md section 11,
// "What the caller bounds"), and so bounds no work: each call runs a whole
// in-band rekey at once, however soon after the last one, as the two calls
// in a row of Example_recordChannelInband do. It is not to be copied as it
// is. A deployment either keeps the limits itself, as
// ExampleChannel_inbandRekey in package record does, or uses record.Driver,
// which keeps them and schedules in-band rekeys by itself. Where the
// initiator refuses to make an offer, the helper returns that refusal and
// nothing else changes: an error wrapping ake.ErrUsage for channels without
// a signer, and record.ErrRekeyState while the initiator's receiving
// direction is not yet on its sending epoch, as after a rekey until it opens
// the responder's first record of the new epoch, or while it has an offer or
// a transition outstanding. A channel fresh from the handshake may rekey at
// once.
func RekeyRecordChannelsInband(initiator, responder *record.Channel) (uint32, error) {
	return rekeyRecordChannelsInband(initiator, responder, rekeyRecordChannelsInbandHooks{})
}

// rekeyRecordChannelsInbandHooks lets package tests alter the offer and the
// answer in transit. Production calls pass zero hooks.
type rekeyRecordChannelsInbandHooks struct {
	rewriteOffer, rewriteAnswer func(wire []byte) []byte
}

func rekeyRecordChannelsInband(initiatorRecords, responderRecords *record.Channel, hooks rekeyRecordChannelsInbandHooks) (uint32, error) {
	// The helper waits for its signers as long as they take; a deployment
	// bounds the wait, as a Driver does.
	ctx := context.Background()
	offer, err := initiatorRecords.OfferInbandRekey(ctx)
	if err != nil {
		// Nothing is outstanding: an offer that fails once its attempt is
		// reserved withdraws it by itself.
		return 0, err
	}
	// Whatever ends the exchange other than its return, a panic of a signer
	// whatever its value, or runtime.Goexit, the initiator's offer does not
	// stay outstanding behind it. A panic goes on to the caller.
	returned := false
	defer func() {
		if !returned {
			_ = initiatorRecords.AbortRekey()
		}
	}()
	epoch, err := exchangeInband(ctx, initiatorRecords, responderRecords, offer, hooks)
	returned = true
	return epoch, err
}

// exchangeInband is RekeyRecordChannelsInband once the initiator has made
// its offer.
func exchangeInband(ctx context.Context, initiatorRecords, responderRecords *record.Channel, offer record.InbandOffer, hooks rekeyRecordChannelsInbandHooks) (uint32, error) {
	// withdraw withdraws what the initiator has outstanding, its offer or
	// the transition it staged. ErrRekeyState from AbortRekey means it has
	// nothing: a CompleteInbandRekey that failed after it released the offer
	// withdrew it already, and the channels stay usable. Any other failure
	// leaves the pair unable to agree on its next transition, and the
	// channels are zeroed.
	withdraw := func(cause error) (uint32, error) {
		if err := initiatorRecords.AbortRekey(); err != nil && !errors.Is(err, record.ErrRekeyState) {
			initiatorRecords.Zero()
			responderRecords.Zero()
			return 0, errors.Join(cause, fmt.Errorf("reference: abort initiator rekey: %w", err))
		}
		return 0, cause
	}
	rewrite := func(wire []byte, hook func([]byte) []byte) []byte {
		if hook == nil {
			return wire
		}
		return hook(wire)
	}
	receivedOffer, err := record.UnmarshalInbandOffer(rewrite(offer.Marshal(), hooks.rewriteOffer))
	if err != nil {
		return withdraw(err)
	}
	answer, err := responderRecords.AnswerInbandRekey(ctx, receivedOffer)
	if err != nil {
		// The responder drops an offer it refuses and sends nothing; the
		// initiator, which gets no answer, withdraws.
		return withdraw(err)
	}
	receivedAnswer, err := record.UnmarshalInbandAnswer(rewrite(answer.Marshal(), hooks.rewriteAnswer))
	if err != nil {
		return withdraw(err)
	}
	confirmation, err := initiatorRecords.CompleteInbandRekey(receivedAnswer)
	if err != nil {
		return withdraw(err)
	}
	received, err := record.UnmarshalRekeyConfirmation(confirmation.Marshal())
	if err != nil {
		return withdraw(err)
	}
	reply, err := responderRecords.AcceptRekeyConfirmation(received)
	if err != nil {
		return withdraw(errors.Join(fmt.Errorf("reference: rekey confirmations differ"), err))
	}
	if received, err = record.UnmarshalRekeyConfirmation(reply.Marshal()); err != nil {
		return withdraw(err)
	}
	if err := initiatorRecords.VerifyRekeyConfirmation(received); err != nil {
		return withdraw(errors.Join(fmt.Errorf("reference: rekey confirmations differ"), err))
	}
	return activateRekey(initiatorRecords, responderRecords, confirmation.Epoch, nil, nil)
}
