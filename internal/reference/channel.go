// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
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
	initiatorSession, responderSession, aad, err := EstablishConfirmedSessions(initiator, responder, channelID)
	if err != nil {
		return nil, nil, nil, err
	}
	initiatorRecords, err := record.NewChannel(initiatorSession, record.ChannelOptions{})
	if err != nil {
		initiatorSession.Zero()
		responderSession.Zero()
		return nil, nil, nil, err
	}
	responderRecords, err := record.NewChannel(responderSession, record.ChannelOptions{})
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
	// The initiator activates first; its first record lets the responder follow.
	activated, err := initiatorRecords.ActivateRekey()
	if err != nil {
		return rebuild(err)
	}
	if activated != confirmation.Epoch {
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
	if followed != confirmation.Epoch {
		return rebuild(fmt.Errorf("reference: activated rekey epochs differ"))
	}
	if hooks.afterActivation != nil {
		if err := hooks.afterActivation(); err != nil {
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
	return confirmation.Epoch, nil
}
