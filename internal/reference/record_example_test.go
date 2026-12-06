// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"bytes"
	"errors"
	"fmt"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// Example_recordDeliveryErrors shows the receiver's reaction to record.Open
// errors caused by delivery rather than by a broken channel. None of them
// changes channel state, so the receiver keeps using the channel:
//
//   - ErrTooFarAhead: more records are missing than the receiver will derive
//     keys for ahead of authentication (the default MaxSkip is 64). The header
//     is not authenticated, so drop the record and never act on this error
//     alone. The direction resumes when missing records are retransmitted as
//     they were sealed. A rekey resumes it too, but only where its
//     confirmations travel outside the record sequence, as record.Driver
//     sends them; carried in records, as in these examples, they would have
//     to cross the stopped direction.
//   - ErrTooOld and ErrReplay: a late or duplicate copy. Drop it silently.
//   - ErrEpoch: a header naming an epoch the receiver does not hold. Headers
//     are not authenticated, so anyone can cause this error: drop the record
//     and never start a rekey because of it.
func Example_recordDeliveryErrors() {
	alice, bob, closeBoth := newExamplePair(2)
	defer closeBoth()
	aliceRecords, bobRecords, aad, err := reference.EstablishRecordChannels(alice, bob, "stream")
	if err != nil {
		panic(err)
	}
	defer aliceRecords.Zero()
	defer bobRecords.Zero()

	sent := make([][]byte, record.DefaultReplayWindow+2)
	for i := range sent {
		if sent[i], err = aliceRecords.Seal(fmt.Appendf(nil, "record %d", i), aad); err != nil {
			panic(err)
		}
	}
	newest := sent[len(sent)-1]
	_, err = bobRecords.Open(newest, aad) // every earlier record is missing
	fmt.Println("too far ahead:", errors.Is(err, record.ErrTooFarAhead))
	for _, retransmitted := range sent[1:] {
		if _, err := bobRecords.Open(retransmitted, aad); err != nil {
			panic(err)
		}
	}
	_, err = bobRecords.Open(sent[0], aad)
	fmt.Println("too old:", errors.Is(err, record.ErrTooOld))
	_, err = bobRecords.Open(newest, aad)
	fmt.Println("replay:", errors.Is(err, record.ErrReplay))

	genuine, err := aliceRecords.Seal([]byte("still working"), aad)
	if err != nil {
		panic(err)
	}
	forged := bytes.Clone(genuine)
	forged[5] ^= 0x01 // low byte of the header's epoch word
	_, err = bobRecords.Open(forged, aad)
	unknownEpoch := errors.Is(err, record.ErrEpoch)
	epoch, err := bobRecords.ReceiveEpoch()
	if err != nil {
		panic(err)
	}
	fmt.Println("unknown epoch:", unknownEpoch, "receive epoch:", epoch)
	opened, err := bobRecords.Open(genuine, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(opened))

	// Output:
	// too far ahead: true
	// too old: true
	// replay: true
	// unknown epoch: true receive epoch: 0
	// still working
}

func channelEpochs(c *record.Channel) string {
	send, err := c.Epoch()
	if err != nil {
		panic(err)
	}
	receive, err := c.ReceiveEpoch()
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("send %d, receive %d", send, receive)
}

// Example_recordRekeyState shows how Channel.Epoch and Channel.ReceiveEpoch
// pace rekeys, and the two reactions to record.ErrRekeyState.
//
// The channel initiator decides a rekey. ActivateRekey moves only the sending
// direction; a receiving direction promotes when the peer's first new-epoch
// record authenticates. The responder's ActivateRekey refuses with
// ErrRekeyState until the initiator's first new-epoch record has arrived:
// wait for it. Each endpoint's next rekey step checks that endpoint's own
// state only. The initiator's StageRekey refuses with ErrRekeyState until
// its receiving direction has promoted, that is until a record of the
// current epoch from the responder has authenticated. The responder's
// AddRekeyCandidate refuses with ErrRekeyState while its receiving direction
// has promoted to an epoch it has not activated, and succeeds once it has
// activated, whether or not the initiator has promoted yet; no confirmation
// names that candidate before the initiator stages its next attempt. Both
// refusals leave the offered Session unconsumed: wait for traffic in both
// directions, then rekey.
//
// A responder that has answered the initiator's confirmation is committed:
// its AbortRekey refuses with ErrRekeyCommitted. If the initiator withdraws
// that attempt it sends nothing; the responder stays committed, with the
// current epoch working, until the confirmation of the initiator's next
// attempt, which carries a higher attempt number, supersedes the commitment.
// The initiator may abort until it activates. Once it has activated,
// AbortRekey refuses with ErrRekeyState. That step cannot be undone, so if
// the peer never follows (ReceiveEpoch stays behind Epoch past the
// application's timeout), rebuild the channel pair from a fresh handshake.
func Example_recordRekeyState() {
	alice, bob, closeBoth := newExamplePair(8)
	defer closeBoth()
	aliceRecords, bobRecords, aad, err := reference.EstablishRecordChannels(alice, bob, "rekey")
	if err != nil {
		panic(err)
	}
	defer func() {
		aliceRecords.Zero()
		bobRecords.Zero()
	}()

	// stageBoth stages one fresh handshake on both ends and hands alice's
	// confirmation and bob's reply over directly. Its handshake states no
	// purpose: one call runs both ends, so bob knows it is a rekey (see
	// EstablishConfirmedSessions). A deployment carries both
	// values between the endpoints. They are public and prove themselves,
	// and the record package prefers sending them unsealed, outside the
	// record sequence, as a Driver does, so that a lost value is sent again
	// as it was ("Carrying the confirmations" in its documentation); sealing
	// them in records of the still-active epoch is a choice an application
	// may make instead. Afterwards alice may activate and bob is committed.
	// It returns the attempt number both values carry.
	stageBoth := func() uint32 {
		aliceNext, bobNext, _, err := reference.EstablishConfirmedSessions(alice, bob, "rekey")
		if err != nil {
			panic(err)
		}
		// A refusal leaves the offered Session unconsumed and the caller's,
		// so each refusal zeroes what is still the example's.
		confirmation, err := aliceRecords.StageRekey(aliceNext)
		if err != nil {
			aliceNext.Zero()
			bobNext.Zero()
			panic(err)
		}
		if err := bobRecords.AddRekeyCandidate(bobNext); err != nil {
			bobNext.Zero()
			panic(err)
		}
		reply, err := bobRecords.AcceptRekeyConfirmation(confirmation)
		if err != nil {
			panic(err)
		}
		if err := aliceRecords.VerifyRekeyConfirmation(reply); err != nil {
			panic(err)
		}
		return reply.Attempt
	}

	stageBoth()
	if _, err := aliceRecords.ActivateRekey(); err != nil {
		panic(err)
	}
	fmt.Println("activated:", channelEpochs(aliceRecords))
	_, err = bobRecords.ActivateRekey()
	fmt.Println("responder before the first record:", errors.Is(err, record.ErrRekeyState))

	early, earlyPeer, _, err := reference.EstablishConfirmedSessions(alice, bob, "rekey")
	if err != nil {
		panic(err)
	}
	_, err = aliceRecords.StageRekey(early)
	fmt.Println("early rekey:", errors.Is(err, record.ErrRekeyState))
	early.Zero()
	earlyPeer.Zero()

	// alice's first new-epoch record lets bob follow; bob's promotes alice.
	fromAlice, err := aliceRecords.Seal([]byte("epoch 1 from alice"), aad)
	if err != nil {
		panic(err)
	}
	if _, err := bobRecords.Open(fromAlice, aad); err != nil {
		panic(err)
	}
	if _, err := bobRecords.ActivateRekey(); err != nil {
		panic(err)
	}
	fromBob, err := bobRecords.Seal([]byte("epoch 1 from bob"), aad)
	if err != nil {
		panic(err)
	}
	if _, err := aliceRecords.Open(fromBob, aad); err != nil {
		panic(err)
	}
	fmt.Println("promoted:", channelEpochs(aliceRecords))
	epoch, err := reference.RekeyRecordChannels(alice, bob, aliceRecords, bobRecords, "rekey")
	if err != nil {
		panic(err)
	}
	fmt.Println("rekeyed to", epoch)

	// alice gives up on the next attempt, say on a timeout, and sends nothing
	// about it. bob has answered and cannot withdraw on his own: he stays
	// committed to the withdrawn attempt, on the current epoch.
	withdrawn := stageBoth()
	err = bobRecords.AbortRekey()
	fmt.Println("committed responder abort:", errors.Is(err, record.ErrRekeyCommitted))
	if err := aliceRecords.AbortRekey(); err != nil {
		panic(err)
	}
	fmt.Println("withdrawn:", channelEpochs(bobRecords))

	// alice's next attempt carries a higher attempt number, so its
	// confirmation supersedes bob's commitment. She activates it, then bob
	// fails before following.
	next := stageBoth()
	fmt.Println("superseded by a later attempt:", next > withdrawn)
	if _, err := aliceRecords.ActivateRekey(); err != nil {
		panic(err)
	}
	err = aliceRecords.AbortRekey()
	fmt.Println("abort after activation:", errors.Is(err, record.ErrRekeyState))
	aliceRecords.Zero()
	bobRecords.Zero()
	aliceRecords, bobRecords, _, err = reference.EstablishRecordChannels(alice, bob, "rekey")
	if err != nil {
		panic(err)
	}
	fmt.Println("rebuilt:", channelEpochs(aliceRecords))

	// Output:
	// activated: send 1, receive 0
	// responder before the first record: true
	// early rekey: true
	// promoted: send 1, receive 1
	// rekeyed to 2
	// committed responder abort: true
	// withdrawn: send 2, receive 2
	// superseded by a later attempt: true
	// abort after activation: true
	// rebuilt: send 0, receive 0
}
