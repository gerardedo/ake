// SPDX-License-Identifier: Apache-2.0

package record

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"edo.dev/ake"
)

// Frame kinds: the first byte of everything a Driver emits and accepts. A
// Driver uses the first two, and the last two when its Channel has an
// in-band signer; any other Driver treats those two as unknown. A Link,
// which puts a channel tag before the kind, uses 0x02 and 0x03 as well, and
// a Driver never sees them. Kinds 0x06 to 0xFF are reserved.
const (
	// frameRecord is followed by one Channel record.
	frameRecord byte = 0x00
	// frameControl is followed by a direction byte and a 40-byte rekey
	// confirmation. It is not sealed.
	frameControl byte = 0x01
	// frameAnswer is followed by a 16-byte salt and one Channel record: the
	// responder's answer to a new-channel handshake of a Link.
	frameAnswer byte = 0x02
	// frameRefusal is followed by a 16-byte message authentication code: a
	// Link's refusal of a new-channel handshake whose options differ.
	frameRefusal byte = 0x03
	// frameInbandOffer is followed by an in-band rekey offer and
	// frameInbandAnswer by an in-band rekey answer, each as Marshal gives
	// it, InbandOfferSize bytes.
	frameInbandOffer  byte = 0x04
	frameInbandAnswer byte = 0x05
)

// Directions of a control frame.
const (
	controlConfirmation byte = 0x00 // from the initiator
	controlReply        byte = 0x01 // from the responder
)

// controlFrameSize is the length of a control frame.
const controlFrameSize = 2 + RekeyConfirmationSize

// driverFrameKindSize is the frame kind that begins a Driver's record frame,
// and driverTypeSize the record type that begins its plaintext.
const (
	driverFrameKindSize = 1
	driverTypeSize      = 1
)

// Driver record types. Every record a Driver seals carries one of these as
// the first byte of its plaintext. Types 0x01, 0x02 and 0x08 to 0xFF are
// reserved.
const (
	driverData  byte = 0x00
	driverEpoch byte = 0x03

	// The next four are sealed and accepted only by a Driver that a Link
	// owns. Any other Driver reports them as ErrDriverRecord.

	// driverAnswer is the one record a responder seals on a channel
	// candidate. Its payload is empty.
	driverAnswer byte = 0x04
	// driverEcho asks the peer to show that it holds the channel. Its
	// payload is a 16-byte nonce.
	driverEcho byte = 0x05
	// driverReady answers an echo and carries the echo's nonce.
	driverReady byte = 0x06
	// driverAbandoned is the last record an endpoint seals on a channel it
	// is about to destroy. Its payload is empty.
	driverAbandoned byte = 0x07
)

// epochCountSize is the length of an epoch opener's payload: the sender's
// count of application records, as a big-endian uint64.
const epochCountSize = 8

const (
	driverAADLabel        = "ake-record-driver-v1"
	handshakePurposeLabel = "ake-record-handshake-purpose-v1"
)

// controlFrame encodes a confirmation or a reply as a control frame.
func controlFrame(direction byte, value RekeyConfirmation) []byte {
	frame := make([]byte, 0, controlFrameSize)
	frame = append(frame, frameControl, direction)
	return append(frame, value.Marshal()...)
}

// ErrRebuildRequired reports that a Driver gave up on a rekey after its
// initiator had activated the new epoch: the responder did not follow before
// RekeyTimeout ended, or none of its records of the new epoch arrived. A
// Driver whose Channel has an in-band signer also reports it on the
// initiator after three aborted attempts in a row, of either kind: rekeys
// that keep failing are taken as a sign that the two ends do not hold the
// same keys. The Channel pair cannot continue. A Link that owns the Driver
// replaces the pair by itself; an application that uses a Driver directly
// zeroes it and builds a new pair from a fresh handshake marked
// PurposeNewChannel, in the way the package documentation describes. Seal,
// Receive, Tick, StartRekey and AddHandshake return it from then on. Epoch,
// ReceiveEpoch, NextSequence, Rekeying, Wake and Zero do not: the epochs and
// the number the next record would have had stay readable for a log line,
// Rekeying is false and Wake is the zero time.
var ErrRebuildRequired = errors.New("ake/record: channel pair must be rebuilt")

// ErrDriverRecord reports a record that authenticated, so the peer sealed
// it, but that carries no Driver record type or one this Driver does not
// know. It usually means the peer does not use a Driver, or uses a later
// one. Receive reports it in DriverOutput.Dropped, never as its error
// result. It matches no other error of this package; in particular it is
// not ErrMalformed, which is decided before a record is authenticated.
var ErrDriverRecord = errors.New("ake/record: not a known driver record")

// HandshakePurpose says what the initiator means a handshake for on a logical
// channel that already has a Channel pair. The record layer cannot tell the
// two apart: both handshakes carry the same roles and the same Binding.
type HandshakePurpose byte

const (
	// PurposeNewChannel says the handshake is for a new Channel pair, to
	// take the place of the one the two endpoints have, if any. It does not
	// tell the responder to destroy anything: a handshake proves who made
	// it and not when, so the old Channel goes only once the new one is
	// seen to be in use. A Link does that.
	PurposeNewChannel HandshakePurpose = 0x01
	// PurposeRekey asks the responder to add this handshake as a rekey
	// candidate of its existing Channel.
	PurposeRekey HandshakePurpose = 0x02
)

// String returns the purpose name. Unknown numeric values are formatted as
// HandshakePurpose(n).
func (p HandshakePurpose) String() string {
	switch p {
	case PurposeNewChannel:
		return "new channel"
	case PurposeRekey:
		return "rekey"
	default:
		return fmt.Sprintf("HandshakePurpose(%d)", byte(p))
	}
}

// SealHandshakePurpose seals the first record of a handshake so that it tells
// the responder what the handshake is for. The initiator calls it on the
// fresh Session before that Session is consumed by NewChannel, StageRekey or
// Driver.StartRekey, and sends the result with the InitialMessage. The record
// is a one-byte plaintext under a fixed associated-data label; the
// handshake's own key authenticates it.
//
// It returns an error wrapping ake.ErrUsage for a nil session or an unknown
// purpose, and otherwise what Session.Seal returns.
func SealHandshakePurpose(session *ake.Session, purpose HandshakePurpose) (nonce, ciphertext []byte, err error) {
	if session == nil {
		return nil, nil, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	if purpose != PurposeNewChannel && purpose != PurposeRekey {
		return nil, nil, fmt.Errorf("%w: unknown handshake purpose", ake.ErrUsage)
	}
	return session.Seal([]byte{byte(purpose)}, []byte(handshakePurposeLabel))
}

// OpenHandshakePurpose is the responder's counterpart of
// SealHandshakePurpose. It opens the handshake's first record on the
// PendingSession that Accept returned, which confirms the initiator, and
// returns the promoted Session with the purpose the initiator stated. For
// PurposeRekey pass the Session to Driver.AddHandshake or
// Channel.AddRekeyCandidate; for PurposeNewChannel create a new Driver or
// Channel from it beside the old one, and zero the old one only when a
// record that the peer sealed on the new one has opened. A Link carries out
// that replacement, with its own purpose record (SealLinkPurpose).
//
// A record that does not open returns the error of PendingSession.Open and
// leaves pending as that call does. A record that opens but does not carry
// exactly one known purpose byte returns ErrMalformed; the promoted Session
// is zeroed, because the peer holds the key and did not follow this framing.
// A nil pending returns an error wrapping ake.ErrUsage.
func OpenHandshakePurpose(pending *ake.PendingSession, nonce, ciphertext []byte) (*ake.Session, HandshakePurpose, error) {
	if pending == nil {
		return nil, 0, fmt.Errorf("%w: pending session required", ake.ErrUsage)
	}
	session, plaintext, err := pending.Open(nonce, ciphertext, []byte(handshakePurposeLabel))
	if err != nil {
		return nil, 0, err
	}
	if len(plaintext) != 1 || (HandshakePurpose(plaintext[0]) != PurposeNewChannel && HandshakePurpose(plaintext[0]) != PurposeRekey) {
		session.Zero()
		return nil, 0, fmt.Errorf("%w: handshake purpose record", ErrMalformed)
	}
	return session, HandshakePurpose(plaintext[0]), nil
}

// DriverOptions configures a Driver. ResendInterval and RekeyTimeout are
// required. RekeyInterval and RekeyAfterRecords schedule in-band rekeys and
// have effect only on a Driver whose Channel has an in-band signer
// (ChannelOptions.Signer): such a Driver runs in-band rekeys by itself, and
// no other Driver does. Both endpoints of a pair must have a signer or
// neither: a Driver without one does not answer its peer's in-band rekeys,
// whose attempts then abort until three in a row report
// DriverRebuildRequired.
type DriverOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// ResendInterval is how often the Driver repeats what a rekey is waiting
	// on: the initiator's confirmation until the reply verifies, and the
	// first record of a new epoch until the peer has followed. It is also the
	// shortest time between two retransmissions the responder makes in
	// answer to the initiator's. It must be positive.
	ResendInterval time.Duration
	// RekeyTimeout bounds each waiting state. The initiator aborts an attempt
	// whose reply has not verified after it, and reports DriverRebuildRequired
	// when the responder has not followed that long after activation; nothing
	// that arrives extends either. The responder keeps its first record of a
	// new epoch, to send again, until RekeyTimeout after it followed, which
	// nothing that arrives extends; where it follows into a later epoch
	// before then, that epoch's first record takes its place. The responder
	// destroys its candidates when no confirmation has named one by the time
	// its candidate timer holds; while an in-band answer of its is being made
	// and the answer's step has not expired, that waits. A handshake sets
	// that timer to RekeyTimeout after it, beside a commitment only on a
	// Driver that runs in-band rekeys. On such a Driver, an in-band answer
	// made anew moves the timer to RekeyTimeout after that answer, and an
	// in-band step that a Tick finds past its deadline moves it to that
	// deadline, each only where that is later; an answer sent again from the
	// cache does not move it. It must be greater than ResendInterval, and
	// should allow for several resends. Both endpoints should use the same
	// value: the responder keeps its first record only as long as its own
	// timeout, and an initiator that waits longer than that can ask for it in
	// vain.
	RekeyTimeout time.Duration
	// AAD is associated data bound into every record of this Driver, such as
	// a channel identifier. Both endpoints must use the same value. It may be
	// nil. The Driver copies it. It is at most 2^32 - 29 bytes, or 2^31 - 72
	// on a 32-bit platform: the Driver adds 28 bytes to it and seals every
	// record with the result as the aad of Channel.Seal, which takes at most
	// 2^32 - 1 bytes, or 2^31 - 44, so NewDriver refuses a longer AAD.
	AAD []byte
	// RekeyInterval is how long after the last completed rekey of either
	// kind, or after the first call that gave the Driver the time, an
	// in-band rekey becomes due on the channel initiator, once application
	// records have passed in either direction since. Zero means 2 minutes,
	// and NewDriver refuses a negative value. The responder takes it and
	// never starts a rekey: it answers the initiator's.
	RekeyInterval time.Duration
	// RekeyAfterRecords makes an in-band rekey due on the channel initiator
	// as soon as this many application records, those it sealed and those
	// it opened together, have passed since the last completed rekey, before
	// RekeyInterval ends. Zero means 2^20.
	RekeyAfterRecords uint64
}

// The defaults of DriverOptions.RekeyInterval and
// DriverOptions.RekeyAfterRecords.
const (
	defaultRekeyInterval     = 2 * time.Minute
	defaultRekeyAfterRecords = 1 << 20
)

// DriverEvent reports a change of rekey state.
//
// Each event has a name, which String returns and MarshalText writes, and
// the names are part of what a stored or logged DriverOutput holds, so they
// stay as they are: "none" for DriverNoEvent, "rekey completed" for
// DriverRekeyCompleted, "rekey aborted" for DriverRekeyAborted, "rebuild
// required" for DriverRebuildRequired, "in-band rekey completed" for
// DriverInbandRekeyCompleted and "in-band rekey aborted" for
// DriverInbandRekeyAborted.
//
// Later versions may add events. Give a switch over them a default case
// and treat an event it does not name as informational. UnmarshalText
// refuses a name it does not know with ErrMalformed, so a program that
// reads a stored or logged name must be at least as new as the one that
// wrote it.
type DriverEvent uint8

const (
	// DriverNoEvent means nothing to report.
	DriverNoEvent DriverEvent = iota
	// DriverRekeyCompleted means this endpoint has finished a rekey from a
	// handshake (StartRekey, AddHandshake). On the initiator both of its
	// directions are on the new epoch and another rekey may start. On the
	// responder it has activated the new epoch; its first record of that
	// epoch is among the records to send.
	DriverRekeyCompleted
	// DriverRekeyAborted means the initiator withdrew an attempt that
	// StartRekey started, whose reply did not verify in time. The current
	// epoch is unaffected. Start again with a fresh handshake when
	// convenient.
	DriverRekeyAborted
	// DriverRebuildRequired means the same as ErrRebuildRequired, which the
	// calls listed there return from then on.
	DriverRebuildRequired
	// DriverInbandRekeyCompleted means this endpoint has finished an in-band
	// rekey, which the Driver ran by itself, in the way DriverRekeyCompleted
	// describes for a rekey from a handshake. It asks nothing of the
	// application.
	DriverInbandRekeyCompleted
	// DriverInbandRekeyAborted means the initiator withdrew an in-band
	// attempt: its answer or the reply did not verify within RekeyTimeout,
	// or its signer failed. The current epoch is unaffected, and the Driver
	// starts the next attempt by itself, no sooner than one RekeyInterval
	// later. It asks nothing of the application.
	DriverInbandRekeyAborted

	// driverEvents is the number of events that have a name.
	driverEvents
)

// MarshalText returns the event as String gives it, so that a DriverOutput
// encodes its event as a name. A value that has no name is written as
// DriverEvent(n).
func (e DriverEvent) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// UnmarshalText reads what MarshalText wrote: an event's name, or
// DriverEvent(n) for any n from 0 to 255, also one that has a name. It
// returns an error matching ErrMalformed for anything else, and one
// matching ake.ErrUsage for a nil receiver, and leaves the event as it was.
// The error states the length of the text it refuses and quotes its first
// 32 bytes at most.
func (e *DriverEvent) UnmarshalText(text []byte) error {
	if e == nil {
		return fmt.Errorf("%w: nil DriverEvent", ake.ErrUsage)
	}
	for known := DriverNoEvent; known < driverEvents; known++ {
		if string(text) == known.String() {
			*e = known
			return nil
		}
	}
	n, ok := eventNumber(text, "DriverEvent")
	if !ok {
		return fmt.Errorf("%w: unknown DriverEvent %s", ErrMalformed, refusedText(text))
	}
	*e = DriverEvent(n)
	return nil
}

// eventNumber reads the form that an event without a name is written in,
// kind(n) with n in decimal as strconv writes it, and reports whether text
// has that form.
func eventNumber(text []byte, kind string) (uint8, bool) {
	digits, found := strings.CutPrefix(string(text), kind+"(")
	if !found {
		return 0, false
	}
	if digits, found = strings.CutSuffix(digits, ")"); !found {
		return 0, false
	}
	n, err := strconv.ParseUint(digits, 10, 8)
	if err != nil || strconv.FormatUint(n, 10) != digits {
		return 0, false
	}
	return uint8(n), true
}

// String returns the event name. Unknown numeric values are formatted as
// DriverEvent(n).
func (e DriverEvent) String() string {
	switch e {
	case DriverNoEvent:
		return "none"
	case DriverRekeyCompleted:
		return "rekey completed"
	case DriverRekeyAborted:
		return "rekey aborted"
	case DriverRebuildRequired:
		return "rebuild required"
	case DriverInbandRekeyCompleted:
		return "in-band rekey completed"
	case DriverInbandRekeyAborted:
		return "in-band rekey aborted"
	default:
		return fmt.Sprintf("DriverEvent(%d)", uint8(e))
	}
}

// DriverOutput is what a Driver call asks the application to do.
//
// It is a value to act on, not a record to store. Dropped holds an error,
// which no encoding carries, so an output with Dropped set does not survive
// encoding/json or encoding/gob: json writes the field as an empty object
// and cannot read that back, and gob refuses to encode the output. An
// output whose Dropped is nil passes through both. encoding/json/v2
// refuses to encode an output with Dropped set, and reads a nil Plaintext
// or Send of one without it back as an empty slice, so the output it reads
// back is not reflect.DeepEqual to the one it wrote. A caller that logs
// outputs records the text of Dropped itself, from its Error method.
type DriverOutput struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Plaintext is application data from the record Receive was given, valid
	// when Delivered is true. It may be empty. The caller owns it. Control
	// frames and epoch openers deliver nothing, and Delivered is false
	// whenever Dropped is set.
	Plaintext []byte
	Delivered bool
	// Send holds frames to transmit to the peer, in order. The caller owns
	// them. They may be sent on any path that reaches the peer's Receive.
	Send [][]byte
	// Event reports a change of rekey state made by this call.
	Event DriverEvent
	// Dropped is set by Receive when the frame it was given was not
	// accepted; Receive documents the reasons. Drop the frame and act on
	// the rest of the output all the same: it is valid, and may hold a
	// frame to send. Delivered implies that Dropped is nil. A nil Dropped
	// means the frame was accepted, not that anything was authenticated: a
	// control frame is not sealed, and one that is kept or not answered is
	// accepted silently. Whether the peer sealed the frame is what Opened
	// says. Dropped is nil in the output of every call other than Receive.
	Dropped error
	// Opened is set by Receive when the frame was a record that the peer
	// sealed and that authenticated in this call: application data, an
	// epoch opener, or a record whose content was then ignored, as one of
	// an unknown type is (Dropped is then ErrDriverRecord). Delivered
	// implies Opened. A control frame never sets it, since it is not
	// sealed, and neither does a record that did not open, which includes
	// every replay. It shows that the peer sealed that record on this
	// channel, not when: a record that was held back on the path opens for
	// as long as the replay window still admits its position.
	Opened bool
	// OpenedAt is the position of the record that set Opened: the zero tag,
	// since a Driver has none, and the direction, epoch and sequence number
	// of its header, which the record's authentication covers, so they are
	// the ones the peer sealed it at. For a record of application data the
	// position is what the peer's SealNumbered returned for it. OpenedAt is
	// the zero RecordPosition whenever Opened is false, and no record has
	// that position, since every record has a direction.
	OpenedAt RecordPosition
	// Lost is set by Receive on the record that opens a new epoch. It is the
	// number of application records the peer sealed before that epoch and
	// this endpoint never opened, counted since the last such report. They
	// will not arrive: whatever they carried must be sealed again by the
	// peer. Both counts run over the whole life of the channel, so a report
	// that could not be made at one rekey is included in the next.
	Lost uint64
	// LossUnknown is set once, by Receive or Tick, when this endpoint has
	// followed into a new epoch and the record that opens it, which states
	// the peer's count, has not opened within one RekeyTimeout. Records may
	// have been lost and the number is not known yet: that record reports it
	// in Lost if it still opens, and otherwise the next rekey does.
	LossUnknown bool
	// LossAnomaly is set, in place of Lost, when the peer states that it
	// sealed fewer application records than this endpoint opened. A peer
	// that follows this framing never does.
	LossAnomaly bool

	// The rest is for a Link that owns the Driver: inner is the record's
	// type and innerPayload its payload when the type is one of a Link's,
	// and inband what this call did with an in-band rekey.
	inner        byte
	innerPayload []byte
	inband       driverInbandSignal
	// job is the in-band step whose signature the output waits for, set by
	// tickStep and receiveStep and nil in every output a call of the
	// Driver's returns: the caller has it signed and finishes it
	// (inbandJob).
	job *inbandJob
}

type driverPhase uint8

const (
	driverIdle driverPhase = iota
	// driverAwaitingReply: the initiator staged an attempt and resends its
	// confirmation.
	driverAwaitingReply
	// driverAwaitingFollow: the initiator activated and retransmits its first
	// record of the new epoch until its receiving direction has followed.
	driverAwaitingFollow
	// driverAwaitingAnswer: the initiator started an in-band attempt and
	// resends its offer until an answer verifies.
	driverAwaitingAnswer
)

// Driver runs the rekey procedure of one endpoint of a Channel pair, so that
// an application does not write that state machine itself. It owns a Channel
// and frames what the two endpoints exchange. Every frame starts with a kind
// byte. A record frame carries one Channel record, whose plaintext starts
// with a type byte: application data, or the record that opens a new epoch.
// A control frame carries a rekey confirmation or the reply to it. Control
// frames are not sealed and take no place in the record sequence: the two
// values are public, and each proves itself by a tag that only a holder of
// the rekey inputs can compute, so a lost one is simply sent again, whatever
// has happened to the records around it. Both endpoints of a pair must use a
// Driver, with the same DriverOptions.AAD. What a Driver emits is for a
// Driver's Receive; it does not open with Channel.Open.
//
// A Driver does no I/O, starts no goroutine and reads no clock, with one
// exception: a call that has an in-band message signed gives the signer,
// whichever signer it is, a context that also ends at most RekeyTimeout of real
// time after the Driver made it, which it does inside the call, when it begins
// the step that signs, so that a signer that waits, and returns when its
// context ends, stops even when the application's timers run on the goroutine
// it holds up; the context's timer runs its callback on a goroutine of its own.
// The application passes every frame that arrives to Receive, starts a rekey
// with StartRekey on the channel initiator, passes each rekey handshake to
// AddHandshake on the responder, and calls Tick when the time that Wake
// reports has come. Each call returns the records to send and the plaintext
// to deliver. The current time is an argument of every call that needs it;
// pass a monotonic reading, since a clock that steps backwards only delays
// retransmissions and timeouts.
//
// Receive, StartRekey, AddHandshake and Tick can each change when the next
// Tick is due. Read Wake after any of them and set one timer from it. Where
// several goroutines make these calls, the one that owns the timer reads
// Wake again after each of them has returned; Wake is the current answer
// whatever order the calls' results are handled in. A Driver that runs
// in-band rekeys (below) has a timer from the start: read Wake once after
// NewDriver as well. On the initiator of such a Driver a Seal can change
// it too. While no attempt runs, the Seal that brings the application
// records to RekeyAfterRecords makes the rekey due at the earliest time
// the schedule allows: at once, or, after an aborted in-band attempt, one
// RekeyInterval after that abort. Read Wake after Seal, or let the timer
// the schedule already has, at most one RekeyInterval away, find the rekey
// due.
//
// The Driver carries out the rules that the package documentation gives the
// application: the initiator resends its confirmation until the reply
// verifies and aborts the attempt on RekeyTimeout; the responder keeps one
// confirmation that arrived before its handshake, the one with the highest
// attempt number, and offers it again after the next handshake; each endpoint
// keeps the bytes of its first record of a new epoch, the initiator
// retransmitting them until its receiving direction has followed and the
// responder retransmitting its own when the initiator's arrives again; and
// the responder destroys candidates that no confirmation names in time. It
// does not perform handshakes, and it does not retransmit application data.
// SPEC.md section 12 specifies its frames and its behavior.
//
// A Driver whose Channel has an in-band signer (ChannelOptions.Signer) also
// runs in-band rekeys by itself, with Channel.OfferInbandRekey,
// AnswerInbandRekey and CompleteInbandRekey, so that the keys of a busy channel
// change without a handshake and without the application. The initiator starts
// one when it is due by DriverOptions.RekeyInterval or RekeyAfterRecords, at a
// Tick or at the Receive of an application record, whose output then carries
// the offer, or the end of an attempt that ends in that step, or neither where
// another call ends the attempt while that one waits for the signer (Receive);
// Seal never starts one, and neither does a Receive whose output already
// reports an event when its record has opened, which leaves a rekey that came
// due meanwhile to the next Tick. It resends the offer, the same bytes, every
// ResendInterval until an answer verifies, and withdraws the attempt one
// RekeyTimeout after it started it (DriverInbandRekeyAborted), waiting one
// whole RekeyInterval before the next. The responder answers each offer, a
// repeated one with the same answer, and destroys the candidates no
// confirmation has named one RekeyTimeout after its answer, or later where
// DriverOptions.RekeyTimeout says (Channel.DiscardRekeyCandidates). From the
// confirmation on, an in-band rekey goes as one from a handshake does, and it
// ends in DriverInbandRekeyCompleted. Each endpoint verifies at most 4
// signatures within any ResendInterval that turn out not to be its peer's,
// and the responder encapsulates for at most one new offer a ResendInterval;
// an in-band frame beyond either limit is dropped unverified. StartRekey
// withdraws an in-band attempt that has not activated and starts its own.
//
// The limit on failed verifications counts signatures that fail: it bounds the
// work that frames with such signatures can cost once they pass the admission
// tag. A frame that the peer signed and whose public value is then refused
// costs a verification and counts toward neither limit; it takes a peer that
// misbehaves, or the use of its identity key or signer, to make one. The limit
// is a limit on the genuine frames too: a party that holds the current epoch's
// admission key, which is channel state, and can only add frames to the path,
// can keep it used up with forged signatures, so that the genuine offers or
// answers are dropped and the attempts abort. The channel then goes on under
// its current keys until the third abort in a row reports
// DriverRebuildRequired. Such a party delays a rekey and cannot complete one:
// it holds no signing key.
//
// A direction stopped by a gap of more than MaxSkip records resumes at the
// next rekey: the confirmation and the reply do not cross the stopped
// direction as records, and the new epoch starts its sequence again. The
// records lost in the old epoch stay lost, and the Driver reports how many
// application records they were: the record that opens an epoch carries the
// sender's count, and the receiver's output has the difference in Lost. If
// that record has not opened one RekeyTimeout after the receiver followed,
// the output says LossUnknown, and the number comes in Lost when that record
// opens, or else at the next rekey.
//
// A rekey also drops what was still in flight on the old epoch. Once the
// receiver has followed, a record of the old epoch that arrives late is
// reported in Dropped with an error matching ErrEpoch, and it will never
// open: sending the same frame again cannot help. The sender is not told. An
// application that needs such a message delivered seals its plaintext again
// after the rekey, on whatever evidence of loss it has of its own.
//
// With ChannelOptions.StrictOrder the application must transmit record
// frames in the order they were produced, counting both what Seal returns
// and what every output holds in Send, and the transport must deliver them
// in that order. The record that opens a new epoch is sealed inside Receive,
// and a data record sealed by another goroutine just after it must not
// overtake it on the wire: a record that arrives ahead of its predecessor is
// refused, and if it is not sent again the direction stops until the next
// rekey. Control frames are not records and may be sent in any order.
//
// A responder that has answered a confirmation is committed and stays so
// until it follows the initiator or a later attempt supersedes that one,
// however long that takes: an initiator that vanished mid-attempt leaves it
// committed indefinitely, with Rekeying true and no timer. That is not a
// fault. The channel keeps working on the current epoch in both directions,
// and the initiator's next attempt, whenever it comes, releases the
// commitment. Waiting costs the responder nothing but the memory of the
// candidates it still holds. It is the commitment that has no timer: on a
// Driver that runs in-band rekeys the timer of the candidates runs on
// beside it and destroys those no confirmation has named
// (Channel.DiscardRekeyCandidates), and leaves the commitment. A handshake sets
// the timer to one RekeyTimeout after it; an in-band answer made anew moves it
// to one RekeyTimeout after that answer, and a step that expires to that step's
// deadline, each where that is later; an answer sent again from the cache does
// not move it.
//
// A Driver is the way to rekey a Channel pair. It is built on six Channel
// methods (StageRekey, AddRekeyCandidate, AcceptRekeyConfirmation,
// VerifyRekeyConfirmation, ActivateRekey and AbortRekey) and, for in-band
// rekeys, on four more (OfferInbandRekey, AnswerInbandRekey,
// CompleteInbandRekey and DiscardRekeyCandidates); use those directly only
// for a framing of your own.
//
// All methods are safe for concurrent use. Seal may run concurrently with
// Receive; the other calls run one at a time, except that a call that has an
// in-band message signed or verified lets the others run while the signer or
// the verification does: a slow signer holds up no Seal and no Receive of a
// record on another goroutine. It does hold up the call that has it sign: a
// Tick, the Receive of the application record that made a rekey due, which
// returns that record only when the signer has returned (Receive), or, on the
// responder, the Receive of an offer, whose answer it signs. One in-band
// message is signed or verified at a time, and an in-band frame that arrives
// meanwhile is dropped. The signer's context ends at Zero, at the rekey timeout
// of the step it signs for, as the first Tick that finds that timeout passed
// sees it, and at most RekeyTimeout of real time after the Driver made that
// context, when it began the step inside the call: the time the call waited for
// the Driver's lock before that is not part of it. The step's deadlines are
// counted from the time that call was given, so a slow signer uses up part of
// them. No second step starts until a step whose attempt has ended has returned
// from its signer. On the initiator each due time that passes meanwhile counts
// as an aborted in-band attempt, so that a signer that never returns leads
// there to DriverRebuildRequired after three; a Tick that finds one or more due
// times passed counts one abort, as a late Tick starts one attempt. On the
// responder, which has no attempts to abort, the reservation of such a step and
// the candidates no confirmation has named are destroyed by the Tick that finds
// the step's deadline passed, or later when a handshake candidate's deadline is
// later. A Driver must not be copied. A copy, which go vet's copylocks check
// reports, is another handle on the same state: Zero through either closes
// both.
type Driver struct {
	_ noCopy
	_ [0]func()

	// The state, which NewDriver sets and nothing replaces, and nil in a
	// Driver that NewDriver did not return.
	*driverState
}

// driverState is every field of a Driver: its locks, its flags, the rekey
// it runs and its loss counts. A Driver holds it behind one pointer, so
// that fmt, which prints the fields of a Driver it reaches through a
// caller's field that is not exported without calling its Format, prints an
// address in their place and reads nothing that a call changes.
type driverState struct {
	ch        *Channel
	initiator bool
	resend    time.Duration
	timeout   time.Duration
	aad       []byte
	// link is set once, before first use, when a Link owns this Driver: the
	// record types 0x04 to 0x07 are then passed up to it and not refused.
	link bool

	// inband is set when the Channel has an in-band signer: the Driver then
	// runs in-band rekeys, on the schedule of interval and afterRecords, and
	// the signer's calls get contexts derived from ctx, which cancel ends at
	// Zero. None of them changes after NewDriver.
	inband       bool
	interval     time.Duration
	afterRecords uint64
	ctx          context.Context
	cancel       context.CancelFunc

	closed atomic.Bool
	failed atomic.Bool
	// receiveOnly is set once, by retire, on the Driver of a channel a Link
	// replaced: it opens, counts and delivers records, and sends nothing.
	receiveOnly atomic.Bool

	// traffic counts the application records sealed and opened since the
	// last completed rekey, for the in-band schedule, up to afterRecords
	// (countTraffic). Seal adds to it under sealMu alone, so it is atomic.
	traffic atomic.Uint64

	// sealMu keeps the first record of a new epoch first: activation and the
	// sealing of that record happen under it, and so does every other Seal.
	// It is acquired after mu, never before.
	sealMu sync.Mutex

	mu sync.Mutex

	// Initiator.
	phase        driverPhase
	confirmation RekeyConfirmation
	deadline     time.Time
	nextResend   time.Time

	// In-band rekeys, guarded by mu (driver_inband.go). The initiator's
	// attempt in progress is in-band when attemptInband is set, and
	// offerFrame is the frame of its offer once signed. attempts counts the
	// ends of
	// attempts, completed, aborted or withdrawn, so that a call that ran
	// without mu can tell that the attempt it worked for has ended. op is the
	// in-band call running without mu, if any.
	attemptInband bool
	offerFrame    []byte
	attempts      uint64
	op            *inbandOp
	// preAnswer is set, by a Link, on the Driver of its own attempt until
	// the answer that the attempt's channel begins with has opened: no
	// in-band rekey is due meanwhile (setPreAnswer).
	preAnswer bool
	inbandDriverSchedule
	inbandDriverLimits
	inbandDriverResponder
	// aborts counts the attempts of either kind aborted in a row, with a
	// signer only.
	aborts int

	// Both roles: the kept first record of the newest epoch.
	first []byte

	// Responder. candidateDeadline is when the candidates no confirmation
	// has named are destroyed, and it is a timer only while candidateArmed is
	// set: the time itself can be the zero time or one before it.
	kept              RekeyConfirmation
	keptLive          bool
	replied           RekeyConfirmation
	lastReply         time.Time
	committed         bool
	candidateDeadline time.Time
	candidateArmed    bool
	firstUntil        time.Time
	firstResent       time.Time

	// appSealed counts the application records sealed over the whole life of
	// the channel. Guarded by sealMu.
	appSealed uint64

	// Loss accounting for the receiving direction, guarded by mu. appOpened
	// counts application deliveries across all epochs, and cumPrev is its
	// value on entry to the receiving epoch. reportedSent and reportedOpened
	// are the two cumulative counts at the last opener that was processed.
	// openerPending is set from following into an epoch until its opener
	// opens, and unknownRaised once LossUnknown has been reported for it.
	recvEpoch      uint32
	appOpened      uint64
	cumPrev        uint64
	reportedSent   uint64
	reportedOpened uint64
	openerPending  bool
	unknownRaised  bool
	openerDeadline time.Time
}

// NewDriver returns a Driver that owns channel. The caller must not use
// channel directly afterwards. The role is the Channel's.
//
// channel must be at epoch 0 in both directions with no rekey under way: no
// transition staged or committed (StageRekey, CompleteInbandRekey,
// AcceptRekeyConfirmation), no in-band offer outstanding or being made
// (OfferInbandRekey), and no candidate held or answer being made
// (AddRekeyCandidate, AnswerInbandRekey). Records it sealed and opened
// before do not matter, except that the Driver's records continue their
// sequence numbers, and neither does an attempt that AbortRekey ended.
// A Driver starts idle, with no attempt, no commitment and no loss report
// pending: it could not finish a rekey the Channel had begun, and it
// expects an epoch opener in every epoch after the first.
//
// A channel with an in-band signer (ChannelOptions.Signer) makes a Driver
// that runs in-band rekeys by itself on DriverOptions.RekeyInterval and
// DriverOptions.RekeyAfterRecords, as the Driver type describes. On the
// channel initiator such a Driver has a timer from the start, so read Wake
// once after NewDriver. The peer's Driver must have a signer as well.
//
// A Driver adds nothing to the Channel's initial keys. A responder whose
// one-time-prekey store is rolled back, and which accepts a recorded
// handshake a second time, builds the same Channel and Driver again and
// seals from epoch and sequence zero under message keys it has already used,
// each record with a fresh IV, and opens again the records recorded from the
// first one (see NewChannel). Only a Link salts the keys of each channel
// against that.
//
// It returns an error wrapping ake.ErrUsage for a nil channel, a
// ResendInterval that is not positive, a RekeyTimeout that is not greater
// than ResendInterval, a negative RekeyInterval, or an AAD longer than
// DriverOptions.AAD allows, with which no record could be sealed, and
// ErrClosed for a channel that has been zeroed. It also returns an error
// wrapping ake.ErrUsage for a live channel that has left epoch 0 or has a
// rekey under way. On error the caller still owns channel.
func NewDriver(channel *Channel, opts DriverOptions) (*Driver, error) {
	if channel == nil {
		return nil, fmt.Errorf("%w: channel required", ake.ErrUsage)
	}
	if opts.ResendInterval <= 0 {
		return nil, fmt.Errorf("%w: resend interval must be positive", ake.ErrUsage)
	}
	if opts.RekeyTimeout <= opts.ResendInterval {
		return nil, fmt.Errorf("%w: rekey timeout must be greater than the resend interval", ake.ErrUsage)
	}
	if opts.RekeyInterval < 0 {
		return nil, fmt.Errorf("%w: rekey interval must not be negative", ake.ErrUsage)
	}
	// The AAD is judged by its length alone, before it is read: framed under
	// the Driver's label it is the aad of every record, and Channel.Seal
	// would refuse every one.
	if driverAADTooLong(len(opts.AAD)) {
		return nil, fmt.Errorf("%w: AAD is %d bytes, maximum %d", ake.ErrUsage, len(opts.AAD), maxDriverAAD)
	}
	// The Driver below starts idle, at receive epoch 0 and holding nothing,
	// which matches a Channel at epoch 0 with no rekey under way and no
	// other.
	if err := channel.untouchedByRekey(); err != nil {
		return nil, err
	}
	aad, err := ake.BuildAAD([]byte(driverAADLabel), opts.AAD)
	if err != nil {
		return nil, err
	}
	d := &driverState{
		ch:           channel,
		initiator:    channel.role == ake.RoleInitiator,
		resend:       opts.ResendInterval,
		timeout:      opts.RekeyTimeout,
		aad:          aad,
		inband:       channel.signing != nil,
		interval:     cmp.Or(opts.RekeyInterval, defaultRekeyInterval),
		afterRecords: cmp.Or(opts.RekeyAfterRecords, defaultRekeyAfterRecords),
	}
	if d.inband {
		// Each in-band step's context derives from this one, which ends at
		// Zero. Neither starts a goroutine or a timer.
		d.ctx, d.cancel = context.WithCancel(context.Background())
	}
	return &Driver{driverState: d}, nil
}

var errNilDriver = fmt.Errorf("%w: nil or uninitialized Driver", ake.ErrUsage)

var errDriverDataExhausted = fmt.Errorf("%w: Driver lifetime application count exhausted", ErrExhausted)

// usable returns the error every call starts with, if any.
func (d *Driver) usable() error {
	switch {
	case d == nil || d.driverState == nil:
		return errNilDriver
	case d.closed.Load():
		return ErrClosed
	case d.failed.Load():
		return ErrRebuildRequired
	}
	return nil
}

// seal seals one typed record and returns it as a record frame. The caller
// holds sealMu. A Driver in receive-only mode (retire) seals nothing.
func (d *Driver) seal(kind byte, payload []byte) ([]byte, error) {
	if d.receiveOnly.Load() {
		return nil, errReceiveOnly
	}
	if kind == driverData && d.appSealed == math.MaxUint64 {
		return nil, errDriverDataExhausted
	}
	plaintext := make([]byte, 1+len(payload))
	plaintext[0] = kind
	copy(plaintext[1:], payload)
	wire, err := d.ch.Seal(plaintext, d.aad)
	clear(plaintext)
	if err != nil {
		return nil, err
	}
	if kind == driverData {
		d.appSealed++
		d.countTraffic()
	}
	frame := make([]byte, 0, 1+len(wire))
	frame = append(frame, frameRecord)
	return append(frame, wire...), nil
}

// countTraffic counts one application record, sealed or opened, for the
// in-band schedule. The count stops at afterRecords, at which a rekey is due
// whatever passes after it, so that the sends and the deliveries together,
// each with a lifetime limit of its own, never carry it past the largest
// number and back under afterRecords. Seal counts holding sealMu and
// Receive holding mu, so the step is a compare-and-swap.
func (d *Driver) countTraffic() {
	if !d.inband {
		return
	}
	for {
		traffic := d.traffic.Load()
		if traffic >= d.afterRecords || d.traffic.CompareAndSwap(traffic, traffic+1) {
			return
		}
	}
}

// sealInner seals a record of one of the Link's types and returns it as a
// record frame.
func (d *Driver) sealInner(kind byte, payload []byte) ([]byte, error) {
	if err := d.usable(); err != nil {
		return nil, err
	}
	d.sealMu.Lock()
	defer d.sealMu.Unlock()
	// Tick and Zero synchronize terminal transitions with sealMu. A call
	// that waited behind either must not continue into the Channel after the
	// Driver became unusable.
	if err := d.usable(); err != nil {
		return nil, err
	}
	return d.seal(kind, payload)
}

// uncountData takes back the count of one application record that opened
// and that the Link then did not deliver. A record that is not delivered
// must not count as received, or the next loss report would be one short.
func (d *Driver) uncountData() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.appOpened > d.cumPrev {
		d.appOpened--
	}
}

// awaitingReply reports whether the initiator's confirmation is still
// unanswered, which is for as long as a Link retransmits the rekey
// handshake.
func (d *Driver) awaitingReply() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.initiator && d.phase == driverAwaitingReply
}

// Seal seals plaintext as application data and returns the frame to send:
// pass it to the peer's Receive. It is not a Channel record and does not
// open with Channel.Open. The frame is len(plaintext) + 44 bytes: the frame
// kind, the record type and the record's 42. It returns what Channel.Seal
// returns, ErrClosed after Zero, ErrRebuildRequired after a
// DriverRebuildRequired event, and an error wrapping ake.ErrUsage on a nil
// Driver and, before anything is derived, for a plaintext that one record
// cannot carry: one byte short of what Channel.Seal accepts, or longer than
// an int holds less the frame's 44 bytes. That plaintext is refused on a
// Driver of any state, as Channel.Seal refuses it, and only a nil Driver
// is reported first.
//
// After 2^64 - 1 application frames across all sending epochs, Seal returns
// an error matching ErrExhausted without sealing or taking a sequence number.
// To send more application data in that direction, build a new Driver pair
// from a fresh handshake. Rekeying preserves the lifetime count.
func (d *Driver) Seal(plaintext []byte) ([]byte, error) {
	if d == nil || d.driverState == nil {
		return nil, errNilDriver
	}
	if !sealable(len(plaintext), driverTypeSize, driverFrameKindSize) {
		return nil, errTooLarge
	}
	if err := d.usable(); err != nil {
		return nil, err
	}
	d.sealMu.Lock()
	defer d.sealMu.Unlock()
	if err := d.usable(); err != nil {
		return nil, err
	}
	return d.seal(driverData, plaintext)
}

// SealNumbered seals plaintext exactly as Seal does and also returns the
// position of the record it sealed: the zero tag, since a Driver has none,
// and the direction, the sending epoch and the sequence number its record
// header carries. The record's authentication covers its header, and
// DriverOutput.OpenedAt at the peer reports this same position when the
// record opens there. A Driver numbers each epoch's records from zero, and
// a new Driver for a rebuilt channel numbers its epochs from zero again.
//
// It returns what Seal returns, in the same cases, and the zero
// RecordPosition with every error.
func (d *Driver) SealNumbered(plaintext []byte) (frame []byte, pos RecordPosition, err error) {
	frame, err = d.Seal(plaintext)
	if err != nil {
		return nil, RecordPosition{}, err
	}
	return frame, recordPosition(ChannelTag{}, frame), nil
}

// activate switches the sending direction to the staged epoch and seals the
// record that opens it, as one step with respect to Seal, so that the kept
// record is the first of the epoch. The caller holds mu. A Driver in
// receive-only mode (retire), which retire sets holding mu and sealMu,
// activates nothing: the check is made here, right before the activation.
func (d *Driver) activate() error {
	d.sealMu.Lock()
	defer d.sealMu.Unlock()
	if d.receiveOnly.Load() {
		return errReceiveOnly
	}
	if _, err := d.ch.ActivateRekey(); err != nil {
		return err
	}
	// The opener states how many application records this endpoint has
	// sealed on the channel so far, all of them in earlier epochs, so that
	// the receiver can report the ones that never came.
	var count [epochCountSize]byte
	binary.BigEndian.PutUint64(count[:], d.appSealed)
	first, err := d.seal(driverEpoch, count[:])
	if err != nil {
		return err
	}
	d.first = first
	return nil
}

// Receive takes one frame from the peer. Application data is returned in the
// output with Delivered set; a control frame or an epoch opener advances the
// rekey and delivers nothing. The output may hold frames to send in either
// case.
//
// A frame that is not accepted is not an error of the call. Receive returns
// a nil error and says why in DriverOutput.Dropped. For a record frame that
// is the error of Channel.Open, with the meaning it has there, for a record
// that did not open, and ErrDriverRecord for one that opened but has no type
// or a type this Driver does not know. Drop the record and act on the rest
// of the output, which may hold a retransmission: that is how the responder
// answers an initiator that is still waiting. The content of a record
// refused with ErrDriverRecord is ignored, but the record did open and
// counts as a record of its epoch like any other: it takes its place in the
// replay window, and if it is the first to open on the next epoch the
// responder follows, so such an output can also carry an Event and a frame
// to send.
//
// After 2^64 - 1 application records across all receiving epochs, a further
// authenticated application record sets Opened and sets Dropped to an error
// matching ErrExhausted. It occupies its replay position and can advance the
// rekey, but delivers no plaintext. Control records and the reverse direction
// still work. Further application deliveries in that direction need a fresh
// Driver pair. ErrExhausted with Opened false retains the meaning of
// Channel.Open.
//
// For a control frame, and for a frame of no known kind, nothing has been
// authenticated when the reason is decided. ErrMalformed means an empty
// frame, an unknown kind, a control frame of the wrong length or direction,
// or one sent to the role that sends it. ErrRekeyConfirmation means a
// confirmation or reply that can never apply here: stale, altered, or for
// another attempt. A confirmation that arrived before its handshake and is
// kept, a repeat that is not answered because the last answer is less than
// one ResendInterval old, and a reply when none is awaited are accepted
// silently, with Dropped nil.
//
// A Driver that runs in-band rekeys also takes the two in-band kinds: an
// offer on the responder, whose answer the output holds, and an answer on
// the initiator, whose confirmation the output holds. One of the wrong
// length, or sent to the role that sends it, is malformed. Any other that is
// refused is reported with the error of AnswerInbandRekey or
// CompleteInbandRekey, or with one matching ErrRekeyState when it is held
// back unverified: by the limits on in-band work, or because another
// in-band message is being signed or verified. An answer when none is
// awaited is ignored, and a repeated offer draws its answer again at most
// once per resend interval; both are accepted silently. An application
// record that opens when an in-band rekey is due starts it, and the output that
// delivers the record holds the offer, or, where that attempt ends at once, as
// one whose offer's keys cannot be drawn or whose signer fails does, the end of
// that attempt, and neither where no epoch or attempt number is left for it.
// That Receive waits for the signer of the offer, without the Driver's lock,
// and returns the record only when the signer has returned: with a signer that
// takes long, as one that asks a key service can, the goroutine that receives
// is held up for that long, while calls on other goroutines go on. Where a
// StartRekey, or a Tick at the attempt's deadline, on another goroutine ends
// the attempt meanwhile, the output holds neither the offer nor that end and
// still delivers the record: that Tick reports the end of the attempt in its
// own output, and StartRekey reports none. The signer's context ends at most
// RekeyTimeout from the start of the step, which bounds the signer's call
// where the signer heeds its context, and nothing else: the draw of the
// offer's keys, which does not take the context, comes before the signer,
// and the Error method of an error the signer returns is called after it. If
// the signer panics, the panic ends the Receive: the record has taken its
// place in the replay window, its plaintext is not returned, and it does not
// open again. An output that already has an event when the record has
// opened starts no rekey: one that came due while such an output was made, as a
// Seal on another goroutine can make one, starts at the next Tick, which Wake
// says is due, or at the Receive of an application record that comes before it.
//
// The error result is for a Driver that cannot be used: ErrClosed after
// Zero, ErrRebuildRequired after a DriverRebuildRequired event, and an error
// wrapping ake.ErrUsage on a nil Driver. The output is then empty, also for
// a Driver that became unusable while this call had an in-band frame's
// message signed or verified, with one exception: when it became unusable
// while the call had an offer signed after an application record opened,
// the output still delivers that record, without the offer.
func (d *Driver) Receive(now time.Time, record []byte) (DriverOutput, error) {
	out, err := d.receiveStep(now, record)
	if err != nil {
		return out, err
	}
	// The signer runs without mu, and what it signed is installed after the
	// step's reservation is checked again. An output that waits for an
	// answer's signature holds nothing else, and one that waits for an
	// offer's holds the record that made the rekey due.
	err = d.completeStep(&out)
	return out, err
}

// receiveStep is Receive up to the signer of an in-band message: everything
// Receive does but the signature of an offer that an application record made
// due, or of the answer to an offer, which the output then waits for
// (DriverOutput.job). The caller has it signed and finishes the step
// (finishStep), or abandons it (abandonStep). A Link, which owns the Driver,
// calls it holding its lock, and releases that lock around the signer alone.
func (d *Driver) receiveStep(now time.Time, record []byte) (DriverOutput, error) {
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Again under the lock: a Zero that finished while this call waited for
	// it is reported as the error, not in the output.
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.startSchedule(now)
	var out DriverOutput
	if len(record) == 0 {
		out.Dropped = fmt.Errorf("%w: empty frame", ErrMalformed)
		return out, nil
	}
	switch kind := record[0]; {
	case kind == frameRecord:
	case d.receiveOnly.Load():
		// A Driver of a replaced channel takes records only (retire).
		out.Dropped = errReceiveOnly
		return out, nil
	case kind == frameControl:
		out.Dropped = d.controlIn(now, record, &out)
		return out, nil
	case d.inband && (kind == frameInbandOffer || kind == frameInbandAnswer):
		return d.inbandIn(now, record)
	default:
		out.Dropped = fmt.Errorf("%w: unknown frame kind", ErrMalformed)
		return out, nil
	}
	plaintext, err := d.ch.Open(record[1:], d.aad)
	if err != nil {
		// Once this responder has followed, the initiator's retransmitted
		// first record is refused as a replay, or as too old. That refusal
		// is the only sign that the initiator has not followed yet.
		// The header that decides such a refusal is not authenticated, so it
		// never extends how long the record is kept.
		d.expireFirst(now)
		if !d.initiator && d.first != nil && (errors.Is(err, ErrReplay) || errors.Is(err, ErrTooOld)) {
			if !now.Before(d.firstResent.Add(d.resend)) {
				d.firstResent = now
				out.Send = append(out.Send, append([]byte(nil), d.first...))
			}
		}
		out.Dropped = err
		return out, nil
	}
	// A record that opens on a later epoch than the last one closes the count
	// of the epoch it leaves: nothing of that epoch opens from here on.
	if epoch, epochErr := d.ch.ReceiveEpoch(); epochErr == nil && epoch != d.recvEpoch {
		d.recvEpoch = epoch
		d.cumPrev = d.appOpened
		d.openerPending, d.unknownRaised = true, false
		d.openerDeadline = now.Add(d.timeout)
	}
	out.Opened, out.OpenedAt = true, recordPosition(ChannelTag{}, record)
	if len(plaintext) == 0 {
		out.Dropped = fmt.Errorf("%w: record without a type", ErrDriverRecord)
	} else {
		payload := plaintext[1:]
		switch kind := plaintext[0]; {
		case kind == driverData:
			if d.appOpened == math.MaxUint64 {
				clear(plaintext)
				out.Dropped = errDriverDataExhausted
				break
			}
			d.appOpened++
			d.countTraffic()
			out.Plaintext, out.Delivered = payload, true
		case kind == driverEpoch:
			d.lossReport(payload, &out)
		case d.link && kind >= driverAnswer && kind <= driverAbandoned:
			out.inner, out.innerPayload = kind, payload
		default:
			out.Dropped = fmt.Errorf("%w: unknown record type", ErrDriverRecord)
		}
	}
	// Decided after the record was read: an opener that arrives late states
	// the count, and the same output must not also call it unknown.
	d.lossUnknown(now, &out)
	if d.receiveOnly.Load() {
		// No follow, no activation and no rekey on a replaced channel: the
		// record is opened, counted and delivered, and that is all.
		return out, nil
	}
	d.afterOpen(now, &out)
	if driverAfterOpen != nil {
		driverAfterOpen(d)
	}
	// An application record that opened starts an in-band rekey that is
	// due; this output carries the offer, or the end of an attempt that ends
	// in this step, and neither where a StartRekey or a Tick ends the attempt
	// while the signer runs without mu (Receive). An output that reports an
	// event starts none: it has one event, and the end of an attempt whose
	// offer failed would take the place of the completion it reports, where a
	// Seal on another goroutine made the next rekey due right after it. That
	// rekey is left to the next Tick, which Wake says is due, or to the
	// Receive of an application record that comes before it.
	if out.Delivered && out.Event == DriverNoEvent {
		if _, err := d.startDue(now, &out); err != nil {
			// The record has opened and is counted: it is delivered beside
			// the error, without an offer.
			return out, err
		}
	}
	return out, nil
}

// driverAfterOpen, when it is set, runs in receiveStep, which holds mu,
// after a record that opened has been taken, the completion of a rekey
// included, and before the Driver looks whether an in-band rekey is due.
// Nothing sets it outside this package's tests, which use it to seal at
// that moment, as a Seal on another goroutine can.
var driverAfterOpen func(d *Driver)

// controlIn handles a control frame and returns why it was dropped, if it
// was. A control frame is not sealed and anyone on the path can send one:
// everything here is decided on public values, and only the tag inside,
// which the Channel checks against keys the sender must hold, makes one
// count. The caller holds mu.
func (d *Driver) controlIn(now time.Time, frame []byte, out *DriverOutput) error {
	if len(frame) != controlFrameSize {
		return fmt.Errorf("%w: control frame of the wrong length", ErrMalformed)
	}
	value, err := UnmarshalRekeyConfirmation(frame[2:])
	if err != nil {
		return fmt.Errorf("%w: control frame", ErrMalformed)
	}
	switch frame[1] {
	case controlConfirmation:
		if d.initiator {
			return fmt.Errorf("%w: confirmation sent to the initiator", ErrMalformed)
		}
		return d.offer(now, value, out)
	case controlReply:
		if !d.initiator {
			return fmt.Errorf("%w: reply sent to the responder", ErrMalformed)
		}
		return d.reply(now, value, out)
	default:
		return fmt.Errorf("%w: unknown control frame direction", ErrMalformed)
	}
}

// offer passes a confirmation to the responder's Channel and applies the
// keeping rule to the result. It returns nil for a confirmation that was
// accepted or kept, and the Channel's error for one that can never apply.
// The caller holds mu.
func (d *Driver) offer(now time.Time, confirmation RekeyConfirmation, out *DriverOutput) error {
	reply, inband, err := d.ch.acceptRekeyConfirmation(confirmation)
	switch {
	case err == nil:
		// The initiator repeats its confirmation until the reply reaches
		// it, and anyone who saw the confirmation can repeat it too. A
		// repeat of the one already answered draws the reply at most once
		// per resend interval.
		if d.keptLive && d.kept == confirmation {
			d.keptLive = false
		}
		if d.committed && d.replied == confirmation {
			// A repeat changes nothing but, at most once a resend interval,
			// sends the stored reply again.
			if now.Before(d.lastReply.Add(d.resend)) {
				return nil
			}
			d.lastReply = now
			out.Send = append(out.Send, controlFrame(controlReply, reply))
			return nil
		}
		d.committed = true
		if !d.inband {
			d.clearCandidateTimer()
		}
		// With in-band rekeys the candidate timer goes on beside the
		// commitment, for a candidate it keeps, and DiscardRekeyCandidates
		// keeps the commitment. Whether the commitment is in-band is what
		// the Channel matched the confirmation to: a handshake candidate's
		// root gives the tags of every attempt number, so the confirmation's
		// epoch and attempt number do not tell the two kinds apart, and the
		// Channel can hold the candidate of an answer before this Driver has
		// taken that answer (finishStep).
		d.commitmentInband = inband
		d.replied, d.lastReply = confirmation, now
		out.Send = append(out.Send, controlFrame(controlReply, reply))
		return nil
	case errors.Is(err, ErrRekeyUnmatched):
		// The kept slot is not authenticated: a forged control frame with a
		// higher attempt number takes it from the initiator's early
		// confirmation, and the rekey then completes on the initiator's next
		// resend, which matches once the handshake is staged and which the
		// initiator times from its last send of the confirmation, not from
		// the staging of the handshake: at most one ResendInterval later
		// than it would have, if that resend arrives, and one more for each
		// resend lost.
		if !d.keptLive || confirmation.Attempt > d.kept.Attempt {
			d.kept, d.keptLive = confirmation, true
		}
		return nil
	case errors.Is(err, ErrRekeyConfirmation):
		if d.keptLive && d.kept == confirmation {
			d.keptLive = false
		}
	}
	return err
}

// reply handles the responder's reply on the initiator. A reply that arrives
// when none is awaited, such as a repeat of one already verified, is ignored.
// The caller holds mu.
func (d *Driver) reply(now time.Time, reply RekeyConfirmation, out *DriverOutput) error {
	if d.phase != driverAwaitingReply {
		return nil
	}
	if err := d.ch.VerifyRekeyConfirmation(reply); err != nil {
		return err
	}
	if err := d.activate(); err != nil {
		return err
	}
	d.phase = driverAwaitingFollow
	d.deadline = now.Add(d.timeout)
	d.nextResend = now.Add(d.resend)
	out.Send = append(out.Send, append([]byte(nil), d.first...))
	return nil
}

// lossReport reads the count an epoch opener carries and reports what this
// endpoint did not receive. The opener states how many application records
// the peer had sealed on the channel before the epoch it opens. Both that
// count and this endpoint's own run over the whole life of the channel, so
// an opener that never arrived is made up for by the next one. Only the
// first opener of an epoch is read, and a payload of another length says
// nothing. The caller holds mu.
func (d *Driver) lossReport(payload []byte, out *DriverOutput) {
	if !d.openerPending || len(payload) != epochCountSize {
		return
	}
	d.openerPending = false
	sent := binary.BigEndian.Uint64(payload)
	if sent < d.reportedSent || sent-d.reportedSent < d.cumPrev-d.reportedOpened {
		// More opened than the peer says it sealed. Reported, not clamped.
		out.LossAnomaly = true
	} else {
		out.Lost = (sent - d.reportedSent) - (d.cumPrev - d.reportedOpened)
	}
	d.reportedSent, d.reportedOpened = sent, d.cumPrev
}

// lossUnknown reports, once per epoch, that this endpoint followed into a new
// receiving epoch and the opener that states the peer's count has not opened
// within one RekeyTimeout. The caller holds mu.
func (d *Driver) lossUnknown(now time.Time, out *DriverOutput) {
	if d.openerPending && !d.unknownRaised && !now.Before(d.openerDeadline) {
		d.unknownRaised = true
		out.LossUnknown = true
	}
}

// expireFirst stops the responder keeping its first record of the newest
// epoch once RekeyTimeout has passed since it followed. The caller holds mu.
func (d *Driver) expireFirst(now time.Time) {
	if !d.initiator && d.first != nil && !now.Before(d.firstUntil) {
		clear(d.first)
		d.first = nil
	}
}

// afterOpen looks at the epochs after a record has opened: the responder
// follows the initiator into a new epoch, and the initiator learns that the
// responder has followed. The caller holds mu.
func (d *Driver) afterOpen(now time.Time, out *DriverOutput) {
	send, err := d.ch.Epoch()
	if err != nil {
		return
	}
	receive, err := d.ch.ReceiveEpoch()
	if err != nil {
		return
	}
	if d.initiator {
		if d.phase == driverAwaitingFollow && receive == send {
			d.phase = driverIdle
			clear(d.first)
			d.first = nil
			d.rekeyCompleted(now, d.attemptInband, out)
		}
		return
	}
	if receive != send+1 {
		return
	}
	if err := d.activate(); err != nil {
		return
	}
	d.committed = false
	d.keptLive = false
	d.clearCandidateTimer()
	d.firstUntil = now.Add(d.timeout)
	d.firstResent = now
	out.Send = append(out.Send, append([]byte(nil), d.first...))
	inband := d.commitmentInband
	// The candidates are destroyed with the transition, the in-band one
	// among them.
	d.commitmentInband, d.answerWithheld = false, false
	d.rekeyCompleted(now, inband, out)
}

// StartRekey starts a rekey attempt on the channel initiator from the
// initiator's Session of a fresh handshake that was sent with PurposeRekey.
// It consumes session and returns the confirmation to send, as a control
// frame. The attempt then proceeds through Receive and Tick and ends in
// DriverRekeyCompleted, DriverRekeyAborted or DriverRebuildRequired.
//
// An in-band attempt that has not activated does not stand in the way: it is
// withdrawn, as AbortRekey withdraws one, and this attempt takes its place.
// An in-band attempt that has staged its transition, or stages it while the
// call runs, is withdrawn before the handshake is staged, and stays
// withdrawn if the call then fails; one that is waiting for its answer is
// otherwise withdrawn only when the call succeeds. The withdrawn attempt is
// not reported, and it does not count as aborted.
//
// It returns ErrRekeyState while an attempt is in progress or the previous
// rekey has not completed in both directions, and otherwise what
// Channel.StageRekey returns, including an error wrapping ake.ErrUsage on a
// responder. On every error session is not consumed and the output is empty.
// It returns ErrClosed after Zero and ErrRebuildRequired after a
// DriverRebuildRequired event.
func (d *Driver) StartRekey(now time.Time, session *ake.Session) (DriverOutput, error) {
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.startSchedule(now)
	switch {
	case d.phase == driverIdle:
	case d.attemptInband && d.phase == driverAwaitingAnswer:
		// A successful StageRekey releases the offer, or the reservation of
		// an offer still being signed, whose call then finds it withdrawn.
	case d.attemptInband && d.phase == driverAwaitingReply:
		// The staged transition is withdrawn first: StageRekey refuses to
		// stage over it.
		_ = d.ch.AbortRekey()
		d.withdrawInband()
	default:
		return DriverOutput{}, ErrRekeyState
	}
	confirmation, err := d.ch.StageRekey(session)
	if errors.Is(err, ErrRekeyState) && d.phase == driverAwaitingAnswer && d.op != nil {
		// The answer's step, which runs without mu, staged its transition
		// meanwhile. It is withdrawn as above, and that step finds no offer.
		_ = d.ch.AbortRekey()
		d.withdrawInband()
		confirmation, err = d.ch.StageRekey(session)
	}
	if err != nil {
		return DriverOutput{}, err
	}
	if d.phase != driverIdle {
		d.withdrawInband()
	}
	var out DriverOutput
	d.phase = driverAwaitingReply
	d.confirmation = confirmation
	d.deadline = now.Add(d.timeout)
	d.nextResend = now.Add(d.resend)
	out.Send = append(out.Send, controlFrame(controlConfirmation, confirmation))
	return out, nil
}

// AddHandshake gives the responder's Driver the responder's Session of a
// handshake that OpenHandshakePurpose reported as PurposeRekey. It consumes
// session. If a confirmation that arrived earlier names this handshake, the
// output holds the reply to send.
//
// It returns what Channel.AddRekeyCandidate returns, including an error
// wrapping ake.ErrUsage on an initiator; on every error session is not
// consumed, the caller zeroes it, and the output is empty. It returns
// ErrClosed after Zero and ErrRebuildRequired after a DriverRebuildRequired
// event.
func (d *Driver) AddHandshake(now time.Time, session *ake.Session) (DriverOutput, error) {
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.startSchedule(now)
	if err := d.ch.AddRekeyCandidate(session); err != nil {
		return DriverOutput{}, err
	}
	var out DriverOutput
	// Each handshake restarts the deadline, so that a late one does not
	// destroy the candidate of an attempt that has only just begun. Only the
	// peer can extend it: a handshake reaches here authenticated. With
	// in-band rekeys the timer also runs beside a commitment, and the
	// responder's DiscardRekeyCandidates then keeps the commitment.
	if !d.committed || d.inband {
		d.setCandidateTimer(now.Add(d.timeout))
	}
	if d.keptLive {
		// A kept value that can never apply is discarded by offer; there is
		// no frame here to report it against.
		_ = d.offer(now, d.kept, &out)
	}
	return out, nil
}

// Tick runs the timers. Call it when the time that Wake reports has come;
// calling it at other times is harmless. The output holds any
// retransmissions that are due. On a Driver that runs in-band rekeys, the
// initiator's Tick also starts an in-band rekey that is due, and the output
// then holds the offer, or the end of that attempt where it ends in the same
// step, and neither where a StartRekey or another Tick ends the attempt
// while this call waits for the signer (Receive); one that finds an in-band
// rekey not due because no application record has passed moves the check
// one RekeyInterval on and sends nothing.
//
// It returns ErrClosed after Zero, ErrRebuildRequired after a
// DriverRebuildRequired event, and an error wrapping ake.ErrUsage on a nil
// Driver, with an empty output; also when the Driver became unusable while
// the call had an offer signed.
func (d *Driver) Tick(now time.Time) (DriverOutput, error) {
	out, err := d.tickStep(now)
	if err != nil {
		return DriverOutput{}, err
	}
	// The signer runs without mu (Receive).
	if err := d.completeStep(&out); err != nil {
		return DriverOutput{}, err
	}
	return out, nil
}

// tickStep is Tick up to the signer of an in-band offer that is due, which
// the output then waits for (DriverOutput.job), as receiveStep is Receive.
func (d *Driver) tickStep(now time.Time) (DriverOutput, error) {
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Again under the lock: a Zero that finished while this call waited for
	// it is reported as the error, not in the output.
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	if d.receiveOnly.Load() {
		// A Driver of a replaced channel has no timers (retire).
		return DriverOutput{}, nil
	}
	var out DriverOutput
	if d.op != nil && !d.op.expired && !now.Before(d.op.deadline) {
		// The in-band step running without mu has reached its timeout: its
		// signer's context ends, and the step is expired (inbandOp says
		// what becomes of its result). This happens once per step.
		d.expireOp()
		if !d.initiator {
			// The responder's step may never return, and its reservation
			// holds next-epoch keys: the candidate timer runs out at the
			// step's deadline, so that this Tick destroys the reservation
			// and the candidates no confirmation has named, unless a
			// handshake candidate's deadline is later, which then stays.
			d.keepCandidatesUntil(d.op.deadline)
		}
	}
	d.startSchedule(now)
	if d.initiator {
		switch d.phase {
		case driverAwaitingAnswer:
			if !now.Before(d.deadline) {
				// The Channel releases the offer, or the reservation of one
				// still being signed. A refusal means the step running without
				// mu has already released it; the attempt ends either way.
				_ = d.ch.AbortRekey()
				if d.attemptAborted(now, &out) {
					return out, nil
				}
			} else if d.offerFrame != nil && !now.Before(d.nextResend) {
				d.nextResend = now.Add(d.resend)
				out.Send = append(out.Send, append([]byte(nil), d.offerFrame...))
			}
		case driverAwaitingReply:
			if !now.Before(d.deadline) {
				if err := d.ch.AbortRekey(); err == nil && d.attemptAborted(now, &out) {
					return out, nil
				}
			} else if !now.Before(d.nextResend) {
				d.nextResend = now.Add(d.resend)
				out.Send = append(out.Send, controlFrame(controlConfirmation, d.confirmation))
			}
		case driverAwaitingFollow:
			if !now.Before(d.deadline) {
				d.fail()
				out.Event = DriverRebuildRequired
				if d.attemptInband {
					out.inband = driverInbandFollowTimeout
				}
				return out, nil
			}
			if !now.Before(d.nextResend) {
				d.nextResend = now.Add(d.resend)
				out.Send = append(out.Send, append([]byte(nil), d.first...))
			}
		case driverIdle:
			started, err := d.startDue(now, &out)
			if err != nil {
				return DriverOutput{}, err
			}
			if !started {
				d.idleCheck(now)
			}
		}
	} else {
		if d.candidateArmed && !now.Before(d.candidateDeadline) && (!d.committed || d.inband) && (d.op == nil || d.op.expired) {
			// Candidates no confirmation has named: their keys do not stay
			// in memory. A refusal means there was nothing left to destroy.
			// With in-band rekeys the timer also runs beside a commitment,
			// and DiscardRekeyCandidates keeps the commitment, where
			// AbortRekey would refuse to destroy anything. While an answer is
			// made without mu the timer waits: the candidate that answer
			// installs is not to be destroyed under it, and the answer sets
			// the timer again. The Tick that expires that step sets the
			// timer at the step's deadline, unless it is later already, and
			// from then on the timer runs, so that a step that never returns
			// does not keep keys in memory; DiscardRekeyCandidates also ends
			// its reservation.
			if d.inband {
				_ = d.ch.DiscardRekeyCandidates()
				d.answerWithheld = false
			} else {
				_ = d.ch.AbortRekey()
			}
			d.clearCandidateTimer()
		}
		d.expireFirst(now)
	}
	d.lossUnknown(now, &out)
	return out, nil
}

// fail makes the Driver unusable, after DriverRebuildRequired. A terminal
// transition is ordered with every seal: a seal already holding sealMu
// finishes before it, and one that was waiting observes failed in its
// second usability check. The in-band signer's contexts end. The caller
// holds mu.
func (d *Driver) fail() {
	d.sealMu.Lock()
	d.failed.Store(true)
	d.sealMu.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
}

// Wake returns when Tick is next due, or the zero time when no timer is
// needed. It is the current answer whenever it is called: read it after
// Receive, StartRekey, AddHandshake or Tick has returned and set one timer
// from it, replacing any earlier one. A time that has already passed means
// Tick is due now. Calling Tick earlier or more often is harmless. Wake is
// the zero time on a nil Driver, after Zero and after a
// DriverRebuildRequired event.
//
// The timers are counted from the times the Driver was given, whatever
// they are: a simulated clock that runs before the zero time gets timers
// before it. A timer that is due at the zero time itself is reported as the
// earliest time after it, one nanosecond later, since the zero time means
// no timer; the Tick at that time, or any later one, finds it due.
//
// The initiator of a Driver that runs in-band rekeys always has a timer
// while it is idle, for the next check of the schedule, until the attempt
// numbers are used up: until a call has given it the time, that check is
// due at once, and Wake reports the earliest time after the zero time. A
// Seal that brings the application records to RekeyAfterRecords moves that
// check to the earliest time the schedule allows, which is the present
// unless an in-band attempt aborted less than one RekeyInterval ago.
func (d *Driver) Wake() time.Time {
	if d == nil || d.driverState == nil || d.closed.Load() || d.failed.Load() {
		return time.Time{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.wake()
}

// wake returns the earliest time at which Tick has something to do, or the
// zero time when it has no timer. A timer that is due at the zero time
// itself, which a simulated clock can give, is reported as driverDueAtOnce,
// the earliest time after it: the zero time is kept for no timer. The
// caller holds mu.
func (d *Driver) wake() time.Time {
	var next time.Time
	timed := false
	d.timers(func(t time.Time) {
		if !timed || t.Before(next) {
			next, timed = t, true
		}
	})
	if timed && next.IsZero() {
		return driverDueAtOnce
	}
	return next
}

// timers passes to earliest the time of every timer the Driver has, whatever
// time that is. The caller holds mu.
func (d *Driver) timers(earliest func(time.Time)) {
	if d.openerPending && !d.unknownRaised {
		earliest(d.openerDeadline)
	}
	if d.op != nil && !d.op.expired {
		// An expired step has no timer left: only its return ends it.
		earliest(d.op.deadline)
	}
	if d.initiator {
		switch {
		case d.phase == driverAwaitingAnswer:
			// Nothing is resent before the offer is signed.
			earliest(d.deadline)
			if d.offerFrame != nil {
				earliest(d.nextResend)
			}
		case d.phase != driverIdle:
			earliest(d.deadline)
			earliest(d.nextResend)
		default:
			d.scheduleWake(earliest)
		}
		return
	}
	if d.candidateArmed && (!d.committed || d.inband) && (d.op == nil || d.op.expired) {
		earliest(d.candidateDeadline)
	}
	if d.first != nil {
		earliest(d.firstUntil)
	}
}

// Rekeying reports whether a rekey is in progress at this endpoint: on the
// initiator from StartRekey, or from the start of an in-band attempt, until
// the attempt completes or is aborted, on the responder while it is
// committed to an attempt it has not yet followed. It is false after Zero
// and after a DriverRebuildRequired event.
func (d *Driver) Rekeying() bool {
	if d == nil || d.driverState == nil || d.closed.Load() || d.failed.Load() {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.initiator {
		return d.phase != driverIdle
	}
	return d.committed
}

// Epoch returns the current sending epoch, as Channel.Epoch does.
func (d *Driver) Epoch() (uint32, error) {
	if d == nil || d.driverState == nil {
		return 0, errNilDriver
	}
	return d.ch.Epoch()
}

// ReceiveEpoch returns the current receiving epoch, as Channel.ReceiveEpoch
// does.
func (d *Driver) ReceiveEpoch() (uint32, error) {
	if d == nil || d.driverState == nil {
		return 0, errNilDriver
	}
	return d.ch.ReceiveEpoch()
}

// NextSequence returns the sequence number the next record sealed gets in
// the current sending epoch, as Channel.NextSequence does. The Driver's own
// records are numbered with the application's.
func (d *Driver) NextSequence() (uint64, error) {
	if d == nil || d.driverState == nil {
		return 0, errNilDriver
	}
	return d.ch.NextSequence()
}

// Zero scrubs the Channel and closes the Driver. It is idempotent and a
// no-op on a nil Driver.
func (d *Driver) Zero() {
	if d == nil || d.driverState == nil {
		return
	}
	d.closed.Store(true)
	if d.cancel != nil {
		// Before mu: an in-band signer that a call is waiting for, without
		// mu, stops at once.
		d.cancel()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sealMu.Lock()
	defer d.sealMu.Unlock()
	d.ch.Zero()
	clear(d.first)
	d.first = nil
	d.offerFrame = nil
	d.keptLive = false
	d.kept = RekeyConfirmation{}
	d.replied = RekeyConfirmation{}
	d.confirmation = RekeyConfirmation{}
}
