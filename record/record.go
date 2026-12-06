// SPDX-License-Identifier: Apache-2.0

package record

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

const (
	wireVersion         = 1
	directionI2R        = 0
	directionR2I        = 1
	initialEpoch uint32 = 0
	// The high bit of the 32-bit epoch word is the direction bit. The
	// remaining 31 bits permit more than two billion record rekeys.
	maxEpoch uint32 = math.MaxInt32

	// HeaderSize is the fixed authenticated record header: version, direction,
	// uint32 epoch word (direction repeated in its high bit), and uint64
	// sequence number.
	HeaderSize = 14

	// recordIVSize is the length of the AES-GCM IV that follows the header
	// of every record; Go's cryptographic module draws it for each record.
	// recordTagSize is the length of the authentication tag that ends it.
	recordIVSize  = 12
	recordTagSize = 16
	// recordOverhead is what a record adds to its plaintext.
	recordOverhead = HeaderSize + recordIVSize + recordTagSize

	// DefaultReplayWindow is the number of sequence numbers below its highest
	// accepted one for which the default receiver still accepts a record and
	// rejects a replay. A record further back is ErrTooOld.
	DefaultReplayWindow = 64

	// MaxReplayWindow bounds memory and per-record bitmap work.
	MaxReplayWindow = 4096

	// DefaultRekeyGrace is the number of authenticated old-epoch records that
	// may be opened after ActivateRekey while the receiving direction still
	// waits for its first staged-epoch record.
	DefaultRekeyGrace = 64
)

const (
	i2rLabel          = "ake-record-i2r-v1"
	r2iLabel          = "ake-record-r2i-v1"
	aadLabel          = "ake-record-aad-v1"
	messageLabel      = "ake-record-message-key-v1"
	nextLabel         = "ake-record-next-chain-v1"
	rekeyChainLabel   = "ake-record-rekey-chain-v1"
	rekeyConfirmLabel = "ake-record-rekey-confirm-v1"

	// The labels of the rekey combiner (SPEC.md section 11): the public
	// context, the two commitments, the two shares, the two outputs under
	// the combined key, and the public HMAC that follows the shares. The
	// four labels of the commitments and the shares are pairwise distinct
	// and of one length, and the public HMAC's label has that length too.
	rekeyContextLabel = "ake-record-rekey-context-v1"
	rekeyCQLabel      = "ake-record-rekey-cq-v1"
	rekeyCHLabel      = "ake-record-rekey-ch-v1"
	rekeyTQLabel      = "ake-record-rekey-tq-v1"
	rekeyTHLabel      = "ake-record-rekey-th-v1"
	rekeyERLabel      = "ake-record-rekey-er-v1"
	rekeyRSLabel      = "ake-record-rekey-rs-v1"
	rekeySXLabel      = "ake-record-rekey-sx-v1"

	// The labels of the in-band rekey: the admission key of an epoch, the
	// tags of an offer and of an answer under it, the hash of the exchange,
	// the rekey input that the exchange gives, and the channel instance
	// identifier that the signatures and the hash bind.
	inbandAdmitLabel      = "ake-record-inband-admit-v1"
	inbandOfferLabel      = "ake-record-inband-offer-v1"
	inbandAnswerLabel     = "ake-record-inband-answer-v1"
	inbandTranscriptLabel = "ake-record-inband-transcript-v1"
	inbandInputLabel      = "ake-record-inband-rekey-input-v1"
	channelInstanceLabel  = "ake-record-channel-instance-v1"

	// maxRekeyCandidates bounds the handshakes a responder keeps staged while
	// no confirmation has named them.
	maxRekeyCandidates = 4
)

// errNilChannel is what a method with an error result returns on a nil
// *Channel. A nil receiver is caller misuse, not a closed Channel.
var errNilChannel = fmt.Errorf("%w: nil Channel", ake.ErrUsage)

// errTooLarge refuses a plaintext that no record can carry (sealable).
var errTooLarge = fmt.Errorf("%w: plaintext too large for one record", ake.ErrUsage)

// gcmMaxPlaintext is the most plaintext one AES-GCM encryption carries:
// 2^32 - 2 blocks of 16 bytes (NIST SP 800-38D, section 5.2.1.1).
const gcmMaxPlaintext uint64 = (1<<32 - 2) * 16

// recordLengthAllowed reports whether n bytes can be one record without
// asking GCM to open more than its maximum plaintext. It takes uint64 so the
// boundary is testable even on a 32-bit platform, where no overlong slice can
// exist.
func recordLengthAllowed(n uint64) bool {
	return n <= gcmMaxPlaintext+recordOverhead
}

// sealable reports whether a plaintext of n bytes can be sealed by a layer
// that adds inner bytes to it inside the record and outer bytes around the
// record: the record's plaintext within GCM's limit, and the frame, with
// the record's own 42 bytes, within what an int holds. Each Seal checks it
// before it derives anything.
func sealable(n, inner, outer int) bool {
	return uint64(n)+uint64(inner) <= gcmMaxPlaintext && n <= math.MaxInt-recordOverhead-inner-outer
}

var (
	// ErrClosed reports use of a Channel after Zero. A Channel value that
	// NewChannel did not return, including the zero value, also reports it. A
	// nil *Channel is caller misuse and returns an error wrapping
	// ake.ErrUsage. A Driver and a Link report ErrClosed likewise, each
	// after its own Zero; a Driver or a Link that its constructor did not
	// return is caller misuse, like a nil one. It is one error for the
	// three, with one text, "channel closed", whichever of them was zeroed:
	// the text names neither a Driver nor a Link. This is a different value
	// from prekey.ErrClosed, which reports a closed Manager; errors.Is does
	// not match one against the other.
	ErrClosed = errors.New("ake/record: channel closed")
	// ErrMalformed reports input that cannot be decoded. From Open it is a
	// record that is too short, exceeds GCM's record limit, or has an unknown
	// version, decided before authentication: drop the record. From
	// UnmarshalRekeyConfirmation it is a value of the wrong length; see
	// that function for its handling. From
	// UnmarshalInbandOffer and UnmarshalInbandAnswer it is a value of the
	// wrong length: drop it.
	ErrMalformed = errors.New("ake/record: malformed encoding")
	// ErrAuthentication reports a record that failed AES-GCM authentication.
	// The authenticated receive position and replay state are unchanged, but
	// chain keys derived to reach the record's sequence number may be kept in
	// the bounded derived-ahead cache. Drop the record. From
	// AnswerInbandRekey and CompleteInbandRekey it reports an offer or an
	// answer whose admission tag, or whose signature by the peer's identity,
	// did not verify; nothing changed, and the value is dropped. The error
	// for the signature is ErrInbandSignature, which matches this one, and
	// the error for the tag does not match ErrInbandSignature. This is a
	// different value from ake.ErrAuthentication, which reports a failed
	// handshake; errors.Is does not match one against the other.
	ErrAuthentication = errors.New("ake/record: authentication failed")
	// ErrReplay reports a record whose sequence number was already accepted
	// (or, with StrictOrder, is below the next expected one). Like ErrEpoch
	// it is based only on the unauthenticated header and changes no state: a
	// forged record gets ErrReplay for a sequence number that was opened and
	// ErrAuthentication for one in the window that was not. Drop the record,
	// and never rekey because of it.
	ErrReplay = errors.New("ake/record: replayed record")
	// ErrTooOld reports a record more than ReplayWindow sequence numbers
	// below the highest one opened, which can no longer be checked for
	// replay; the record exactly ReplayWindow below it is still accepted.
	// Like ErrEpoch it is based only on the unauthenticated header and
	// changes no state. Drop the record, and never rekey because of it.
	ErrTooOld = errors.New("ake/record: record is older than the replay window")
	// ErrOutOfOrder reports, with StrictOrder, a record ahead of the next
	// expected sequence number.
	ErrOutOfOrder = errors.New("ake/record: record arrived out of order")
	// ErrWrongDirection reports a record sealed for the other direction, such
	// as one reflected back to its sender.
	ErrWrongDirection = errors.New("ake/record: record has the wrong direction")
	// ErrEpoch reports a record for an epoch this Channel cannot open: neither
	// its receiving epoch nor a staged one, or, on the channel initiator, a
	// staged-epoch record that arrives before the initiator's own
	// ActivateRekey. It is based only on the unauthenticated header and
	// changes no state: drop the record, and never rekey because of it.
	// ErrRekeyStalled is the one case that carries more information; it also
	// matches ErrEpoch.
	ErrEpoch = errors.New("ake/record: unsupported record epoch")
	// ErrTooFarAhead reports a record more than MaxSkip sequence numbers past
	// the next expected one. Like ErrEpoch it is based only on the
	// unauthenticated header: drop the record, and never act on this error
	// alone. If it persists, more than MaxSkip consecutive records were lost
	// and the direction has stopped: it resumes when missing records are
	// retransmitted unchanged, as sealed. Sealing new records does not help.
	// The next rekey resumes it too, at the new epoch and without what was
	// lost, where the confirmations travel outside the record sequence as a
	// Driver sends them; where they travel in records no rekey crosses the
	// stopped direction, and the Channel pair is rebuilt.
	ErrTooFarAhead = errors.New("ake/record: record is too far ahead")
	// ErrExhausted reports that a counter reached its limit. From Channel.Seal,
	// StageRekey, AddRekeyCandidate, OfferInbandRekey or AnswerInbandRekey it
	// reflects local state: the send sequence, the epoch counter or the
	// initiator's rekey attempt counter is used up, so rekey or, for the
	// epoch and the attempt counter, rebuild the Channel pair from a fresh
	// handshake. From Open it reflects only the
	// unauthenticated header's sequence number: drop the record, and never
	// rekey because of it alone.
	// A Driver's Seal, or a Receive with Opened true, can report a lifetime
	// application count limit. More data in that direction requires a fresh
	// Driver pair or replacement of the current channel on a Link. Link.Tick
	// returns ErrExhausted and closes the Link when it runs out of request
	// identifiers. Construct a new Link in that case.
	ErrExhausted = errors.New("ake/record: counter exhausted")
	// ErrSessionBinding reports a rekey Session whose role, identities, context
	// or application do not match this Channel, and a Session or
	// PendingSession passed to a Link that is not between the Link's two
	// identity keys. Nothing was consumed, with one exception:
	// Link.AcceptHandshake returns it with consumed true for a rekey
	// handshake between the Link's two identity keys whose binding is not
	// that of the channel it names. The Link had taken the PendingSession
	// over by then and has destroyed it, so the caller reads consumed and
	// does not zero it again.
	ErrSessionBinding = errors.New("ake/record: session belongs to another channel")
	// ErrRekeyConfirmation reports a confirmation that can never apply. From
	// VerifyRekeyConfirmation the reply is not for the transition the
	// initiator has staged: it belongs to another attempt or epoch, or it is
	// the initiator's own value reflected back. From AcceptRekeyConfirmation
	// the confirmation is stale or impossible: it names an epoch other than
	// the one that follows the responder's receiving epoch, or the responder
	// is committed and the confirmation, other than the one it committed to,
	// has an attempt number not higher than the committed one. (The one it
	// committed to returns the same reply again.) From AnswerInbandRekey and
	// CompleteInbandRekey an offer or an answer names an epoch or an attempt
	// it can never apply to. The call changes no state. Drop the value; it
	// is never a reason to abort. An initiator that never receives a
	// matching reply aborts on its own timeout.
	ErrRekeyConfirmation = errors.New("ake/record: rekey confirmation mismatch")
	// ErrRekeyState reports a rekey call that the current transition state
	// does not allow: StageRekey while a transition is staged; StageRekey
	// or AddRekeyCandidate while the previous transition has not completed
	// in both directions; VerifyRekeyConfirmation with nothing staged;
	// ActivateRekey with nothing staged, on the initiator before a
	// successful VerifyRekeyConfirmation, or on the responder before a
	// staged-epoch record authenticated; AbortRekey with nothing staged or,
	// on the initiator, after it activated; OfferInbandRekey,
	// AnswerInbandRekey and CompleteInbandRekey where their documentation
	// says. The call changes no state, and the Channel stays usable. Wait
	// for the step that is missing, or finish the transition in progress.
	// ErrRekeyCommitted and ErrRekeyUnmatched also match it. A StageRekey
	// or AddRekeyCandidate refused with ErrRekeyState does not consume its
	// Session.
	ErrRekeyState = errors.New("ake/record: invalid rekey state")
	// ErrRekeyUnmatched reports a confirmation for the next epoch that
	// AcceptRekeyConfirmation could not match to any candidate, a staged
	// handshake or the in-band candidate at its attempt number. Two
	// cases look the same to the responder, because it cannot check the tag
	// without the handshake the confirmation belongs to: the confirmation
	// arrived before its handshake, or in effect it will never match (it was
	// damaged before the call, or its handshake was lost or evicted). The call
	// changes no state. Keep at most one such value, the one with the highest
	// attempt number, and offer it again after the next successful
	// AddRekeyCandidate; drop it when a later call returns
	// ErrRekeyConfirmation. The kept value is not authenticated: a forged
	// confirmation with a higher attempt number takes its place, and the
	// rekey then completes on the initiator's next resend, which the
	// initiator times from its last send of the confirmation, not from the
	// staging of the handshake: at most one resend interval later than it
	// would have, if that resend arrives, and one more for each resend lost.
	// It matches ErrRekeyState.
	ErrRekeyUnmatched = fmt.Errorf("%w: no staged handshake matches the confirmation", ErrRekeyState)
	// ErrRekeyCommitted reports AbortRekey on a responder that has already
	// answered the initiator through AcceptRekeyConfirmation. The initiator
	// may activate at any moment from then on, so the responder does not
	// withdraw on its own: it leaves the transition by following the
	// initiator into the staged epoch, or when a confirmation with a higher
	// attempt number shows that the initiator withdrew it. Keep waiting. It
	// matches ErrRekeyState.
	ErrRekeyCommitted = fmt.Errorf("%w: responder is committed to the staged transition", ErrRekeyState)
	// ErrRekeyStalled reports an old-epoch record refused because this
	// endpoint activated the staged epoch and RekeyGrace authenticated
	// old-epoch records have since arrived without any staged-epoch record.
	// That is all it reports: the grace for old-epoch records is used up. It
	// does not say whether the peer is following. A peer that sends nothing
	// never causes it, and a peer that had more than RekeyGrace old-epoch
	// records in flight when this endpoint activated causes it for a while
	// although it is following. Keep retransmitting the first record sealed
	// on the new epoch, because that record lets the peer follow; ActivateRekey
	// describes the check that does detect a peer that never follows. Like
	// ErrEpoch, which it matches, it is decided from the unauthenticated
	// header of the refused record and must never itself trigger a rekey.
	ErrRekeyStalled = fmt.Errorf("%w: grace for old-epoch records after rekey activation is used up", ErrEpoch)
)

// ChannelOptions controls receive ordering. The zero value accepts out-of-order
// records within DefaultReplayWindow and skips at most that many records past
// the next expected sequence number. ReplayWindow is how many sequence numbers
// below the highest accepted one are still accepted once and then rejected as
// replays; zero uses DefaultReplayWindow. Because MaxSkip cannot exceed it,
// every record skipped in one step stays recoverable. MaxSkip separately
// bounds work caused by an unauthenticated future record: Open derives at
// most MaxSkip+1 chain steps; zero uses min(ReplayWindow,
// DefaultReplayWindow). StrictOrder requires the next exact sequence number,
// so one lost record stops the direction until that record arrives: it is for
// transports that deliver every record in order. RekeyGrace bounds
// authenticated old-epoch records accepted after the local ActivateRekey and
// before the receiving direction promotes; zero uses DefaultRekeyGrace.
//
// NewChannel returns an error wrapping ake.ErrUsage when ReplayWindow or
// RekeyGrace exceeds MaxReplayWindow, or when MaxSkip exceeds the effective
// replay window (so a MaxSkip above DefaultReplayWindow needs an explicit
// ReplayWindow at least as large).
type ChannelOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	ReplayWindow uint
	MaxSkip      uint
	RekeyGrace   uint
	StrictOrder  bool

	// Signer signs this endpoint's messages of an in-band rekey
	// (OfferInbandRekey, AnswerInbandRekey) with its identity key. NewChannel
	// refuses, with an error wrapping ake.ErrUsage and without consuming the
	// Session, a signer whose Public is not the identity the Session
	// authenticated for this endpoint, and verifies the peer's in-band
	// messages against the identity the Session authenticated for the peer.
	// Nil means no in-band rekey: the three in-band methods return an error
	// wrapping ake.ErrUsage, and the Channel rekeys by handshake only. A
	// Link gives its channels LinkOptions.Signer, and NewLink refuses
	// options that set this field.
	Signer ake.InbandSigner
}

// defaults returns the replay window, the maximum skip and the rekey grace
// with a zero replaced by its default, unchecked.
func (o ChannelOptions) defaults() (window, maxSkip, rekeyGrace uint) {
	window = o.ReplayWindow
	if window == 0 {
		window = DefaultReplayWindow
	}
	maxSkip = o.MaxSkip
	if maxSkip == 0 {
		maxSkip = min(window, DefaultReplayWindow)
	}
	rekeyGrace = o.RekeyGrace
	if rekeyGrace == 0 {
		rekeyGrace = DefaultRekeyGrace
	}
	return window, maxSkip, rekeyGrace
}

// effective returns the replay window, the maximum skip and the rekey grace
// in effect after defaults, or an error wrapping ake.ErrUsage for limits no
// Channel can have. Everything that builds a Channel, or promises to build
// one later, checks its options here.
func (o ChannelOptions) effective() (window, maxSkip, rekeyGrace uint, err error) {
	window, maxSkip, rekeyGrace = o.defaults()
	if window > MaxReplayWindow {
		return 0, 0, 0, fmt.Errorf("%w: replay window %d exceeds maximum %d", ake.ErrUsage, window, MaxReplayWindow)
	}
	if maxSkip > window {
		return 0, 0, 0, fmt.Errorf("%w: maximum skip %d exceeds replay window %d", ake.ErrUsage, maxSkip, window)
	}
	if rekeyGrace > MaxReplayWindow {
		return 0, 0, 0, fmt.Errorf("%w: rekey grace %d exceeds maximum %d", ake.ErrUsage, rekeyGrace, MaxReplayWindow)
	}
	return window, maxSkip, rekeyGrace, nil
}

// RekeyConfirmation is one endpoint's public commitment to a staged record
// transition. The initiator's value comes from StageRekey and goes to the
// responder, which checks it with AcceptRekeyConfirmation and receives its
// own value to send back; the initiator checks that reply with
// VerifyRekeyConfirmation. Both are public and prove themselves by the tag,
// so they need no protection in transit: a Driver sends them unsealed,
// outside the record sequence, and an application with its own framing may
// do that or carry them in records (see "Carrying the confirmations" in
// the package documentation). The two endpoints' tags differ by direction,
// so a value reflected back to its sender verifies only with probability
// about 2^-256 for ideal outputs; for HMAC-SHA384 the bound adds the
// advantages that SPEC.md section 11, "Rekey derivation", names.
//
// Attempt is the initiator's attempt number. The initiator numbers its
// attempts from 1, upwards only, for the lifetime of its Channel, and the
// responder's reply repeats the number of the confirmation it answers. The
// tag authenticates it, so a confirmation with an altered Attempt matches
// only with probability about 2^-256 for ideal outputs, plus the advantages
// named above. The number orders the attempts of one epoch for the
// responder: a confirmation with a higher number than the one it is
// committed to shows that the initiator withdrew the earlier attempt, and
// one with a lower or equal number is stale.
//
// The tag is not secret and must not be used as key material.
//
// Composite literals of RekeyConfirmation must name their fields: the blank
// first field keeps a literal without field names from compiling outside
// this package, so that a field can be added. The blank field is not
// encoded by Marshal, by encoding/json or by encoding/gob, it takes no
// room, and values of the type compare with ==.
type RekeyConfirmation struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	Epoch   uint32
	Attempt uint32
	Tag     ConfirmationTag
}

// RekeyConfirmationSize is the length of a marshaled RekeyConfirmation.
const RekeyConfirmationSize = 4 + 4 + 32

// Marshal returns the fixed-width encoding: the big-endian epoch, the
// big-endian attempt number, and the tag.
func (r RekeyConfirmation) Marshal() []byte {
	out := make([]byte, RekeyConfirmationSize)
	binary.BigEndian.PutUint32(out[:4], r.Epoch)
	binary.BigEndian.PutUint32(out[4:8], r.Attempt)
	copy(out[8:], r.Tag[:])
	return out
}

// UnmarshalRekeyConfirmation decodes a value produced by Marshal. It returns
// ErrMalformed unless data is exactly RekeyConfirmationSize bytes. A malformed
// value that arrived inside an authenticated record is unusable: handle it
// like a confirmation that never arrived, and report it, since the peer sent
// it. It is not a reason for the responder to abort.
func UnmarshalRekeyConfirmation(data []byte) (RekeyConfirmation, error) {
	var r RekeyConfirmation
	if len(data) != RekeyConfirmationSize {
		return r, fmt.Errorf("%w: rekey confirmation is %d bytes, want %d", ErrMalformed, len(data), RekeyConfirmationSize)
	}
	r.Epoch = binary.BigEndian.Uint32(data[:4])
	r.Attempt = binary.BigEndian.Uint32(data[4:8])
	copy(r.Tag[:], data[8:])
	return r, nil
}

// rekeyCandidate is one handshake a responder has staged and not committed
// to: everything a transition to epoch needs, kept apart from the Channel's
// active and pending state.
//
// root is the one place where an epoch root outlives the derivation of its
// chains. The responder cannot compute the tag it expects before a
// confirmation tells it the attempt number, so the root stays until the
// candidate is committed, when the expected confirmation and the reply have
// been computed and stored, or destroyed. Beyond the chains and the
// admission key kept beside it, the root yields the confirmation tags of
// that epoch for any attempt number and either direction. A candidate is
// therefore as sensitive as a staged transition. None of its keys has
// sealed a record: they do so only after the responder has committed to
// this handshake and erased the root.
type rekeyCandidate struct {
	epoch       uint32
	root        [32]byte
	send        [32]byte
	receive     [32]byte
	rekeySecret [32]byte
	admitKey    [32]byte
}

func (r *rekeyCandidate) destroy() {
	clear(r.root[:])
	clear(r.send[:])
	clear(r.receive[:])
	clear(r.rekeySecret[:])
	clear(r.admitKey[:])
	r.epoch = 0
}

type derivedKey struct {
	message [32]byte
	next    [32]byte
}

type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// receiveState is one receiving epoch. skipped holds the message keys of
// authenticated gaps, and ahead the chain steps derived to reach a record
// that has not authenticated yet.
//
// Both maps hold pointers, never key bytes. A map that grows or rehashes
// copies its entries to new memory and leaves the old memory uncleared; with
// pointers that memory contains sequence numbers and addresses only. Each
// key lives in its own allocation, which is not moved, and is erased through
// its pointer before the entry is deleted.
type receiveState struct {
	chain      [32]byte
	epoch      uint32
	next       uint64
	replaySeen replayWindow
	skipped    map[uint64]*[32]byte
	ahead      map[uint64]*derivedKey
	aheadHigh  uint64
}

// channelKeys is every secret of a Channel that is not behind a pointer of
// its own (pendingRecv and the candidates are): the chains of both
// directions, the sending chain of a pending transition, the rekey secrets,
// the admission keys and the session binding. A Channel holds them behind
// one pointer, so that fmt, which prints the fields of a Channel it reaches
// through a field that is not exported without calling its Format, prints
// an address in their place. Zero scrubs them through that pointer, which
// stays.
type channelKeys struct {
	// Guarded by sendMu.
	sendChain   [32]byte
	pendingSend [32]byte

	// Guarded by recvMu.
	recv receiveState

	// Guarded by rekeyMu. rekeySecret is deliberately separate from the
	// epoch root used to derive record chains. Retaining the root of an
	// epoch in use would make erased past message keys derivable again
	// after a later Channel compromise.
	rekeySecret        [32]byte
	pendingRekeySecret [32]byte
	// Guarded by rekeyMu. admitKey is the admission key of the current epoch,
	// which authenticates the frames of an in-band rekey out of it, and
	// pendingAdmitKey that of the pending transition's epoch. Each lives and
	// is erased with the rekey secret beside it: pendingAdmitKey holds a key
	// while pendingRekeyLive is set, and becomes admitKey when the first
	// local direction enters that epoch.
	admitKey        [32]byte
	pendingAdmitKey [32]byte

	// Set by newFromRoot, and read and cleared holding sendMu and recvMu.
	binding ake.SessionBinding
}

// Channel is a bidirectional authenticated record layer derived from one
// confirmed ake Session.
//
// Every method is safe for concurrent use with every other, including Zero.
// Seal calls may run concurrently with Open calls; calls in the same
// direction are serialized to assign or validate sequence numbers. Zero may
// run at any time: operations already holding a direction lock complete
// before its keys are scrubbed, and later operations return ErrClosed.
//
// Each rekey call of a handshake's procedure (StageRekey, AddRekeyCandidate,
// AcceptRekeyConfirmation, VerifyRekeyConfirmation, ActivateRekey,
// AbortRekey) and DiscardRekeyCandidates is atomic with respect to all
// other calls: it takes effect completely or returns an error and changes
// nothing. The three in-band calls (OfferInbandRekey, AnswerInbandRekey,
// CompleteInbandRekey) are not one step: each signs or verifies without
// holding the Channel's locks, so that Seal and Open never wait for a
// signer. CompleteInbandRekey makes its change in one step after that
// work. OfferInbandRekey and AnswerInbandRekey make theirs in two steps
// around it, a reservation and an installation, each of which is atomic.
// Another call can see the reservation before the call returns: the
// attempt an OfferInbandRekey has reserved is the outstanding offer, which
// AbortRekey withdraws and a second OfferInbandRekey is refused for, and
// the offer an AnswerInbandRekey has reserved holds other offers back. Each
// call checks the state again before it installs, and one that fails, or
// whose reservation was withdrawn meanwhile, installs nothing and leaves no
// key. Two things are left of a failed call all the same. An
// OfferInbandRekey that fails once its attempt is reserved, at the draw of
// its keys, at its signer or by a withdrawal, has used up its attempt
// number. And a fault of the derivation in CompleteInbandRekey after it has
// released the offer's secrets, which a valid answer does not cause, leaves
// the offer withdrawn, as its documentation says. When the same once-only
// step is called from several goroutines, one call performs it and the
// others get the documented refusal for a step already taken, such as
// ErrRekeyState. The package does not order the steps of the procedure for
// the application: a call made before the step it depends on is refused,
// not queued, so the application sequences each endpoint's rekey steps
// itself.
//
// Channel must not be copied. A copy, which go vet's copylocks check
// reports, is another handle on the same state: Zero through either closes
// both. It cannot be restored after a process restart; create a new ake
// Session instead.
type Channel struct {
	_ noCopy
	_ [0]func()

	// The state, which newFromRoot sets and nothing replaces, and nil in a
	// Channel that no constructor made.
	*channelState
}

// channelState is every field of a Channel: its locks, its live flags, its
// counters and its keys. A Channel holds it behind one pointer, so a copy
// of a Channel shares it and never seals or opens under keys that Zero
// erased through the other. The keys sit behind a pointer of their own:
// fmt prints the fields of this struct when it follows the pointer to it
// from a Channel held by value in a caller's field that is not exported,
// and shows an address in their place.
type channelState struct {
	// The keys, which newFromRoot sets and nothing replaces; each of their
	// fields is guarded by the lock that channelKeys names for it.
	*channelKeys

	sendMu           sync.Mutex
	sendLive         bool
	sendDir          byte
	sendSeq          uint64
	sendEpoch        uint32
	pendingSendEpoch uint32
	pendingSendLive  bool

	recvMu      sync.Mutex
	pendingRecv *receiveState
	recvLive    bool
	recvDir     byte
	strict      bool
	maxSkip     uint64
	rekeyGrace  uint64
	// graceLive is set once the local sending direction has entered a staged
	// epoch while the receiving direction still waits; only then do old-epoch
	// records count against rekeyGrace, and only then does the initiator's
	// receiving direction accept a staged-epoch record. It is the receive
	// side's own copy of that fact, readable under recvMu alone.
	graceLive        bool
	oldSinceActivate uint64

	role ake.SessionRole

	// instanceID is the channel instance identifier, which newFromRoot
	// derives from the channel's epoch-0 root and nothing changes until Zero
	// clears it. It is public, and is kept here rather than among the keys;
	// like the binding, it is read and cleared holding sendMu and recvMu.
	instanceID [32]byte

	// The pending transition (pendingSend, pendingRecv and pendingRekeySecret)
	// is the initiator's staged attempt or the responder's committed one; a
	// responder's uncommitted handshakes live in candidates only.
	rekeyMu          sync.Mutex
	rekeyLive        bool
	pendingRekeyLive bool
	// peerConfirmation is the public value the peer presents for the pending
	// transition and localConfirmation the one this endpoint issues for it;
	// their Attempt is the attempt number of that transition. On the
	// initiator both are live from StageRekey, and peerConfirmationVerified
	// is the one-use authorization ActivateRekey consumes. On the responder
	// both are set together with peerConfirmationVerified when
	// AcceptRekeyConfirmation commits. They end with the local ActivateRekey,
	// an abort, or, on the responder, a superseding confirmation.
	// peerConfirmationInband says, on the responder, that the candidate it
	// committed to was its in-band candidate, and not a handshake's.
	peerConfirmation         RekeyConfirmation
	localConfirmation        RekeyConfirmation
	peerConfirmationLive     bool
	peerConfirmationVerified bool
	peerConfirmationInband   bool
	// attempt numbers the initiator's rekey attempts: it counts the
	// successful StageRekey calls of this Channel and the attempts its
	// OfferInbandRekey calls reserved, and is never reset, so a later
	// attempt always carries a higher number.
	attempt uint32
	// candidates holds, on the responder, the handshakes staged for the next
	// epoch that it has not committed to, oldest first and at most
	// maxRekeyCandidates. They exist only while both local directions are on
	// the same epoch.
	candidates []*rekeyCandidate
	// inband is, on the responder, the next epoch its latest in-band answer
	// derived, held beside the candidates and under the same rules, or nil.
	// answering is, on the responder, the candidate of the one answer it is
	// making without the locks, from the reservation of its offer until it
	// becomes inband, or nil; it is destroyed with the candidates. offer is,
	// on the initiator, its outstanding in-band offer, or one it is signing,
	// or nil; it never coexists with a pending transition.
	inband    *inbandCandidate
	answering *inbandCandidate
	offer     *outstandingOffer

	// signing is this endpoint's in-band signer and the peer's identity key,
	// or nil for a Channel without a signer. The constructor sets it before
	// the Channel is returned and nothing changes it, so it is read without
	// a lock. It is not among the keys: a copy of the Channel's state holds
	// no signer.
	signing *inbandSigning
}

// NewChannel consumes an authenticated Session to derive one process-lifetime
// record channel. The direction comes from the Session's authenticated
// handshake role and cannot be supplied by the caller. On success NewChannel
// zeroes session, preventing a second Channel in this process from
// restarting the same key at epoch and sequence zero. On error before key
// derivation, session is unchanged.
//
// That protection covers one Session value and not the handshake behind it.
// The initial keys depend on the handshake alone, so a responder whose
// one-time-prekey store is rolled back, and which therefore accepts a
// recorded handshake a second time, builds the same Channel again and seals
// from epoch and sequence zero under message keys it has already used. Each
// record draws a fresh IV, so the two records under one key do not share an
// IV except with the probability of a collision of two random 96-bit
// values. What remains is that the rebuilt Channel, whose replay window is
// new, opens again the records recorded from the first one. Only a Link
// keeps the two apart, except with negligible probability, by a salt the
// responder draws for each handshake it answers (see Link); a Channel used
// directly relies on the store never returning a consumed one-time prekey.
//
// NewChannel returns an error wrapping ake.ErrUsage for a nil session,
// invalid ChannelOptions or a Signer that is not this endpoint's identity,
// and ake.ErrSessionClosed for a session that is already closed or
// consumed.
func NewChannel(session *ake.Session, opts ChannelOptions) (*Channel, error) {
	if session == nil {
		return nil, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	role, err := session.Role()
	if err != nil {
		return nil, err
	}
	if role != ake.RoleInitiator && role != ake.RoleResponder {
		return nil, fmt.Errorf("%w: invalid session role", ake.ErrUsage)
	}
	binding, err := session.Binding()
	if err != nil {
		return nil, err
	}
	var signing *inbandSigning
	if opts.Signer != nil {
		// The identities the Session's handshake authenticated: the signer
		// must hold this endpoint's, and the peer's in-band messages are
		// verified against the other, never against a key a frame carries.
		local, peer, err := linkseam.Identities(session)
		if err != nil {
			return nil, err
		}
		if signing, err = newInbandSigning(opts.Signer, local, peer); err != nil {
			return nil, err
		}
	}
	// The record root is written into memory newFromRoot holds and clears,
	// as is every key derived from it, so that no copy of it is left in a
	// result slot on the stack below the caller.
	c, err := newFromRoot(role, binding, opts, func(root *[32]byte) error {
		return linkseam.ConsumeRecordRoot(session, root)
	})
	if err != nil {
		return nil, err
	}
	c.signing = signing
	return c, nil
}

// newFromRoot builds a Channel for role and binding from the root that
// deriveRoot writes into the array it is given, which newFromRoot clears. It
// calls deriveRoot only after opts has been checked, so that a refused option
// consumes nothing. The root, the two chain keys, the admission key, the
// channel instance identifier and the rekey secret are each written through
// a pointer into memory newFromRoot clears before it returns, as a ratchet
// step writes its keys.
func newFromRoot(role ake.SessionRole, binding ake.SessionBinding, opts ChannelOptions, deriveRoot func(root *[32]byte) error) (*Channel, error) {
	if role != ake.RoleInitiator && role != ake.RoleResponder {
		return nil, fmt.Errorf("%w: invalid session role", ake.ErrUsage)
	}
	window, maxSkip, rekeyGrace, err := opts.effective()
	if err != nil {
		return nil, err
	}
	var root, send, receive, admitKey, instanceID, rekeySecret [32]byte
	defer clear(root[:])
	defer clear(send[:])
	defer clear(receive[:])
	defer clear(admitKey[:])
	defer clear(instanceID[:])
	defer clear(rekeySecret[:])
	if err := deriveRoot(&root); err != nil {
		return nil, err
	}
	if err := deriveChains(&root, role, initialEpoch, &send, &receive); err != nil {
		return nil, err
	}
	if err := deriveAdmitKey(&root, binding, initialEpoch, &admitKey); err != nil {
		return nil, err
	}
	if err := deriveChannelInstanceID(&root, binding, &instanceID); err != nil {
		return nil, err
	}
	if err := deriveInitialRekeySecret(&root, binding, &rekeySecret); err != nil {
		return nil, err
	}
	// Public derivations through the same caller frames overwrite what the
	// secret derivations can leave there. Their outputs change no state.
	var zeroRoot, scrubSend, scrubReceive, scrubAdmitKey, scrubInstanceID, scrubRekeySecret [32]byte
	if err := deriveInitialRekeySecret(&zeroRoot, binding, &scrubRekeySecret); err != nil {
		return nil, err
	}
	if err := deriveChannelInstanceID(&zeroRoot, binding, &scrubInstanceID); err != nil {
		return nil, err
	}
	if err := deriveAdmitKey(&zeroRoot, binding, initialEpoch, &scrubAdmitKey); err != nil {
		return nil, err
	}
	if err := deriveChains(&zeroRoot, role, initialEpoch, &scrubSend, &scrubReceive); err != nil {
		return nil, err
	}
	clear(scrubSend[:])
	clear(scrubReceive[:])
	clear(scrubAdmitKey[:])
	clear(scrubInstanceID[:])
	clear(scrubRekeySecret[:])
	c := &Channel{channelState: &channelState{
		channelKeys: &channelKeys{
			recv: receiveState{
				epoch: initialEpoch,
				// One position for the highest accepted sequence number plus
				// ReplayWindow below it, so a skip of MaxSkip == ReplayWindow
				// records leaves every skipped record inside the window.
				replaySeen: newReplayWindow(window + 1),
			},
			binding: binding,
		},
		strict:     opts.StrictOrder,
		maxSkip:    uint64(maxSkip),
		sendLive:   true,
		recvLive:   true,
		role:       role,
		sendEpoch:  initialEpoch,
		rekeyGrace: uint64(rekeyGrace),
		rekeyLive:  true,
	}}
	moveKey(&c.sendChain, &send)
	moveKey(&c.recv.chain, &receive)
	moveKey(&c.admitKey, &admitKey)
	moveKey(&c.instanceID, &instanceID)
	moveKey(&c.rekeySecret, &rekeySecret)
	if role == ake.RoleInitiator {
		c.sendDir, c.recvDir = directionI2R, directionR2I
	} else {
		c.sendDir, c.recvDir = directionR2I, directionI2R
	}
	return c, nil
}

// deriveChains writes the two chain keys of epoch, derived from root, into
// send and receive, which its caller holds and clears; on error both are
// clear.
func deriveChains(root *[32]byte, role ake.SessionRole, epoch uint32, send, receive *[32]byte) error {
	clear(send[:])
	clear(receive[:])
	if role != ake.RoleInitiator && role != ake.RoleResponder {
		return fmt.Errorf("%w: invalid session role", ake.ErrUsage)
	}
	i2r, r2i := send, receive
	if role == ake.RoleResponder {
		i2r, r2i = receive, send
	}
	if err := expand(root, i2rLabel, epoch, i2r); err != nil {
		return err
	}
	if err := expand(root, r2iLabel, epoch, r2i); err != nil {
		clear(i2r[:])
		return err
	}
	return nil
}

// deriveInitialRekeySecret separates the state carried across rekeys from the
// epoch root used to derive record chains, and writes it into out, which its
// caller holds and clears. The Channel retains only this one-way image after
// NewChannel clears the consumed Session export.
func deriveInitialRekeySecret(root *[32]byte, binding ake.SessionBinding, out *[32]byte) error {
	clear(out[:])
	var epoch [4]byte
	binary.BigEndian.PutUint32(epoch[:], initialEpoch)
	info, err := ake.BuildAAD([]byte(rekeyChainLabel), binding[:], epoch[:])
	if err != nil {
		return err
	}
	defer clear(info)
	hkdfSHA384(root, info, out)
	return nil
}

// deriveRekeyMaterial is the rekey combiner of SPEC.md section 11. It
// combines current, the carried rekey secret, and input, the rekey-input
// export of the handshake, into the epoch root of the next epoch and the
// next rekey secret. Each input keys only HMACs of its own: a commitment to
// the public context X, a hash of the binding and the epoch, and a share
// over the other input's commitment, so that each share depends on both
// inputs. The two shares XORed give the combined key P, under which the
// epoch root and then, last, the next rekey secret are derived.
//
// Every HMAC runs in arrays on the stack that are cleared before it
// returns, and every value is written through a pointer into memory this
// function or its caller holds and clears, so that no copy of them is left
// in an argument or result slot on the stack: the commitments and the
// shares are cleared once P is computed, and P once both outputs are. Two
// HMACs under the public X, whose outputs are cleared, overwrite what
// SHA-384 leaves on the stack of the secret-keyed HMACs before them: one
// with a field, after the share under the rekey input, runs through the
// frames of the four HMACs with a field; one with a label alone, after the
// next rekey secret, which is derived after the epoch root, runs through
// the frames of the two under P. On error epochRoot and next are clear.
// The initiator derives the record chains, the admission key and both
// confirmations from the epoch root and then immediately clears it; a
// responder keeps it in a rekeyCandidate until that candidate is committed
// or destroyed.
func deriveRekeyMaterial(current, input *[32]byte, binding ake.SessionBinding, epoch uint32, epochRoot, next *[32]byte) error {
	clear(epochRoot[:])
	clear(next[:])
	var encodedEpoch [4]byte
	binary.BigEndian.PutUint32(encodedEpoch[:], epoch)
	framed, err := ake.BuildAAD([]byte(rekeyContextLabel), binding[:], encodedEpoch[:])
	if err != nil {
		return err
	}
	x := sha512.Sum384(framed)
	clear(framed)

	var cq, ch, tq, th, p [sha512.Size384]byte
	defer clear(cq[:])
	defer clear(ch[:])
	defer clear(tq[:])
	defer clear(th[:])
	defer clear(p[:])
	hmacSHA384Field(current[:], rekeyCQLabel, &x, &cq)
	hmacSHA384Field(input[:], rekeyCHLabel, &x, &ch)
	hmacSHA384Field(current[:], rekeyTQLabel, &ch, &tq)
	hmacSHA384Field(input[:], rekeyTHLabel, &cq, &th)
	// One more HMAC with a field, under the public X, runs through the
	// frames of the four above and overwrites what SHA-384 left there of
	// the last, under the rekey input. Its output is public and is cleared.
	var scrub [sha512.Size384]byte
	hmacSHA384Field(x[:], rekeySXLabel, &x, &scrub)
	clear(scrub[:])
	subtle.XORBytes(p[:], tq[:], th[:])
	clear(cq[:])
	clear(ch[:])
	clear(tq[:])
	clear(th[:])
	hmacSHA384Label(p[:], rekeyERLabel, epochRoot)
	hmacSHA384Label(p[:], rekeyRSLabel, next)
	// One more HMAC, under the public X and of an empty label, runs through
	// the same frames as the last and overwrites what SHA-384 left there of
	// the next rekey secret and of P. Its output is public and is cleared.
	var sink [32]byte
	hmacSHA384Label(x[:], "", &sink)
	clear(sink[:])
	clear(p[:])
	return nil
}

// deriveRekeyConfirmation returns a public, one-way commitment to the staged
// epoch root, bound to the initiator's attempt number and separated by the
// direction of the endpoint that sends it. It detects crossed fresh
// handshakes before either endpoint destroys its active sending state. A
// reflected value equals the expected peer value, and a value with an
// altered attempt number equals a value either endpoint expects, only with
// probability about 2^-256 for ideal outputs; for HMAC-SHA384 the bound adds
// the advantages that SPEC.md section 11, "Rekey derivation", names.
func deriveRekeyConfirmation(root *[32]byte, binding ake.SessionBinding, epoch, attempt uint32, senderDirection byte) ([32]byte, error) {
	var out [32]byte
	var encodedEpoch, encodedAttempt [4]byte
	binary.BigEndian.PutUint32(encodedEpoch[:], epoch)
	binary.BigEndian.PutUint32(encodedAttempt[:], attempt)
	info, err := ake.BuildAAD([]byte(rekeyConfirmLabel), binding[:], encodedEpoch[:], encodedAttempt[:], []byte{senderDirection})
	if err != nil {
		return out, err
	}
	defer clear(info)
	hkdfSHA384(root, info, &out)
	return out, nil
}

// expand writes the key of label and epoch, expanded from root, into out,
// which its caller holds and clears; on error out is clear.
func expand(root *[32]byte, label string, epoch uint32, out *[32]byte) error {
	clear(out[:])
	info := make([]byte, len(label)+4)
	copy(info, label)
	binary.BigEndian.PutUint32(info[len(label):], epoch)
	hkdfSHA384(root, info, out)
	clear(info)
	return nil
}

// makeAEAD is the AES-GCM of one record under its message key. Its Seal
// has Go's cryptographic module draw the record's IV and writes it before
// the ciphertext; its Open reads the IV from there. The AES-256 key
// schedule it expands from the message key stays in heap objects the
// package cannot clear (see the package documentation, "Roles, IVs and
// labels"). The package's tests replace makeAEAD to seal under a fixed IV
// and compare the record with a test vector; nothing outside the package
// can reach it.
var makeAEAD = newRecordAEAD

func newRecordAEAD(key []byte) (cipher.AEAD, error) {
	if key == nil {
		return nil, ErrClosed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("ake/record: aes: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func moveKey(dst, src *[32]byte) {
	*dst = *src
	clear(src[:])
}

// epochWord repeats direction in the high bit of the wire epoch word, which
// the associated data of every record authenticates with the rest of the
// header.
func epochWord(direction byte, epoch uint32) uint32 {
	if direction != directionI2R && direction != directionR2I {
		panic("ake/record: invalid internal direction")
	}
	if epoch > maxEpoch {
		panic("ake/record: epoch exceeds the epoch word")
	}
	word := epoch
	if direction == directionR2I {
		word |= 1 << 31
	}
	return word
}

func header(direction byte, epoch uint32, sequence uint64) [HeaderSize]byte {
	var out [HeaderSize]byte
	out[0] = wireVersion
	out[1] = direction
	binary.BigEndian.PutUint32(out[2:6], epochWord(direction, epoch))
	binary.BigEndian.PutUint64(out[6:14], sequence)
	return out
}

func effectiveAAD(h, aad []byte) ([]byte, error) {
	return ake.BuildAAD([]byte(aadLabel), h, aad)
}

// ratchetStep is one step of a chain: HMAC-SHA-384 under the chain key of
// the message-key label into message and of the next-chain label into next.
// It writes both through the caller's pointers rather than returning them,
// then runs the same non-inlined HMAC frame under a public zero key. That
// pass overwrites what SHA-384 left there of the next chain key; Seal and
// Open clear the two caller-owned outputs after moving the next key into
// live state. TestSealAndOpenLeaveNoRatchetKeyOnTheDeadStack holds the
// measured result on amd64 and 386.
func ratchetStep(chain, message, next *[32]byte) {
	hmacSHA384Label(chain[:], messageLabel, message)
	hmacSHA384Label(chain[:], nextLabel, next)
	var zero, scrub [32]byte
	hmacSHA384Label(zero[:], "", &scrub)
	clear(scrub[:])
}

// hmacLabelBlock is the block of SHA-384, and the longest label
// hmacSHA384Label takes.
const hmacLabelBlock = sha512.BlockSize

// hmacSHA384Label writes the leftmost 32 bytes of HMAC-SHA-384 of a label
// of the package's own, at most one block long, as the ratchet and the Link's
// options refusal use it. It is computed in arrays of its own, which stay on
// the stack, so no pad of the key is left on the heap as the pads
// crypto/hmac derives would be. The inner and outer pads, each the key XORed
// with a constant, and the inner hash are cleared before it returns, so that
// neither pad stays, as the bytes of the pad, on the stack below its caller
// once it has returned, and no copy of the inner hash but what SHA-384
// leaves; TestRatchetStepLeavesNoPadOfTheChainKeyOnTheDeadStack and
// TestRefusalLeavesNoPadOfTheRefusalKeyOnTheDeadStack hold that on amd64
// and 386. What sha512.Sum384 leaves on that stack can include the HMAC
// output, its state after the outer pad and the inner hash, from which that
// output follows, and copies of the inner hash and message-schedule words.
// Their presence depends on the Go build and architecture.
// Secret callers run this same non-inlined function once more under a public
// key, so that public computation occupies the frame last. The package does
// not use runtime/secret while it is experimental; on linux/amd64 and
// linux/arm64, runtime/secret erases the stack of a function run inside it
// (see the package documentation, "Roles, IVs and labels").
// TestRatchetStepMatchesHMACReference and TestHMACOfALabelIsHMACAsDefined
// pin it to crypto/hmac and to HMAC as RFC 2104 defines it. A longer label
// is a fault of the package and panics.
//
//go:noinline
func hmacSHA384Label(key []byte, label string, out *[32]byte) {
	const blockSize = hmacLabelBlock
	if len(label) > blockSize {
		panic("ake/record: an HMAC label longer than one block")
	}
	var inner [2 * blockSize]byte
	for i := range blockSize {
		inner[i] = 0x36
	}
	for i := range key {
		inner[i] ^= key[i]
	}
	copy(inner[blockSize:], label)
	innerHash := sha512.Sum384(inner[:blockSize+len(label)])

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

// hmacSHA384Field computes a full HMAC-SHA-384 of a label of the
// package's own followed by a 48-byte field, as the rekey combiner uses it,
// and writes it into out. It is computed as hmacSHA384Label computes its
// HMAC, with a 48-byte field after the label: in arrays of its own, which
// stay on the stack and which it clears, with the inner hash, before it
// returns, so that no pad of the key is left on the heap, nor as the bytes
// of the pad on the stack below its caller. The field is copied into those
// arrays from where it lies, never through a string or a slice of its own.
// What sha512.Sum384 leaves on that stack is what hmacSHA384Label's
// documentation says it leaves there: the HMAC's output among it, and,
// depending on the Go release and on the SHA-384 implementation the build
// uses, part of the outer pad that depends on the key, as
// message-schedule words. TestHMACOfALabelAndAFieldIsHMACAsDefined pins it
// to crypto/hmac. A label that leaves less than 48 bytes of the block for
// the field is a fault of the package and panics.
func hmacSHA384Field(key []byte, label string, field, out *[sha512.Size384]byte) {
	const blockSize = hmacLabelBlock
	if len(label) > blockSize-len(field) {
		panic("ake/record: an HMAC label and field longer than one block")
	}
	var inner [2 * blockSize]byte
	for i := range blockSize {
		inner[i] = 0x36
	}
	for i := range key {
		inner[i] ^= key[i]
	}
	copy(inner[blockSize:], label)
	copy(inner[blockSize+len(label):], field[:])
	innerHash := sha512.Sum384(inner[:blockSize+len(label)+len(field)])

	var outer [blockSize + sha512.Size384]byte
	for i := range blockSize {
		outer[i] = 0x5c
	}
	for i := range key {
		outer[i] ^= key[i]
	}
	copy(outer[blockSize:], innerHash[:])
	*out = sha512.Sum384(outer[:])
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
}

// Seal authenticates and encrypts one plaintext. The returned record contains
// its authenticated direction, epoch, and sequence header, the IV that the
// cryptographic module drew for it, the ciphertext and the tag: it is
// len(plaintext) + 42 bytes. Sequence numbers increase within each sending
// epoch and start from zero in the next, so a live Channel never seals two
// records with the same direction, epoch and sequence number.
//
// A plaintext longer than one AES-GCM encryption carries, 2^32 - 2 blocks of
// 16 bytes (68,719,476,704 bytes), or than an int holds less the record's 42
// bytes, is refused with an error wrapping ake.ErrUsage before anything is
// derived; the Channel is unchanged. On a 64-bit platform the first bound
// is the one that applies, and on a 32-bit one the second.
//
// An aad longer than ake.BuildAAD accepts as a field after the record's
// label and header, 2^32 - 1 bytes, or on a 32-bit platform 2^31 - 44
// bytes, beyond which what the record is sealed under is longer than an
// int holds, returns an error wrapping ake.ErrUsage. Seal returns it after
// the plaintext's bound, ErrClosed and ErrExhausted, and before anything
// is derived; the Channel is unchanged.
func (c *Channel) Seal(plaintext, aad []byte) ([]byte, error) {
	if c == nil {
		return nil, errNilChannel
	}
	if !sealable(len(plaintext), 0, 0) {
		return nil, errTooLarge
	}
	if c.channelState == nil {
		return nil, ErrClosed
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if !c.sendLive {
		return nil, ErrClosed
	}
	if c.sendSeq == math.MaxUint64 {
		return nil, ErrExhausted
	}
	h := header(c.sendDir, c.sendEpoch, c.sendSeq)
	effective, err := effectiveAAD(h[:], aad)
	if err != nil {
		return nil, err
	}
	var messageKey, nextChain [32]byte
	defer clear(messageKey[:])
	defer clear(nextChain[:])
	ratchetStep(&c.sendChain, &messageKey, &nextChain)
	g, err := makeAEAD(messageKey[:])
	if err != nil {
		clear(nextChain[:])
		return nil, err
	}
	out := make([]byte, HeaderSize, HeaderSize+len(plaintext)+g.Overhead())
	copy(out, h[:])
	out = g.Seal(out, nil, plaintext, effective)
	clear(c.sendChain[:])
	moveKey(&c.sendChain, &nextChain)
	c.sendSeq++
	return out, nil
}

// Open authenticates and decrypts one record. A record is entered into the
// replay window only after successful authentication, so corrupt traffic
// cannot consume sequence numbers or move the window.
//
// The first authenticated record of a staged epoch promotes the receiving
// direction to that epoch. On the channel initiator this happens only after
// its own ActivateRekey: until then a staged-epoch record returns ErrEpoch and
// changes nothing, so the peer cannot move the initiator into an epoch it may
// still withdraw. A responder that follows the procedure sends no such record
// that early.
//
// An aad longer than Seal accepts returns an error wrapping ake.ErrUsage.
// Open returns it only for a record that none of ErrClosed, ErrMalformed,
// ErrWrongDirection, ErrEpoch, ErrRekeyStalled, ErrExhausted and the
// replay check (ErrReplay and ErrTooOld, or under StrictOrder ErrReplay and
// ErrOutOfOrder) refuses first, and before any key is derived; the replay
// window is unchanged.
func (c *Channel) Open(record, aad []byte) ([]byte, error) {
	if c == nil {
		return nil, errNilChannel
	}
	if c.channelState == nil {
		return nil, ErrClosed
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if !c.recvLive {
		return nil, ErrClosed
	}
	if len(record) < recordOverhead {
		return nil, ErrMalformed
	}
	if !recordLengthAllowed(uint64(len(record))) {
		return nil, ErrMalformed
	}
	h := record[:HeaderSize]
	if h[0] != wireVersion {
		return nil, fmt.Errorf("%w: version %d", ErrMalformed, h[0])
	}
	if h[1] != c.recvDir {
		return nil, ErrWrongDirection
	}
	epoch := binary.BigEndian.Uint32(h[2:6])
	state := &c.recv
	promote := false
	if epoch != epochWord(c.recvDir, c.recv.epoch) {
		if c.pendingRecv == nil || epoch != epochWord(c.recvDir, c.pendingRecv.epoch) {
			return nil, ErrEpoch
		}
		// The initiator decides the transition, so its receiving direction
		// enters the staged epoch only after its sending direction has.
		// graceLive records exactly that under recvMu; the sending state
		// itself is guarded by sendMu, which Open must not take here.
		if c.role == ake.RoleInitiator && !c.graceLive {
			return nil, ErrEpoch
		}
		state = c.pendingRecv
		promote = true
	} else if c.graceLive && c.oldSinceActivate >= c.rekeyGrace {
		return nil, ErrRekeyStalled
	}
	plaintext, err := c.openState(state, record, aad)
	if err != nil {
		return nil, err
	}
	if promote {
		promoted := c.pendingRecv
		c.recv.clear()
		c.recv = *promoted
		// The assignment moves array values but shares map storage. Scrub only
		// the detached chain copy; receiveState.clear would erase live maps now
		// owned by c.recv.
		clear(promoted.chain[:])
		c.pendingRecv = nil
		c.graceLive = false
		c.oldSinceActivate = 0
		// On the responder this promotion is what ActivateRekey waits for: an
		// authenticated record on the staged chain shows that the initiator
		// has entered the epoch and can no longer withdraw it.
		c.promoteRekeySecret()
	} else if c.graceLive {
		c.oldSinceActivate++
	}
	return plaintext, nil
}

func (c *Channel) openState(state *receiveState, record, aad []byte) ([]byte, error) {
	h := record[:HeaderSize]
	sequence := binary.BigEndian.Uint64(h[6:14])
	if sequence == math.MaxUint64 {
		return nil, ErrExhausted
	}
	if c.strict {
		if sequence < state.next {
			return nil, ErrReplay
		}
		if sequence > state.next {
			return nil, ErrOutOfOrder
		}
	} else if err := state.replaySeen.check(sequence); err != nil {
		return nil, err
	}
	effective, err := effectiveAAD(h, aad)
	if err != nil {
		return nil, err
	}
	var messageKey, nextChain [32]byte
	defer clear(messageKey[:])
	defer clear(nextChain[:])
	fromSkipped, err := c.receiveKey(state, sequence, &messageKey, &nextChain)
	if err != nil {
		return nil, err
	}
	g, err := makeAEAD(messageKey[:])
	if err != nil {
		clear(nextChain[:])
		return nil, err
	}
	plaintext, err := g.Open(nil, nil, record[HeaderSize:], effective)
	if err != nil {
		clear(nextChain[:])
		return nil, ErrAuthentication
	}
	if c.strict {
		clear(state.chain[:])
		moveKey(&state.chain, &nextChain)
		state.next++
	} else if fromSkipped {
		clear(state.skipped[sequence][:])
		delete(state.skipped, sequence)
		clear(nextChain[:])
	} else {
		clear(state.chain[:])
		moveKey(&state.chain, &nextChain)
		c.commitAhead(state, sequence)
		state.next = sequence + 1
		oldFloor := state.replaySeen.floor()
		state.replaySeen.mark(sequence)
		newFloor := state.replaySeen.floor()
		if newFloor-oldFloor > state.replaySeen.size {
			pruneSkippedBefore(state.skipped, newFloor)
		} else {
			c.pruneSkipped(state, oldFloor)
		}
	}
	if !c.strict && fromSkipped {
		state.replaySeen.mark(sequence)
	}
	return plaintext, nil
}

// Epoch returns the active sending epoch. During a staged transition, the
// receive epoch can differ until a record from the staged epoch authenticates;
// ReceiveEpoch reports it explicitly.
func (c *Channel) Epoch() (uint32, error) {
	if c == nil {
		return 0, errNilChannel
	}
	if c.channelState == nil {
		return 0, ErrClosed
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if !c.sendLive {
		return 0, ErrClosed
	}
	return c.sendEpoch, nil
}

// NextSequence returns the sequence number the next record sealed gets,
// which is the number of records sealed in the active sending epoch. The
// peer accepts a record at most MaxSkip sequence numbers past the next one
// it expects, so a caller that seals without knowing what arrived uses
// NextSequence, with Epoch, to keep within that. It returns ErrClosed after
// Zero and an error wrapping ake.ErrUsage on a nil Channel.
func (c *Channel) NextSequence() (uint64, error) {
	if c == nil {
		return 0, errNilChannel
	}
	if c.channelState == nil {
		return 0, ErrClosed
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if !c.sendLive {
		return 0, ErrClosed
	}
	return c.sendSeq, nil
}

// ReceiveEpoch returns the active receiving epoch.
func (c *Channel) ReceiveEpoch() (uint32, error) {
	if c == nil {
		return 0, errNilChannel
	}
	if c.channelState == nil {
		return 0, ErrClosed
	}
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if !c.recvLive {
		return 0, ErrClosed
	}
	return c.recv.epoch, nil
}

// untouchedByRekey returns nil for a Channel at epoch 0 in both directions
// with no rekey under way: no transition staged or committed and no
// candidate held. Records sealed and opened at epoch 0, and attempts that
// AbortRekey ended, do not count. It returns ErrClosed for a Channel that
// was zeroed or that no constructor made, and an error wrapping
// ake.ErrUsage for a live Channel that has left epoch 0 or has a rekey
// under way. It changes nothing.
func (c *Channel) untouchedByRekey() error {
	if c == nil {
		return errNilChannel
	}
	if c.channelState == nil {
		return ErrClosed
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return ErrClosed
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if c.sendEpoch != initialEpoch || c.recv.epoch != initialEpoch ||
		c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive ||
		c.peerConfirmationLive || len(c.candidates) != 0 ||
		c.inband != nil || c.answering != nil || c.offer != nil {
		return fmt.Errorf("%w: the channel has left epoch 0 or has a rekey under way", ake.ErrUsage)
	}
	return nil
}

// StageRekey is the channel initiator's first rekey step. It consumes a fresh
// authenticated ake Session for the same logical channel and combines its
// rekey-input export with the current one-way rekey secret, each keying its
// own HMACs, cross-bound (SPEC section 11), to prepare the next record epoch
// without changing either active direction. Neither input alone derives the
// next epoch. The Session must have the same authenticated role and Binding
// as the Session used by NewChannel. Rekey handshakes must be initiated by
// the original channel initiator so both endpoints retain their
// authenticated roles; the responder passes its Session of the same
// handshake to AddRekeyCandidate.
//
// The channel initiator alone decides whether a staged transition happens.
// StageRekey returns its confirmation, which it sends to the responder and
// must resend, unchanged, at intervals until the reply verifies or it aborts
// the attempt: resending is what recovers a lost confirmation, a lost reply,
// and a confirmation the responder could not match when it arrived. The
// responder's value is released only by AcceptRekeyConfirmation, after the
// initiator's has been checked. The initiator passes that reply to
// VerifyRekeyConfirmation, calls ActivateRekey and sends a record; the
// responder calls ActivateRekey once that first staged-epoch record has
// authenticated. Matching epochs alone do not distinguish crossed handshakes,
// and the two endpoints' values are deliberately different.
//
// The receiving direction keeps accepting the old epoch without limit until
// the local ActivateRekey, then for at most ChannelOptions.RekeyGrace further
// authenticated records, and promotes the staged epoch only after its first
// record authenticates, which on the initiator is accepted only after its own
// ActivateRekey. Other epoch headers return ErrEpoch without changing rekey
// state; ErrEpoch is unauthenticated and must never itself trigger StageRekey
// or ActivateRekey.
//
// Before another rekey each endpoint must authenticate a current-epoch record
// from its peer so both receive directions have promoted; until then
// StageRekey returns ErrRekeyState. It also returns ErrRekeyState while a
// transition is staged: the initiator ends an attempt with ActivateRekey or
// AbortRekey, never by staging over it. Each successful call takes the next
// attempt number, which the returned confirmation carries; the numbers start
// at 1 and only go up for the lifetime of the Channel, across aborts,
// completed rekeys and epochs, and OfferInbandRekey takes them from the
// same count. When they are used up the call returns ErrExhausted and the
// Channel pair must be rebuilt. A successful call withdraws an in-band offer
// the initiator has outstanding and releases its secrets.
//
// ErrRekeyState, ErrSessionBinding, ErrExhausted, ErrClosed, a nil session
// and a call on a responder Channel (both ake.ErrUsage) do not consume
// session and change nothing, including a transition already staged. A
// session that is already closed or consumed returns ake.ErrSessionClosed.
// Which of these is reported when several apply is not specified.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) StageRekey(session *ake.Session) (RekeyConfirmation, error) {
	return c.stageRekey(session, ake.RoleInitiator, "StageRekey is for the channel initiator")
}

// AddRekeyCandidate is the channel responder's first rekey step. It consumes
// the responder's Session of a rekey handshake the initiator started, derives
// the next epoch from it and the current rekey secret exactly as StageRekey
// does, and keeps the result as a candidate: a staged handshake held apart
// from the active epoch and from a transition the responder is committed to.
// It returns nothing to send. The Session must have the same authenticated
// role and Binding as the Session used by NewChannel. Those checks do not
// tell a rekey handshake from a handshake the initiator means for a new
// Channel on the same logical channel, which passes them too: the
// application marks the purpose in the handshake's first record and calls
// NewChannel instead for that case.
//
// A candidate displaces nothing. The responder keeps up to 4; when a fifth
// is added the oldest is destroyed. Which candidate becomes the transition is
// decided by the confirmation that names it, in AcceptRekeyConfirmation, so
// a delayed handshake of an earlier attempt cannot take the place of the
// current one. The application passes every rekey handshake to
// AddRekeyCandidate as it arrives. It should call AbortRekey when candidates
// have gone unnamed for longer than a timeout of its own, so that the keys
// of abandoned handshakes do not stay in memory. The call is
// allowed while the responder is committed: the new candidate is what a
// later confirmation with a higher attempt number names to release the
// commitment. Each handshake costs the responder one one-time prekey whether
// or not its candidate is ever used.
//
// AddRekeyCandidate checks this Channel's state only. A responder whose
// receiving direction has promoted to a transition it has not activated gets
// ErrRekeyState and must call ActivateRekey first. Once it has activated, the
// call succeeds even if the initiator has not yet authenticated a record of
// the current epoch: the handshake is kept as a candidate, and no
// confirmation names it before the initiator stages its next attempt, which
// it can do only after it has authenticated such a record.
//
// ErrRekeyState, ErrSessionBinding, ErrExhausted, ErrClosed, a nil session
// and a call on an initiator Channel (both ake.ErrUsage) do not consume
// session and change nothing, including a committed transition and the
// existing candidates. ErrExhausted means the epoch counter is used up and
// the Channel pair must be rebuilt. A session that is already closed or
// consumed returns ake.ErrSessionClosed. Which of these is reported when
// several apply is not specified.
//
// A responder refused with ErrRekeyState still holds the session and may
// offer it again once the missing step has happened, which for a responder
// is its own ActivateRekey. Otherwise, and after any other failure, it
// zeroes the session and does not retry with it. It reports nothing either
// way; the initiator, receiving no reply, aborts on its own timeout and
// starts a new attempt with a fresh handshake.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) AddRekeyCandidate(session *ake.Session) error {
	_, err := c.stageRekey(session, ake.RoleResponder, "AddRekeyCandidate is for the channel responder")
	return err
}

// stageRekey derives the next epoch from session for the endpoint whose role
// is want: a pending transition and its confirmation on the initiator, a
// candidate on the responder. wrongRole is the usage text for a Channel of
// the other role.
func (c *Channel) stageRekey(session *ake.Session, want ake.SessionRole, wrongRole string) (RekeyConfirmation, error) {
	if c == nil {
		return RekeyConfirmation{}, errNilChannel
	}
	if session == nil {
		return RekeyConfirmation{}, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	if c.channelState == nil {
		return RekeyConfirmation{}, ErrClosed
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return RekeyConfirmation{}, ErrClosed
	}
	if c.role != want {
		return RekeyConfirmation{}, fmt.Errorf("%w: %s", ake.ErrUsage, wrongRole)
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	// Every refusal below returns before anything is destroyed or consumed.
	initiator := c.role == ake.RoleInitiator
	if c.sendEpoch != c.recv.epoch {
		// The previous transition has not completed in both directions.
		return RekeyConfirmation{}, ErrRekeyState
	}
	if initiator && (c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive) {
		// The initiator has one attempt at a time. A responder may hold a
		// committed transition here; its candidates are kept beside it.
		return RekeyConfirmation{}, ErrRekeyState
	}
	if c.sendEpoch == maxEpoch {
		return RekeyConfirmation{}, ErrExhausted
	}
	nextEpoch := c.sendEpoch + 1
	role, err := session.Role()
	if err != nil {
		return RekeyConfirmation{}, err
	}
	binding, err := session.Binding()
	if err != nil {
		return RekeyConfirmation{}, err
	}
	if role != c.role || binding != c.binding {
		return RekeyConfirmation{}, ErrSessionBinding
	}
	if !c.rekeyLive {
		return RekeyConfirmation{}, ErrRekeyState
	}
	if initiator && c.attempt == math.MaxUint32 {
		return RekeyConfirmation{}, ErrExhausted
	}
	// The rekey input is written through a pointer into this array, which is
	// cleared before the call returns, so that no copy of it is left in a
	// result slot on the stack below its caller.
	var input [32]byte
	defer clear(input[:])
	if err := linkseam.ConsumeRekeyInput(session, &input); err != nil {
		return RekeyConfirmation{}, err
	}
	if !initiator {
		candidate := new(rekeyCandidate)
		if _, err := c.stageFromInput(&input, nextEpoch, 0, candidate); err != nil {
			return RekeyConfirmation{}, err
		}
		if len(c.candidates) == maxRekeyCandidates {
			c.removeCandidate(0)
		}
		c.candidates = append(c.candidates, candidate)
		return RekeyConfirmation{}, nil
	}
	attempt := c.attempt + 1
	confirmation, err := c.stageFromInput(&input, nextEpoch, attempt, nil)
	if err != nil {
		return RekeyConfirmation{}, err
	}
	c.attempt = attempt
	// The handshake's attempt takes the place of an in-band offer the
	// initiator had outstanding.
	c.releaseOffer()
	return confirmation, nil
}

// stageFromInput derives the next epoch from input, the rekey input that
// its caller holds and clears, and the current rekey secret, by the rekey
// derivation of SPEC.md section 11. On the responder it writes the result
// into candidate, which keeps the epoch root until a confirmation names it;
// on the initiator, whose candidate is nil, it installs the result as the
// pending transition of attempt and returns the initiator's confirmation.
// It is the one path of both sources of a rekey input, a rekey handshake's
// export (StageRekey and AddRekeyCandidate) and an in-band exchange
// (CompleteInbandRekey and AnswerInbandRekey). The caller holds sendMu,
// recvMu and rekeyMu and has made every check: both directions are on the
// epoch before nextEpoch and, on the initiator, nothing is pending. On
// error nothing has changed.
func (c *Channel) stageFromInput(input *[32]byte, nextEpoch, attempt uint32, candidate *rekeyCandidate) (RekeyConfirmation, error) {
	// The epoch root, the next rekey secret, the two chain keys and the
	// admission key are each written through a pointer into these arrays,
	// which are cleared before the call returns, so that no copy of them is
	// left in a result slot on the stack below its caller.
	var epochRoot, nextRekeySecret, send, receive, admitKey [32]byte
	defer clear(epochRoot[:])
	defer clear(nextRekeySecret[:])
	defer clear(send[:])
	defer clear(receive[:])
	defer clear(admitKey[:])
	initiator := c.role == ake.RoleInitiator
	if err := deriveRekeyMaterial(&c.rekeySecret, input, c.binding, nextEpoch, &epochRoot, &nextRekeySecret); err != nil {
		return RekeyConfirmation{}, err
	}
	if err := deriveChains(&epochRoot, c.role, nextEpoch, &send, &receive); err != nil {
		return RekeyConfirmation{}, err
	}
	if err := deriveAdmitKey(&epochRoot, c.binding, nextEpoch, &admitKey); err != nil {
		return RekeyConfirmation{}, err
	}
	// A public derivation through the same frames overwrites what the
	// admission key's derivation under the epoch root can leave there. Its
	// output is public and is cleared.
	var zeroRoot, scrubAdmitKey [32]byte
	if err := deriveAdmitKey(&zeroRoot, c.binding, nextEpoch, &scrubAdmitKey); err != nil {
		return RekeyConfirmation{}, err
	}
	clear(scrubAdmitKey[:])
	if !initiator {
		var scrubSend, scrubReceive [32]byte
		if err := deriveChains(&zeroRoot, c.role, nextEpoch, &scrubSend, &scrubReceive); err != nil {
			return RekeyConfirmation{}, err
		}
		clear(scrubSend[:])
		clear(scrubReceive[:])
		// The responder of a handshake learns the attempt number only from the
		// confirmation, so the candidate keeps the root until
		// AcceptRekeyConfirmation names it or it is destroyed.
		candidate.epoch = nextEpoch
		moveKey(&candidate.root, &epochRoot)
		moveKey(&candidate.send, &send)
		moveKey(&candidate.receive, &receive)
		moveKey(&candidate.rekeySecret, &nextRekeySecret)
		moveKey(&candidate.admitKey, &admitKey)
		return RekeyConfirmation{}, nil
	}
	confirmation, err := deriveRekeyConfirmation(&epochRoot, c.binding, nextEpoch, attempt, c.sendDir)
	if err != nil {
		return RekeyConfirmation{}, err
	}
	peerConfirmation, err := deriveRekeyConfirmation(&epochRoot, c.binding, nextEpoch, attempt, c.recvDir)
	if err != nil {
		return RekeyConfirmation{}, err
	}
	scrubConfirmation, err := deriveRekeyConfirmation(&zeroRoot, c.binding, nextEpoch, attempt, c.recvDir)
	if err != nil {
		return RekeyConfirmation{}, err
	}
	clear(scrubConfirmation[:])
	c.installPending(nextEpoch, &send, &receive, &nextRekeySecret, &admitKey)
	c.peerConfirmation = RekeyConfirmation{Epoch: nextEpoch, Attempt: attempt, Tag: peerConfirmation}
	c.localConfirmation = RekeyConfirmation{Epoch: nextEpoch, Attempt: attempt, Tag: confirmation}
	c.peerConfirmationLive = true
	c.peerConfirmationVerified = false
	return c.localConfirmation, nil
}

// installPending makes the given chains, next rekey secret and admission key
// the Channel's pending transition to epoch and scrubs the caller's copies.
// Nothing may be pending. The caller holds sendMu, recvMu and rekeyMu.
func (c *Channel) installPending(epoch uint32, send, receive, rekeySecret, admitKey *[32]byte) {
	moveKey(&c.pendingSend, send)
	c.pendingSendEpoch = epoch
	c.pendingSendLive = true
	c.pendingRecv = &receiveState{
		epoch:      epoch,
		replaySeen: newReplayWindow(uint(c.recv.replaySeen.size)),
	}
	moveKey(&c.pendingRecv.chain, receive)
	moveKey(&c.pendingRekeySecret, rekeySecret)
	moveKey(&c.pendingAdmitKey, admitKey)
	c.pendingRekeyLive = true
	c.graceLive = false
	c.oldSinceActivate = 0
}

// removeCandidate destroys the candidate at index and closes the gap, keeping
// the others in order. The caller holds rekeyMu.
func (c *Channel) removeCandidate(index int) {
	c.candidates[index].destroy()
	last := len(c.candidates) - 1
	copy(c.candidates[index:], c.candidates[index+1:])
	c.candidates[last] = nil
	c.candidates = c.candidates[:last]
}

// destroyCandidates erases every uncommitted candidate, the in-band one and
// the one of an answer being made included. The caller holds rekeyMu.
func (c *Channel) destroyCandidates() {
	for i, candidate := range c.candidates {
		candidate.destroy()
		c.candidates[i] = nil
	}
	c.candidates = nil
	c.destroyInband()
	if c.answering != nil {
		c.answering.destroy()
		c.answering = nil
	}
}

// matchesStaged reports whether peer is the value expected from the peer for
// the pending transition. The caller holds rekeyMu.
func (c *Channel) matchesStaged(peer RekeyConfirmation) bool {
	return c.peerConfirmationLive && peer.Epoch == c.peerConfirmation.Epoch &&
		peer.Attempt == c.peerConfirmation.Attempt &&
		subtle.ConstantTimeCompare(peer.Tag[:], c.peerConfirmation.Tag[:]) == 1
}

// clearConfirmations ends the confirmation state of a transition, including
// any authorization or commitment. The caller holds rekeyMu.
func (c *Channel) clearConfirmations() {
	c.peerConfirmation = RekeyConfirmation{}
	c.localConfirmation = RekeyConfirmation{}
	c.peerConfirmationLive = false
	c.peerConfirmationVerified = false
	c.peerConfirmationInband = false
}

// VerifyRekeyConfirmation is the initiator's check of the responder's reply
// against the transition staged by StageRekey. It returns nil when the
// responder staged the same handshake on the same Channel state; that
// authorizes exactly one ActivateRekey, which consumes the authorization. A
// matching value can only come from a party able to compute the staged epoch
// root, however it arrived: the call does not depend on how the value was
// carried, and the specification allows it to travel unsealed.
//
// ErrRekeyConfirmation means reply is not for the staged transition (a stale
// or foreign value, one whose attempt number differs from the staged
// attempt's, or the initiator's own reflected back): drop it and keep
// waiting, or abort on a timeout. It never revokes an authorization already
// given for the staged transition. ErrRekeyState means nothing is staged, or
// the staged transition was already activated or aborted: drop the value.
// The call returns an error wrapping ake.ErrUsage on a responder Channel,
// which uses AcceptRekeyConfirmation instead, and ErrClosed after Zero.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) VerifyRekeyConfirmation(reply RekeyConfirmation) error {
	if c == nil {
		return errNilChannel
	}
	if c.channelState == nil {
		return ErrClosed
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if !c.rekeyLive {
		return ErrClosed
	}
	if c.role != ake.RoleInitiator {
		return fmt.Errorf("%w: VerifyRekeyConfirmation is for the channel initiator", ake.ErrUsage)
	}
	if !c.peerConfirmationLive {
		return ErrRekeyState
	}
	if !c.matchesStaged(reply) {
		return ErrRekeyConfirmation
	}
	c.peerConfirmationVerified = true
	return nil
}

// AcceptRekeyConfirmation is the responder's check of the initiator's
// confirmation against the candidates added by AddRekeyCandidate. When one of
// them matches, the responder commits to it: the candidate becomes the
// pending transition, and the call returns the responder's own confirmation,
// the reply to send to the initiator the way the confirmation came. The reply
// carries the attempt number of the confirmation it answers. From then on
// AbortRekey returns ErrRekeyCommitted. Calling it again with the same value
// returns the same reply, so a lost reply can be resent. It never authorizes
// the responder's own ActivateRekey; only an authenticated staged-epoch
// record does.
//
// A responder that is already committed is released by a confirmation for
// the same epoch with a higher attempt number that matches another candidate:
// the earlier commitment is superseded, its staged keys are destroyed, and
// the responder commits to the named candidate instead. This is safe because
// a confirmation for epoch E+1 is a function of that epoch's root, which
// needs the rekey secret carried at epoch E. An initiator that activated a
// transition has destroyed that secret and moved to E+1, so everything it can
// confirm afterwards is for epoch E+2 and matches no candidate at E+1. An
// initiator has one staged attempt at a time, so a valid confirmation at E+1
// with a higher attempt number than the committed one proves that it
// withdrew the committed attempt without activating it. The attempt number
// is what keeps a delayed confirmation of an earlier, withdrawn attempt from
// doing the same: its number is lower, so it is stale. An initiator that
// vanished after the responder committed therefore leaves nothing to repair:
// the old epoch keeps working and its next attempt supersedes the
// commitment. The in-band candidate (AnswerInbandRekey) is a candidate like
// the others, named only with the attempt number of the offer the initiator
// signed; a commitment keeps it only if its attempt number is higher. A
// commitment also ends an AnswerInbandRekey that is making an answer for an
// attempt number not higher than the committed one: that call keeps no
// candidate and returns ErrRekeyState, or the error of a step of its own
// that failed before it looked at the reservation again, as
// AnswerInbandRekey lists them.
//
// ErrRekeyConfirmation means peer can never apply and is discarded: it names
// an epoch other than the one after the current receiving epoch (an earlier
// epoch is stale, and a later one cannot come from an initiator that follows
// the procedure, which stages one epoch ahead only after both directions
// reached the current one), or the responder is committed and peer, other
// than the confirmation it committed to, has an attempt number not higher
// than the committed one. The confirmation it committed to returns the same
// reply again, as above.
//
// ErrRekeyUnmatched, which matches ErrRekeyState, means peer names the next
// epoch and no candidate matches. The confirmation may have arrived before
// its handshake. The responder cannot tell that from a value that was damaged
// before the call, or whose candidate was lost or destroyed because more than
// 4 handshakes were outstanding: checking the tag needs the handshake. So the
// application keeps at most one unmatched value, the one with the highest
// attempt number, since the initiator has withdrawn every attempt below its
// latest. It offers that value again after each successful AddRekeyCandidate
// and drops it when it matches or a call returns ErrRekeyConfirmation, which
// happens at the latest when a transition completes. A value that never
// matches therefore costs one stored confirmation and one failed call per
// handshake; the initiator's resent confirmation or its next attempt
// completes the rekey regardless. The kept value is not authenticated: a
// forged confirmation with a higher attempt number takes the place of the
// initiator's early one, and the rekey then completes on the initiator's
// next resend, which the initiator times from its last send of the
// confirmation, not from the staging of the handshake: at most one resend
// interval later than it would have, if that resend arrives, and one more
// for each resend lost.
//
// Neither error changes any state and neither is a reason to abort. The call
// returns an error wrapping ake.ErrUsage on an initiator Channel, which uses
// VerifyRekeyConfirmation instead, and ErrClosed after Zero.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) AcceptRekeyConfirmation(peer RekeyConfirmation) (RekeyConfirmation, error) {
	reply, _, err := c.acceptRekeyConfirmation(peer)
	return reply, err
}

// acceptRekeyConfirmation is AcceptRekeyConfirmation that also reports, when
// it returns the reply, whether the commitment that reply answers is to the
// in-band candidate. That is decided by the candidate the confirmation
// matched, as the commitment is made, and not by its epoch and attempt
// number: a handshake candidate's root gives the tags of every attempt
// number, that of an in-band answer included.
func (c *Channel) acceptRekeyConfirmation(peer RekeyConfirmation) (RekeyConfirmation, bool, error) {
	if c == nil {
		return RekeyConfirmation{}, false, errNilChannel
	}
	if c.channelState == nil {
		return RekeyConfirmation{}, false, ErrClosed
	}
	// Committing installs the pending transition, which spans all three locks.
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return RekeyConfirmation{}, false, ErrClosed
	}
	if c.role != ake.RoleResponder {
		return RekeyConfirmation{}, false, fmt.Errorf("%w: AcceptRekeyConfirmation is for the channel responder", ake.ErrUsage)
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	committed := c.peerConfirmationLive
	if c.matchesStaged(peer) {
		return c.localConfirmation, c.peerConfirmationInband, nil
	}
	// Candidates exist only for the epoch after the receiving one:
	// AddRekeyCandidate requires both directions on the same epoch. No other
	// epoch can match now or after a later AddRekeyCandidate without the
	// receiving epoch moving.
	// The receiving epoch never exceeds maxEpoch, so the sum cannot wrap.
	if peer.Epoch != c.recv.epoch+1 || (committed && peer.Attempt <= c.peerConfirmation.Attempt) {
		return RekeyConfirmation{}, false, ErrRekeyConfirmation
	}
	// index is that of the handshake candidate peer names, or -1; named is
	// that candidate or the in-band one.
	index := -1
	var named *rekeyCandidate
	for i, candidate := range c.candidates {
		if candidate.epoch != peer.Epoch {
			continue
		}
		expected, err := deriveRekeyConfirmation(&candidate.root, c.binding, peer.Epoch, peer.Attempt, c.recvDir)
		if err != nil {
			return RekeyConfirmation{}, false, err
		}
		if subtle.ConstantTimeCompare(expected[:], peer.Tag[:]) == 1 {
			index = i
			named = candidate
			break
		}
	}
	// The in-band candidate is named only with the attempt number its
	// exchange bound into its epoch root, which the initiator signed.
	if held := c.inband; named == nil && held != nil && held.epoch == peer.Epoch && held.attempt == peer.Attempt {
		expected, err := deriveRekeyConfirmation(&held.root, c.binding, peer.Epoch, peer.Attempt, c.recvDir)
		if err != nil {
			return RekeyConfirmation{}, false, err
		}
		if subtle.ConstantTimeCompare(expected[:], peer.Tag[:]) == 1 {
			named = &held.rekeyCandidate
		}
	}
	if named == nil {
		// A public derivation through the same frames overwrites what the
		// expansions under the candidates' roots can leave there. Its output
		// is public and is cleared.
		var zeroRoot [32]byte
		scrubExpected, err := deriveRekeyConfirmation(&zeroRoot, c.binding, peer.Epoch, peer.Attempt, c.recvDir)
		if err != nil {
			return RekeyConfirmation{}, false, err
		}
		clear(scrubExpected[:])
		return RekeyConfirmation{}, false, ErrRekeyUnmatched
	}
	candidate := named
	reply, err := deriveRekeyConfirmation(&candidate.root, c.binding, peer.Epoch, peer.Attempt, c.sendDir)
	if err != nil {
		return RekeyConfirmation{}, false, err
	}
	var zeroRoot [32]byte
	scrubReply, err := deriveRekeyConfirmation(&zeroRoot, c.binding, peer.Epoch, peer.Attempt, c.sendDir)
	if err != nil {
		return RekeyConfirmation{}, false, err
	}
	clear(scrubReply[:])
	if committed {
		// Supersede the earlier commitment. The argument above says the
		// initiator never activated it, so neither local direction can have
		// entered it, and the calls above already refuse once one has: the
		// candidates are destroyed when the receiving direction promotes.
		// This check is a second line that no sequence of exported calls
		// reaches. It refuses rather than destroy keys under which a record
		// has authenticated.
		if !c.pendingSendLive || c.pendingRecv == nil {
			return RekeyConfirmation{}, false, ErrRekeyState
		}
		c.destroyStaged()
	}
	c.installPending(candidate.epoch, &candidate.send, &candidate.receive, &candidate.rekeySecret, &candidate.admitKey)
	c.peerConfirmation = peer
	c.localConfirmation = RekeyConfirmation{Epoch: peer.Epoch, Attempt: peer.Attempt, Tag: reply}
	c.peerConfirmationLive = true
	c.peerConfirmationVerified = true
	c.peerConfirmationInband = index < 0
	// The expected confirmation and the reply are stored, so the root has no
	// further use: removing the candidate erases it. The other handshake
	// candidates stay, since a later confirmation may name them. The in-band
	// candidate stays only with a higher attempt number than the one
	// committed to: it is named only at its own number, and a lower or equal
	// one is stale while the commitment lasts. The same holds for the
	// candidate of an answer being made, whose call then keeps nothing.
	if index >= 0 {
		c.removeCandidate(index)
	}
	if held := c.inband; held != nil && (index < 0 || held.attempt <= peer.Attempt) {
		c.destroyInband()
	}
	if res := c.answering; res != nil && res.attempt <= peer.Attempt {
		res.destroy()
		c.answering = nil
	}
	return c.localConfirmation, c.peerConfirmationInband, nil
}

// ActivateRekey switches the sending direction to the staged epoch, the one
// prepared by StageRekey on the initiator and committed to through
// AcceptRekeyConfirmation on the responder, and returns that epoch. It
// destroys the old sending chain and restarts its sequence at zero. The
// initiator activates first: it needs a successful VerifyRekeyConfirmation
// for the staged transition, which this call consumes, and must then send a
// record, because that record is what lets the responder follow. The
// responder activates second: it needs its receiving direction to have
// promoted to the staged epoch, which happens when the initiator's first
// staged-epoch record authenticates. The responder sees that moment without
// help from the application's protocol: after a successful Open,
// ReceiveEpoch is one ahead of Epoch. It then calls ActivateRekey and sends
// a record soon, because the initiator's receiving direction follows only
// when a record the responder sealed on the new epoch opens there. The
// responder keeps the bytes of the first such record: its own epochs are
// equal from this call on, nothing tells it that the initiator has followed,
// and if that record is lost while it sends nothing else the initiator waits
// until its timeout. A retransmission of the initiator's first new-epoch
// record, which the responder's Open refuses with ErrReplay or ErrTooOld,
// may mean that the initiator is still waiting; the refused header is not
// authenticated. The responder answers it by retransmitting the kept bytes,
// at most once per resend interval. Without its precondition the call
// returns ErrRekeyState and changes nothing: wait for the missing reply or
// record and call again. Nothing carries over from an earlier or an aborted
// transition.
//
// The initiator's receiving direction remains on its old epoch until a
// staged-epoch record from the responder authenticates, and from this call
// on accepts at most ChannelOptions.RekeyGrace further authenticated old-epoch
// records; beyond that Open returns ErrRekeyStalled. Old-epoch records
// opened between StageRekey and ActivateRekey, including the responder's
// reply, do not count against that bound. ErrRekeyStalled reports only that
// this grace is used up; it does not tell whether the responder is
// following.
//
// The package has no clock and cannot detect a silent peer. The liveness
// check is the application's, on its own timer: the transition has completed
// when ReceiveEpoch equals Epoch on the endpoint that activated. After
// ActivateRekey the initiator keeps the bytes of the first record it seals
// on the new epoch and retransmits them unchanged, at intervals, until the
// two are equal: the responder follows on the first new-epoch record it can
// open, that record opens on a responder that has not yet followed whatever
// else was lost, and later ones are refused as too far ahead once more than
// MaxSkip of the first are lost. If the two still differ when the
// application's timeout ends, either the responder never followed or none of
// its new-epoch records arrived, and the Channel pair must be rebuilt from a
// fresh handshake.
//
// When the responder's call completes its transition, any candidates it
// still holds are destroyed: they were staged for an epoch that is no longer
// next.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) ActivateRekey() (uint32, error) {
	if c == nil {
		return 0, errNilChannel
	}
	if c.channelState == nil {
		return 0, ErrClosed
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if !c.sendLive {
		return 0, ErrClosed
	}
	if !c.pendingSendLive {
		return 0, ErrRekeyState
	}
	if c.role == ake.RoleResponder {
		// The responder follows: it enters only an epoch the initiator has
		// already entered, so an initiator that has not activated can always
		// withdraw.
		c.recvMu.Lock()
		promoted := c.recv.epoch == c.pendingSendEpoch
		c.recvMu.Unlock()
		if !promoted {
			return 0, ErrRekeyState
		}
	}
	c.rekeyMu.Lock()
	if c.role != ake.RoleResponder && !c.peerConfirmationVerified {
		c.rekeyMu.Unlock()
		return 0, ErrRekeyState
	}
	c.clearConfirmations()
	c.rekeyMu.Unlock()
	clear(c.sendChain[:])
	moveKey(&c.sendChain, &c.pendingSend)
	c.sendEpoch = c.pendingSendEpoch
	c.pendingSendEpoch = 0
	c.pendingSendLive = false
	c.sendSeq = 0
	c.recvMu.Lock()
	if c.pendingRecv != nil {
		c.graceLive = true
		c.oldSinceActivate = 0
	}
	c.recvMu.Unlock()
	c.promoteRekeySecret()
	return c.sendEpoch, nil
}

// promoteRekeySecret destroys the old rekey-chain secret and makes the staged
// one authoritative when the first local direction enters the new epoch, and
// does the same with the old and the staged admission keys. A concurrent or
// later entry by the other direction is the expected no-op.
//
// Both entries, the responder's receive promotion and its ActivateRekey, also
// destroy its remaining candidates: they were derived from the old secret for
// an epoch that is no longer next, so no confirmation can name them again.
func (c *Channel) promoteRekeySecret() {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	c.destroyCandidates()
	if !c.pendingRekeyLive {
		return
	}
	clear(c.rekeySecret[:])
	moveKey(&c.rekeySecret, &c.pendingRekeySecret)
	clear(c.admitKey[:])
	moveKey(&c.admitKey, &c.pendingAdmitKey)
	c.pendingRekeyLive = false
}

// AbortRekey withdraws the staged transition and leaves the current epoch in
// use.
//
// The initiator may call it at any time before its ActivateRekey, including
// on a timeout and after VerifyRekeyConfirmation succeeded. A staged-epoch
// record from the peer cannot take that choice away, because the initiator's
// receiving direction does not enter the staged epoch before its own
// ActivateRekey. The call destroys the staged state. The initiator has
// nothing to send: a responder that staged the attempt keeps it as a
// candidate that nothing will name, and a responder that committed to it
// stays committed, with the current epoch working, until the confirmation of
// the initiator's next attempt supersedes that commitment (see
// AcceptRekeyConfirmation). The attempt number is not given back; the next
// StageRekey takes a higher one. An initiator with an in-band offer
// outstanding (OfferInbandRekey) withdraws it the same way and releases its
// secrets.
//
// The responder may call it only while it is not committed, for example on a
// timeout of its own; it then destroys all of its candidates, the in-band
// one (AnswerInbandRekey) included, and that of an answer being signed,
// which AnswerInbandRekey then does not keep. It should do
// so when it holds candidates that no confirmation has named within that
// timeout: a candidate displaces nothing, but it keeps next-epoch key
// material in memory until it is destroyed, which otherwise happens only
// when a transition completes. Once AcceptRekeyConfirmation has succeeded it
// gets ErrRekeyCommitted and changes nothing: keep waiting for the
// initiator's first staged-epoch record or for the confirmation of its next
// attempt. DiscardRekeyCandidates destroys the candidates of a committed
// responder and keeps its commitment.
//
// ErrRekeyState means nothing is staged: the initiator has no staged
// transition or in-band offer, or has already activated the transition, or
// the responder has no candidates.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) AbortRekey() error {
	if c == nil {
		return errNilChannel
	}
	if c.channelState == nil {
		return ErrClosed
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return ErrClosed
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	if c.role == ake.RoleResponder {
		if c.peerConfirmationLive {
			return ErrRekeyCommitted
		}
		if len(c.candidates) == 0 && c.inband == nil && c.answering == nil {
			return ErrRekeyState
		}
		c.destroyCandidates()
		return nil
	}
	if c.offer != nil {
		c.releaseOffer()
		return nil
	}
	if !c.pendingSendLive || c.pendingRecv == nil {
		return ErrRekeyState
	}
	c.destroyStaged()
	return nil
}

// DiscardRekeyCandidates destroys every candidate the responder holds that
// it has not committed to, in-band or handshake, and keeps any commitment.
// It is the responder's way to erase, on a timeout of its own, candidates
// that no confirmation has named while it is committed, when AbortRekey is
// refused: they displace nothing, but they keep next-epoch key material in
// memory, and an in-band candidate makes every offer with an attempt number
// not above its own stale. The candidates' keys are erased as AbortRekey
// erases them, those of an answer being signed included. With no candidate
// it changes nothing and returns nil. A call
// on an initiator Channel returns an error wrapping ake.ErrUsage.
//
// A Driver makes this call for an application that uses one. Call it
// directly only to carry a rekey out under a framing of your own.
func (c *Channel) DiscardRekeyCandidates() error {
	if c == nil {
		return errNilChannel
	}
	if c.channelState == nil {
		return ErrClosed
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	defer c.sendMu.Unlock()
	if !c.sendLive || !c.recvLive {
		return ErrClosed
	}
	if c.role != ake.RoleResponder {
		return fmt.Errorf("%w: DiscardRekeyCandidates is for the channel responder", ake.ErrUsage)
	}
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	c.destroyCandidates()
	return nil
}

// destroyStaged erases a pending transition that neither local direction has
// entered. The caller holds sendMu, recvMu and rekeyMu.
func (c *Channel) destroyStaged() {
	clear(c.pendingSend[:])
	c.pendingSendEpoch = 0
	c.pendingSendLive = false
	c.pendingRecv.clear()
	c.pendingRecv = nil
	clear(c.pendingRekeySecret[:])
	clear(c.pendingAdmitKey[:])
	c.pendingRekeyLive = false
	c.clearConfirmations()
	c.graceLive = false
	c.oldSinceActivate = 0
}

// receiveKey writes into message the key of the record at sequence and,
// unless that key comes from the skipped keys, into next the chain key that
// follows it. It writes through the caller's pointers, as ratchetStep does,
// so that no copy of the message key is left in a result slot on the stack
// below its caller.
func (c *Channel) receiveKey(state *receiveState, sequence uint64, message, next *[32]byte) (fromSkipped bool, err error) {
	if sequence < state.next {
		key, ok := state.skipped[sequence]
		if !ok {
			return false, ErrReplay
		}
		*message = *key
		return true, nil
	}
	if c.strict {
		ratchetStep(&state.chain, message, next)
		return false, nil
	}
	gap := sequence - state.next
	if gap > c.maxSkip {
		return false, ErrTooFarAhead
	}
	if key, ok := state.ahead[sequence]; ok {
		*message = key.message
		*next = key.next
		return false, nil
	}
	if state.ahead == nil {
		state.ahead = make(map[uint64]*derivedKey, int(gap)+1)
	}
	current := state.next
	chain := state.chain
	if len(state.ahead) != 0 {
		current = state.aheadHigh + 1
		chain = state.ahead[state.aheadHigh].next
	}
	var key *derivedKey
	for ; current <= sequence; current++ {
		key = new(derivedKey)
		ratchetStep(&chain, &key.message, &key.next)
		state.ahead[current] = key
		state.aheadHigh = current
		chain = key.next
	}
	clear(chain[:])
	if key != nil {
		*message = key.message
		*next = key.next
	}
	return false, nil
}

// commitAhead promotes message keys below sequence into the authenticated
// replay window. Entries above sequence remain valid because every ratchet
// step is deterministic from the same authenticated receive chain.
func (c *Channel) commitAhead(state *receiveState, sequence uint64) {
	if len(state.ahead) == 0 {
		return
	}
	if sequence > state.next && state.skipped == nil {
		state.skipped = make(map[uint64]*[32]byte, int(sequence-state.next))
	}
	for current := state.next; current <= sequence; current++ {
		key, ok := state.ahead[current]
		if !ok {
			continue
		}
		if current < sequence {
			kept := new([32]byte)
			*kept = key.message
			state.skipped[current] = kept
		}
		*key = derivedKey{}
		delete(state.ahead, current)
	}
	if len(state.ahead) == 0 {
		state.ahead = nil
		state.aheadHigh = 0
	}
}

func (s *receiveState) clearAhead() {
	for sequence, key := range s.ahead {
		*key = derivedKey{}
		delete(s.ahead, sequence)
	}
	s.ahead = nil
	s.aheadHigh = 0
}

func clearKeyMap(keys map[uint64]*[32]byte) {
	for sequence, key := range keys {
		clear(key[:])
		delete(keys, sequence)
	}
}

func (c *Channel) pruneSkipped(state *receiveState, oldFloor uint64) {
	newFloor := state.replaySeen.floor()
	for sequence := oldFloor; sequence < newFloor; sequence++ {
		if key, ok := state.skipped[sequence]; ok {
			clear(key[:])
			delete(state.skipped, sequence)
		}
	}
}

//go:noinline
func pruneSkippedBefore(keys map[uint64]*[32]byte, floor uint64) {
	// Keep the rare large-jump scan out of pruneSkipped so the normal bounded
	// loop remains inlineable in Channel.Open.
	for sequence, key := range keys {
		if sequence >= floor {
			continue
		}
		clear(key[:])
		delete(keys, sequence)
	}
}

func (s *receiveState) clear() {
	if s == nil {
		return
	}
	clear(s.chain[:])
	clearKeyMap(s.skipped)
	s.clearAhead()
	s.replaySeen.clear()
	s.epoch = 0
	s.next = 0
}

// Zero scrubs both directional keys and closes the Channel, and every copy
// of it. It is idempotent and a no-op on a nil Channel.
func (c *Channel) Zero() {
	// A Channel that newFromRoot did not make holds no keys and has nothing
	// to close: every other method already refuses it.
	if c == nil || c.channelState == nil {
		return
	}
	c.sendMu.Lock()
	c.recvMu.Lock()
	clear(c.sendChain[:])
	clear(c.pendingSend[:])
	c.recv.clear()
	if c.pendingRecv != nil {
		c.pendingRecv.clear()
		c.pendingRecv = nil
	}
	c.rekeyMu.Lock()
	clear(c.rekeySecret[:])
	clear(c.pendingRekeySecret[:])
	clear(c.admitKey[:])
	clear(c.pendingAdmitKey[:])
	c.rekeyLive = false
	c.pendingRekeyLive = false
	c.clearConfirmations()
	c.destroyCandidates()
	c.releaseOffer()
	c.rekeyMu.Unlock()
	clear(c.binding[:])
	clear(c.instanceID[:])
	c.sendLive, c.recvLive = false, false
	c.pendingSendLive = false
	c.pendingSendEpoch = 0
	c.graceLive = false
	c.oldSinceActivate = 0
	c.recvMu.Unlock()
	c.sendMu.Unlock()
}

type replayWindow struct {
	size    uint64
	highest uint64
	seen    bool
	bits    []uint64
}

func newReplayWindow(size uint) replayWindow {
	return replayWindow{size: uint64(size), bits: make([]uint64, (size+63)/64)}
}

func (w *replayWindow) clear() {
	clear(w.bits)
	w.highest = 0
	w.seen = false
}

func (w *replayWindow) check(sequence uint64) error {
	if !w.seen || sequence > w.highest {
		return nil
	}
	age := w.highest - sequence
	if age >= w.size {
		return ErrTooOld
	}
	if w.bits[age/64]&(uint64(1)<<(age%64)) != 0 {
		return ErrReplay
	}
	return nil
}

// floor is the first sequence still represented by the replay window. No
// sequence below it can retain a skipped message key.
func (w *replayWindow) floor() uint64 {
	if !w.seen || w.highest < w.size {
		return 0
	}
	return w.highest - w.size + 1
}

func (w *replayWindow) mark(sequence uint64) {
	if !w.seen {
		w.seen = true
		w.highest = sequence
		w.bits[0] = 1
		return
	}
	if sequence > w.highest {
		w.shift(sequence - w.highest)
		w.highest = sequence
		w.bits[0] |= 1
		return
	}
	age := w.highest - sequence
	w.bits[age/64] |= uint64(1) << (age % 64)
}

func (w *replayWindow) shift(distance uint64) {
	if distance >= w.size {
		clear(w.bits)
		return
	}
	wordShift := int(distance / 64)
	bitShift := uint(distance % 64)
	for dst := len(w.bits) - 1; dst >= 0; dst-- {
		src := dst - wordShift
		var value uint64
		if src >= 0 {
			value = w.bits[src] << bitShift
			if bitShift != 0 && src > 0 {
				value |= w.bits[src-1] >> (64 - bitShift)
			}
		}
		w.bits[dst] = value
	}
	if rem := w.size % 64; rem != 0 {
		w.bits[len(w.bits)-1] &= uint64(1)<<rem - 1
	}
}

// MarshalText returns the purpose as String gives it, so that a value an
// application stores or logs holds a name and not a number: "new channel"
// for PurposeNewChannel and "rekey" for PurposeRekey. The names are part of
// what such a value holds, so they stay as they are. A value that has no
// name is written as HandshakePurpose(n).
func (p HandshakePurpose) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText reads what MarshalText wrote: a purpose's name, or
// HandshakePurpose(n) for any n from 0 to 255, also one that has a name. It
// returns an error matching ErrMalformed for anything else, and one
// matching ake.ErrUsage for a nil receiver, and leaves the purpose as it
// was. The error states the length of the text it refuses and quotes its
// first 32 bytes at most.
func (p *HandshakePurpose) UnmarshalText(text []byte) error {
	if p == nil {
		return fmt.Errorf("%w: nil HandshakePurpose", ake.ErrUsage)
	}
	for _, known := range []HandshakePurpose{PurposeNewChannel, PurposeRekey} {
		if string(text) == known.String() {
			*p = known
			return nil
		}
	}
	n, ok := eventNumber(text, "HandshakePurpose")
	if !ok {
		return fmt.Errorf("%w: unknown HandshakePurpose %s", ErrMalformed, refusedText(text))
	}
	*p = HandshakePurpose(n)
	return nil
}
