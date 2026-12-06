// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// ChannelTagSize is the length of the tag a Link puts before each frame.
const ChannelTagSize = 8

// ChannelTag names one channel of a Link on the record path. Both endpoints
// derive it from the handshake's session secret, so its value says nothing
// about the handshake or the identities. It hides nothing else: it is the
// same for the life of the channel, across rekeys, and the answer or
// refusal frame carries it straight after a handshake whose identities are
// in clear, so an observer of both paths knows whose channel it is. It is
// unique only among the channels of one Link: across peers two tags can be
// equal, and a tag must never be used to choose which Link a frame belongs
// to.
//
// A tag has a text form, which String returns, MarshalText writes and
// UnmarshalText reads: its bytes in order as lower-case hexadecimal,
// sixteen characters, "0000000000000000" for the zero tag. encoding/json
// therefore writes a tag as that string, in a LinkStatus as elsewhere, and
// accepts a map with ChannelTag keys, each written as the same string.
// Reading, encoding/json passes UnmarshalText every JSON string and refuses
// every other kind of value but null, which by its own rule it accepts for
// any field without calling UnmarshalText and which leaves the tag as it
// was: a reader that must have a tag checks for that itself. That is the
// rule of encoding/json only. encoding/json/v2 has another: there null sets
// the tag to the zero tag, again without a call to UnmarshalText.
// encoding/gob does not use the text form: it writes a tag as the array of
// eight bytes that the type is. With the fmt verbs %v and %s a tag prints
// as its text; %x and %X format that text and not the bytes, so print the
// text, or the bytes as tag[:].
type ChannelTag [ChannelTagSize]byte

// String returns the tag as sixteen lower-case hexadecimal characters, two
// for each byte in order.
func (tag ChannelTag) String() string {
	const digits = "0123456789abcdef"
	var text [2 * ChannelTagSize]byte
	for i, b := range tag {
		text[2*i] = digits[b>>4]
		text[2*i+1] = digits[b&0x0f]
	}
	return string(text[:])
}

// MarshalText returns the tag as String gives it, so that a value an
// application stores or logs holds the tag as one string and not as an
// array of numbers. The form is part of what such a value holds, so it
// stays as it is.
func (tag ChannelTag) MarshalText() ([]byte, error) { return []byte(tag.String()), nil }

// UnmarshalText reads what MarshalText wrote: exactly sixteen characters,
// each a digit or a letter from a to f in lower case. It returns an error
// matching ErrMalformed for anything else, which includes upper-case
// letters, a prefix, spaces, the empty text and every other length, and
// one matching ake.ErrUsage for a nil receiver, and leaves the tag as it
// was. The error states the length of the text it refuses and quotes its
// first 32 bytes at most, so that it stays short whatever it was given.
func (tag *ChannelTag) UnmarshalText(text []byte) error {
	if tag == nil {
		return fmt.Errorf("%w: nil ChannelTag", ake.ErrUsage)
	}
	if len(text) != 2*ChannelTagSize {
		return fmt.Errorf("%w: unknown ChannelTag %s", ErrMalformed, refusedText(text))
	}
	nibble := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		}
		return 0, false
	}
	var read ChannelTag
	for i := range read {
		high, highOK := nibble(text[2*i])
		low, lowOK := nibble(text[2*i+1])
		if !highOK || !lowOK {
			return fmt.Errorf("%w: unknown ChannelTag %s", ErrMalformed, refusedText(text))
		}
		read[i] = high<<4 | low
	}
	*tag = read
	return nil
}

// refusedTextShown is how many bytes of a text that an UnmarshalText of this
// package refuses its error quotes.
const refusedTextShown = 32

// refusedText describes a text that an UnmarshalText of this package
// refuses, for the error it returns: the length of the text, and the text
// itself in quotes, or its first refusedTextShown bytes where it is longer.
// The text is whatever the caller was given to decode, of any length, and an
// error that quoted all of it would be as long as it is.
func refusedText(text []byte) string {
	if len(text) <= refusedTextShown {
		return fmt.Sprintf("of %d bytes, %q", len(text), text)
	}
	return fmt.Sprintf("of %d bytes, which begins %q", len(text), text[:refusedTextShown])
}

const (
	linkOptionsLabel = "ake-record-link-options-v1"
	// linkRefusalMACLabel is the message the refusal's authentication code
	// covers. It is used for nothing else.
	linkRefusalMACLabel = "ake-record-link-refusal-options-v1"
	linkPurposeLabel    = "ake-record-link-purpose-v1"

	// maxLinkCandidates is the size of the candidate table.
	maxLinkCandidates = 8
	// linkEvictDivisor: a full table evicts its oldest candidate only when
	// that one is older than RekeyTimeout / linkEvictDivisor.
	linkEvictDivisor = 4
	// linkBackoffCap is the longest delay between two requests for a
	// handshake, and between two probes that failed, in rekey timeouts.
	linkBackoffCap = 8
	// linkNonceSize is the length of the answer's salt and of the nonce an
	// echo and its ready carry.
	linkNonceSize      = linkSaltSize
	linkRefusalMACSize = 16
	// maxLinkDigests bounds the digests remembered of handshakes taken and
	// no longer held. Each is kept for one rekey timeout; when there are
	// more, the oldest go first. A forgotten digest costs nothing but a
	// call: the handshake's one-time prekey is spent, so ake.Accept refuses
	// it.
	maxLinkDigests = 64
	// maxLinkAdmissions is how many of the peer's handshakes, of any
	// purpose, a Link takes within RekeyTimeout / linkEvictDivisor. It is
	// the rate at which the candidate table turns over, applied to every
	// handshake and not only to those that become candidates, so that it
	// bounds the one-time prekeys a peer holding the keys can have spent.
	maxLinkAdmissions = maxLinkCandidates
	// minLinkTimeoutRatio and maxLinkTimeoutRatio bound RekeyTimeout in
	// resend intervals. A confirmation and a probe last half a rekey timeout
	// and resend once per resend interval, so the ratio is twice the number
	// of tries each gets, and each one that fails for want of tries replaces
	// a working channel. With a third of all frames lost, a little under
	// one try in two gets its echo and its answer through, so eight tries
	// fail together about once in a hundred; the lower bound gives each
	// test eight tries. The upper bound keeps the echo resends of one
	// attempt well inside MaxSkip.
	minLinkTimeoutRatio = 16
	maxLinkTimeoutRatio = 32
	// The shares of MaxSkip a Link spends on echoes that the peer has not
	// answered (Link.sendEcho). It resends the echo of a test while those
	// counted since the last answer are below MaxSkip / linkEchoResendShare,
	// and a probe once more past that when a record of the peer's opens,
	// seals the first echo of a probe while all of them are below
	// linkEchoProbeEighths times MaxSkip / 8, and seals none once they are
	// MaxSkip / linkEchoLimitShare. Each quotient is rounded down, and the
	// eighth before it is multiplied: 9, 12 and 19 for a MaxSkip of 39.
	linkEchoResendShare  = 4
	linkEchoProbeEighths = 3
	linkEchoLimitShare   = 2
)

// ErrNoChannel reports a frame, a Seal or a rekey step for a channel this
// Link does not hold. From Seal it means there is no channel to seal on:
// keep the plaintext and seal it when a LinkUp event comes. In
// LinkOutput.Dropped it means the frame is for no channel that takes it: its
// tag names nothing held, or it is a record of a Link's own types that
// opened on a replaced channel kept for receiving, or an in-band offer whose
// channel was replaced while its answer was signed. Drop the frame. Only the
// first starts a probe. It matches no other error of this package.
var ErrNoChannel = errors.New("ake/record: link holds no such channel")

// ErrLinkState reports a step the Link refuses for now. From StartChannel,
// StartRekey and SealPurpose nothing was consumed: the Session passed to the
// call is still the caller's. From OfferHandshake the handshake has not
// spent its one-time prekey: leave it unaccepted, and a later copy can be
// taken. From AcceptHandshake it is different, because ake.Accept has spent
// the one-time prekey before that call is made: an error never means
// "accept it again", a later copy of it is reported as Known, and the
// consumed result says what became of the pending session.
// ErrAttemptPending, ErrNotSeeking, ErrStartEarly, ErrNotAdmitted,
// ErrProbeLimited, ErrProbeSpent, ErrTagInUse and ErrKeyAge match it, and so
// do SealPurpose's refusal of a rekey record on a channel the peer started
// and StartRekey's refusal while a rekey of the channel has not completed,
// which matches ErrRekeyState as well.
var ErrLinkState = errors.New("ake/record: link refuses this step now")

// linkRekeyStateError is StartRekey's refusal while a rekey of the current
// channel has not completed. It matches ErrLinkState, since the step is
// refused for now, and ErrRekeyState, which the channel's Driver gives for
// it, while printing the package prefix once.
type linkRekeyStateError struct{}

func (linkRekeyStateError) Error() string {
	return ErrLinkState.Error() + ": a rekey of the channel has not completed"
}

func (linkRekeyStateError) Unwrap() []error { return []error{ErrLinkState, ErrRekeyState} }

var (
	// ErrAttemptPending means a channel attempt of this endpoint is in
	// flight: there is one at a time, and no rekey starts beside it.
	ErrAttemptPending = fmt.Errorf("%w: a channel attempt is pending", ErrLinkState)
	// ErrNotSeeking is StartChannel's refusal while the Link is not asking
	// for a channel. The handshake the application prepared is not needed
	// any more, usually because the peer's arrived first.
	ErrNotSeeking = fmt.Errorf("%w: no channel attempt is wanted", ErrLinkState)
	// ErrStartEarly is StartChannel's refusal while the Link seeks a channel
	// and the time of its next request for a handshake has not come: the
	// Link has not asked since its last attempt, and the delay it keeps
	// between attempts is still running. The delays are what bounds the
	// handshakes, and with them the peer's one-time prekeys, that a pair
	// which cannot settle spends, so an attempt cannot be started ahead of
	// them. Wait for NeedHandshake, or until LinkStatus.StartAfter, and
	// start a fresh handshake then.
	//
	// It is also what an answer to NeedHandshake gets that comes too late:
	// after the seek in which the Link asked has ended and another has
	// begun whose first request is not due yet, or after a channel was given
	// up, on a failed confirmation or on the peer's word, whose delay is
	// still running. A request admits an attempt only for as long as its
	// seek lasts and no channel is given up, and ErrNotSeeking is the
	// refusal only while no later seek has begun. Either way the application
	// zeroes the Session it prepared and waits for the next NeedHandshake.
	ErrStartEarly = fmt.Errorf("%w: the time of the next channel attempt has not come", ErrLinkState)
	// ErrNotAdmitted means the Link does not admit the peer's handshake
	// now: it holds a full table of new-channel candidates, the oldest of
	// which is still young, or it took eight handshakes of any purpose
	// within a quarter of a rekey timeout. From OfferHandshake the
	// handshake's one-time prekey is unspent: the peer retransmits, and a
	// later copy is admitted once the oldest has aged.
	ErrNotAdmitted = fmt.Errorf("%w: the handshake is not admitted now", ErrLinkState)
	// ErrProbeLimited is Probe's refusal by the limit on probes: one ran
	// within the last rekey timeout, or probes that failed hold the next
	// one back. LinkStatus.ProbeAfter is when the limit ends. It says
	// nothing about the peer.
	ErrProbeLimited = fmt.Errorf("%w: the limit on probes holds this one back", ErrLinkState)
	// ErrProbeSpent is Probe's refusal on a channel whose peer left too many
	// echoes unanswered: another one would use up sequence numbers the
	// application's records need to stay within what the peer accepts.
	// The channel can be tested again once a record of the peer's opens on
	// it, up to a limit, and not at all past that. It is replaced when a
	// handshake succeeds, and a rekey that completes makes room again.
	ErrProbeSpent = fmt.Errorf("%w: too many echoes are unanswered on this channel", ErrLinkState)
	// ErrTagInUse is the refusal of a handshake whose channel tag is all
	// zero or names a channel, an attempt or a candidate this Link already
	// holds. A tag is eight bytes of a handshake's own key material, so
	// this is a collision or a repeated handshake: StartChannel leaves the
	// Session with the caller, and the next handshake has another tag.
	ErrTagInUse = fmt.Errorf("%w: channel tag is zero or already in use", ErrLinkState)
	// ErrKeyAge is the refusal of Seal and SealNumbered on a channel whose
	// keys have reached LinkOptions.MaxKeyAge: neither a rekey that this
	// endpoint completed nor a new channel has replaced them for that long.
	// Nothing was sealed. The Link seeks a new channel meanwhile and raises
	// NeedHandshake. Keep the plaintext and seal it after LinkReplaced or
	// LinkUp, or after LinkRekeyCompleted or LinkInbandRekeyCompleted, each
	// of which gives the channel keys of a new age.
	ErrKeyAge = fmt.Errorf("%w: the channel's keys have reached MaxKeyAge", ErrLinkState)
)

// ErrOptionsMismatch reports a handshake from a peer whose Link options
// differ from this endpoint's, or that peer's refusal of ours. No channel
// can work between the two until the configuration is corrected. A recorded
// handshake from before a correction reports it too, so treat it as advice
// to check, not as proof of the present state.
var ErrOptionsMismatch = errors.New("ake/record: peer's link options differ")

// LinkOptions configures a Link. Both endpoints must use the same
// Driver.ResendInterval, Driver.RekeyTimeout and Driver.AAD, and the same
// Channel.MaxSkip and Channel.ReplayWindow, and both must have a Signer or
// neither; Digest covers exactly these, and a handshake between two Links
// whose digests differ is refused. The schedule of rekeys and checks,
// Driver.RekeyInterval, Driver.RekeyAfterRecords, IdentityInterval and
// MaxKeyAge, is each endpoint's own and is not part of Digest.
//
// RekeyTimeout must be 16 to 32 times ResendInterval, and half of it no
// more resend intervals than a quarter of MaxSkip, a part of an interval
// counting as one; the whole of it is then no more than half of MaxSkip.
// With the default MaxSkip of 64 the first bound is the one that binds. A
// MaxSkip below 32 admits no RekeyTimeout at all: half of the shortest one,
// 16 resend intervals, is 8 of them, a quarter of 32. A new channel needs
// four one-way trips between the endpoints, and every wait a Link keeps is
// a multiple of the two durations: choose ResendInterval above the
// round-trip time of the path and RekeyTimeout follows. Channel must hold
// limits a Channel can have (see ChannelOptions), and Channel.StrictOrder
// is not supported.
type LinkOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Driver holds the two durations and the associated data of every
	// record, as for a Driver. A Link adds 86 bytes to Driver.AAD, its label
	// and the options digest, and builds each Driver with the result, so
	// Driver.AAD is at most 2^32 - 115 bytes, or 2^31 - 158 on a 32-bit
	// platform, and NewLink refuses a longer one.
	Driver DriverOptions
	// Channel holds the replay and skip limits of each channel.
	Channel ChannelOptions
	// Local and Peer are the two identity keys. Both must be set, since
	// NewLink refuses the zero identity, and they must differ. A Link is
	// bound to them: it refuses, with ErrSessionBinding and without
	// consuming it, every Session whose authenticated identities are not
	// exactly these two. The endpoint whose key is lower, as bytes, decides
	// which channel the pair uses when both started one.
	Local, Peer ake.PublicIdentity
	// Rand supplies the jitter of the backoff delays and nothing else; a
	// test passes a deterministic reader. Nil means the system generator.
	// A reader that returns an error other than io.EOF, or ends before it
	// has given the eight bytes a draw takes, is not an error of the Link:
	// that draw comes from the system generator, and the reader is tried
	// again at the next one.
	// It is read while the Link's lock is held, from whichever goroutine
	// calls Tick, Receive or StartChannel, so a reader that blocks holds
	// the Link up. Each Link reads it under its own lock and no other, so
	// a reader given to several Links is read by their calls at once and
	// must be safe for concurrent use, as crypto/rand.Reader is. A reader
	// that is not, such as a deterministic stream a test draws from, is
	// given to one Link only.
	// Salts and nonces always come from the system generator, as
	// crypto/rand.Reader held it when this package was initialised.
	Rand io.Reader

	// Signer is this endpoint's in-band signer, which holds the key of the
	// Local identity. With it every channel the Link builds has it as its
	// ChannelOptions.Signer, and its Driver runs in-band rekeys by itself,
	// on Driver.RekeyInterval and Driver.RekeyAfterRecords, as the Driver
	// documentation describes: they cannot be turned off, and a
	// RekeyInterval of zero means two minutes. The Link reports them with
	// LinkInbandRekeyCompleted and LinkInbandRekeyAborted, and keeps the
	// identity check and the key age limit below. Without it the Link runs
	// no in-band rekey, drops the peer's in-band frames as frames of an
	// unknown kind, and has neither the identity check nor the key age
	// limit. Both endpoints must have a signer or neither: whether a Link
	// has one is part of Digest, so two Links that differ in it refuse each
	// other's handshakes with ErrOptionsMismatch.
	//
	// A Link does not hold its lock while the signer signs, and holds it for
	// everything else, so a signer that waits holds up no Seal, no Receive
	// of a record and no Zero. The call that waits for it is held up for as
	// long as the signer's call takes: the context the signer is given ends
	// at most RekeyTimeout of real time after the Link's Driver made it,
	// inside the call, when it began the step that signs (Driver), and a
	// signer that returns when its context ends holds the call up no longer
	// than that from then on. One Link can call its signer from two calls
	// at once: the signing for a channel that has just replaced another can
	// begin while the signing for the replaced one has not returned. A
	// signer must be safe for concurrent use, and so must one given to
	// several Links. What it had signed is used only where nothing ended
	// its rekey meanwhile. An error the signer returns is read once, its
	// Error method called when the signer returns, without the lock and
	// outside that bound: an Error that waits holds up that one call for as
	// long as it waits, and no other call of the Link. The methods of the
	// signer's error are not called while the Link holds its lock, so they
	// may call the Link. A signer that panics ends the call that had it
	// sign with that panic, and with it the frames and the record that
	// call would have returned; the events and the loss count of what it
	// had done are each in the first output the Link makes after the
	// change, which another call can have made while this one waited
	// (LinkOutput.Events), and while any are left Wake says a Tick is due.
	// NewLink refuses a signer whose Public is not Local, and an option set
	// whose Channel.Signer is set: a Link gives its channels this signer
	// and no other. Options does not return it.
	Signer ake.InbandSigner
	// IdentityInterval is how long after it adopted a channel the Link asks
	// for a new channel while the current one works, so that a handshake,
	// which authenticates both identity keys anew, replaces the channel: it
	// seeks and raises NeedHandshake as it does without a channel, builds
	// the new channel beside the current one and gives the current one up
	// only once the new one is seen to work. The endpoint whose identity
	// key is the lower one, which decides between crossed channels, asks
	// IdentityInterval after its adoption; the other asks only where the
	// channel has not been replaced 1.25 IdentityInterval after its own
	// adoption, as when the lower one cannot start a handshake, and then
	// only while it holds no attempt and no candidate. Where it has taken a
	// new-channel handshake of the peer's since that adoption, it leaves the
	// new channel to that handshake, which the settlement of crossed
	// channels would decide, and asks no earlier than one RekeyTimeout
	// after the last candidate of the peer's is gone unadopted; so the two
	// ends do not start crossed handshakes at every interval. A probe
	// that passes does not end that seek. Zero means one hour, and a
	// negative value turns the check off. It has effect only with a Signer,
	// and it is not part of Digest.
	IdentityInterval time.Duration
	// MaxKeyAge is how long the Link seals application data on a channel
	// whose keys have been neither replaced by a rekey that this endpoint
	// completed, of either kind, nor by a new channel: both authenticate the
	// peer's identity key. From the first call that is given a time at
	// which the keys are that old or older, Seal and SealNumbered, which
	// are given none, refuse with
	// ErrKeyAge, and the Link seeks a new channel beside the current one
	// and raises NeedHandshake, until a rekey completes, which also ends
	// that seek where nothing else asked for it, or a new channel is
	// adopted. Zero means two hours, and a negative value turns the limit
	// off. It has effect only with a Signer, and it is not part of Digest.
	//
	// The limit is reached whenever neither a rekey has completed nor a
	// channel has been adopted for MaxKeyAge. In-band rekeys run only while
	// the channel carries traffic; a Tick applies the limit before its
	// Driver's timers start a rekey that is due; and each endpoint's
	// identity check runs from its own adoption of the channel, the one
	// with the higher identity key a quarter of an interval longer, up to
	// the longest duration, and waiting while an attempt or a candidate is
	// held. Every rekey this endpoint completes gives the keys a new age,
	// one that Driver.RekeyAfterRecords made due included. So a pair that
	// is idle for MaxKeyAge with the identity check off reaches the limit,
	// and one whose Driver.RekeyInterval, or whose identity check timed
	// so, is not shorter than MaxKeyAge can reach it, where nothing else
	// brings a rekey or a channel first. Seal then refuses until a rekey
	// completes or a channel is adopted.
	MaxKeyAge time.Duration
}

// The defaults of LinkOptions.IdentityInterval and LinkOptions.MaxKeyAge.
const (
	defaultIdentityInterval = time.Hour
	defaultMaxKeyAge        = 2 * time.Hour
)

// Digest returns the digest of the options both endpoints must share. Pass
// it to SealLinkPurpose, or seal with Link.SealPurpose, which uses the
// digest of the options the Link was made with.
//
// It is SHA-384 of the label "ake-record-link-options-v1", then
// ResendInterval, RekeyTimeout, MaxSkip and ReplayWindow, the last two with
// their defaults in place of zero, and the length of AAD, each a big-endian
// uint64, then AAD itself, and, for options with a Signer, one byte 0x01
// after AAD. The length of AAD before it keeps that byte apart from AAD, and
// options without a Signer add nothing after AAD.
func (o LinkOptions) Digest() LinkOptionsDigest {
	window, maxSkip, _ := o.Channel.defaults()
	h := sha512.New384()
	h.Write([]byte(linkOptionsLabel))
	var n [8]byte
	for _, v := range []uint64{uint64(o.Driver.ResendInterval), uint64(o.Driver.RekeyTimeout), uint64(maxSkip), uint64(window), uint64(len(o.Driver.AAD))} {
		binary.BigEndian.PutUint64(n[:], v)
		h.Write(n[:])
	}
	h.Write(o.Driver.AAD)
	if o.Signer != nil {
		h.Write([]byte{linkInbandMark})
	}
	var out LinkOptionsDigest
	h.Sum(out[:0])
	return out
}

// linkInbandMark is the byte Digest adds for options with a Signer.
const linkInbandMark = 0x01

// SealLinkPurpose seals the first record of a handshake toward a Link, which
// tells the responder what the handshake is for. The initiator calls it on
// the fresh Session before passing that Session to StartChannel or
// StartRekey, and sends the result with the InitialMessage.
//
// The record is always 57 bytes: the purpose, a channel tag and the digest
// of the sender's options (LinkOptions.Digest). For PurposeRekey the tag is
// that of the channel the rekey is for, from LinkStatus.Tag, so that a
// responder holding another channel drops the handshake. For
// PurposeNewChannel it is the zero tag. The length is the same for both, so
// it does not show the purpose. The digest lets the responder refuse a peer
// configured differently before any channel exists: it compares the digest
// with the Digest of its own options, and only with that, and where the two
// differ it refuses the handshake and reports ErrOptionsMismatch and
// LinkOptionsMismatch. For a new-channel handshake it also sends the
// initiator a refusal, which the initiator reports the same way where it
// arrives while the attempt lives. A rekey handshake gets no refusal: its
// initiator learns nothing, and the rekey ends in LinkRekeyAborted. Pass as
// options the Digest of the LinkOptions given to NewLink for the Link the
// Session goes to, or call that Link's SealPurpose, which takes the digest
// and, for a rekey, the tag from the Link itself. Nothing checks the value
// against the initiator's own options. A digest that is not theirs and
// differs from the responder's is reported as a mismatch however the two
// are configured, and one that equals the responder's is taken although the
// initiator's options differ: the responder makes a candidate and answers,
// no end reports a mismatch, and the answer does not open at the initiator,
// since each end authenticates every record under the digest of its own
// options, so the attempt ends unadopted. The handshake's own key
// authenticates all three, under a label of the record's own: it does not
// open as the one-byte record of SealHandshakePurpose, nor that one as this.
//
// It returns an error wrapping ake.ErrUsage for a nil session, an unknown
// purpose or a new-channel handshake with a tag, and otherwise what
// Session.Seal returns.
func SealLinkPurpose(session *ake.Session, purpose HandshakePurpose, tag ChannelTag, options LinkOptionsDigest) (nonce, ciphertext []byte, err error) {
	if session == nil {
		return nil, nil, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	switch purpose {
	case PurposeNewChannel:
		if tag != (ChannelTag{}) {
			return nil, nil, fmt.Errorf("%w: a new-channel handshake carries the zero tag", ake.ErrUsage)
		}
	case PurposeRekey:
	default:
		return nil, nil, fmt.Errorf("%w: unknown handshake purpose", ake.ErrUsage)
	}
	return session.Seal(linkPurposeRecord(purpose, tag, options), []byte(linkPurposeLabel))
}

// SealPurpose seals the first record of a handshake toward this Link's
// peer, as SealLinkPurpose does, with what the Link holds in place of what
// a caller would pass: the Digest of the options given to NewLink, and for
// PurposeRekey the tag of the channel current when the call is made. A
// record sealed here therefore cannot carry another digest. It returns the
// tag it sealed, the zero tag for PurposeNewChannel.
//
// Pass StartRekey the tag SealPurpose returned, not one read from Status
// afterwards. A channel replaced between the two calls has another tag,
// and StartRekey then refuses the handshake with ErrNoChannel, leaving the
// Session with the caller. Given the new channel's tag it would start a
// rekey whose record names the channel that is gone: the responder drops
// that handshake, and the rekey ends in LinkRekeyAborted a RekeyTimeout
// later, with the peer's one-time prekey spent.
//
// A rekey record is sealed only on the endpoint that started the current
// channel, the one StartRekey takes it on. Which endpoint that is changes
// when the channel is replaced, and a Receive or a Tick of another
// goroutine can replace it between a Status that showed Initiator and this
// call: for PurposeRekey on a channel the peer started, SealPurpose
// returns an error that matches ErrLinkState and seals nothing. The
// Session is the caller's, as it was before the call: zero it, and start
// the next rekey when Status shows Initiator again, which takes a channel
// that this endpoint starts. The peer's one-time prekey that was reserved
// for that Session is spent all the same.
//
// It checks in this order and returns the error of the first check that
// fails: an error wrapping ake.ErrUsage for a nil Link, then the same for a
// nil session; ErrClosed after Zero; for PurposeRekey, ErrNoChannel while
// the Link holds no channel and then the error matching ErrLinkState above;
// and last what SealLinkPurpose checks, with its errors: an error wrapping
// ake.ErrUsage for an unknown purpose, and what Session.Seal returns,
// ake.ErrSessionClosed for a Session that is closed. So, a nil session
// aside, the state of the Link is reported before anything about the
// purpose or the Session: a closed Session given for a rekey on a Link with
// no channel draws ErrNoChannel, and an unknown purpose on a zeroed Link
// draws ErrClosed.
// Like SealLinkPurpose it checks nothing else of the Session: StartChannel
// and StartRekey refuse one that is not between the Link's two identity
// keys.
func (l *Link) SealPurpose(session *ake.Session, purpose HandshakePurpose) (nonce, ciphertext []byte, tag ChannelTag, err error) {
	if l == nil || l.linkState == nil {
		return nil, nil, ChannelTag{}, errNilLink
	}
	if session == nil {
		return nil, nil, ChannelTag{}, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	if tag, err = l.purposeTag(purpose); err != nil {
		return nil, nil, ChannelTag{}, err
	}
	if nonce, ciphertext, err = SealLinkPurpose(session, purpose, tag, l.optDigest); err != nil {
		return nil, nil, ChannelTag{}, err
	}
	return nonce, ciphertext, tag, nil
}

// purposeTag returns the tag a purpose record of this Link carries: the
// zero tag for a new channel and the current channel's for a rekey.
func (l *Link) purposeTag(purpose HandshakePurpose) (ChannelTag, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return ChannelTag{}, err
	}
	if purpose != PurposeRekey {
		return ChannelTag{}, nil
	}
	if l.current == nil {
		return ChannelTag{}, ErrNoChannel
	}
	if !l.current.initiator {
		return ChannelTag{}, errRekeyNotOurs
	}
	return l.current.tag, nil
}

// errRekeyNotOurs is SealPurpose's refusal of a rekey record on a channel
// the peer started, whose rekeys only the peer starts. It matches
// ErrLinkState: the role is the channel's, and a channel that replaces this
// one may be this endpoint's to rekey.
var errRekeyNotOurs = fmt.Errorf("%w: the peer started the channel in use and starts its rekeys", ErrLinkState)

// linkPurposeSize is the length of a Link's purpose record. Sealed as the
// first record of a handshake it comes with a nonce of linkPurposeNonceSize
// bytes and grows by an authentication tag of linkPurposeTagSize.
const (
	linkPurposeSize      = 1 + ChannelTagSize + len(LinkOptionsDigest{})
	linkPurposeNonceSize = 12
	linkPurposeTagSize   = 16
)

// linkPurposeRecord encodes a Link's purpose record: the purpose, the
// channel tag and the options digest.
func linkPurposeRecord(purpose HandshakePurpose, tag ChannelTag, options LinkOptionsDigest) []byte {
	plaintext := make([]byte, 0, linkPurposeSize)
	plaintext = append(plaintext, byte(purpose))
	plaintext = append(plaintext, tag[:]...)
	return append(plaintext, options[:]...)
}

// parseLinkPurpose decodes a Link's purpose record. It reports false for
// anything that is not one: another length, an unknown purpose, or a
// new-channel record that names a channel.
func parseLinkPurpose(plaintext []byte) (purpose HandshakePurpose, tag ChannelTag, options LinkOptionsDigest, ok bool) {
	if len(plaintext) != linkPurposeSize {
		return 0, tag, options, false
	}
	purpose = HandshakePurpose(plaintext[0])
	copy(tag[:], plaintext[1:])
	copy(options[:], plaintext[1+ChannelTagSize:])
	switch {
	case purpose == PurposeNewChannel && tag == (ChannelTag{}):
	case purpose == PurposeRekey:
	default:
		return 0, ChannelTag{}, LinkOptionsDigest{}, false
	}
	return purpose, tag, options, true
}

// openLinkPurpose opens the purpose record of a handshake toward a Link. A
// record that opens but is not one is ErrMalformed, and the promoted Session
// is zeroed, because the peer holds the key and did not follow this framing.
func openLinkPurpose(pending *ake.PendingSession, nonce, ciphertext []byte) (*ake.Session, HandshakePurpose, ChannelTag, LinkOptionsDigest, error) {
	var tag ChannelTag
	var options LinkOptionsDigest
	if pending == nil {
		return nil, 0, tag, options, fmt.Errorf("%w: pending session required", ake.ErrUsage)
	}
	// A purpose record has one size. Anything else is refused as a record
	// that does not open, before the pending session is touched: a held
	// handshake is offered records by anyone who knows its digest, and must
	// not be made to authenticate megabytes for each.
	if len(nonce) != linkPurposeNonceSize || len(ciphertext) != linkPurposeSize+linkPurposeTagSize {
		return nil, 0, tag, options, fmt.Errorf("%w: first record is not the size of a purpose record", ake.ErrAuthentication)
	}
	session, plaintext, err := pending.Open(nonce, ciphertext, []byte(linkPurposeLabel))
	if err != nil {
		return nil, 0, tag, options, err
	}
	return takeLinkPurpose(session, plaintext)
}

// takeLinkPurpose reads the purpose record that opened under session. It
// returns the Session with what the record says, or, for a record that is
// not a purpose record, zeroes the Session and returns ErrMalformed.
func takeLinkPurpose(session *ake.Session, plaintext []byte) (*ake.Session, HandshakePurpose, ChannelTag, LinkOptionsDigest, error) {
	if purpose, tag, options, ok := parseLinkPurpose(plaintext); ok {
		return session, purpose, tag, options, nil
	}
	session.Zero()
	return nil, 0, ChannelTag{}, LinkOptionsDigest{}, fmt.Errorf("%w: link purpose record", ErrMalformed)
}

// LinkEvent reports a change of a Link's state. Events are edge triggers:
// each is reported once, in the first output the Link makes after the
// change. A call makes its output under the Link's lock, before it returns,
// so that is the output of the call that made the change unless another
// call made an output first or that call makes none (LinkOutput.Events).
// Status and Wake say what holds now.
//
// Each event has a name, which String returns and MarshalText writes, and
// the names are part of what a stored or logged LinkOutput holds, so they
// stay as they are: "none" for LinkNoEvent, "up" for LinkUp, "replaced"
// for LinkReplaced, "down" for LinkDown, "stalled" for LinkStalled,
// "rekey completed" for LinkRekeyCompleted, "rekey aborted" for
// LinkRekeyAborted, "options mismatch" for LinkOptionsMismatch,
// "loss unknown" for LinkLossUnknown, "loss anomaly" for LinkLossAnomaly,
// "recovered" for LinkRecovered, "in-band rekey completed" for
// LinkInbandRekeyCompleted and "in-band rekey aborted" for
// LinkInbandRekeyAborted.
//
// Later versions may add events. Give a switch over them a default case
// and treat an event it does not name as informational. UnmarshalText
// refuses a name it does not know with ErrMalformed, so a program that
// reads a stored or logged name must be at least as new as the one that
// wrote it.
type LinkEvent uint8

const (
	// LinkNoEvent is the zero value and is never reported.
	LinkNoEvent LinkEvent = iota
	// LinkUp means a channel was adopted and there was none before. Seal
	// works from now on.
	LinkUp
	// LinkReplaced means a channel was adopted in place of another, which is
	// destroyed. Records sealed on the old one and not yet delivered are
	// lost and are not counted: seal their plaintext again. With a Signer
	// the old one is kept, for receiving only, unless its Driver cannot be
	// used, for one RekeyTimeout from the latest time after the zero time
	// that the Link was given, or from the zero time if it was given none
	// after it, and the peer does the same, so application data sealed on
	// it can still be delivered in that time (Link); an application that
	// seals again what was not acknowledged may then have it delivered
	// twice. A channel replaced on a clock still before the zero time is
	// thereby kept until one RekeyTimeout after the zero time, even where the
	// clock then runs on across it: one replaced a RekeyTimeout before the
	// zero time is kept for two. On a clock that never reaches the zero time,
	// that time never comes, and the channel is kept until a ninth displaces
	// it or the Link is destroyed. A Link keeps at most eight replaced
	// channels: where a ninth would be kept, the one whose time comes first is
	// destroyed, and of several with that time the one replaced first, never
	// the one just replaced; its records are lost from then on.
	//
	// With a Signer, then, LinkReplaced is not the moment from which the
	// old channel's keys count for nothing. What is delivered from a kept
	// channel is authenticated under that channel's keys and under nothing
	// newer, and is reported with that channel's tag (LinkOutput.OpenedAt);
	// the Link also passes on the loss reports of that channel. A party
	// that holds the replaced channel's sending state can therefore have
	// records of its own making delivered, and can hide losses in those
	// reports, for as long as the channel is kept. That ends earlier where
	// the kept channel is destroyed first, as the one whose time comes first
	// is where a ninth would be kept, or every one when the Link is
	// destroyed; where its receiving direction enters an epoch that party
	// does not have, one of a rekey the channel had committed to or
	// activated before it was replaced; and, on a kept channel that had
	// activated such a rekey, where the grace for records of the epoch before
	// it is used up. The ordinary checks of a record apply throughout. An
	// application that replaces a channel to leave keys someone else may
	// hold, as the identity check, the key age limit and the rekeys that keep
	// aborting do, treats data whose OpenedAt.Tag is not the tag in use
	// accordingly. The new channel's keys are not affected.
	LinkReplaced
	// LinkDown means the current channel is gone and there is none: this
	// endpoint gave it up, the peer said it had, or a rekey left it
	// unusable. Seal returns ErrNoChannel until LinkUp.
	// Records sealed on the channel and not yet delivered are lost and are
	// not counted.
	LinkDown
	// LinkStalled means the current channel did not answer a probe, whatever
	// started the probe: the application's Probe, the peer's records
	// refused as too far ahead, a hint, a frame for a channel this Link
	// does not hold, or a handshake of the peer's refused for its options.
	// The Link is seeking a replacement and keeps the
	// channel until it has one, or until the channel answers a later probe
	// (LinkRecovered). Seal still works, and what it seals may open
	// nowhere. Every probe that fails raises it, also while the Link
	// already seeks.
	LinkStalled
	// LinkRekeyCompleted is DriverRekeyCompleted for the current channel:
	// this endpoint has finished a rekey of it.
	LinkRekeyCompleted
	// LinkRekeyAborted is DriverRekeyAborted for the current channel: this
	// endpoint, which started the channel, aborted a rekey whose reply did
	// not verify in time. The channel is unaffected; start again with a
	// fresh handshake when convenient. With a Signer, the third rekey in a
	// row that aborts, of either kind, has the Link seek a new channel
	// beside this one, which stays in use until the new one replaces it. A
	// reply that does not verify changes nothing by itself: the rekey goes
	// on waiting, and aborts at its timeout where no reply verifies.
	LinkRekeyAborted
	// LinkOptionsMismatch means the same as ErrOptionsMismatch. It is
	// raised at the responder that read the handshake and at the initiator
	// that received its refusal, which only a new-channel handshake gets
	// (SealLinkPurpose). The responder compares the digest that
	// SealLinkPurpose sealed into the handshake with the Digest of its own
	// options, so a digest other than that of the initiator's options is
	// reported the same way whenever it differs from the responder's,
	// however the two Links are configured: pass SealLinkPurpose the
	// Digest of the LinkOptions given to NewLink, or seal with
	// Link.SealPurpose. A responder that holds a channel and no attempt
	// when it refuses such a handshake tests that channel with a probe, as
	// for a hint (ReceiveHint): the handshake comes from a process of the
	// peer's that may not hold it, and where it does not, the probe fails
	// and the Link seeks and asks as below. The initiator asks for its next
	// handshake eight rekey timeouts after the refusal, and later where a
	// later time stood: the one its last request drew, up to twelve rekey
	// timeouts after that request or after its last repeat, or the end of
	// the delay of a channel given up while the attempt was pending. Each
	// request that is answered spends a one-time prekey of the peer: about
	// twelve an hour with a RekeyTimeout of 30 seconds. Once the peer has
	// restarted with corrected options, its own handshake gives the pair a
	// channel at once. So does its hint, where this Link has let none bring
	// a request forward in the last eight rekey timeouts and, if it still
	// holds the channel it had with the peer's earlier process, has been
	// seeking beside that channel for eight rekey timeouts, which it has
	// done since the probe that the first refused handshake asked for
	// failed (ReceiveHint). Where the peer cannot start a handshake and
	// every hint is lost, or arrives with that allowance used or that seek
	// younger, this Link asks only at its next request, up to twelve rekey
	// timeouts after the refusal, or thirteen after the start of a
	// handshake whose refusal was lost, unless the application calls
	// ResetBackoff.
	LinkOptionsMismatch
	// LinkLossUnknown is DriverOutput.LossUnknown for the current channel:
	// this endpoint followed into a new epoch and the peer's count of what
	// it sealed before has not arrived, so records may have been lost and
	// the number is not known yet.
	LinkLossUnknown
	// LinkLossAnomaly is DriverOutput.LossAnomaly for the current channel:
	// the peer stated that it sealed fewer application records than this
	// endpoint opened, which a peer that follows this framing never does.
	LinkLossAnomaly
	// LinkRecovered means the current channel, which LinkStalled had
	// reported, answered a later probe, and the Link stopped seeking a
	// replacement: the peer held the channel when it answered. An answer
	// delayed or copied on the path can arrive after the peer gave the
	// channel up; the Link then seeks again when its next probe fails. It is
	// not raised for a seek the application asked for with Rebuild.
	LinkRecovered
	// LinkInbandRekeyCompleted is DriverInbandRekeyCompleted for the current
	// channel of a Link with a Signer: this endpoint has finished an in-band
	// rekey of it, which the channel's Driver ran by itself. It asks nothing
	// of the application.
	LinkInbandRekeyCompleted
	// LinkInbandRekeyAborted is DriverInbandRekeyAborted for the current
	// channel of a Link with a Signer: the endpoint that started the channel
	// aborted an in-band attempt, and its Driver starts the next one by
	// itself. The channel is unaffected, and the event asks nothing of the
	// application. After three aborted rekeys in a row, of either kind, the
	// Link seeks a new channel beside this one and raises NeedHandshake.
	LinkInbandRekeyAborted

	// linkEvents is the number of events that have a name.
	linkEvents
)

// MarshalText returns the event as String gives it, so that a LinkOutput
// encodes its events as names: encoding/json writes Events as an array of
// strings. A value that has no name is written as LinkEvent(n).
func (e LinkEvent) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// UnmarshalText reads what MarshalText wrote: an event's name, or
// LinkEvent(n) for any n from 0 to 255, also one that has a name. It
// returns an error matching ErrMalformed for anything else, and one
// matching ake.ErrUsage for a nil receiver, and leaves the event as it was.
// The error states the length of the text it refuses and quotes its first
// 32 bytes at most.
func (e *LinkEvent) UnmarshalText(text []byte) error {
	if e == nil {
		return fmt.Errorf("%w: nil LinkEvent", ake.ErrUsage)
	}
	for known := LinkNoEvent; known < linkEvents; known++ {
		if string(text) == known.String() {
			*e = known
			return nil
		}
	}
	n, ok := eventNumber(text, "LinkEvent")
	if !ok {
		return fmt.Errorf("%w: unknown LinkEvent %s", ErrMalformed, refusedText(text))
	}
	*e = LinkEvent(n)
	return nil
}

// String returns the event name. Unknown numeric values are formatted as
// LinkEvent(n).
func (e LinkEvent) String() string {
	switch e {
	case LinkNoEvent:
		return "none"
	case LinkUp:
		return "up"
	case LinkReplaced:
		return "replaced"
	case LinkDown:
		return "down"
	case LinkStalled:
		return "stalled"
	case LinkRekeyCompleted:
		return "rekey completed"
	case LinkRekeyAborted:
		return "rekey aborted"
	case LinkOptionsMismatch:
		return "options mismatch"
	case LinkLossUnknown:
		return "loss unknown"
	case LinkLossAnomaly:
		return "loss anomaly"
	case LinkRecovered:
		return "recovered"
	case LinkInbandRekeyCompleted:
		return "in-band rekey completed"
	case LinkInbandRekeyAborted:
		return "in-band rekey aborted"
	default:
		return fmt.Sprintf("LinkEvent(%d)", uint8(e))
	}
}

// LinkOutput is what a Link call asks the application to do. Act on all of
// it, whatever Dropped says.
//
// It is a value to act on, not a record to store. Dropped holds an error,
// which no encoding carries, so an output with Dropped set does not survive
// encoding/json or encoding/gob: json writes the field as an empty object
// and cannot read that back, and gob refuses to encode the output. An
// output whose Dropped is nil passes through both. encoding/json/v2
// refuses to encode an output with Dropped set, and reads a nil Plaintext,
// Send, SendHandshake or Events of one without it back as an empty slice,
// so the output it reads back is not reflect.DeepEqual to the one it wrote.
// A caller that logs outputs records the text of Dropped itself, from its
// Error method.
type LinkOutput struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Plaintext is application data from the frame Receive was given, valid
	// when Delivered is true. It may be empty. The caller owns it. Delivered
	// is false whenever Dropped is set.
	Plaintext []byte
	Delivered bool
	// Lost is DriverOutput.Lost for the current channel: application
	// records the peer sealed before a rekey and this endpoint never
	// opened. It is a count, so it is a field; the two other results of
	// a loss report, that the count is unknown or cannot be right, are
	// the events LinkLossUnknown and LinkLossAnomaly. With a Signer the
	// report can also be of a channel that a channel in use replaced and
	// that the Link keeps for receiving, of which it can hold several: the
	// channel the record was given for. The record that opens an epoch on
	// such a channel reports its count here and does not set Opened, which
	// only application data sets there. Like Events, Lost is of every
	// change since the output before this one, whichever call made it: the
	// sum of the counts reported since then, each in exactly one output,
	// which stops at the largest number a uint64 holds.
	Lost uint64
	// Send holds frames for the record path, in order. The caller owns
	// them. Pass each to the peer's Receive.
	Send [][]byte
	// SendHandshake holds handshakes for the handshake path: the bytes the
	// application gave StartChannel or StartRekey, to be transmitted again
	// as they are. The caller owns them.
	SendHandshake [][]byte
	// SendHint asks the application to send its peer a hint: a message that
	// carries nothing and is not authenticated, on any path. The peer
	// passes it to ReceiveHint.
	SendHint bool
	// NeedHandshake asks the application to start a new-channel handshake
	// toward the peer and pass its Session to StartChannel, or to call
	// CannotInitiate if it cannot. While the application has done neither,
	// the Link sets it again at the interval the request drew: that is the
	// same request, with the same Request, which one handshake answers,
	// and asking again counts for nothing in the delays between requests.
	//
	// An application that cannot start at once prepares at most one
	// handshake per Link at a time and keeps the Request of the
	// NeedHandshake that began it: a NeedHandshake that arrives while one
	// is being prepared begins none, whether its Request is that of the
	// preparation, the same request asked again, or another, a request made
	// since, as every one after a CannotInitiate is, which the preparation
	// answers when it ends. A second handshake for one request is refused by
	// StartChannel with its one-time prekey spent. The application reads
	// Status just before it reserves the prekey and goes on only if Seeking
	// is true, Attempt is false and StartAfter is not after the present
	// time. A preparation ends with StartChannel, accepted or refused, with
	// the CannotInitiate that follows a failed fetch, or with neither call
	// where that status read stops it. The Request the application keeps
	// for the preparation is cleared when the preparation ends, however it
	// ends, or the application begins none for any NeedHandshake that
	// follows. Until StartChannel or CannotInitiate is called the Link
	// sends nothing for the request, no hint either, so an application that
	// expects to be slow calls CannotInitiate first, which does not end the
	// preparation, and then prepares its handshake; since that hint can be
	// lost, it may call CannotInitiate again at each NeedHandshake that
	// comes meanwhile (the package documentation, "An application that
	// cannot start at once").
	NeedHandshake bool
	// Request identifies the request that NeedHandshake carries, and is
	// zero when NeedHandshake is false. Every repeat of a request carries
	// the number the request had when it was made, and the number changes
	// only when the Link makes a new request: after the one before was
	// answered by StartChannel or CannotInitiate, after the seek it was
	// made in ended or a channel was given up, and after ResetBackoff,
	// which has the Link make its next request anew. A new request has a
	// number no earlier request of the Link had. The last number is
	// 2^64-1. Tick can repeat that request until a new number is needed,
	// when it closes the Link and returns ErrExhausted.
	// The NeedHandshake following a CannotInitiate called while a handshake
	// is still being prepared carries a new number: a new number does not
	// mean that the running preparation is over, and begins no second one
	// (NeedHandshake).
	Request uint64
	// Dropped is set by Receive when the frame it was given was not
	// accepted, by AcceptHandshake for a handshake whose options differ,
	// and by OfferHandshake for a handshake it holds and could not take
	// with the record it was given. Drop the frame; the rest of the output
	// is valid. Delivered implies that Dropped is nil. A nil Dropped means
	// the frame was accepted, not that anything was authenticated, since an
	// unsealed control frame is accepted silently. Whether the peer sealed
	// the frame on the channel in use is what Opened says.
	Dropped error
	// Opened is set by Receive when the frame was a record that the peer
	// sealed and that authenticated, in this call, on the current channel:
	// the one Seal uses, including a channel that this very record made
	// current. Application data sets it, and so does a record that carries
	// none: an epoch opener, an echo, a ready, the record that says the
	// peer gave the channel up, or one of an unknown type. Delivered
	// implies Opened. With a Signer it is also set, together with
	// Delivered, by a record that the Driver of a replaced channel
	// delivers: a channel that a channel in use replaced and that the Link
	// keeps for receiving for a time, of which it can hold several
	// (LinkReplaced). OpenedAt names that channel. No other record on such
	// a channel sets it.
	//
	// It is not set by a control frame, which is not sealed; by a record
	// that did not open, which includes every replay; or by a record that
	// opened on a channel this Link holds but does not use: the answer to
	// its attempt, data on a channel candidate, an echo it ignores. Those
	// show that the peer holds some key, not that it holds the channel the
	// application seals on.
	//
	// Opened shows that the peer sealed that record on this channel, not
	// when: a record held back on the path opens for as long as the replay
	// window admits its position. Use it as the passive sign that the peer
	// is there, and Probe for an answer that is known to be fresh.
	Opened bool
	// OpenedAt is the position of the record that set Opened: the tag of
	// the channel in use that it opened on, which for an adoption is the
	// channel adopted, and the direction, epoch and sequence number of its
	// header, which the record's authentication covers, so they are the
	// ones the peer sealed it at. For a record of application data the
	// position is what the peer's SealNumbered returned for it. OpenedAt is
	// the zero RecordPosition whenever Opened is false, and no record has
	// that position: a Link refuses the all-zero tag for a channel, and
	// every record has a direction. With a Signer, the tag is that of a
	// replaced channel for data that the Link delivers from one it keeps for
	// receiving, and not the tag of the channel in use (Status): that data
	// is authenticated under the replaced channel's keys only, for as long
	// as the Link keeps that channel (LinkReplaced).
	OpenedAt RecordPosition
	// Known is set by OfferHandshake for a handshake this Link has taken
	// before: do not call ake.Accept for it, which would refuse the spent
	// one-time prekey as a failed authentication. The rest of the output is
	// valid and may hold the answer to send again.
	Known bool
	// Events holds every change the Link made that no output has reported
	// yet, in the order in which the changes were made, whichever call made
	// them: each event is in exactly one output, the first that the Link
	// makes after the change. A call makes its output under the Link's
	// lock, before it returns: it takes everything not yet reported at that
	// moment, and the next output made, by whichever call, has none of it.
	// Where one call at a time uses the Link and every call returns, those
	// are the changes this call made. They can be another call's in two
	// cases. A call that makes no output, because its signer panicked or
	// because it returns only an error, reports nothing: each thing it
	// changed is in the first output the Link makes after that change, so
	// the output that follows a panic can hold all of it, part of it or
	// nothing. And with a Signer, a call that waited for its signer
	// reports, in the output it makes after the wait, also the changes that
	// calls made meanwhile and no output has reported, and the first call
	// to make an output while another waits reports the changes the waiting
	// call made before it waited: an adoption can be reported by a call
	// that did not make it.
	//
	// The order is that in which the Link makes its outputs, under its
	// lock: within one output the events are in the order of the changes,
	// and no output holds a change made before one that an output made
	// earlier holds. Calls on several goroutines can return to their
	// callers in another order than the Link made their outputs, and the
	// Link does not say which was made first: an application that needs
	// the order of events across goroutines makes its calls one at a time.
	// Status says what holds. After Zero nothing is reported.
	Events []LinkEvent
}

// RecordPosition is where a record stands in the numbering of the Link or
// the Driver it was sealed on: the tag of the channel the record is on, the
// direction it was sealed in, and the epoch it was sealed in and its
// sequence number within that epoch, the last three as its record header
// carries them. Link.SealNumbered and Driver.SealNumbered return the
// position of the record they sealed, and LinkOutput.OpenedAt and
// DriverOutput.OpenedAt the position of the record that opened. The
// record's authentication covers its header, and only the keys of the
// channel it was sealed on open it, so a record sealed at one position
// opens at the peer at that same position, tag and direction included.
//
// Each channel numbers each direction from epoch 0 and sequence number 0,
// and the records the two ends of one channel seal with the same numbers
// have positions that differ in Direction alone. Within one Link, two
// records of one direction with the same epoch and sequence number on two
// channels have positions that differ in Tag alone, so a Link's positions
// tell the records of the Link apart unless two of its channels have equal
// tags, which for ideal outputs has probability 2^-64 for each pair of
// handshakes (tags are random 64-bit values; a Link refuses only the
// all-zero tag and one equal to a tag it holds). A
// Driver has no tag, and a new Driver, as for a rebuilt channel, numbers
// from zero again: a Driver's positions tell apart the records of that
// Driver only, every Driver's first record of each direction has the same
// position, and a layer that keys records by position across Drivers keys
// them by the Driver as well. A Driver made from a Channel that had already
// sealed records continues that Channel's numbering.
// Positions with the same Tag and Direction order the records of that
// direction of one channel, epoch first; positions with different tags or
// directions have no order. Every record has a Direction other than
// NoDirection, so no record has the zero position.
//
// RecordPosition is promised to stay comparable: two positions can be
// compared with == and a position can key a map, and a field added to it
// will be comparable too, as the package documentation promises.
//
// It passes through encoding/json as its four fields, with Tag as the
// string ChannelTag.MarshalText gives and Direction as the name
// Direction.MarshalText gives, and through encoding/gob with Tag as the
// array of eight bytes and Direction as its number.
type RecordPosition struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Tag is the tag of the channel the record was sealed or opened on.
	// For a record whose opening made its channel current, an adoption, it
	// is the tag of the channel adopted. A Driver has no tag: the positions
	// a Driver reports have the zero tag.
	Tag ChannelTag
	// Direction is the direction the record was sealed in, the same at
	// both ends: InitiatorToResponder for a record that the endpoint which
	// started the channel's handshake sealed, ResponderToInitiator for one
	// the other endpoint sealed.
	Direction Direction
	Epoch     uint32
	Sequence  uint64
}

// Direction is the direction a record was sealed in, named by the roles of
// the ake handshake that made the record's channel: the same value at the
// endpoint that sealed the record and at the one that opened it. For a
// Link's channel the initiator is the endpoint that started that channel,
// which LinkStatus.Initiator reports.
//
// Each direction has a name, which String returns and MarshalText writes,
// and the names are part of what a stored or logged RecordPosition holds,
// so they stay as they are: "none" for NoDirection, "initiator to
// responder" for InitiatorToResponder and "responder to initiator" for
// ResponderToInitiator. The Go values, 0 for NoDirection, 1 and 2 for the
// other two, are not the direction byte of a record's header, which is 0
// for a record the initiator sealed and 1 for one the responder sealed
// (SPEC.md section 10); encoding/gob writes the Go value.
type Direction uint8

const (
	// NoDirection is the zero value, the direction of no record.
	NoDirection Direction = iota
	// InitiatorToResponder is the direction of the records the channel's
	// initiator seals.
	InitiatorToResponder
	// ResponderToInitiator is the direction of the records the channel's
	// responder seals.
	ResponderToInitiator

	// directions is the number of directions that have a name.
	directions
)

// MarshalText returns the direction as String gives it, so that a
// RecordPosition encodes its direction as a name: encoding/json writes it
// as a string. A value that has no name is written as Direction(n).
func (d Direction) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalText reads what MarshalText wrote: a direction's name, or
// Direction(n) for any n from 0 to 255, also one that has a name. It
// returns an error matching ErrMalformed for anything else, and one
// matching ake.ErrUsage for a nil receiver, and leaves the direction as it
// was. The error states the length of the text it refuses and quotes its
// first 32 bytes at most.
func (d *Direction) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil Direction", ake.ErrUsage)
	}
	for known := NoDirection; known < directions; known++ {
		if string(text) == known.String() {
			*d = known
			return nil
		}
	}
	n, ok := eventNumber(text, "Direction")
	if !ok {
		return fmt.Errorf("%w: unknown Direction %s", ErrMalformed, refusedText(text))
	}
	*d = Direction(n)
	return nil
}

// String returns the direction's name. Unknown numeric values are
// formatted as Direction(n).
func (d Direction) String() string {
	switch d {
	case NoDirection:
		return "none"
	case InitiatorToResponder:
		return "initiator to responder"
	case ResponderToInitiator:
		return "responder to initiator"
	default:
		return fmt.Sprintf("Direction(%d)", uint8(d))
	}
}

// recordPosition reads the position of a record frame of a Driver, its
// kind byte followed by a Channel record, from the record's header, on the
// channel with the given tag. The caller has sealed the record or seen it
// open on that channel, so the header is one the record's authentication
// covers, and its direction byte is one of the two a Channel accepts.
func recordPosition(tag ChannelTag, frame []byte) RecordPosition {
	h := frame[1:]
	direction := InitiatorToResponder
	if h[1] == directionR2I {
		direction = ResponderToInitiator
	}
	return RecordPosition{
		Tag:       tag,
		Direction: direction,
		Epoch:     binary.BigEndian.Uint32(h[2:6]) &^ (1 << 31),
		Sequence:  binary.BigEndian.Uint64(h[6:HeaderSize]),
	}
}

// LinkStatus is a snapshot of a Link.
//
// It passes through encoding/json and encoding/gob. json writes Tag as the
// string ChannelTag.MarshalText gives, sixteen lower-case hexadecimal
// characters, and reads no other string and no other kind of value back as
// a tag, with one exception that is encoding/json's rule for every field
// and not this type's: a Tag that is the JSON value null is accepted and
// leaves the field as it was, without a call to UnmarshalText. Read with
// encoding/json/v2, null sets the field to the zero tag instead. gob writes
// the tag as the array of eight bytes.
type LinkStatus struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Up is whether there is a current channel, which is whether Seal
	// works. Tag, Initiator, Epoch, ReceiveEpoch, Rekeying, NextSequence
	// and ProbeAfter describe that channel and are zero without one.
	Up bool
	// Tag is the current channel's tag, for SealLinkPurpose and StartRekey;
	// SealPurpose reads it from the Link itself.
	Tag ChannelTag
	// Initiator is whether this endpoint started the current channel. Only
	// that endpoint starts its rekeys.
	Initiator bool
	// Epoch and ReceiveEpoch are the Driver's.
	Epoch        uint32
	ReceiveEpoch uint32
	// Rekeying is the Driver's. On the endpoint that did not start the
	// channel it can stay true after a rekey the other end gave up, when
	// that rekey's handshake arrived late, until the next rekey replaces
	// it; nothing is wrong with the channel then.
	Rekeying bool
	// NextSequence is the sequence number the next record sealed on the
	// current channel gets, which is the number sealed in its sending
	// epoch, the Link's own records with the application's. The peer
	// refuses a record more than MaxSkip sequence numbers past the next one
	// it expects, so an application that seals without knowing what arrived
	// uses NextSequence and Epoch to keep within that. Epoch changes with
	// no event of its own: compare it after every call.
	NextSequence uint64
	// Attempt is whether a channel attempt of this endpoint is in flight,
	// and Answered whether its answer has opened.
	Attempt  bool
	Answered bool
	// Candidates is the number of the peer's new-channel handshakes held.
	Candidates int
	// Seeking is whether the Link wants a new channel. It does not say that
	// a handshake is wanted now: a Link that seeks asks for one with
	// NeedHandshake, after delays that grow, and StartAfter is when the next
	// start is accepted. StartChannel is refused while Seeking is false or
	// Attempt is true.
	Seeking bool
	// StartAfter is the time before which StartChannel is refused with
	// ErrStartEarly, while Seeking is true and Attempt is false. The zero
	// time, or one that has passed, means a start is accepted: the Link has
	// asked for a handshake and no attempt has answered that request, or
	// the time of its next request has come. It is the zero time while the
	// Link does not seek and while an attempt is in flight.
	StartAfter time.Time
	// Probing is whether a probe of the current channel is running, and
	// Confirming whether the current channel was adopted and the peer has
	// not yet been seen to hold it.
	Probing    bool
	Confirming bool
	// ProbeAfter is the time before which the limit on probes refuses
	// Probe. The zero time, or one that has passed, means the limit does
	// not stand in the way.
	ProbeAfter time.Time
	// MaxSkip and ReplayWindow are the limits every channel of this Link is
	// built with: Channel.MaxSkip and Channel.ReplayWindow of the Link's
	// options, with their defaults where the options have zero. An end
	// refuses a record more than MaxSkip sequence numbers past the next one
	// it expects, and one more than ReplayWindow below the highest it
	// opened; both ends of a channel were made with the same two values,
	// which the options digest covers. NewLink sets them and they do not
	// change for the life of the Link: every status reports the same two,
	// with a channel and without one, for the first channel and for each
	// that replaces it. A layer that counts sequence numbers over a Link
	// reads its limits here.
	MaxSkip      uint
	ReplayWindow uint
}

type linkChannel struct {
	drv       *Driver
	tag       ChannelTag
	digest    ake.InitialMessageDigest // of the handshake answered, on the responder
	answered  bool                     // digest and answer are set
	answer    []byte                   // the kept answer frame
	answerAt  time.Time
	created   time.Time
	expires   time.Time
	initiator bool
}

func (c *linkChannel) destroy() { c.drv.Zero() }

// linkAttempt is this endpoint's own new-channel attempt. Until the answer
// opens it holds what the channel is derived from once the salt is known (the
// link-root export with the Session's role and binding) and the refusal key;
// the Session itself is closed by StartChannel, so that its secret is not
// kept for as long as the answer may take. From the answer on it holds the
// channel.
//
// The base and the refusal key sit behind pointers of their own: fmt prints
// the fields of this struct when it follows the pointer to it from a Link
// held by value in a caller's field that is not exported, and shows
// addresses in their place.
type linkAttempt struct {
	tag        ChannelTag
	base       *linkBase
	refusalKey *[32]byte
	ch         *linkChannel
	handshake  []byte
	started    time.Time
	deadline   time.Time // not adopted by then: destroyed
	nextResend time.Time // handshake
	gotAnswer  bool
	nonce      [linkNonceSize]byte
	nextEcho   time.Time
	// unsought says the seek this attempt answers has ended without it, by
	// a rekey that gave the keys a new age (keyed): it may still be adopted,
	// and where it fails no seek follows.
	unsought bool
}

func (a *linkAttempt) destroy() {
	a.base.zero()
	clear(a.refusalKey[:])
	if a.ch != nil {
		a.ch.destroy()
	}
}

type linkDigest struct {
	digest ake.InitialMessageDigest
	until  time.Time
}

// linkHeld is a handshake that ake.Accept took and whose first record did
// not open. Its one-time prekey is spent, so only this pending session can
// still open a copy of the handshake that arrives with its record intact.
type linkHeld struct {
	digest  ake.InitialMessageDigest
	pending *ake.PendingSession
	until   time.Time
}

// Link keeps one channel toward one peer and replaces it when it is lost:
// after a restart of either endpoint, when a rekey leaves the pair unusable,
// or when a direction stops. It owns the Drivers of that peer and carries
// out the new-channel procedure between them, so that an application does
// not write that state machine itself. Use one Link per peer identity key; a
// peer that comes back with another key is another peer and gets a new Link.
//
// A Link does no I/O, starts no goroutine and reads no clock, with one
// exception, the Driver's: with a Signer, a call that has an in-band message
// signed gives the signer a context that also ends at most RekeyTimeout of
// real time after the Driver made it, inside the call, when it began the
// step that signs, so that a signer that waits, and returns when its
// context ends, stops even when the application's timers run on the
// goroutine it holds up, while one that does not heed its context holds its
// call up for as long as it likes; the context's timer
// runs its callback on a goroutine of its own. The application gives it two
// paths to the peer. On the record path it sends the frames in Send and
// passes every frame that arrives to Receive. On the handshake path it sends
// the handshakes in SendHandshake and, for each one
// that arrives, calls OfferHandshake, then ake.Accept, then AcceptHandshake.
// It calls Tick whenever the time that Wake reports has come, which for a
// new Link is at once, and reads Wake after every call. Where several
// goroutines call a Link, the one that owns the timer reads Wake again
// after each of the others' calls has returned; Wake is the current answer
// whatever order the calls' results are handled in. A goroutine that reads
// time.Now() before it waits for the Link's lock can hand it a time a
// little older than the call before it had. The Link compares each time
// with its deadlines, and what is due at the newer time and not at the
// older one is done by a later call. After a pause in
// which frames queued up, it passes them to Receive before it calls Tick.
// Neither path needs to be reliable: everything a Link itself waits for it
// sends again. Neither needs to keep order either, within a limit on the
// record path: a record that arrives more than the replay window behind, or
// more than MaxSkip ahead, is refused and is lost, as on any Channel. Both
// paths must tell the application which peer a frame came from, since that
// is how it chooses the Link. The package documentation, under "Operating a
// Link", says what else an application has to provide.
//
// The application also performs the handshakes. When an output has
// NeedHandshake, it fetches the peer's bundle, reserves a one-time prekey,
// calls ake.Initiate, seals the handshake's first record with SealPurpose,
// and passes the Session and the encoded handshake to StartChannel. If it
// cannot, for any reason, it calls CannotInitiate and sends the hint that
// asks the peer to try from its side. After either
// answer the Link asks again after a delay that doubles, so a peer that
// cannot be reached costs a bounded number of one-time prekeys. A request
// that got neither answer is repeated at the interval it drew and doubles
// nothing: the delays grow with the handshakes started and the hints sent,
// not with the time an application takes to answer.
//
// # What a Link guarantees, and what it does not
//
// Nothing is destroyed because a handshake arrived. A new channel is built
// beside the current one, and each endpoint gives the old one up only on a
// record that could not exist unless the other endpoint held the new one. A
// handshake that was delayed, recorded and sent again, or crossed with the
// endpoint's own therefore costs a table slot and nothing else. When both
// endpoints start a channel at once, the endpoint with the lower identity
// key decides which of the two the pair uses.
//
// An endpoint that takes a channel into use without that proof, as every
// responder must, asks for it at once and gives the channel up if it does
// not come within half a rekey timeout, so two endpoints that settled on
// different channels both notice and start again. A party without the keys
// that can only send frames cannot, with frames of its own making, make an
// endpoint destroy a channel. A copy of a genuine frame is not of its own
// making, and on a path that loses frames a copy of a record that the path
// lost is taken as that record for as long as the Link holds what the
// record would have adopted: a copy of an initiator's lost echo by the
// responder while its candidate lives, which can be up to nearly one rekey
// timeout after the attempt has ended, and a copy of a responder's lost
// record by the initiator while its attempt lives. Either has one endpoint
// adopt a channel that the other has given up and destroy the channel both
// held, and the pair is on one channel again after one more handshake,
// which can be as far as thirteen rekey timeouts after the start of the
// attempt where the request step stood at its ceiling. A party that can
// also drop frames can do that at every attempt and so keep the pair off a
// common channel while it delivers most frames, at the rate of handshakes
// that the Link's delays bound; it could stop the traffic anyway, by
// dropping every frame. The package documentation gives the times and
// what each endpoint reports ("A copy of a record the path lost"), and
// SPEC.md section 17 the cases.
//
// What a Link leaves open, in short:
//
//   - Records that arrive for a channel the receiving Link has given up, or
//     has replaced and does not keep, open nowhere and are not counted as
//     lost. A Link without a Signer keeps no channel it replaced. A Link
//     with a Signer keeps a channel it replaced, for receiving only, for
//     one RekeyTimeout from the latest time after the zero time that the
//     Link was given, or from the zero time if it was given none after it:
//     at most eight such channels, a ninth destroying the one whose time
//     comes first, and never one whose Driver cannot be used. A channel it
//     keeps never sends and never rekeys. A record that arrives on it is
//     handled by that channel's Driver as Driver.Receive documents, which
//     delivers application data and makes the loss reports, and the Link
//     passes on the plaintext and the reports the Driver gives. What the
//     sender's own Link holds decides none of this. LinkReplaced and
//     LinkDown mark the points after which an application seals again
//     whatever it still needs delivered.
//   - An endpoint that restarted and cannot start a handshake can only send
//     a hint, which is not authenticated. Its peer tests its channel with a
//     sealed probe before it believes one; if every hint is lost, the peer
//     never learns that the other end is gone.
//   - A peer that goes silent is not noticed. Opened and Probe are for that.
//   - A peer that holds the keys can make its own Link useless and can spend
//     this endpoint's one-time prekeys as fast as its handshakes are
//     admitted. Where one stock serves several peers, whoever hands the
//     prekeys out must limit each requester.
//   - One-time prekeys must be consumed durably. The salt each channel is
//     keyed with is a second line behind that, not a replacement.
//
// SPEC.md section 13 is the procedure and lists these limits in full, and
// section 17 says which properties a model checks and which rest on tests.
//
// A Link speaks to a Link: its frames carry a channel tag that a Driver or a
// Channel used directly does not understand.
//
// All methods are safe for concurrent use; a Link runs one call at a time,
// Seal included, except that with a Signer a call that waits for its signer
// to sign an in-band message lets the others run meanwhile. A Link
// must not be copied. A copy, which go vet's
// copylocks check reports, is another handle on the same state: Zero
// through either closes both. A nil Link, and one that NewLink
// did not return, is caller misuse: every method with an error result
// returns an error matching ake.ErrUsage, Wake and Status return zero
// values, and Zero does nothing. After Zero every method with an error
// result returns ErrClosed.
//
// # In-band rekeys, the identity check and the key age limit
//
// A Link with a Signer (LinkOptions.Signer) has the Driver of its channel
// rekey it in-band, signed by both identity keys, while it carries traffic,
// and reports each such rekey with LinkInbandRekeyCompleted. Three rekeys in
// a row that abort, of either kind, have the Link seek a new channel beside
// the one in use, which goes on working. An in-band rekey after which this
// endpoint, having activated it, opens no record of the new epoch for one
// RekeyTimeout ends the channel, as a rekey from a handshake does, whether
// the peer did not follow or its records were lost: the Tick that finds
// that time passed reports LinkDown, and the Link seeks a new channel, at
// once where it was not seeking and on the schedule of its seek where it
// was. The endpoint with the lower identity key asks for a new channel one
// IdentityInterval after it adopted the one in use, beside it, and Seal
// refuses with ErrKeyAge once the keys of the channel have reached
// MaxKeyAge, while the Link asks for a new channel. A channel replaced by a
// new one is kept, for receiving only, for one RekeyTimeout from the latest
// time after the zero time that the Link was given, or from the zero time
// if it was given none after it: it never sends and never rekeys, and a
// record of the peer's that arrives on it is handled by its Driver as
// Driver.Receive documents, the Link passing on the plaintext and the loss
// reports the Driver gives. At most eight replaced channels are kept: a
// ninth replacement within that time destroys the one whose time comes
// first, and a replaced channel whose Driver cannot be used is not kept. A
// Link calls its signer without its lock, and reads the text of an error
// the signer returned right after, without it as well; everything that
// changes the Link, its Drivers or its Channels it does holding the lock
// (LinkOptions.Signer). A Link without a Signer does none of this.
type Link struct {
	_ noCopy
	_ [0]func()

	// The state, which NewLink sets and nothing replaces, and nil in a Link
	// that NewLink did not return.
	*linkState
}

// linkState is every field of a Link: its options, its lock, its channels
// and its timers. A Link holds it behind one pointer, so that fmt, which
// prints the fields of a Link it reaches through a caller's field that is
// not exported without calling its Format, prints an address in their
// place and reads nothing that a call changes.
type linkState struct {
	opts      LinkOptions
	drvOpt    DriverOptions
	optDigest LinkOptionsDigest
	lower     bool // Local < Peer

	// rand holds the caller's LinkOptions.Rand, nil without one, made once
	// by NewLink. It is the one place the Link keeps the reader, behind a
	// pointer of its own: opts holds none, so that fmt, which follows the
	// pointer to this state where it prints a copy of a Link, reaches no
	// field of a reader that is a struct value, such as a generator that
	// holds its seed inline. Every draw reads it (jitter), and Options
	// returns the reader from it.
	rand *linkRandom

	// signing is the in-band signing all the Link's channels share, nil
	// without a signer, made once by NewLink, the one place the Link calls
	// the signer's Public. It is the one place the Link keeps the signer,
	// behind a pointer of its own: opts holds none, so that fmt, which
	// follows the pointer to this state where it prints a copy of a Link,
	// reaches no field of a signer that is a struct value. identityInterval
	// and maxKeyAge are the identity check and the key age limit in effect,
	// zero where they are off, as both are without a signer.
	signing          *inbandSigning
	identityInterval time.Duration
	maxKeyAge        time.Duration

	// noUnknownTagProbe turns off the probe that a frame with an unknown tag
	// starts. Nothing sets it outside this package's tests, which use it to
	// show that two endpoints on different channels recover without it.
	noUnknownTagProbe bool

	// mu guards every field below, and is held for the whole of each call,
	// but while a call waits for the signer of an in-band message
	// (signStep): everything a Driver does for the Link, it does while the
	// Link holds mu, and the signer's call touches neither. A Link calls
	// into its Drivers while holding it, and a Driver never calls back, so
	// the order is Link, then Driver, then Channel.
	mu     sync.Mutex
	closed bool
	// ticked says Tick has run. Until it has, Wake reports untickedWake, so
	// that an application which sets its timer only from a Wake that is not
	// zero runs the first Tick at once.
	ticked     bool
	current    *linkChannel
	attempt    *linkAttempt
	candidates []*linkChannel
	dead       []linkDigest // handshakes taken and no longer held
	held       []linkHeld   // handshakes taken whose first record has not opened
	// admitted holds the times at which the last handshakes were taken, of
	// whatever purpose, for the admission limit.
	admitted []time.Time

	seeking bool
	// seekProbe says the Link seeks because a probe of its current channel
	// failed, and for no other reason. A later probe that passes ends such
	// a seek: the channel works after all.
	seekProbe bool
	// probeStart is when the probe that is running, or ran last, started.
	probeStart time.Time
	// attemptDied is when this endpoint's last attempt was destroyed
	// unadopted, and zero after an adoption. The peer may hold a candidate
	// of that attempt for one rekey timeout longer.
	attemptDied time.Time
	step        time.Duration // next delay before jitter
	curDelay    time.Duration // delay chosen at the last request
	// nextNeed is the time of the next request for a handshake, once
	// needArmed is set: from the first time a request was put somewhere
	// (needAt), which a seek and every request do. While the Link seeks with
	// no attempt it is then a timer whatever time it holds, the zero time
	// included (Wake). Before that it is the zero time, and a Link that seeks
	// from its start asks at its first Tick at or after the zero time.
	nextNeed  time.Time
	needArmed bool
	// wanted says the Link asked for a handshake and no attempt has answered
	// that request: the next StartChannel does, whenever it comes while the
	// seek lasts and no channel is given up (seekAfter). Without it
	// StartChannel is accepted only once the time of the next request has
	// come, and is then that request (request).
	wanted bool
	// charged says the request that stands has doubled the request step:
	// the application answered it with CannotInitiate. It means nothing
	// while no request stands. Until the request is charged, Tick repeats
	// it at the delay it drew and draws no other; the attempt that answers
	// it charges it (StartChannel).
	charged bool
	// requestNumber is the number of the last request Tick made, which
	// NeedHandshake carries in LinkOutput.Request with every repeat of it.
	// Tick adds one for each new request, so the first is 1.
	requestNumber uint64
	// heldUntil is the end of the delay that a channel given up put on the
	// next request (givenUp), and zero when a seek has begun since or the
	// application started the request step over. A hint brings no request
	// forward to before it (ReceiveHint): a party on the path that makes
	// confirmations fail would otherwise be rid of that delay by forging one.
	heldUntil time.Time

	probing    bool
	probeNonce [linkNonceSize]byte
	probeUntil time.Time
	nextProbe  time.Time // echo resend
	// probeStep is the probe step: the delay a probe that fails puts on the
	// next one. Each such failure doubles it, up to the ceiling, and it is
	// halved for every linkBackoffCap rekey timeouts since the failure
	// before (probeFailed). No success brings it back, and no hint.
	probeStep    time.Duration
	probeFailed  time.Time
	probeAllowed time.Time
	// probeDeferred is a time before which probes were held back and which
	// a record of the peer's set aside for one probe of the current channel.
	// That probe once started, it holds the next one back again, and so it
	// does when the channel is replaced or destroyed before that probe
	// starts (restoreProbeDelay). It is zero unless the Link seeks.
	probeDeferred time.Time
	tooFarSince   time.Time
	// seekSince is when the endpoint last began to seek, and zero for a
	// Link that seeks from its start.
	seekSince time.Time
	// broughtForward is when an input nobody authenticated was last let
	// bring the next request for a handshake forward (bringForward): a
	// hint, or a record of the current channel refused as too far ahead.
	// besideForward is when one of them last did so at an endpoint that
	// seeks beside its current channel (forwardBeside). A seek that a
	// failed probe begins within linkBackoffCap rekey timeouts of it does
	// not ask before that time is over (Tick).
	broughtForward time.Time
	besideForward  time.Time

	rekeyHS   []byte
	rekeyNext time.Time

	// identityDue is when the identity check asks for a channel to replace
	// the current one, while identityArmed is set (IdentityInterval).
	// keyedUntil is when the keys of the current channel reach MaxKeyAge,
	// while keyedArmed is set, which it is not without the limit; keyAged
	// says they have, from the Tick at that time until a rekey completes or
	// another channel is adopted, and Seal refuses meanwhile. Each of the two
	// times is a deadline only while its flag is set, whatever time it
	// holds: on a simulated clock it can be the zero time or one before it.
	// Where the flag is not set the time is the zero time.
	identityDue   time.Time
	identityArmed bool
	keyedUntil    time.Time
	keyedArmed    bool
	keyAged       bool
	// ageSeek says the Link seeks because the key age limit asked, and for
	// no other reason: a rekey that completes ends such a seek (keyed).
	ageSeek bool
	// peerShook says a new-channel handshake of the peer's has been taken
	// since the last adoption and a candidate of the peer's is held: the
	// higher-key endpoint's identity check then leaves the new channel to
	// that handshake (Tick), and comes no earlier than one rekey timeout
	// after the last candidate is gone unadopted (candidatesGone).
	peerShook bool
	// retired are the channels that channels in use replaced, each kept for
	// receiving until its own time with a Signer (retire), in the order
	// they were replaced.
	retired []linkRetired
	// latest is the latest time a call of the Link was given, whatever time
	// that is, and clocked says a call has given one: the key age limit is
	// applied at it (timeGiven, keyed). The replaced channels and the Wake
	// of reports not yet given out count from the latest time after the
	// zero time instead (latestSinceZero). identityHeld says the higher-key
	// endpoint's identity check came while a new-channel handshake of the
	// peer's was under way and was left to it; it is armed again when that
	// handshake's candidate is gone unadopted (candidatesGone).
	latest       time.Time
	clocked      bool
	identityHeld bool
	// pending is the Link's one queue of reports: every event is added to
	// it, and every loss count, at the moment the change is made, holding
	// mu, so that it is in the order of the changes whichever calls made
	// them. Every call that returns an output takes all of it into that
	// output, holding mu, before it returns (reported): an event is in the
	// first output made after its change. A call that makes no output,
	// because its signer panicked or because it returns only an error,
	// takes nothing out of the queue. Zero clears it.
	pending linkReports

	// The confirmation of the channel just adopted.
	confirming   bool
	confirmNonce [linkNonceSize]byte
	confirmUntil time.Time
	nextConfirm  time.Time
	// A deadline that Tick finds more than a rekey timeout overdue is given
	// one further resend interval, once per deadline.
	probeGrace, confirmGrace bool

	// confStep is the confirmation step: the delay before this endpoint
	// asks for a handshake after a channel was given up on a failed
	// confirmation, here or at the peer. Each such failure doubles it, up to
	// the ceiling, and it is halved for every linkBackoffCap rekey timeouts
	// since the failure before (lastGivenUp). No success brings it back.
	confStep    time.Duration
	lastGivenUp time.Time
	// confirmData says whether an application record confirms: true for a
	// responder, false for an initiator that adopted on data or an echo,
	// which only a ready carrying its nonce confirms.
	confirmData bool

	// The echoes this endpoint sealed on its current channel, in the sending
	// epoch echoEpoch, that the peer is not known to have opened. An echo is
	// a record and uses a sequence number up, so an endpoint that went on
	// sealing them at a peer that opens none would carry its own direction
	// past what the peer accepts (MaxSkip) and stop the channel it is
	// testing.
	//
	// echoes counts those sealed since a ready last answered a test of this
	// endpoint's, and echoesTest those of the confirmation or probe that is
	// running. echoesCarried is what the test answered last left behind. A
	// ready shows that the peer opened one echo of that test, and it does
	// not say which: the first is the only one it is sure to have opened.
	// The others that test sealed, echoesTest less one, therefore stay
	// counted, in place of everything counted before, until a later test is
	// answered. The unanswered echoes are echoesCarried plus echoes.
	//
	// A Link spends at most half of MaxSkip on them, whatever happens. It
	// resends the echo of a test while echoes is below a quarter, so that
	// what an answered test left behind takes no resend from the next one.
	// It seals the first echo of a probe while the unanswered echoes are
	// below three eighths; and past that only where a record of the peer's
	// has opened since the last first echo it sealed (echoCredit), which is
	// how an endpoint that spent its share during an outage tests the
	// channel again once the peer is heard, one probe for each time it is
	// heard. A probe that runs when the peer is heard again has the same
	// need: its echoes may all have been lost in the outage, and the quarter
	// refuses its resends. So a record of the peer's that opens while such a
	// probe runs has it resend its echo once past the quarter, in that step
	// (resendProbeHeard; probeBeyond says it has). It seals none once they
	// are half of MaxSkip.
	// Nothing gives room back but an answer: a ready for the running test,
	// an adoption, a new epoch. The readies an endpoint seals for the
	// peer's echoes are not counted: each answers an echo of the peer's
	// that opened, once. The echoes of an attempt are not counted either:
	// they are sealed before the adoption, which starts the count, and the
	// record that confirms the peer is sealed after all of them.
	maxSkip       uint64
	window        uint64 // the replay window every channel is built with
	echoEpoch     uint32
	echoes        uint64
	echoesTest    uint64
	echoesCarried uint64
	echoCredit    bool
	probeBeyond   bool
	// hintPending remembers a probe that only the probe's rate limit held
	// back; it starts when the limit allows. A hint asks for one, and so
	// does a record of the peer's that opens while the Link seeks on a
	// failed probe.
	hintPending bool
}

// NewLink returns a Link that holds no channel and is seeking one. Its Wake
// is one nanosecond after the zero time, which has passed at any time
// time.Now returns, so its first Tick is due at once, and that Tick's
// output asks for the first handshake.
//
// Of the two identities it checks only that neither is the zero value and
// that they differ, and, where the options have a Signer, that the signer's
// Public is Local. Any other value is taken as it is, whether or not it is
// the identity key of anyone: without a Signer NewLink has nothing to hold a
// key against, and it has nothing to hold Peer against in any case. A
// Link made with a key that is not the application's own, or not the
// peer's, is accepted and gives what the zero value would have given: it
// asks for handshakes without end, refuses the Session of each with
// ErrSessionBinding, after the application has reserved a one-time prekey
// for it, refuses the peer's handshakes the same way, and never holds a
// channel.
//
// It returns an error wrapping ake.ErrUsage when Local or Peer is the zero
// identity, which is what a field left out of the options holds, when
// Local and Peer are equal, when the two durations are not positive, when
// RekeyTimeout is not 16 to 32 times ResendInterval, when half of it
// allows more resends than a quarter of MaxSkip (which keeps the whole of
// it within half, and refuses every RekeyTimeout where MaxSkip is below
// 32), when it is longer than a sixteenth of the longest time.Duration,
// when Channel holds a limit no Channel can have (as NewChannel refuses
// it), when Channel.StrictOrder is set, when Driver.RekeyInterval is
// negative, as NewDriver refuses it, when Channel.Signer is set, when
// Signer's Public is not Local, and when Driver.AAD is longer than
// LinkOptions.Driver allows, so that NewDriver would refuse the Driver of
// every channel.
func NewLink(opts LinkOptions) (*Link, error) {
	// A field left out of the options is the zero identity. No Session
	// authenticates it, so a Link bound to it would ask for handshakes
	// without end and refuse the Session of each, after the application
	// had reserved a one-time prekey for it. Only that value is caught: a
	// wrong key that is not zero has the same outcome and cannot be told
	// from a right one here.
	if opts.Local == (ake.PublicIdentity{}) || opts.Peer == (ake.PublicIdentity{}) {
		return nil, fmt.Errorf("%w: local or peer identity is the zero value", ake.ErrUsage)
	}
	if opts.Local == opts.Peer {
		return nil, fmt.Errorf("%w: local and peer identity are equal", ake.ErrUsage)
	}
	r, timeout := opts.Driver.ResendInterval, opts.Driver.RekeyTimeout
	if r <= 0 || timeout <= r {
		return nil, fmt.Errorf("%w: resend interval and rekey timeout", ake.ErrUsage)
	}
	// A confirmation and a probe get RekeyTimeout / 2 resend intervals.
	// Below the lower bound that is too few tries to survive loss, and a
	// failed confirmation destroys a working channel. The bounds are
	// compared by division: a product of two durations can overflow.
	if timeout/r < minLinkTimeoutRatio || timeout/r > maxLinkTimeoutRatio ||
		(timeout/r == maxLinkTimeoutRatio && timeout%r != 0) {
		return nil, fmt.Errorf("%w: rekey timeout must be %d to %d resend intervals", ake.ErrUsage, minLinkTimeoutRatio, maxLinkTimeoutRatio)
	}
	// The longest delay a Link computes is twice its ceiling of
	// linkBackoffCap rekey timeouts.
	if timeout > math.MaxInt64/(2*linkBackoffCap) {
		return nil, fmt.Errorf("%w: rekey timeout is too long", ake.ErrUsage)
	}
	// The limits every channel of this Link will be built with. Checked
	// here so that a Link that could never hold a channel is not made: it
	// would spend a one-time prekey on every handshake and fail each time.
	_, maxSkip, _, err := opts.Channel.effective()
	if err != nil {
		return nil, err
	}
	// An attempt's echoes are resent for a rekey timeout, and those of a
	// confirmation or a probe for half of one. Neither may use up more
	// sequence numbers than the Link allows itself (sendEcho): half of
	// MaxSkip for the first, a quarter for the second. A part of a resend
	// interval counts as one more.
	resends := timeout / r
	if timeout%r != 0 {
		resends++
	}
	// Half a rekey timeout in resend intervals, rounded up, taken from the
	// whole timeout so that an odd nanosecond is not lost.
	half := timeout / (2 * r)
	if timeout%(2*r) != 0 {
		half++
	}
	// The bound on half a timeout is the one checked. It implies the bound
	// on the whole: the resends of a timeout are at most twice those of half
	// of it, and twice a quarter of MaxSkip, rounded down, is at most half
	// of MaxSkip.
	if uint64(half) > uint64(maxSkip/linkEchoResendShare) {
		return nil, fmt.Errorf("%w: half a rekey timeout allows %d resends, more than a quarter of MaxSkip (%d), and the whole of it %d, which may be no more than half", ake.ErrUsage, half, maxSkip, resends)
	}
	if opts.Channel.StrictOrder {
		// An echo is sealed anew on each resend, so one lost echo would stop
		// a strict direction.
		return nil, fmt.Errorf("%w: a Link does not support StrictOrder", ake.ErrUsage)
	}
	// NewDriver refuses it for every channel; a Link that could hold none
	// is not made.
	if opts.Driver.RekeyInterval < 0 {
		return nil, fmt.Errorf("%w: rekey interval must not be negative", ake.ErrUsage)
	}
	// A Link gives its channels its own Signer, and no other.
	if opts.Channel.Signer != nil {
		return nil, fmt.Errorf("%w: a Link takes its in-band signer in LinkOptions.Signer, not in Channel", ake.ErrUsage)
	}
	var signing *inbandSigning
	if opts.Signer != nil {
		// The check NewChannel makes of a signer, here against the Local
		// identity, which every Session the Link takes authenticates for
		// this endpoint (bound). It is made once: every channel shares its
		// result, and the Link calls Public nowhere else.
		if signing, err = newInbandSigning(opts.Signer, opts.Local[:], opts.Peer[:]); err != nil {
			return nil, err
		}
	}
	// The AAD is judged by its length alone, before it is copied or hashed:
	// framed with the options digest it is the AAD of every channel's
	// Driver, which NewDriver would refuse.
	if linkAADTooLong(len(opts.Driver.AAD)) {
		return nil, fmt.Errorf("%w: AAD is %d bytes, maximum %d", ake.ErrUsage, len(opts.Driver.AAD), maxLinkAAD)
	}
	opts.Driver.AAD = bytes.Clone(opts.Driver.AAD)
	digest := opts.Digest()
	// The digest stays part of what every record authenticates, as a
	// backstop behind the check of the purpose record.
	aad, err := ake.BuildAAD([]byte(linkOptionsLabel), opts.Driver.AAD, digest[:])
	if err != nil {
		return nil, err
	}
	drvOpt := opts.Driver
	drvOpt.AAD = aad
	// The replay window in effect, which effective accepted above.
	window, _, _ := opts.Channel.defaults()
	var random *linkRandom
	if opts.Rand != nil {
		random = &linkRandom{reader: opts.Rand}
	}
	// The digest is computed: the options the Link keeps hold no signer,
	// which signing alone holds from here on, and no reader, which random
	// alone holds.
	opts.Signer, opts.Rand = nil, nil
	l := &Link{linkState: &linkState{
		opts:      opts,
		drvOpt:    drvOpt,
		optDigest: digest,
		lower:     bytes.Compare(opts.Local[:], opts.Peer[:]) < 0,
		rand:      random,
		signing:   signing,
		seeking:   true,
		maxSkip:   uint64(maxSkip),
		window:    uint64(window),
	}}
	if signing != nil {
		l.identityInterval = linkInterval(opts.IdentityInterval, defaultIdentityInterval)
		l.maxKeyAge = linkInterval(opts.MaxKeyAge, defaultMaxKeyAge)
	}
	l.step = l.baseStep()
	l.probeStep = l.baseProbeStep()
	l.confStep = l.resend()
	return l, nil
}

// linkInterval returns the interval an option sets: its default for zero,
// and zero, which turns it off, for a negative value.
func linkInterval(option, byDefault time.Duration) time.Duration {
	switch {
	case option == 0:
		return byDefault
	case option < 0:
		return 0
	}
	return option
}

var errNilLink = fmt.Errorf("%w: nil or uninitialized Link", ake.ErrUsage)

func (l *Link) usable() error {
	if l == nil || l.linkState == nil {
		return errNilLink
	}
	if l.closed {
		return ErrClosed
	}
	return nil
}

func (l *Link) resend() time.Duration  { return l.opts.Driver.ResendInterval }
func (l *Link) timeout() time.Duration { return l.opts.Driver.RekeyTimeout }
func (l *Link) ceiling() time.Duration { return linkBackoffCap * l.timeout() }

// baseStep is the first delay between two requests for a handshake. The
// higher-key endpoint's is doubled, so that two ends that failed together do
// not ask together again.
func (l *Link) baseStep() time.Duration {
	if l.lower {
		return l.resend()
	}
	return 2 * l.resend()
}

func (l *Link) baseProbeStep() time.Duration { return 2 * l.resend() }

// systemReader is the system generator as crypto/rand.Reader held it when
// this package was initialised. crypto/rand.Reader is a variable that any
// code in the program can assign, and crypto/rand.Read follows it. An
// assignment made before this package was initialised is followed here; a
// later one is not.
var systemReader = rand.Reader

// systemRandom fills b from the system generator. Salts and nonces come from
// here only: two lives of a responder for one handshake draw the same salt
// from it only with probability 2^-128, and neither a caller's reader nor
// one that some other code put in crypto/rand.Reader can be held to that.
// The system generator does not fail; a failure is not survivable, as it is
// not in crypto/rand. A failure is any error but io.EOF, also one that comes
// with the bytes that fill b, an end before b is filled, a claim of more
// bytes than b had room for, and maxIdleRandomReads reads in a row that give
// neither a byte nor an error.
func systemRandom(b []byte) {
	if err := fillSystemRandom(b); err != nil {
		panic("ake/record: the system random generator failed: " + err.Error())
	}
}

// maxIdleRandomReads is how many reads in a row may return no bytes and no
// error before fillSystemRandom gives up on the system generator.
const maxIdleRandomReads = 100

// fillSystemRandom fills b from systemReader and reports the failures
// systemRandom names.
func fillSystemRandom(b []byte) error {
	return fillRandom(systemReader, b)
}

// fillRandom fills b from r under the same bounded-read rules as the system
// generator. A caller-supplied jitter reader falls back to the system
// generator on any failure this reports.
func fillRandom(r io.Reader, b []byte) error {
	n, idle := 0, 0
	for n < len(b) {
		m, err := r.Read(b[n:])
		if m < 0 || m > len(b)-n {
			return errors.New("ake/record: random source reported more bytes than requested")
		}
		n += m
		switch {
		case err == nil && m > 0:
			idle = 0
		case err == nil:
			if idle++; idle == maxIdleRandomReads {
				return io.ErrNoProgress
			}
		case err != io.EOF:
			return err
		case n < len(b):
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// linkRandom holds the LinkOptions.Rand of a Link, a pointer away from the
// Link's state (linkState.rand).
type linkRandom struct {
	reader io.Reader
}

// jitter returns a duration in [step, 1.5 step]: it reduces one unsigned
// 64-bit draw modulo one more than half the step in nanoseconds and adds the
// result to the step, so it never shortens the step. The randomness is the
// caller's reader if there is one, and the system generator if there is none
// or it fails; only timing depends on it.
func (l *Link) jitter(step time.Duration) time.Duration {
	var b [8]byte
	if l.rand == nil {
		systemRandom(b[:])
	} else if err := fillRandom(l.rand.reader, b[:]); err != nil {
		systemRandom(b[:])
	}
	half := step / 2
	if half <= 0 {
		return step
	}
	return step + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(half+1))
}

// report adds the event e to the Link's queue of reports, at the moment of
// the change it reports (pending). The caller holds the lock.
func (l *Link) report(e LinkEvent) { l.pending.events = append(l.pending.events, e) }

// linkReports is what a Link has to report and has not given out: the
// events, in the order of the changes they report, and the sum of the loss
// counts.
type linkReports struct {
	events []LinkEvent
	lost   uint64
}

// reported returns out with every report the Link has not given out
// (pending), which it takes: the events in order and the loss count. Every
// call that returns an output passes it through here, holding the lock,
// before it returns, so that an output holds every change made since the
// output before it, whichever call made it.
func (l *Link) reported(out LinkOutput) LinkOutput {
	out.Events = append(out.Events, l.pending.events...)
	out.Lost += l.pending.lost
	l.pending = linkReports{}
	return out
}

// refusalMAC is the code of an options refusal: HMAC-SHA-384 of
// linkRefusalMACLabel under the refusal key, cut to linkRefusalMACSize
// bytes. hmacSHA384Label computes it on the stack, so no pad of the refusal
// key is left on the heap, and clears both pads before it returns, so that
// neither stays, as the bytes of the pad, on the stack it leaves behind.
// After it copies the public code, it runs the same frame under a public
// zero key and clears both local outputs.
// TestRefusalMACLeavesNoMidstateOfTheRefusalKeyOnTheDeadStack holds the
// effect of that second HMAC below the caller on amd64 and 386.
func refusalMAC(key *[32]byte) []byte {
	var mac [32]byte
	hmacSHA384Label(key[:], linkRefusalMACLabel, &mac)
	out := append([]byte(nil), mac[:linkRefusalMACSize]...)
	var zero, scrub [32]byte
	hmacSHA384Label(zero[:], "", &scrub)
	clear(mac[:])
	clear(scrub[:])
	return out
}

// refusalFrame returns the options refusal of the handshake whose material
// m holds, sent under the responder's channel tag, and erases the secrets
// of m: the refusal secret that authenticates it and the root the
// handshake's channel would have come from.
func refusalFrame(tag ChannelTag, m *linkseam.Material) []byte {
	defer m.Zero()
	frame := append(tag[:], frameRefusal)
	return append(frame, refusalMAC(&m.Refusal)...)
}

// tagHeld reports whether a channel, the attempt or a candidate uses tag.
func (l *Link) tagHeld(tag ChannelTag) bool {
	if l.current != nil && l.current.tag == tag {
		return true
	}
	if l.attempt != nil && l.attempt.tag == tag {
		return true
	}
	if l.retiredBy(tag) != nil {
		return true
	}
	for _, c := range l.candidates {
		if c.tag == tag {
			return true
		}
	}
	return false
}

// linkRetired is a channel that a channel in use replaced, kept for
// receiving until its time (retire).
type linkRetired struct {
	ch    *linkChannel
	until time.Time
}

// retiredBy returns the retired channel whose tag is tag, or nil.
func (l *Link) retiredBy(tag ChannelTag) *linkChannel {
	for _, r := range l.retired {
		if r.ch.tag == tag {
			return r.ch
		}
	}
	return nil
}

// dropRetired destroys the retired channels whose time has come at now,
// which is the latest time the Link was given (timeGiven): a call given an
// older time keeps none past its time.
func (l *Link) dropRetired(now time.Time) {
	kept := l.retired[:0]
	for _, r := range l.retired {
		if now.Before(r.until) {
			kept = append(kept, r)
			continue
		}
		r.ch.destroy()
	}
	for i := len(kept); i < len(l.retired); i++ {
		l.retired[i] = linkRetired{}
	}
	l.retired = kept
}

// destroyRetired destroys every retired channel, at Zero.
func (l *Link) destroyRetired() {
	for _, r := range l.retired {
		r.ch.destroy()
	}
	l.retired = nil
}

// timeGiven applies what is due at now that the calls given no time rely
// on, and that a call which waits for its signer without the lock must
// leave done: the retired channels whose time has come are destroyed, and
// the key age limit is applied, both at the latest time any call has given
// (latest), since callers on several goroutines can give times out of
// order. The first time given is the latest whatever it is, a time before
// the zero time included, so that the key age limit runs on a simulated
// clock there as on any other; the retired channels count from the latest
// time after the zero time (latestSinceZero). Every call that is given the
// time begins with it, Tick before its Driver's timers run.
func (l *Link) timeGiven(now time.Time) {
	if !l.clocked || now.After(l.latest) {
		l.latest, l.clocked = now, true
	}
	l.dropRetired(l.latestSinceZero())
	l.checkAge(l.latest)
}

// latestSinceZero returns the latest time after the zero time that a call of
// the Link was given, or the zero time if it was given none after it: the
// time from which a replaced channel is kept (retire) and at which reports
// that no output has given out make a Tick due (Wake).
func (l *Link) latestSinceZero() time.Time {
	if l.latest.After(time.Time{}) {
		return l.latest
	}
	return time.Time{}
}

// bound refuses a Session, or a PendingSession, that is not between this
// Link's two identity keys. A Link belongs to one pair: the keys decide
// which end chooses between crossed channels, and a channel built from a
// handshake with anyone else would not be a channel toward this peer. It
// consumes nothing.
func (l *Link) bound(session any) error {
	local, peer, err := linkseam.Identities(session)
	if err != nil {
		return err
	}
	if !bytes.Equal(local, l.opts.Local[:]) || !bytes.Equal(peer, l.opts.Peer[:]) {
		return fmt.Errorf("%w: session is not between this Link's two identities", ErrSessionBinding)
	}
	return nil
}

// sessionTag derives the channel tag of a handshake's Session and checks it:
// an all-zero tag and a tag already in use are refused.
func (l *Link) sessionTag(session *ake.Session, want ake.SessionRole) (ChannelTag, error) {
	var tag ChannelTag
	if session == nil {
		return tag, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	key, initiator, err := linkseam.Tag(session)
	if err != nil {
		return tag, err
	}
	if initiator != (want == ake.RoleInitiator) {
		return tag, fmt.Errorf("%w: session has the wrong role for this call", ake.ErrUsage)
	}
	copy(tag[:], key[:])
	clear(key[:])
	if tag == (ChannelTag{}) || l.tagHeld(tag) {
		return ChannelTag{}, ErrTagInUse
	}
	return tag, nil
}

// saltedDriver derives the channel of a handshake under salt. It does not
// consume base. With a Signer the channel has it as its in-band signer, and
// verifies the peer's in-band messages against the Peer identity, which
// every Session the Link takes authenticates for the peer (bound). The
// signing is the one NewLink made, which a Channel only reads, so that no
// call of the signer is made here.
func (l *Link) saltedDriver(base *linkBase, salt []byte) (*Driver, error) {
	ch, err := newSaltedChannel(base, l.opts.Channel, salt)
	if err != nil {
		return nil, err
	}
	ch.signing = l.signing
	drv, err := NewDriver(ch, l.drvOpt)
	if err != nil {
		ch.Zero()
		return nil, err
	}
	drv.link = true
	return drv, nil
}

func frameFor(tag ChannelTag, frame []byte) []byte {
	out := make([]byte, 0, ChannelTagSize+len(frame))
	out = append(out, tag[:]...)
	return append(out, frame...)
}

// sendEcho seals an echo on the current channel if the Link's share of the
// sequence numbers allows it (echoes). again says the echo repeats one that
// this probe or confirmation sealed before. It reports whether an echo was
// sealed.
func (l *Link) sendEcho(nonce []byte, again bool, out *LinkOutput) bool {
	if epoch, err := l.current.drv.Epoch(); err == nil && epoch != l.echoEpoch {
		// A new sending epoch numbers its records from zero.
		l.echoesForgotten()
		l.echoEpoch = epoch
	}
	if !again {
		// The first echo of a test, sealed or not: the test before is over.
		l.echoesTest = 0
	}
	unanswered := l.echoesCarried + l.echoes
	var room bool
	switch {
	case again:
		room = l.echoes < l.maxSkip/linkEchoResendShare && unanswered < l.maxSkip/linkEchoLimitShare
	case l.echoCredit:
		room = unanswered < l.maxSkip/linkEchoLimitShare
	default:
		room = unanswered < l.maxSkip/8*linkEchoProbeEighths
	}
	if !room || !l.sendInner(l.current, driverEcho, nonce, out) {
		return false
	}
	l.echoes++
	l.echoesTest++
	if !again {
		l.echoCredit = false
	}
	return true
}

// resendProbeHeard resends the echo of the running probe once more, past a
// quarter of MaxSkip, in the step in which a record of the peer's opened on
// the current channel. A probe whose resends the quarter refuses has its
// echoes counted in an outage, and the ones it sealed may all have been
// lost there: without this the peer, heard again, would never be asked for
// the answer, and the probe would fail on a channel that works. It is done
// once per probe (probeBeyond), and never at half of MaxSkip.
func (l *Link) resendProbeHeard(out *LinkOutput) {
	if !l.probing || l.probeBeyond || l.current == nil {
		return
	}
	if epoch, err := l.current.drv.Epoch(); err != nil || epoch != l.echoEpoch {
		// A new sending epoch counts no echo, so no resend is refused.
		return
	}
	if l.echoes < l.maxSkip/linkEchoResendShare || l.echoesCarried+l.echoes >= l.maxSkip/linkEchoLimitShare {
		return
	}
	if !l.sendInner(l.current, driverEcho, l.probeNonce[:], out) {
		return
	}
	l.echoes++
	l.echoesTest++
	l.probeBeyond = true
}

// echoesAnswered records that a ready carrying the nonce of the running
// test opened. The peer opened one echo of that test, and with it passed
// every echo sealed before the test. Which echo of the test it was the
// ready does not say, and the first is the only one that is sure: the ones
// the test sealed after it stay counted (echoesCarried).
func (l *Link) echoesAnswered() {
	l.echoesCarried = 0
	if l.echoesTest > 0 {
		l.echoesCarried = l.echoesTest - 1
	}
	l.echoes, l.echoesTest, l.echoCredit = 0, 0, false
}

// echoesForgotten starts the count of unanswered echoes over, for a channel
// just adopted and for a new sending epoch: no record sealed before is
// numbered in either.
func (l *Link) echoesForgotten() {
	l.echoes, l.echoesTest, l.echoesCarried, l.echoCredit = 0, 0, 0, false
}

func (l *Link) sendInner(c *linkChannel, kind byte, payload []byte, out *LinkOutput) bool {
	wire, err := c.drv.sealInner(kind, payload)
	if err != nil {
		return false
	}
	out.Send = append(out.Send, frameFor(c.tag, wire))
	return true
}

// seek records that this endpoint needs a channel, for one of three reasons:
// the Driver of its channel needs a rebuild, a probe failed, or the
// application asked. The first request is immediate, and the request step is
// what it was, less what time has taken off it (restStep). Nothing that
// happens brings the step back, an adoption no more than a probe that
// passes: a party on the path that makes a probe fail, lets some handshakes
// die and one succeed would otherwise get the whole run of short delays
// again for each probe. This way each seek gets it one request, and the
// next at the step that was reached. An application that asks (Rebuild,
// ResetBackoff) starts the step over itself. An endpoint that gave a
// channel up on a failed confirmation, or was told the peer had, does not
// come through here (seekAfter): its first request waits.
func (l *Link) seek(now time.Time) {
	if l.seeking {
		return
	}
	l.seeking, l.seekProbe = true, false
	l.seekSince = now
	l.restStep(now)
	l.needAt(now)
	l.heldUntil = time.Time{}
}

// needAt puts the next request for a handshake at t, which is a timer from
// then on while the Link seeks with no attempt (nextNeed).
func (l *Link) needAt(t time.Time) {
	l.nextNeed, l.needArmed = t, true
}

// restStep halves the request step, down to its start, once for every
// linkBackoffCap rekey timeouts that have passed since the last request was
// due. While an endpoint goes on asking, a request is always due within
// that time, so the step only comes down over a spell in which it had
// nothing to ask for.
func (l *Link) restStep(now time.Time) {
	if l.nextNeed.IsZero() {
		return
	}
	for idle := now.Sub(l.nextNeed); idle >= l.ceiling() && l.step > l.baseStep(); idle -= l.ceiling() {
		l.step = max(l.step/2, l.baseStep())
	}
}

// request makes one request for a handshake and charges it: it draws the
// delay to the next one from the request step, puts the next request that
// far ahead and doubles the step. A StartChannel that comes at or after the
// time of the next request with no request standing is such a request. One
// that Tick makes is drawn there and charged when it is answered, so that
// every attempt is charged once, asked for or not.
func (l *Link) request(now time.Time) {
	l.draw(now)
	l.charge()
}

// draw draws the delay to the next request from the request step and puts
// the next request that far ahead.
func (l *Link) draw(now time.Time) {
	l.curDelay = l.jitter(l.step)
	l.needAt(now.Add(l.curDelay))
}

// charge doubles the request step, up to its ceiling. Each request is
// charged once: by the attempt that answers it, or by the application
// saying that it cannot answer (CannotInitiate). Asking again for a request
// that stands uncharged charges nothing (Tick), so an application that is
// slow to answer finds the step where one that answers at once would.
func (l *Link) charge() {
	l.step = min(2*l.step, l.ceiling())
}

func (l *Link) remember(digest ake.InitialMessageDigest, now time.Time) {
	l.dead = append(l.dead, linkDigest{digest: digest, until: now.Add(l.timeout())})
	if len(l.dead) > maxLinkDigests {
		l.dead = append(l.dead[:0], l.dead[len(l.dead)-maxLinkDigests:]...)
	}
}

// dropAttempt destroys this endpoint's attempt. failed says it was destroyed
// unadopted: the endpoint then seeks, with or without a current channel, the
// delay to the next request runs from here, and, if the answer had opened,
// every candidate is destroyed too. Without that last step the lower-key
// endpoint could adopt a candidate whose initiator has meanwhile adopted this
// attempt's channel on a late echo. An attempt whose seek a completed rekey
// ended (keyed) is not followed by another seek.
func (l *Link) dropAttempt(now time.Time, failed bool) {
	a := l.attempt
	if a == nil {
		return
	}
	answered := a.gotAnswer
	a.destroy()
	l.attempt = nil
	if !failed {
		return
	}
	l.attemptDied = now
	// Only the lower-key endpoint does this. It is the one that ignored
	// echoes on its candidates while this attempt lived, so it is the one
	// whose candidates may belong to a peer that has since followed this
	// attempt. If both ends did it, two ends whose answered attempts die in
	// turn would keep destroying the candidate the other's next attempt had
	// just made.
	if answered && l.lower {
		l.dropCandidates(now, nil)
	}
	// An attempt whose seek a completed rekey ended seeks nothing more; the
	// rest is as for any attempt that failed.
	if !l.seeking && !a.unsought {
		l.seek(now)
	}
	if next := now.Add(l.curDelay); next.After(l.nextNeed) {
		l.needAt(next)
	}
}

// dropCandidate destroys one candidate, which the caller found unusable.
func (l *Link) dropCandidate(now time.Time, c *linkChannel) {
	i := slices.Index(l.candidates, c)
	if i < 0 {
		return
	}
	l.remember(c.digest, now)
	c.destroy()
	l.candidates = slices.Delete(l.candidates, i, i+1)
	l.candidatesGone(now)
}

func (l *Link) dropCandidates(now time.Time, except *linkChannel) {
	gone := false
	for _, c := range l.candidates {
		if c != except {
			l.remember(c.digest, now)
			c.destroy()
			gone = true
		}
	}
	l.candidates = nil
	if gone {
		l.candidatesGone(now)
	}
}

// candidatesGone follows candidates destroyed unadopted. Where none is left,
// the peer's new-channel handshake did not give a channel, and the peer may
// start another: the higher-key endpoint's identity check comes no earlier
// than one rekey timeout from now, whether it came while that handshake was
// under way and was held back, or is still to come. A later handshake of the
// peer's holds it back again.
func (l *Link) candidatesGone(now time.Time) {
	if len(l.candidates) != 0 || !l.peerShook {
		return
	}
	l.peerShook = false
	if l.current == nil {
		return
	}
	again := now.Add(l.timeout())
	switch {
	case l.identityHeld:
		l.identityHeld = false
		l.identityAt(again)
	case !l.lower && l.identityArmed && l.identityDue.Before(again):
		l.identityAt(again)
	}
}

// identityAt sets the identity check at due.
func (l *Link) identityAt(due time.Time) {
	l.identityDue, l.identityArmed = due, true
}

// identityOff leaves the Link without an identity check to make.
func (l *Link) identityOff() {
	l.identityDue, l.identityArmed = time.Time{}, false
}

// adopt makes c current: it destroys the previous current channel, the
// attempt and every candidate. c is a candidate, or the attempt's channel,
// which the caller has detached from the attempt.
//
// An adoption does not bring the request step back, whether it proves that
// the peer holds the channel, as an initiator's on a ready carrying its own
// nonce does, or is confirmed later (startConfirm): only time does
// (restStep). The delay drawn at the last request is left as it is too.
// The next attempt follows a request made after this adoption, which draws
// another, since the request that stood unanswered is over with the seek.
func (l *Link) adopt(now time.Time, c *linkChannel) {
	l.dropAttempt(now, false)
	l.dropCandidates(now, c)
	replaced := l.current != nil
	if replaced {
		if l.current.answered {
			l.remember(l.current.digest, now)
		}
		l.retire(now, l.current)
	}
	l.current = c
	l.echoEpoch = 0
	l.echoesForgotten()
	l.seeking, l.seekProbe, l.wanted = false, false, false
	l.confirming = false
	// A channel adopted after the hint answers it.
	l.hintPending = false
	// The probe a record of the peer's asked for was to test the channel
	// that record opened on. This is another channel, and whatever asks for
	// a probe of it first may be a frame nobody authenticated: the delay
	// that was set aside holds it back.
	l.restoreProbeDelay()
	l.attemptDied = time.Time{}
	l.probing = false
	l.tooFarSince = time.Time{}
	l.rekeyHS = nil
	// A new channel comes from a handshake that authenticated both identity
	// keys: its keys are new, and the identity check runs from here
	// (identityWait). The seek that ended with the adoption is over,
	// whatever began it; where the keys of this channel are too old already
	// at the latest time the Link was given, the key age limit begins one
	// of its own (keyed).
	l.ageSeek, l.peerShook, l.identityHeld = false, false, false
	l.keyed(now)
	l.identityOff()
	if l.identityInterval > 0 {
		l.identityAt(now.Add(identityWait(l.identityInterval, l.lower)))
	}
	if replaced {
		l.report(LinkReplaced)
	} else {
		l.report(LinkUp)
	}
}

// identityWait is how long after it adopted a channel a Link asks for a new
// one for the identity check, at an interval of every. The endpoint with the
// lower identity key, lower, asks after every; the other asks a quarter of
// an interval later, and at least a nanosecond later, where the channel has
// not been replaced by then, so that the check is made when only it can
// start a handshake. The wait stops at the longest duration.
func identityWait(every time.Duration, lower bool) time.Duration {
	if lower {
		return every
	}
	more := max(every/4, 1)
	if every > math.MaxInt64-more {
		return math.MaxInt64
	}
	return every + more
}

// retire gives up c, the channel in use that a new one replaces. With a
// Signer, the peer replaces it on its own side at its own moment, and it
// can go on sealing on c until then: the Link keeps c for receiving for one
// RekeyTimeout, in which a record that arrives on it is handled by its
// Driver as Driver.Receive documents, and then destroys it, each retired
// channel at its own time. That time is counted from the latest time after
// the zero time that the Link was given, or from the zero time if it was
// given none after it (latestSinceZero, which is the time of this call where
// that is the latest), and is compared with that same time (timeGiven),
// so that a call given an older time neither keeps a channel longer nor
// brings one back. Its Driver is put in receive-only mode at once: it
// opens, counts and delivers records, and follows the peer's sending
// epoch as its Channel does, but sends nothing, seals nothing and starts or
// answers no rekey; an in-band step of its that waits for its signer is
// discarded when it is finished. A retired channel of the responder may
// hold the next epoch of a rekey it committed to until it is destroyed, at
// its time or earlier, and never seals with it. Without a Signer, c is
// destroyed at once, and so is a channel whose Driver cannot be used, which
// is decided here, under the lock every call of that Driver is made under:
// it can open nothing. At most maxLinkCandidates are kept, and a further
// one destroys the one whose time comes first.
func (l *Link) retire(now time.Time, c *linkChannel) {
	if l.signing == nil || c.drv.usable() != nil {
		c.destroy()
		return
	}
	c.drv.retire()
	if since := l.latestSinceZero(); since.After(now) {
		now = since
	}
	l.retired = append(l.retired, linkRetired{ch: c, until: now.Add(l.timeout())})
	if len(l.retired) > maxLinkCandidates {
		first := 0
		for i, r := range l.retired {
			if r.until.Before(l.retired[first].until) {
				first = i
			}
		}
		l.retired[first].ch.destroy()
		l.retired = slices.Delete(l.retired, first, first+1)
	}
}

// keyed records that the keys of the current channel are new at now: the
// channel was adopted, or this endpoint completed a rekey of it. Seal works
// again where the key age limit stopped it, and the limit runs from now. A
// seek that the limit began, and for which nothing else has asked since,
// ends: the keys are new, and the channel works. An attempt in flight for
// that seek is left to end by itself: it may still be adopted, and where it
// fails the Link does not seek for it (dropAttempt).
//
// now can be older than the latest time a call has given the Link, where
// calls on several goroutines give their times out of order: the limit then
// counts from now, and where that is past already at the latest time, the
// keys are too old: Seal is refused, and the limit is applied anew, so that
// the Link seeks for it whatever became of an earlier seek. An adoption,
// which ends the seek it answers, is followed by a new one then.
func (l *Link) keyed(now time.Time) {
	l.keyedUntil, l.keyedArmed = time.Time{}, false
	if l.maxKeyAge > 0 {
		l.keyedUntil, l.keyedArmed = now.Add(l.maxKeyAge), true
		if l.clocked && !l.keyedUntil.After(l.latest) {
			l.keyAged = false
			l.checkAge(l.latest)
			return
		}
	}
	l.keyAged = false
	if l.ageSeek && l.seeking {
		l.seeking, l.seekProbe, l.wanted = false, false, false
		l.ageSeek = false
		if l.attempt != nil {
			l.attempt.unsought = true
		}
	}
}

// escalate makes the Link seek a new channel beside the current one, which
// it keeps, for a reason that a probe of the current channel cannot answer:
// the identity check, the key age limit, or rekeys that keep aborting. The
// request is made at the next Tick, which is due at once, unless the
// Link already seeks; a probe that passes does not end this seek, as for
// one the application asks for with Rebuild. byAge says the key age limit
// asks: a rekey that completes ends a seek that only the limit began
// (keyed).
func (l *Link) escalate(now time.Time, byAge bool) {
	l.ageSeek = byAge && (!l.seeking || l.ageSeek)
	l.seek(now)
	l.seekProbe = false
}

// checkAge applies the key age limit at now, which every call that is given
// the time does, so that Seal, which is given none, refuses from the latest
// time the Link was given on.
func (l *Link) checkAge(now time.Time) {
	if l.current != nil && !l.keyAged && l.keyedArmed && !now.Before(l.keyedUntil) {
		l.keyAged = true
		l.escalate(now, true)
	}
}

// startConfirm begins the confirmation of the channel just adopted: an echo
// with a fresh nonce, resent every resend interval. A responder confirms
// every adoption; an initiator confirms when it adopted on an application
// record or an echo and not on a ready carrying its own nonce.
//
// It is confirmed by a ready carrying that nonce. For a responder (dataOK)
// any application record that opens on the channel confirms too: only an
// initiator that adopted seals one. For an initiator data does not confirm:
// a responder that seals data without adopting is the case the confirmation
// is there for. Not confirmed within half a rekey timeout, the channel is
// destroyed and the endpoint seeks (Tick). No unauthenticated input starts,
// stops, delays or rate-limits it.
func (l *Link) startConfirm(now time.Time, dataOK bool, out *LinkOutput) {
	if l.current == nil {
		return
	}
	systemRandom(l.confirmNonce[:])
	l.sendEcho(l.confirmNonce[:], false, out)
	l.confirming, l.confirmGrace, l.confirmData = true, false, dataOK
	l.confirmUntil = now.Add(l.timeout() / 2)
	l.nextConfirm = now.Add(l.resend())
}

// confirmedNow records that the peer holds the current channel. The request
// step is left as it is, like the confirmation step: only time brings
// either back. The delay drawn at the last request is kept as well. The
// application can have asked for a rebuild during the confirmation, and the
// attempt that answers the request made since, pending or still to be
// started, is followed by that wait if it is destroyed unadopted.
//
// The confirmation step is left as it is. A confirmation that succeeds at
// one end says nothing about the other end's: a party on the path can let
// the initiator's pass and the responder's fail, every time, and if success
// brought the step back each of those channels would cost it nothing.
func (l *Link) confirmedNow() {
	l.confirming = false
}

// givenUp accounts for a channel given up on a failed confirmation, here or
// at the peer, and returns the delay before this endpoint asks for a
// handshake. The delay is the confirmation step, which then doubles. The
// request ladder is no use here: a seek's first request does not wait for
// it (seek), so a party that makes confirmations fail at whichever end is
// confirming would get one handshake per failure at once; and waiting out a
// ladder left at its ceiling by an earlier outage would make an honest pair
// wait minutes for one lost exchange.
//
// Only time brings the step back: it is halved once for every
// linkBackoffCap rekey timeouts since the channel given up before this one,
// down to one resend interval. Nothing a party on the path can arrange in
// less time than that brings it back, and a failure long after the last is
// not part of a run of failures.
func (l *Link) givenUp(now time.Time) time.Duration {
	if !l.lastGivenUp.IsZero() {
		for since := now.Sub(l.lastGivenUp); since >= l.ceiling() && l.confStep > l.resend(); since -= l.ceiling() {
			l.confStep = max(l.confStep/2, l.resend())
		}
	}
	l.lastGivenUp = now
	delay := l.jitter(l.confStep)
	l.confStep = min(2*l.confStep, l.ceiling())
	return delay
}

// seekAfter makes the endpoint seek and ask for a handshake after delay,
// whatever the request ladder holds. delay is the one a channel given up
// imposes (givenUp), which no hint cuts short and no request that stood
// when the channel was given up: a start before its end is refused.
func (l *Link) seekAfter(now time.Time, delay time.Duration) {
	if !l.seeking {
		l.seekSince = now
	}
	l.seeking, l.seekProbe = true, false
	l.restStep(now)
	l.needAt(now.Add(delay))
	l.heldUntil = l.nextNeed
	// A request that stood unanswered is over: the delay holds for every
	// start, and the Link asks again when it has ended (Tick).
	l.wanted = false
}

// dropCurrent destroys the current channel.
func (l *Link) dropCurrent(now time.Time) {
	if l.current.answered {
		l.remember(l.current.digest, now)
	}
	l.current.destroy()
	l.current = nil
	// A delay on probes that a record of the peer's had set aside for one
	// probe of this channel is put back when the next channel is adopted
	// (adopt): nothing reads the limit on probes while there is no channel.
	l.probing, l.confirming, l.seekProbe = false, false, false
	l.tooFarSince = time.Time{}
	l.rekeyHS = nil
	l.identityOff()
	l.keyedUntil, l.keyedArmed, l.keyAged, l.ageSeek = time.Time{}, false, false, false
}

// restoreProbeDelay puts back the delay of failed probes that a record of
// the peer's set aside (receiveCurrent). It was set aside for one probe of
// the channel that record opened on, and it comes back when that probe
// starts, and when another channel is adopted before it does, whether that
// replaced this one or this one was destroyed first: the first probe of the
// next channel waits for all of it. A
// party on the path that fails a probe, lets one record through and then
// lets a handshake succeed would otherwise have a probe to fail on each new
// channel one rekey timeout after the last, and a handshake for each.
func (l *Link) restoreProbeDelay() {
	if l.probeDeferred.After(l.probeAllowed) {
		l.probeAllowed = l.probeDeferred
	}
	l.probeDeferred = time.Time{}
}

// probeStepAt returns the probe step as a probe that fails at now finds it:
// halved once for every linkBackoffCap rekey timeouts since the probe that
// failed before, down to its start.
func (l *Link) probeStepAt(now time.Time) time.Duration {
	step := l.probeStep
	if l.probeFailed.IsZero() {
		return step
	}
	for since := now.Sub(l.probeFailed); since >= l.ceiling() && step > l.baseProbeStep(); since -= l.ceiling() {
		step = max(step/2, l.baseProbeStep())
	}
	return step
}

// failedProbe accounts for a probe that failed and returns the delay it puts
// on the next one. The delay is the probe step, which then doubles.
//
// Only time brings the step back, as it does the confirmation step
// (givenUp): it is halved once for every linkBackoffCap rekey timeouts
// since the probe that failed before this one. A probe that passes takes
// nothing off it, and neither does a hint or an adoption. A frame with an
// unknown tag starts a probe, and a party on the path chooses which probes
// pass: if a pass brought the step down, the probes it lets pass would pay
// for the ones it makes fail, and for the handshake each of those ends in.
func (l *Link) failedProbe(now time.Time) time.Duration {
	delay := l.probeStepAt(now)
	l.probeFailed = now
	l.probeStep = min(2*delay, l.ceiling())
	return delay
}

// failConfirm ends a confirmation nobody answered: the channel is one the
// peer does not hold (its initiator gave the attempt up, or was an earlier
// life), or one the path to this endpoint failed on. The endpoint says so on
// the channel when the channel can still seal a record, and destroys the
// channel and seeks either way.
//
// The last record sealed on the channel is an abandoned record. A peer that
// still holds the channel and receives it stops sealing into it. It is one
// record, sent once, and none when the Driver cannot seal it: when it is
// lost or not sent, the peer learns from this endpoint's next handshake
// instead.
func (l *Link) failConfirm(now time.Time, out *LinkOutput) {
	l.sendInner(l.current, driverAbandoned, nil, out)
	l.dropCurrent(now)
	l.seekAfter(now, l.givenUp(now))
	l.report(LinkDown)
}

// abandoned handles the peer's abandoned record on the current channel: the
// peer has destroyed the channel. Only the peer can seal the record, so no
// forged one gets here, and a record opens once, so no second copy does. A
// genuine record that the path held back gets here when it first arrives.
func (l *Link) abandoned(now time.Time) {
	l.dropCurrent(now)
	l.seekAfter(now, l.givenUp(now))
	l.report(LinkDown)
}

// StartChannel begins a channel attempt, in answer to NeedHandshake. session
// is the initiator's Session of a fresh handshake whose first record
// SealPurpose or SealLinkPurpose made for PurposeNewChannel, and handshake
// is whatever the application sends on the handshake path for it, usually
// the encoded InitialMessage with that record; the Link returns the same
// bytes in
// SendHandshake now and again every ResendInterval until the peer has
// answered. The attempt ends within one RekeyTimeout: in LinkUp or
// LinkReplaced; in LinkOptionsMismatch, when the peer refused it for its
// options; or silently, after which the Link asks again.
//
// Starting an attempt destroys nothing: the current channel and the peer's
// candidates stay.
//
// An attempt answers a request. The Link makes one, with NeedHandshake,
// when it begins to seek and then after delays that double, and each
// request admits one attempt, however long the application takes to start
// it while the Link goes on seeking and gives no channel up: a channel
// given up ends the request that stood, and the Link asks again when the
// delay of that has passed. The attempt doubles the request step, once:
// a request that stood was repeated meanwhile at the interval it drew,
// and the repeats neither doubled the step nor admitted a second attempt,
// so the next request is drawn from the step that an answer given at once
// would have left. A request that CannotInitiate answered has doubled the
// step by that, and an attempt that follows on it doubles nothing more.
// With no request standing, StartChannel is accepted only once the time of
// the next request has come (LinkStatus.StartAfter), and it is then that
// request: the Link draws the delay to the next one and doubles its
// request step. That holds for a Link that was not ticked yet, and for a
// start right after Rebuild on a Link that did not seek, after
// ResetBackoff, and after a hint or a record refused as too far ahead that
// the Link let bring the request forward (ReceiveHint, Receive). Before
// that time it is refused with ErrStartEarly, so an application that
// starts handshakes whenever LinkStatus.Seeking is true gets no more
// attempts than one that waits to be asked: the delays bound the one-time
// prekeys of the peer that a pair which cannot settle uses up.
//
// A handshake takes time to prepare, and what the Link wants can change
// meanwhile. Prepare one handshake per Link at a time: a NeedHandshake
// begins a preparation only when none runs, and the application keeps the
// LinkOutput.Request of the one that began it. A NeedHandshake that arrives
// during the preparation begins none, whatever its Request, the same as the
// kept one or a new one, as after CannotInitiate: the preparation answers
// whichever request stands when it ends. Read Status just before reserving
// the peer's one-time prekey: where Seeking is false, Attempt is true or
// StartAfter is after the present time, this call would be refused, and a
// prekey reserved for it would be spent for nothing. The preparation ends
// there, with no call, as it ends with this call whether it is accepted
// or refused: an application that marks a preparation as running clears the
// mark when the preparation ends, however it ends, and one that kept it
// until a call of StartChannel or CannotInitiate would begin no
// preparation for any later NeedHandshake.
//
// It returns ErrAttemptPending while an attempt is in flight, ErrNotSeeking
// when the Link does not want a channel and ErrStartEarly when it does and
// the time of the next attempt has not come, all three matching
// ErrLinkState; an error wrapping ake.ErrUsage for a nil session or a
// responder's; ErrSessionBinding for a Session that is not between this
// Link's two identity keys; ErrTagInUse, which matches ErrLinkState, for a
// Session whose channel tag is in use; ake.ErrSessionClosed for a closed
// one; and ErrClosed after Zero. The Link takes the Session, and closes it,
// only on success: on every error it is untouched and the caller zeroes it.
func (l *Link) StartChannel(now time.Time, session *ake.Session, handshake []byte) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.expire(now)
	switch {
	case l.attempt != nil:
		return LinkOutput{}, ErrAttemptPending
	case !l.seeking:
		return LinkOutput{}, ErrNotSeeking
	case !l.wanted && now.Before(l.nextNeed):
		// No request stands, and the time of the next one has not come.
		return LinkOutput{}, ErrStartEarly
	}
	if err := l.bound(session); err != nil {
		return LinkOutput{}, err
	}
	tag, err := l.sessionTag(session, ake.RoleInitiator)
	if err != nil {
		return LinkOutput{}, err
	}
	// One consuming call through the seam returns everything the attempt
	// needs and closes the Session: its secret is not kept for the up to
	// RekeyTimeout the answer may take. On error the Session is untouched.
	// The seam writes the material into m, which is cleared on return, and
	// the attempt's copies are made from there.
	var m linkseam.Material
	defer m.Zero()
	if err := linkseam.Consume(session, &m); err != nil {
		return LinkOutput{}, err
	}
	// The attempt answers the request that stands, and charges it unless
	// CannotInitiate has. Where none stands, the time of the next one has
	// come and this start is that request, drawn and charged here.
	switch {
	case !l.wanted:
		l.request(now)
	case !l.charged:
		l.charge()
	}
	l.wanted, l.charged = false, false
	base := new(linkBase)
	setLinkBase(base, &m)
	refusalKey := new([32]byte)
	*refusalKey = m.Refusal
	l.attempt = &linkAttempt{
		tag:        tag,
		base:       base,
		refusalKey: refusalKey,
		handshake:  append([]byte(nil), handshake...),
		started:    now,
		deadline:   now.Add(l.timeout()),
		nextResend: now.Add(l.resend()),
	}
	return l.reported(LinkOutput{SendHandshake: [][]byte{append([]byte(nil), handshake...)}}), nil
}

// tableFull reports whether a new candidate would be refused: the table is
// full and its oldest candidate is not yet old enough to evict.
func (l *Link) tableFull(now time.Time) bool {
	return len(l.candidates) >= maxLinkCandidates &&
		now.Before(l.candidates[0].created.Add(l.timeout()/linkEvictDivisor))
}

// admissionsFull reports whether the Link has taken as many handshakes as it
// admits within a quarter of a rekey timeout. Only handshakes that
// ake.Accept took and that are between this Link's two identity keys are
// counted, each once, so only the peer can fill it. The caller has run
// expire, which keeps in admitted only those taken less than a quarter of a
// rekey timeout ago: one taken exactly that long ago does not count.
func (l *Link) admissionsFull() bool {
	return len(l.admitted) >= maxLinkAdmissions
}

// OfferHandshake is called for every handshake from the peer, before
// ake.Accept, with its digest (InitialMessage.Digest gives it) and the
// first record that came with it. Act on the output, then call
// ake.Accept and pass the result to AcceptHandshake only when the error is
// nil and the output's Known is false.
//
// Known means the Link took this handshake before, so its one-time prekey
// is spent and ake.Accept would refuse it. The output holds the answer
// again if the initiator may still be waiting for it. If the first record
// of the earlier copy did not open, the Link still holds that handshake and
// tries this copy's record: when it opens, the output is what
// AcceptHandshake would have returned, with Known set, and Dropped holds
// what AcceptHandshake would have returned as its error; when it does not
// open, Dropped says why. While the candidate table is full the record is
// not tried, since trying uses the held handshake up: Dropped is
// ErrNotAdmitted and a later copy is taken once there is room.
//
// ErrNotAdmitted, which matches ErrLinkState, means the Link refuses the
// handshake for now: do not accept it, so that its one-time prekey stays
// unspent and a later copy can be taken.
//
// The digest is not authenticated, so nothing here changes what the Link
// holds unless a record opens, and the answer is retransmitted at most once
// per ResendInterval. The purpose of a handshake is inside it, so both
// limits apply to every offer: a handshake of any purpose is refused while
// the candidate table is full, and while eight handshakes have been taken
// within a quarter of a rekey timeout, whatever they were for and whatever
// became of them. The second limit is what bounds the one-time prekeys a
// peer that holds the keys can have this endpoint spend.
//
// An error therefore always means that this call did not take the
// handshake, or that the Link cannot be used: it returns ErrClosed after
// Zero and an error wrapping ake.ErrUsage on a nil Link. A handshake the
// Link took so long ago that it has forgotten it is offered like a new one,
// and ake.Accept then refuses its spent one-time prekey.
func (l *Link) OfferHandshake(now time.Time, digest ake.InitialMessageDigest, nonce, ciphertext []byte) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.expire(now)
	out := LinkOutput{Known: true}
	for _, c := range l.candidates {
		if c.digest != digest {
			continue
		}
		if !now.Before(c.answerAt.Add(l.resend())) {
			c.answerAt = now
			out.Send = append(out.Send, append([]byte(nil), c.answer...))
		}
		return l.reported(out), nil
	}
	if l.current != nil && l.current.answered && l.current.digest == digest {
		return l.reported(out), nil
	}
	for _, d := range l.dead {
		if d.digest == digest {
			return l.reported(out), nil
		}
	}
	for i, h := range l.held {
		if h.digest != digest {
			continue
		}
		// What the handshake is for is inside the record, and opening it
		// uses the held state up. While the table has no room for a
		// candidate the record is left unopened, so that a later copy can
		// still be taken.
		if l.tableFull(now) {
			out.Dropped = ErrNotAdmitted
			return l.reported(out), nil
		}
		session, purpose, tag, options, err := openLinkPurpose(h.pending, nonce, ciphertext)
		if err != nil && !errors.Is(err, ErrMalformed) {
			// Kept for the rest of its time, neither dropped nor extended,
			// so that a copy with a damaged record gains nothing.
			out.Dropped = err
			return l.reported(out), nil
		}
		l.held = append(l.held[:i], l.held[i+1:]...)
		if err != nil {
			l.remember(digest, now)
			out.Dropped = err
			return l.reported(out), nil
		}
		routed, err := l.route(now, session, digest, purpose, tag, options)
		if err != nil {
			out.Dropped = err
			return l.reported(out), nil
		}
		routed.Known = true
		return routed, nil
	}
	if l.tableFull(now) || l.admissionsFull() {
		return LinkOutput{}, ErrNotAdmitted
	}
	return l.reported(LinkOutput{}), nil
}

// AcceptHandshake takes the PendingSession that ake.Accept returned for a
// handshake OfferHandshake admitted, with the handshake's digest and its
// first record, the purpose record. It opens that record, which confirms the
// initiator, and routes the handshake. A rekey handshake goes to the current
// channel if its tag names it. A new-channel handshake becomes a channel
// candidate, and the output holds the answer to send on the record path.
// Admitting a handshake destroys no channel in use; a full table gives up
// its oldest candidate once that one is older than a quarter of
// RekeyTimeout.
//
// consumed reports whether the Link took pending over. It is false only
// when the call ends before anything is touched: the handshake is not
// between this Link's two identity keys (ErrSessionBinding), pending was
// closed or used before (ake.ErrSessionClosed), pending is nil
// (ake.ErrUsage), or the Link cannot be used. The caller then still owns
// pending and zeroes it when it is done with it. In every other case the
// Link owns it, error or not, and the caller must not use or zero it
// again: the Link may still be holding it.
// ErrSessionBinding comes with either result, so read consumed and not the
// error: a rekey handshake between the right two identity keys whose
// binding is not that of the channel it names is refused with it by the
// channel's Driver, after the Link took pending over, and consumed is true.
// The handshake then counts toward the limit OfferHandshake applies, unless
// that limit was already reached and is why it is refused. Its one-time
// prekey was spent by ake.Accept before this call, so an error from this
// call never means "accept it again".
//
// A handshake whose purpose record does not open is not lost. The Link
// holds its pending session for one RekeyTimeout, neither longer nor
// shorter, and OfferHandshake tries the record of each later copy on it, so
// that one damaged copy does not cost the attempt. It holds eight of them
// at most and gives up the oldest for a ninth. The error is then one
// matching ake.ErrAuthentication for a first record that is not the size of
// a purpose record, which the Link refuses itself, and otherwise that of
// PendingSession.Open.
//
// A handshake whose options digest differs from this Link's makes no
// candidate: the output's Dropped is ErrOptionsMismatch, its Events hold
// LinkOptionsMismatch, and for a new-channel handshake its Send holds one
// refusal frame for the peer.
//
// It returns ErrSessionBinding in two cases: with consumed false for a
// handshake that is not between this Link's two identity keys, and with
// consumed true for a rekey handshake that names the current channel and
// was made with another AppInfo, other party identifiers or another
// context than that channel's, as Driver.AddHandshake refuses it: the
// Session is destroyed and the channel is untouched. It returns an error
// matching
// ake.ErrAuthentication for a first record of another size than a purpose
// record's, and otherwise what PendingSession.Open returns for a purpose
// record that does not open; ErrMalformed for one that opened and is not a
// purpose record, and for a rekey handshake that names the current channel
// when this endpoint started that channel: only the endpoint that started a
// channel starts its rekeys, so the peer sent a handshake it had no call to
// send, consumed is true, the Session is destroyed, and the channel is
// untouched; ErrNoChannel for a rekey handshake whose tag does not
// name the current channel; ErrAttemptPending for a rekey handshake while a
// channel attempt of this endpoint is in flight; ErrNotAdmitted for a
// handshake that OfferHandshake would have refused; ErrTagInUse, which
// matches ErrLinkState, for one whose channel tag is in use; what
// Driver.AddHandshake returns; an error wrapping ake.ErrUsage for a nil
// pending; and ErrClosed after Zero. The output is empty on error.
func (l *Link) AcceptHandshake(now time.Time, pending *ake.PendingSession, digest ake.InitialMessageDigest, nonce, ciphertext []byte) (out LinkOutput, consumed bool, err error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, false, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, false, err
	}
	// What is due at the time given, whatever becomes of the call.
	l.timeGiven(now)
	// Checked before anything else, so that a handshake with another pair of
	// identities leaves the pending session as it was. ake.Accept verified
	// the initiator's signature, so from here on the handshake is one the
	// peer made, and each is counted once.
	if err := l.bound(pending); err != nil {
		return LinkOutput{}, false, err
	}
	l.expire(now)
	// The limit OfferHandshake applies, enforced here as well for a caller
	// that did not ask first or that offered several handshakes before it
	// accepted one.
	if l.admissionsFull() {
		pending.Zero()
		l.remember(digest, now)
		return LinkOutput{}, true, ErrNotAdmitted
	}
	l.admitted = append(l.admitted, now)
	session, purpose, tag, options, err := openLinkPurpose(pending, nonce, ciphertext)
	switch {
	case errors.Is(err, ErrMalformed):
		l.remember(digest, now)
		return LinkOutput{}, true, err
	case err != nil:
		if len(l.held) >= maxLinkCandidates {
			l.held[0].pending.Zero()
			l.remember(l.held[0].digest, now)
			l.held = append(l.held[:0], l.held[1:]...)
		}
		l.held = append(l.held, linkHeld{digest: digest, pending: pending, until: now.Add(l.timeout())})
		return LinkOutput{}, true, err
	}
	out, err = l.route(now, session, digest, purpose, tag, options)
	return out, true, err
}

// route acts on a handshake whose purpose record has opened. It owns the
// Session, closes it on every path, and remembers the handshake unless it
// became a candidate, which is found by its digest for as long as it lives.
func (l *Link) route(now time.Time, session *ake.Session, digest ake.InitialMessageDigest, purpose HandshakePurpose, tag ChannelTag, options LinkOptionsDigest) (LinkOutput, error) {
	var out LinkOutput
	fail := func(err error) (LinkOutput, error) {
		session.Zero()
		l.remember(digest, now)
		return LinkOutput{}, err
	}
	if options != l.optDigest {
		// The refusal is authenticated under the session, so only the
		// responder of this very handshake can have made it, and it is made
		// once: a retransmission of the handshake is known by digest.
		if purpose == PurposeNewChannel {
			if peerTag, tagErr := l.sessionTag(session, ake.RoleResponder); tagErr == nil {
				var refused linkseam.Material
				if err := linkseam.Consume(session, &refused); err == nil {
					out.Send = append(out.Send, refusalFrame(peerTag, &refused))
				}
			}
		}
		session.Zero()
		l.remember(digest, now)
		out.Dropped = ErrOptionsMismatch
		l.report(LinkOptionsMismatch)
		// The handshake is the peer's, made by a process whose options are
		// not those the current channel was made under: that process may not
		// hold the channel. It is tested as a hint has it tested, under the
		// same limit, so a channel to the peer's earlier process is found
		// out, and handshakes sent in a flood start no more probes than as
		// many hints. Unlike a hint it brings no request forward: the
		// process that sent it has options this endpoint refuses, and a
		// handshake toward it would be refused in turn.
		if l.current != nil && l.attempt == nil {
			l.probeOnHint(now, &out)
		}
		return l.reported(out), nil
	}
	if purpose == PurposeRekey {
		switch {
		case l.current == nil || l.current.tag != tag:
			return fail(ErrNoChannel)
		case l.current.initiator:
			// Only the endpoint that started a channel starts its rekeys.
			// This endpoint started it, so the peer sent a handshake that
			// has no place on it.
			return fail(fmt.Errorf("%w: a rekey handshake from the responder of the channel it names", ErrMalformed))
		case l.attempt != nil:
			return fail(ErrAttemptPending)
		}
		d, err := l.current.drv.AddHandshake(now, session)
		if err != nil {
			return fail(err)
		}
		l.remember(digest, now)
		l.absorb(now, l.current, d, &out)
		return l.reported(out), nil
	}
	if l.tableFull(now) {
		return fail(ErrNotAdmitted)
	}
	candTag, err := l.sessionTag(session, ake.RoleResponder)
	if err != nil {
		return fail(err)
	}
	// The channel's keys depend on a salt this responder life draws. A life
	// restored from a rolled-back prekey store draws another, equal to the
	// first only with probability 2^-128. So nothing recorded opens on it
	// and nothing is sealed twice under one key, except with negligible
	// probability: that of equal salts, of different salts deriving the
	// same keys, and of an attacker's advantage against the primitives
	// (SPEC.md section 17). The salt comes from the system generator, never
	// from the caller's reader, so it repeats between two lives only with
	// probability 2^-128. It need be neither secret nor unpredictable.
	var salt [linkSaltSize]byte
	systemRandom(salt[:])
	var m linkseam.Material
	if err := linkseam.Consume(session, &m); err != nil {
		return fail(err)
	}
	var base linkBase
	setLinkBase(&base, &m)
	m.Zero()
	drv, err := l.saltedDriver(&base, salt[:])
	base.zero()
	if err != nil {
		return fail(err)
	}
	c := &linkChannel{drv: drv, tag: candTag}
	wire, err := drv.sealInner(driverAnswer, nil)
	if err != nil {
		c.destroy()
		l.remember(digest, now)
		return LinkOutput{}, err
	}
	// The answer is the one record sealed on a candidate. It is kept and
	// retransmitted as the same bytes.
	frame := make([]byte, 0, ChannelTagSize+1+linkSaltSize+len(wire)-1)
	frame = append(frame, c.tag[:]...)
	frame = append(frame, frameAnswer)
	frame = append(frame, salt[:]...)
	frame = append(frame, wire[1:]...)
	c.answer = frame
	c.answered, c.digest = true, digest
	c.answerAt, c.created = now, now
	c.expires = now.Add(l.timeout())
	// Nothing can fail from here on, so this is where a full table gives up
	// its oldest candidate: a handshake that was refused above cost it
	// nothing.
	if len(l.candidates) >= maxLinkCandidates {
		oldest := l.candidates[0]
		l.remember(oldest.digest, now)
		oldest.destroy()
		l.candidates = append(l.candidates[:0], l.candidates[1:]...)
	}
	l.candidates = append(l.candidates, c)
	l.peerShook = true
	out.Send = append(out.Send, append([]byte(nil), frame...))
	return l.reported(out), nil
}

// CannotInitiate answers a NeedHandshake the application cannot meet, for
// whatever reason: the peer publishes no prekeys, its bundle is too old, the
// directory cannot be reached. The output then has SendHint, unless the Link
// stopped wanting a channel in the meantime. The call doubles the request
// step for the request it answers, once however often it is repeated for
// that request: the next request, and with it the next hint, comes after
// the delay that request drew and is drawn from the doubled step. The
// request still admits one attempt, should the application find that it
// can start one after all, and that attempt doubles nothing more. The Link
// keeps asking on its backoff, so the application tries again each time.
//
// The hint is sent for this call and for nothing else: while a request
// stands and the application has neither started a handshake nor called
// CannotInitiate, the Link has nothing sent, and a peer that holds an
// earlier channel and does not probe it learns nothing of an endpoint that
// restarted. An application that will take long to prepare a handshake
// therefore calls CannotInitiate first and starts the handshake when it
// has one. That hint is one message that nothing authenticates, and it can
// be lost; such an application may call CannotInitiate again at every
// NeedHandshake that comes while it prepares, which sends a hint each time
// and doubles the request step each time, and it still starts the one
// handshake. Called with no request standing, CannotInitiate doubles nothing
// and the output has SendHint all the same, while the Link seeks and has
// no attempt in flight.
//
// It returns ErrClosed after Zero.
func (l *Link) CannotInitiate(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.expire(now)
	if l.wanted && !l.charged {
		l.charge()
		l.charged = true
	}
	return l.reported(LinkOutput{SendHint: l.seeking && l.attempt == nil}), nil
}

// startProbe sends an echo with a fresh nonce on the current channel.
func (l *Link) startProbe(now time.Time, out *LinkOutput) {
	if l.current == nil || l.probing || l.confirming || l.attempt != nil || now.Before(l.probeAllowed) {
		return
	}
	systemRandom(l.probeNonce[:])
	if !l.sendEcho(l.probeNonce[:], false, out) {
		return
	}
	l.probing, l.probeGrace, l.probeBeyond = true, false, false
	// Whatever started this probe, it is the one a remembered request asked
	// for.
	l.hintPending = false
	// A probe is decided like an attempt. Its echo is resent every resend
	// interval and it fails only when no matching ready has opened within
	// half a rekey timeout. Unauthenticated input can start a probe (a
	// hint, an unknown tag, a too-far-ahead header), so at most one is
	// started per rekey timeout, whatever started it.
	l.probeUntil = now.Add(l.timeout() / 2)
	l.nextProbe = now.Add(l.resend())
	l.probeAllowed = now.Add(l.timeout())
	l.restoreProbeDelay()
	l.probeStart = now
}

// Probe asks whether the peer still holds the current channel. A Link does
// not notice a peer that has gone silent: Seal keeps succeeding and nothing
// reports it. Probe starts the test the Link also runs for itself, a sealed
// echo with a fresh nonce that the peer answers on the same channel. The
// output's Send holds the echo, and the Link sends it again every
// ResendInterval.
//
// The answer comes through the Link's other calls. A probe that the peer
// answers ends silently: LinkStatus.Probing is false again, and the Receive
// that took the answer has Opened set. A probe that goes unanswered for half
// a RekeyTimeout raises LinkStalled from Tick, and the Link seeks a new
// channel beside the one in use. The Tick that begins that seek asks for a
// handshake, except within eight rekey timeouts of a frame that Receive,
// or a hint that ReceiveHint, let bring a request forward beside a channel:
// then the request comes when those are over, or earlier or later where
// another rule of SPEC.md section 13 sets it (rule 2), as when the peer's
// abandoned record gives the channel up meanwhile.
//
// Probes of every origin share one limit, at most one per RekeyTimeout, and
// one delay that grows with each probe that fails. The limit exists because
// a probe can end in a new handshake, and a party on the path that drops the
// answers must not be able to draw one handshake per probe at a rate the
// application chooses. A call the limit refuses returns an error matching
// ErrLinkState and starts nothing. The refusal says nothing about the peer:
// a probe ran within the last RekeyTimeout, or probes that failed earlier
// hold the next one back, for up to eight rekey timeouts and across a
// change of channel. LinkStatus.ProbeAfter says when the limit ends. Do not
// call Probe because a hint arrived; ReceiveHint is for that, and remembers
// a hint the limit holds back.
//
// The delay a failed probe puts on the next one doubles with each probe
// that fails, from two resend intervals up to eight rekey timeouts. Only
// time shortens it: by half for every eight rekey timeouts since the probe
// that failed before, counted when a probe next fails. A probe that passes
// takes nothing off it, and neither do a hint, an adoption, Rebuild or
// ResetBackoff. A delay in force is not shortened either: it ends at the
// time ProbeAfter reports.
//
// A Link that seeks because a probe failed keeps its channel, and may be
// probed again. A probe that then passes ends the seek: the channel works
// after all, and LinkStatus.Seeking is false again. The Link asks for such
// a probe itself when a record of the peer's opens on the channel, and
// that one probe waits only for the limit of one per RekeyTimeout, not for
// the delay that failed probes left; the delay holds the probes after it
// for which no further record of the peer's asks.
// It comes back when that probe starts, and also when the Link adopts
// another channel or loses this one before the probe has started: the first
// probe of another channel waits for the whole delay.
//
// While a probe or the confirmation of a newly adopted channel is running,
// Probe starts nothing and returns a nil error: that test answers the same
// question. It returns ErrNoChannel when there is no channel;
// ErrAttemptPending while a channel attempt of this endpoint is in flight;
// ErrProbeLimited when the limit refuses the call, and only then is
// ProbeAfter the time to ask again; ErrProbeSpent when the echo cannot be
// sealed, because the peer left too many unanswered on this channel or the
// channel is exhausted; ErrClosed after Zero; and an error wrapping
// ake.ErrUsage on a nil Link. ErrAttemptPending, ErrProbeLimited and
// ErrProbeSpent match ErrLinkState: test for them before it. A probe does
// not stand in the way of a rekey. When the limit ends, a probe that a hint
// asked for and the limit held back starts first, and takes the turn: the
// application's call is then answered by that probe, or refused again.
//
// An echo is a record, and the peer accepts a record only so far past the
// next one it expects (MaxSkip). A Link therefore limits the echoes the
// peer has not answered: up to a quarter of MaxSkip it resends every
// ResendInterval, and a running probe once more past that when a record of
// the peer's opens; up to three eighths it seals one echo for each probe,
// and past that it seals one only for a probe that follows a record of the
// peer's, and never more than half of MaxSkip in all, until the peer
// answers one or a rekey completes. An answer shows that one echo of its
// probe opened and not which, so the echoes that probe sealed after its
// first stay counted as unanswered until a later answer; they count toward
// the three eighths and the half, and take no resend from the next probe.
// The rest is left to the application's records and to the answers the
// peer's own echoes draw.
func (l *Link) Probe(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.expire(now)
	switch {
	case l.current == nil:
		return LinkOutput{}, ErrNoChannel
	case l.attempt != nil:
		return LinkOutput{}, ErrAttemptPending
	case l.probing || l.confirming:
		return l.reported(LinkOutput{}), nil
	case now.Before(l.probeAllowed):
		return LinkOutput{}, ErrProbeLimited
	}
	var out LinkOutput
	l.startProbe(now, &out)
	if !l.probing {
		return LinkOutput{}, ErrProbeSpent
	}
	return l.reported(out), nil
}

// ReceiveHint tells the Link that a hint arrived that claims to come from the
// peer. A hint is not authenticated, so it destroys nothing. With a current
// channel, the Link tests that channel with a sealed probe, at most one per
// RekeyTimeout, and seeks a new one only if the probe goes unanswered for
// half a RekeyTimeout. Without one it is already seeking, and a hint brings
// its next request for a handshake forward, at most once per eight rekey
// timeouts: to the next Tick, where the Link was waiting after an attempt
// that ended unadopted or after a refusal, and no earlier than the end of
// the delay that a channel given up put on the request, on a failed
// confirmation or on the peer's word. That delay is what each channel given
// up costs a party on the path, which can forge a hint. The request brought
// forward is one such a party gains all the same: a hint forged at the
// moment an attempt has ended unadopted is worth one handshake per eight
// rekey timeouts, on top of what dropping frames draws (SPEC.md section 13,
// "Limits"). The request doubles
// the request step like any other when it is answered, a hint that finds a
// request standing unanswered has the Link repeat that request and admits
// no attempt beyond its one, and a hint never brings that step back,
// nor the delay that failed probes put on the next probe. While a channel
// attempt is in flight a hint is ignored.
//
// A Link that holds a channel and already seeks beside it, because a probe
// of it failed or the application called Rebuild, is in the state of one
// without a channel as far as reaching the peer goes: the channel may be one
// the peer's current process does not hold, as after the peer restarted
// with other options, and a peer that cannot start a handshake has only its
// hint to end the wait. Where that seek began eight rekey timeouts ago or
// more, a hint there brings the next request forward as well as asking for
// a probe, as a record refused as too far ahead does (Receive), and the
// seek that the next failed probe begins makes its first request eight
// rekey timeouts after the hint, or earlier or later where another rule of
// SPEC.md section 13 sets it (rule 2), as when the peer's abandoned record
// gives the channel up meanwhile. A hint to a Link that holds a channel
// and does not seek, or seeks beside it for less than eight rekey timeouts,
// only asks for a probe. One allowance of a request brought forward per
// eight rekey timeouts covers every hint and every such record. It returns
// ErrClosed after Zero.
func (l *Link) ReceiveHint(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	var out LinkOutput
	l.expire(now)
	// While an attempt is in flight a hint is ignored altogether.
	if l.attempt != nil {
		return l.reported(out), nil
	}
	// A hint leaves the probe step as it is. It is not authenticated, and
	// time already takes off the step all that anything may (failedProbe):
	// a hint that took off more would let whoever forges one undo a
	// doubling.
	if l.current != nil {
		l.probeOnHint(now, &out)
		// Seeking beside the channel already, the endpoint may hold one
		// the peer's process does not: the probe answers whether it does,
		// and the hint brings the request forward under the conditions a
		// record refused as too far ahead has there.
		l.forwardBeside(now)
		return l.reported(out), nil
	}
	// No channel: the endpoint is already seeking. The hint says the peer is
	// there, so ask once at the next Tick, at most once per eight rekey
	// timeouts. The step is kept: resetting the backoff would restart the
	// whole ladder, about eight requests, for every hint let through, and
	// an unauthenticated hint would buy eight handshakes instead of one.
	//
	// A hint cuts short every wait the time of the next request stands at,
	// whatever set it: the one after an attempt that was destroyed
	// unadopted or after a refusal, the case of a peer that restarted and
	// could not be reached, and the delay of a request the application
	// answered with CannotInitiate among them. Only the delay after a
	// channel given up is not cut short. That one is what a party on the
	// path pays for each confirmation it makes fail, and a hint is something
	// it can forge: the request comes at the end of that delay at the
	// earliest.
	if l.seeking {
		l.bringForward(now)
	}
	return l.reported(out), nil
}

// probeOnHint tests the current channel for a hint, or for a handshake
// refused for its options (route), with a probe. The caller has found a
// current channel and no attempt. A hint that only the probe's rate limit
// or step refuses is remembered, and the probe starts when the limit allows
// (Tick). Forgetting it would leave a restarted peer waiting for its next
// hint, which comes on its own backoff. A probe or a confirmation already
// running answers the same question.
func (l *Link) probeOnHint(now time.Time, out *LinkOutput) {
	if !l.probing && !l.confirming && now.Before(l.probeAllowed) {
		l.hintPending = true
		return
	}
	l.startProbe(now, out)
}

// bringForward lets an input nobody authenticated bring the next request
// for a handshake forward: to the next Tick, and no earlier than the end of
// the delay that a channel given up put on the request (heldUntil). It does
// so at most once per linkBackoffCap rekey timeouts, counted from the last
// input that was let, whether or not the request then came any earlier, and
// it reports whether this one was. The request that Tick then makes is
// charged like any other when it is answered; where one stands uncharged,
// Tick repeats that one, which admits no attempt beyond its one. The caller
// has found the endpoint seeking with no attempt in flight.
//
// Two inputs come here, and they share the one allowance: a hint
// (ReceiveHint), and a record of the current channel refused as too far
// ahead (Receive). Beside a channel both come through forwardBeside.
func (l *Link) bringForward(now time.Time) bool {
	if !l.broughtForward.IsZero() && now.Before(l.broughtForward.Add(l.ceiling())) {
		return false
	}
	l.broughtForward = now
	at := now
	if l.heldUntil.After(at) {
		at = l.heldUntil
	}
	if at.Before(l.nextNeed) {
		l.needAt(at)
	}
	return true
}

// forwardBeside acts on a hint, or on a record that carries the current
// channel's tag and was refused as too far ahead, at an endpoint that holds
// a channel; it does nothing unless the endpoint seeks beside that channel
// and has no attempt in flight. Both are signs that the peer may be there,
// and of the same weight. After a cut of the path long enough for the
// peer's direction to run more than MaxSkip ahead, such records are all
// that arrives on the channel: nothing of the peer's opens, so no probe can
// pass, and the request step that the cut raised would keep the endpoint
// from asking for up to twelve rekey timeouts although the path works. A
// peer that restarted, with options the endpoint refused and then with
// corrected ones, holds no channel, so the probe its hint asks for fails,
// and where it cannot start a handshake its hint is all it can send. Either
// input brings the next request forward as a hint does for an endpoint
// without a channel, on the same allowance and with the same regard for a
// channel given up (bringForward).
//
// Neither is authenticated, so a party on the path can forge one whenever
// it likes, and two further conditions keep what it draws with one to the
// allowance, one request in linkBackoffCap rekey timeouts. The seek must
// have lasted linkBackoffCap rekey timeouts: a seek that a failed probe
// began has asked once at its start, and a party that makes probes fail
// would otherwise have a second request from each. And the seek that the
// next failed probe begins waits for its first request until
// linkBackoffCap rekey timeouts after this input (Tick): the party would
// otherwise end the seek, by letting the handshake succeed or a probe pass,
// and have a failed probe begin another that asks at once. With both, an
// input forged beside a channel adds what a hint forged at an endpoint
// without one adds and no more: the one request of the allowance, on top of
// the first requests of the seeks that failed probes begin and of what the
// request step admits. It does add that: a party that makes probes fail and
// loses every other handshake draws more with such inputs than without
// (SPEC.md section 13, "Limits").
func (l *Link) forwardBeside(now time.Time) {
	if !l.seeking || l.attempt != nil || now.Before(l.seekSince.Add(l.ceiling())) {
		return
	}
	if l.bringForward(now) {
		l.besideForward = now
	}
}

func (l *Link) resetBackoff(now time.Time) {
	l.step = l.baseStep()
	l.curDelay = 0
	l.heldUntil = time.Time{}
	if l.seeking {
		l.needAt(now)
	}
}

// ResetBackoff makes a seeking Link ask for a handshake at its next Tick and
// start its request delays over. Call it on learning, from a source the
// application trusts, that conditions changed: the peer's prekeys were
// replenished, the network is back. Do not call it because a hint arrived;
// ReceiveHint is for that. No delay drawn before it applies afterwards,
// the delay that a channel given up put on the next request included: a
// hint that arrives after the call, at an endpoint that holds no channel,
// brings the request forward to the next Tick within the allowance
// ReceiveHint describes. Where a request stands, the one the next Tick
// makes is a new request, with a Request of its own. It leaves the limit
// on probes as it is: the delay that failed probes put on the next one
// ends at its time, and only time shortens the delay of a later failure
// (Probe).
//
// The handshakes it brings about are the application's own spending, and
// the Link puts no limit on them: every call on a seeking Link that holds
// no attempt is followed by a request, so an application that calls it
// after each attempt starts one handshake per rekey timeout for as long as
// it goes on, each at the cost of one of the peer's one-time prekeys. The
// delays it starts over are what bounds that cost otherwise. Call it once
// for each thing learned, such as that the peer's one-time prekeys were
// replenished, and not on a timer or on an event of the Link.
//
// It returns ErrClosed after Zero.
func (l *Link) ResetBackoff(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.timeGiven(now)
	l.resetBackoff(now)
	return l.reported(LinkOutput{}), nil
}

// Rebuild makes the Link seek a new channel beside the current one, which
// stays in use until the new one is adopted. The next Tick asks for a
// handshake. It is for an application that has its own reason to distrust
// the current channel. On a Link that is not seeking the request step
// starts over, since the decision is the application's own. A Link that
// already seeks goes on as it was, with its next request on its backoff,
// except that a probe that passes does not end the seek any more;
// ResetBackoff brings the request forward. It returns ErrClosed after Zero.
func (l *Link) Rebuild(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.timeGiven(now)
	if !l.seeking {
		// The application's own decision: the request step starts over.
		l.step = l.baseStep()
		l.curDelay = 0
	}
	l.seek(now)
	// The application wants another channel: a probe that passes does not
	// end this seek, and neither does a rekey that completes.
	l.seekProbe, l.ageSeek = false, false
	return l.reported(LinkOutput{}), nil
}

// absorb takes the output of a call on the current channel's Driver, c, into
// out: its frames (driverFrames), then what absorbEvents takes. The Driver
// made that output while the Link held its lock, and the Link holds it
// still, so every frame in it is of an attempt or a candidate that stands.
func (l *Link) absorb(now time.Time, c *linkChannel, d DriverOutput, out *LinkOutput) {
	l.driverFrames(c, d, out)
	l.absorbEvents(now, d)
}

// driverFrames takes the frames of an output of c's Driver into out, under
// c's tag.
func (l *Link) driverFrames(c *linkChannel, d DriverOutput, out *LinkOutput) {
	for _, frame := range d.Send {
		out.Send = append(out.Send, frameFor(c.tag, frame))
	}
}

// signStep runs the rest of an in-band step of c's Driver that a call on it
// left waiting for its signature (DriverOutput.job), after the Link has
// taken that call's output. It is the one place a Link releases its lock in
// a call: around the signer's call, which touches nothing of the Link, of
// the Driver or of the Channel. Holding the lock again, it has the Driver
// finish the step, which installs the signed message only where the step's
// reservation still stands, and takes what that adds: the frame to send, or
// the end of the attempt. Whatever other calls did meanwhile, they did
// holding the lock, to a Link and a Driver that were whole: a rekey started,
// an attempt timed out, the channel replaced, given up or destroyed with
// the Link each ended the step's reservation, and the finished step then
// gives nothing, so that no frame of it is sent; the call that ended it
// reported what there was to report.
//
// A step of a channel that the call's own output gave up is ended without
// its signer. A frame that was the peer's offer, on a channel replaced
// while its answer was signed, is dropped with ErrNoChannel. Where the
// channel was replaced or given up while the signer ran, the frames this
// call had made for it before, such as the ready and the echo that follow
// an adoption, are taken out of the output with the step's: the peer is not
// sent frames of a channel this endpoint has left.
//
// A signer that panics ends the call with its panic, and the output the
// call had made is lost with it: the frames, and a record it delivered. Its
// reports are not in that output: every event and every loss count is in
// the Link's queue from the moment the change was made (pending), and the
// first output made after the change holds it.
func (l *Link) signStep(now time.Time, c *linkChannel, job *inbandJob, out *LinkOutput) {
	if job == nil {
		return
	}
	if l.closed || c != l.current {
		c.drv.abandonStep(job)
		return
	}
	// A signer's panic, which the application may recover, does not leave
	// the step outstanding. The lock is held again by then.
	finished := false
	defer func() {
		if !finished {
			c.drv.abandonStep(job)
		}
	}()
	func() {
		l.mu.Unlock()
		defer l.mu.Lock()
		job.sign()
		if linkAfterSigner != nil {
			linkAfterSigner()
		}
	}()
	d, err := c.drv.finishStep(job)
	finished = true
	switch {
	case l.closed:
		return
	case c != l.current:
		if job.answer != nil {
			out.Dropped = ErrNoChannel
		}
		out.Send = slices.DeleteFunc(out.Send, func(frame []byte) bool {
			return len(frame) >= ChannelTagSize && ChannelTag(frame[:ChannelTagSize]) == c.tag
		})
		return
	}
	if d.Dropped != nil {
		out.Dropped = d.Dropped
	}
	l.absorb(now, c, d, out)
	if err != nil || d.Event == DriverRebuildRequired {
		l.lost(now)
	}
}

// linkAfterSigner, when it is set, runs in signStep after the signer has
// returned and before the Link's lock is held again. Nothing sets it
// outside this package's tests, which use it to make other calls of the
// Link at that moment.
var linkAfterSigner func()

// receiveNoStep is Driver.Receive on a Driver that starts no in-band step
// where the Link calls it this way: a candidate's, a retired channel's, and
// an attempt's before its answer has opened. No signer is called: a step
// that waited for one all the same is ended unsigned.
func receiveNoStep(drv *Driver, now time.Time, frame []byte) (DriverOutput, error) {
	d, err := drv.receiveStep(now, frame)
	if d.job != nil {
		drv.abandonStep(d.job)
		d.job = nil
	}
	return d, err
}

// lossFrom takes the loss report of a Driver's output into the Link's queue
// of reports: the count, added to what the queue holds and stopping at the
// largest number, and the two events. The Driver has moved its own count
// on, so a report it made is never left out.
func (l *Link) lossFrom(d DriverOutput) {
	if l.pending.lost += d.Lost; l.pending.lost < d.Lost {
		l.pending.lost = math.MaxUint64
	}
	if d.LossUnknown {
		l.report(LinkLossUnknown)
	}
	if d.LossAnomaly {
		l.report(LinkLossAnomaly)
	}
}

// absorbEvents takes the loss report and the events of a call on the current
// channel's Driver into the Link's queue of reports (pending), from which
// the next output takes them. A rekey that this endpoint completed, of either
// kind, gives the channel's keys a new age (keyed); either kind is
// identity-authenticated, a rekey from a handshake by the handshake and an
// in-band one by the peer's signatures. The third rekey in a row that
// aborted, of either kind, makes a Link with a Signer seek a new channel
// beside this one (escalate). DriverRebuildRequired is left to the caller,
// which gives the channel up (lost). An event that ends an attempt ends the
// one the Driver has, which is the one a rekey's handshake is resent for.
func (l *Link) absorbEvents(now time.Time, d DriverOutput) {
	l.lossFrom(d)
	switch d.Event {
	case DriverRekeyCompleted:
		l.report(LinkRekeyCompleted)
	case DriverRekeyAborted:
		l.report(LinkRekeyAborted)
	case DriverInbandRekeyCompleted:
		l.report(LinkInbandRekeyCompleted)
	case DriverInbandRekeyAborted:
		l.report(LinkInbandRekeyAborted)
	}
	switch d.Event {
	case DriverRekeyCompleted, DriverInbandRekeyCompleted:
		l.keyed(now)
		// The rekey whose handshake the Link resends is over: an in-band
		// rekey runs only once the Driver has no other attempt.
		l.rekeyHS = nil
	case DriverRekeyAborted, DriverInbandRekeyAborted:
		l.rekeyHS = nil
	}
	if l.signing != nil && d.inband == driverInbandEscalate {
		l.escalate(now, false)
	}
}

// lost handles a current Driver that reported that a rebuild is required.
func (l *Link) lost(now time.Time) {
	l.dropCurrent(now)
	l.seek(now)
	l.report(LinkDown)
}

// Receive takes one frame from the record path. Application data is returned
// in the output with Delivered set. Every other frame advances the Link or
// one of its Drivers and delivers nothing. The output may hold frames to
// send in either case.
//
// A frame that is not accepted is not an error of the call: Receive returns
// a nil error and says why in LinkOutput.Dropped. That is ErrMalformed for a
// frame too short to carry a tag and a kind, or one that cannot belong where
// its tag points; ErrNoChannel for a tag that names nothing this Link holds;
// what Driver.Receive reports for the frame on the channel it names; an
// error matching ErrLinkState for an echo the lower-key endpoint ignores
// because its own answered attempt decides; ErrDriverRecord for a record
// that opened on a channel attempt or candidate and is not one that belongs
// there; ErrReplay for an answer or a refusal that names a channel already
// past it; ErrAuthentication for an answer that does not open under its
// salt or a refusal whose code does not verify; and ErrOptionsMismatch for
// the peer's genuine refusal. LinkOutput.Dropped says what a nil value does
// and does not mean. With a Signer, a frame for a channel kept for receiving
// after its replacement is given to that channel's Driver, which only
// receives, and what the Driver reports in Dropped stands: its reason for a
// record that did not open or that it dropped, and for a frame that is not a
// record, which such a Driver refuses with an error matching ErrClosed. The
// Link adds one rule of its own: a record that opened there and is of one of
// a Link's own types, an answer, an echo, a ready or the record that says
// the peer gave the channel up, is dropped with an error matching
// ErrNoChannel. An in-band offer whose channel was replaced while its answer
// was signed is dropped with ErrNoChannel.
//
// A frame of the current channel that is dropped with ErrTooFarAhead is not
// without effect. One rekey timeout after the first of them, with no record
// opened since, the Link probes the channel. And where the Link has been
// seeking beside that channel for eight rekey timeouts or more and has no
// attempt in flight, the frame brings its next request for a handshake
// forward to the next Tick, at most once per eight rekey timeouts, an
// allowance it shares with ReceiveHint, and no earlier than the end of the
// delay that a channel given up put on the request. After a cut of the
// path in which the peer sealed more than MaxSkip records, such frames are
// all that arrives on the channel, and this is how a Link that seeks finds
// out that the path is back. The header that makes a frame too far ahead is
// not authenticated, so the first request of a seek that a failed probe
// begins waits until eight rekey timeouts after such a frame, or a hint
// beside the channel (ReceiveHint), last did this, where it would otherwise
// be made at once, or earlier or later where another rule sets it (rule 2
// of SPEC.md section 13).
//
// The error result is for a Link that cannot be used: ErrClosed after Zero
// and an error wrapping ake.ErrUsage on a nil Link.
func (l *Link) Receive(now time.Time, frame []byte) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	var out LinkOutput
	// A frame of any length is something that arrives: what has passed its
	// deadline is gone for it, malformed or not.
	l.expire(now)
	if len(frame) < ChannelTagSize+1 {
		out.Dropped = fmt.Errorf("%w: short link frame", ErrMalformed)
		return l.reported(out), nil
	}
	var tag ChannelTag
	copy(tag[:], frame)
	inner := frame[ChannelTagSize:]
	switch {
	case l.current != nil && l.current.tag == tag:
		l.receiveCurrent(now, inner, &out)
	case l.attempt != nil && l.attempt.tag == tag:
		l.receiveAttempt(now, inner, &out)
	case l.retiredBy(tag) != nil:
		l.receiveRetired(now, l.retiredBy(tag), inner, &out)
	default:
		for _, c := range l.candidates {
			if c.tag == tag {
				l.receiveCandidate(now, c, inner, &out)
				return l.reported(out), nil
			}
		}
		out.Dropped = ErrNoChannel
		// A frame for a channel this endpoint does not hold, while it holds
		// one, starts a probe of its own channel, within the probe's rate
		// limit and backoff. If the peer has moved to another channel the
		// probe fails and the endpoint seeks. On a healthy channel the
		// probe passes and costs one echo and one ready. The tag is not
		// authenticated, which is why this starts a probe and nothing more.
		// Not every adoption runs a confirmation: an initiator's on a ready
		// carrying its own nonce does not, and for such an endpoint this
		// probe is one way to learn that the peer has moved on.
		if !l.noUnknownTagProbe {
			l.startProbe(now, &out)
		}
	}
	// Zero, called while the call waited for its signer, closed the Link.
	if l.closed {
		return LinkOutput{}, ErrClosed
	}
	// Every report the Link has, those of calls made while this one waited
	// for its signer among them, in the order of the changes.
	return l.reported(out), nil
}

// receiveRetired takes a frame for c, a channel that a channel in use
// replaced, which the Link keeps for receiving (retire). Its Driver, in
// receive-only mode, opens and counts the records and delivers application
// data; it takes no other frame, and sends nothing, so what it gives to send
// is never taken. What the Driver delivers is delivered, and what it drops
// is dropped with its reason. Of the records that opened and that the
// Driver neither delivered nor dropped, one of a Link's own types, an
// answer, an echo, a ready or the peer's last record of the channel, is
// dropped with an error matching ErrNoChannel: it asks something of the
// channel in use, which this one is not; the record that opens an epoch is
// accepted, with its loss report. The Driver signs nothing here.
func (l *Link) receiveRetired(now time.Time, c *linkChannel, inner []byte, out *LinkOutput) {
	d, err := receiveNoStep(c.drv, now, inner)
	if err != nil {
		out.Dropped = err
		return
	}
	l.lossFrom(d)
	switch {
	case d.Delivered:
		out.Plaintext, out.Delivered = d.Plaintext, true
		out.Opened, out.OpenedAt = true, recordPosition(c.tag, inner)
	case d.Dropped != nil:
		out.Dropped = d.Dropped
	case d.inner != 0:
		out.Dropped = fmt.Errorf("%w: a record of a replaced channel that is not application data", ErrNoChannel)
	}
}

// receiveCurrent takes a frame for the channel in use. Its Driver takes the
// frame and the Link takes the Driver's output, all holding the lock; an
// in-band message that the Driver then has to have signed is signed last,
// without the lock (signStep).
func (l *Link) receiveCurrent(now time.Time, inner []byte, out *LinkOutput) {
	c := l.current
	if inner[0] == frameAnswer || inner[0] == frameRefusal {
		// A retransmitted answer for a channel that is past it.
		out.Dropped = ErrReplay
		return
	}
	d, err := c.drv.receiveStep(now, inner)
	l.currentResult(now, c, inner, d, err, out)
	l.signStep(now, c, d.job, out)
}

// currentResult takes the output of the Driver's Receive for c, the channel
// in use, of a frame inner of the peer's, which the Driver took while the
// Link held its lock.
//
// The current channel's Driver is one that can be used: a call on it that
// leaves it needing a rebuild, or unusable, is followed in the same call of
// the Link by the end of the channel (lost). A record that opened in such a
// call is delivered all the same.
func (l *Link) currentResult(now time.Time, c *linkChannel, inner []byte, d DriverOutput, err error, out *LinkOutput) {
	out.Dropped = d.Dropped
	if err != nil && !d.Delivered {
		out.Dropped = err
	}
	out.Plaintext, out.Delivered = d.Plaintext, d.Delivered
	out.Opened = d.Opened
	if d.Opened {
		out.OpenedAt = recordPosition(c.tag, inner)
	}
	l.absorb(now, c, d, out)
	if err != nil || d.Event == DriverRebuildRequired {
		l.lost(now)
		return
	}
	switch {
	case d.Opened:
		l.tooFarSince = time.Time{}
	case errors.Is(d.Dropped, ErrTooFarAhead):
		if l.tooFarSince.IsZero() {
			l.tooFarSince = now
		}
		l.forwardBeside(now)
	}
	if !d.Opened {
		return
	}
	if d.inner == driverAbandoned {
		l.abandoned(now)
		return
	}
	// The peer still seals on a channel this endpoint gave up on when a
	// probe failed. That asks for another probe, within the limit: if it
	// passes, the seek ends. The record itself does not end it, since it
	// shows the peer's direction only, and may have been held back.
	if l.seeking && l.seekProbe && l.attempt == nil && !l.probing {
		l.hintPending = true
		// The delay that failed probes put on the next one was for inputs
		// nobody authenticated. This record the peer sealed, so the probe
		// it asks for waits only for the one-per-timeout limit. Where that
		// probe ends the seek, an outage that ended is found out by it,
		// not a probe step later.
		// Where it does not, because it started less than a rekey timeout
		// after an attempt was destroyed unadopted (attemptDied), the
		// seek lasts until a later probe passes. Every record of the
		// peer's that opens here while no probe runs sets the delay
		// aside again, so that later probe waits for the delay only
		// where no further record opens, and then also for something to
		// ask for it.
		// The delay is set aside for one probe at a time, not forgotten: a
		// party on the path that holds the peer's records back and lets
		// one through whenever it wants a probe to pass would otherwise be
		// rid of the delay for the probes it makes fail as well.
		if soon := l.probeStart.Add(l.timeout()); soon.Before(l.probeAllowed) {
			if l.probeAllowed.After(l.probeDeferred) {
				l.probeDeferred = l.probeAllowed
			}
			l.probeAllowed = soon
		}
	}
	if d.inner == driverReady && ((l.confirming && bytes.Equal(d.innerPayload, l.confirmNonce[:])) ||
		(l.probing && bytes.Equal(d.innerPayload, l.probeNonce[:]))) {
		// The peer opened an echo of the test that is running: the echoes
		// sealed up to the first of that test are answered.
		l.echoesAnswered()
	}
	// The peer is heard since the last first echo: where the share of
	// echoes is spent, one more probe may seal one echo, up to the half
	// that is the limit whatever arrives (sendEcho).
	l.echoCredit = true
	if l.confirming && ((d.Delivered && l.confirmData) ||
		(d.inner == driverReady && bytes.Equal(d.innerPayload, l.confirmNonce[:]))) {
		// The peer holds this channel as its current one. Only an initiator
		// that adopted seals data on it, and only an endpoint that holds it
		// answers this confirmation's echo. For an initiator's confirmation
		// data does not count.
		l.confirmedNow()
	}
	switch {
	case d.inner == driverEcho && len(d.innerPayload) == linkNonceSize:
		// Either role answers an echo on its current channel. Only a record
		// the peer sealed and that was not seen before gets here, so the
		// peer sets the rate, and an initiator waiting for ready needs every
		// one. The ready uses a sequence number of this endpoint's
		// direction and is not counted against its echoes: it answers an
		// echo of the peer's that opened, and each opens once.
		l.sendInner(c, driverReady, d.innerPayload, out)
	case d.inner == driverReady && l.probing && bytes.Equal(d.innerPayload, l.probeNonce[:]):
		// A probe that passes leaves the probe step as it is: only time
		// brings it back (failedProbe). No request for a probe is remembered
		// here: the start of this probe forgot the one there was, and none
		// is remembered while a probe runs.
		l.probing = false
		// The channel a probe had failed on answers again. An attempt in
		// flight is left to end by itself, and for one rekey timeout after
		// an attempt died the peer may still hold its candidate and adopt
		// it on an echo of that attempt that was held back: an answer to a
		// probe that started before then does not show which channel the
		// peer will be on, whenever it arrives. The request step of the
		// seek is kept (seek).
		if l.seeking && l.seekProbe && l.attempt == nil &&
			(l.attemptDied.IsZero() || !l.probeStart.Before(l.attemptDied.Add(l.timeout()))) {
			l.seeking, l.seekProbe, l.wanted = false, false, false
			l.report(LinkRecovered)
		}
	}
	// A probe that still runs and whose resends the quarter refuses
	// resends its echo once more, after the ready for an echo of the
	// peer's where this record was one.
	l.resendProbeHeard(out)
}

// receiveAttempt handles a frame for this endpoint's own attempt.
func (l *Link) receiveAttempt(now time.Time, inner []byte, out *LinkOutput) {
	a := l.attempt
	if !a.gotAnswer {
		// Before the answer, the only frames that belong here are the answer
		// and a refusal.
		switch {
		case inner[0] == frameAnswer && len(inner) > 1+linkSaltSize:
			salt := inner[1 : 1+linkSaltSize]
			body := inner[1+linkSaltSize:]
			// The answer is the first record of its channel. Anything else
			// in the header is refused before a key is derived from the
			// salt, so a forged frame cannot make this endpoint walk a
			// chain.
			if !recordLengthAllowed(uint64(len(body))) || len(body) < HeaderSize ||
				body[0] != wireVersion || body[1] != directionR2I ||
				binary.BigEndian.Uint32(body[2:6]) != epochWord(directionR2I, initialEpoch) ||
				binary.BigEndian.Uint64(body[6:14]) != 0 {
				out.Dropped = fmt.Errorf("%w: answer is not the first record of its channel", ErrMalformed)
				return
			}
			record := append([]byte{frameRecord}, body...)
			// The keys depend on the salt: a forged or damaged salt gives
			// keys under which the record does not open. A failed try
			// consumes nothing.
			drv, err := l.saltedDriver(a.base, salt)
			if err != nil {
				out.Dropped = err
				return
			}
			// The record is opened with the lock held, and must start no
			// in-band rekey, which would have the signer called: a peer that
			// sealed application data in place of the answer could make it
			// due. The Driver holds every rekey back until the answer has
			// opened.
			drv.setPreAnswer(true)
			d, err := receiveNoStep(drv, now, record)
			if err != nil || !d.Opened || d.inner != driverAnswer {
				drv.Zero()
				if out.Dropped = d.Dropped; out.Dropped == nil {
					out.Dropped = ErrAuthentication
				}
				return
			}
			drv.setPreAnswer(false)
			a.ch = &linkChannel{drv: drv, tag: a.tag, initiator: true}
			a.gotAnswer = true
			a.base.zero()
			clear(a.refusalKey[:])
			// The initiator echoes, newly sealed every resend interval. That
			// the echo opens under the salted keys is what tells the
			// responder that the initiator received this life's answer; the
			// nonce only pairs a ready with it.
			systemRandom(a.nonce[:])
			a.nextEcho = now.Add(l.resend())
			l.sendInner(a.ch, driverEcho, a.nonce[:], out)
		case inner[0] == frameRefusal && len(inner) == 1+linkRefusalMACSize:
			if subtle.ConstantTimeCompare(inner[1:], refusalMAC(a.refusalKey)) != 1 {
				out.Dropped = ErrAuthentication
				return
			}
			// The peer's options differ. Asking again soon cannot help: the
			// request step goes to its ceiling, and the wait that follows
			// the destroyed attempt is the ceiling in place of the delay
			// last drawn. A later time that stood is kept (dropAttempt):
			// the time the answered request drew, or the end of the delay
			// of a channel given up while the attempt was pending, before
			// which a refusal must not let the endpoint ask.
			l.curDelay = l.ceiling()
			l.dropAttempt(now, true)
			l.step = l.ceiling()
			out.Dropped = ErrOptionsMismatch
			l.report(LinkOptionsMismatch)
		default:
			out.Dropped = fmt.Errorf("%w: not an answer", ErrMalformed)
		}
		return
	}
	if inner[0] == frameAnswer || inner[0] == frameRefusal {
		out.Dropped = ErrReplay
		return
	}
	if l.signing != nil && (inner[0] == frameInbandOffer || inner[0] == frameInbandAnswer) {
		out.Dropped = errInbandNotInUse
		return
	}
	// The Driver takes the record and the Link takes its output, the
	// adoption included, holding the lock. The record that adopts the
	// attempt can make an in-band rekey due: its offer is signed last,
	// without the lock, for the channel in use that the attempt's has become
	// (signStep).
	ch := a.ch
	d, err := ch.drv.receiveStep(now, inner)
	l.attemptRecord(now, a, inner, d, err, out)
	l.signStep(now, ch, d.job, out)
}

// attemptRecord takes the output of the Driver's Receive for the channel of
// the Link's answered attempt a, of a frame inner of the peer's.
//
// A Driver that cannot be used ends the attempt. A record of application
// data that opened in the call still adopts the attempt and is delivered,
// and the channel is then given up (lost).
func (l *Link) attemptRecord(now time.Time, a *linkAttempt, inner []byte, d DriverOutput, err error, out *LinkOutput) {
	ch := a.ch
	if err != nil && !d.Delivered {
		out.Dropped = err
		l.dropAttempt(now, true)
		return
	}
	out.Dropped = d.Dropped
	l.driverFrames(ch, d, out)
	if !d.Opened {
		return
	}
	// Every record a responder seals on this channel after the answer, it
	// seals after adopting it: the ready, the echo of its confirmation (or of
	// a probe), and application data, which is sealed on the current channel
	// only. Each of them therefore adopts the attempt.
	ownReady := false
	switch {
	case d.inner == driverAbandoned:
		// The responder adopted this channel and has given it up; nothing
		// it sent in between arrived. The attempt is over, and the next
		// request waits out the confirmation step.
		l.dropAttempt(now, true)
		next := now.Add(l.givenUp(now))
		if next.After(l.nextNeed) {
			l.needAt(next)
		}
		if next.After(l.heldUntil) {
			l.heldUntil = next
		}
		return
	case d.inner == driverReady && bytes.Equal(d.innerPayload, a.nonce[:]):
		// A ready that returns the echo's nonce.
		ownReady = true
	case d.inner == driverEcho && len(d.innerPayload) == linkNonceSize:
		// The responder's confirmation reached an initiator that has not
		// adopted yet: its ready was lost or overtaken. Answered below, on
		// the adopted channel.
	case d.Delivered:
		// Application data that opens here is delivered. Dropping it would
		// lose it for good, since the same bytes are a replay, while the
		// Driver has counted it as received.
		out.Plaintext, out.Delivered = d.Plaintext, true
	default:
		if out.Dropped == nil {
			out.Dropped = fmt.Errorf("%w: not a record that adopts this attempt", ErrDriverRecord)
		}
		return
	}
	adopted := a.ch
	a.ch = nil
	// A ready that returns this attempt's nonce answers an echo this
	// endpoint sealed: the adoption is confirmed by it. An echo or data
	// proves less: a responder that follows the rules seals them only after
	// adopting, but one that does not could seal them on a candidate and
	// then behave, leaving both ends up on different channels with nobody
	// seeking. So the initiator confirms for itself.
	l.adopt(now, adopted)
	out.Opened, out.OpenedAt = true, recordPosition(adopted.tag, inner)
	// What else the call did is the channel in use's from here: the record
	// that adopted it can have started an in-band rekey, whose end, an abort
	// where no step could start, is reported. Its frames are taken above.
	l.absorbEvents(now, d)
	if err != nil || d.Event == DriverRebuildRequired {
		l.lost(now)
		return
	}
	if d.inner == driverEcho {
		l.sendInner(adopted, driverReady, d.innerPayload, out)
	}
	if !ownReady {
		l.startConfirm(now, false, out)
	}
}

// errInbandNotInUse drops an in-band frame for the Link's attempt or for a
// candidate, before anything is checked: only the channel in use rekeys.
var errInbandNotInUse = fmt.Errorf("%w: in-band frame for a channel not in use", ErrMalformed)

// receiveCandidate handles a frame for a channel candidate.
func (l *Link) receiveCandidate(now time.Time, c *linkChannel, inner []byte, out *LinkOutput) {
	if inner[0] == frameAnswer || inner[0] == frameRefusal {
		out.Dropped = fmt.Errorf("%w: not for a candidate", ErrMalformed)
		return
	}
	if l.signing != nil && (inner[0] == frameInbandOffer || inner[0] == frameInbandAnswer) {
		out.Dropped = errInbandNotInUse
		return
	}
	// A candidate's Driver is a responder's, which has no in-band step of
	// its own to wait for in a Receive; one that is unusable all the same is
	// of no use, and is destroyed. Data on a candidate is never delivered.
	d, err := receiveNoStep(c.drv, now, inner)
	if err != nil {
		out.Dropped = err
		l.dropCandidate(now, c)
		return
	}
	out.Dropped = d.Dropped
	for _, f := range d.Send {
		out.Send = append(out.Send, frameFor(c.tag, f))
	}
	if d.Delivered {
		// Dropped, and not counted as received.
		c.drv.uncountData()
		out.Dropped = fmt.Errorf("%w: data on a channel not adopted", ErrDriverRecord)
	}
	if !d.Opened {
		return
	}
	if d.inner != driverEcho || len(d.innerPayload) != linkNonceSize {
		if out.Dropped == nil {
			out.Dropped = fmt.Errorf("%w: not the echo of this candidate", ErrDriverRecord)
		}
		return
	}
	// The lower-key endpoint decides. Once the answer has opened
	// on its own attempt it ignores echoes on its candidates for as long as
	// that attempt lives: it has chosen its own channel, and the peer follows
	// when this endpoint's echo reaches it.
	if l.lower && l.attempt != nil && l.attempt.gotAnswer {
		out.Dropped = fmt.Errorf("%w: own answered attempt decides", ErrLinkState)
		return
	}
	nonce := append([]byte(nil), d.innerPayload...)
	l.adopt(now, c)
	out.Opened, out.OpenedAt = true, recordPosition(c.tag, inner)
	l.sendInner(c, driverReady, nonce, out)
	l.startConfirm(now, true, out)
}

// Seal seals plaintext as application data on the current channel and
// returns the frame for the record path. It returns ErrNoChannel when there
// is no channel: keep the plaintext and seal it after LinkUp. With a Signer,
// it returns ErrKeyAge for a channel whose keys have reached MaxKeyAge at
// the latest time a call of the Link was given, since Seal is given none:
// keep the plaintext as well, and seal it once a rekey has completed or
// another channel is adopted. Otherwise it returns an error matching
// ErrExhausted for an exhausted sending sequence or lifetime application
// count (Rebuild replaces the channel), ErrClosed after Zero, and an error
// wrapping ake.ErrUsage on a nil or zero Link and, before anything is
// derived, for a plaintext that one record cannot carry:
// one byte short of what Channel.Seal accepts, or longer than an int holds
// less the frame's 52 bytes. That plaintext is refused on a Link of any
// state, as Channel.Seal and Driver.Seal refuse it, and only a nil or zero
// Link is reported first. The frame is len(plaintext) + 52 bytes: the
// channel tag, the frame kind, the record type and the record's 42.
//
// A frame that Seal returned is not known to arrive. If the channel is
// replaced or lost before the peer opens it, it opens nowhere, and no count
// reports it: after LinkReplaced or LinkDown, seal again what still matters.
// With a Signer, a peer that replaced the channel keeps it for receiving
// for a time, so such a frame can still open there (LinkReplaced). So can,
// for that time, a frame that a holder of this channel's sending state
// seals under it: the peer's replacing the channel does not at once end
// what those keys are accepted for.
func (l *Link) Seal(plaintext []byte) ([]byte, error) {
	frame, _, err := l.seal(plaintext)
	return frame, err
}

// SealNumbered seals plaintext exactly as Seal does and also returns the
// position of the record it sealed: the tag of the channel current at the
// call, which the frame begins with, and the direction, the sending epoch
// and the sequence number its record header carries. The frame and the
// position come from one call, under the Link's lock, so no other call on
// the Link, a Seal of another goroutine or a record of the Link's own,
// comes between them.
// The record's authentication covers its header, and LinkOutput.OpenedAt
// at the peer reports this same position when the record opens there.
// LinkReplaced and LinkDown end the channel; the next one has another tag
// and numbers its epochs and sequence numbers from zero again.
//
// It returns what Seal returns, in the same cases, and the zero
// RecordPosition with every error.
func (l *Link) SealNumbered(plaintext []byte) (frame []byte, pos RecordPosition, err error) {
	return l.seal(plaintext)
}

// seal seals plaintext on the current channel and returns the frame and
// the position of its record.
func (l *Link) seal(plaintext []byte) ([]byte, RecordPosition, error) {
	if l == nil || l.linkState == nil {
		return nil, RecordPosition{}, errNilLink
	}
	if !sealable(len(plaintext), driverTypeSize, ChannelTagSize+driverFrameKindSize) {
		return nil, RecordPosition{}, errTooLarge
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return nil, RecordPosition{}, err
	}
	if l.current == nil {
		return nil, RecordPosition{}, ErrNoChannel
	}
	if l.keyAged {
		return nil, RecordPosition{}, ErrKeyAge
	}
	wire, err := l.current.drv.Seal(plaintext)
	if err != nil {
		return nil, RecordPosition{}, err
	}
	return frameFor(l.current.tag, wire), recordPosition(l.current.tag, wire), nil
}

// StartRekey starts a rekey of the current channel on the endpoint that
// started that channel (LinkStatus.Initiator). session is the initiator's
// Session of a fresh handshake whose first record SealPurpose made for
// PurposeRekey, or SealLinkPurpose with the channel's tag; tag is the tag
// SealPurpose returned, or the one given to SealLinkPurpose; and handshake
// is what the application sends on the handshake path for it. The Link
// returns those bytes in SendHandshake now and again every ResendInterval
// until the peer has answered the confirmation, and the output's Send holds
// the confirmation. The rekey ends in LinkRekeyCompleted or LinkRekeyAborted;
// in LinkDown, if it left the pair unusable or the channel was given up; or
// in LinkReplaced, if another channel was adopted meanwhile, which ends the
// rekey with the channel it was for. An application that waits for a rekey
// to end watches for all four, or reads LinkStatus.Rekeying.
//
// Passing the tag makes the step atomic with what the application read from
// Status: if the channel was replaced since, the call is refused and the
// handshake is not staged on another channel.
//
// It returns ErrNoChannel when tag does not name the current channel,
// ErrAttemptPending while a channel attempt of this endpoint is in flight,
// an error wrapping ake.ErrUsage on the endpoint that did not start the
// channel, for a nil session and on a nil Link, ake.ErrSessionClosed for a
// Session that is closed or zeroed, ErrSessionBinding for a Session that is
// not between this Link's two identity keys, an error that matches both
// ErrLinkState and ErrRekeyState while a rekey of the channel has not
// completed (another goroutine may have started one since Status was read),
// otherwise what Driver.StartRekey returns, and ErrClosed after Zero. On
// every error session is not consumed and the output is empty.
//
// It checks in this order and returns the error of the first check that
// fails: an error wrapping ake.ErrUsage for a nil Link, then the same for a
// nil session, as SealPurpose checks; ErrClosed after Zero; ErrNoChannel,
// then ErrAttemptPending, then the error wrapping ake.ErrUsage on the
// endpoint that did not start the channel; then ake.ErrSessionClosed for a
// closed or zeroed Session, and ErrSessionBinding; and last what
// Driver.StartRekey returns, the error matching ErrLinkState and
// ErrRekeyState among them. So, a nil session aside, the state of the Link
// and of its channel is reported before anything about the Session: a nil
// session given on a Link that holds no channel draws ake.ErrUsage, and a
// zeroed Session given on a Link that holds no channel draws ErrNoChannel.
// Whatever it returns, a call on a Link that Zero has not closed counts as
// something arriving, as StartChannel does: it destroys first an attempt,
// a candidate or a held handshake whose time has passed (SPEC.md section
// 13, rule 3), a call with a nil session included.
func (l *Link) StartRekey(now time.Time, session *ake.Session, tag ChannelTag, handshake []byte) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	usable := l.usable()
	if usable == nil {
		l.expire(now)
	}
	if session == nil {
		return LinkOutput{}, fmt.Errorf("%w: session required", ake.ErrUsage)
	}
	if usable != nil {
		return LinkOutput{}, usable
	}
	switch {
	case l.current == nil || l.current.tag != tag:
		return LinkOutput{}, ErrNoChannel
	case l.attempt != nil:
		return LinkOutput{}, ErrAttemptPending
	case !l.current.initiator:
		return LinkOutput{}, fmt.Errorf("%w: only the endpoint that started the channel starts its rekeys", ake.ErrUsage)
	}
	if err := l.bound(session); err != nil {
		return LinkOutput{}, err
	}
	d, err := l.current.drv.StartRekey(now, session)
	if errors.Is(err, ErrRekeyState) {
		return LinkOutput{}, linkRekeyStateError{}
	}
	if err != nil {
		return LinkOutput{}, err
	}
	var out LinkOutput
	l.absorb(now, l.current, d, &out)
	l.rekeyHS = append([]byte(nil), handshake...)
	l.rekeyNext = now.Add(l.resend())
	out.SendHandshake = append(out.SendHandshake, append([]byte(nil), handshake...))
	return l.reported(out), nil
}

// expire destroys the attempt and the candidates whose time has passed, and
// forgets old digests. Every call that is given the time and acts on what
// the Link holds begins with it, so that a frame, a handshake or a hint that
// is passed in after a deadline and before the next Tick finds nothing the
// timers would have destroyed.
func (l *Link) expire(now time.Time) {
	if a := l.attempt; a != nil && !now.Before(a.deadline) {
		// One deadline for the answer and the ready. The current channel is
		// kept; the endpoint seeks.
		l.dropAttempt(now, true)
	}
	// The retired channels and the key age limit (timeGiven).
	defer l.timeGiven(now)
	kept := l.candidates[:0]
	for _, c := range l.candidates {
		if now.Before(c.expires) {
			kept = append(kept, c)
		} else {
			l.remember(c.digest, now)
			c.destroy()
		}
	}
	for i := len(kept); i < len(l.candidates); i++ {
		l.candidates[i] = nil
	}
	gone := len(kept) < len(l.candidates)
	l.candidates = kept
	if gone {
		l.candidatesGone(now)
	}
	live := l.dead[:0]
	for _, d := range l.dead {
		if now.Before(d.until) {
			live = append(live, d)
		}
	}
	l.dead = live
	holding := l.held[:0]
	for _, h := range l.held {
		if now.Before(h.until) {
			holding = append(holding, h)
		} else {
			h.pending.Zero()
			l.remember(h.digest, now)
		}
	}
	for i := len(holding); i < len(l.held); i++ {
		l.held[i] = linkHeld{}
	}
	l.held = holding
	recent := l.admitted[:0]
	for _, at := range l.admitted {
		if now.Before(at.Add(l.timeout() / linkEvictDivisor)) {
			recent = append(recent, at)
		}
	}
	l.admitted = recent
}

// Tick runs the timers. Call it whenever the time that Wake reports has
// come, which for a Link not ticked yet is at once; calling it at other
// times is harmless.
// The output holds what is due: retransmissions, a request for a handshake,
// and the events of anything that timed out.
//
// After a pause in which frames queued up, pass them to Receive first. A
// Tick that finds the deadline of a confirmation or a probe more than one
// RekeyTimeout in the past does not fail it at once for that reason, and
// allows one further ResendInterval, once.
//
// One Tick does what is due in one order, always: with a Signer the key age
// limit, the current channel's Driver, what has passed its deadline, the
// attempt, a rekey's handshake, the probes that were asked for, the
// confirmation, the probe, with a Signer the identity check, and the
// request for a handshake last. The frames in Send and in SendHandshake
// are in that order. SPEC.md section 13, "One run of the timers", says what
// follows from it.
//
// If a new request is due after request 2^64-1, Tick destroys and closes
// the Link as Zero would and returns ErrExhausted with an output that holds
// nothing but the events and the loss count no output had given out yet.
// Start a new Link with NewLink and discard preparations for the old Link.
// Later calls to Tick return ErrClosed, as after Zero. A nil Link returns
// an error wrapping ake.ErrUsage.
func (l *Link) Tick(now time.Time) (LinkOutput, error) {
	if l == nil || l.linkState == nil {
		return LinkOutput{}, errNilLink
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.usable(); err != nil {
		return LinkOutput{}, err
	}
	l.ticked = true
	// The key age limit and the retired channels first, so that a Seal that
	// comes while this call waits for its signer without the lock is refused
	// where the limit has passed, and no retired channel outlives its time.
	l.timeGiven(now)
	var out LinkOutput
	if c := l.current; c != nil {
		// Every error of the Driver's timers says it cannot be used: it
		// needs a rebuild. They run holding the Link's lock, and their output
		// is taken holding it. An in-band offer that is due is then signed
		// without the lock (signStep), and what the rest of this call does,
		// it does to the Link as the calls made meanwhile left it.
		//
		// Timers that aborted a rekey from a handshake at its timeout leave
		// the Driver idle, and an in-band rekey can have come due while that
		// attempt stood, which those timers did not start: with a Signer
		// they run once more, so that it starts in this Tick and the Tick
		// leaves nothing of the Driver's due. Each run's reports go to the
		// Link's queue by themselves, so the end of the one rekey and
		// whatever the start of the other reports are both reported, in that
		// order: in this Tick's output, unless a call that made its output
		// while an offer of this Tick was signed took what the queue held at
		// that moment, the first run's reports and any others, into its own.
		for run := 0; run < 2 && c == l.current; run++ {
			d, err := c.drv.tickStep(now)
			if err == nil {
				l.absorb(now, c, d, &out)
			}
			if err != nil || d.Event == DriverRebuildRequired {
				l.lost(now)
			}
			l.signStep(now, c, d.job, &out)
			if l.closed {
				// Zero, called while the call waited for its signer.
				return LinkOutput{}, ErrClosed
			}
			if l.signing == nil || d.Event != DriverRekeyAborted {
				break
			}
		}
	}
	l.expire(now)
	if a := l.attempt; a != nil {
		// An attempt past its deadline is gone by here (expire).
		switch {
		case !a.gotAnswer && !now.Before(a.nextResend):
			a.nextResend = now.Add(l.resend())
			out.SendHandshake = append(out.SendHandshake, append([]byte(nil), a.handshake...))
		case a.gotAnswer && !now.Before(a.nextEcho):
			a.nextEcho = now.Add(l.resend())
			l.sendInner(a.ch, driverEcho, a.nonce[:], &out)
		}
	}
	if l.rekeyHS != nil {
		switch {
		case l.current == nil || !l.current.drv.awaitingReply():
			l.rekeyHS = nil
		case !now.Before(l.rekeyNext):
			l.rekeyNext = now.Add(l.resend())
			out.SendHandshake = append(out.SendHandshake, append([]byte(nil), l.rekeyHS...))
		}
	}
	// "Too far ahead" is decided on an unauthenticated header, so it only
	// starts a probe; the probe failing is what reports the stall and makes
	// the endpoint seek.
	if l.current != nil && !l.tooFarSince.IsZero() && !now.Before(l.tooFarSince.Add(l.timeout())) {
		l.tooFarSince = now
		l.startProbe(now, &out)
	}
	// The probe a remembered hint asked for.
	if l.hintPending {
		switch {
		case l.current == nil || l.attempt != nil:
			l.hintPending = false
		case !l.probing && !l.confirming && !now.Before(l.probeAllowed):
			l.hintPending = false
			l.startProbe(now, &out)
		}
	}
	// A deadline found more than a rekey timeout overdue means Tick was not
	// called for a long time (a paused process). The frames that arrived
	// meanwhile may not have been passed to Receive yet, so the deadline
	// gets one further resend interval, once.
	overdue := func(until *time.Time, grace *bool) bool {
		if now.Before(*until) {
			return false
		}
		if !*grace && now.Sub(*until) > l.timeout() {
			*grace = true
			*until = now.Add(l.resend())
			return false
		}
		return true
	}
	if l.confirming && l.current != nil {
		switch {
		case overdue(&l.confirmUntil, &l.confirmGrace):
			l.failConfirm(now, &out)
		case !now.Before(l.nextConfirm):
			l.nextConfirm = now.Add(l.resend())
			l.sendEcho(l.confirmNonce[:], true, &out)
		}
	}
	if l.probing {
		switch {
		case overdue(&l.probeUntil, &l.probeGrace):
			l.probing = false
			if next := now.Add(l.failedProbe(now)); next.After(l.probeAllowed) {
				l.probeAllowed = next
			}
			// Whatever started the probe, the application is told: it holds
			// a channel that Seal still accepts and that the peer did not
			// answer on.
			l.report(LinkStalled)
			if !l.seeking {
				l.seek(now)
				l.seekProbe = true
				// A hint or a record refused as too far ahead brought a
				// request forward beside a channel not long ago: this
				// seek's first request waits until that allowance is whole
				// again (forwardBeside).
				if wait := l.besideForward.Add(l.ceiling()); !l.besideForward.IsZero() && wait.After(l.nextNeed) {
					l.needAt(wait)
				}
			}
		case !now.Before(l.nextProbe) && l.current != nil:
			l.nextProbe = now.Add(l.resend())
			l.sendEcho(l.probeNonce[:], true, &out)
		}
	}
	// With a Signer, the identity check, which has the Link seek beside its
	// channel, after the probe, so that a seek a probe began here is one no
	// probe ends either.
	// The endpoint with the higher identity key asks only where nothing is
	// under way toward a new channel. With a candidate of the peer's held,
	// which a new-channel handshake of the peer's taken since the adoption
	// made, it leaves the new channel to the peer, as the settlement of
	// crossed channels would, until one rekey timeout after the last such
	// candidate is gone unadopted (candidatesGone); with an attempt of its
	// own held, it looks again one rekey timeout later.
	if l.current != nil && l.identityArmed && !now.Before(l.identityDue) {
		switch {
		case l.lower:
			l.identityOff()
			l.escalate(now, false)
		case l.peerShook:
			l.identityOff()
			l.identityHeld = true
		case l.attempt != nil || len(l.candidates) != 0:
			l.identityAt(now.Add(l.timeout()))
		default:
			l.identityOff()
			l.escalate(now, false)
		}
	}
	// While seeking, the request for a handshake follows the backoff whether
	// or not candidates are held. Every request doubles the step once, when
	// an attempt answers it or the application says it cannot (charge), and
	// only time brings the step back (restStep): every attempt destroyed
	// unadopted is thereby charged, and so is every one that is adopted.
	if l.seeking && l.attempt == nil && !now.Before(l.nextNeed) {
		if l.wanted && !l.charged && l.curDelay > 0 {
			// The request that stands is repeated: the application has
			// neither started a handshake for it nor said that it cannot.
			// It is the same request, at the delay it drew, and admits the
			// one attempt it admitted before. Without a delay to repeat it
			// at, the application has started the step over (resetBackoff),
			// and the request is made anew below.
			l.needAt(now.Add(l.curDelay))
		} else {
			if l.requestNumber == math.MaxUint64 {
				// The reports not yet given out go with the error: no call
				// of this Link returns an output after it.
				last := l.reported(LinkOutput{})
				l.zeroLocked()
				return last, ErrExhausted
			}
			l.draw(now)
			l.wanted, l.charged = true, false
			l.requestNumber++
		}
		out.NeedHandshake = true
		out.Request = l.requestNumber
	}
	// Every report the Link has, those of calls made while this one waited
	// for its signer among them, in the order of the changes.
	return l.reported(out), nil
}

// Wake returns when Tick is next due, or the zero time when no timer is
// needed. It is the current answer whenever it is called: read it after any
// other call has returned and set one timer from it, replacing any earlier
// one. A time that has already passed means Tick is due now.
//
// While the Link has reports that no output has given out, which a call
// ended by its signer's panic can leave (LinkOptions.Signer), Wake is the
// latest time after the zero time that a call of the Link was given, or the
// instant one nanosecond after the zero time when none was: a Link given no
// time, or only the zero time or times before it. The next Tick at or after
// that time gives the reports out; a clock that has not reached it, as one
// that runs before the zero time has not, finds the Tick due when it does.
// This value is never a time before the zero time. Otherwise, a Link that
// has not been ticked yet returns that same instant, one nanosecond after
// the zero time, which has passed at every time time.Now returns and at
// every time after the zero time, so that the first Tick runs at once for
// an application that sets its timer only from a Wake that is not zero; and
// from the first Tick on, Wake reports the Link's timers, which are counted
// from the times the Link was given: an application that gives it times
// before the zero time, as a simulated clock can, gets timers before it.
// The next request for a handshake, once something has set it, as a seek, a
// request or ResetBackoff does, while the Link seeks with no attempt of its
// own, and with a Signer the identity check, the key age limit and the
// timers of the channel's Driver, are timers whatever time they hold: one
// that falls exactly on the zero time is reported as that same instant one
// nanosecond after it, since the zero time means no timer, and the Tick at
// that instant, or any later one, finds it due. A Link that has sought
// since it started, on a clock before the zero time, has no such request
// until something sets one: it asks for no handshake by itself and, once
// ticked, reports the zero time until something sets a timer, as the
// package documentation says of such a clock.
// Wake is the zero time on a nil Link and after Zero.
func (l *Link) Wake() time.Time {
	if l == nil || l.linkState == nil {
		return time.Time{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.usable() != nil {
		return time.Time{}
	}
	if len(l.pending.events) != 0 || l.pending.lost != 0 {
		// Reports that no output has given out make a Tick due: at the
		// latest time after the zero time that a call was given, which has
		// come on a clock that does not run backwards, or one nanosecond
		// after the zero time when no call was given such a time.
		if since := l.latestSinceZero(); !since.IsZero() {
			return since
		}
		return untickedWake
	}
	if !l.ticked {
		return untickedWake
	}
	var next time.Time
	earliest := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	if l.current != nil {
		earliest(l.current.drv.Wake())
		if !l.tooFarSince.IsZero() {
			earliest(l.tooFarSince.Add(l.timeout()))
		}
		// The two deadlines of a Link with a Signer are timers while they
		// are armed, whatever time they hold: one at the zero time itself
		// is reported as the earliest time after it.
		if l.identityArmed {
			earliest(notZero(l.identityDue))
		}
		if l.keyedArmed && !l.keyAged {
			earliest(notZero(l.keyedUntil))
		}
	}
	for _, r := range l.retired {
		earliest(r.until)
	}
	for _, c := range l.candidates {
		earliest(c.expires)
	}
	// A held handshake's keys are destroyed when its time is up, not when
	// the Link is next called for another reason.
	for _, h := range l.held {
		earliest(h.until)
	}
	if a := l.attempt; a != nil {
		earliest(a.deadline)
		if a.gotAnswer {
			earliest(a.nextEcho)
		} else {
			earliest(a.nextResend)
		}
	}
	if l.probing {
		earliest(l.probeUntil)
		earliest(l.nextProbe)
	}
	if l.hintPending && l.current != nil && l.attempt == nil && !l.probing && !l.confirming {
		earliest(l.probeAllowed)
	}
	if l.confirming {
		earliest(l.confirmUntil)
		earliest(l.nextConfirm)
	}
	if l.rekeyHS != nil {
		earliest(l.rekeyNext)
	}
	// The next request is a timer while the Link seeks with no attempt,
	// once it was put somewhere, whatever time it holds: a seek begun at the
	// zero time puts it there, and it is reported as the earliest time after
	// it.
	if l.seeking && l.attempt == nil && l.needArmed {
		earliest(notZero(l.nextNeed))
	}
	return next
}

// untickedWake is what Wake reports for a Link that has not been ticked:
// one nanosecond after the zero time, which is the start of the year 1
// UTC. It has passed at every later time, as at every time time.Now
// returns; at the zero time, and at a time of a year before 1, it has not.
var untickedWake = time.Time{}.Add(time.Nanosecond)

// notZero returns t, or untickedWake, the earliest time after the zero
// time, where t is the zero time: Wake keeps the zero time for no timer,
// and a deadline that a simulated clock put exactly there is due from then
// on all the same.
func notZero(t time.Time) time.Time {
	if t.IsZero() {
		return untickedWake
	}
	return t
}

// Identities returns the two identity keys the Link is bound to, the Local
// and Peer of the options NewLink was given: public keys, which the Link
// holds as they were given. They are zero on a nil Link and after Zero.
func (l *Link) Identities() (local, peer ake.PublicIdentity) {
	if l == nil || l.linkState == nil {
		return ake.PublicIdentity{}, ake.PublicIdentity{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ake.PublicIdentity{}, ake.PublicIdentity{}
	}
	return l.opts.Local, l.opts.Peer
}

// Options returns the options NewLink was given, as it was given them: the
// two identity keys, which are public, the Driver and Channel options, and
// the Rand reader itself, with one exception: Signer is nil, since a signer
// holds a private key and the options are no way to reach it. So the Digest
// of what Options returns is that of options without a Signer, which is not
// the Link's own digest where it has one, and a Link made from it again
// needs the signer set anew. Driver.AAD is a copy, nil where NewLink was
// given nil and empty where it was given an empty slice, which the caller
// may change without changing the Link; the options cannot be changed
// through what Options returns. It is the zero LinkOptions on a nil Link
// and after Zero, as Status is.
func (l *Link) Options() LinkOptions {
	if l == nil || l.linkState == nil {
		return LinkOptions{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return LinkOptions{}
	}
	opts := l.opts
	opts.Driver.AAD = bytes.Clone(l.opts.Driver.AAD)
	opts.Signer = nil
	if l.rand != nil {
		opts.Rand = l.rand.reader
	}
	return opts
}

// Status returns a snapshot of the Link. Events are edge triggers; Status and
// Wake are the authority. It is the zero LinkStatus on a nil Link and after
// Zero.
//
// Status and Seal are given no time, and none of Status, Seal, ResetBackoff
// and Rebuild destroys an attempt, a candidate or a held handshake; with a
// Signer, ResetBackoff and Rebuild, which are given the time, destroy the
// replaced channels whose time has come, which a snapshot does not show. A
// snapshot can therefore show an attempt, or count a candidate, that is
// past its deadline: it is gone at the next Tick, or at the next call that
// is given the time and counts as something arriving, exactly one
// RekeyTimeout after it began or later: Receive, ReceiveHint,
// OfferHandshake, AcceptHandshake, StartChannel, CannotInitiate, Probe and
// StartRekey.
func (l *Link) Status() LinkStatus {
	if l == nil || l.linkState == nil {
		return LinkStatus{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return LinkStatus{}
	}
	s := LinkStatus{
		Attempt:    l.attempt != nil,
		Answered:   l.attempt != nil && l.attempt.gotAnswer,
		Candidates: len(l.candidates),
		Seeking:    l.seeking,
		Probing:    l.probing,
		Confirming: l.confirming,

		MaxSkip:      uint(l.maxSkip),
		ReplayWindow: uint(l.window),
	}
	if l.seeking && l.attempt == nil && !l.wanted {
		s.StartAfter = l.nextNeed
	}
	if c := l.current; c != nil {
		s.Up, s.Tag, s.Initiator = true, c.tag, c.initiator
		s.Epoch, _ = c.drv.Epoch()
		s.ReceiveEpoch, _ = c.drv.ReceiveEpoch()
		s.Rekeying = c.drv.Rekeying()
		s.NextSequence, _ = c.drv.NextSequence()
		s.ProbeAfter = l.probeAllowed
	}
	return s
}

// Zero destroys every channel, attempt and candidate and closes the Link.
// It is idempotent and a no-op on a nil Link.
func (l *Link) Zero() {
	if l == nil || l.linkState == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.zeroLocked()
}

// zeroLocked destroys the Link while the caller holds its lock.
func (l *Link) zeroLocked() {
	if l.closed {
		return
	}
	l.closed = true
	if l.current != nil {
		l.current.destroy()
		l.current = nil
	}
	l.destroyRetired()
	if l.attempt != nil {
		l.attempt.destroy()
		l.attempt = nil
	}
	for _, c := range l.candidates {
		c.destroy()
	}
	l.candidates = nil
	for _, h := range l.held {
		h.pending.Zero()
	}
	l.held = nil
	l.dead = nil
	l.rekeyHS = nil
	l.pending = linkReports{}
}
