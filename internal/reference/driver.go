// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"fmt"
	"math"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// ErrRebuildIncomplete reports a DriverLink.Rebuild that replaced the
// initiator's Driver while the responder installed none: the pair is split
// until a Rebuild succeeds.
var ErrRebuildIncomplete = errors.New("reference: rebuild reached the initiator only")

// Timing of the Drivers a DriverLink creates.
const (
	DriverResendInterval = time.Second
	DriverRekeyTimeout   = 30 * time.Second
)

// DriverLink joins the record Drivers of two in-process parties by a path
// that can lose records, with a clock the caller advances. It stands in for
// what a deployment builds around record.Driver: a transport, a receive loop
// that passes every record to Driver.Receive and sends what comes back, a
// timer that calls Driver.Tick, and a handshake path that tells the
// responder whether a handshake is a rekey or replaces the channel. With
// DriverLinkOptions.Inband its Drivers also rekey in-band by themselves,
// over the same path, and the loop needs nothing more for it.
//
// Records sealed during one Advance are delivered by the next, so nothing
// arrives in the instant it was sent. A DriverLink is not safe for
// concurrent use.
type DriverLink struct {
	// Lose, when not nil, is asked once for every record about to be
	// delivered and drops the record when it returns true. toResponder is
	// the direction of travel.
	Lose func(toResponder bool) bool
	// Tap, when not nil, is shown every record an endpoint put in flight,
	// before Lose is consulted, as an observer on the path would see it. It
	// must not modify wire.
	Tap func(toResponder bool, wire []byte)

	initiator, responder *Party
	channelID            string
	appInfo              string
	aad                  []byte
	opts                 DriverLinkOptions

	initiatorDriver, responderDriver *record.Driver
	now                              time.Time
	toInitiator, toResponder         [][]byte
	dropHandshakes                   int

	injectedToInitiator, injectedToResponder [][]byte
}

// LinkReport is what one DriverLink.Advance observed.
type LinkReport struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// ToInitiator and ToResponder are the application plaintexts each
	// endpoint received, in order of delivery.
	ToInitiator, ToResponder [][]byte
	// InitiatorEvents and ResponderEvents are the rekey events each Driver
	// reported. With in-band rekeys these include
	// record.DriverInbandRekeyCompleted and record.DriverInbandRekeyAborted,
	// which ask nothing of the application: the Drivers run those rekeys by
	// themselves.
	InitiatorEvents, ResponderEvents []record.DriverEvent
	// Dropped counts records an endpoint refused, such as duplicates.
	Dropped int
	// NoChannel counts records that reached an endpoint which has no Driver
	// because it crashed. It is the only sign that endpoint has of a peer
	// still using the old channel.
	NoChannel int
}

// EstablishDriverLink performs a handshake marked as a new channel between
// the two parties and returns a link whose Drivers are built from it.
// initiator is the channel initiator for the life of the link: it starts
// every later handshake. Its Drivers run no in-band rekey.
func EstablishDriverLink(initiator, responder *Party, channelID string) (*DriverLink, error) {
	return EstablishDriverLinkWithOptions(initiator, responder, channelID, DriverLinkOptions{})
}

// driverAADBound returns the longest DriverOptions.AAD that record.NewDriver
// takes where an int holds at most maxInt, as its documentation states:
// 2^32 - 29 bytes on a 64-bit platform and 2^31 - 72 on a 32-bit one.
func driverAADBound(maxInt uint64) uint64 {
	return min(1<<32-29, maxInt-71)
}

// driverAADLimit is driverAADBound on this platform. Tests lower it to
// reach the refusal without an AAD of gigabytes.
var driverAADLimit = driverAADBound(math.MaxInt)

// DriverLinkOptions configures the Drivers of a DriverLink.
type DriverLinkOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Inband gives the Channel of every Driver the link builds its party's
	// identity as its in-band signer (record.ChannelOptions.Signer). The
	// Drivers then run in-band rekeys by themselves: the initiator's Driver
	// offers one when RekeyInterval or RekeyAfterRecords makes one due, and
	// the responder's answers it, with no handshake, no Party call and
	// nothing of the link's but the delivery of their frames. They report
	// each one with record.DriverInbandRekeyCompleted, or on the initiator
	// record.DriverInbandRekeyAborted, and Advance passes those on in its
	// report as it passes the other events. The third rekey in a row that
	// aborts, of either kind, is reported as record.DriverRebuildRequired
	// in its place, and Advance returns record.ErrRebuildRequired, as for
	// that event from any other cause. Rekeys from a handshake (StartRekey)
	// go on as without the option. A Driver built before a Party.Restart
	// keeps the identity that Restart zeroes, and its in-band rekeys fail:
	// Rebuild after a restart, as without the option.
	Inband bool
	// RekeyInterval and RekeyAfterRecords are those of record.DriverOptions,
	// passed to each Driver; zero gives the Driver's default, and
	// RekeyInterval must not be negative. They have effect only with
	// Inband.
	RekeyInterval     time.Duration
	RekeyAfterRecords uint64
}

// EstablishDriverLinkWithOptions is EstablishDriverLink with the options
// opts gives its Drivers, every Driver it builds later included. It refuses,
// with an error wrapping ake.ErrUsage, what record.NewDriver would refuse of
// the Drivers' options, before it makes the handshake, so that no one-time
// prekey is spent on a link that cannot be built: a negative RekeyInterval,
// and an AAD, which the parties' names and channelID make, longer than
// record.DriverOptions.AAD allows. The Drivers' other options are the link's
// own, which NewDriver takes.
func EstablishDriverLinkWithOptions(initiator, responder *Party, channelID string, opts DriverLinkOptions) (*DriverLink, error) {
	if opts.RekeyInterval < 0 {
		return nil, fmt.Errorf("%w: negative rekey interval", ake.ErrUsage)
	}
	if err := initiator.checkOpen(); err != nil {
		return nil, err
	}
	if err := responder.checkOpen(); err != nil {
		return nil, err
	}
	appInfo, aad, err := channelContext(initiator.ID, responder.ID, channelID)
	if err != nil {
		return nil, err
	}
	if uint64(len(aad)) > driverAADLimit {
		return nil, fmt.Errorf("%w: the link's AAD is %d bytes, maximum %d", ake.ErrUsage, len(aad), driverAADLimit)
	}
	l := &DriverLink{
		initiator: initiator, responder: responder,
		channelID: channelID, appInfo: appInfo, aad: aad, opts: opts,
		now: time.Unix(1_800_000_000, 0),
	}
	if _, err := l.handshake(record.PurposeNewChannel); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// newDriver builds a Driver from the Session of party, the end it belongs to.
func (l *DriverLink) newDriver(session *ake.Session, party *Party) (*record.Driver, error) {
	var channelOpts record.ChannelOptions
	if l.opts.Inband {
		channelOpts.Signer = party.identity
	}
	channel, err := record.NewChannel(session, channelOpts)
	if err != nil {
		session.Zero()
		return nil, err
	}
	driver, err := record.NewDriver(channel, record.DriverOptions{
		ResendInterval:    DriverResendInterval,
		RekeyTimeout:      DriverRekeyTimeout,
		AAD:               l.aad,
		RekeyInterval:     l.opts.RekeyInterval,
		RekeyAfterRecords: l.opts.RekeyAfterRecords,
	})
	if err != nil {
		channel.Zero()
		return nil, err
	}
	return driver, nil
}

// handshake runs one handshake from the channel initiator and applies it on
// both sides. The initiator states the purpose in the handshake's first
// record; the responder acts on the purpose it reads there, not on anything
// it is told out of band. split reports a handshake for a new channel that
// replaced the initiator's Driver and that the responder did not install,
// because DropNextHandshake lost it or the responder's half failed; err is
// the failure, if any.
func (l *DriverLink) handshake(purpose record.HandshakePurpose) (split bool, err error) {
	initiatorSession, initial, err := l.initiator.initiateSession(l.responder.ID, l.appInfo)
	if err != nil {
		return false, err
	}
	nonce, ciphertext, err := record.SealHandshakePurpose(initiatorSession, purpose)
	if err != nil {
		initiatorSession.Zero()
		return false, err
	}
	wire, err := initial.Marshal()
	if err != nil {
		initiatorSession.Zero()
		return false, err
	}

	// The initiator applies its side first. A rekey it cannot start, because
	// one is in progress, leaves its Session unconsumed and sends nothing.
	switch purpose {
	case record.PurposeNewChannel:
		driver, err := l.newDriver(initiatorSession, l.initiator)
		if err != nil {
			return false, err
		}
		l.initiatorDriver.Zero()
		l.initiatorDriver = driver
		l.toInitiator, l.toResponder = nil, nil
	case record.PurposeRekey:
		out, err := l.initiatorDriver.StartRekey(l.now, initiatorSession)
		if err != nil {
			initiatorSession.Zero()
			return false, err
		}
		l.toResponder = append(l.toResponder, out.Send...)
	}

	newChannel := purpose == record.PurposeNewChannel
	if l.dropHandshakes > 0 {
		l.dropHandshakes--
		return newChannel, nil
	}
	if err := l.acceptHandshake(wire, nonce, ciphertext); err != nil {
		return newChannel, err
	}
	return false, nil
}

// acceptHandshake is the responder's handling of a handshake that arrived
// for this channel.
func (l *DriverLink) acceptHandshake(wire, nonce, ciphertext []byte) error {
	initial, err := ake.UnmarshalInitialMessage(wire)
	if err != nil {
		return err
	}
	pending, err := l.responder.acceptSession(initial, l.appInfo)
	if err != nil {
		return err
	}
	session, purpose, err := record.OpenHandshakePurpose(pending, nonce, ciphertext)
	pending.Zero()
	if err != nil {
		return err
	}
	switch purpose {
	case record.PurposeNewChannel:
		driver, err := l.newDriver(session, l.responder)
		if err != nil {
			return err
		}
		l.responderDriver.Zero()
		l.responderDriver = driver
	case record.PurposeRekey:
		if l.responderDriver == nil {
			session.Zero()
			return fmt.Errorf("reference: rekey handshake for a channel the responder does not have")
		}
		out, err := l.responderDriver.AddHandshake(l.now, session)
		if err != nil {
			// The responder tells nobody; the initiator's attempt times out.
			session.Zero()
			return nil
		}
		l.toInitiator = append(l.toInitiator, out.Send...)
	}
	return nil
}

// StartRekey performs a handshake marked as a rekey and gives each Driver
// its half. The rekey then proceeds through Advance. It returns
// record.ErrRekeyState, before any handshake, while the initiator's Driver
// reports Rekeying: from the start of an attempt of either kind until it
// completes or aborts there, although record.Driver.StartRekey would
// withdraw an in-band attempt that has not activated and start this one.
// DriverLink.Rekeying, which also asks the responder's Driver, can be true
// when this check passes, as while the responder stays committed to an
// attempt that the initiator aborted; the next attempt's confirmation
// releases it.
func (l *DriverLink) StartRekey() error {
	if l.initiatorDriver.Rekeying() {
		return record.ErrRekeyState
	}
	_, err := l.handshake(record.PurposeRekey)
	return err
}

// Rebuild replaces both Drivers from a handshake marked as a new channel, as
// after a restart of either party or a record.DriverRebuildRequired event.
// Records still in flight belong to the old channel and are discarded.
//
// It replaces both ends in one call, which only this in-process link can
// do: it sees both parties, and its handshake path delays nothing. The
// initiator's Driver is replaced first. Where the responder then installs
// nothing, because DropNextHandshake lost the handshake or the responder's
// half failed, the pair is split, and Rebuild returns ErrRebuildIncomplete,
// wrapping the responder's error where there is one; a later Rebuild that
// returns nil puts the pair back together. A failure before the initiator's
// Driver is replaced leaves both Drivers as they were and is returned as it
// is. Rebuild is here to put a DriverLink back in working order for the
// rekey tests, and it is not a procedure for a deployment, where an endpoint
// that destroyed its channel because a handshake arrived could be made to do
// so by a delayed or repeated one. LinkPair shows the replacement as each
// endpoint carries it out by itself, with record.Link.
func (l *DriverLink) Rebuild() error {
	split, err := l.handshake(record.PurposeNewChannel)
	switch {
	case split && err != nil:
		return fmt.Errorf("%w: %w", ErrRebuildIncomplete, err)
	case split:
		return ErrRebuildIncomplete
	default:
		return err
	}
}

// DropNextHandshake makes the responder's half of the next handshake go
// missing, as when the message carrying it is lost. For a rekey the
// initiator's attempt then ends at its timeout; for a Rebuild the pair is
// split, which Rebuild reports with ErrRebuildIncomplete.
func (l *DriverLink) DropNextHandshake() { l.dropHandshakes++ }

// Send seals plaintext as application data at one endpoint and puts the
// record in flight.
func (l *DriverLink) Send(fromInitiator bool, plaintext []byte) error {
	from, queue := l.responderDriver, &l.toInitiator
	if fromInitiator {
		from, queue = l.initiatorDriver, &l.toResponder
	}
	wire, err := from.Seal(plaintext)
	if err != nil {
		return err
	}
	*queue = append(*queue, wire)
	return nil
}

// Inject puts wire in flight toward one endpoint as an attacker on the path
// would: a replayed, reflected, altered or invented record. It is delivered
// by the next Advance without consulting Lose or Tap.
func (l *DriverLink) Inject(toResponder bool, wire []byte) {
	if toResponder {
		l.injectedToResponder = append(l.injectedToResponder, wire)
	} else {
		l.injectedToInitiator = append(l.injectedToInitiator, wire)
	}
}

// Crash discards one endpoint's Driver as a process that died would lose it,
// with no notice to the peer. Records still in flight stay in flight. The
// endpoint drops everything it receives until Rebuild gives it a Driver
// again; pair it with Party.Restart to model a restarted process.
func (l *DriverLink) Crash(initiator bool) {
	if initiator {
		l.initiatorDriver.Zero()
		l.initiatorDriver = nil
		return
	}
	l.responderDriver.Zero()
	l.responderDriver = nil
}

// Advance moves the clock forward by d, delivers the records in flight
// except those Lose drops, and runs both Drivers' timers. It returns
// record.ErrRebuildRequired when a Driver reports that the pair must be
// rebuilt.
func (l *DriverLink) Advance(d time.Duration) (LinkReport, error) {
	l.now = l.now.Add(d)
	var report LinkReport
	inFlightToResponder, inFlightToInitiator := l.toResponder, l.toInitiator
	l.toResponder, l.toInitiator = nil, nil

	apply := func(toResponder bool, out record.DriverOutput) {
		plaintexts, events, reply := &report.ToInitiator, &report.InitiatorEvents, &l.toResponder
		if toResponder {
			plaintexts, events, reply = &report.ToResponder, &report.ResponderEvents, &l.toInitiator
		}
		if out.Delivered {
			*plaintexts = append(*plaintexts, out.Plaintext)
		}
		if out.Event != record.DriverNoEvent {
			*events = append(*events, out.Event)
		}
		*reply = append(*reply, out.Send...)
	}
	deliver := func(toResponder, injected bool, records [][]byte) error {
		driver := l.initiatorDriver
		if toResponder {
			driver = l.responderDriver
		}
		for _, wire := range records {
			if !injected {
				if l.Tap != nil {
					l.Tap(toResponder, wire)
				}
				if l.Lose != nil && l.Lose(toResponder) {
					continue
				}
			}
			if driver == nil {
				// A crashed endpoint has no channel to open the record with.
				report.NoChannel++
				continue
			}
			// Receive fails only when the Driver itself can no longer be
			// used. A record it does not accept is reported in the output.
			out, err := driver.Receive(l.now, wire)
			if err != nil {
				return err
			}
			if out.Dropped != nil {
				report.Dropped++
			}
			// The output counts whether or not the record was dropped: a
			// dropped record can still draw a retransmission.
			apply(toResponder, out)
		}
		return nil
	}
	injectedToResponder, injectedToInitiator := l.injectedToResponder, l.injectedToInitiator
	l.injectedToResponder, l.injectedToInitiator = nil, nil
	for _, batch := range []struct {
		toResponder, injected bool
		records               [][]byte
	}{
		{true, false, inFlightToResponder},
		{true, true, injectedToResponder},
		{false, false, inFlightToInitiator},
		{false, true, injectedToInitiator},
	} {
		if err := deliver(batch.toResponder, batch.injected, batch.records); err != nil {
			return report, err
		}
	}
	for _, toResponder := range []bool{false, true} {
		driver := l.initiatorDriver
		if toResponder {
			driver = l.responderDriver
		}
		if driver == nil {
			continue
		}
		out, err := driver.Tick(l.now)
		if err != nil {
			return report, err
		}
		apply(toResponder, out)
		if out.Event == record.DriverRebuildRequired {
			return report, record.ErrRebuildRequired
		}
	}
	return report, nil
}

// Rekeying reports whether either endpoint has a rekey in progress.
func (l *DriverLink) Rekeying() bool {
	return l.initiatorDriver.Rekeying() || l.responderDriver.Rekeying()
}

// InFlight reports how many records are waiting to be delivered.
func (l *DriverLink) InFlight() int { return len(l.toInitiator) + len(l.toResponder) }

// Epochs returns the sending and receiving epoch of each endpoint.
func (l *DriverLink) Epochs() (initiatorSend, initiatorReceive, responderSend, responderReceive uint32, err error) {
	if initiatorSend, err = l.initiatorDriver.Epoch(); err != nil {
		return 0, 0, 0, 0, err
	}
	if initiatorReceive, err = l.initiatorDriver.ReceiveEpoch(); err != nil {
		return 0, 0, 0, 0, err
	}
	if responderSend, err = l.responderDriver.Epoch(); err != nil {
		return 0, 0, 0, 0, err
	}
	if responderReceive, err = l.responderDriver.ReceiveEpoch(); err != nil {
		return 0, 0, 0, 0, err
	}
	return initiatorSend, initiatorReceive, responderSend, responderReceive, nil
}

// Close scrubs both Drivers.
func (l *DriverLink) Close() {
	l.initiatorDriver.Zero()
	l.responderDriver.Zero()
}

// InitiatorID returns the name of the party that is this link's channel
// initiator.
func (l *DriverLink) InitiatorID() string { return l.initiator.ID }
