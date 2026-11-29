// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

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
// responder whether a handshake is a rekey or replaces the channel.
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
	// reported.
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
// every later handshake.
func EstablishDriverLink(initiator, responder *Party, channelID string) (*DriverLink, error) {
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
	l := &DriverLink{
		initiator: initiator, responder: responder,
		channelID: channelID, appInfo: appInfo, aad: aad,
		now: time.Unix(1_800_000_000, 0),
	}
	if err := l.handshake(record.PurposeNewChannel); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (l *DriverLink) newDriver(session *ake.Session) (*record.Driver, error) {
	channel, err := record.NewChannel(session, record.ChannelOptions{})
	if err != nil {
		session.Zero()
		return nil, err
	}
	driver, err := record.NewDriver(channel, record.DriverOptions{
		ResendInterval: DriverResendInterval,
		RekeyTimeout:   DriverRekeyTimeout,
		AAD:            l.aad,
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
// it is told out of band.
func (l *DriverLink) handshake(purpose record.HandshakePurpose) error {
	initiatorSession, initial, err := l.initiator.initiateSession(l.responder.ID, l.appInfo)
	if err != nil {
		return err
	}
	nonce, ciphertext, err := record.SealHandshakePurpose(initiatorSession, purpose)
	if err != nil {
		initiatorSession.Zero()
		return err
	}
	wire, err := initial.Marshal()
	if err != nil {
		initiatorSession.Zero()
		return err
	}

	// The initiator applies its side first. A rekey it cannot start, because
	// one is in progress, leaves its Session unconsumed and sends nothing.
	switch purpose {
	case record.PurposeNewChannel:
		driver, err := l.newDriver(initiatorSession)
		if err != nil {
			return err
		}
		l.initiatorDriver.Zero()
		l.initiatorDriver = driver
		l.toInitiator, l.toResponder = nil, nil
	case record.PurposeRekey:
		out, err := l.initiatorDriver.StartRekey(l.now, initiatorSession)
		if err != nil {
			initiatorSession.Zero()
			return err
		}
		l.toResponder = append(l.toResponder, out.Send...)
	}

	if l.dropHandshakes > 0 {
		l.dropHandshakes--
		return nil
	}
	return l.acceptHandshake(wire, nonce, ciphertext)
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
		driver, err := l.newDriver(session)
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
// record.ErrRekeyState, before any handshake, while a rekey is in progress.
func (l *DriverLink) StartRekey() error {
	if l.initiatorDriver.Rekeying() {
		return record.ErrRekeyState
	}
	return l.handshake(record.PurposeRekey)
}

// Rebuild replaces both Drivers from a handshake marked as a new channel, as
// after a restart of either party or a record.DriverRebuildRequired event.
// Records still in flight belong to the old channel and are discarded.
//
// It replaces both ends in one step, which only this in-process link can
// do: it sees both parties and its handshake path loses and delays nothing.
// It is here to put a DriverLink back in working order for the rekey tests,
// and it is not a procedure for a deployment, where an endpoint that
// destroyed its channel because a handshake arrived could be made to do so
// by a delayed or repeated one. LinkPair shows the replacement as each
// endpoint carries it out by itself, with record.Link.
func (l *DriverLink) Rebuild() error {
	return l.handshake(record.PurposeNewChannel)
}

// DropNextHandshake makes the responder's half of the next handshake go
// missing, as when the message carrying it is lost.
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
