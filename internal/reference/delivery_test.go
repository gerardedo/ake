// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"container/heap"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// deliveryPath is how the simulated path treats what it carries, outside a
// cut: it loses, duplicates and delays, and so reorders.
type deliveryPath struct {
	Loss, Dup          float64
	MinDelay, MaxDelay time.Duration
}

type deliveryPacket struct {
	at   time.Time
	n    uint64 // order of sending, which decides between equal times
	to   int
	kind linkItemKind
	data []byte
}

type deliveryPackets []deliveryPacket

func (p deliveryPackets) Len() int { return len(p) }
func (p deliveryPackets) Less(i, j int) bool {
	if !p[i].at.Equal(p[j].at) {
		return p[i].at.Before(p[j].at)
	}
	return p[i].n < p[j].n
}
func (p deliveryPackets) Swap(i, j int) { p[i], p[j] = p[j], p[i] }
func (p *deliveryPackets) Push(x any)   { *p = append(*p, x.(deliveryPacket)) }
func (p *deliveryPackets) Pop() any {
	old := *p
	x := old[len(old)-1]
	*p = old[:len(old)-1]
	return x
}

// deliveryEnd is one application: a party, its Link, its Delivery, and what
// it does with their outputs.
type deliveryEnd struct {
	party   *Party
	link    *record.Link
	d       *Delivery
	started bool
	// slow gives this end's Link other durations than its peer's.
	slow bool
	// paused: the end's process is stopped (pause). It makes no call, and
	// what arrives for it waits in inbox, in the order it arrived.
	paused bool
	inbox  []deliveryPacket

	pending [][]byte // refused by a full queue, to be offered again
	refused int
	sent    uint64 // messages the application has for the peer, so far
	got     uint64 // messages of the peer's handed to the application
	gotAt   time.Time
	// firstGot is when the first message was delivered since it was cleared.
	firstGot time.Time

	heard   time.Time // when a record of the peer's last opened
	probeAt time.Time
	spent   int // Probe refused with ErrProbeSpent

	stalls   [3]int
	probes   int // Probe called because of a stall
	rebuilds int // Rebuild called because of a stall
	// stall is what the application kept of the last report of nothing
	// acknowledged.
	stall deliveryStallReport

	events []record.LinkEvent
	// handshakes counts the handshakes this end performed because its Link
	// asked for one: each reserved one of the peer's one-time prekeys.
	handshakes int
	frames     int // frames this end put on the record path
	own        int // those of them that are the Delivery's, a frame sent again included
	// records, when it is not nil, collects the frames the Delivery itself
	// sealed: a frame sent again is the same bytes, and counts once.
	records map[string]struct{}

	// For the bound on silence: when the Delivery last made progress,
	// reported a stall, or had nothing to do.
	progressAt time.Time
	progressed uint64

	// A Delivery that was lost, here or at the peer (lose).
	peerRestarts int // outputs with PeerRestarted
	unconfirmed  int // their Unconfirmed, added up
	// gap: the peer's lost Delivery took messages with it, so the next one
	// handed over may be a later one.
	gap bool
	// again: this end's Delivery is a new one, so the first message handed
	// over may be one its lost Delivery handed over before, and not one
	// before againFrom, which the peer had acknowledged by then.
	again     bool
	againFrom uint64
	repeated  int // messages handed over a second time, by a new Delivery
	// unreported: the peer's Delivery was lost and this end has not said so
	// yet.
	unreported bool
	// first is the number of the first message this end's Delivery took:
	// the messages its application had passed to the Deliveries before it.
	first uint64
	// offered holds every message this end's application offered, by
	// number, when the net is strict.
	offered map[uint64][]byte
}

func (e *deliveryEnd) count(event record.LinkEvent) int {
	n := 0
	for _, have := range e.events {
		if have == event {
			n++
		}
	}
	return n
}

// deliveryNet joins two applications by a record path and a handshake path
// with one fake clock. Everything is driven by the times the Deliveries
// report in Wake and the times at which packets arrive.
type deliveryNet struct {
	t    *testing.T
	rng  *rand.Rand
	now  time.Time
	ends [2]*deliveryEnd
	opts DeliveryOptions
	path deliveryPath

	appInfo string
	aad     []byte

	// cut[i] loses everything on its way to end i, on both paths.
	cut [2]bool
	// cutHandshakes loses everything on the handshake path, hints included.
	cutHandshakes bool
	// probe has each application call Link.Probe when it has not heard from
	// the peer for ten seconds.
	probe bool
	// tests has each application test its channel at every report of
	// nothing acknowledged, as DeliveryUnacknowledged states it for an
	// application that chose to (stalled). Without it the applications
	// wait, which is what the documentation tells them to do.
	tests bool
	// hold, when it is set, is shown everything on its way to the path and
	// says whether the path gets it.
	hold func(to int, kind linkItemKind, data []byte) bool
	// handed, when it is set, is given every output of a Delivery in place
	// of act's own account of the messages handed over.
	handed func(i int, out DeliveryOutput)
	// seen, when it is set, is shown every output of a Delivery before act
	// carries it out.
	seen func(i int, out DeliveryOutput)
	// channel is the Channel options every Link of the two ends is made
	// with: the zero value, which gives the defaults, unless a test sets it
	// before the ends start.
	channel record.ChannelOptions
	// inband gives every Link of the two ends its party's identity as its
	// in-band signer, and rekeyInterval as its Driver's RekeyInterval, when
	// a test sets it before the ends start.
	inband        bool
	rekeyInterval time.Duration
	// strict, set by a test before any message is offered, has act fail on
	// PeerRestarted and require each message handed over to be the whole
	// message the peer offered under the next number, byte for byte: for
	// tests in which neither end makes a new Delivery.
	strict bool

	packets deliveryPackets
	sentN   uint64
}

const deliveryProbeSilence = 10 * time.Second

func newDeliveryNet(t *testing.T, seed uint64, opts DeliveryOptions, path deliveryPath) *deliveryNet {
	t.Helper()
	dir := NewDirectory()
	alice, bob := newTestParty(t, "alice", dir), newTestParty(t, "bob", dir)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Party{alice, bob} {
		if err := p.Publish(32); err != nil {
			t.Fatal(err)
		}
	}
	appInfo, aad, err := channelContext("alice", "bob", "delivery")
	if err != nil {
		t.Fatal(err)
	}
	n := &deliveryNet{
		t: t, rng: rand.New(rand.NewPCG(seed, 11)), now: time.Unix(1_800_000_000, 0),
		opts: opts, path: path, appInfo: appInfo, aad: aad,
	}
	// The first end is the one with the lower identity key, whose Link
	// decides between crossed channels and asks first: the keys are new in
	// every run, and a seed must give the same run every time.
	if a, b := alice.PublicIdentity(), bob.PublicIdentity(); bytes.Compare(a[:], b[:]) > 0 {
		alice, bob = bob, alice
	}
	n.ends = [2]*deliveryEnd{{party: alice}, {party: bob}}
	t.Cleanup(func() {
		for _, e := range n.ends {
			e.link.Zero()
		}
	})
	return n
}

// boot gives end i a new Link, as at its start and when an application
// replaces its Link within one process. The Delivery is kept and passed
// the new Link with SetLink.
func (n *deliveryNet) boot(i int) {
	n.t.Helper()
	e := n.ends[i]
	opts := record.LinkOptions{
		Driver: record.DriverOptions{
			ResendInterval: DriverResendInterval,
			RekeyTimeout:   DriverRekeyTimeout,
			AAD:            n.aad,
		},
		Channel: n.channel,
		Local:   e.party.PublicIdentity(),
		Peer:    n.ends[1-i].party.PublicIdentity(),
		// The Link's delays are drawn from the schedule's own generator, so
		// that a seed gives the same run every time.
		Rand: rand.NewChaCha8([32]byte{byte(i), byte(n.rng.Uint32())}),
	}
	if e.slow {
		opts.Driver.ResendInterval, opts.Driver.RekeyTimeout = 2*DriverResendInterval, 2*DriverRekeyTimeout
	}
	if n.inband {
		opts.Signer = e.party.identity
		opts.Driver.RekeyInterval = n.rekeyInterval
	}
	link, err := record.NewLink(opts)
	if err != nil {
		n.t.Fatal(err)
	}
	e.link.Zero()
	e.link = link
	if e.d == nil {
		e.d, err = NewDelivery(link, n.opts)
	} else {
		err = e.d.SetLink(link)
	}
	if err != nil {
		n.t.Fatal(err)
	}
	e.started = true
	e.heard, e.progressAt = n.now, n.now
	out, err := e.d.Tick(n.now)
	if err != nil {
		n.t.Fatal(err)
	}
	n.act(i, out)
}

// lose replaces end i's Delivery by a new one, as a restart of its process
// does. link says whether the end has a new Link too; without it
// the frames of the lost Delivery and of the new one share a channel.
func (n *deliveryNet) lose(i int, link bool) {
	n.t.Helper()
	e := n.ends[i]
	peer := n.ends[1-i]
	e.again, e.againFrom = true, peer.first+peer.d.Status().Acknowledged
	peer.unreported = true
	e.d, e.first = nil, e.sent-uint64(len(e.pending))
	if link {
		n.boot(i)
		return
	}
	d, err := NewDelivery(e.link, n.opts)
	if err != nil {
		n.t.Fatal(err)
	}
	e.d, e.progressAt, e.progressed = d, n.now, 0
	out, err := d.Tick(n.now)
	if err != nil {
		n.t.Fatal(err)
	}
	n.act(i, out)
}

// transmit puts one item on the path toward end to.
func (n *deliveryNet) transmit(to int, kind linkItemKind, data []byte) {
	if n.hold != nil && !n.hold(to, kind, data) {
		return
	}
	if n.cut[to] || (kind != linkItemFrame && n.cutHandshakes) || n.rng.Float64() < n.path.Loss {
		return
	}
	copies := 1
	if n.rng.Float64() < n.path.Dup {
		copies = 2
	}
	for range copies {
		delay := n.path.MinDelay
		if span := n.path.MaxDelay - n.path.MinDelay; span > 0 {
			delay += time.Duration(n.rng.Int64N(int64(span)))
		}
		n.sentN++
		heap.Push(&n.packets, deliveryPacket{at: n.now.Add(delay), n: n.sentN, to: to, kind: kind, data: data})
	}
}

// initiate performs one handshake from end i and seals its first record
// with the end's Link.SealPurpose, returning the tag the record carries.
// Both parties are there, trust each other and publish prekeys, so no step
// of it has an error to expect: any one fails the test.
func (n *deliveryNet) initiate(i int, purpose record.HandshakePurpose) (*ake.Session, []byte, record.ChannelTag) {
	n.t.Helper()
	e, peer := n.ends[i], n.ends[1-i]
	left, err := e.party.dir.OneTimeKeyCount(peer.party.ID)
	if err != nil {
		n.t.Fatalf("the peer's one-time prekeys: %v", err)
	}
	if left == 0 {
		// The peer's one-time prekeys ran out. It publishes more, as its
		// replenishment would have by this time.
		if err := peer.party.Publish(32); err != nil {
			n.t.Fatalf("publishing more one-time prekeys: %v", err)
		}
	}
	session, initial, err := e.party.initiateSession(peer.party.ID, n.appInfo)
	if err != nil {
		n.t.Fatalf("a handshake from end %d: %v", i, err)
	}
	nonce, ciphertext, tag, err := e.link.SealPurpose(session, purpose)
	if err != nil {
		n.t.Fatalf("the first record of a handshake from end %d: %v", i, err)
	}
	wire, err := encodeLinkHandshake(initial, nonce, ciphertext)
	if err != nil {
		n.t.Fatalf("encoding a handshake from end %d: %v", i, err)
	}
	return session, wire, tag
}

// act carries out what a Delivery call asked for.
func (n *deliveryNet) act(i int, out DeliveryOutput) {
	e := n.ends[i]
	if n.seen != nil {
		n.seen(i, out)
	}
	for k, frame := range out.Send {
		e.frames++
		// The Link's frames come first in the output.
		if k >= out.linkFrames {
			e.own++
			if e.records != nil {
				e.records[string(frame)] = struct{}{}
			}
		}
		n.transmit(1-i, linkItemFrame, frame)
	}
	if out.PeerRestarted {
		if n.strict {
			n.t.Fatalf("end %d reported PeerRestarted, and neither end made a new Delivery", i)
		}
		e.peerRestarts++
		e.unconfirmed += out.Unconfirmed
		e.gap, e.unreported = true, false
	}
	delivered := out.Delivered
	if n.handed != nil {
		n.handed(i, out)
		delivered = nil
	}
	for _, message := range delivered {
		if len(message) < 8 {
			n.t.Fatalf("end %d was handed message %x, which has no number", i, message)
		}
		number := binary.BigEndian.Uint64(message)
		if want, ok := n.ends[1-i].offered[number]; n.strict && (number != e.got || !ok || !bytes.Equal(message, want)) {
			n.t.Fatalf("end %d was handed message %x, want message %d, %x", i, message, e.got, n.ends[1-i].offered[e.got])
		}
		switch {
		case number == e.got:
		case e.gap && number > e.got:
			// What the peer's lost Delivery had taken and not delivered.
		case e.again && number < e.got && number >= e.againFrom:
			// What the peer had sent and not seen acknowledged.
			e.repeated += int(e.got - number)
		default:
			n.t.Fatalf("end %d was handed message %x, want number %d: not once and in order", i, message, e.got)
		}
		e.gap, e.again = false, false
		e.got = number + 1
		e.gotAt = n.now
		if e.firstGot.IsZero() {
			e.firstGot = n.now
		}
	}
	if out.Link.Opened {
		e.heard = n.now
	}
	if out.Stalled != DeliveryNotStalled {
		e.stalls[out.Stalled]++
		e.progressAt = n.now
	}
	n.actLink(i, out.Link, false)
	if out.Stalled == DeliveryUnacknowledged && n.tests {
		n.stalled(i)
	}
}

// stalled is what an application that chose to test its channel does when
// its Delivery reports nothing acknowledged, exactly as the documentation
// of DeliveryUnacknowledged states it and no stricter. An application that
// did not choose to does nothing at a report, and act does not call this.
// At a report it reads the Link's status and
// calls Link.Rebuild when the four conditions hold: the report before came
// from the same Delivery with the same Acknowledged; Link.Probe, called at
// that report, returned nil; the channel has the tag it had then; and the
// Link is up and not probing, seeking or confirming. At every other report
// it calls Link.Probe, whatever the status shows, and keeps the Delivery,
// the count, the tag and whether the error was nil for the next one.
func (n *deliveryNet) stalled(i int) {
	e := n.ends[i]
	acked := e.d.Status().Acknowledged
	status := e.link.Status()
	if e.stall.rebuild(e.d, acked, status) {
		// No probe is called at this report, so the next one cannot call
		// Rebuild.
		e.stall = deliveryStallReport{}
		e.rebuilds++
		n.rebuild(i)
		return
	}
	// Probe is called without looking at the status, so every refusal it
	// has may come back: the Link lost its channel within this very call;
	// an attempt of its own is in flight; its limit holds the probe back;
	// or the echoes the peer left unanswered used up what the channel
	// allows.
	err := n.callProbe(i, "Probe at a report of nothing acknowledged", append([]error{record.ErrNoChannel}, deliveryProbeRefusals...)...)
	if err == nil {
		e.probes++
	}
	e.stall = deliveryStallReport{of: e.d, acknowledged: acked, tag: status.Tag, probed: err == nil}
}

// deliveryStallReport is what an application keeps of one report of nothing
// acknowledged for the next: the Delivery that made it, its count of
// acknowledged messages, the tag of the Link's channel, and whether
// Link.Probe, called at that report, returned nil.
type deliveryStallReport struct {
	of           *Delivery
	acknowledged uint64
	tag          record.ChannelTag
	probed       bool
}

// rebuild is the test of DeliveryUnacknowledged: whether the application
// calls Link.Rebuild at a report made by d with this count of acknowledged
// messages and this status of the Link, r being what it kept of the report
// before.
func (r deliveryStallReport) rebuild(d *Delivery, acknowledged uint64, status record.LinkStatus) bool {
	return r.of == d && r.acknowledged == acknowledged && r.probed && r.tag == status.Tag &&
		status.Up && !status.Probing && !status.Seeking && !status.Confirming
}

// deliveryProbeRefusals are the errors of Link.Probe that an application
// meets when it probes a Link that has a channel without looking at what
// the Link is doing: a channel attempt of the Link's own is in flight, since
// a probe that failed made it seek; the limit of one probe per rekey
// timeout, or the delay failed probes left, holds this one back; or the
// peer left as many echoes unanswered as the channel allows.
var deliveryProbeRefusals = []error{record.ErrAttemptPending, record.ErrProbeLimited, record.ErrProbeSpent}

// unexpected fails the test for an error of a Link's that is none of those
// the caller expects of that call at that place. A nil error is expected
// everywhere.
func (n *deliveryNet) unexpected(err error, call string, expected ...error) {
	n.t.Helper()
	if err == nil {
		return
	}
	for _, want := range expected {
		if errors.Is(err, want) {
			return
		}
	}
	n.t.Fatalf("%s at %v: %v, which is none of the errors expected there (%v)", call, n.now.Format("15:04:05.000"), err, expected)
}

// callProbe has end i's application call Link.Probe, acts on the output and
// returns the error, which must be nil or one of expected.
func (n *deliveryNet) callProbe(i int, call string, expected ...error) error {
	n.t.Helper()
	out, err := n.ends[i].link.Probe(n.now)
	n.unexpected(err, call, expected...)
	if err == nil {
		n.actLink(i, out, true)
	}
	return err
}

// rebuild has end i's application call Link.Rebuild, which a Link that is
// not closed never refuses.
func (n *deliveryNet) rebuild(i int) {
	n.t.Helper()
	out, err := n.ends[i].link.Rebuild(n.now)
	n.unexpected(err, "Rebuild")
	n.actLink(i, out, true)
}

// actLink carries out what a Link asked for. frames says whether its Send
// is still to be sent: a Delivery's output has it already.
func (n *deliveryNet) actLink(i int, out record.LinkOutput, frames bool) {
	e := n.ends[i]
	e.events = append(e.events, out.Events...)
	if frames {
		for _, frame := range out.Send {
			e.frames++
			n.transmit(1-i, linkItemFrame, frame)
		}
	}
	for _, handshake := range out.SendHandshake {
		n.transmit(1-i, linkItemHandshake, handshake)
	}
	if out.SendHint {
		n.transmit(1-i, linkItemHint, nil)
	}
	if !out.NeedHandshake {
		return
	}
	session, wire, _ := n.initiate(i, record.PurposeNewChannel)
	e.handshakes++
	// The Link asked in this very output, and nothing was passed to it
	// since: it wants the attempt and has none in flight.
	started, err := e.link.StartChannel(n.now, session, wire)
	if err != nil {
		session.Zero()
		n.unexpected(err, "StartChannel in answer to NeedHandshake")
		return
	}
	n.actLink(i, started, true)
}

// receive is an end's handling of one item that arrived.
func (n *deliveryNet) receive(i int, packet deliveryPacket) {
	e := n.ends[i]
	switch packet.kind {
	case linkItemFrame:
		out, err := e.d.Receive(n.now, packet.data)
		if err != nil {
			n.t.Fatal(err)
		}
		n.act(i, out)
	case linkItemHint:
		out, err := e.link.ReceiveHint(n.now)
		n.unexpected(err, "ReceiveHint")
		n.actLink(i, out, true)
	case linkItemHandshake:
		initial, nonce, ciphertext, err := decodeLinkHandshake(packet.data)
		if err != nil {
			n.t.Fatal(err)
		}
		digest, err := initial.Digest()
		if err != nil {
			n.t.Fatal(err)
		}
		// A Link that holds as many candidates as it keeps, or took eight
		// handshakes within a quarter of a rekey timeout, refuses the next.
		out, err := e.link.OfferHandshake(n.now, digest, nonce, ciphertext)
		n.unexpected(err, "OfferHandshake", record.ErrNotAdmitted)
		n.actLink(i, out, true)
		if err != nil || out.Known {
			return
		}
		// One refusal remains for a handshake of the peer's that the Link
		// admitted: a copy of one accepted before, whose one-time prekey is
		// spent, arriving after the Link stopped knowing its digest.
		pending, err := e.party.acceptSession(initial, n.appInfo)
		n.unexpected(err, "accepting a handshake the Link admitted", ake.ErrAuthentication)
		if err != nil {
			return
		}
		out, consumed, err := e.link.AcceptHandshake(n.now, pending, digest, nonce, ciphertext)
		if !consumed {
			pending.Zero()
		}
		// The Link admitted the handshake a moment ago, and the first record
		// names its purpose. Two refusals remain, both of a rekey handshake:
		// its channel was replaced while it was on the path, or this end's
		// own attempt at a new channel is in flight.
		n.unexpected(err, "AcceptHandshake", record.ErrNoChannel, record.ErrAttemptPending)
		if err == nil {
			n.actLink(i, out, true)
		}
	}
}

// pause stops end i's process without losing its memory: until resume the
// end makes no call, and what arrives for it queues up.
func (n *deliveryNet) pause(i int) { n.ends[i].paused = true }

// resume starts end i's process again. The application passes what queued
// up to Receive, and to the handshake calls, in the order it arrived and
// before any Tick, as the documentation of Delivery and of record.Link
// tells it to; the timers that came due meanwhile run at the next advance.
// It returns how many frames of the record path had queued up.
func (n *deliveryNet) resume(i int) (frames int) {
	n.t.Helper()
	e := n.ends[i]
	inbox := e.inbox
	e.paused, e.inbox = false, nil
	for _, packet := range inbox {
		if packet.kind == linkItemFrame {
			frames++
		}
		n.receive(i, packet)
	}
	// The bound on silence that advance checks counts from here.
	e.progressAt = n.now
	return frames
}

// offer gives end i's application one more message for the peer.
func (n *deliveryNet) offer(i int) {
	e := n.ends[i]
	if e.paused {
		// A stopped process has no message for its peer.
		return
	}
	message := make([]byte, 8, 24)
	binary.BigEndian.PutUint64(message, e.sent)
	message = append(message, "reference message"[:n.rng.IntN(17)]...)
	if n.strict {
		if e.offered == nil {
			e.offered = make(map[uint64][]byte)
		}
		e.offered[e.sent] = bytes.Clone(message)
	}
	e.sent++
	e.pending = append(e.pending, message)
	n.flush(i)
}

// flush passes the Delivery what the application holds, until the queue is
// full.
func (n *deliveryNet) flush(i int) {
	e := n.ends[i]
	for e.started && len(e.pending) > 0 {
		out, err := e.d.Send(n.now, e.pending[0])
		if errors.Is(err, ErrDeliveryQueueFull) {
			e.refused++
			return
		}
		if err != nil {
			n.t.Fatal(err)
		}
		e.pending = e.pending[1:]
		n.act(i, out)
	}
}

// probeDue is when end i's application next calls Probe, or the zero time.
func (n *deliveryNet) probeDue(e *deliveryEnd) time.Time {
	if !n.probe || !e.link.Status().Up {
		return time.Time{}
	}
	due := e.heard.Add(deliveryProbeSilence)
	if e.probeAt.After(due) {
		due = e.probeAt
	}
	return due
}

// advance moves the clock forward by d, running every arrival and every
// timer on the way at its own time.
func (n *deliveryNet) advance(d time.Duration) {
	n.t.Helper()
	target := n.now.Add(d)
	for i, e := range n.ends {
		if !e.started {
			n.boot(i)
		}
	}
	bound := n.ends[0].d.opts.StallAfter + time.Second
	for spins := 0; ; spins++ {
		next := target
		earliest := func(t time.Time) {
			if !t.IsZero() && t.Before(next) {
				next = t
			}
		}
		if len(n.packets) > 0 {
			earliest(n.packets[0].at)
		}
		for _, e := range n.ends {
			if e.paused {
				continue
			}
			earliest(e.d.Wake())
			earliest(n.probeDue(e))
		}
		if next.After(n.now) {
			n.now, spins = next, 0
		} else if spins > 10000 {
			a, b := n.ends[0], n.ends[1]
			n.t.Fatalf("the clock does not move: wakes %v and %v at %v, statuses %+v and %+v",
				a.d.Wake(), b.d.Wake(), n.now, a.link.Status(), b.link.Status())
		}
		busy := false
		for len(n.packets) > 0 && !n.packets[0].at.After(n.now) {
			packet := heap.Pop(&n.packets).(deliveryPacket)
			if e := n.ends[packet.to]; e.paused {
				e.inbox = append(e.inbox, packet)
				continue
			}
			n.receive(packet.to, packet)
			busy = true
		}
		for i, e := range n.ends {
			if e.paused {
				continue
			}
			if wake := e.d.Wake(); !wake.IsZero() && !wake.After(n.now) {
				out, err := e.d.Tick(n.now)
				if err != nil {
					n.t.Fatal(err)
				}
				n.act(i, out)
				busy = true
			}
			if due := n.probeDue(e); !due.IsZero() && !due.After(n.now) {
				e.probeAt = n.now.Add(deliveryProbeSilence)
				// probeDue asks only while the Link has a channel.
				if err := n.callProbe(i, "Probe after ten seconds of silence", deliveryProbeRefusals...); errors.Is(err, record.ErrProbeSpent) {
					e.spent++
				}
				busy = true
			}
			n.flush(i)
			// The bound: while messages wait, the Delivery acknowledges
			// some or reports a stall at least every StallAfter.
			status := e.d.Status()
			if status.Queued == 0 || status.Acknowledged != e.progressed {
				e.progressAt, e.progressed = n.now, status.Acknowledged
			} else if silent := n.now.Sub(e.progressAt); silent > bound {
				n.t.Fatalf("end %d: %d messages wait, none acknowledged and no stall reported for %v", i, status.Queued, silent)
			}
		}
		if !busy && !n.now.Before(target) {
			return
		}
	}
}

// traffic offers the given number of messages a second at each end for d.
func (n *deliveryNet) traffic(d time.Duration, perSecond [2]int, each func()) {
	n.t.Helper()
	const step = 100 * time.Millisecond
	steps := int(d / step)
	for s := range steps {
		for i, rate := range perSecond {
			for range rate*(s+1)/10 - rate*s/10 {
				n.offer(i)
			}
		}
		n.advance(step)
		if each != nil {
			each()
		}
	}
}

// done reports whether each end has handed out everything the other has for
// it and holds nothing unacknowledged.
func (n *deliveryNet) done() bool {
	for i, e := range n.ends {
		if e.got != n.ends[1-i].sent || len(e.pending) > 0 || e.d.Status().Queued > 0 {
			return false
		}
	}
	return true
}

// drain advances until done and returns how long that took. It fails after
// limit.
func (n *deliveryNet) drain(limit time.Duration, what string) time.Duration {
	n.t.Helper()
	start := n.now
	for !n.done() {
		if n.now.Sub(start) >= limit {
			a, b := n.ends[0], n.ends[1]
			n.t.Fatalf("%s: not drained after %v: end 0 got %d of %d, %+v, link %+v, stalls %v; end 1 got %d of %d, %+v, link %+v, stalls %v",
				what, limit, a.got, b.sent, a.d.Status(), a.link.Status(), a.stalls, b.got, a.sent, b.d.Status(), b.link.Status(), b.stalls)
		}
		n.advance(100 * time.Millisecond)
	}
	return n.now.Sub(start)
}

// rekey starts a rekey at the end that started the channel in use, and
// returns that end.
func (n *deliveryNet) rekey() (int, error) {
	for i, e := range n.ends {
		status := e.link.Status()
		if !status.Up || !status.Initiator {
			continue
		}
		session, wire, tag := n.initiate(i, record.PurposeRekey)
		out, err := e.link.StartRekey(n.now, session, tag, wire)
		if err != nil {
			session.Zero()
			return i, err
		}
		n.actLink(i, out, true)
		return i, nil
	}
	return 0, errDeliveryNoInitiator
}

// errDeliveryNoInitiator is rekey's own error, which no Link returns: at
// this moment neither end holds a channel it started.
var errDeliveryNoInitiator = errors.New("no end holds a channel it started")

// rekeyIfPossible starts a rekey at a moment the schedule chose, whatever
// the Links are doing then. There may be no end that holds a channel it
// started, which rekey reports with an error of its own. A Link refuses
// the rekey while a channel attempt of its own is in flight and while an
// earlier rekey is running, and for nothing else: the tag it is passed is
// the one its status showed in the same instant, so record.ErrNoChannel
// from it fails the test.
func (n *deliveryNet) rekeyIfPossible() {
	n.t.Helper()
	_, err := n.rekey()
	n.unexpected(err, "StartRekey at a random moment", errDeliveryNoInitiator, record.ErrAttemptPending, record.ErrRekeyState)
}

func (n *deliveryNet) stallCount() (noChannel, unacknowledged int) {
	for _, e := range n.ends {
		noChannel += e.stalls[DeliveryNoChannel]
		unacknowledged += e.stalls[DeliveryUnacknowledged]
	}
	return noChannel, unacknowledged
}

var deliveryRoughPath = deliveryPath{Loss: 0.20, Dup: 0.05, MinDelay: 10 * time.Millisecond, MaxDelay: 400 * time.Millisecond}

// Ten messages a second each way for ten minutes over a path that loses a
// fifth, duplicates a twentieth and delays by 10 to 400 ms: every message is
// handed over once and in order (act checks each one), and no stall is
// reported.
func TestDeliverySteadyTraffic(t *testing.T) {
	d := 10 * time.Minute
	if testing.Short() {
		d = time.Minute
	}
	n := newDeliveryNet(t, 1, DeliveryOptions{}, deliveryRoughPath)
	var lag uint64
	n.traffic(d, [2]int{10, 10}, func() {
		for i, e := range n.ends {
			lag = max(lag, n.ends[1-i].sent-e.got)
		}
	})
	drained := n.drain(time.Minute, "steady traffic")
	noChannel, unacknowledged := n.stallCount()
	if unacknowledged > 0 {
		t.Fatalf("%d stalls reported with no outage", unacknowledged)
	}
	a, b := n.ends[0], n.ends[1]
	t.Logf("%v: %d and %d messages delivered, %d and %d frames sent (%.2f per message), most behind %d messages, drained %v after the last, stalls %d/%d, channels replaced %d",
		d, b.got, a.got, a.frames, b.frames, float64(a.frames+b.frames)/float64(a.got+b.got), lag, drained,
		noChannel, unacknowledged, a.count(record.LinkReplaced))
}

// The pacing under which acknowledgements carry the numbering past a lost
// frame: one is due for every message, and a message is sent again only
// once a second. There is no outage, and no stall.
func TestDeliveryAcknowledgementPerMessage(t *testing.T) {
	seeds, d := 8, 10*time.Minute
	if testing.Short() {
		seeds, d = 2, time.Minute
	}
	for seed := range seeds {
		n := newDeliveryNet(t, uint64(100+seed), DeliveryOptions{AckDelay: time.Nanosecond, ResendInterval: time.Second}, deliveryRoughPath)
		var lag uint64
		n.traffic(d, [2]int{10, 10}, func() {
			for i, e := range n.ends {
				lag = max(lag, n.ends[1-i].sent-e.got)
			}
		})
		drained := n.drain(10*time.Minute, "acknowledgement per message")
		_, unacknowledged := n.stallCount()
		a, b := n.ends[0], n.ends[1]
		if unacknowledged > 0 || a.rebuilds+b.rebuilds > 0 {
			t.Fatalf("seed %d: %d stalls, %d rebuilds with no outage", seed, unacknowledged, a.rebuilds+b.rebuilds)
		}
		t.Logf("seed %d: %d and %d delivered, %.2f frames per message, most behind %d messages, drained %v after the last, channels replaced %d",
			seed, b.got, a.got, float64(a.frames+b.frames)/float64(a.got+b.got), lag, drained, a.count(record.LinkReplaced))
	}
}

type deliveryCutResult struct {
	first, drained time.Duration
	replaced       bool
	stalls, probes int
	rebuilds       int
}

// runDeliveryCut runs traffic, cuts the path for d, and measures what
// follows the end of the cut. toward is -1 for a cut in both directions, or
// the end that nothing reaches. probe names what the applications do about
// silence: "never" is nothing at all, a reported stall included, which is
// what the documentation of DeliveryUnacknowledged tells an application to
// do; "on a stall" is the test of the channel at every reported stall
// (stalled); "after 10 s" adds a call to Link.Probe whenever the peer was
// not heard for ten seconds.
func runDeliveryCut(t *testing.T, seed uint64, d time.Duration, toward int, probe string) deliveryCutResult {
	t.Helper()
	path := deliveryPath{Loss: 0.10, Dup: 0.02, MinDelay: 10 * time.Millisecond, MaxDelay: 200 * time.Millisecond}
	n := newDeliveryNet(t, seed, DeliveryOptions{}, path)
	n.tests, n.probe = probe != "never", probe == "after 10 s"
	n.traffic(20*time.Second, [2]int{10, 10}, nil)
	tag := n.ends[0].link.Status().Tag
	for i := range 2 {
		n.cut[i] = toward < 0 || toward == i
	}
	n.traffic(d, [2]int{1, 1}, nil)
	n.cut = [2]bool{}
	healed := n.now
	var mark [2]uint64
	for i, e := range n.ends {
		mark[i] = e.sent
		e.firstGot = time.Time{}
	}
	var result deliveryCutResult
	var drainedAt time.Time
	n.traffic(30*time.Second, [2]int{10, 10}, func() {
		if drainedAt.IsZero() && n.ends[0].got >= mark[1] && n.ends[1].got >= mark[0] {
			drainedAt = n.now
		}
	})
	for limit := 0; drainedAt.IsZero(); limit++ {
		if limit > 36000 {
			a, b := n.ends[0], n.ends[1]
			t.Fatalf("cut %v toward %d probing %s seed %d: the backlog is not delivered an hour after the cut: end 0 got %d of %d, %+v, link %+v; end 1 got %d of %d, %+v, link %+v",
				d, toward, probe, seed, a.got, mark[1], a.d.Status(), a.link.Status(), b.got, mark[0], b.d.Status(), b.link.Status())
		}
		n.advance(100 * time.Millisecond)
		if n.ends[0].got >= mark[1] && n.ends[1].got >= mark[0] {
			drainedAt = n.now
		}
	}
	n.drain(time.Hour, "after the cut")
	for i, e := range n.ends {
		// The first delivery that matters is at an end the cut kept
		// messages from.
		if toward < 0 || toward == i {
			result.first = max(result.first, e.firstGot.Sub(healed))
		}
		result.stalls += e.stalls[DeliveryUnacknowledged]
		result.probes += e.probes
		result.rebuilds += e.rebuilds
	}
	result.drained = drainedAt.Sub(healed)
	result.replaced = n.ends[0].link.Status().Tag != tag
	return result
}

// The path is cut for five seconds to an hour, in both directions or in
// one, with messages still offered during the cut and loss and reordering
// outside it, with applications that do nothing about silence, that react
// to a reported stall, and that also probe after ten seconds without a
// record of the peer's. After the cut everything is handed over once and in
// order.
// The log has, for each case, how long after the cut the first message
// arrived and the backlog was delivered, and whether the channel survived.
func TestDeliveryAcrossCuts(t *testing.T) {
	seeds := 6
	durations := []time.Duration{5 * time.Second, time.Minute, 10 * time.Minute, time.Hour}
	if testing.Short() {
		seeds, durations = 1, durations[:3]
	}
	for _, d := range durations {
		for toward := -1; toward < 2; toward++ {
			for _, probe := range []string{"never", "on a stall", "after 10 s"} {
				var first, drained []time.Duration
				var replaced, stalls, probes, rebuilds int
				for seed := range seeds {
					r := runDeliveryCut(t, uint64(1000+seed), d, toward, probe)
					first, drained = append(first, r.first), append(drained, r.drained)
					if r.replaced {
						replaced++
					}
					stalls, probes, rebuilds = stalls+r.stalls, probes+r.probes, rebuilds+r.rebuilds
				}
				slices.Sort(first)
				slices.Sort(drained)
				direction := "both ways"
				if toward >= 0 {
					direction = fmt.Sprintf("toward end %d", toward)
				}
				t.Logf("cut %-5v %-12s probing %-10s: first delivery %v to %v, backlog delivered %v to %v, channel kept %d replaced %d, stalls reported %d, stall probes %d, rebuilds %d",
					d, direction, probe, first[0].Round(10*time.Millisecond), first[len(first)-1].Round(10*time.Millisecond),
					drained[0].Round(100*time.Millisecond), drained[len(drained)-1].Round(100*time.Millisecond),
					seeds-replaced, replaced, stalls, probes, rebuilds)
			}
		}
	}
}

// An end replaces its Link in the middle of traffic and keeps its Delivery,
// as an application can within one process: it has a new Link and the same
// identity, and passes the Link to SetLink. The other end is told nothing.
// Nothing is lost and nothing is handed over twice, and neither end reports
// that its peer's Delivery is a new one. A restart of the process, which
// loses the Delivery, is TestDeliveryLostAtOneEnd.
func TestDeliveryAcrossARestart(t *testing.T) {
	for name, restart := range map[string][]int{"the first end": {0}, "the second end": {1}, "both ends": {0, 1}} {
		t.Run(name, func(t *testing.T) {
			n := newDeliveryNet(t, 7, DeliveryOptions{}, deliveryPath{Loss: 0.10, MinDelay: 10 * time.Millisecond, MaxDelay: 200 * time.Millisecond})
			n.traffic(10*time.Second, [2]int{10, 10}, nil)
			for turn := range 3 {
				for _, i := range restart {
					n.boot(i)
				}
				at := n.now
				for _, e := range n.ends {
					e.firstGot = time.Time{}
				}
				n.traffic(20*time.Second, [2]int{10, 10}, nil)
				for i, e := range n.ends {
					if e.firstGot.IsZero() {
						t.Fatalf("restart %d: end %d was handed nothing after the restart", turn, i)
					}
					t.Logf("restart %d: end %d handed its first message %v after it", turn, i, e.firstGot.Sub(at).Round(10*time.Millisecond))
				}
			}
			t.Logf("drained %v after the last message", n.drain(5*time.Minute, "after the restarts"))
			for i, e := range n.ends {
				if e.peerRestarts != 0 {
					t.Fatalf("end %d reported %d new Deliveries at a peer that kept its own", i, e.peerRestarts)
				}
			}
			for _, i := range restart {
				if ups := n.ends[i].count(record.LinkUp); ups < 4 {
					t.Fatalf("end %d reported %d channels brought up, want one for each Link", i, ups)
				}
			}
		})
	}
}

// A rekey that completes in the middle of traffic starts the numbering of
// both directions over with no event at the Delivery: it finds the new
// epoch in the status. A rekey whose handshake never arrives is aborted and
// changes nothing.
func TestDeliveryAcrossARekey(t *testing.T) {
	path := deliveryPath{Loss: 0.10, Dup: 0.02, MinDelay: 10 * time.Millisecond, MaxDelay: 200 * time.Millisecond}
	t.Run("completed", func(t *testing.T) {
		n := newDeliveryNet(t, 3, DeliveryOptions{}, path)
		n.traffic(10*time.Second, [2]int{10, 10}, nil)
		for turn := range 4 {
			initiator, err := n.rekey()
			if err != nil {
				t.Fatal(err)
			}
			n.traffic(DriverRekeyTimeout+10*time.Second, [2]int{10, 10}, nil)
			for i, e := range n.ends {
				status := e.link.Status()
				if got := e.count(record.LinkRekeyCompleted); got != turn+1 || status.Epoch != uint32(turn+1) {
					t.Fatalf("rekey %d: end %d (initiator %d) completed %d rekeys and seals in epoch %d", turn, i, initiator, got, status.Epoch)
				}
			}
		}
		t.Logf("drained %v after the last message", n.drain(time.Minute, "after the rekeys"))
		if _, unacknowledged := n.stallCount(); unacknowledged > 0 {
			t.Fatalf("%d stalls reported", unacknowledged)
		}
	})
	t.Run("aborted", func(t *testing.T) {
		n := newDeliveryNet(t, 4, DeliveryOptions{}, path)
		n.traffic(10*time.Second, [2]int{10, 10}, nil)
		n.cutHandshakes = true
		initiator, err := n.rekey()
		if err != nil {
			t.Fatal(err)
		}
		n.traffic(DriverRekeyTimeout+10*time.Second, [2]int{10, 10}, nil)
		n.cutHandshakes = false
		e := n.ends[initiator]
		if e.count(record.LinkRekeyAborted) != 1 || e.link.Status().Epoch != 0 {
			t.Fatalf("events %v, epoch %d: want one aborted rekey and the first epoch", e.events, e.link.Status().Epoch)
		}
		t.Logf("drained %v after the last message", n.drain(time.Minute, "after the aborted rekey"))
		if _, unacknowledged := n.stallCount(); unacknowledged > 0 {
			t.Fatalf("%d stalls reported", unacknowledged)
		}
	})
}

// Both applications probe through an outage until each Link refuses with
// ErrProbeSpent, and then have nothing to send. Each Link then waits for a
// record of the peer's before it can test its channel, and an idle Delivery
// that asked for the peer's position during the outage and had no answer
// sends nothing more: the pair stays as it is for as long as both are idle
// and no handshake gets through. One message ends it.
func TestDeliveryIdleAfterProbesAreSpent(t *testing.T) {
	for _, handshakes := range []bool{false, true} {
		name := "the handshake path stays cut"
		if handshakes {
			name = "the handshake path returns"
		}
		t.Run(name, func(t *testing.T) {
			n := newDeliveryNet(t, 5, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
			n.traffic(5*time.Second, [2]int{10, 10}, nil)
			n.drain(time.Minute, "before the outage")
			tag := n.ends[0].link.Status().Tag
			n.cut, n.cutHandshakes = [2]bool{true, true}, true
			start := n.now
			var spent [2]bool
			for !spent[0] || !spent[1] {
				if n.now.Sub(start) > 24*time.Hour {
					t.Fatalf("probes not spent after a day: %v, %+v and %+v", spent, n.ends[0].link.Status(), n.ends[1].link.Status())
				}
				for i := range n.ends {
					// The Links keep their channel through the outage.
					err := n.callProbe(i, "Probe every second of the outage", deliveryProbeRefusals...)
					spent[i] = spent[i] || errors.Is(err, record.ErrProbeSpent)
				}
				n.advance(time.Second)
			}
			outage := n.now.Sub(start)
			n.cut, n.cutHandshakes = [2]bool{}, !handshakes
			var before [2]int
			for i, e := range n.ends {
				before[i] = e.frames
			}
			n.advance(30 * time.Minute)
			a, b := n.ends[0].link.Status(), n.ends[1].link.Status()
			t.Logf("outage %v until both probes were spent; idle for 30 minutes after it: %d and %d frames sent, channel kept %v, seeking %v and %v, room %d and %d",
				outage.Round(time.Second), n.ends[0].frames-before[0], n.ends[1].frames-before[1], a.Tag == tag,
				a.Seeking, b.Seeking, n.ends[0].d.Status().Room, n.ends[1].d.Status().Room)
			if !handshakes {
				for i, e := range n.ends {
					if e.frames != before[i] {
						t.Fatalf("end %d sent %d frames while idle", i, e.frames-before[i])
					}
					if _, err := e.link.Probe(n.now); !errors.Is(err, record.ErrLinkState) {
						t.Fatalf("end %d: Probe after the idle time: %v, want a refusal", i, err)
					}
				}
			}
			sent := n.now
			n.offer(0)
			took := n.drain(5*time.Minute, "one message after the outage")
			n.advance(2 * DriverRekeyTimeout)
			a, b = n.ends[0].link.Status(), n.ends[1].link.Status()
			t.Logf("one message: handed over %v after it was sent, acknowledged after %v; then channel kept %v, seeking %v and %v, recovered events %d and %d, room %d and %d",
				n.ends[1].gotAt.Sub(sent).Round(time.Millisecond), took, a.Tag == tag, a.Seeking, b.Seeking,
				n.ends[0].count(record.LinkRecovered), n.ends[1].count(record.LinkRecovered),
				n.ends[0].d.Status().Room, n.ends[1].d.Status().Room)
		})
	}
}

// The Link's own records use the channel's numbers too. Here no message was
// ever sent, nothing reaches the second end for as long as both
// applications go on probing, and the first end's Link seals its echoes and
// an answer to every echo of the peer's that arrives. When the path returns
// the first end has a message to send on a channel whose numbering is most
// of MaxSkip past anything the peer has opened, and still short of it: the
// Link keeps its echoes within its share, and the Delivery sealed one record
// to ask for the peer's position and sent the same bytes from then on. The
// message is delivered on that channel, with the handshake path still cut,
// by the frame that asked going out once more. The log says how far the
// numbering was.
func TestDeliveryAfterTheLinkUsedTheNumbers(t *testing.T) {
	n := newDeliveryNet(t, 6, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
	n.advance(10 * time.Second)
	tag := n.ends[0].link.Status().Tag
	if !n.ends[0].link.Status().Up || n.ends[1].link.Status().Tag != tag {
		t.Fatalf("no channel: %+v and %+v", n.ends[0].link.Status(), n.ends[1].link.Status())
	}
	n.cut[1], n.cutHandshakes = true, true
	start := n.now
	var spent [2]bool
	for !spent[0] || !spent[1] {
		if n.now.Sub(start) > 24*time.Hour {
			t.Fatalf("probes not spent after a day: %v, %+v and %+v", spent, n.ends[0].link.Status(), n.ends[1].link.Status())
		}
		for i := range n.ends {
			// The Links keep their channel through the cut.
			err := n.callProbe(i, "Probe every second of the one-way cut", deliveryProbeRefusals...)
			spent[i] = spent[i] || errors.Is(err, record.ErrProbeSpent)
		}
		n.advance(time.Second)
	}
	n.cut[1] = false
	n.advance(time.Minute)
	a, b := n.ends[0], n.ends[1]
	t.Logf("after %v with nothing reaching the second end: the first end's next sequence number is %d and its Delivery has room for %d records; the second end's is %d, room %d",
		n.now.Sub(start).Round(time.Second), a.link.Status().NextSequence, a.d.Status().Room, b.link.Status().NextSequence, b.d.Status().Room)
	if next := a.link.Status().NextSequence; next >= uint64(record.DefaultReplayWindow) {
		t.Fatalf("the first end sealed %d records with none of them opened: past what the peer accepts", next)
	}
	sent := n.now
	n.offer(0)
	n.drain(10*time.Second, "one message after the cut, with no handshake path")
	if a.link.Status().Tag != tag || a.rebuilds != 0 || a.stalls != [3]int{} {
		t.Fatalf("channel kept %v, rebuilds %d, stalls %v: want the message delivered on the channel in use, with nothing reported", a.link.Status().Tag == tag, a.rebuilds, a.stalls)
	}
	t.Logf("one message: handed over %v after it was sent; room %d and %d",
		b.gotAt.Sub(sent).Round(10*time.Millisecond), a.d.Status().Room, b.d.Status().Room)
}

// probeAndWait has end i's application call Link.Probe and lets one rekey
// timeout and a second pass. It reports whether the Link started the probe.
func (n *deliveryNet) probeAndWait(i int) bool {
	// The path is healthy and the last probe ended a rekey timeout ago: the
	// Link starts this one.
	err := n.callProbe(i, "Probe once per rekey timeout")
	n.advance(DriverRekeyTimeout + time.Second)
	return err == nil
}

// A healthy path, earlier traffic, and then nothing to send for up to 72
// minutes while one application probes once per rekey timeout and every
// probe passes. Each probe seals an echo at one end and its answer at the
// other, 56 to 140 records of the Link's in each direction on a channel
// whose MaxSkip is 64, and the peer opens every one of them. The Deliveries
// are not told so: each asks for the peer's position when the records it
// cannot account for reach half of MaxSkip, and its room never falls below
// a quarter. A message from either end is then delivered at once, on the
// same channel, with no stall reported.
func TestDeliveryIdleWhileProbesPass(t *testing.T) {
	for _, sender := range []int{0, 1} {
		for _, probes := range []int{20, 56, 70, 140} {
			n := newDeliveryNet(t, 77, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
			n.traffic(5*time.Second, [2]int{10, 10}, nil)
			n.drain(time.Minute, "before idling")
			a, b := n.ends[0], n.ends[1]
			tag := a.link.Status().Tag
			base := [2]uint64{a.link.Status().NextSequence, b.link.Status().NextSequence}
			room := uint64(record.DefaultReplayWindow)
			for probe := range probes {
				if !n.probeAndWait(0) || a.link.Status().Probing {
					t.Fatalf("probe %d of %d did not pass: %+v", probe, probes, a.link.Status())
				}
				room = min(room, a.d.Status().Room, b.d.Status().Room)
			}
			grew := [2]uint64{a.link.Status().NextSequence - base[0], b.link.Status().NextSequence - base[1]}
			if room < uint64(record.DefaultReplayWindow)/4 {
				t.Errorf("sender %d, %d probes: the room of a Delivery fell to %d while every record was opened", sender, probes, room)
			}
			sent := n.now
			n.offer(sender)
			for !n.done() && n.now.Sub(sent) < 10*time.Minute {
				n.advance(100 * time.Millisecond)
			}
			e := n.ends[sender]
			if !n.done() || n.now.Sub(sent) > time.Second || a.link.Status().Tag != tag || e.stalls != [3]int{} {
				t.Errorf("sender %d, %d probes passed (%d and %d records sealed while idle): delivered %v, %v after Send, stalls %v, channel kept %v, delivery %+v",
					sender, probes, grew[0], grew[1], n.done(), n.now.Sub(sent), e.stalls, a.link.Status().Tag == tag, e.d.Status())
				continue
			}
			t.Logf("sender %d, %d probes passed: %d and %d records sealed while idle, least room %d, delivered and acknowledged %v after Send",
				sender, probes, grew[0], grew[1], room, n.now.Sub(sent))
		}
	}
}

// Earlier traffic, and then nothing reaches the second end and no handshake
// gets through while both applications probe. The first end hears the
// peer's echoes and answers them into the cut, and its Link's own echoes go
// there too. Its Delivery, with nothing to send, seals one record to ask
// for the peer's position and no second one, so the numbering stays short
// of MaxSkip past what the peer opened however long the cut lasts, and a
// message given to the first end when the path returns is delivered on the
// same channel.
//
// With four messages given to one end as the cut begins, the first end's
// Delivery seals what the limits allow and no more: the four messages when
// they are its own, each of which asks by itself, and when they are the
// peer's one acknowledgement, and later the one record that asks. The
// peer's frames arrive again and again as the same bytes and are answered
// with the same bytes. The counts are of the records the Delivery itself
// sealed in the cut.
func TestDeliveryOneWayCutStopsShortOfMaxSkip(t *testing.T) {
	for _, sender := range []int{-1, 0, 1} {
		for _, target := range []uint64{30, 44, 58} {
			n := newDeliveryNet(t, 78, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
			n.traffic(5*time.Second, [2]int{10, 10}, nil)
			n.drain(time.Minute, "before the cut")
			n.advance(5 * time.Second)
			a, b := n.ends[0], n.ends[1]
			tag := a.link.Status().Tag
			base := a.link.Status().NextSequence
			n.cut[1], n.cutHandshakes = true, true
			a.records = map[string]struct{}{}
			if sender >= 0 {
				for range 4 {
					n.offer(sender)
				}
			}
			start := n.now
			for a.link.Status().NextSequence-base < target && n.now.Sub(start) < 24*time.Hour {
				for i := range n.ends {
					// Whether the Link started this probe or refused it does
					// not matter here: the loop ends on the records sealed.
					_ = n.callProbe(i, "Probe every second of the one-way cut", deliveryProbeRefusals...)
				}
				n.advance(time.Second)
			}
			n.cut[1] = false
			grew, sealed := a.link.Status().NextSequence-base, len(a.records)
			if a.link.Status().Tag != tag || grew >= uint64(record.DefaultReplayWindow) {
				t.Fatalf("sender %d, target %d: after %v the first end sealed %d records into the cut, channel kept %v: want fewer than MaxSkip on the same channel",
					sender, target, n.now.Sub(start).Round(time.Second), grew, a.link.Status().Tag == tag)
			}
			// With nothing to send the Delivery asks once the Link's records
			// reach half of MaxSkip: the cut that ends at 30 ends before that.
			want := map[int]int{-1: 1, 0: 4, 1: 2}[sender]
			if sender != 0 && target == 30 {
				want--
			}
			if sealed != want {
				t.Fatalf("sender %d, target %d: the Delivery sealed %d records into a cut of %v, want %d", sender, target, sealed, n.now.Sub(start).Round(time.Second), want)
			}
			sent := n.now
			n.offer(0)
			took := n.drain(10*time.Second, "one message after the cut")
			if a.link.Status().Tag != tag || (sender < 0 && a.stalls != [3]int{}) {
				t.Fatalf("sender %d, target %d: channel kept %v, stalls %v", sender, target, a.link.Status().Tag == tag, a.stalls)
			}
			t.Logf("sender %d, target %d: cut %v, the first end sealed %d records into it, %d of them its Delivery; one message handed over %v after Send, acknowledged after %v, room %d and %d",
				sender, target, sent.Sub(start).Round(time.Second), grew, sealed, b.gotAt.Sub(sent).Round(10*time.Millisecond), took, a.d.Status().Room, b.d.Status().Room)
		}
	}
}

// The channel is replaced again and again in the middle of traffic, by
// Rebuild at either end and with a rekey now and then, over a path that
// loses, duplicates and reorders. Every message is handed over once and in
// order (act), and no stall is reported.
func TestDeliveryAcrossRebuilds(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 2
	}
	for seed := range seeds {
		rng := rand.New(rand.NewPCG(uint64(seed), 99))
		n := newDeliveryNet(t, uint64(9000+seed), DeliveryOptions{}, deliveryPath{Loss: 0.15, Dup: 0.10, MinDelay: 5 * time.Millisecond, MaxDelay: 600 * time.Millisecond})
		n.traffic(5*time.Second, [2]int{10, 10}, nil)
		for range 60 {
			i := rng.IntN(2)
			n.rebuild(i)
			if rng.IntN(4) == 0 {
				n.rekeyIfPossible()
			}
			n.traffic(time.Duration(200+rng.IntN(4000))*time.Millisecond, [2]int{10, 10}, nil)
		}
		took := n.drain(2*time.Hour, "after the rebuilds")
		a, b := n.ends[0], n.ends[1]
		if a.count(record.LinkReplaced) < 5 {
			t.Fatalf("seed %d: the channel was replaced %d times, want the schedule's replacements", seed, a.count(record.LinkReplaced))
		}
		if _, unacknowledged := n.stallCount(); unacknowledged > 0 || a.peerRestarts+b.peerRestarts > 0 {
			t.Fatalf("seed %d: %d stalls and %d new Deliveries reported", seed, unacknowledged, a.peerRestarts+b.peerRestarts)
		}
		t.Logf("seed %d: %d and %d delivered, channel replaced %d and %d times, drained %v after the last message",
			seed, b.got, a.got, a.count(record.LinkReplaced), b.count(record.LinkReplaced), took)
	}
}

// One end loses its Delivery in the middle of traffic and makes a new one:
// a restart that stored nothing, with a new Link, or a Delivery replaced
// over the Link in use, whose channel then carries frames of both streams
// while the path duplicates and reorders. The peer keeps its own. The end
// that kept its Delivery reports the new one once for each loss, hands over
// the new one's messages from its first, in order, and never one of the
// lost Delivery's again. Its own messages that were not acknowledged are
// handed over by the new Delivery in order, starting no later than the
// first one the lost Delivery had not handed over and no earlier than the
// first one not acknowledged: none is skipped, and those handed over twice
// are among the ones it reported as unconfirmed. Nothing is acknowledged
// that no Delivery handed over (act, and done at the end). A message the
// lost Delivery's peer had acknowledged is never handed over again, which
// is the README's exactly once, and the test holds that sentence.
func TestDeliveryLostAtOneEnd(t *testing.T) {
	if sentence := "so across a lost `Delivery` a message is delivered at least once, and exactly once when it was acknowledged before `PeerRestarted`."; !strings.Contains(foldedDocument(t, "README.md"), sentence) {
		t.Errorf("README.md does not state: %s", sentence)
	}
	paths := map[string]deliveryPath{
		"a clean path":                      {MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond},
		"a path that duplicates and delays": {Loss: 0.10, Dup: 0.30, MinDelay: 5 * time.Millisecond, MaxDelay: 600 * time.Millisecond},
	}
	for pathName, path := range paths {
		for _, link := range []bool{true, false} {
			for lost := range 2 {
				name := fmt.Sprintf("%s, end %d, a new Link %v", pathName, lost, link)
				t.Run(name, func(t *testing.T) {
					n := newDeliveryNet(t, uint64(40+lost), DeliveryOptions{}, path)
					kept := n.ends[1-lost]
					n.traffic(3*time.Second, [2]int{10, 10}, nil)
					for turn := range 3 {
						e := n.ends[lost]
						handed, repeated := e.d.Status().Delivered, e.repeated
						n.lose(lost, link)
						// The first message the new Delivery hands over.
						for lostAt := n.now; e.again; {
							n.traffic(100*time.Millisecond, [2]int{10, 10}, nil)
							if n.now.Sub(lostAt) > 2*time.Minute {
								t.Fatalf("loss %d: the new Delivery was handed nothing: %+v, peer %+v, link %+v", turn, e.d.Status(), kept.d.Status(), e.link.Status())
							}
						}
						n.traffic(10*time.Second, [2]int{10, 10}, nil)
						if kept.peerRestarts != turn+1 || e.peerRestarts != 0 {
							t.Fatalf("loss %d: the end that kept its Delivery reported %d new ones, the other %d", turn, kept.peerRestarts, e.peerRestarts)
						}
						t.Logf("loss %d: the lost Delivery had handed over %d messages; the new one handed over %d of them again; the peer has reported %d unconfirmed so far",
							turn, handed, e.repeated-repeated, kept.unconfirmed)
					}
					took := n.drain(5*time.Minute, "after the losses")
					repeated := n.ends[lost].repeated
					if repeated > kept.unconfirmed {
						t.Fatalf("%d messages were handed over twice and %d reported as unconfirmed", repeated, kept.unconfirmed)
					}
					for i, e := range n.ends {
						if status := e.d.Status(); status.Queued != 0 || status.Sent != status.Acknowledged {
							t.Fatalf("end %d: %+v", i, status)
						}
					}
					if status := kept.d.Status(); status.Sent != kept.sent {
						t.Fatalf("the end that kept its Delivery counts %d messages sent, its application %d", status.Sent, kept.sent)
					}
					t.Logf("drained %v after the last message; %d messages handed over twice, %d reported as unconfirmed", took, repeated, kept.unconfirmed)
				})
			}
		}
	}
}

// Both ends lose their Deliveries at once, or the second after the first,
// before the end that kept its Delivery opened a frame of the first's new
// one. In the second case the second loss comes once the path has had time
// to deliver everything sent before the first, and once the first's new
// Delivery has opened a frame of the end that kept its own and sealed one
// for it; until then the path loses every frame of the new Delivery on its
// way to that end, so that it opens nothing of the new one. The Links' own
// records and handshakes pass, so that a new Link gets a channel, and the
// frames of the end that kept its Delivery, its resends among them, reach
// the new one. Neither end has a stream to compare with, so neither reports
// anything: each new Delivery hands over the other's messages from its
// first, in order. The README and the documentation of Delivery say so of
// the second case.
func TestDeliveryLostAtBothEnds(t *testing.T) {
	path := deliveryPath{Loss: 0.10, Dup: 0.30, MinDelay: 5 * time.Millisecond, MaxDelay: 600 * time.Millisecond}
	for _, apart := range []bool{false, true} {
		for _, link := range []bool{true, false} {
			t.Run(fmt.Sprintf("apart %v, a new Link %v", apart, link), func(t *testing.T) {
				n := newDeliveryNet(t, 44, DeliveryOptions{}, path)
				n.traffic(3*time.Second, [2]int{10, 10}, nil)
				n.drain(time.Minute, "before the loss")
				n.traffic(time.Second, [2]int{10, 10}, nil)
				first := n.ends[0]
				lostAt := n.now
				for i, e := range n.ends {
					switch {
					case !apart:
					case i == 0:
						first.records = map[string]struct{}{}
						n.hold = func(to int, _ linkItemKind, data []byte) bool {
							_, own := first.records[string(data)]
							return to != 1 || !own
						}
					default:
						for n.now.Sub(lostAt) <= path.MaxDelay || !first.d.recvAny || len(first.records) == 0 {
							if n.now.Sub(lostAt) > 10*time.Second {
								t.Fatal("within ten seconds the first's new Delivery opened no frame of the end that kept its own, or sealed none for it")
							}
							n.advance(100 * time.Millisecond)
						}
						n.hold = nil
						if e.d.peerStream == first.d.stream {
							t.Fatal("the end that kept its Delivery opened a frame of the first's new one before the second loss")
						}
						t.Logf("the second loss came %v after the first; by then the first's new Delivery had opened frames of the end that kept its own, and that end none of the %d frames the new one had sealed",
							n.now.Sub(lostAt), len(first.records))
					}
					n.lose(i, link)
					// The lost Delivery of the peer took messages with it.
					e.again, e.gap, e.unreported = false, true, false
				}
				n.traffic(10*time.Second, [2]int{10, 10}, nil)
				took := n.drain(5*time.Minute, "after the loss")
				for i, e := range n.ends {
					if e.peerRestarts != 0 {
						t.Fatalf("end %d reported %d new Deliveries at the peer", i, e.peerRestarts)
					}
				}
				t.Logf("drained %v after the last message, %d and %d handed over by the new Deliveries",
					took, n.ends[0].d.Status().Delivered, n.ends[1].d.Status().Delivered)
			})
		}
	}
	sentence := regexp.MustCompile("Where the second loss comes before the end that kept its `?Delivery`? opened a frame of the first's new one, ([^.]+)\\.")
	for _, name := range []string{"README.md", "delivery.go"} {
		found := sentence.FindAllStringSubmatch(foldedDocument(t, name), -1)
		if want := "neither end is told anything, as for losses at the same instant"; len(found) != 1 || found[0][1] != want {
			t.Errorf("%s says of a second loss before a frame of the first's new Delivery opened %q; want one sentence that says %q", name, found, want)
		}
	}
}

// Random schedules in which a Delivery is lost now and then, at either end,
// with a new Link or over the one in use, between cuts of the path, rekeys,
// replaced channels and bursts, on paths that lose, duplicate and reorder.
// A Delivery is lost only once the loss before it has been reported, so
// that each has one end that kept its own. Every loss is reported once by
// the end that kept its Delivery, and act holds each end to what a lost
// Delivery allows: the new stream from its first message, in order, and
// this end's unacknowledged messages again, none skipped.
func TestDeliveryLostInRandomSchedules(t *testing.T) {
	schedules := 60
	if testing.Short() {
		schedules = 8
	}
	losses, repeated, unconfirmed, rebuilds := 0, 0, 0, 0
	var messages uint64
	for schedule := range schedules {
		rng := rand.New(rand.NewPCG(uint64(schedule), 31))
		path := deliveryPath{
			Loss: rng.Float64() * 0.25, Dup: rng.Float64() * 0.3,
			MinDelay: time.Duration(1+rng.IntN(50)) * time.Millisecond,
		}
		path.MaxDelay = path.MinDelay + time.Duration(rng.IntN(600))*time.Millisecond
		n := newDeliveryNet(t, uint64(7000+schedule), DeliveryOptions{}, path)
		n.tests = schedule%2 == 0
		// Each end has opened a frame of the other's before the first loss:
		// an end that has not is told nothing of it.
		n.traffic(2*time.Second, [2]int{10, 10}, nil)
		n.drain(10*time.Minute, "before the first loss")
		lost := 0
		for range 16 {
			d := time.Duration(1+rng.IntN(15)) * time.Second
			switch rng.IntN(8) {
			case 0, 1, 2:
				a, b := n.ends[0], n.ends[1]
				if a.again || b.again || a.unreported || b.unreported {
					break
				}
				n.lose(rng.IntN(2), rng.IntN(2) == 0)
				lost++
			case 3:
				n.cut = [2]bool{rng.IntN(2) == 0, rng.IntN(2) == 0}
			case 4:
				n.rekeyIfPossible()
			case 5:
				n.rebuild(rng.IntN(2))
			case 6:
				i := rng.IntN(2)
				for range 50 + rng.IntN(100) {
					n.offer(i)
				}
			}
			n.traffic(d, [2]int{1 + rng.IntN(10), 1 + rng.IntN(10)}, nil)
			n.cut = [2]bool{}
		}
		n.traffic(5*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Hour, fmt.Sprintf("schedule %d", schedule))
		a, b := n.ends[0], n.ends[1]
		if a.peerRestarts+b.peerRestarts != lost || a.again || b.again || a.unreported || b.unreported {
			t.Fatalf("schedule %d: %d Deliveries lost, %d and %d reported; still waiting for a first message %v %v, for a report %v %v",
				schedule, lost, a.peerRestarts, b.peerRestarts, a.again, b.again, a.unreported, b.unreported)
		}
		if a.repeated > b.unconfirmed || b.repeated > a.unconfirmed {
			t.Fatalf("schedule %d: %d and %d messages handed over twice, %d and %d reported as unconfirmed", schedule, a.repeated, b.repeated, b.unconfirmed, a.unconfirmed)
		}
		losses, repeated, unconfirmed = losses+lost, repeated+a.repeated+b.repeated, unconfirmed+a.unconfirmed+b.unconfirmed
		messages, rebuilds = messages+a.got+b.got, rebuilds+a.rebuilds+b.rebuilds
	}
	t.Logf("%d schedules: %d Deliveries lost, each reported once; %d messages offered and handed over in order, %d of them handed over twice, of %d reported as unconfirmed; %d rebuilds asked for",
		schedules, losses, messages, repeated, unconfirmed, rebuilds)
}

var (
	deliveryCleanPath = deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond}
	// deliveryEvenPath delays everything by the same time, so that a test
	// can say when a frame arrives.
	deliveryEvenPath = deliveryPath{MinDelay: 20 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
)

// seal has end i's Link seal a frame with the header of a Delivery that the
// test chooses: the kind, the two streams and the three message numbers.
// The positions are the ones end i's Delivery would state.
func (n *deliveryNet) seal(i int, kind byte, stream, to, id, first, ack uint64) []byte {
	n.t.Helper()
	e := n.ends[i]
	p := make([]byte, deliveryHeaderSize)
	p[0] = kind
	copy(p[1:], deliveryMarker[:])
	binary.BigEndian.PutUint64(p[9:], stream)
	binary.BigEndian.PutUint64(p[17:], to)
	binary.BigEndian.PutUint64(p[25:], id)
	binary.BigEndian.PutUint64(p[33:], first)
	binary.BigEndian.PutUint64(p[41:], ack)
	binary.BigEndian.PutUint32(p[49:], e.d.recvEpoch)
	binary.BigEndian.PutUint64(p[53:], e.d.recvNext)
	frame, err := e.link.Seal(p)
	if err != nil {
		n.t.Fatal(err)
	}
	return frame
}

// deliveryLabel names one message: the end that sent it, which of that
// end's Deliveries took it, counted from zero, and its number there.
type deliveryLabel struct {
	end, delivery int
	id            uint64
}

// deliveryLedger holds two ends to what the documentation of Delivery says
// holds across lost Deliveries, whichever end loses its own and however
// often. Every message carries its label, so each statement is checked as
// it stands: a message counted as acknowledged was handed over; a message
// is handed over a second time only after its sender reported it as
// unconfirmed; each Delivery hands over the messages of one Delivery of the
// peer's in order and with no gap from the first it hands over; and what a
// Delivery that is still there has sent is handed over once its queue is
// empty.
type deliveryLedger struct {
	t    *testing.T
	n    *deliveryNet
	what string

	delivery     [2]int // how many Deliveries each end has lost
	handed       map[deliveryLabel]int
	unconfirmed  map[deliveryLabel]bool
	last         map[[3]int]uint64 // by receiving end, its Delivery and the sender's
	acknowledged [2]uint64
	twice        int // messages handed over a second time
	violations   int
}

func newDeliveryLedger(t *testing.T, n *deliveryNet, what string) *deliveryLedger {
	l := &deliveryLedger{
		t: t, n: n, what: what,
		handed: map[deliveryLabel]int{}, unconfirmed: map[deliveryLabel]bool{}, last: map[[3]int]uint64{},
	}
	n.handed = l.output
	n.advance(0)
	return l
}

func (l *deliveryLedger) fail(format string, args ...any) {
	l.t.Helper()
	l.violations++
	if l.violations <= 3 {
		l.t.Errorf("%s: %s", l.what, fmt.Sprintf(format, args...))
	}
}

// output takes what a Delivery call reported and handed over.
func (l *deliveryLedger) output(i int, out DeliveryOutput) {
	e := l.n.ends[i]
	if out.PeerRestarted {
		// The unconfirmed messages are the first of the queue.
		for k := range out.Unconfirmed {
			l.unconfirmed[deliveryLabel{i, l.delivery[i], e.d.acked + 1 + uint64(k)}] = true
		}
	}
	for _, message := range out.Delivered {
		if len(message) < 16 {
			l.fail("end %d was handed message %x, which has no label", i, message)
			continue
		}
		label := deliveryLabel{1 - i, int(binary.BigEndian.Uint64(message)), binary.BigEndian.Uint64(message[8:])}
		l.handed[label]++
		if l.handed[label] > 1 {
			l.twice++
			if !l.unconfirmed[label] {
				l.fail("end %d was handed message %+v a second time, and its sender had not reported it as unconfirmed", i, label)
			}
		}
		pair := [3]int{i, l.delivery[i], label.delivery}
		if last, ok := l.last[pair]; ok && label.id != last+1 {
			l.fail("Delivery %d of end %d was handed message %d of the peer's Delivery %d after message %d: not in order with no gap",
				l.delivery[i], i, label.id, label.delivery, last)
		}
		l.last[pair] = label.id
	}
}

// acknowledgements checks that what each Delivery counts as acknowledged
// was handed over.
func (l *deliveryLedger) acknowledgements() {
	for i, e := range l.n.ends {
		for id := l.acknowledged[i] + 1; id <= e.d.acked; id++ {
			if l.handed[deliveryLabel{i, l.delivery[i], id}] == 0 {
				l.fail("Delivery %d of end %d counts message %d as acknowledged, and no Delivery handed it over", l.delivery[i], i, id)
			}
		}
		l.acknowledged[i] = e.d.acked
	}
}

// send gives end i's Delivery one more message, unless its queue is full.
func (l *deliveryLedger) send(i int) {
	l.t.Helper()
	e := l.n.ends[i]
	message := make([]byte, 16, 24)
	binary.BigEndian.PutUint64(message, uint64(l.delivery[i]))
	binary.BigEndian.PutUint64(message[8:], e.d.Status().Sent+1)
	out, err := e.d.Send(l.n.now, append(message, "payload"[:l.n.rng.IntN(7)]...))
	if errors.Is(err, ErrDeliveryQueueFull) {
		return
	}
	if err != nil {
		l.t.Fatal(err)
	}
	l.n.act(i, out)
}

// lose replaces end i's Delivery by a new one (deliveryNet.lose).
func (l *deliveryLedger) lose(i int, link bool) {
	l.t.Helper()
	l.n.lose(i, link)
	l.delivery[i]++
	l.acknowledged[i] = 0
}

// run sends the given number of messages a second at each end for d.
func (l *deliveryLedger) run(d time.Duration, perSecond [2]int) {
	l.t.Helper()
	const step = 100 * time.Millisecond
	for s := range int(d / step) {
		for i, rate := range perSecond {
			for range rate*(s+1)/10 - rate*s/10 {
				l.send(i)
			}
		}
		l.n.advance(step)
		l.acknowledgements()
	}
}

// empty reports whether neither Delivery holds a message.
func (l *deliveryLedger) empty() bool {
	return l.n.ends[0].d.Status().Queued == 0 && l.n.ends[1].d.Status().Queued == 0
}

// settle runs with nothing sent until both queues are empty, and returns
// how long that took. It gives up after limit.
func (l *deliveryLedger) settle(limit time.Duration) time.Duration {
	l.t.Helper()
	start := l.n.now
	for !l.empty() && l.n.now.Sub(start) < limit {
		l.run(100*time.Millisecond, [2]int{})
	}
	l.acknowledgements()
	return l.n.now.Sub(start)
}

// kept checks that every message the two Deliveries that are still there
// took was handed over. Call it when both queues are empty.
func (l *deliveryLedger) kept() {
	for i, e := range l.n.ends {
		sent := e.d.Status().Sent
		for id := uint64(1); id <= sent; id++ {
			if l.handed[deliveryLabel{i, l.delivery[i], id}] == 0 {
				l.fail("Delivery %d of end %d: its queue is empty and message %d of %d was never handed over", l.delivery[i], i, id, sent)
			}
		}
	}
}

// Each end loses its Delivery in turn while one frame of the first lost
// one, which never arrived, is still on the path, and that frame is the
// first thing the last new Delivery opens. Sealed for no stream, the frame
// gives that Delivery a stream to receive, which is gone; the peer's
// Delivery, in its turn, still seals for the Delivery that was lost last.
// Each end holds a wrong idea of the other's stream. One frame each way
// puts both right, on a clean path and with nothing but those frames: the
// messages are handed over within a second, with a handful of frames, and
// the application has nothing to do. The new Delivery reports the stream
// it took from the held frame as lost, which is the one report the
// documentation allows it. Sealed for a Delivery that is gone, the held
// frame gives the new Delivery no stream, and it reports nothing.
func TestDeliveryHeldFrameOfALostDelivery(t *testing.T) {
	for _, sealedFor := range []string{"no stream", "a Delivery that is gone"} {
		n := newDeliveryNet(t, 503, DeliveryOptions{}, deliveryCleanPath)
		l := newDeliveryLedger(t, n, "a held frame sealed for "+sealedFor)
		n.advance(10 * time.Second)
		a, b := n.ends[0], n.ends[1]
		if !a.link.Status().Up || !b.link.Status().Up {
			t.Fatalf("no channel: %+v and %+v", a.link.Status(), b.link.Status())
		}
		var held [][]byte
		holding := false
		n.hold = func(to int, kind linkItemKind, data []byte) bool {
			if holding && to == 1 && kind == linkItemFrame {
				held = append(held, data)
				return false
			}
			return true
		}
		settled := func(what string) {
			t.Helper()
			l.run(5*time.Second, [2]int{})
			if a.d.peerStream != b.d.stream || b.d.peerStream != a.d.stream || !l.empty() {
				t.Fatalf("%s, %s: the two Deliveries have not settled: %+v and %+v", l.what, what, a.d.Status(), b.d.Status())
			}
		}
		first := a.d.stream
		if sealedFor != "no stream" {
			l.send(0)
			l.send(1)
			settled("at the start")
		}
		// The first end's Delivery seals one frame, which the path loses
		// and the test keeps.
		holding = true
		l.send(0)
		holding = false
		if len(held) != 1 {
			t.Fatalf("%s: %d frames held, want 1", l.what, len(held))
		}
		if sealedFor == "no stream" {
			l.send(1)
			settled("at the start")
		}
		l.lose(0, false)
		l.send(0)
		settled("after the first end lost its Delivery")
		l.lose(1, false)
		n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: held[0]})
		want := uint64(0)
		if sealedFor == "no stream" {
			want = first
		}
		if b.d.peerStream != want {
			t.Fatalf("%s: the new Delivery receives stream %x after the held frame, want %x", l.what, b.d.peerStream, want)
		}
		frames, reported := [2]int{a.frames, b.frames}, [2]int{a.peerRestarts, b.peerRestarts}
		l.send(0)
		l.send(1)
		took := l.settle(10 * time.Minute)
		l.kept()
		sent := [2]int{a.frames - frames[0], b.frames - frames[1]}
		if !l.empty() || took > time.Second || sent[0] > 10 || sent[1] > 10 || a.rebuilds+b.rebuilds > 0 || a.stalls != [3]int{} || b.stalls != [3]int{} {
			t.Fatalf("%s: queues empty %v after %v, %d and %d frames, stalls %v and %v, rebuilds %d and %d: want both messages acknowledged within a second and ten frames, and nothing for the application to do",
				l.what, l.empty(), took, sent[0], sent[1], a.stalls, b.stalls, a.rebuilds, b.rebuilds)
		}
		if a.d.peerStream != b.d.stream || b.d.peerStream != a.d.stream {
			t.Fatalf("%s: the Deliveries do not seal for each other", l.what)
		}
		wantReports := [2]int{1, 0}
		if sealedFor == "no stream" {
			wantReports[1] = 1
		}
		if got := [2]int{a.peerRestarts - reported[0], b.peerRestarts - reported[1]}; got != wantReports {
			t.Fatalf("%s: the ends reported %v lost Deliveries, want %v", l.what, got, wantReports)
		}
		if l.violations > 0 {
			t.Fatalf("%s: %d violations", l.what, l.violations)
		}
		t.Logf("%s: both messages acknowledged %v after they were sent, with %d and %d frames", l.what, took, sent[0], sent[1])
	}
}

// Both ends lose their Deliveries at the same instant while a frame of the
// first end's lost one, sealed for no stream, is still on the path, and that
// frame is the first thing the second end's new Delivery opens. The new
// Delivery takes the lost stream as the one it receives, so the first frame
// of the first end's new Delivery reports PeerRestarted there, and the
// messages it had sealed count as Unconfirmed. None of them reached the
// application twice: the held frame is sealed for no stream, and a Delivery
// takes messages only from frames sealed for its own. The documents state
// this case beside the one where neither output reports anything.
func TestDeliveryLostAtOnceWithAHeldFrameReportsOneRestart(t *testing.T) {
	n := newDeliveryNet(t, 503, DeliveryOptions{}, deliveryCleanPath)
	l := newDeliveryLedger(t, n, "losses at once with a held frame")
	n.advance(10 * time.Second)
	a, b := n.ends[0], n.ends[1]
	if !a.link.Status().Up || !b.link.Status().Up {
		t.Fatalf("no channel: %+v and %+v", a.link.Status(), b.link.Status())
	}
	var held [][]byte
	holding := false
	n.hold = func(to int, kind linkItemKind, data []byte) bool {
		if holding && to == 1 && kind == linkItemFrame {
			held = append(held, data)
			return false
		}
		return true
	}
	// The first end's Delivery seals its first frame before it has opened
	// anything of the peer's, so for no stream; the path loses it and the
	// test keeps it.
	first := a.d.stream
	holding = true
	l.send(0)
	holding = false
	if len(held) != 1 {
		t.Fatalf("%d frames held, want 1", len(held))
	}
	l.send(1)
	l.run(5*time.Second, [2]int{})
	if a.d.peerStream != b.d.stream || b.d.peerStream != a.d.stream || !l.empty() {
		t.Fatalf("the two Deliveries have not settled: %+v and %+v", a.d.Status(), b.d.Status())
	}
	l.lose(0, false)
	l.lose(1, false)
	n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: held[0]})
	if b.d.peerStream != first {
		t.Fatalf("the second end's new Delivery receives stream %x after the held frame, want the lost %x", b.d.peerStream, first)
	}
	reported := [2]int{a.peerRestarts, b.peerRestarts}
	l.send(0)
	l.send(1)
	l.settle(10 * time.Minute)
	l.kept()
	if !l.empty() || a.d.peerStream != b.d.stream || b.d.peerStream != a.d.stream {
		t.Fatalf("the new Deliveries have not settled: %+v and %+v", a.d.Status(), b.d.Status())
	}
	if got := [2]int{a.peerRestarts - reported[0], b.peerRestarts - reported[1]}; got != [2]int{0, 1} {
		t.Fatalf("the ends reported %v new Deliveries, want [0 1]", got)
	}
	if l.violations > 0 || l.twice > 0 {
		t.Fatalf("%d violations, %d messages handed over twice: want none", l.violations, l.twice)
	}
}

// An end whose answers change nothing at the peer does not answer every
// frame. A hundred frames in fifteen seconds, each the latest and each
// sealed for a stream that is not this Delivery's, draw an answer after
// AckDelay and then one per wait, the waits doubling to sixteen times
// ResendInterval: about ten answers, where one for every frame is a
// hundred. A frame sealed for this Delivery's stream starts the waits over.
func TestDeliveryAnswersToAnotherStreamBackOff(t *testing.T) {
	n := newDeliveryNet(t, 504, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	a, b := n.ends[0], n.ends[1]
	other := b.d.stream ^ 1
	frames := b.frames
	for range 100 {
		frame := n.seal(0, deliveryAck, a.d.stream, other, 0, a.d.acked+1, a.d.delivered)
		n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
		n.advance(150 * time.Millisecond)
	}
	answers := b.frames - frames
	if answers < 5 || answers > 12 || b.d.tells == 0 {
		t.Fatalf("100 frames sealed for another stream drew %d answers: want the first five and then one every sixteen intervals", answers)
	}
	frame := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
	n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	if b.d.tells != 0 || !b.d.tellAfter.IsZero() || !b.d.tellAt.IsZero() {
		t.Fatalf("after a frame sealed for its stream the Delivery still counts %d answers and waits until %v", b.d.tells, b.d.tellAfter)
	}
	n.offer(0)
	n.offer(1)
	n.drain(10*time.Second, "one message each way after the frames")
	t.Logf("100 frames sealed for another stream in 15 s drew %d answers", answers)
}

// The answer to a frame sealed for another stream is due AckDelay after
// that frame, and a frame of the same kind that arrives while the answer
// is due leaves its time as it is: frames that keep arriving do not put the
// answer off. Twenty such frames, each the latest, arrive half an AckDelay
// apart; the first answer goes out AckDelay after the first of them, while
// they still arrive.
func TestDeliveryAnswerToAnotherStreamIsNotPutOffByLaterFrames(t *testing.T) {
	n := newDeliveryNet(t, 513, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	a, b := n.ends[0], n.ends[1]
	if b.d.tells != 0 || !b.d.tellAt.IsZero() || !b.d.tellAfter.IsZero() {
		t.Fatalf("before the frames the Delivery counts %d answers and waits until %v", b.d.tells, b.d.tellAfter)
	}
	other := b.d.stream ^ 1
	first := n.now
	var answered time.Time
	for range 20 {
		frame := n.seal(0, deliveryAck, a.d.stream, other, 0, a.d.acked+1, a.d.delivered)
		n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
		n.advance(b.d.opts.AckDelay / 2)
		// A frame the Delivery seals while an answer is due is the answer,
		// and counts it.
		if answered.IsZero() && b.d.tells > 0 {
			answered = n.now
		}
	}
	if answered.IsZero() {
		t.Fatalf("twenty frames sealed for another stream, %v apart: no answer went out while they arrived, want one %v after the first",
			b.d.opts.AckDelay/2, b.d.opts.AckDelay)
	}
	if took := answered.Sub(first); took > b.d.opts.AckDelay {
		t.Fatalf("twenty frames sealed for another stream, %v apart: the first answer went out %v after the first, want %v",
			b.d.opts.AckDelay/2, took, b.d.opts.AckDelay)
	}
}

// The answer to a frame that is not sealed for a Delivery's stream is what
// tells the sender that stream. With one end sending and the other idle,
// nothing else does in time: the first message of a pair of new Deliveries
// is sealed for no stream, and the first message for a peer whose Delivery
// was lost is sealed for the one that is gone. Each is handed over after
// the path's delay three times and one AckDelay, 160 ms here: the frame as
// sealed, the answer, and the message sealed again. Without the answer the
// sender sends the same frame again after ResendInterval, and what arrives
// is 250 ms later.
func TestDeliveryAnswersFramesNotSealedForItsStream(t *testing.T) {
	n := newDeliveryNet(t, 505, DeliveryOptions{}, deliveryEvenPath)
	n.advance(10 * time.Second)
	a, b := n.ends[0], n.ends[1]
	if !a.link.Status().Up || !b.link.Status().Up || a.d.peerStream != 0 || b.d.peerStream != 0 {
		t.Fatalf("want a channel and two Deliveries that have opened nothing: %+v and %+v", a.link.Status(), b.link.Status())
	}
	handedOver := func(what string) {
		t.Helper()
		sent := n.now
		n.offer(0)
		for b.got != a.sent && n.now.Sub(sent) < time.Minute {
			n.advance(10 * time.Millisecond)
		}
		if took := n.now.Sub(sent); took > 200*time.Millisecond {
			t.Fatalf("a message %s was handed over after %v, want 160 ms: the frame, its answer, and the message again", what, took)
		}
		n.drain(10*time.Second, what)
	}
	handedOver("sealed for no stream")
	n.lose(1, false)
	handedOver("sealed for a Delivery that is gone")
	if a.peerRestarts != 1 || b.peerRestarts != 0 {
		t.Fatalf("the ends reported %d and %d lost Deliveries, want 1 and 0", a.peerRestarts, b.peerRestarts)
	}
}

// A frame sealed for a Delivery's stream that acknowledges more messages
// than the Delivery has taken acknowledges nothing: the queue stays as it
// is, and the messages are delivered afterwards.
func TestDeliveryAcknowledgementPastTheLastMessage(t *testing.T) {
	n := newDeliveryNet(t, 506, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	a, b := n.ends[0], n.ends[1]
	n.cut[0] = true
	for range 3 {
		n.offer(1)
	}
	n.advance(100 * time.Millisecond)
	before := b.d.Status()
	if before.Queued != 3 {
		t.Fatalf("status %+v, want three messages waiting", before)
	}
	for _, ack := range []uint64{before.Sent + 1, before.Sent + 100, math.MaxUint64} {
		frame := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, ack)
		n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
		if status := b.d.Status(); status.Queued != 3 || status.Acknowledged != before.Acknowledged {
			t.Fatalf("an acknowledgement through message %d of %d sent: status %+v, want %+v", ack, before.Sent, status, before)
		}
	}
	n.cut[0] = false
	n.drain(10*time.Second, "after the frames")
}

// A frame sealed for a Delivery's stream whose first message is past the
// next one the Delivery expects says that the sender holds nothing before
// it: a Delivery of this end that is gone acknowledged what lies between.
// The Delivery starts at that first message and keeps what it holds from
// there on. Here it holds the first message itself, which arrived ahead of
// the one before it: the frame has it handed over at once, and the sender
// is not left to send it again.
func TestDeliveryHandsOverTheHeldMessageAFrameNamesFirst(t *testing.T) {
	n := newDeliveryNet(t, 509, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	a, b := n.ends[0], n.ends[1]
	var handed int
	n.handed = func(i int, out DeliveryOutput) {
		if i == 1 {
			handed += len(out.Delivered)
		}
	}
	delivered := b.d.delivered
	// The message after the next one arrives first, while its sender still
	// holds the next one.
	ahead := n.seal(0, deliveryData, a.d.stream, b.d.stream, delivered+2, delivered+1, a.d.delivered)
	n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: ahead})
	if _, held := b.d.held[delivered+2]; handed != 0 || !held || b.d.delivered != delivered {
		t.Fatalf("message %d ahead of message %d: %d handed over, held %v, %d delivered: want it held and nothing handed over",
			delivered+2, delivered+1, handed, held, b.d.delivered)
	}
	// The sender holds nothing before the message the Delivery holds.
	frame := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, delivered+2, a.d.delivered)
	n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	if handed != 1 || b.d.delivered != delivered+2 || len(b.d.held) != 0 {
		t.Fatalf("a frame whose first message is %d, the one held: %d handed over, %d delivered, %d still held: want the held message handed over and %d delivered",
			delivered+2, handed, b.d.delivered, len(b.d.held), delivered+2)
	}
}

// A frame whose first message is past the next one the Delivery expects
// also drops what the Delivery holds before that first message: a Delivery
// of this end that is gone acknowledged it, and it is not handed over
// again. Here the Delivery holds the two messages after the one it expects,
// and the frame names the second of them first: the first of them is
// dropped, the second handed over, and nothing is left held.
func TestDeliveryDropsTheHeldMessagesBeforeTheOneAFrameNamesFirst(t *testing.T) {
	n := newDeliveryNet(t, 511, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	a, b := n.ends[0], n.ends[1]
	var handed int
	n.handed = func(i int, out DeliveryOutput) {
		if i == 1 {
			handed += len(out.Delivered)
		}
	}
	delivered := b.d.delivered
	for _, ahead := range []uint64{delivered + 2, delivered + 3} {
		frame := n.seal(0, deliveryData, a.d.stream, b.d.stream, ahead, delivered+1, a.d.delivered)
		n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	}
	if handed != 0 || len(b.d.held) != 2 || b.d.delivered != delivered {
		t.Fatalf("messages %d and %d ahead of message %d: %d handed over, %d held, %d delivered: want both held and nothing handed over",
			delivered+2, delivered+3, delivered+1, handed, len(b.d.held), b.d.delivered)
	}
	// The sender holds nothing before the second message the Delivery holds.
	frame := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, delivered+3, a.d.delivered)
	n.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	if handed != 1 || b.d.delivered != delivered+3 || len(b.d.held) != 0 {
		t.Fatalf("a frame whose first message is %d: %d handed over, %d delivered, %d still held: want message %d handed over, %d delivered and nothing held",
			delivered+3, handed, b.d.delivered, len(b.d.held), delivered+3, delivered+3)
	}
}

// The peer loses its Delivery twice in a row, and the end that kept its own
// cannot seal its messages again in between: its Link has used the numbers
// up to the limit for messages. Five of its messages were handed over by
// the first lost Delivery and not acknowledged. The first report counts
// those five as unconfirmed. The second counts none, because none was
// sealed for the Delivery lost second, and the third Delivery hands all
// five over again: the counts of the two reports together cover the
// messages handed over twice.
func TestDeliveryLostTwiceInARow(t *testing.T) {
	n := newDeliveryNet(t, 507, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the losses")
	a, b := n.ends[0], n.ends[1]
	// Nothing reaches the first end: its messages are handed over and their
	// acknowledgements are lost.
	n.cut[0] = true
	for range 5 {
		n.offer(0)
	}
	n.advance(time.Second)
	if status := a.d.Status(); b.got != a.sent || status.Queued != 5 || status.InFlight != 5 {
		t.Fatalf("the peer was handed %d of %d messages and the sender's status is %+v: want all handed over and five unacknowledged", b.got, a.sent, status)
	}
	// Records of the Link's own, which the path loses.
	for a.link.Status().NextSequence-a.d.peerNext < uint64(record.DefaultReplayWindow)/4*3 {
		if _, err := a.link.Seal([]byte("not a delivery record")); err != nil {
			t.Fatal(err)
		}
	}
	n.cut[0] = false
	var unconfirmed [2]int
	for loss := range 2 {
		n.lose(1, false)
		reported, counted := a.peerRestarts, a.unconfirmed
		for start := n.now; a.peerRestarts == reported; n.advance(5 * time.Millisecond) {
			if n.now.Sub(start) > time.Minute {
				t.Fatalf("loss %d was not reported: %+v and %+v", loss, a.d.Status(), b.d.Status())
			}
		}
		unconfirmed[loss] = a.unconfirmed - counted
		if loss == 0 && (a.d.Status().InFlight != 0 || b.d.Status().Delivered != 0) {
			t.Fatalf("after the first report the sender has %d messages sealed and the new Delivery was handed %d: want none, with the numbering at the limit", a.d.Status().InFlight, b.d.Status().Delivered)
		}
	}
	for start := n.now; a.d.Status().Queued > 0; n.advance(100 * time.Millisecond) {
		if n.now.Sub(start) > time.Minute {
			t.Fatalf("the messages are not acknowledged a minute after the second loss: %+v and %+v", a.d.Status(), b.d.Status())
		}
	}
	if unconfirmed != [2]int{5, 0} || b.repeated != 5 || b.d.Status().Delivered != 5 {
		t.Fatalf("the two reports counted %v messages as unconfirmed, and %d were handed over twice, %d by the third Delivery: want 5 and 0, and all five handed over again",
			unconfirmed, b.repeated, b.d.Status().Delivered)
	}
}

// A Delivery is lost over the Link in use after the channel has sealed more
// than MaxSkip records, and the new one counts all of them as if the peer
// had opened none. The peer kept its Delivery and has nothing to send, or
// lost its own at the same moment: nobody reports a position unasked. The
// new Delivery seals an acknowledgement past the limits, which asks, the
// answer reports the position, and a message is handed over and
// acknowledged within a second, on the same channel, with no stall and
// nothing for the application to do.
func TestDeliveryNewOverAUsedChannel(t *testing.T) {
	for _, both := range []bool{false, true} {
		n := newDeliveryNet(t, 501, DeliveryOptions{}, deliveryCleanPath)
		n.traffic(10*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Minute, "before the loss")
		n.advance(5 * time.Second)
		a, b := n.ends[0], n.ends[1]
		tag := a.link.Status().Tag
		used := [2]uint64{a.link.Status().NextSequence, b.link.Status().NextSequence}
		if min(used[0], used[1]) < uint64(record.DefaultReplayWindow) {
			t.Fatalf("the channel has sealed %v records, want MaxSkip or more in each direction", used)
		}
		n.lose(0, false)
		if both {
			n.lose(1, false)
			for _, e := range n.ends {
				e.again, e.gap, e.unreported = false, false, false
			}
		}
		if room := a.d.Status().Room; room != 0 {
			t.Fatalf("both lost %v: the new Delivery counts room for %d records", both, room)
		}
		sent := n.now
		n.offer(0)
		if both {
			n.offer(1)
		}
		for !n.done() && n.now.Sub(sent) < 10*time.Minute {
			n.advance(100 * time.Millisecond)
		}
		took := n.now.Sub(sent)
		if !n.done() || took > time.Second || a.link.Status().Tag != tag || a.rebuilds+b.rebuilds > 0 || a.stalls != [3]int{} || b.stalls != [3]int{} {
			t.Fatalf("both lost %v, %v records sealed before: delivered %v after %v, channel kept %v, stalls %v and %v, rebuilds %d and %d: want the messages acknowledged within a second and nothing for the application to do",
				both, used, n.done(), took, a.link.Status().Tag == tag, a.stalls, b.stalls, a.rebuilds, b.rebuilds)
		}
		if a.d.unheard > deliveryUnheard || b.d.unheard > deliveryUnheard || a.d.Status().Room < uint64(record.DefaultReplayWindow)/2 {
			t.Fatalf("both lost %v: %d and %d records sealed past the limits, room %d", both, a.d.unheard, b.d.unheard, a.d.Status().Room)
		}
		t.Logf("both lost %v, %v records sealed before: acknowledged %v after Send, %d and %d records sealed past the limits",
			both, used, took, a.d.unheard, b.d.unheard)
	}
}

// Two new Deliveries over a used channel when nothing reaches the second
// end. Neither hears a position: the first end's frames do not arrive, and
// the second end's report nothing, since it has opened nothing. Both have
// messages waiting, the second end's frames keep arriving at the first, and
// the cut lasts a day. The first end's Delivery seals two records, one to
// ask and one to answer; the second end's, which opens nothing, the one
// that asks; the Links none. When the path returns the frame the first end
// sealed last goes out once more, and everything is delivered on the same
// channel.
func TestDeliveryNewOverAUsedChannelIntoACut(t *testing.T) {
	n := newDeliveryNet(t, 508, DeliveryOptions{}, deliveryCleanPath)
	n.traffic(10*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before the cut")
	n.advance(5 * time.Second)
	a, b := n.ends[0], n.ends[1]
	tag := a.link.Status().Tag
	n.cut[1], n.cutHandshakes = true, true
	var base [2]uint64
	for i, e := range n.ends {
		n.lose(i, false)
		e.again, e.gap, e.unreported = false, false, false
		base[i], e.records = e.link.Status().NextSequence, map[string]struct{}{}
	}
	n.traffic(time.Minute, [2]int{1, 1}, nil)
	n.advance(24 * time.Hour)
	for i, e := range n.ends {
		want := []int{deliveryUnheard, 1}[i]
		sealed := e.link.Status().NextSequence - base[i]
		if len(e.records) != want || sealed != uint64(want) || e.link.Status().Tag != tag {
			t.Fatalf("a day into the cut the new Delivery of end %d has sealed %d records and its channel %d, channel kept %v: want %d and the same channel",
				i, len(e.records), sealed, e.link.Status().Tag == tag, want)
		}
	}
	n.cut[1], n.cutHandshakes = false, false
	healed := n.now
	took := n.drain(time.Minute, "after the cut")
	if a.link.Status().Tag != tag || a.rebuilds+b.rebuilds > 0 {
		t.Fatalf("channel kept %v, rebuilds %d and %d", a.link.Status().Tag == tag, a.rebuilds, b.rebuilds)
	}
	t.Logf("a day into the cut: %d records and 1 sealed by the new Deliveries; after it, the first message was handed over after %v and everything acknowledged after %v",
		deliveryUnheard, b.gotAt.Sub(healed).Round(10*time.Millisecond), took)
}

// Random schedules in which Deliveries are lost at any moment: at either
// end, at both at once, at one end twice in a row, with a new Link or over
// the one in use, whether the loss before was reported or not, between cuts
// of the path, rekeys, replaced channels, bursts and silence, on paths that
// lose, duplicate and reorder. A copy of one frame in twelve is kept, with
// or without the path getting the frame, and put on the path again later,
// which no delay of the path does. The ledger checks what holds across a
// lost Delivery from the labels of the messages. Then the path is clean:
// both queues empty within half a minute, every message of the Deliveries
// that are still there has been handed over, and in the whole schedule no
// application had to ask for a new channel: those of half the schedules
// test the channel at a reported stall as stalled does, and those of the
// other half wait.
func TestDeliveryLostAtAnyTime(t *testing.T) {
	schedules := 300
	if testing.Short() {
		schedules = 40
	}
	var lost, handed, twice, unconfirmed int
	for schedule := range schedules {
		rng := rand.New(rand.NewPCG(uint64(schedule), 977))
		path := deliveryPath{
			Loss: rng.Float64() * 0.25, Dup: rng.Float64() * 0.3,
			MinDelay: time.Duration(1+rng.IntN(50)) * time.Millisecond,
		}
		path.MaxDelay = path.MinDelay + time.Duration(rng.IntN(800))*time.Millisecond
		n := newDeliveryNet(t, uint64(31000+schedule), DeliveryOptions{}, path)
		// Schedules 0, 1, 4, 5 and so on have applications that test the
		// channel at a reported stall, the others wait: each kind has dense
		// and sparse schedules.
		n.tests = schedule%4 < 2
		l := newDeliveryLedger(t, n, fmt.Sprintf("schedule %d", schedule))
		// Every other schedule has stretches with nothing to send, in which
		// a new Delivery hears of its peer only what it asks for.
		sparse := schedule%2 == 1
		var stash []deliveryPacket
		n.hold = func(to int, kind linkItemKind, data []byte) bool {
			if kind == linkItemFrame && rng.IntN(12) == 0 && len(stash) < 64 {
				stash = append(stash, deliveryPacket{to: to, kind: kind, data: data})
				return rng.IntN(2) == 0
			}
			return true
		}
		inject := func() {
			for len(stash) > 0 && rng.IntN(3) != 0 {
				k := rng.IntN(len(stash))
				packet := stash[k]
				stash = append(stash[:k], stash[k+1:]...)
				n.sentN++
				packet.at, packet.n = n.now.Add(time.Duration(rng.IntN(500))*time.Millisecond), n.sentN
				heap.Push(&n.packets, packet)
			}
		}
		l.run(2*time.Second, [2]int{10, 10})
		for range 24 {
			d := time.Duration(200+rng.IntN(8000)) * time.Millisecond
			switch rng.IntN(10) {
			case 0, 1, 2:
				l.lose(rng.IntN(2), rng.IntN(2) == 0)
				lost++
			case 3:
				// Both ends, or one end twice.
				i := rng.IntN(2)
				l.lose(i, rng.IntN(2) == 0)
				if rng.IntN(2) == 0 {
					i = 1 - i
				}
				l.lose(i, rng.IntN(2) == 0)
				lost += 2
			case 4:
				n.cut = [2]bool{rng.IntN(2) == 0, rng.IntN(2) == 0}
			case 5:
				n.rekeyIfPossible()
			case 6:
				n.rebuild(rng.IntN(2))
			case 7:
				i := rng.IntN(2)
				for range 50 + rng.IntN(100) {
					l.send(i)
				}
			case 8:
				inject()
			}
			rate := [2]int{rng.IntN(11), rng.IntN(11)}
			if sparse && rng.IntN(2) == 0 {
				rate = [2]int{}
			}
			if rng.IntN(4) == 0 {
				rate[rng.IntN(2)] = 0
			}
			l.run(d, rate)
			n.cut = [2]bool{}
			if rng.IntN(3) == 0 {
				inject()
			}
		}
		// A clean path, a little traffic each way, then silence.
		n.hold, n.path = nil, deliveryCleanPath
		l.run(5*time.Second, [2]int{5, 5})
		took := l.settle(10 * time.Minute)
		a, b := n.ends[0], n.ends[1]
		if !l.empty() {
			t.Fatalf("schedule %d: messages wait ten minutes after the path became clean: %+v and %+v, links %+v and %+v",
				schedule, a.d.Status(), b.d.Status(), a.link.Status(), b.link.Status())
		}
		l.kept()
		if l.violations > 0 {
			t.Fatalf("schedule %d: %d violations", schedule, l.violations)
		}
		if a.rebuilds+b.rebuilds > 0 {
			t.Fatalf("schedule %d: the applications asked for a new channel %d and %d times after stalls %v and %v: want every stream found again without one",
				schedule, a.rebuilds, b.rebuilds, a.stalls, b.stalls)
		}
		// The Links may have to bring a channel up first, which takes them
		// up to some seconds; an application's answer to a stall takes a
		// minute.
		if took > 30*time.Second {
			t.Fatalf("schedule %d: the queues were empty %v after the last message on a clean path", schedule, took)
		}
		handed, twice, unconfirmed = handed+len(l.handed), twice+l.twice, unconfirmed+len(l.unconfirmed)
	}
	t.Logf("%d schedules: %d Deliveries lost, %d messages handed over, %d of them twice, %d reported as unconfirmed; no new channel asked for",
		schedules, lost, handed, twice, unconfirmed)
}

// The test of DeliveryUnacknowledged, condition by condition: Rebuild is
// called at a report when all of them hold, and not when any one fails.
// Link.Probe returns nil while the Link seeks, or while a probe or a
// confirmation is running, and the Link may have another channel by the
// next report, with nothing probing, seeking or confirming: every
// condition but the tag then holds for a channel a few seconds old that
// nothing has tested, and Rebuild would replace it for nothing.
func TestDeliveryStallTestConditions(t *testing.T) {
	n := newDeliveryNet(t, 611, DeliveryOptions{}, deliveryCleanPath)
	n.advance(10 * time.Second)
	e := n.ends[0]
	status := e.link.Status()
	if !status.Up || status.Probing || status.Seeking || status.Confirming {
		t.Fatalf("want a channel at rest: %+v", status)
	}
	other, err := NewDelivery(e.link, DeliveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const acknowledged = 7
	before := deliveryStallReport{of: e.d, acknowledged: acknowledged, tag: status.Tag, probed: true}
	if !before.rebuild(e.d, acknowledged, status) {
		t.Fatal("every condition holds and the test does not ask for Rebuild")
	}
	replaced := status
	replaced.Tag[0] ^= 1
	for name, c := range map[string]struct {
		before       deliveryStallReport
		of           *Delivery
		acknowledged uint64
		status       record.LinkStatus
	}{
		"no report before":                         {deliveryStallReport{}, e.d, acknowledged, status},
		"the report before was another Delivery's": {before, other, acknowledged, status},
		"a message was acknowledged since":         {before, e.d, acknowledged + 1, status},
		"Probe returned an error then":             {deliveryStallReport{of: e.d, acknowledged: acknowledged, tag: status.Tag}, e.d, acknowledged, status},
		"the channel is another one":               {before, e.d, acknowledged, replaced},
		"the Link has no channel":                  {before, e.d, acknowledged, func() record.LinkStatus { s := status; s.Up = false; return s }()},
		"the Link is probing":                      {before, e.d, acknowledged, func() record.LinkStatus { s := status; s.Probing = true; return s }()},
		"the Link is seeking":                      {before, e.d, acknowledged, func() record.LinkStatus { s := status; s.Seeking = true; return s }()},
		"the Link is confirming":                   {before, e.d, acknowledged, func() record.LinkStatus { s := status; s.Confirming = true; return s }()},
	} {
		if c.before.rebuild(c.of, c.acknowledged, c.status) {
			t.Errorf("%s: the test asks for Rebuild", name)
		}
	}
}

// Anyone on the path can make the Link refuse a frame as a replay: the tag
// of the channel in use is visible, and a frame of the kind of a handshake
// answer under that tag is refused before anything is authenticated. Six
// hundred of them in ninety seconds draw fewer than forty frames from the
// Delivery, with its own frames arriving at the peer and with all of them
// lost. The answers use one sequence number, for the first, when the last
// frame sealed is out of date; every other answer is that frame again, the
// same bytes. In the third case the test makes the last frame out of date
// before every forged frame, so that each answer has to be sealed: the
// Delivery seals MaxSkip/8 of them, and from then on answers with the frame
// it sealed last, out of date as the test made it. In all three cases the
// answers follow one another by the doubling wait, so the 600 forged frames
// draw between ten and forty. A message given to that end afterwards is
// delivered.
func TestDeliveryForgedFrames(t *testing.T) {
	for _, c := range []struct{ lost, outOfDate bool }{{false, false}, {true, false}, {false, true}} {
		lost := c.lost
		n := newDeliveryNet(t, 80, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
		n.traffic(5*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Minute, "before the forged frames")
		n.advance(5 * time.Second)
		b := n.ends[1]
		tag := b.link.Status().Tag
		forged := append(append([]byte{}, tag[:]...), 0x03)
		forged = append(forged, make([]byte, 16)...)
		if out, err := b.link.Receive(n.now, forged); err != nil || !errors.Is(out.Dropped, record.ErrReplay) {
			t.Fatalf("the Link made %v, %v of the forged frame, want a replay", out.Dropped, err)
		}
		base, frames := b.link.Status().NextSequence, b.frames
		n.cut[0] = lost
		for range 600 {
			b.d.stale = b.d.stale || c.outOfDate
			out, err := b.d.Receive(n.now, forged)
			if err != nil {
				t.Fatal(err)
			}
			n.act(1, out)
			n.advance(150 * time.Millisecond)
		}
		sealed, sent, room := b.link.Status().NextSequence-base, b.frames-frames, b.d.Status().Room
		limit := uint64(record.DefaultReplayWindow) / 8
		least, most := uint64(0), uint64(1)
		if c.outOfDate {
			least, most = limit, limit
		}
		if sealed < least || sealed > most || sent < int(least) || sent > 40 || room < uint64(record.DefaultReplayWindow)-2*limit || b.link.Status().Tag != tag {
			t.Fatalf("its frames lost %v, the last frame always out of date %v: 600 forged frames made the end seal %d records and send %d frames, room %d, channel kept %v: want %d to %d records and at most 40 frames",
				lost, c.outOfDate, sealed, sent, room, b.link.Status().Tag == tag, least, most)
		}
		if sent < 10 {
			t.Fatalf("its frames lost %v, the last frame always out of date %v: 600 forged frames drew %d frames, want an answer once per wait", lost, c.outOfDate, sent)
		}
		n.cut[0] = false
		at := n.now
		n.offer(1)
		took := n.drain(10*time.Second, "one message after the forged frames")
		t.Logf("its frames lost %v, the last frame always out of date %v: 600 forged frames in 90 s made the end seal %d records and send %d frames, room %d; a message was then handed over %v after Send and acknowledged after %v",
			lost, c.outOfDate, sealed, sent, room, n.ends[0].gotAt.Sub(at).Round(10*time.Millisecond), took)
	}
}

// deliveryRefusedRecords is how many records more the Delivery of an end
// seals at the most when frames arrive that its Link refuses as a replay or
// as too old, which are frames under the tag of the channel in use, than
// the same Delivery seals without them, for as long as no message moves in
// either direction: MaxSkip/8 answers that had to be sealed, one record
// that asks for the peer's position because those answers used numbers, and
// one answer to the peer's. It does not bound what frames under a tag no
// channel has draw: the Link refuses those too, they make it probe, and
// the records of its probes raise the distance until each Delivery asks
// for the peer's position, again and again for as long as they arrive:
// deliveryIdleFigures has what an idle hour of them draws, more than this
// bound at one such frame a second with nothing else on the path
// (TestDeliveryIdleUnderProbesDrawnByAParty).
const deliveryRefusedRecords = record.DefaultReplayWindow/8 + 2

// deliveryIdleRun is what one end did in a stretch with nothing to send.
type deliveryIdleRun struct {
	drawn  uint64 // sequence numbers used, by the Link's records and the Delivery's
	sealed int    // different frames the Delivery sent
	sent   int    // frames the Delivery sent, a frame sent again included
	link   int    // frames the Link sent
}

// idleWithRefusedFrames lets both ends idle for d while refuse, when it is
// not nil, is called once every step with the number of the step: it hands
// the ends the frames their Links refuse. It returns what each end did, and
// fails when the channel or its epoch is another one afterwards or an end
// reported a stall.
func (n *deliveryNet) idleWithRefusedFrames(d, step time.Duration, refuse func(k int)) [2]deliveryIdleRun {
	n.t.Helper()
	var base [2]record.LinkStatus
	var own, frames [2]int
	for i, e := range n.ends {
		base[i], own[i], frames[i] = e.link.Status(), e.own, e.frames
		e.records = map[string]struct{}{}
	}
	if refuse == nil {
		n.advance(d)
	} else {
		for k := range int(d / step) {
			refuse(k)
			n.advance(step)
		}
	}
	var run [2]deliveryIdleRun
	for i, e := range n.ends {
		status := e.link.Status()
		if status.Tag != base[i].Tag || status.Epoch != base[i].Epoch {
			n.t.Fatalf("end %d: the channel or its epoch is another one after %v with nothing to send", i, d)
		}
		if e.stalls != [3]int{} {
			n.t.Fatalf("end %d reported stalls %v with nothing to send", i, e.stalls)
		}
		sent := e.own - own[i]
		run[i] = deliveryIdleRun{drawn: status.NextSequence - base[i].NextSequence, sealed: len(e.records), sent: sent, link: e.frames - frames[i] - sent}
		e.records = nil
	}
	return run
}

// refusedFrame returns a frame that the Link of either end refuses as a
// replay before anything is authenticated: the kind of a handshake answer
// under the tag of the channel in use, which anyone on the path can make.
func (n *deliveryNet) refusedFrame() []byte {
	tag := n.ends[0].link.Status().Tag
	forged := append(append([]byte{}, tag[:]...), 0x03)
	return append(forged, make([]byte, 16)...)
}

// An idle pair whose applications probe after ten seconds without a record
// of the peer's, while frames the Link refuses arrive at both ends all the
// time: forged ones under the tag of the channel and recorded ones put on
// the path again, five a second at each end on average. Every probe draws
// records of the Link's that open, an echo and its answer, and from time to
// time a Delivery asks for the peer's position and is answered. None of them
// takes a message or acknowledges one, so the wait between two answers to
// refused frames stays at sixteen times ResendInterval, one frame in four
// seconds here, after the four short waits of the doubling.
//
// The same hour is run without the refused frames, and each end is held to
// what it did then and no more than this: deliveryRefusedRecords records of
// its Delivery, and one frame per sixteen intervals with the first five.
// Neither bound counts what the end sealed in the run it is held to.
func TestDeliveryRefusedFramesWhileProbesPass(t *testing.T) {
	const idle = time.Hour
	for _, loss := range []float64{0, 0.2} {
		var runs [2][2]deliveryIdleRun
		var longest time.Duration
		refused := 0
		for with := range 2 {
			rng := rand.New(rand.NewPCG(5, 0xf0))
			n := newDeliveryNet(t, 4242, DeliveryOptions{}, deliveryPath{Loss: loss, MinDelay: 10 * time.Millisecond, MaxDelay: 200 * time.Millisecond})
			n.probe = true
			var recorded [2][][]byte
			n.hold = func(to int, kind linkItemKind, data []byte) bool {
				if kind == linkItemFrame && len(recorded[to]) < 100 {
					recorded[to] = append(recorded[to], data)
				}
				return true
			}
			n.traffic(5*time.Second, [2]int{10, 10}, nil)
			n.drain(time.Minute, "before idling")
			forged := n.refusedFrame()
			var refuse func(int)
			if with == 1 {
				refuse = func(int) {
					for i := range n.ends {
						switch rng.IntN(4) {
						case 0:
							n.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: forged})
							refused++
						case 1:
							n.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: recorded[i][rng.IntN(len(recorded[i]))]})
							refused++
						}
					}
				}
			}
			runs[with] = n.idleWithRefusedFrames(idle, 100*time.Millisecond, refuse)
			longest = n.ends[0].d.wait(deliveryBackoffCap)
			sent := n.now
			n.offer(0)
			n.offer(1)
			if took := n.drain(time.Minute, "one message each way after the idle hour"); took > 5*time.Second {
				t.Errorf("%.0f%% loss: the messages were acknowledged %v after Send", 100*loss, n.now.Sub(sent))
			}
		}
		for i := range 2 {
			none, with := runs[0][i], runs[1][i]
			mostSealed := none.sealed + deliveryRefusedRecords
			mostSent := none.sent + int(idle/longest) + 1 + deliveryBackoffCap + deliveryRefusedRecords
			t.Logf("%.0f%% loss, %v idle, end %d: with no refused frame its Delivery sealed %d records and sent %d frames, and its Link sent %d; with %d refused frames in all, its Delivery sealed %d records and sent %d frames, one per %v, and its Link sent %d; the bounds are %d records and %d frames",
				100*loss, idle, i, none.sealed, none.sent, none.link, refused, with.sealed, with.sent,
				(idle / time.Duration(max(with.sent, 1))).Round(10*time.Millisecond), with.link, mostSealed, mostSent)
			// The Delivery's records are counted and not the sequence numbers:
			// the Link's own echoes use numbers too, and on a path that loses
			// frames their count differs from one run to the next.
			if with.sealed > mostSealed {
				t.Errorf("%.0f%% loss: the Delivery of end %d sealed %d records in %v with refused frames arriving and %d without: want at most %d more",
					100*loss, i, with.sealed, idle, none.sealed, deliveryRefusedRecords)
			}
			if with.sent > mostSent {
				t.Errorf("%.0f%% loss: end %d sent %d frames of its Delivery in %v with refused frames arriving and %d without: want at most %d, one more per %v after the first five",
					100*loss, i, with.sent, idle, none.sent, mostSent, longest)
			}
		}
	}
}

// Frames the Link refuses arrive at an idle pair for an hour: at both ends
// at the same instant, at one end, and at the two in turn, from one a
// second to a thousand a second (one and a hundred in short mode), with and
// without applications that probe, and with and without one message each
// way as the hour begins. The answers
// two ends seal at the same moment cross on the path: each opens at the
// peer, moves both positions there, and leaves the peer's last frame out of
// date and unreported, so that the next refused frame draws a sealed answer
// again. A position starts no limit over, so each end stops at MaxSkip/8
// sealed answers and sends its last frame again from then on.
//
// Each run is held to the same hour with no refused frame: an end uses at
// most deliveryRefusedRecords sequence numbers more, whatever the rate and
// the placement. The bound counts nothing of what the end sealed in the run
// it is held to.
func TestDeliveryRefusedFramesAtBothEnds(t *testing.T) {
	const idle = time.Hour
	rates := []int{1, 10, 100, 1000}
	paths := []deliveryPath{{MinDelay: 10 * time.Millisecond, MaxDelay: 30 * time.Millisecond}, {MinDelay: 10 * time.Millisecond, MaxDelay: 250 * time.Millisecond}}
	if testing.Short() {
		rates, paths = []int{1, 100}, paths[:1]
	}
	var most uint64
	for _, path := range paths {
		for _, probe := range []bool{false, true} {
			for _, message := range []bool{false, true} {
				run := func(placement string, rate int) [2]deliveryIdleRun {
					n := newDeliveryNet(t, 31337, DeliveryOptions{}, path)
					n.probe = probe
					n.traffic(5*time.Second, [2]int{10, 10}, nil)
					n.drain(time.Minute, "before idling")
					n.advance(30 * time.Second)
					forged := n.refusedFrame()
					if message {
						n.offer(0)
						n.offer(1)
					}
					var refuse func(int)
					switch placement {
					case "both ends":
						refuse = func(int) {
							for i := range n.ends {
								n.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: forged})
							}
						}
					case "one end":
						refuse = func(int) { n.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: forged}) }
					case "the ends in turn":
						refuse = func(k int) { n.receive(k%2, deliveryPacket{to: k % 2, kind: linkItemFrame, data: forged}) }
					}
					return n.idleWithRefusedFrames(idle, time.Second/time.Duration(max(rate, 1)), refuse)
				}
				none := run("", 0)
				for _, placement := range []string{"both ends", "one end", "the ends in turn"} {
					for _, rate := range rates {
						with := run(placement, rate)
						for i := range 2 {
							if with[i].drawn > none[i].drawn+deliveryRefusedRecords {
								t.Errorf("path %v to %v, probing %v, a message each way %v, %d refused frames a second at %s: end %d used %d sequence numbers in %v, and %d with no refused frame: want at most %d more",
									path.MinDelay, path.MaxDelay, probe, message, rate, placement, i, with[i].drawn, idle, none[i].drawn, deliveryRefusedRecords)
							}
							if with[i].drawn > none[i].drawn {
								most = max(most, with[i].drawn-none[i].drawn)
							}
						}
					}
				}
				t.Logf("path %v to %v, probing %v, a message each way %v: with no refused frame the ends used %d and %d sequence numbers in %v",
					path.MinDelay, path.MaxDelay, probe, message, none[0].drawn, none[1].drawn, idle)
			}
		}
	}
	t.Logf("refused frames at both ends, at one and at the two in turn, %v a second: the most sequence numbers an end used beyond the same hour without them is %d, and the bound is %d",
		rates, most, deliveryRefusedRecords)
}

// deliveryByHand is a pair of ends on one channel whose path carries
// nothing by itself: every frame on its way is caught, and the test passes
// on the ones it chooses.
type deliveryByHand struct {
	*deliveryNet
	a, b *deliveryEnd
	// caught[i] holds the frames on their way to end i.
	caught [2][][]byte
}

// newDeliveryByHand brings a channel up, runs traffic over it for the given
// time, waits until both ends hold nothing, and then catches every frame.
func newDeliveryByHand(t *testing.T, seed uint64, traffic time.Duration) *deliveryByHand {
	t.Helper()
	return newDeliveryByHandOver(t, seed, traffic, record.ChannelOptions{})
}

// newDeliveryByHandOver is newDeliveryByHand with the Channel options the
// Links of both ends are made with.
func newDeliveryByHandOver(t *testing.T, seed uint64, traffic time.Duration, channel record.ChannelOptions) *deliveryByHand {
	t.Helper()
	h := &deliveryByHand{deliveryNet: newDeliveryNet(t, seed, DeliveryOptions{}, deliveryEvenPath)}
	h.channel = channel
	h.traffic(traffic, [2]int{10, 10}, nil)
	h.drain(time.Minute, "before the frames passed by hand")
	h.advance(5 * time.Second)
	h.a, h.b = h.ends[0], h.ends[1]
	if !h.a.link.Status().Up || h.a.link.Status().Tag != h.b.link.Status().Tag {
		t.Fatalf("no channel: %+v and %+v", h.a.link.Status(), h.b.link.Status())
	}
	h.hold = func(to int, kind linkItemKind, data []byte) bool {
		if kind == linkItemFrame {
			h.caught[to] = append(h.caught[to], data)
		}
		return false
	}
	return h
}

// pass hands end i the frames caught on their way to it.
func (h *deliveryByHand) pass(i int) {
	frames := h.caught[i]
	h.caught[i] = nil
	for _, frame := range frames {
		h.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: frame})
	}
}

// refuse hands end i a frame that its Link refuses as a replay before
// anything is authenticated: the kind of a handshake answer under the tag
// of the channel in use, which anyone on the path can make.
func (h *deliveryByHand) refuse(i int) {
	tag := h.ends[i].link.Status().Tag
	forged := append(append([]byte{}, tag[:]...), 0x03)
	h.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: append(forged, make([]byte, 16)...)})
}

// linkRecords has end i's application seal count records on the Link
// itself, which use the channel's numbers and reach nobody.
func (h *deliveryByHand) linkRecords(i int, count uint64) {
	h.t.Helper()
	for range count {
		if _, err := h.ends[i].link.Seal([]byte("not a delivery record")); err != nil {
			h.t.Fatal(err)
		}
	}
}

// unreportedAcknowledgement leaves the second end with an acknowledgement
// as the last frame it sealed, which the first end never opened: the first
// end's message arrives, and the answer is caught.
func (h *deliveryByHand) unreportedAcknowledgement() {
	h.t.Helper()
	h.offer(0)
	h.pass(1)
	h.advance(time.Second)
	h.caught = [2][][]byte{}
	if d := h.b.d; d.last == nil || d.stale || d.lastSeq < d.peerNext || d.lastAsks {
		h.t.Fatalf("the second end's last frame: sealed %v, out of date %v, number %d with the peer at %d, answered by itself %v: want an acknowledgement the peer has not reported",
			d.last != nil, d.stale, d.lastSeq, d.peerNext, d.lastAsks)
	}
}

// The last frame sealed is sent again, as the same bytes, for as long as it
// can still open at the peer: until the numbering has left it more than the
// replay window behind. Exactly the window behind, a refused frame draws
// it; one record further, the Delivery sends nothing, since a frame that
// may never open says nothing and the distance allows no new one.
func TestDeliveryLastFrameSentAgainUntilAReplayWindowBehind(t *testing.T) {
	h := newDeliveryByHand(t, 601, 2*time.Second)
	b := h.b
	h.unreportedAcknowledgement()
	last, window := b.d.last, uint64(record.DefaultReplayWindow)
	h.linkRecords(1, window-(b.link.Status().NextSequence-b.d.lastSeq))
	for _, c := range []struct {
		behind uint64
		again  bool
	}{{window, true}, {window + 1, false}} {
		if behind := b.link.Status().NextSequence - b.d.lastSeq; behind != c.behind {
			t.Fatalf("the numbering is %d past the last frame, want %d", behind, c.behind)
		}
		next, own := b.link.Status().NextSequence, b.own
		b.records = map[string]struct{}{}
		h.refuse(1)
		h.advance(20 * time.Second)
		_, same := b.records[string(last)]
		if sent := b.own - own; (sent > 0) != c.again || (c.again && (!same || len(b.records) != 1)) || b.link.Status().NextSequence != next {
			t.Fatalf("%d records past the last frame: a refused frame drew %d frames, %d different ones, the last frame among them %v, and %d new records: want the last frame again %v and no new record",
				c.behind, sent, len(b.records), same, b.link.Status().NextSequence-next, c.again)
		}
		h.linkRecords(1, 1)
	}
}

// The answer to a refused frame is due AckDelay after the first one, and
// the refused frames that arrive before then do not put it off: ten of
// them, 20 ms apart, draw the last frame once, at 100 ms.
func TestDeliveryAnswersARefusedFrameWhileMoreArrive(t *testing.T) {
	h := newDeliveryByHand(t, 603, 2*time.Second)
	b := h.b
	h.unreportedAcknowledgement()
	own := b.own
	for range 10 {
		h.refuse(1)
		h.advance(20 * time.Millisecond)
	}
	if sent := b.own - own; sent != 1 {
		t.Fatalf("ten refused frames in 200 ms drew %d frames, want one, AckDelay after the first", sent)
	}
}

// A frame that states a position past what this end has sealed is not
// believed: no record of this end's can have told the peer of it, and the
// distance counted from it would be below zero. The position exactly at the
// next sequence number is the most a frame can state, and it is taken.
func TestDeliveryIgnoresAPositionPastWhatItSealed(t *testing.T) {
	h := newDeliveryByHand(t, 604, 2*time.Second)
	a, b := h.a, h.b
	states := func(position uint64) {
		t.Helper()
		seen := a.d.recvNext
		a.d.recvNext = position
		frame := h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
		a.d.recvNext = seen
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	}
	next, position, room := b.link.Status().NextSequence, b.d.peerNext, b.d.Status().Room
	if position >= next || room == 0 || room >= uint64(record.DefaultReplayWindow) {
		t.Fatalf("the second end counts the peer at %d of %d with room %d: want records the peer has not reported", position, next, room)
	}
	states(next + 1)
	if b.d.peerNext != position || b.d.Status().Room != room {
		t.Fatalf("a frame stated position %d, one past the %d records sealed: the Delivery counts the peer at %d with room %d, want %d and %d as before",
			next+1, next, b.d.peerNext, b.d.Status().Room, position, room)
	}
	states(next)
	if b.d.peerNext != next || b.d.Status().Room != uint64(record.DefaultReplayWindow) {
		t.Fatalf("a frame stated position %d, every record sealed: the Delivery counts the peer at %d with room %d, want %d and %d",
			next, b.d.peerNext, b.d.Status().Room, next, record.DefaultReplayWindow)
	}
}

// A position is kept only when it is past the one the receiver holds: a
// frame sealed before another and overtaken by it on the path states an
// earlier position, and taken it would count records the peer has opened as
// unopened. A frame that states the position held, or one below it, leaves
// the count and the room as they were; one that states the next position is
// taken.
func TestDeliveryKeepsAPositionOnlyPastTheOneItHolds(t *testing.T) {
	h := newDeliveryByHand(t, 604, 2*time.Second)
	a, b := h.a, h.b
	states := func(position uint64) {
		t.Helper()
		seen := a.d.recvNext
		a.d.recvNext = position
		frame := h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
		a.d.recvNext = seen
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	}
	next, held := b.link.Status().NextSequence, b.d.peerNext
	if held < 2 || held >= next {
		t.Fatalf("the second end counts the peer at %d of %d: want a position and records the peer has not reported", held, next)
	}
	room := b.d.Status().Room
	for _, position := range []uint64{held - 1, held} {
		states(position)
		if b.d.peerNext != held || b.d.Status().Room != room {
			t.Fatalf("a frame stated position %d, and the second end holds %d: it counts the peer at %d with room %d, want %d and %d as before",
				position, held, b.d.peerNext, b.d.Status().Room, held, room)
		}
	}
	states(held + 1)
	if b.d.peerNext != held+1 || b.d.Status().Room != room+1 {
		t.Fatalf("a frame stated position %d, one past the %d held: the second end counts the peer at %d with room %d, want %d and %d",
			held+1, held, b.d.peerNext, b.d.Status().Room, held+1, room+1)
	}
}

// The receiver keeps a message that arrives ahead of a missing one only as
// far ahead as the peer seals before the missing one is acknowledged, a
// quarter of MaxSkip: the sixteenth after the last one handed over is held,
// and the seventeenth is dropped, to be sent again.
func TestDeliveryHoldsNoMessageFurtherAheadThanAQuarterOfMaxSkip(t *testing.T) {
	h := newDeliveryByHand(t, 605, 2*time.Second)
	a, b := h.a, h.b
	ahead := uint64(record.DefaultReplayWindow) / 4
	for _, c := range []struct {
		ahead uint64
		held  int
	}{{ahead + 1, 0}, {ahead, 1}} {
		frame := h.seal(0, deliveryData, a.d.stream, b.d.stream, b.d.delivered+c.ahead, a.d.acked+1, a.d.delivered)
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
		if len(b.d.held) != c.held {
			t.Fatalf("message %d after the last one handed over arrived: the Delivery holds %d messages, want %d", c.ahead, len(b.d.held), c.held)
		}
	}
}

// A new Delivery over a channel that has sealed more than MaxSkip records
// seals two acknowledgements past its limits, and no third, for as long as
// no frame of the peer's reports a position. Here five frames of the
// peer's open, each marked to be answered and none reporting a position,
// and the Delivery asks by itself as well: two records are sealed in all.
func TestDeliverySealsTwoRecordsPastItsLimitsAndNoThird(t *testing.T) {
	h := newDeliveryByHand(t, 606, 10*time.Second)
	a, b := h.a, h.b
	h.lose(0, false)
	if room, next := a.d.Status().Room, a.link.Status().NextSequence; room != 0 || next < uint64(record.DefaultReplayWindow) {
		t.Fatalf("the new Delivery counts room for %d records on a channel that has sealed %d: want none", room, next)
	}
	base := a.link.Status().NextSequence
	a.records = map[string]struct{}{}
	for range 5 {
		// The frame states that its sender has opened nothing.
		epoch, next := b.d.recvEpoch, b.d.recvNext
		b.d.recvEpoch, b.d.recvNext = 0, 0
		frame := h.seal(1, deliveryAck|deliveryShort, b.d.stream, a.d.stream, 0, b.d.acked+1, 0)
		b.d.recvEpoch, b.d.recvNext = epoch, next
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		h.advance(time.Second)
	}
	h.advance(time.Minute)
	if sealed := a.link.Status().NextSequence - base; sealed != deliveryUnheard || len(a.records) != deliveryUnheard || a.d.unheard != deliveryUnheard {
		t.Fatalf("with no position reported the new Delivery sealed %d records, %d different frames, and counts %d past its limits: want %d",
			sealed, len(a.records), a.d.unheard, deliveryUnheard)
	}
}

// A frame that opened for the first time and asks for an answer told the
// peer's position, and the answer is sealed while the distance is under
// MaxSkip, where an acknowledgement that answers nothing stops at seven
// eighths: at 63 records past the peer's position the answer is sealed, and
// at 64 it is not.
func TestDeliveryAnswersAFrameThatOpenedWhileUnderMaxSkip(t *testing.T) {
	h := newDeliveryByHand(t, 607, 2*time.Second)
	a, b := h.a, h.b
	maxSkip := uint64(record.DefaultReplayWindow)
	distance := func() uint64 { return a.link.Status().NextSequence - a.d.peerNext }
	// A frame of the peer's that is marked to be answered and reports the
	// position this end has already.
	asks := func() {
		t.Helper()
		seen := b.d.recvNext
		b.d.recvNext = a.d.peerNext
		frame := h.seal(1, deliveryAck|deliveryShort, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)
		b.d.recvNext = seen
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		h.advance(time.Second)
	}
	h.linkRecords(0, maxSkip-1-distance())
	next := a.link.Status().NextSequence
	asks()
	if sealed := a.link.Status().NextSequence - next; sealed != 1 {
		t.Fatalf("%d records past the peer's position, a frame that asks drew %d new records, want the answer", maxSkip-1, sealed)
	}
	if distance() != maxSkip {
		t.Fatalf("the numbering is %d past the peer's position, want %d", distance(), maxSkip)
	}
	asks()
	if sealed := a.link.Status().NextSequence - next; sealed != 1 {
		t.Fatalf("%d records past the peer's position, a frame that asks drew %d new records, want none", maxSkip, sealed-1)
	}
}

// tick has end i's Delivery look at its Link, as a call does that the
// application makes for any reason: a record the test had the Link seal
// directly sets no timer of the Delivery's.
func (h *deliveryByHand) tick(i int) {
	h.t.Helper()
	out, err := h.ends[i].d.Tick(h.now)
	if err != nil {
		h.t.Fatal(err)
	}
	h.act(i, out)
}

// opens hands end i a record that its peer's Link sealed and that is no
// frame of a Delivery: it opens, and says nothing of the peer's Delivery.
func (h *deliveryByHand) opens(i int) {
	h.t.Helper()
	frame, err := h.ends[1-i].link.Seal([]byte("not a delivery record"))
	if err != nil {
		h.t.Fatal(err)
	}
	h.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: frame})
}

// distance is how far end i's numbering is past the position its Delivery
// has of the peer.
func (h *deliveryByHand) distance(i int) uint64 {
	return h.ends[i].link.Status().NextSequence - h.ends[i].d.peerNext
}

// plaintext has end i's Link open a frame that the test caught, in place of
// its Delivery, and returns what the frame holds.
func (h *deliveryByHand) plaintext(i int, frame []byte) []byte {
	h.t.Helper()
	out, err := h.ends[i].link.Receive(h.now, frame)
	if err != nil || !out.Delivered {
		h.t.Fatalf("the Link made %v, %v of the frame, want its plaintext", out.Dropped, err)
	}
	return out.Plaintext
}

// An idle Delivery asks for the peer's position from a distance of half of
// MaxSkip, and not one record earlier, and every frame sealed from that
// distance on carries the flag that asks for an answer, and none sealed one
// record earlier: at 31 with the default MaxSkip an idle minute draws no
// frame and a message is sealed with kind 1; at 32 the Delivery seals an
// acknowledgement of kind 0x82 within ResendInterval, and a message is
// sealed with kind 0x81.
func TestDeliveryAsksAndFlagsFromHalfOfMaxSkip(t *testing.T) {
	half := uint64(record.DefaultReplayWindow) / 2
	t.Run("an idle Delivery", func(t *testing.T) {
		h := newDeliveryByHand(t, 612, 2*time.Second)
		a := h.a
		h.linkRecords(0, half-1-h.distance(0))
		h.tick(0)
		own := a.own
		h.advance(time.Minute)
		if sent := a.own - own; sent != 0 {
			t.Fatalf("%d records past the peer's position the idle Delivery sent %d frames in a minute, want none", half-1, sent)
		}
		h.linkRecords(0, 1)
		h.tick(0)
		h.caught[1] = nil
		h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay)
		if len(h.caught[1]) != 1 {
			t.Fatalf("%d records past the peer's position the idle Delivery sent %d frames within ResendInterval, want the one that asks", half, len(h.caught[1]))
		}
		if kind := h.plaintext(1, h.caught[1][0])[0]; kind != deliveryAck|deliveryShort {
			t.Fatalf("the frame that asks has kind %#x, want an acknowledgement with the flag, %#x", kind, deliveryAck|deliveryShort)
		}
	})
	t.Run("a message", func(t *testing.T) {
		h := newDeliveryByHand(t, 613, 2*time.Second)
		a := h.a
		h.linkRecords(0, half-1-h.distance(0))
		for _, c := range []struct {
			distance uint64
			kind     byte
		}{{half - 1, deliveryData}, {half, deliveryData | deliveryShort}} {
			if got := h.distance(0); got != c.distance {
				t.Fatalf("the numbering is %d past the peer's position, want %d", got, c.distance)
			}
			out, err := a.d.Send(h.now, []byte("a message"))
			if err != nil || len(out.Send) != 1 {
				t.Fatalf("Send: %d frames, %v", len(out.Send), err)
			}
			if kind := h.plaintext(1, out.Send[0])[0]; kind != c.kind {
				t.Fatalf("a message sealed %d records past the peer's position has kind %#x, want %#x", c.distance, kind, c.kind)
			}
		}
	})
}

// The frame that asks for the peer's position goes out five times into a
// path that carries nothing, the wait doubling, as one record: once sealed
// and four times as the same bytes. A record of the peer's that opens while
// the frame is in its first wait changes nothing, since the answer is not
// late yet. One that opens after the five sends the frame again at once.
func TestDeliveryAsksFiveTimesAndAgainWhenARecordOfThePeersOpens(t *testing.T) {
	h := newDeliveryByHand(t, 609, 2*time.Second)
	a := h.a
	h.linkRecords(0, uint64(record.DefaultReplayWindow)/2-h.distance(0))
	a.records = map[string]struct{}{}
	own := a.own
	h.tick(0)
	h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay/2)
	if sent := a.own - own; sent != 1 {
		t.Fatalf("the idle Delivery sent %d frames within ResendInterval of half of MaxSkip, want the one that asks", sent)
	}
	h.opens(0)
	if sent := a.own - own; sent != 1 {
		t.Fatalf("a record of the peer's opened in the first wait of the frame that asks and the Delivery sent %d frames in all, want that frame once", sent)
	}
	h.advance(time.Hour)
	if sent := a.own - own; sent != deliveryBackoffCap+1 || len(a.records) != 1 {
		t.Fatalf("into a path that carries nothing the Delivery sent %d frames in an hour, %d different ones: want %d times the same frame", sent, len(a.records), deliveryBackoffCap+1)
	}
	h.opens(0)
	if sent := a.own - own; sent != deliveryBackoffCap+2 || len(a.records) != 1 {
		t.Fatalf("a record of the peer's opened after the frame that asks had gone out %d times and the Delivery sent %d frames in all, %d different ones: want that frame once more, at once",
			deliveryBackoffCap+1, sent, len(a.records))
	}
}

// The frame that asks for the peer's position is sent again as the same
// bytes for as long as the peer has not reported it, and the peer reports
// it with a position past its number. Here the peer states the position
// that is the asking frame's own number, which reports every record before
// the frame and not the frame: when the distance is half of MaxSkip again,
// the Delivery sends that frame again and seals no record. With the
// position one past it the frame is reported, and the Delivery asks with a
// new record.
func TestDeliveryAsksWithTheSameFrameUntilThePeerReportsIt(t *testing.T) {
	half := uint64(record.DefaultReplayWindow) / 2
	for _, c := range []struct {
		past  uint64 // the position the peer states, less the asking frame's number
		again bool
	}{{0, true}, {1, false}} {
		h := newDeliveryByHand(t, 609, 2*time.Second)
		a, b := h.a, h.b
		h.linkRecords(0, half-h.distance(0))
		h.tick(0)
		h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay/2)
		asking, number := a.d.last, a.d.lastSeq
		if !a.d.lastAsks || a.link.Status().NextSequence-number != 1 {
			t.Fatalf("the last frame of the idle Delivery asks for an answer %v and has number %d of %d: want the frame that asks, sealed last", a.d.lastAsks, number, a.link.Status().NextSequence)
		}
		position := number + c.past
		seen := b.d.recvNext
		b.d.recvNext = position
		frame := h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)
		b.d.recvNext = seen
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		if a.d.peerNext != position {
			t.Fatalf("a frame of the peer's stated position %d and the Delivery counts the peer at %d", position, a.d.peerNext)
		}
		h.linkRecords(0, half-h.distance(0))
		a.records = map[string]struct{}{}
		next, own := a.link.Status().NextSequence, a.own
		h.tick(0)
		h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay/2)
		_, same := a.records[string(asking)]
		sealed := a.link.Status().NextSequence - next
		if a.own-own != 1 || len(a.records) != 1 || same != c.again || (sealed == 0) != c.again || sealed > 1 {
			t.Errorf("the peer stated position %d for the asking frame of number %d, and half of MaxSkip later the Delivery sent %d frames, %d different ones, the asking frame among them %v, and sealed %d records: want one frame, the asking frame again %v",
				position, number, a.own-own, len(a.records), same, sealed, c.again)
		}
	}
}

// A message whose frame the numbering has left behind is sent again as the
// same bytes while the frame is a replay window behind or less, and sealed
// again under a new number once it is one record further: exactly the
// window behind, the frame may still open at the peer. The peer's position
// is the latest here, so the distance allows a new record in both cases.
func TestDeliverySealsAMessageAgainOnlyMoreThanAReplayWindowBehind(t *testing.T) {
	h := newDeliveryByHand(t, 614, 2*time.Second)
	a, b := h.a, h.b
	window := uint64(record.DefaultReplayWindow)
	h.offer(0)
	if len(h.caught[1]) != 1 || len(a.d.queue) != 1 {
		t.Fatalf("%d frames caught, %d messages wait: want one message, sealed once", len(h.caught[1]), len(a.d.queue))
	}
	first, sequence := h.caught[1][0], a.d.queue[0].seq
	// reported has a frame of the first end's Delivery, which uses the next
	// number, open at the second end, and the second end state that
	// position in a frame of its own: no record of the first end's is past
	// the peer's position, and the distance allows a new one. The second
	// end has not been handed the message, and acknowledges nothing. It
	// returns the first end's next sequence number before the first end
	// was handed that frame.
	reported := func() uint64 {
		t.Helper()
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)})
		next := a.link.Status().NextSequence
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)})
		if a.d.peerNext != next || a.d.Status().Queued != 1 {
			t.Fatalf("the first end counts the peer at %d of %d and %d messages wait: want every record reported and one message", a.d.peerNext, next, a.d.Status().Queued)
		}
		return next
	}
	for _, c := range []struct {
		behind uint64
		again  bool
	}{{window, false}, {window + 1, true}} {
		a.records = map[string]struct{}{}
		h.linkRecords(0, c.behind-1-(a.link.Status().NextSequence-sequence))
		next := reported()
		if next-sequence != c.behind {
			t.Fatalf("the numbering is %d past the message's frame, want %d", next-sequence, c.behind)
		}
		h.caught = [2][][]byte{}
		h.advance(10 * time.Second)
		_, same := a.records[string(first)]
		sealed := a.link.Status().NextSequence - next
		if len(a.records) != 1 || same == c.again || (sealed == 1) != c.again || sealed > 1 {
			t.Fatalf("%d records past the message's frame the Delivery sent %d different frames in ten seconds, the frame as sealed among them %v, and sealed %d records: want the message sealed again %v",
				c.behind, len(a.records), same, sealed, c.again)
		}
	}
	got := b.got
	h.pass(1)
	if b.got != got+1 {
		t.Fatalf("the peer was handed %d messages from the frame sealed again, want 1", b.got-got)
	}
}

// The limits on answers to refused frames, the doubling wait and the count
// of answers that used a number, start over when a frame of the peer's
// Delivery acknowledges a message, hands one over, or moves the first
// message expected: the peer's application is sending, and what it sends
// again must be answered without the wait that refused frames built up.
// They do not start over for a frame that moves a position and nothing
// else, in either direction: the answer to a refused frame is such a frame,
// and refused frames cost their sender nothing.
func TestDeliveryLimitsOnAnswersToRefusedFramesStartOverForMessagesAndNotForPositions(t *testing.T) {
	h := newDeliveryByHand(t, 615, 2*time.Second)
	a, b := h.a, h.b
	position := func() {
		t.Helper()
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)})
	}
	// spend has the first end answer refused frames until the wait is the
	// longest. Its last frame is first made one the second end never opens,
	// the acknowledgement of a message. Before each refused frame, a frame
	// of the peer's opens that moves the position the first end sends back
	// and nothing else, which leaves that last frame out of date: every
	// answer is sealed.
	spend := func() {
		t.Helper()
		h.caught = [2][][]byte{}
		h.offer(1)
		h.pass(0)
		h.advance(time.Second)
		for turn := range deliveryBackoffCap + 1 {
			seen := a.d.recvNext
			position()
			if a.d.recvNext <= seen || a.d.repeats != uint(turn) || a.d.unopened != uint64(turn) {
				t.Fatalf("refused frame %d: a frame that moved the position to send back from %d to %d left the Delivery counting %d answers, %d of them sealed: want %d and %d",
					turn, seen, a.d.recvNext, a.d.repeats, a.d.unopened, turn, turn)
			}
			h.refuse(0)
			h.advance(a.d.wait(deliveryBackoffCap))
		}
	}
	limited := func(what string) {
		t.Helper()
		if a.d.repeats != deliveryBackoffCap+1 || a.d.unopened != deliveryBackoffCap+1 || a.d.repeatAfter.IsZero() {
			t.Fatalf("%s: the Delivery counts %d answers, %d of them sealed, and waits until %v: want %d, %d and a wait",
				what, a.d.repeats, a.d.unopened, a.d.repeatAfter, deliveryBackoffCap+1, deliveryBackoffCap+1)
		}
	}
	startedOver := func(what string) {
		t.Helper()
		if a.d.repeats != 0 || a.d.unopened != 0 || !a.d.repeatAfter.IsZero() {
			t.Fatalf("%s: the Delivery still counts %d answers, %d of them sealed, and waits until %v", what, a.d.repeats, a.d.unopened, a.d.repeatAfter)
		}
	}

	spend()
	limited("after frames that moved the position to send back")
	// The peer opens the answers and states its position in the first end's
	// numbering.
	h.pass(1)
	reported := a.d.peerNext
	position()
	if a.d.peerNext <= reported {
		t.Fatalf("the peer's position stayed at %d, want it moved", reported)
	}
	limited("after a frame that moved the peer's position")

	h.caught = [2][][]byte{}
	h.offer(0)
	h.pass(1)
	h.advance(2 * b.d.opts.AckDelay)
	limited("before the acknowledgement arrives")
	acknowledged := a.d.Status().Acknowledged
	h.pass(0)
	if a.d.Status().Acknowledged != acknowledged+1 {
		t.Fatalf("%d messages acknowledged, want one more than %d", a.d.Status().Acknowledged, acknowledged)
	}
	startedOver("after a frame that acknowledged a message")

	spend()
	limited("after frames that moved the position to send back")
	h.caught = [2][][]byte{}
	got := a.got
	h.offer(1)
	h.pass(0)
	if a.got != got+1 {
		t.Fatalf("%d messages handed over, want 1", a.got-got)
	}
	startedOver("after a frame that handed a message over")

	spend()
	limited("after frames that moved the position to send back")
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, a.d.delivered+2, b.d.delivered)})
	startedOver("after a frame that moved the first message expected")
}

// Once MaxSkip/8 answers to refused frames have used a number, the next
// answer is the last frame again, as the same bytes, although a newer one
// would state a later position: it uses no number, and it carries the
// acknowledgement. Here the first end's message was handed over and every
// frame of the second end's was lost. The frame that a refused frame draws
// after the eighth sealed answer is no new record, and it acknowledges the
// message when it arrives.
func TestDeliveryAnswersWithItsLastFrameWhenNoNumberIsLeft(t *testing.T) {
	h := newDeliveryByHand(t, 616, 2*time.Second)
	a, b := h.a, h.b
	h.unreportedAcknowledgement()
	// outOfDate has a frame of the first end's open at the second that
	// moves the position to send back and nothing else.
	outOfDate := func() {
		t.Helper()
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)})
		if !b.d.stale {
			t.Fatal("the second end's last frame is not out of date")
		}
	}
	limit := uint64(record.DefaultReplayWindow) / 8
	for range limit {
		outOfDate()
		h.refuse(1)
		h.advance(b.d.wait(deliveryBackoffCap))
	}
	if b.d.unopened != limit {
		t.Fatalf("the second end sealed %d answers to refused frames, want %d", b.d.unopened, limit)
	}
	h.caught = [2][][]byte{}
	next, own := b.link.Status().NextSequence, b.own
	outOfDate()
	h.refuse(1)
	h.advance(b.d.wait(deliveryBackoffCap))
	if sent := b.own - own; sent != 1 || len(h.caught[0]) != 1 || b.link.Status().NextSequence != next {
		t.Fatalf("after %d sealed answers a refused frame drew %d frames and %d new records: want the last frame again and no record", limit, sent, b.link.Status().NextSequence-next)
	}
	if a.d.Status().Queued != 1 {
		t.Fatalf("%d messages wait at the first end, want the one whose acknowledgement was lost", a.d.Status().Queued)
	}
	h.pass(0)
	if a.d.Status().Queued != 0 {
		t.Fatalf("the frame sent again left %d messages unacknowledged at the first end, want none", a.d.Status().Queued)
	}
}

// A rekey starts the numbering over, and the Link seals a record of its own
// in the new epoch before the Delivery sees it. The Delivery counts from
// where it first saw the numbering: that record is one it knows nothing of,
// and where it alone puts the distance at the limit of an acknowledgement,
// with no position reported in the epoch, the Delivery seals the frame that
// asks all the same, once, and counts it as sealed past its limits.
func TestDeliveryCountsANewEpochFromWhereItFirstSawIt(t *testing.T) {
	n := newDeliveryNet(t, 617, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before the rekey")
	if _, err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	a, b := n.ends[0], n.ends[1]
	at := func(status record.LinkStatus) bool { return status.Epoch == 1 && !status.Rekeying }
	for start := n.now; !at(a.link.Status()) || !at(b.link.Status()); n.advance(100 * time.Millisecond) {
		if n.now.Sub(start) > 4*DriverRekeyTimeout {
			t.Fatalf("no second epoch: %+v and %+v", a.link.Status(), b.link.Status())
		}
	}
	n.hold = func(int, linkItemKind, []byte) bool { return false }
	limit := uint64(record.DefaultReplayWindow) / 8 * 7
	if next := a.link.Status().NextSequence; next == 0 || next >= limit || a.d.peerNext != 0 {
		t.Fatalf("the epoch's numbering is at %d and the Delivery counts the peer at %d: want a record of the Link's own, fewer than %d, and no position", next, a.d.peerNext, limit)
	}
	for a.link.Status().NextSequence < limit {
		if _, err := a.link.Seal([]byte("not a delivery record")); err != nil {
			t.Fatal(err)
		}
	}
	a.records = map[string]struct{}{}
	out, err := a.d.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.act(0, out)
	n.advance(time.Hour)
	if sealed := a.link.Status().NextSequence - limit; sealed != 1 || len(a.records) != 1 || a.d.unheard != 1 {
		t.Fatalf("%d records into the epoch, %d of them sealed since the Delivery saw it, the Delivery sealed %d records in an hour, %d different frames, and counts %d past its limits: want the one that asks",
			limit, limit-a.d.base, sealed, len(a.records), a.d.unheard)
	}
}

// deliveryHeaderField is one field of a frame's header as the documentation
// of Delivery lays it out: its name there, its size, and its value.
type deliveryHeaderField struct {
	name  string
	size  int
	value uint64
}

// encodeDeliveryHeader writes the fields one after the other, every number
// big-endian.
func encodeDeliveryHeader(fields []deliveryHeaderField) []byte {
	var p []byte
	for _, field := range fields {
		switch field.size {
		case 1:
			p = append(p, byte(field.value))
		case 4:
			p = binary.BigEndian.AppendUint32(p, uint32(field.value))
		default:
			p = binary.BigEndian.AppendUint64(p, field.value)
		}
	}
	return p
}

// The header of a frame, field by field as the documentation of Delivery
// lays it out for a port: 61 bytes, every number big-endian, the marker
// computed here from the label the documentation names. One
// acknowledgement and one message frame of the first end are opened by the
// second end's Link, the plaintext is compared with the fields written out
// here, and the record's position that the Link reports with it
// (LinkOutput.OpenedAt) with the epoch and the next sequence number of the
// first end's status just before the frame was sealed: the frame's own
// numbers are its record's, and the header does not repeat them.
//
// A layout with two fields in each other's place passes such a comparison
// when the two hold the same value, so the frames are made to hold a
// different value in every field, and none of them zero but the message
// number of the acknowledgement, which is zero by definition: the first
// end has sent 20 messages and the second 12; the channel is in its third
// epoch, and the frame of the peer's that the first end opened latest was
// sealed in the second; both frames are sealed half of MaxSkip past the
// peer's position, so both carry the flag; and the message is the second
// of two that wait. The test then writes the header with each two
// neighbouring fields exchanged, and requires every one of those to differ
// from the frame.
func TestDeliveryFrameHeaderLayout(t *testing.T) {
	if deliveryData != 1 || deliveryAck != 2 || deliveryShort != 0x80 || deliveryHeaderSize != 61 {
		t.Fatalf("kinds %d and %d, flag %#x, header of %d bytes: want 1, 2, 0x80 and 61", deliveryData, deliveryAck, deliveryShort, deliveryHeaderSize)
	}
	n := newDeliveryNet(t, 608, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{10, 6}, nil)
	n.drain(time.Minute, "before the rekeys")
	a, b := n.ends[0], n.ends[1]
	if a.d.peerStream != b.d.stream || b.d.peerStream != a.d.stream {
		t.Fatal("the Deliveries do not seal for each other")
	}
	rekey := func(epoch uint32) {
		t.Helper()
		if _, err := n.rekey(); err != nil {
			t.Fatal(err)
		}
		at := func(status record.LinkStatus) bool { return status.Epoch == epoch && !status.Rekeying }
		for start := n.now; !at(a.link.Status()) || !at(b.link.Status()); n.advance(100 * time.Millisecond) {
			if n.now.Sub(start) > 4*DriverRekeyTimeout {
				t.Fatalf("no epoch %d: %+v and %+v", epoch, a.link.Status(), b.link.Status())
			}
		}
	}
	linkRecords := func(e *deliveryEnd, until uint64) {
		t.Helper()
		for e.link.Status().NextSequence < until {
			if _, err := e.link.Seal([]byte("not a delivery record")); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The frame of the peer's that the first end opens latest: one of the
	// second epoch, with a sequence number that is not zero.
	rekey(1)
	linkRecords(b, 5)
	peer := b.link.Status()
	n.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: n.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)})
	rekey(2)

	// From here on the test passes the frames on itself.
	var caught [][]byte
	n.hold = func(to int, kind linkItemKind, data []byte) bool {
		if to == 1 && kind == linkItemFrame {
			caught = append(caught, data)
		}
		return false
	}
	// opened returns the plaintext of a frame the first end sealed when its
	// status was link, and checks that the record that carries it has the
	// position that status gave the next record: the frame's own epoch and
	// sequence number, which the header does not hold.
	opened := func(frame []byte, link record.LinkStatus) []byte {
		t.Helper()
		out, err := b.link.Receive(n.now, frame)
		if err != nil || !out.Delivered {
			t.Fatalf("the Link made %v, %v of the frame, want its plaintext", out.Dropped, err)
		}
		if out.OpenedAt.Epoch != link.Epoch || out.OpenedAt.Sequence != link.NextSequence {
			t.Fatalf("the frame opened at %+v, want epoch %d and sequence number %d", out.OpenedAt, link.Epoch, link.NextSequence)
		}
		return out.Plaintext
	}
	compare := func(what string, got []byte, fields []deliveryHeaderField, message []byte) {
		t.Helper()
		seen := map[uint64]string{}
		for _, field := range fields {
			if field.value == 0 && field.name == "message number" && message == nil {
				continue
			}
			if other, dup := seen[field.value]; dup || field.value == 0 {
				t.Fatalf("%s: the %s is %d, as the %s is, or zero: the comparison could not tell the two fields apart", what, field.name, field.value, other)
			}
			seen[field.value] = field.name
		}
		if want := append(encodeDeliveryHeader(fields), message...); !bytes.Equal(got, want) {
			t.Fatalf("%s is\n%x, want\n%x", what, got, want)
		}
		for k := range len(fields) - 1 {
			exchanged := slices.Clone(fields)
			exchanged[k], exchanged[k+1] = exchanged[k+1], exchanged[k]
			if bytes.Equal(got, append(encodeDeliveryHeader(exchanged), message...)) {
				t.Errorf("%s: the %s and the %s could change places and the frame would compare equal", what, fields[k].name, fields[k+1].name)
			}
		}
		t.Logf("%s: %x", what, got)
	}
	// The marker, from the label as the documentation writes it.
	label := sha512.Sum384([]byte("ake-delivery-frame-v1"))
	marker := binary.BigEndian.Uint64(label[:8])
	fields := func(kind byte, message uint64, status DeliveryStatus) []deliveryHeaderField {
		return []deliveryHeaderField{
			// In the order of the offsets: 0, 1, 9, 17, 25, 33, 41, 49, 53.
			{"kind, with the flag in its top bit", 1, uint64(kind)},
			{"marker", 8, marker},
			{"sender's stream", 8, a.d.stream},
			{"stream it is sealed for", 8, b.d.stream},
			{"message number", 8, message},
			{"first message unacknowledged", 8, status.Acknowledged + 1},
			{"last message handed over", 8, status.Delivered},
			{"epoch of the peer's frame", 4, uint64(peer.Epoch)},
			{"position", 8, peer.NextSequence + 1},
		}
	}

	// The acknowledgement: the first end asks for the peer's position once
	// its Link has sealed half of MaxSkip in the epoch.
	linkRecords(a, uint64(record.DefaultReplayWindow)/2+1)
	out, err := a.d.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.act(0, out)
	link, status := a.link.Status(), a.d.Status()
	n.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay)
	if len(caught) != 1 {
		t.Fatalf("the first end sent %d frames, want the one that asks for the peer's position", len(caught))
	}
	compare("the acknowledgement", opened(caught[0], link), fields(deliveryAck|deliveryShort, 0, status), nil)

	// The message: the second of two that wait.
	if out, err = a.d.Send(n.now, []byte("a message that waits before it")); err != nil {
		t.Fatal(err)
	}
	n.act(0, out)
	message := []byte("the message follows the header")
	link, status = a.link.Status(), a.d.Status()
	if out, err = a.d.Send(n.now, message); err != nil || len(out.Send) != 1 {
		t.Fatalf("Send: %d frames, %v", len(out.Send), err)
	}
	compare("the message frame", opened(out.Send[0], link), fields(deliveryData|deliveryShort, status.Sent+1, status), message)
}

// A full queue refuses and takes nothing; messages passed in before there
// is a channel wait for it; and toward a peer whose Link options differ
// there is never a channel, which the Delivery reports while it holds what
// it was given.
func TestDeliveryWithoutAChannel(t *testing.T) {
	clean := deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond}
	t.Run("the queue is full", func(t *testing.T) {
		n := newDeliveryNet(t, 1, DeliveryOptions{QueueLimit: 8}, clean)
		n.cutHandshakes = true
		n.advance(time.Second)
		for range 20 {
			n.offer(0)
		}
		e := n.ends[0]
		if status := e.d.Status(); status.Queued != 8 || status.InFlight != 0 || len(e.pending) != 12 || e.refused == 0 {
			t.Fatalf("status %+v, %d kept by the application, %d refusals", status, len(e.pending), e.refused)
		}
		if _, err := e.d.Send(n.now, []byte("one more")); !errors.Is(err, ErrDeliveryQueueFull) {
			t.Fatalf("Send on a full queue: %v", err)
		}
		if _, err := e.link.Seal(nil); !errors.Is(err, record.ErrNoChannel) {
			t.Fatalf("Seal: %v, want ErrNoChannel", err)
		}
		n.advance(40 * time.Second)
		if e.stalls[DeliveryNoChannel] != 1 || n.ends[1].got != 0 {
			t.Fatalf("stalls %v, %d delivered: want one report of no channel and nothing delivered", e.stalls, n.ends[1].got)
		}
		n.cutHandshakes = false
		took := n.drain(10*time.Minute, "once there is a channel")
		if n.ends[1].got != 20 {
			t.Fatalf("%d delivered, want 20", n.ends[1].got)
		}
		t.Logf("20 messages given before the channel existed were delivered %v after the handshake path opened, %d refusals on the way", took, e.refused)
	})
	t.Run("the peer's options differ", func(t *testing.T) {
		n := newDeliveryNet(t, 2, DeliveryOptions{}, clean)
		n.ends[1].slow = true
		for range 5 {
			n.offer(0)
		}
		n.advance(5 * time.Minute)
		e := n.ends[0]
		status := e.d.Status()
		if status.Queued != 5 || status.InFlight != 0 || n.ends[1].got != 0 {
			t.Fatalf("status %+v, %d delivered: the messages are not held", status, n.ends[1].got)
		}
		if e.stalls[DeliveryNoChannel] < 9 || e.stalls[DeliveryUnacknowledged] != 0 {
			t.Fatalf("stalls %v: want one report of no channel every 30 seconds", e.stalls)
		}
		if e.count(record.LinkOptionsMismatch)+n.ends[1].count(record.LinkOptionsMismatch) == 0 {
			t.Fatal("neither Link reported the mismatch")
		}
		t.Logf("5 minutes: %d reports of no channel, %d and %d mismatch events, 5 messages held", e.stalls[DeliveryNoChannel],
			e.count(record.LinkOptionsMismatch), n.ends[1].count(record.LinkOptionsMismatch))
	})
}

// NewDelivery and SetLink refuse what cannot work, and a record that is not
// a Delivery's is dropped without being handed over.
func TestDeliveryUsage(t *testing.T) {
	n := newDeliveryNet(t, 9, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	n.advance(5 * time.Second)
	link := n.ends[0].link
	for name, opts := range map[string]DeliveryOptions{
		"a negative interval":         {ResendInterval: -1},
		"a negative queue limit":      {QueueLimit: -1},
		"a MaxSkip below the Link's":  {MaxSkip: 4},
		"a MaxSkip above the Link's":  {MaxSkip: 128},
		"a window below the Link's":   {ReplayWindow: 32, MaxSkip: 64},
		"a negative stall time":       {StallAfter: -1},
		"a negative acknowledge time": {AckDelay: -1},
		// Sixteen times such an interval is more than a Duration holds.
		"an interval whose longest wait overflows": {ResendInterval: deliveryMaxDuration + 1},
		"the longest interval there is":            {ResendInterval: math.MaxInt64},
		"an acknowledge time above the limit":      {AckDelay: deliveryMaxDuration + 1},
		"a stall time above the limit":             {StallAfter: math.MaxInt64},
	} {
		if _, err := NewDelivery(link, opts); !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("%s: %v, want ErrUsage", name, err)
		}
	}
	// The longest durations allowed: every wait is positive, and a time that
	// far ahead is after now.
	longest, err := NewDelivery(link, DeliveryOptions{ResendInterval: deliveryMaxDuration, AckDelay: deliveryMaxDuration, StallAfter: deliveryMaxDuration})
	if err != nil {
		t.Fatalf("the longest durations: %v", err)
	}
	for tries := range uint(70) {
		if wait := longest.wait(tries); wait < deliveryMaxDuration || !n.now.Add(wait).After(n.now) {
			t.Fatalf("the wait after %d tries is %v", tries, wait)
		}
	}
	// Each Delivery has a stream identifier of its own, which is not the
	// zero that stands for none, and none is made without one.
	other, err := NewDelivery(link, DeliveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if longest.stream == 0 || other.stream == 0 || longest.stream == other.stream {
		t.Fatalf("stream identifiers %x and %x", longest.stream, other.stream)
	}
	for _, have := range []int{0, 7} {
		t.Run(fmt.Sprintf("a random source that ends after %d bytes", have), func(t *testing.T) {
			endSystemRandomAfter(t, have)
			if d, err := NewDelivery(link, DeliveryOptions{}); d != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("NewDelivery: %v, %v, want no Delivery and io.ErrUnexpectedEOF", d, err)
			}
		})
	}
	if _, err := NewDelivery(nil, DeliveryOptions{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a nil Link: %v, want ErrUsage", err)
	}
	if err := n.ends[0].d.SetLink(nil); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("SetLink(nil): %v, want ErrUsage", err)
	}
	for stall, want := range map[DeliveryStall]string{
		DeliveryNotStalled: "not stalled", DeliveryNoChannel: "no channel",
		DeliveryUnacknowledged: "unacknowledged", 9: "DeliveryStall(9)",
	} {
		if stall.String() != want {
			t.Fatalf("%d is %q, want %q", stall, stall, want)
		}
	}
	// Records the application sealed on the Link itself: one too short for
	// a header, one with a kind no Delivery uses.
	for _, plaintext := range [][]byte{[]byte("not a delivery record"), make([]byte, deliveryHeaderSize+4)} {
		frame, err := link.Seal(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		n.transmit(1, linkItemFrame, frame)
	}
	n.offer(0)
	n.drain(time.Minute, "after two records of another kind")
	if n.ends[1].got != 1 {
		t.Fatalf("%d messages handed over, want 1", n.ends[1].got)
	}
	// A change made on the Link directly is something for Tick to see, and
	// after Zero the Link's error is the Delivery's.
	link.Zero()
	if wake := n.ends[0].d.Wake(); wake.IsZero() || wake.After(n.now) {
		t.Fatalf("Wake after the Link changed: %v, want a time that has passed", wake)
	}
	if _, err := n.ends[0].d.Tick(n.now); !errors.Is(err, record.ErrClosed) {
		t.Fatalf("Tick on a closed Link: %v, want ErrClosed", err)
	}
	if _, err := n.ends[0].d.Receive(n.now, nil); !errors.Is(err, record.ErrClosed) {
		t.Fatalf("Receive on a closed Link: %v, want ErrClosed", err)
	}
}

// Random schedules of everything above: paths of every quality, cuts in one
// direction and in both, restarts, rekeys, a handshake path that comes and
// goes, bursts and silence, with and without probing. In each, every
// message is handed over once and in order (act), and while messages wait
// the Delivery acknowledges some or reports a stall at least every
// StallAfter, which is 30 seconds here (advance).
func TestDeliveryRandomSchedules(t *testing.T) {
	schedules := 200
	if testing.Short() {
		schedules = 12
	}
	var messages uint64
	var replaced, stalls, rebuilds, slowest int
	var worst time.Duration
	for schedule := range schedules {
		rng := rand.New(rand.NewPCG(uint64(schedule), 23))
		path := deliveryPath{
			Loss: rng.Float64() * 0.3, Dup: rng.Float64() * 0.1,
			MinDelay: time.Duration(1+rng.IntN(50)) * time.Millisecond,
		}
		path.MaxDelay = path.MinDelay + time.Duration(rng.IntN(450))*time.Millisecond
		var opts DeliveryOptions
		if rng.IntN(3) == 0 {
			opts = DeliveryOptions{AckDelay: time.Nanosecond, ResendInterval: time.Second}
		}
		n := newDeliveryNet(t, uint64(5000+schedule), opts, path)
		// Every other schedule has applications that test the channel at a
		// reported stall; in the rest they wait.
		n.tests = schedule%2 == 0
		n.probe = rng.IntN(2) == 0
		rate := [2]int{rng.IntN(11), rng.IntN(11)}
		for range 12 {
			d := time.Duration(2+rng.IntN(40)) * time.Second
			switch rng.IntN(10) {
			case 0:
				n.cut = [2]bool{true, true}
			case 1:
				n.cut = [2]bool{rng.IntN(2) == 0, false}
				n.cut[1] = !n.cut[0]
			case 2:
				// A long cut, in one direction or both.
				n.cut = [2]bool{rng.IntN(3) > 0, rng.IntN(3) > 0}
				d = time.Duration(1+rng.IntN(10)) * time.Minute
			case 3:
				n.advance(0)
				n.boot(rng.IntN(2))
			case 4:
				n.advance(0)
				n.boot(0)
				n.boot(1)
			case 5:
				n.rekeyIfPossible()
			case 6:
				n.cutHandshakes = !n.cutHandshakes
			case 7:
				n.advance(0)
				i := rng.IntN(2)
				for range 50 + rng.IntN(250) {
					n.offer(i)
				}
			case 8:
				rate = [2]int{rng.IntN(11), rng.IntN(11)}
			case 9:
				rate = [2]int{}
			}
			n.traffic(d, rate, nil)
			n.cut = [2]bool{}
		}
		n.cutHandshakes = false
		took := n.drain(2*time.Hour, fmt.Sprintf("schedule %d", schedule))
		if took > worst {
			worst, slowest = took, schedule
		}
		if took > 2*time.Minute {
			for i, e := range n.ends {
				t.Logf("schedule %d drained after %v: end %d stalls %v, stall probes %d, rebuilds %d, link events up %d replaced %d down %d stalled %d recovered %d, last handed a message %v before the end",
					schedule, took, i, e.stalls, e.probes, e.rebuilds, e.count(record.LinkUp), e.count(record.LinkReplaced),
					e.count(record.LinkDown), e.count(record.LinkStalled), e.count(record.LinkRecovered), n.now.Sub(e.gotAt).Round(time.Second))
			}
		}
		for _, e := range n.ends {
			messages += e.got
			stalls += e.stalls[DeliveryUnacknowledged]
			rebuilds += e.rebuilds
		}
		replaced += n.ends[0].count(record.LinkReplaced)
	}
	t.Logf("%d schedules: %d messages delivered once and in order, %d stalls reported, %d rebuilds asked for, %d channels replaced, longest drain after the last message %v (schedule %d)",
		schedules, messages, stalls, rebuilds, replaced, worst.Round(time.Second), slowest)
}
