// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// driversWith returns the two Drivers of a fresh Channel pair whose ends have
// the given Channel options.
func driversWith(t *testing.T, initiator, responder ChannelOptions) (*Driver, *Driver) {
	t.Helper()
	chA, chB := testChannels(t, initiator, responder)
	opts := DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout}
	a, err := NewDriver(chA, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewDriver(chB, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Zero)
	t.Cleanup(b.Zero)
	return a, b
}

// frameNet carries frames between two Drivers in virtual time. lose decides
// which frames are lost; its first argument says whether the frame is on its
// way to the responder.
type frameNet struct {
	t          *testing.T
	a, b       *Driver
	now        time.Time
	lose       func(toResponder bool, frame []byte) bool
	toA, toB   [][]byte
	lostToA    int
	lostToB    int
	completedA int
}

func newFrameNet(t *testing.T, a, b *Driver) *frameNet {
	return &frameNet{t: t, a: a, b: b, now: driverEpochStart}
}

// pump delivers everything in flight, and what that draws, until it is quiet.
func (n *frameNet) pump() {
	n.t.Helper()
	for len(n.toA)+len(n.toB) > 0 {
		toB, toA := n.toB, n.toA
		n.toB, n.toA = nil, nil
		for _, frame := range toB {
			if n.lose != nil && n.lose(true, frame) {
				n.lostToB++
				continue
			}
			out, err := n.b.Receive(n.now, frame)
			if err != nil {
				n.t.Fatalf("responder Receive: %v", err)
			}
			n.toA = append(n.toA, out.Send...)
		}
		for _, frame := range toA {
			if n.lose != nil && n.lose(false, frame) {
				n.lostToA++
				continue
			}
			out, err := n.a.Receive(n.now, frame)
			if err != nil {
				n.t.Fatalf("initiator Receive: %v", err)
			}
			if out.Event == DriverRekeyCompleted {
				n.completedA++
			}
			n.toB = append(n.toB, out.Send...)
		}
	}
}

// attempt runs one rekey attempt to its end, driving the initiator's timer
// from Wake, and returns how it ended for the initiator. The handshake
// reaches the responder on its own path. between, if set, runs after every
// delivery, for traffic.
func (n *frameNet) attempt(between func()) DriverEvent {
	n.t.Helper()
	freshA, freshB := testSessions(n.t)
	started, err := n.a.StartRekey(n.now, freshA)
	if err != nil {
		n.t.Fatalf("StartRekey: %v", err)
	}
	n.toB = append(n.toB, started.Send...)
	added, err := n.b.AddHandshake(n.now, freshB)
	if err != nil {
		n.t.Fatalf("AddHandshake: %v", err)
	}
	n.toA = append(n.toA, added.Send...)
	completed := n.completedA
	for range 200 {
		n.pump()
		if between != nil {
			between()
			n.pump()
		}
		if !n.a.Rekeying() {
			if _, err := n.b.Tick(n.now); err != nil {
				n.t.Fatal(err)
			}
			if n.completedA == completed {
				n.t.Fatal("the initiator stopped rekeying without an event")
			}
			return DriverRekeyCompleted
		}
		wake := n.a.Wake()
		if wake.IsZero() {
			n.t.Fatal("a rekey is in progress and no timer is asked for")
		}
		if wake.After(n.now) {
			n.now = wake
		}
		out, err := n.a.Tick(n.now)
		if err != nil {
			n.t.Fatalf("Tick: %v", err)
		}
		n.toB = append(n.toB, out.Send...)
		if _, err := n.b.Tick(n.now); err != nil {
			n.t.Fatal(err)
		}
		if out.Event != DriverNoEvent {
			return out.Event
		}
	}
	n.t.Fatal("the attempt did not end")
	return DriverNoEvent
}

// data seals payload at from and gives it to to. It returns why the record
// was dropped, if it was.
func (n *frameNet) data(from, to *Driver, payload string) error {
	n.t.Helper()
	frame, err := from.Seal([]byte(payload))
	if err != nil {
		n.t.Fatalf("Seal: %v", err)
	}
	out, err := to.Receive(n.now, frame)
	if err != nil {
		n.t.Fatalf("Receive: %v", err)
	}
	if out.Dropped != nil {
		return out.Dropped
	}
	if !out.Delivered || string(out.Plaintext) != payload {
		n.t.Fatalf("data %q delivered=%v as %q", payload, out.Delivered, out.Plaintext)
	}
	return nil
}

// The initiator retransmits one control frame, byte for byte, and the
// responder answers with one reply, byte for byte. A repeat that arrives less
// than one interval after the last answer draws nothing.
func TestDriverRetransmitsTheSameControlFrame(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := one(t, "StartRekey", started)
	if len(confirmation) != controlFrameSize || confirmation[0] != frameControl || confirmation[1] != controlConfirmation {
		t.Fatalf("confirmation frame % x", confirmation)
	}
	reply := one(t, "confirmation", receive(t, "confirmation", b, now, confirmation))
	if len(reply) != controlFrameSize || reply[0] != frameControl || reply[1] != controlReply {
		t.Fatalf("reply frame % x", reply)
	}
	if out := receive(t, "repeat within the interval", b, now.Add(testResend-time.Nanosecond), confirmation); len(out.Send) != 0 {
		t.Fatal("a repeat within the interval drew a second reply")
	}
	for i := 1; i <= 3; i++ {
		now = now.Add(testResend)
		resent, err := a.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(one(t, "Tick", resent), confirmation) {
			t.Fatalf("resend %d is not the same frame", i)
		}
		again := receive(t, "resent confirmation", b, now, resent.Send[0])
		if !bytes.Equal(one(t, "resent confirmation", again), reply) {
			t.Fatalf("answer %d is not the same frame", i)
		}
	}
	// Sending and resending the confirmation used no sequence number.
	if a.ch.sendSeq != 0 || b.ch.sendSeq != 0 {
		t.Fatalf("control frames consumed sequence numbers: initiator %d, responder %d", a.ch.sendSeq, b.ch.sendSeq)
	}
}

// A long outage in one direction, with the initiator trying to rekey all the
// while, leaves nothing behind: the first attempt after it completes and data
// flows both ways. Control frames have no sequence numbers to fall behind.
func TestDriverOneWayOutageDoesNotStopADirection(t *testing.T) {
	for name, towardResponder := range map[string]bool{"toward the responder": true, "toward the initiator": false} {
		t.Run(name, func(t *testing.T) {
			a, b := driversWith(t, ChannelOptions{}, ChannelOptions{})
			n := newFrameNet(t, a, b)
			outage := true
			n.lose = func(toResponder bool, _ []byte) bool { return outage && toResponder == towardResponder }
			for i := range 5 {
				if event := n.attempt(nil); event != DriverRekeyAborted {
					t.Fatalf("attempt %d during the outage: %v", i, event)
				}
			}
			// The default MaxSkip is DefaultReplayWindow.
			if lost := n.lostToA + n.lostToB; lost <= DefaultReplayWindow {
				t.Fatalf("only %d frames were lost; the test needs more than MaxSkip", lost)
			}
			outage = false
			if event := n.attempt(nil); event != DriverRekeyCompleted {
				t.Fatalf("first attempt after the outage: %v", event)
			}
			if err := n.data(a, b, "to the responder"); err != nil {
				t.Fatal(err)
			}
			if err := n.data(b, a, "to the initiator"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A direction that a gap of more than MaxSkip records has stopped resumes at
// the next rekey: nothing has to cross it as a record of the old epoch, and
// the new epoch starts its sequence again. The records of the gap stay lost.
//
// With StrictOrder one lost record is such a gap, and the rekey passes over
// it in the same way.
func TestDriverRekeyRevivesAStoppedDirection(t *testing.T) {
	for name, c := range map[string]struct {
		fromInitiator bool
		opts          ChannelOptions
		lost          int
		refusal       error
	}{
		// The default MaxSkip is DefaultReplayWindow.
		"initiator to responder":         {true, ChannelOptions{}, DefaultReplayWindow + 36, ErrTooFarAhead},
		"responder to initiator":         {false, ChannelOptions{}, DefaultReplayWindow + 36, ErrTooFarAhead},
		"strict, initiator to responder": {true, ChannelOptions{StrictOrder: true}, 1, ErrOutOfOrder},
		"strict, responder to initiator": {false, ChannelOptions{StrictOrder: true}, 1, ErrOutOfOrder},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := driversWith(t, c.opts, c.opts)
			n := newFrameNet(t, a, b)
			from, to := a, b
			if !c.fromInitiator {
				from, to = b, a
			}
			for range c.lost {
				if _, err := from.Seal([]byte("lost")); err != nil {
					t.Fatal(err)
				}
			}
			if err := n.data(from, to, "across the gap"); !errors.Is(err, c.refusal) {
				t.Fatalf("data across the gap dropped for %v, want %v", err, c.refusal)
			}
			if event := n.attempt(nil); event != DriverRekeyCompleted {
				t.Fatalf("rekey over a stopped direction: %v", event)
			}
			if err := n.data(from, to, "revived"); err != nil {
				t.Fatalf("data after the rekey: %v", err)
			}
			if err := n.data(to, from, "the other way"); err != nil {
				t.Fatalf("data the other way: %v", err)
			}
		})
	}
}

// Lost confirmations and replies are recovered under heavy traffic, here 100
// data records each way per resend interval. A control frame cannot arrive
// too late for the replay window, because it is not in it.
func TestDriverControlFramesPassHeavyTraffic(t *testing.T) {
	a, b := driversWith(t, ChannelOptions{}, ChannelOptions{})
	n := newFrameNet(t, a, b)
	lost := 0
	n.lose = func(_ bool, frame []byte) bool {
		if frame[0] == frameControl && lost < 6 {
			lost++
			return true
		}
		return false
	}
	traffic := func() {
		for range 100 {
			if err := n.data(a, b, "d"); err != nil {
				t.Fatalf("to the responder: %v", err)
			}
			// Between the initiator's activation and its first record the
			// responder is still on the old epoch, which the initiator has
			// stopped accepting after its grace.
			if err := n.data(b, a, "d"); err != nil && !errors.Is(err, ErrEpoch) {
				t.Fatalf("to the initiator: %v", err)
			}
		}
	}
	if event := n.attempt(traffic); event != DriverRekeyCompleted {
		t.Fatalf("attempt ended with %v", event)
	}
	if lost != 6 {
		t.Fatalf("%d control frames were lost, want 6", lost)
	}
}

// The two ends may configure MaxSkip and ReplayWindow differently. Neither
// bounds a control frame, so an outage and then losses under traffic are
// recovered whichever end has the small window.
func TestDriverRekeysWithDifferentWindowsAtEachEnd(t *testing.T) {
	for name, opts := range map[string][2]ChannelOptions{
		"initiator MaxSkip 1024":   {{MaxSkip: 1024, ReplayWindow: 1024}, {}},
		"responder MaxSkip 4":      {{}, {MaxSkip: 4}},
		"responder ReplayWindow 8": {{}, {ReplayWindow: 8}},
		"initiator MaxSkip 4":      {{MaxSkip: 4}, {}},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := driversWith(t, opts[0], opts[1])
			n := newFrameNet(t, a, b)
			outage := true
			n.lose = func(bool, []byte) bool { return outage }
			for i := range 3 {
				if event := n.attempt(nil); event != DriverRekeyAborted {
					t.Fatalf("attempt %d during the outage: %v", i, event)
				}
			}
			outage = false
			lost := 0
			n.lose = func(_ bool, frame []byte) bool {
				if frame[0] == frameControl && lost < 2 {
					lost++
					return true
				}
				return false
			}
			traffic := func() {
				for range 20 {
					if err := n.data(a, b, "d"); err != nil {
						t.Fatalf("to the responder: %v", err)
					}
				}
			}
			for i := range 3 {
				lost = 0
				if event := n.attempt(traffic); event != DriverRekeyCompleted {
					t.Fatalf("attempt %d after the outage: %v", i, event)
				}
			}
		})
	}
}

// With StrictOrder at both ends, or at either one, lost control frames are
// recovered and data sealed between the resends does not disturb them: the
// order StrictOrder enforces is that of records, and control frames are not
// records.
func TestDriverRekeysWithStrictOrder(t *testing.T) {
	for name, opts := range map[string][2]ChannelOptions{
		"both ends":      {{StrictOrder: true}, {StrictOrder: true}},
		"responder only": {{}, {StrictOrder: true}},
		"initiator only": {{StrictOrder: true}, {}},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := driversWith(t, opts[0], opts[1])
			n := newFrameNet(t, a, b)
			lost := 0
			n.lose = func(_ bool, frame []byte) bool {
				if frame[0] == frameControl && lost < 4 {
					lost++
					return true
				}
				return false
			}
			traffic := func() {
				for range 5 {
					if err := n.data(a, b, "d"); err != nil {
						t.Fatalf("to the responder: %v", err)
					}
					if err := n.data(b, a, "d"); err != nil {
						t.Fatalf("to the initiator: %v", err)
					}
				}
			}
			for i := range 3 {
				lost = 0
				if event := n.attempt(traffic); event != DriverRekeyCompleted {
					t.Fatalf("attempt %d: %v", i, event)
				}
			}
		})
	}
}

// What a party that holds no key can do with control frames, which it can
// read, replay and invent: fill the one slot for an early confirmation, and
// draw a reply it has already seen, once per interval. It cannot start,
// complete, withdraw or redirect a rekey.
func TestDriverControlFramesFromAPartyWithoutKeys(t *testing.T) {
	a, b := driversWith(t, ChannelOptions{}, ChannelOptions{})
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	genuine := one(t, "StartRekey", started)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	type state struct {
		send, receive uint32
		candidates    int
		committed     bool
	}
	stateOf := func(d *Driver) state {
		send, _ := d.Epoch()
		receive, _ := d.ReceiveEpoch()
		return state{send, receive, len(d.ch.candidates), d.committed}
	}

	// Invented confirmations for the next epoch reach an uncommitted
	// responder: nothing is sent, and only the kept slot changes.
	before := stateOf(b)
	for i := range 1000 {
		forged := controlFrame(controlConfirmation, RekeyConfirmation{Epoch: 1, Attempt: uint32(i + 1), Tag: [32]byte{byte(i), byte(i >> 8), 1}})
		out, err := b.Receive(now, forged)
		if err != nil || out.Dropped != nil || len(out.Send) != 0 || out.Event != DriverNoEvent {
			t.Fatalf("invented confirmation %d: %v, dropped %v, %d frames, event %v", i, err, out.Dropped, len(out.Send), out.Event)
		}
	}
	// One for any other epoch can never apply and is said to be so.
	for _, epoch := range []uint32{0, 2, 1 << 31} {
		forged := controlFrame(controlConfirmation, RekeyConfirmation{Epoch: epoch, Attempt: 9})
		if out := dropped(t, "confirmation for another epoch", b, now, forged, ErrRekeyConfirmation); len(out.Send) != 0 {
			t.Fatalf("confirmation for epoch %d drew %d frames", epoch, len(out.Send))
		}
	}
	if got := stateOf(b); got != before {
		t.Fatalf("invented confirmations changed the responder: %+v, was %+v", got, before)
	}
	if !b.keptLive || b.kept.Attempt != 1000 {
		t.Fatalf("kept slot: live=%v attempt=%d; want the highest invented attempt", b.keptLive, b.kept.Attempt)
	}

	// The genuine confirmation matches its candidate directly, whatever the
	// slot holds.
	reply := one(t, "genuine confirmation", receive(t, "genuine confirmation", b, now, genuine))

	// Replaying it draws the same reply at most once per interval and
	// changes nothing: no more comes out than went in.
	committed := stateOf(b)
	replies := 0
	const intervals = 10
	for i := range 100 * intervals {
		at := now.Add(time.Duration(i) * testResend / 100)
		out := receive(t, "replayed confirmation", b, at, genuine)
		for _, frame := range out.Send {
			if !bytes.Equal(frame, reply) {
				t.Fatal("a replay drew a different reply")
			}
			replies++
		}
	}
	if replies > intervals {
		t.Fatalf("%d replies to %d replays over %d intervals", replies, 100*intervals, intervals)
	}
	if got := stateOf(b); got != committed {
		t.Fatalf("replays changed the committed responder: %+v, was %+v", got, committed)
	}

	// Invented replies, and the confirmation reflected as a reply, do
	// nothing to the waiting initiator.
	waiting := stateOf(a)
	for i := range 1000 {
		forged := controlFrame(controlReply, RekeyConfirmation{Epoch: 1, Attempt: 1, Tag: [32]byte{byte(i), byte(i >> 8), 2}})
		if out := dropped(t, "invented reply", a, now, forged, ErrRekeyConfirmation); len(out.Send) != 0 || out.Event != DriverNoEvent {
			t.Fatalf("invented reply %d drew %d frames, event %v", i, len(out.Send), out.Event)
		}
	}
	reflected := append([]byte{frameControl, controlReply}, genuine[2:]...)
	if out := dropped(t, "confirmation reflected as a reply", a, now, reflected, ErrRekeyConfirmation); len(out.Send) != 0 {
		t.Fatal("a reflected confirmation drew output")
	}
	if got := stateOf(a); got != waiting || !a.Rekeying() {
		t.Fatalf("invented replies changed the initiator: %+v, was %+v", got, waiting)
	}

	// The genuine exchange still completes.
	activated := receive(t, "genuine reply", a, now, reply)
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}

	// Afterwards the old confirmation is stale, and a reply finds nobody
	// waiting.
	if out := dropped(t, "confirmation of a completed rekey", b, now, genuine, ErrRekeyConfirmation); len(out.Send) != 0 {
		t.Fatal("a stale confirmation drew output")
	}
	if out := receive(t, "reply with no attempt in progress", a, now, reply); len(out.Send) != 0 || out.Event != DriverNoEvent {
		t.Fatal("a reply with no attempt in progress had an effect")
	}
}
