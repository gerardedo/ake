// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"edo.dev/ake"
)

// No probe starts while a channel attempt of the end is in flight, whatever
// asks for one: a frame whose tag names nothing the end holds, or records of
// its channel refused as too far ahead for a rekey timeout. Each of the two
// starts a probe once the attempt is over.
func TestLinkStartsNoProbeWhileAnAttemptIsInFlight(t *testing.T) {
	junk := make([]byte, 40)
	junk[0] = 0xee
	// attempting returns a settled pair on a path that carries nothing,
	// whose first end has an attempt in flight beside its channel. before
	// runs on the pair when the path is cut and before the attempt starts.
	attempting := func(before func(n *linkSim)) *linkSim {
		t.Helper()
		n := upLinkSim(t)
		n.run(linkTimeout)
		n.fate = loseEverything
		if before != nil {
			before(n)
		}
		n.rebuild(n.a)
		n.tick(n.a)
		// The end starts no second attempt.
		n.a.canInitiate = false
		if s := n.a.l.Status(); !s.Attempt || !s.Up || s.Probing {
			t.Fatalf("after the rebuild: %s", statusString(s))
		}
		return n
	}

	t.Run("a frame with an unknown tag", func(t *testing.T) {
		n := attempting(nil)
		a := n.a
		if out := n.receive(a, junk); !errors.Is(out.Dropped, ErrNoChannel) || len(out.Send) != 0 {
			t.Fatalf("the frame with an unknown tag: dropped %v, %d frames to send", out.Dropped, len(out.Send))
		}
		if s := a.l.Status(); s.Probing || !s.Attempt {
			t.Fatalf("after a frame with an unknown tag during the attempt: %s", statusString(s))
		}
		n.run(linkTimeout + linkResend)
		if s := a.l.Status(); s.Attempt || s.Probing {
			t.Fatalf("after the attempt: %s", statusString(s))
		}
		n.receive(a, junk)
		if s := a.l.Status(); !s.Probing {
			t.Fatalf("after a frame with an unknown tag and no attempt: %s", statusString(s))
		}
	})

	t.Run("records refused as too far ahead for a rekey timeout", func(t *testing.T) {
		rng := rand.New(rand.NewPCG(5, 1))
		var first time.Time
		// The attempt starts half a rekey timeout after the first refusal,
		// so that it is in flight when the count has run for a rekey
		// timeout.
		n := attempting(func(n *linkSim) {
			first = n.now
			if out := n.receive(n.a, forgedAhead(n.a, rng)); !errors.Is(out.Dropped, ErrTooFarAhead) {
				t.Fatalf("the forged record: dropped %v", out.Dropped)
			}
			n.run(linkTimeout / 2)
		})
		a := n.a
		n.run(first.Add(linkTimeout + linkResend/2).Sub(n.now))
		if s := a.l.Status(); s.Probing || !s.Attempt {
			t.Fatalf("a rekey timeout after the first refusal, during the attempt: %s", statusString(s))
		}
		// The count began again at that moment: a rekey timeout later the
		// attempt is over and the probe starts.
		n.run(linkTimeout)
		if s := a.l.Status(); s.Attempt || !s.Probing {
			t.Fatalf("two rekey timeouts after the first refusal, with no attempt: %s", statusString(s))
		}
	})
}

// receiveOn passes one frame to an end of the simulation and returns the
// output after acting on it.
func (n *linkSim) receiveOn(e *simEnd, frame []byte) LinkOutput {
	n.t.Helper()
	out, err := e.l.Receive(n.now, frame)
	if err != nil {
		n.fatalf("%s: Receive: %v", e.name, err)
	}
	n.handle(e, out)
	return out
}

// Opened on a Driver's output says that the peer sealed the frame: it is set
// for every record that authenticates, whatever its content, and for nothing
// else.
func TestDriverOpenedIsSetByEveryRecordThatAuthenticates(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart

	data, err := a.Seal([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "data", b, now, data); !out.Opened || !out.Delivered {
		t.Fatalf("data: opened=%v delivered=%v", out.Opened, out.Delivered)
	}
	if out := dropped(t, "the same record again", b, now, data, ErrReplay); out.Opened {
		t.Fatal("a replayed record is marked as opened")
	}

	a.sealMu.Lock()
	unknown, err := a.seal(0x7f, []byte("content"))
	a.sealMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if out := dropped(t, "a record of an unknown type", b, now, unknown, ErrDriverRecord); !out.Opened {
		t.Fatal("a record that authenticated and was then ignored is not marked as opened")
	}

	// Frames nobody had to seal.
	control := append([]byte{frameControl, controlConfirmation}, make([]byte, RekeyConfirmationSize)...)
	out, err := b.Receive(now, control)
	if err != nil || out.Opened {
		t.Fatalf("a control frame: opened=%v dropped=%v, %v", out.Opened, out.Dropped, err)
	}
	damaged := append([]byte(nil), data...)
	damaged[len(damaged)-1] ^= 1
	for what, frame := range map[string][]byte{"an empty frame": nil, "an unknown kind": {0x7f, 1, 2}, "a damaged record": damaged} {
		out, err := b.Receive(now, frame)
		if err != nil || out.Opened || out.Dropped == nil {
			t.Fatalf("%s: opened=%v dropped=%v, %v", what, out.Opened, out.Dropped, err)
		}
	}
}

// Opened on a Link's output is about the channel in use. Every record of the
// peer that authenticates on it sets the field, application data or not, and
// nothing else does: no control frame, no replay, no frame for another
// channel.
func TestLinkOpenedIsSetByRecordsOnTheChannelInUse(t *testing.T) {
	n := upLinkSim(t)
	a, b := n.a, n.b

	data, err := a.l.Seal([]byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receiveOn(b, data); !out.Opened || !out.Delivered {
		t.Fatalf("data: opened=%v delivered=%v dropped=%v", out.Opened, out.Delivered, out.Dropped)
	}
	if out := n.receiveOn(b, data); out.Opened || !errors.Is(out.Dropped, ErrReplay) {
		t.Fatalf("the same frame again: opened=%v dropped=%v", out.Opened, out.Dropped)
	}

	// A record that carries no application data: the echo of a probe, and
	// the ready that answers it.
	probe, err := a.l.Probe(n.now)
	if err != nil || len(probe.Send) != 1 || probe.Opened {
		t.Fatalf("Probe: %d frames, opened=%v, %v", len(probe.Send), probe.Opened, err)
	}
	echo := n.receiveOn(b, probe.Send[0])
	if !echo.Opened || echo.Delivered || echo.Dropped != nil || len(echo.Send) != 1 {
		t.Fatalf("echo: opened=%v delivered=%v dropped=%v, %d frames", echo.Opened, echo.Delivered, echo.Dropped, len(echo.Send))
	}
	n.queue = nil
	if out := n.receiveOn(a, echo.Send[0]); !out.Opened || out.Delivered || a.l.Status().Probing {
		t.Fatalf("ready: opened=%v delivered=%v, probing=%v", out.Opened, out.Delivered, a.l.Status().Probing)
	}

	// A record that authenticates and whose content is then ignored.
	wire, err := a.l.current.drv.sealInner(driverAbandoned+1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receiveOn(b, frameFor(a.l.current.tag, wire)); !out.Opened || !errors.Is(out.Dropped, ErrDriverRecord) {
		t.Fatalf("a record of an unknown type: opened=%v dropped=%v", out.Opened, out.Dropped)
	}

	// A control frame is not sealed: anyone who has seen the tag can send
	// one, it is accepted silently, and it shows nothing.
	tag := b.l.Status().Tag
	for _, direction := range []byte{controlConfirmation, controlReply} {
		control := append([]byte{frameControl, direction}, make([]byte, RekeyConfirmationSize)...)
		for _, e := range []*simEnd{a, b} {
			if out := n.receiveOn(e, frameFor(tag, control)); out.Opened || out.Delivered {
				t.Fatalf("%s, control frame %#x: opened=%v", e.name, direction, out.Opened)
			}
		}
	}
	if out := n.receiveOn(b, make([]byte, 40)); out.Opened || !errors.Is(out.Dropped, ErrNoChannel) {
		t.Fatalf("a frame for no channel: opened=%v dropped=%v", out.Opened, out.Dropped)
	}
	damaged := append([]byte(nil), data...)
	damaged[len(damaged)-1] ^= 1
	if out := n.receiveOn(b, damaged); out.Opened || out.Dropped == nil {
		t.Fatalf("a damaged frame: opened=%v dropped=%v", out.Opened, out.Dropped)
	}
}

// A record that authenticates on a channel the Link holds and does not use
// leaves Opened unset: the answer to an attempt, data on a channel candidate,
// an echo the lower-key end ignores. The record that makes a channel the one
// in use sets it.
func TestLinkOpenedIsNotSetOnAChannelThatIsNotInUse(t *testing.T) {
	t.Run("answer, data on a candidate, and the records that adopt", func(t *testing.T) {
		n := newLinkSim(t)
		n.b.canInitiate = false
		held := n.capture()
		n.start()
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))

		answer := take(t, held, "answer", answerFrom(n.b))
		if out := n.receiveOn(n.a, answer.data); out.Opened || out.Dropped != nil || !n.a.l.Status().Answered {
			t.Fatalf("answer on an attempt: opened=%v dropped=%v", out.Opened, out.Dropped)
		}
		early, err := n.a.l.attempt.ch.drv.Seal([]byte("too early"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(n.b, frameFor(n.a.l.attempt.tag, early)); out.Opened || !errors.Is(out.Dropped, ErrDriverRecord) {
			t.Fatalf("data on a candidate: opened=%v dropped=%v", out.Opened, out.Dropped)
		}

		echo := take(t, held, "echo", recordFrom(n.a))
		if out := n.receiveOn(n.b, echo.data); !out.Opened || !n.b.l.Status().Up {
			t.Fatalf("the echo that adopts a candidate: opened=%v", out.Opened)
		}
		ready := take(t, held, "ready", recordFrom(n.b))
		if out := n.receiveOn(n.a, ready.data); !out.Opened || !n.a.l.Status().Up {
			t.Fatalf("the ready that adopts an attempt: opened=%v", out.Opened)
		}
	})
	t.Run("an echo the lower-key end ignores", func(t *testing.T) {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		low, high := n.lower()
		n.arrive(take(t, held, "handshake from the higher end", handshakeFrom(high)))
		n.arrive(take(t, held, "handshake from the lower end", handshakeFrom(low)))
		n.arrive(take(t, held, "answer from the higher end", answerFrom(high)))
		n.arrive(take(t, held, "answer from the lower end", answerFrom(low)))
		echo := take(t, held, "echo from the higher end", recordFrom(high))
		if out := n.receiveOn(low, echo.data); out.Opened || !errors.Is(out.Dropped, ErrLinkState) || low.l.Status().Up {
			t.Fatalf("ignored echo: opened=%v dropped=%v", out.Opened, out.Dropped)
		}
	})
}

// Probe asks the peer for a fresh answer on the channel in use. A peer that
// holds the channel answers and nothing else happens.
func TestLinkProbePassesOnAChannelThePeerHolds(t *testing.T) {
	n := upLinkSim(t)
	handshakes, opened := n.a.handshakes+n.b.handshakes, n.a.opened
	out, err := n.a.l.Probe(n.now)
	if err != nil || len(out.Send) != 1 || len(out.Events) != 0 {
		t.Fatalf("Probe: %d frames, events %v, %v", len(out.Send), out.Events, err)
	}
	n.handle(n.a, out)
	if !n.a.l.Status().Probing {
		t.Fatal("no probe is running")
	}
	// A second call while the first is running starts nothing.
	if out, err := n.a.l.Probe(n.now); err != nil || len(out.Send) != 0 {
		t.Fatalf("Probe during a probe: %d frames, %v", len(out.Send), err)
	}
	n.run(linkResend)
	if s := n.a.l.Status(); s.Probing || s.Seeking || !s.Up {
		t.Fatalf("after the answer: %s", statusString(s))
	}
	if n.a.opened != opened+1 {
		t.Fatalf("the answer set Opened on %d outputs, want 1", n.a.opened-opened)
	}
	n.run(linkTimeout)
	n.requireSettled("after a probe that passed")
	if got := n.a.handshakes + n.b.handshakes; got != handshakes || n.a.count(LinkStalled) != 0 {
		t.Fatalf("a probe that passed cost %d handshakes, events %v", got-handshakes, n.a.events)
	}
	n.exchange("after a probe")
}

// A probe that nobody answers for half a rekey timeout is reported, and the
// Link seeks a new channel beside the one it holds.
func TestLinkProbeFailsWhenThePeerIsGone(t *testing.T) {
	n := upLinkSim(t)
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := n.a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.run(linkTimeout/2 - linkResend)
	if s := n.a.l.Status(); !s.Probing || s.Seeking {
		t.Fatalf("before half a rekey timeout: %s", statusString(s))
	}
	n.run(2 * linkResend)
	if s := n.a.l.Status(); s.Probing || !s.Seeking || !s.Up || n.a.count(LinkStalled) != 1 {
		t.Fatalf("after the probe failed: %s; events %v", statusString(s), n.a.events)
	}
	if _, err := n.a.l.Probe(n.now); !errors.Is(err, ErrLinkState) {
		t.Fatalf("Probe right after one that failed: %v", err)
	}
	// The peer is there after all: the pair gets a new channel.
	n.fate = nil
	n.settleWithin("after a failed probe", 4*linkTimeout)
	n.exchange("after a failed probe")
}

// Probe is refused, and starts nothing, when there is nothing to probe or the
// question is already being answered another way.
func TestLinkProbeRefusals(t *testing.T) {
	var none *Link
	if _, err := none.Probe(linkStart); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("nil Link: %v", err)
	}
	if _, err := new(Link).Probe(linkStart); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Link: %v", err)
	}

	n := newLinkSim(t)
	n.capture()
	n.start()
	if _, err := n.a.l.Probe(n.now); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("no channel: %v", err)
	}

	n = upLinkSim(t)
	// One probe per rekey timeout, whoever started it.
	out, err := n.a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.run(linkResend)
	out, err = n.a.l.Probe(n.now)
	if !errors.Is(err, ErrLinkState) || errors.Is(err, ErrAttemptPending) || len(out.Send) != 0 || n.a.l.Status().Probing {
		t.Fatalf("a second probe within one rekey timeout: %d frames, %v", len(out.Send), err)
	}
	n.run(linkTimeout)
	if out, err = n.a.l.Probe(n.now); err != nil || len(out.Send) != 1 {
		t.Fatalf("a probe one rekey timeout after the last: %d frames, %v", len(out.Send), err)
	}
	n.handle(n.a, out)
	n.run(linkResend)

	// A probe that unauthenticated input started counts toward the same
	// limit.
	n.run(linkTimeout)
	if n.receiveOn(n.a, make([]byte, 30)); !n.a.l.Status().Probing {
		t.Fatal("a frame with an unknown tag started no probe")
	}
	n.run(linkResend)
	if _, err := n.a.l.Probe(n.now); !errors.Is(err, ErrLinkState) {
		t.Fatalf("a probe after one that an unknown tag started: %v", err)
	}

	// While an attempt of this end is in flight.
	n.run(linkTimeout)
	n.capture()
	if _, err := n.a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	// A Link that seeks because the application asked still answers a probe
	// of the channel it holds.
	if out, err := n.a.l.Probe(n.now); err != nil || len(out.Send) != 1 {
		t.Fatalf("Probe while seeking: %d frames, %v", len(out.Send), err)
	}
	n.tick(n.a)
	if !n.a.l.Status().Attempt {
		t.Fatal("no attempt started")
	}
	if _, err := n.a.l.Probe(n.now); !errors.Is(err, ErrAttemptPending) {
		t.Fatalf("Probe during an attempt: %v", err)
	}

	n.a.l.Zero()
	if _, err := n.a.l.Probe(n.now); !errors.Is(err, ErrClosed) {
		t.Fatalf("after Zero: %v", err)
	}
}

// A probe that is running does not stand in the way of a rekey.
func TestLinkProbeDoesNotBlockARekey(t *testing.T) {
	n := upLinkSim(t)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	// The answers to the probe are lost, so that it is still running while
	// the rekey goes through.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind == pathRecord && f.to == e && len(f.data) > ChannelTagSize && f.data[ChannelTagSize] == frameRecord && e.l.Status().Probing && !e.l.Status().Rekeying, 0
	}
	out, err := e.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(e, out)
	if err := n.rekey(); err != nil {
		t.Fatalf("a rekey during a probe: %v", err)
	}
	n.run(5 * linkResend)
	if e.count(LinkRekeyCompleted) != 1 || e.peer.count(LinkRekeyCompleted) != 1 {
		t.Fatalf("rekey during a probe: events %v and %v", e.events, e.peer.events)
	}
	n.fate = nil
	n.run(linkTimeout)
	n.requireSettled("after a rekey during a probe")
}

// An application that probes as often as it is allowed, against a party on
// the path that drops every answer to a probe, does not thereby start
// handshakes at a rate of its choosing: probes share one limit and one delay
// that grows with every failure.
func TestLinkProbesOfAnApplicationAreBoundedLikeAnyOther(t *testing.T) {
	n := upLinkSim(t)
	n.fate = func(f *simFrame) (bool, time.Duration) {
		// Every ready is lost, which fails probes and leaves the rest of the
		// procedure to data and echoes.
		return f.kind == pathRecord && f.to.l.Status().Probing, 0
	}
	started := n.a.handshakes + n.b.handshakes
	probes := 0
	const span = time.Hour
	for end := n.now.Add(span); n.now.Before(end); {
		for _, e := range []*simEnd{n.a, n.b} {
			out, err := e.l.Probe(n.now)
			if err == nil && len(out.Send) != 0 {
				probes++
			}
			if err == nil {
				n.handle(e, out)
			}
		}
		n.run(linkResend)
	}
	forced := n.a.handshakes + n.b.handshakes - started
	// Without the shared delay each failed probe, half a rekey timeout
	// long, would be followed at once by the next: 240 an hour for the pair.
	if limit := int(span / linkTimeout); forced > limit/2 {
		t.Fatalf("%d probes forced %d handshakes in %v, want at most %d", probes, forced, span, limit/2)
	}
	t.Logf("%d probes by the two applications in %v forced %d handshakes", probes, span, forced)
	n.fate = nil
	n.settleWithin("after the answers come through again", 12*linkTimeout)
}
