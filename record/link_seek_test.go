// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// handshakesDrawn runs an endpoint against a party on the path that drops
// every handshake and makes the endpoint's probes fail, and returns the
// handshakes the endpoint started in d. With alternate set, the party lets
// every second probe pass, so that the seek each failure starts is ended
// again before the next failure.
func handshakesDrawn(t *testing.T, alternate bool, d time.Duration) (handshakes, stalled int) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	pass := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.kind != pathRecord {
			return true, 0
		}
		return !pass, 0
	}
	base := a.handshakes
	junk := make([]byte, 40)
	junk[0] = 0xee
	end := n.now.Add(d)
	for n.now.Before(end) {
		s := a.l.Status()
		switch {
		case !s.Seeking:
			// A frame with an unknown tag: a probe, within the limit.
			pass = false
			n.receiveOn(a, junk)
		case alternate && !s.Attempt && !s.Probing && !n.now.Before(s.ProbeAfter):
			// A record of the peer's opens: the endpoint probes again, and
			// this time the answer is let through.
			pass = true
			frame, err := b.l.Seal([]byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			n.receiveOn(a, frame)
		case alternate && s.Probing && pass:
		default:
			pass = false
		}
		n.run(100 * time.Millisecond)
	}
	return a.handshakes - base, a.count(LinkStalled)
}

// A seek that a passing probe ended was not ended by an adoption, so the
// next seek keeps its request step. A party on the path that makes probes
// fail and pass in turn gets one request for each probe it makes fail, as
// the limit on probes allows for, and beyond that no more handshakes than
// one that makes them all fail.
func TestLinkProbesFailingAndPassingInTurnDrawNoMoreHandshakes(t *testing.T) {
	const d = 80 * linkTimeout
	plain, plainStalled := handshakesDrawn(t, false, d)
	turns, turnsStalled := handshakesDrawn(t, true, d)
	if plainStalled < 1 || turnsStalled < 4 {
		t.Fatalf("the schedules made %d and %d probes fail", plainStalled, turnsStalled)
	}
	if turns > plain+turnsStalled {
		t.Fatalf("%d handshakes drawn with probes failing and passing in turn (%d failed), %d with every probe failing (%d failed)",
			turns, turnsStalled, plain, plainStalled)
	}
}

// For one rekey timeout after an attempt of this endpoint died, the peer may
// still hold the attempt's candidate, and adopts it when an echo of the
// attempt that was held back arrives. A probe of the old channel that passes
// in that time does not end the seek: the answer was sealed before the peer
// moved.
func TestLinkKeepsSeekingWhileThePeerMayStillAdoptItsDeadAttempt(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	old := a.l.Status().Tag
	var sent []*simFrame
	first := true
	// The first handshake is held back ten seconds; answers pass; everything
	// else is lost.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		sent = append(sent, f)
		if f.kind == pathHandshake && f.from == a && first {
			first = false
			return false, 10 * time.Second
		}
		return !(f.from == b && f.isAnswer()), 0
	}
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	// The probe fails, and the attempt that follows lives one rekey timeout.
	n.run(linkTimeout/2 + linkTimeout)
	if s := a.l.Status(); !s.Seeking || s.Attempt || !s.Up || !a.l.seekProbe {
		t.Fatalf("after the attempt died: %s", statusString(s))
	}
	if s := b.l.Status(); s.Candidates != 1 || s.Tag != old {
		t.Fatalf("the peer after the attempt died: %s", statusString(s))
	}
	// A record of the peer's opens, and the endpoint probes the old channel.
	frame, err := b.l.Seal([]byte("still here"))
	if err != nil {
		t.Fatal(err)
	}
	if out = n.receiveOn(a, frame); !out.Opened {
		t.Fatalf("the peer's record: dropped %v", out.Dropped)
	}
	out, err = a.l.Tick(n.now)
	if err != nil || len(out.Send) != 1 || !a.l.Status().Probing {
		t.Fatalf("the probe after the peer's record: %d frames, %s, %v", len(out.Send), statusString(a.l.Status()), err)
	}
	// The peer answers on the old channel, then adopts the dead attempt's
	// channel on an echo that was held back, and only then does the answer
	// arrive.
	answer := n.receiveOn(b, out.Send[0])
	if len(answer.Send) != 1 {
		t.Fatalf("the peer's answer: %d frames, dropped %v", len(answer.Send), answer.Dropped)
	}
	var echo []byte
	for _, f := range sent {
		if f.from == a && f.kind == pathRecord && ChannelTag(f.data[:ChannelTagSize]) != old {
			echo = f.data
		}
	}
	if echo == nil {
		t.Fatal("the attempt sent no echo")
	}
	n.receiveOn(b, echo)
	if s := b.l.Status(); !s.Up || s.Tag == old {
		t.Fatalf("the peer did not adopt the attempt's channel: %s", statusString(s))
	}
	n.receiveOn(a, answer.Send[0])
	if s := a.l.Status(); !s.Seeking || s.Probing || a.count(LinkRecovered) != 0 {
		t.Fatalf("after the answer sealed before the peer moved: %s; events %v", statusString(s), a.events)
	}
	// The pair comes back on an honest network.
	n.fate = nil
	n.settleWithin("after the peer moved", 4*linkTimeout)
	n.exchange("after the peer moved")
}

// That time is one rekey timeout from the moment the attempt was destroyed,
// and it is the start of the probe that counts. A probe that starts when
// the rekey timeout is over ends the seek when it passes, and one that
// starts a nanosecond earlier does not.
func TestLinkProbeStartedARekeyTimeoutAfterAnAttemptDiedEndsTheSeek(t *testing.T) {
	for name, c := range map[string]struct {
		early     time.Duration
		recovered bool
	}{
		"a rekey timeout after the attempt died": {0, true},
		"one nanosecond earlier":                 {time.Nanosecond, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := upLinkSim(t)
			n.run(linkTimeout)
			a := n.a
			n.fate = loseEverything
			out, err := a.l.Probe(n.now)
			if err != nil {
				t.Fatal(err)
			}
			n.handle(a, out)
			// The probe fails, the seek asks at once, and the attempt is
			// lost. The end starts no other.
			n.run(linkTimeout/2 + linkResend)
			a.canInitiate = false
			n.run(linkTimeout + linkResend)
			if s := a.l.Status(); !s.Seeking || s.Attempt || !s.Up || s.Probing {
				t.Fatalf("after the attempt died: %s", statusString(s))
			}
			a.l.mu.Lock()
			died := a.l.attemptDied
			a.l.mu.Unlock()
			if died.IsZero() {
				t.Fatal("the Link holds no time at which its attempt was destroyed")
			}
			n.run(died.Add(linkTimeout - c.early).Sub(n.now))
			// The record path works again, and the peer answers the probe.
			n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind != pathRecord, 0 }
			out, err = a.l.Probe(n.now)
			if err != nil || !a.l.Status().Probing {
				t.Fatalf("the probe %v after the attempt died: %v; %s", n.now.Sub(died), err, statusString(a.l.Status()))
			}
			n.handle(a, out)
			n.run(10 * time.Millisecond)
			s := a.l.Status()
			if s.Probing {
				t.Fatalf("the probe was not answered: %s", statusString(s))
			}
			if got := a.count(LinkRecovered) == 1 && !s.Seeking; got != c.recovered {
				t.Fatalf("a probe that started %v after the attempt died passed: the seek ended: %v, want %v; %s; events %v",
					n.now.Sub(died), got, c.recovered, statusString(s), a.events)
			}
		})
	}
}

// A probe that passes while an attempt of this endpoint is in flight does
// not end the seek: the attempt is left to end by itself.
func TestLinkPassedProbeLeavesAnAttemptInFlightAlone(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if s := a.l.Status(); !s.Seeking || a.count(LinkStalled) != 1 {
		t.Fatalf("after the probe failed: %s", statusString(s))
	}
	// The next probe starts, and an attempt starts beside it.
	n.now = a.l.Status().ProbeAfter
	if out, err = a.l.Probe(n.now); err != nil || len(out.Send) != 1 {
		t.Fatalf("the second probe: %d frames, %v", len(out.Send), err)
	}
	echo := out.Send[0]
	a.canInitiate = true
	n.initiate(a)
	if s := a.l.Status(); !s.Attempt || !s.Probing {
		t.Fatalf("with a probe and an attempt: %s", statusString(s))
	}
	answer := n.receiveOn(b, echo)
	if len(answer.Send) != 1 {
		t.Fatalf("the peer's answer: %d frames, dropped %v", len(answer.Send), answer.Dropped)
	}
	n.receiveOn(a, answer.Send[0])
	if s := a.l.Status(); s.Probing || !s.Seeking || !s.Attempt || a.count(LinkRecovered) != 0 {
		t.Fatalf("after the probe passed beside an attempt: %s; events %v", statusString(s), a.events)
	}
}

// A remembered probe is a time Wake reports also while the Link seeks on a
// failed probe.
func TestLinkWakesForTheProbeAPeersRecordAskedFor(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if !a.l.Status().Seeking {
		t.Fatal("the probe did not fail")
	}
	frame, err := b.l.Seal([]byte("still here"))
	if err != nil {
		t.Fatal(err)
	}
	if out = n.receiveOn(a, frame); !out.Opened {
		t.Fatalf("the peer's record: dropped %v", out.Dropped)
	}
	after := a.l.Status().ProbeAfter
	if !after.After(n.now) {
		t.Fatal("the limit on probes was not in the way")
	}
	if wake := a.l.Wake(); wake.IsZero() || wake.After(after) {
		t.Fatalf("Wake in %v, the probe is allowed in %v", wake.Sub(n.now), after.Sub(n.now))
	}
	n.now = after
	out, err = a.l.Tick(n.now)
	if err != nil || !a.l.Status().Probing {
		t.Fatalf("at the time the limit ended: %s, %v", statusString(a.l.Status()), err)
	}
	_ = out
}

// An answer to a probe that started less than a rekey timeout after an
// attempt died does not end the seek, however late the answer arrives: the
// peer answered before it adopted the dead attempt's channel on an echo that
// was held back, and the answer was held back longer still.
func TestLinkAnswerHeldBackPastTheAttemptsTimeDoesNotEndTheSeek(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	old := a.l.Status().Tag
	var sent []*simFrame
	held := -1
	// The first copy of the first handshake whose following wait is longer
	// than a rekey timeout arrives 28 seconds late; the peer's answers pass;
	// everything else is lost.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		sent = append(sent, f)
		if f.kind == pathHandshake && f.from == a && held < 0 && a.l.curDelay > linkTimeout+2*time.Second {
			held = len(sent)
			return false, 28 * time.Second
		}
		return !(f.from == b && f.isAnswer()), 0
	}
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	for i := 0; held < 0 || a.l.Status().Attempt; i++ {
		if i > 20000 {
			t.Fatal("no attempt with a long wait")
		}
		n.run(100 * time.Millisecond)
	}
	died := a.l.attemptDied
	if s := a.l.Status(); !s.Seeking || !s.Up || !a.l.seekProbe || s.Tag != old {
		t.Fatalf("after the attempt died: %s", statusString(s))
	}
	if s := b.l.Status(); s.Candidates != 1 || s.Tag != old {
		t.Fatalf("the peer after the attempt died: %s", statusString(s))
	}
	var echo []byte
	for _, f := range sent[held:] {
		if f.from == a && f.kind == pathRecord && ChannelTag(f.data[:ChannelTagSize]) != old {
			echo = f.data
		}
	}
	if echo == nil {
		t.Fatal("the attempt sent no echo")
	}
	// 16 seconds after the attempt died a record of the peer's opens and the
	// endpoint probes.
	n.run(died.Add(16 * time.Second).Sub(n.now))
	frame, err := b.l.Seal([]byte("still here"))
	if err != nil {
		t.Fatal(err)
	}
	if out = n.receiveOn(a, frame); !out.Opened {
		t.Fatalf("the peer's record: dropped %v", out.Dropped)
	}
	out, err = a.l.Tick(n.now)
	if err != nil || len(out.Send) != 1 || !a.l.Status().Probing {
		t.Fatalf("the probe: %d frames, %s, %v", len(out.Send), statusString(a.l.Status()), err)
	}
	answer := n.receiveOn(b, out.Send[0])
	if len(answer.Send) != 1 {
		t.Fatalf("the peer's answer: %d frames, dropped %v", len(answer.Send), answer.Dropped)
	}
	// 27 seconds after, the echo reaches the peer, whose candidate lives one
	// second more. 30 seconds after, one second before the probe's deadline,
	// the answer arrives.
	n.run(died.Add(27 * time.Second).Sub(n.now))
	n.receiveOn(b, echo)
	if s := b.l.Status(); !s.Up || s.Tag == old {
		t.Fatalf("the peer did not adopt the attempt's channel: %s", statusString(s))
	}
	n.run(died.Add(30 * time.Second).Sub(n.now))
	if s := a.l.Status(); !s.Probing || s.Attempt || !s.Seeking {
		t.Fatalf("before the answer: %s", statusString(s))
	}
	n.receiveOn(a, answer.Send[0])
	if s := a.l.Status(); !s.Seeking || a.count(LinkRecovered) != 0 {
		t.Fatalf("after the late answer: %s; events %v", statusString(s), a.events)
	}
	n.fate = nil
	n.settleWithin("after the late answer", 4*linkTimeout)
}

// outageAProbeEnded returns a pair whose first end went through an outage
// long enough for its request step to reach the ceiling, and which a probe
// that passed then ended: the end holds its old channel, does not seek, and
// has not adopted anything since.
func outageAProbeEnded(t *testing.T) *linkSim {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	drop := true
	n.fate = func(*simFrame) (bool, time.Duration) { return drop, 0 }
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	for i := 0; ; i++ {
		if i > 5000 {
			t.Fatal("the request step did not reach its ceiling")
		}
		n.run(time.Second)
		if a.l.step >= a.l.ceiling() && a.l.attempt == nil && !a.l.attemptDied.IsZero() &&
			!n.now.Before(a.l.attemptDied.Add(linkTimeout)) && !n.now.Before(a.l.probeAllowed) {
			break
		}
	}
	drop = false
	if out, err = a.l.Probe(n.now); err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(2 * time.Second)
	n.fate = nil
	n.requireSettled("after the outage")
	if a.count(LinkRecovered) != 1 || a.l.step != a.l.ceiling() {
		t.Fatalf("after the outage: step %v, events %v", a.l.step, a.events)
	}
	return n
}

// After an outage that a passing probe ended, a peer that restarts and can
// only send hints is found again about as fast as by a pair with no such
// outage behind it: the first request after the failed probe is immediate.
// When that first handshake is lost, the next waits the step that was kept;
// an hour later the step has gone back to its start.
func TestLinkFindsARestartedPeerAfterAnOutageAProbeEnded(t *testing.T) {
	restart := func(n *linkSim, loseFirst bool) time.Duration {
		a, b := n.a, n.b
		if loseFirst {
			lost := -1
			n.fate = func(f *simFrame) (bool, time.Duration) {
				if f.kind != pathHandshake || f.from != a {
					return false, 0
				}
				if lost < 0 {
					lost = int(f.data[7])
				}
				return int(f.data[7]) == lost, 0
			}
		}
		b.canInitiate = false
		n.boot(b)
		start := n.now
		for !n.common() && n.now.Sub(start) < 40*linkTimeout {
			n.run(100 * time.Millisecond)
		}
		if !n.common() {
			t.Fatalf("no common channel 40 rekey timeouts after the restart: %s", n.describe())
		}
		return n.now.Sub(start)
	}
	fresh := func() *linkSim {
		n := upLinkSim(t)
		n.run(linkTimeout)
		return n
	}
	plain, after := restart(fresh(), false), restart(outageAProbeEnded(t), false)
	if after > plain+linkTimeout {
		t.Fatalf("a restart right after such an outage took %v, %v without it", after, plain)
	}
	late := outageAProbeEnded(t)
	late.run(time.Hour)
	late.requireSettled("an hour on")
	freshLate := fresh()
	freshLate.run(time.Hour)
	plain, after = restart(freshLate, true), restart(late, true)
	if after > plain+linkTimeout {
		t.Fatalf("a restart an hour after such an outage, first handshake lost, took %v, %v without it", after, plain)
	}
}

// The request step that a probe-ended seek leaves behind is brought back by
// the application, with ResetBackoff, and by nothing that happens between
// the two ends: not by an adoption this end's attempt makes, and not by a
// confirmed adoption of the peer's. An adoption does forget when the last
// attempt died.
func TestLinkStepKeptAfterAProbeEndedSeekIsBroughtBackByTheApplicationOnly(t *testing.T) {
	n := outageAProbeEnded(t)
	if _, err := n.a.l.ResetBackoff(n.now); err != nil {
		t.Fatal(err)
	}
	if a := n.a; a.l.step != a.l.baseStep() {
		t.Fatalf("ResetBackoff: step %v", a.l.step)
	}

	kept := func(name string, n *linkSim) {
		t.Helper()
		a := n.a
		if a.l.step != a.l.ceiling() {
			t.Fatalf("%s: step %v, want the %v it had", name, a.l.step, a.l.ceiling())
		}
		// The step is what the next seek uses: its first request is made at
		// once and the one after it waits the ceiling.
		a.canInitiate = false
		n.fate = loseEverything
		if after := a.l.Status().ProbeAfter; after.After(n.now) {
			n.now = after
		}
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatalf("%s: Probe: %v", name, err)
		}
		n.handle(a, out)
		n.now = n.now.Add(linkTimeout / 2)
		asked := a.hints
		n.tick(a)
		if s := a.l.Status(); !s.Seeking || a.hints != asked+1 {
			t.Fatalf("%s: after a probe failed: %s; %d requests", name, statusString(s), a.hints-asked)
		}
		if wait := a.l.Wake().Sub(n.now); !within(wait, a.l.ceiling()) {
			t.Fatalf("%s: the request after the first is due in %v, want a step of %v", name, wait, a.l.ceiling())
		}
	}

	// The peer restarts and cannot start a handshake: this end's attempt
	// makes the new channel.
	n = outageAProbeEnded(t)
	n.b.canInitiate = false
	n.boot(n.b)
	n.settleWithin("this end's attempt", 6*linkTimeout)
	if !n.a.l.Status().Initiator || !n.a.l.attemptDied.IsZero() {
		t.Fatalf("after this end's attempt: %s, attempt died set: %v", n.describe(), !n.a.l.attemptDied.IsZero())
	}
	kept("an adoption of this end's attempt", n)

	// The peer restarts and this end cannot start a handshake: the peer's
	// attempt makes the new channel, and this end confirms it.
	n = outageAProbeEnded(t)
	n.a.canInitiate = false
	n.boot(n.b)
	n.settleWithin("the peer's attempt", 6*linkTimeout)
	if n.a.l.Status().Initiator || !n.a.l.attemptDied.IsZero() {
		t.Fatalf("after the peer's attempt: %s, attempt died set: %v", n.describe(), !n.a.l.attemptDied.IsZero())
	}
	kept("a confirmed adoption of the peer's attempt", n)
}

// A Link whose Driver needs a rebuild has no channel left, and asks for a
// handshake at once. The request step is the one an earlier seek left
// behind: the request after the first waits that step.
func TestLinkAsksAtOnceWhenItsDriverNeedsARebuild(t *testing.T) {
	n := outageAProbeEnded(t)
	a := n.a
	out := quietly(a.l, func() { a.l.lost(n.now) })
	if a.l.step != a.l.ceiling() || !a.l.nextNeed.Equal(n.now) {
		t.Fatalf("after the channel was lost: step %v, next request in %v", a.l.step, a.l.nextNeed.Sub(n.now))
	}
	n.handle(a, out)
	if wake := a.l.Wake(); wake.After(n.now) {
		t.Fatalf("Wake in %v with no channel", wake.Sub(n.now))
	}
	// The first request is made now. With that handshake lost, the attempt
	// lives one rekey timeout and the next request comes a step of eight
	// rekey timeouts after the first.
	n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind == pathHandshake && f.from == a, 0 }
	asked := n.now
	started := a.handshakes
	n.tick(a)
	if a.handshakes != started+1 {
		t.Fatalf("%d handshakes at the Tick after the channel was lost, want one", a.handshakes-started)
	}
	n.run(linkTimeout + linkResend)
	if s := a.l.Status(); s.Attempt || !s.Seeking {
		t.Fatalf("after the first attempt: %s", statusString(s))
	}
	if wait := a.l.Wake().Sub(asked); !within(wait, a.l.ceiling()) {
		t.Fatalf("the second request is due %v after the first, want a step of %v", wait, a.l.ceiling())
	}
	n.fate = nil
	n.settleWithin("after the channel was lost", 14*linkTimeout)
}

// A record of the peer's that opens while the Link seeks because the
// application asked starts no probe: only a seek that a failed probe began
// is one a probe can end.
func TestLinkPeersRecordStartsNoProbeForASeekTheApplicationAsked(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	if _, err := a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	frame, err := b.l.Seal([]byte("still here"))
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receiveOn(a, frame); !out.Opened {
		t.Fatalf("the peer's record: dropped %v", out.Dropped)
	}
	n.run(2 * linkResend)
	if s := a.l.Status(); s.Probing || a.l.hintPending || !s.Seeking {
		t.Fatalf("after the peer's record: %s, probe remembered: %v", statusString(s), a.l.hintPending)
	}
}
