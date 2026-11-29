// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"
)

// The tests in this file hold the delays a Link keeps between its requests
// and between its probes, and what brings each of them back. They read the
// delays from Wake and Status, as an application does.

// loseEverything is a path on which nothing arrives.
func loseEverything(*simFrame) (bool, time.Duration) { return true, 0 }

// within reports whether a delay is one that the jitter draws from step: at
// least the step and at most half as much again.
func within(delay, step time.Duration) bool {
	return delay >= step && delay <= step+step/2
}

// fixedDraw is a reader whose every eight bytes are one number, for a Link
// whose jitter is to draw exactly that.
type fixedDraw uint64

func (d fixedDraw) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(uint64(d) >> (8 * (7 - i%8)))
	}
	return len(p), nil
}

// The delay after a request is its step and a draw of up to half the step
// more: the number the Link reads, taken modulo half the step and one. A
// draw of nothing gives the step, a draw of half the step gives one and a
// half steps, and the next number up gives the step again.
func TestLinkDelayIsTheStepAndADrawOfUpToHalfOfIt(t *testing.T) {
	n := newLinkSim(t)
	for _, pair := range [][2]*linkParty{{n.a.party, n.b.party}, {n.b.party, n.a.party}} {
		opts := linkTestOptions(pair[0], pair[1])
		// One resend interval at the lower-key end, two at the other.
		step := 2 * linkResend
		if bytes.Compare(opts.Local[:], opts.Peer[:]) < 0 {
			step = linkResend
		}
		half := uint64(step / 2)
		for draw, extra := range map[uint64]time.Duration{
			0:                0,
			1:                1,
			12345:            12345,
			half - 1:         time.Duration(half - 1),
			half:             time.Duration(half),
			half + 1:         0,
			half + 2:         1,
			3*(half+1) + 777: 777,
		} {
			opts.Rand = fixedDraw(draw)
			l, err := NewLink(opts)
			if err != nil {
				t.Fatal(err)
			}
			out, err := l.Tick(linkStart)
			if err != nil || !out.NeedHandshake {
				t.Fatalf("the first Tick: request=%v, %v", out.NeedHandshake, err)
			}
			if wait := l.Wake().Sub(linkStart); wait != step+extra {
				t.Errorf("%s, a draw of %d: the next request is due in %v, want the step of %v and %v", pair[0].name, draw, wait, step, extra)
			}
			l.Zero()
		}
	}
}

// Rebuild on a Link that does not seek is the application's own decision:
// the first request is immediate and the wait after it is the first step of
// the ladder, whatever an earlier seek that a probe ended left behind.
func TestLinkRebuildStartsTheRequestStepOver(t *testing.T) {
	n := outageAProbeEnded(t)
	a := n.a
	a.canInitiate = false
	if _, err := a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	if wake := a.l.Wake(); wake.IsZero() || wake.After(n.now) {
		t.Fatalf("after Rebuild the first request is due in %v", wake.Sub(n.now))
	}
	asked := a.hints
	n.tick(a)
	if a.hints != asked+1 {
		t.Fatalf("%d requests at the Tick after Rebuild, want one", a.hints-asked)
	}
	// The first step is one resend interval at the lower-key end and two at
	// the other.
	if wait := a.l.Wake().Sub(n.now); wait < linkResend || wait > 3*linkResend {
		t.Fatalf("the request after the first is due in %v, want the first step of the ladder", wait)
	}
}

// The request step that a seek ended by a passing probe leaves behind is
// kept for the next seek a failed probe begins, halved once for every eight
// rekey timeouts between the time the last request of the first was due and
// the start of the second, and not sooner.
func TestLinkStepKeptAfterAProbeEndedSeekHalvesEveryEightTimeouts(t *testing.T) {
	const ceiling = 8 * linkTimeout
	for name, tc := range map[string]struct {
		after time.Duration // from the time the last request was due to the start of the next seek
		step  time.Duration // the step the next seek has
	}{
		"seven timeouts":                        {7 * linkTimeout, ceiling},
		"a nanosecond under eight timeouts":     {8*linkTimeout - time.Nanosecond, ceiling},
		"eight timeouts":                        {8 * linkTimeout, ceiling / 2},
		"a nanosecond under sixteen timeouts":   {16*linkTimeout - time.Nanosecond, ceiling / 2},
		"sixteen timeouts":                      {16 * linkTimeout, ceiling / 4},
		"twenty-four timeouts":                  {24 * linkTimeout, ceiling / 8},
		"a nanosecond under thirty-two of them": {32*linkTimeout - time.Nanosecond, ceiling / 8},
	} {
		t.Run(name, func(t *testing.T) {
			n := outageAProbeEnded(t)
			a := n.a
			a.canInitiate = false
			// The seek that the probe ended had its next request scheduled,
			// and the time is counted from there. Nothing an application
			// can read holds it once the seek is over.
			due := a.l.nextNeed
			if due.Before(n.now) {
				t.Fatalf("the last request of the seek was due %v ago", n.now.Sub(due))
			}
			n.run(due.Add(tc.after - linkTimeout/2).Sub(n.now))
			n.fate = loseEverything
			out, err := a.l.Probe(n.now)
			if err != nil {
				t.Fatal(err)
			}
			n.handle(a, out)
			// The probe fails half a rekey timeout later, and the seek begins.
			n.now = due.Add(tc.after)
			asked := a.hints
			n.tick(a)
			if s := a.l.Status(); !s.Seeking || a.count(LinkStalled) != 2 || a.hints != asked+1 {
				t.Fatalf("after the probe failed: %s; events %v; %d requests", statusString(s), a.events, a.hints-asked)
			}
			if wait := a.l.Wake().Sub(n.now); !within(wait, tc.step) {
				t.Fatalf("the request after the first is due in %v, want a step of %v", wait, tc.step)
			}
		})
	}
}

// The limit on probes ends one rekey timeout after a probe started or, when
// the probe failed, one probe step after the failure, whichever is later.
// The step starts at two resend intervals and doubles with each probe that
// fails. ProbeAfter reports the later of the two, and Probe is refused until
// then and not after.
func TestLinkProbeAfterReportsTheDelayAfterAFailedProbe(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	a.canInitiate = false
	n.fate = loseEverything
	probe := func() {
		t.Helper()
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(a, out)
	}
	limited := func(failed int, after time.Time) {
		t.Helper()
		if _, err := a.l.Probe(after.Add(-time.Nanosecond)); !errors.Is(err, ErrProbeLimited) {
			t.Fatalf("failed probe %d: Probe one nanosecond before ProbeAfter: %v", failed, err)
		}
		n.now = after
	}
	step := 2 * linkResend
	// A probe is decided by the first Tick half a rekey timeout or more after
	// it started. Here that Tick comes a whole rekey timeout after, when the
	// limit of one probe per rekey timeout has just ended, so that the step
	// is all that holds the next probe back.
	for failed := 1; failed <= 3; failed++ {
		probe()
		n.now = n.now.Add(linkTimeout)
		n.tick(a)
		if s := a.l.Status(); s.Probing || a.count(LinkStalled) != failed {
			t.Fatalf("failed probe %d: %s; events %v", failed, statusString(s), a.events)
		}
		after := a.l.Status().ProbeAfter
		if !after.Equal(n.now.Add(step)) {
			t.Fatalf("failed probe %d: ProbeAfter is %v after the failure, want the probe step of %v", failed, after.Sub(n.now), step)
		}
		limited(failed, after)
		step *= 2
	}
	// With every Tick on time a probe fails half a rekey timeout after it
	// started. From the fourth failure on the step is longer than the other
	// half.
	for failed := 4; failed <= 5; failed++ {
		start := n.now
		probe()
		n.run(linkTimeout / 2)
		if s := a.l.Status(); s.Probing || a.count(LinkStalled) != failed {
			t.Fatalf("failed probe %d: %s; events %v", failed, statusString(s), a.events)
		}
		after := a.l.Status().ProbeAfter
		if want := start.Add(linkTimeout/2 + step); !after.Equal(want) {
			t.Fatalf("failed probe %d: ProbeAfter is %v after the probe started, want %v", failed, after.Sub(start), want.Sub(start))
		}
		limited(failed, after)
		step *= 2
	}
}

// A hint takes nothing off the probe step, however long after the hint
// before it it arrives, and whether or not it is one that a channel attempt
// in flight has the endpoint ignore. Time does: a probe that fails eight
// rekey timeouts or more after the probe that failed before it finds the
// step halved, whatever arrived in between.
func TestLinkHintLeavesTheProbeStepThatTimeHalves(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	a.canInitiate = false
	n.fate = loseEverything
	hint := func() LinkOutput {
		t.Helper()
		return n.hint(a)
	}
	// failsAfter lets the probe that just started fail at a Tick one rekey
	// timeout later and returns how long the failure holds the next probe
	// back: the probe step it failed at, which the failure doubles.
	failsAfter := func() time.Duration {
		t.Helper()
		if !a.l.Status().Probing {
			t.Fatalf("no probe is running: %s", statusString(a.l.Status()))
		}
		n.now = n.now.Add(linkTimeout)
		n.tick(a)
		if a.l.Status().Probing {
			t.Fatal("the probe did not fail")
		}
		return a.l.Status().ProbeAfter.Sub(n.now)
	}
	// attempt starts a channel attempt of this end, which nothing answers.
	attempt := func() {
		t.Helper()
		a.canInitiate = true
		if _, err := a.l.ResetBackoff(n.now); err != nil {
			t.Fatal(err)
		}
		n.tick(a)
		a.canInitiate = false
		if !a.l.Status().Attempt {
			t.Fatalf("no attempt started: %s", statusString(a.l.Status()))
		}
	}
	ignored := func() {
		t.Helper()
		n.now = n.now.Add(linkResend)
		if out := hint(); len(out.Send) != 0 || a.l.Status().Probing {
			t.Fatalf("a hint during an attempt: %d frames, %s", len(out.Send), statusString(a.l.Status()))
		}
		// The attempt ends unadopted.
		n.now = n.now.Add(linkTimeout)
		n.tick(a)
		if a.l.Status().Attempt {
			t.Fatal("the attempt did not end")
		}
	}

	first := n.now
	hint()
	if got := failsAfter(); got != 2*linkResend {
		t.Fatalf("the first failed probe holds the next back for %v, want %v", got, 2*linkResend)
	}
	// A second probe fails, at twice the step, and leaves it at eight resend
	// intervals.
	probe := func() {
		t.Helper()
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(a, out)
	}
	n.now = a.l.Status().ProbeAfter
	probe()
	if got := failsAfter(); got != 4*linkResend {
		t.Fatalf("the second failed probe holds the next back for %v, want %v", got, 4*linkResend)
	}
	lastFailed := n.now
	// A hint during an attempt, seven rekey timeouts after the first, and
	// one after the attempt, eight rekey timeouts after the first. Neither
	// takes anything off the step. The probe the second one starts fails
	// less than eight rekey timeouts after the probe that failed before it,
	// at twice that probe's step.
	n.now = first.Add(7 * linkTimeout)
	attempt()
	ignored()
	second := first.Add(8*linkTimeout + 2*linkResend)
	n.now = second
	hint()
	if got := failsAfter(); got != 8*linkResend {
		t.Fatalf("a failed probe after a hint that followed eight rekey timeouts without one holds the next back for %v, want %v", got, 8*linkResend)
	}
	if since := n.now.Sub(lastFailed); since >= 8*linkTimeout {
		t.Fatalf("that probe failed %v after the one before it: the schedule did not run", since)
	}
	lastFailed = n.now
	// A probe that fails eight rekey timeouts after that one finds the step
	// halved, to eight resend intervals from sixteen. No hint arrived in
	// between but one during an attempt.
	n.now = lastFailed.Add(6 * linkTimeout)
	attempt()
	ignored()
	n.now = lastFailed.Add(7 * linkTimeout)
	probe()
	if got := failsAfter(); got != 8*linkResend {
		t.Fatalf("a probe that failed eight rekey timeouts after the one before it holds the next back for %v, want %v", got, 8*linkResend)
	}
}

// Without a channel a hint brings one request forward, once per eight rekey
// timeouts. A hint that arrives during an attempt is ignored and does not
// use that one up: the hint after the attempt still brings the request
// forward.
func TestLinkHintDuringAnAttemptDoesNotUseUpTheRequestAHintBringsForward(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	n.fate = loseEverything
	n.start()
	a := n.a
	hint := func() {
		t.Helper()
		n.hint(a)
	}
	if !a.l.Status().Attempt {
		t.Fatalf("no attempt at the start: %s", statusString(a.l.Status()))
	}
	n.now = n.now.Add(linkResend)
	hint()
	// The attempt ends unadopted, and the next request waits its delay.
	n.now = linkStart.Add(linkTimeout)
	n.tick(a)
	if s := a.l.Status(); s.Attempt || !s.Seeking || !a.l.Wake().After(n.now) {
		t.Fatalf("after the attempt ended: %s, next request in %v", statusString(s), a.l.Wake().Sub(n.now))
	}
	hint()
	if wake := a.l.Wake(); wake.After(n.now) {
		t.Fatalf("the first hint outside an attempt left the request %v away", wake.Sub(n.now))
	}
	started := a.handshakes
	n.tick(a)
	if a.handshakes != started+1 {
		t.Fatalf("%d requests at the Tick after the hint, want one", a.handshakes-started)
	}
}

// A hint that the limit on probes held back is answered by a channel adopted
// before the limit ends: the probe it asked for is not started on the new
// channel.
func TestLinkAdoptionForgetsAHintHeldBackByTheProbeLimit(t *testing.T) {
	n := upLinkSim(t)
	a, b := n.a, n.b
	l := a.l
	out, err := l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(4 * linkResend)
	limit := l.Status().ProbeAfter
	if l.Status().Probing || !limit.After(n.now) {
		t.Fatalf("after a probe that passed: %s, limit ends %v from now", statusString(l.Status()), limit.Sub(n.now))
	}
	if out = n.hint(a); len(out.Send) != 0 {
		t.Fatalf("hint inside the limit: %d frames", len(out.Send))
	}
	if wake := l.Wake(); !wake.Equal(limit) {
		t.Fatalf("after the hint the Link asks to be woken %v from now, want the end of the limit, %v from now", wake.Sub(n.now), limit.Sub(n.now))
	}
	// The peer's application asks for another channel, and the pair moves
	// to it.
	old := l.Status().Tag
	if out, err = b.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	n.handle(b, out)
	n.run(4 * linkResend)
	n.requireSettled("on the peer's new channel")
	if l.Status().Tag == old || a.count(LinkReplaced) != 1 {
		t.Fatalf("the pair did not move: %s; events %v", n.describe(), a.events)
	}
	if wake := l.Wake(); !wake.IsZero() {
		t.Fatalf("after the adoption the Link asks to be woken %v from now", wake.Sub(n.now))
	}
	sent := 0
	n.sent = func(f *simFrame) {
		if f.from == a {
			sent++
		}
	}
	n.run(limit.Sub(n.now) + linkResend)
	if sent != 0 || !l.Status().ProbeAfter.Equal(limit) {
		t.Fatalf("at the end of the limit the Link sent %d frames; the limit moved by %v", sent, l.Status().ProbeAfter.Sub(limit))
	}
	n.requireSettled("after the limit ended")
}

// The delay before an endpoint asks for a handshake after a channel was
// given up on a failed confirmation doubles with each such channel, and only
// the time between two of them brings it back: it is halved once for every
// eight rekey timeouts since the one before, and not sooner. The channels
// in between are all confirmed, which changes nothing.
func TestLinkConfirmationStepFollowsTheFailuresAndTheTimeBetweenThem(t *testing.T) {
	n := upLinkSim(t)
	e, peer := n.a, n.b
	// givenUp has the peer say, on the channel, that it gave the channel up,
	// and returns the delay before this end's next request.
	givenUp := func() time.Duration {
		t.Helper()
		n.requireSettled("before the channel is given up")
		c := peer.l.current
		wire, err := c.drv.sealInner(driverAbandoned, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := n.receiveOn(e, frameFor(c.tag, wire))
		if s := e.l.Status(); !slices.Contains(out.Events, LinkDown) || s.Up || !s.Seeking {
			t.Fatalf("abandoned record: events %v, status %s", out.Events, statusString(s))
		}
		return e.l.Wake().Sub(n.now)
	}
	// Four in a row: one, two, four and eight resend intervals.
	step := linkResend
	var last time.Time
	for i := 1; i <= 4; i++ {
		last = n.now
		if delay := givenUp(); !within(delay, step) {
			t.Fatalf("channel %d given up: the next request is due in %v, want a step of %v", i, delay, step)
		}
		n.settleWithin("the next channel", 2*linkTimeout)
		step *= 2
	}
	for _, tc := range []struct {
		name  string
		since time.Duration // since the channel given up before
		step  time.Duration
	}{
		{"a nanosecond under eight timeouts later", 8*linkTimeout - time.Nanosecond, 16 * linkResend},
		// It doubled to 32, and is halved once.
		{"eight timeouts later", 8 * linkTimeout, 16 * linkResend},
		// It doubled to 32, and is halved twice.
		{"sixteen timeouts later", 16 * linkTimeout, 8 * linkResend},
		{"a day later", 24 * time.Hour, linkResend},
	} {
		n.run(last.Add(tc.since).Sub(n.now))
		last = n.now
		if delay := givenUp(); !within(delay, tc.step) {
			t.Fatalf("a channel given up %s: the next request is due in %v, want a step of %v", tc.name, delay, tc.step)
		}
		n.settleWithin("the next channel", 2*linkTimeout)
	}
	n.exchange("after the channels given up")
}
