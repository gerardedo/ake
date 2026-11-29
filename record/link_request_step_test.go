// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"
)

// The tests in this file hold what the request step does across the seeks of
// one Link. Nothing that happens between the two ends brings the step back:
// not an adoption, not a confirmation, not a probe that passes. Every seek
// asks at once and then waits the step it finds, which only time and the
// application bring down.

// adoptionsAfterFailedProbes runs a settled pair against a party on the path
// that holds no key. It sends the first end a frame with an unknown tag,
// which starts a probe, and drops every record until the probe has failed.
// It then drops the handshakes that end starts, drop of them, lets the next
// one through, and leaves the pair alone until that channel is adopted and
// confirmed at both ends. Then it starts over. It returns the handshakes the
// first end started in d and the channels it adopted.
func adoptionsAfterFailedProbes(t *testing.T, drop int, d time.Duration) (handshakes, adopted int) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	// failing says the probe has not failed yet. named holds the handshakes
	// the end has started since the probe began, by their names on the
	// handshake path: the copies of one handshake share its fate.
	failing := false
	named := map[uint64]bool{}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch f.kind {
		case pathHint:
			return true, 0
		case pathHandshake:
			if f.from != a {
				return true, 0
			}
			named[binary.BigEndian.Uint64(f.data)] = true
			return len(named) <= drop, 0
		}
		return failing, 0
	}
	junk := make([]byte, 40)
	junk[0] = 0xee
	base, replaced := a.handshakes, a.count(LinkReplaced)
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		s := a.l.Status()
		switch {
		case failing && s.Seeking:
			failing = false
		case !failing && n.settled() && !n.now.Before(s.ProbeAfter):
			clear(named)
			failing = true
			n.receiveOn(a, junk)
			if !a.l.Status().Probing {
				t.Fatalf("a frame with an unknown tag started no probe: %s", statusString(a.l.Status()))
			}
		}
	}
	return a.handshakes - base, a.count(LinkReplaced) - replaced
}

// An adoption does not bring the request step back. A party on the path
// that makes a probe fail, lets some of the handshakes that follow die and
// one succeed, over and over, would otherwise get the whole run of short
// delays again for each probe it makes fail. It draws no more than twice the
// handshakes of a party that makes every confirmation fail, whichever number
// of handshakes it drops in between.
func TestLinkAdoptionDoesNotBringTheRequestStepBack(t *testing.T) {
	const d = 200 * linkTimeout
	baseline := confirmationsFailing(t, false, d)
	if baseline < 5 {
		t.Fatalf("only %d handshakes with every confirmation failing", baseline)
	}
	for _, drop := range []int{4, 1, 3} {
		handshakes, adopted := adoptionsAfterFailedProbes(t, drop, d)
		t.Logf("%d handshakes dropped after each failed probe: %d handshakes and %d adoptions in %d rekey timeouts; %d handshakes with every confirmation failing",
			drop, handshakes, adopted, d/linkTimeout, baseline)
		// The schedule did what it is meant to: more than one channel was
		// adopted, each after the handshakes before it had died.
		if adopted < 2 || handshakes < adopted*(drop+1) {
			t.Fatalf("dropping %d: %d adoptions from %d handshakes: the schedule did not run", drop, adopted, handshakes)
		}
		if handshakes > 2*baseline {
			t.Fatalf("dropping %d handshakes after each failed probe drew %d handshakes, more than twice the %d of every confirmation failing",
				drop, handshakes, baseline)
		}
	}
}

// exactSteps makes the delays of an end their steps exactly: every draw of
// the jitter adds nothing.
func exactSteps(o LinkOptions) LinkOptions {
	o.Rand = constantReader(0)
	return o
}

// stepAtCeilingThenAdopted returns a pair that settled by an adoption after
// an outage in which the first end's requests took its request step to the
// ceiling, and the time of that end's last request, the one that was
// adopted. The end's delays have no jitter, so the request after that one
// was due eight rekey timeouts later. The second end cannot start a
// handshake, and no hint arrives.
func stepAtCeilingThenAdopted(t *testing.T) (n *linkSim, asked time.Time) {
	t.Helper()
	n = newLinkSim(t)
	a, b := n.a, n.b
	a.options = exactSteps
	b.canInitiate = false
	dead := true
	n.fate = func(f *simFrame) (bool, time.Duration) { return dead || f.kind == pathHint, 0 }
	n.start()
	// The step doubles with each request, from one resend interval or two:
	// ten requests take it to the ceiling of eight rekey timeouts.
	for i := 0; a.handshakes < 10 || a.l.Status().Attempt; i++ {
		if i > 40*int(linkTimeout/linkResend) {
			t.Fatalf("%d requests on a dead path", a.handshakes)
		}
		n.run(linkResend)
	}
	// With no channel, no attempt and no candidate, the one thing the end
	// waits for is its next request.
	asked = a.l.Wake()
	if s := a.l.Status(); !s.Seeking || s.Up || !asked.After(n.now) {
		t.Fatalf("after ten requests: %s, next request in %v", statusString(s), asked.Sub(n.now))
	}
	dead = false
	n.run(asked.Sub(n.now))
	if a.handshakes != 11 {
		t.Fatalf("%d requests when the eleventh was due", a.handshakes)
	}
	n.settleWithin("the adoption after the outage", 10*linkResend)
	if !a.l.Status().Initiator {
		t.Fatalf("the pair settled on a channel the first end did not start: %s", n.describe())
	}
	return n, asked
}

// seekAfterAFailedProbe makes a probe of e fail at the time given, on a path
// that carries nothing, and requires the seek that begins there to ask at
// once. e cannot start a handshake, so that the request is all there is. It
// returns how long the request after that one waits.
func (n *linkSim) seekAfterAFailedProbe(e *simEnd, at time.Time) time.Duration {
	n.t.Helper()
	if start := at.Add(-linkTimeout / 2); start.Before(n.now) {
		n.t.Fatalf("a probe that fails at that time started %v ago", n.now.Sub(start))
	} else {
		n.run(start.Sub(n.now))
	}
	n.fate = loseEverything
	e.canInitiate = false
	out, err := e.l.Probe(n.now)
	if err != nil {
		n.t.Fatalf("%s: Probe: %v", e.name, err)
	}
	n.handle(e, out)
	n.now = at
	asked, stalled := e.hints, e.count(LinkStalled)
	n.tick(e)
	if s := e.l.Status(); !s.Seeking || !s.Up || e.count(LinkStalled) != stalled+1 {
		n.t.Fatalf("%s after the probe failed: %s; events %v", e.name, statusString(s), e.events)
	}
	if e.hints != asked+1 {
		n.t.Fatalf("%s made %d requests at the Tick its seek began, want one", e.name, e.hints-asked)
	}
	return e.l.Wake().Sub(n.now)
}

// The request step comes back with time and with nothing else. After
// requests took it to its ceiling and the pair settled by an adoption, a
// seek asks at once and then waits the step that was kept, halved once for
// every eight rekey timeouts between the time the last request was due and
// the start of the seek. A day later it is at its start.
func TestLinkRequestStepComesBackWithTime(t *testing.T) {
	const ceiling = 8 * linkTimeout
	for _, tc := range []struct {
		name string
		// after is the time from when the last request was due to the start
		// of the seek. The last request was due one step of eight rekey
		// timeouts after the request that was adopted.
		after time.Duration
		step  time.Duration // zero: the start of the step
	}{
		{"half a timeout after the adoption", linkTimeout - ceiling, ceiling},
		{"when the last request was due", 0, ceiling},
		{"a nanosecond under eight timeouts", 8*linkTimeout - time.Nanosecond, ceiling},
		{"eight timeouts", 8 * linkTimeout, ceiling / 2},
		{"a nanosecond under sixteen timeouts", 16*linkTimeout - time.Nanosecond, ceiling / 2},
		{"sixteen timeouts", 16 * linkTimeout, ceiling / 4},
		{"twenty-four timeouts", 24 * linkTimeout, ceiling / 8},
		{"a day", 24 * time.Hour, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, asked := stepAtCeilingThenAdopted(t)
			a := n.a
			want := tc.step
			if want == 0 {
				// One resend interval at the lower-key end, two at the other.
				want = linkResend
				if low, _ := n.lower(); low != a {
					want = 2 * linkResend
				}
			}
			due := asked.Add(ceiling)
			if wait := n.seekAfterAFailedProbe(a, due.Add(tc.after)); wait != want {
				t.Fatalf("the request after the first is due in %v, want the step of %v", wait, want)
			}
		})
	}
}

// Time takes the same off the step for a seek whose first request waits:
// the one that begins when the peer says it gave the channel up. That
// request comes one confirmation step later, and the request after it waits
// the request step, halved for the time that has passed.
func TestLinkRequestStepComesBackWithTimeForASeekThatWaits(t *testing.T) {
	const ceiling = 8 * linkTimeout
	for _, tc := range []struct {
		name  string
		after time.Duration // from when the last request was due to the start of the seek
		step  time.Duration
	}{
		{"a nanosecond under eight timeouts", 8*linkTimeout - time.Nanosecond, ceiling},
		{"eight timeouts", 8 * linkTimeout, ceiling / 2},
		{"sixteen timeouts", 16 * linkTimeout, ceiling / 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, asked := stepAtCeilingThenAdopted(t)
			a, b := n.a, n.b
			a.canInitiate = false
			n.run(asked.Add(ceiling + tc.after).Sub(n.now))
			n.requireSettled("before the channel is given up")
			n.fate = loseEverything
			c := b.l.current
			wire, err := c.drv.sealInner(driverAbandoned, nil)
			if err != nil {
				t.Fatal(err)
			}
			out := n.receiveOn(a, frameFor(c.tag, wire))
			if s := a.l.Status(); !slices.Contains(out.Events, LinkDown) || s.Up || !s.Seeking {
				t.Fatalf("the abandoned record: events %v, status %s", out.Events, statusString(s))
			}
			// The first request waits the confirmation step, which is one
			// resend interval here.
			if wait := a.l.Wake().Sub(n.now); wait != linkResend {
				t.Fatalf("the first request is due in %v, want the confirmation step of %v", wait, linkResend)
			}
			n.now = a.l.Wake()
			hints := a.hints
			n.tick(a)
			if a.hints != hints+1 {
				t.Fatalf("%d requests when the first was due, want one", a.hints-hints)
			}
			if wait := a.l.Wake().Sub(n.now); wait != tc.step {
				t.Fatalf("the request after the first is due in %v, want the step of %v", wait, tc.step)
			}
		})
	}
}

// The application starts the request step over at once: with Rebuild on a
// Link that does not seek, and with ResetBackoff, whether the Link seeks or
// not.
func TestLinkApplicationStartsTheRequestStepOver(t *testing.T) {
	first := func(n *linkSim) time.Duration {
		if low, _ := n.lower(); low != n.a {
			return 2 * linkResend
		}
		return linkResend
	}
	t.Run("Rebuild on a settled Link", func(t *testing.T) {
		n, _ := stepAtCeilingThenAdopted(t)
		a := n.a
		a.canInitiate = false
		n.fate = loseEverything
		n.run(linkTimeout)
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
		if wait := a.l.Wake().Sub(n.now); wait != first(n) {
			t.Fatalf("the request after the first is due in %v, want the first step of %v", wait, first(n))
		}
	})
	t.Run("ResetBackoff on a settled Link", func(t *testing.T) {
		n, _ := stepAtCeilingThenAdopted(t)
		a := n.a
		n.run(linkTimeout)
		if _, err := a.l.ResetBackoff(n.now); err != nil {
			t.Fatal(err)
		}
		if s := a.l.Status(); s.Seeking || !a.l.Wake().IsZero() {
			t.Fatalf("ResetBackoff made a settled Link do something: %s, Wake in %v", statusString(s), a.l.Wake().Sub(n.now))
		}
		if wait := n.seekAfterAFailedProbe(a, n.now.Add(linkTimeout)); wait != first(n) {
			t.Fatalf("the request after the first is due in %v, want the first step of %v", wait, first(n))
		}
	})
	t.Run("ResetBackoff on a Link that seeks", func(t *testing.T) {
		n, _ := stepAtCeilingThenAdopted(t)
		a := n.a
		if wait := n.seekAfterAFailedProbe(a, n.now.Add(linkTimeout)); wait != 8*linkTimeout {
			t.Fatalf("the request after the first is due in %v, want the step of %v that was kept", wait, 8*linkTimeout)
		}
		n.now = n.now.Add(linkTimeout)
		if _, err := a.l.ResetBackoff(n.now); err != nil {
			t.Fatal(err)
		}
		if wake := a.l.Wake(); wake.IsZero() || wake.After(n.now) {
			t.Fatalf("after ResetBackoff the next request is due in %v", wake.Sub(n.now))
		}
		asked := a.hints
		n.tick(a)
		if a.hints != asked+1 {
			t.Fatalf("%d requests at the Tick after ResetBackoff, want one", a.hints-asked)
		}
		if wait := a.l.Wake().Sub(n.now); wait != first(n) {
			t.Fatalf("the request after that is due in %v, want the first step of %v", wait, first(n))
		}
	})
}

// A Link whose Driver needs a rebuild has no channel, and asks at once. It
// keeps the request step all the same: the request after the first waits
// what an earlier outage left behind.
func TestLinkDriverThatNeedsARebuildKeepsTheRequestStep(t *testing.T) {
	n, _ := stepAtCeilingThenAdopted(t)
	a := n.a
	a.canInitiate = false
	n.fate = loseEverything
	n.run(linkTimeout)
	var out LinkOutput
	withLock(a.l, func() { a.l.lost(n.now, &out) })
	n.handle(a, out)
	if s := a.l.Status(); s.Up || !s.Seeking || a.count(LinkDown) != 1 {
		t.Fatalf("after the Driver needed a rebuild: %s; events %v", statusString(s), a.events)
	}
	if wake := a.l.Wake(); wake.IsZero() || wake.After(n.now) {
		t.Fatalf("with no channel the first request is due in %v", wake.Sub(n.now))
	}
	asked := a.hints
	n.tick(a)
	if a.hints != asked+1 {
		t.Fatalf("%d requests at the Tick after the channel was lost, want one", a.hints-asked)
	}
	if wait := a.l.Wake().Sub(n.now); wait != 8*linkTimeout {
		t.Fatalf("the request after the first is due in %v, want the step of %v that was kept", wait, 8*linkTimeout)
	}
}

// An honest pair is not left badly off by a step that an adoption did not
// bring back. After an outage long enough for the step to reach its ceiling,
// ended by an adoption, the peer restarts ten seconds later and can only
// send hints. The first hint starts a probe, the probe fails half a rekey
// timeout later, and the request that follows is made at once: the pair has
// a channel again within half a rekey timeout and a few resend intervals,
// as it would with the step at its start.
//
// When that first handshake is lost, the second is not made a resend
// interval or two later, as it would be with the step at its start: it
// waits the step that was kept. The attempt lives one rekey timeout and the
// request after it comes eight rekey timeouts later, or up to twelve with
// the jitter an end has outside this test. That is the price of the rule,
// and it is paid only by a pair whose first handshake after such an outage
// is lost.
func TestLinkFindsAPeerThatRestartsSoonAfterALongOutage(t *testing.T) {
	restart := func(loseFirst bool) time.Duration {
		n, _ := stepAtCeilingThenAdopted(t)
		a, b := n.a, n.b
		n.run(10 * time.Second)
		first := -1
		n.fate = func(f *simFrame) (bool, time.Duration) {
			if !loseFirst || f.kind != pathHandshake || f.from != a {
				return false, 0
			}
			name := int(binary.BigEndian.Uint64(f.data))
			if first < 0 {
				first = name
			}
			return name == first, 0
		}
		n.boot(b)
		start := n.now
		for !n.common() {
			if n.now.Sub(start) > 20*linkTimeout {
				t.Fatalf("no common channel twenty rekey timeouts after the restart: %s", n.describe())
			}
			n.run(100 * time.Millisecond)
		}
		return n.now.Sub(start)
	}
	const probe = linkTimeout / 2
	took := restart(false)
	t.Logf("a peer that restarted ten seconds after the adoption was found in %v", took)
	if took < probe || took > probe+3*linkResend {
		t.Fatalf("the restarted peer was found in %v, want the %v of the probe that fails and at most three resend intervals more", took, probe)
	}
	took = restart(true)
	t.Logf("with the first handshake lost it was found in %v", took)
	if kept := probe + linkTimeout + 8*linkTimeout; took < kept || took > kept+3*linkResend {
		t.Fatalf("with the first handshake lost the restarted peer was found in %v, want %v: the probe, the attempt and the step that was kept", took, kept)
	}
}

// probesFailedToTheCeiling returns a settled pair whose first end cannot
// start a handshake and seeks because its probes failed, enough of them for
// the delay after a failed probe to have reached eight rekey timeouts. It
// returns when the last of them started. The path carries nothing.
func probesFailedToTheCeiling(t *testing.T) (n *linkSim, started time.Time) {
	t.Helper()
	n = upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	a.canInitiate = false
	n.fate = loseEverything
	for i := 0; ; i++ {
		if i == 12 {
			t.Fatalf("after %d failed probes the next is held back for %v", i, a.l.Status().ProbeAfter.Sub(n.now))
		}
		if after := a.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatalf("probe %d: %v", i+1, err)
		}
		started = n.now
		n.handle(a, out)
		n.run(linkTimeout / 2)
		if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkStalled) != i+1 {
			t.Fatalf("probe %d: %s; events %v", i+1, statusString(s), a.events)
		}
		if a.l.Status().ProbeAfter.Sub(n.now) == 8*linkTimeout {
			return n, started
		}
	}
}

// The delay that failed probes put on the next probe is for inputs nobody
// authenticated. A record the peer sealed, opening on the channel while the
// Link seeks on a failed probe, lifts it: the probe the record asks for
// starts one rekey timeout after the last probe started, which is the limit
// that always holds, and not a probe step of up to eight rekey timeouts
// after it failed. That probe passes, and the seek is over.
func TestLinkPeersRecordLiftsTheDelayOfFailedProbes(t *testing.T) {
	heard := func(n *linkSim) {
		t.Helper()
		frame, err := n.b.l.Seal([]byte("still here"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(n.a, frame); !out.Delivered {
			t.Fatalf("the peer's record: dropped %v", out.Dropped)
		}
	}
	working := func(f *simFrame) (bool, time.Duration) { return f.kind == pathHint, 0 }

	t.Run("a record inside the limit of one probe per timeout", func(t *testing.T) {
		n, started := probesFailedToTheCeiling(t)
		a := n.a
		failed := n.now
		n.fate = working
		n.run(2 * linkResend)
		heard(n)
		limit := started.Add(linkTimeout)
		if after := a.l.Status().ProbeAfter; !after.Equal(limit) {
			t.Fatalf("after the peer's record probes are held back until %v after the last one started, want one rekey timeout; the last one failed %v ago",
				after.Sub(started), n.now.Sub(failed))
		}
		if wake := a.l.Wake(); wake.IsZero() || wake.After(limit) {
			t.Fatalf("Wake in %v, the probe is allowed in %v", wake.Sub(n.now), limit.Sub(n.now))
		}
		// Not before the limit ends.
		n.run(limit.Sub(n.now) - time.Nanosecond)
		if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkRecovered) != 0 {
			t.Fatalf("a nanosecond before the limit ended: %s; events %v", statusString(s), a.events)
		}
		// The probe starts when the limit ends, and on this path, which has
		// no delay, its answer is back at the same instant. Waiting out the
		// delay of failed probes would have taken eight rekey timeouts from
		// the last failure, not half of one.
		n.run(time.Nanosecond)
		if s := a.l.Status(); s.Probing || s.Seeking || !s.Up || a.count(LinkRecovered) != 1 {
			t.Fatalf("when the limit ended, %v after the last probe failed: %s; events %v", n.now.Sub(failed), statusString(s), a.events)
		}
		// The delay was set aside for that one probe, not forgotten: the
		// next probe is held back to where the failed ones had put it.
		if after := a.l.Status().ProbeAfter; !after.Equal(failed.Add(8 * linkTimeout)) {
			t.Fatalf("after the probe that passed, probes are held back until %v after the last failure, want eight rekey timeouts", after.Sub(failed))
		}
		n.exchange("on the channel that answered again")
	})

	t.Run("a record after that limit has ended", func(t *testing.T) {
		n, started := probesFailedToTheCeiling(t)
		a := n.a
		n.fate = working
		n.run(started.Add(2 * linkTimeout).Sub(n.now))
		heard(n)
		if wake := a.l.Wake(); wake.IsZero() || wake.After(n.now) {
			t.Fatalf("Wake in %v, the probe is allowed now", wake.Sub(n.now))
		}
		n.tick(a)
		if !a.l.Status().Probing {
			t.Fatalf("at the Tick after the peer's record: %s", statusString(a.l.Status()))
		}
		n.run(2 * linkResend)
		if s := a.l.Status(); s.Seeking || a.count(LinkRecovered) != 1 {
			t.Fatalf("after the probe: %s; events %v", statusString(s), a.events)
		}
	})

	// A record of the peer's is no reason to probe sooner than the limit
	// that always holds, and one that arrives while the Link does not seek
	// on a failed probe lifts nothing.
	t.Run("a record on a channel that is not stalled", func(t *testing.T) {
		n := upLinkSim(t)
		n.run(linkTimeout)
		a := n.a
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(a, out)
		n.run(2 * linkResend)
		limit := a.l.Status().ProbeAfter
		if a.l.Status().Probing || !limit.After(n.now) {
			t.Fatalf("after a probe that passed: %s, limit ends in %v", statusString(a.l.Status()), limit.Sub(n.now))
		}
		heard(n)
		if after := a.l.Status().ProbeAfter; !after.Equal(limit) || !a.l.Wake().IsZero() {
			t.Fatalf("a record on a working channel moved the limit by %v; Wake in %v", after.Sub(limit), a.l.Wake().Sub(n.now))
		}
	})
}

// peersRecordsWhileEveryEchoIsLost runs a settled pair on a path that
// carries nothing from the first end, which probes once, seeks when the
// probe fails and starts handshakes that never arrive. With release set, a
// record the second end sealed is passed to the first once per rekey
// timeout. It returns the handshakes the first end started, the times its
// probes started, the probes that failed and the records it sealed on its
// channel, all of them echoes.
func peersRecordsWhileEveryEchoIsLost(t *testing.T, release bool, d time.Duration) (handshakes int, starts []time.Time, stalled int, echoes uint64) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	tag := a.l.Status().Tag
	// A probe's echoes are one resend interval apart. An echo that follows
	// the one before it by more than that is the first of a probe.
	var last time.Time
	n.fate = loseEverything
	n.sent = func(f *simFrame) {
		if f.from != a || f.kind != pathRecord || ChannelTag(f.data[:ChannelTagSize]) != tag {
			return
		}
		if last.IsZero() || n.now.Sub(last) > linkResend {
			starts = append(starts, n.now)
		}
		last = n.now
	}
	before, base := a.l.Status().NextSequence, a.handshakes
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	next := n.now.Add(linkTimeout)
	for end := n.now.Add(d); n.now.Before(end); {
		n.run(min(next.Sub(n.now), end.Sub(n.now)))
		if !release || n.now.Before(next) {
			next = next.Add(linkTimeout)
			continue
		}
		next = next.Add(linkTimeout)
		frame, err := b.l.Seal([]byte("released"))
		if err != nil {
			t.Fatal(err)
		}
		if got := n.receiveOn(a, frame); !got.Delivered {
			t.Fatalf("a released record: dropped %v", got.Dropped)
		}
	}
	if s := a.l.Status(); !s.Up || s.Tag != tag || !s.Seeking {
		t.Fatalf("at the end: %s", statusString(s))
	}
	return a.handshakes - base, starts, a.count(LinkStalled), a.l.Status().NextSequence - before
}

// What a record of the peer's lifts is the delay of failed probes, and
// nothing else. A party on the path that drops every echo and releases one
// record of the peer's per rekey timeout gets at most one probe per rekey
// timeout. Each fails and is reported, the echoes stay within the half of
// MaxSkip a Link allows itself, and not one handshake more is started than
// without the records: the requests follow their own step.
func TestLinkPeersRecordsStartAtMostOneProbePerTimeout(t *testing.T) {
	const d = 60 * linkTimeout
	plain, plainStarts, _, _ := peersRecordsWhileEveryEchoIsLost(t, false, d)
	handshakes, starts, stalled, echoes := peersRecordsWhileEveryEchoIsLost(t, true, d)
	t.Logf("%d rekey timeouts: %d handshakes and %d probes with one record of the peer's released per timeout (%d echoes), %d handshakes and %d probes without",
		d/linkTimeout, handshakes, len(starts), echoes, plain, len(plainStarts))
	if len(plainStarts) != 1 {
		t.Fatalf("%d probes started with no record released, want the one the test started", len(plainStarts))
	}
	// The records did start probes: the delay of failed probes alone would
	// have allowed far fewer.
	if len(starts) < 6 {
		t.Fatalf("%d probes started with records released, want at least six", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < linkTimeout {
			t.Fatalf("probe %d started %v after the one before it, less than a rekey timeout", i+1, gap)
		}
	}
	// Every probe failed and was reported; the last may still be running.
	if stalled != len(starts) && stalled != len(starts)-1 {
		t.Fatalf("%d probes started and %d were reported as failed", len(starts), stalled)
	}
	if echoes > 32 {
		t.Fatalf("%d echoes sealed, more than half of MaxSkip", echoes)
	}
	if handshakes > plain {
		t.Fatalf("%d handshakes started with records released, %d without", handshakes, plain)
	}
}

// hears passes e a record that its peer seals at this moment, whatever the
// path does to frames, and requires that it is delivered.
func (n *linkSim) hears(e *simEnd) {
	n.t.Helper()
	frame, err := e.peer.l.Seal([]byte("still here"))
	if err != nil {
		n.t.Fatal(err)
	}
	if out := n.receiveOn(e, frame); !out.Delivered {
		n.t.Fatalf("%s: the peer's record: dropped %v", e.name, out.Dropped)
	}
}

// loseHints is a path that carries everything but hints.
func loseHints(f *simFrame) (bool, time.Duration) { return f.kind == pathHint, 0 }

// probeDelaySetAside returns the pair of probesFailedToTheCeiling two resend
// intervals after the last probe failed, when a record of the second end's
// has opened at the first. That record set the delay of the failed probes
// aside for one probe: probes are held back until limit, one rekey timeout
// after the last one started, and not until held, eight rekey timeouts after
// it failed. The path still carries nothing.
func probeDelaySetAside(t *testing.T) (n *linkSim, limit, held time.Time) {
	t.Helper()
	n, started := probesFailedToTheCeiling(t)
	limit, held = started.Add(linkTimeout), n.now.Add(8*linkTimeout)
	n.run(2 * linkResend)
	n.hears(n.a)
	if after := n.a.l.Status().ProbeAfter; !after.Equal(limit) {
		t.Fatalf("after the peer's record probes are held back until %v after the last one started, want one rekey timeout", after.Sub(started))
	}
	return n, limit, held
}

// A record of the peer's sets the delay of failed probes aside for one
// probe, and for one only. That probe starts at the limit of one per rekey
// timeout. Whether it passes or fails, the probe after it is held back at
// least to where the failed probes before had put it; a second record that
// opens before the first one's probe has started changes nothing; and an
// adoption before that probe has started puts the delay back, since the one
// probe was for the channel the record opened on.
func TestLinkProbeDelayIsSetAsideForOneProbeOnly(t *testing.T) {
	const ceiling = 8 * linkTimeout
	junk := make([]byte, 40)
	junk[0] = 0xee
	// refusedUntil requires that nothing starts a probe of e a nanosecond
	// before held, and that a frame with an unknown tag starts one at held.
	refusedUntil := func(t *testing.T, n *linkSim, e *simEnd, held time.Time) {
		t.Helper()
		n.run(held.Add(-time.Nanosecond).Sub(n.now))
		if _, err := e.l.Probe(n.now); !errors.Is(err, ErrProbeLimited) {
			t.Fatalf("Probe a nanosecond before the delay ended: %v, want ErrProbeLimited", err)
		}
		if out := n.receiveOn(e, junk); !errors.Is(out.Dropped, ErrNoChannel) || e.l.Status().Probing {
			t.Fatalf("a frame with an unknown tag a nanosecond before the delay ended: dropped %v; %s", out.Dropped, statusString(e.l.Status()))
		}
		n.run(time.Nanosecond)
		if n.receiveOn(e, junk); !e.l.Status().Probing {
			t.Fatalf("a frame with an unknown tag when the delay ended started no probe: %s", statusString(e.l.Status()))
		}
	}

	t.Run("the probe passes", func(t *testing.T) {
		n, limit, held := probeDelaySetAside(t)
		a := n.a
		n.fate = loseHints
		n.run(limit.Sub(n.now))
		if s := a.l.Status(); s.Probing || s.Seeking || a.count(LinkRecovered) != 1 {
			t.Fatalf("when the limit ended: %s; events %v", statusString(s), a.events)
		}
		if after := a.l.Status().ProbeAfter; !after.Equal(held) {
			t.Fatalf("after the probe that passed, probes are held back until %v before the delay of the failed ones ends", held.Sub(after))
		}
		refusedUntil(t, n, a, held)
	})

	// With the probe step at its ceiling, a probe that fails puts the next
	// one eight rekey timeouts after itself, which is further than the delay
	// that was set aside.
	t.Run("the probe fails", func(t *testing.T) {
		n, limit, held := probeDelaySetAside(t)
		a := n.a
		stalled := a.count(LinkStalled)
		n.run(limit.Sub(n.now))
		if s := a.l.Status(); !s.Probing || !s.Seeking {
			t.Fatalf("when the limit ended: %s", statusString(s))
		}
		n.run(linkTimeout / 2)
		if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkStalled) != stalled+1 {
			t.Fatalf("half a rekey timeout after the probe started: %s; events %v", statusString(s), a.events)
		}
		further := n.now.Add(ceiling)
		if after := a.l.Status().ProbeAfter; !after.Equal(further) || !further.After(held) {
			t.Fatalf("after the probe that failed, probes are held back for %v, want %v; the delay set aside ends in %v",
				after.Sub(n.now), ceiling, held.Sub(n.now))
		}
		refusedUntil(t, n, a, further)
	})

	// A probe that starts when a delay of eight rekey timeouts ends fails
	// eight and a half after the probe that failed before it, and finds the
	// step halved by that time: it puts the next probe four rekey timeouts
	// after itself. A hint takes nothing more off. A record of the peer's
	// sets those four aside for one probe, which fails half a rekey timeout
	// after the limit ends, and that failure finds the step where the last
	// one left it, at its ceiling: the next probe is held back for eight
	// rekey timeouts from there, further than the delay that was set aside.
	t.Run("the probe fails after time halved the probe step", func(t *testing.T) {
		n, _ := probesFailedToTheCeiling(t)
		a, b := n.a, n.b
		hint := func() {
			t.Helper()
			n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
		}
		// The first hint is remembered, and its probe starts when the delay
		// of the failed probes ends. It fails too.
		hint()
		second := n.now.Add(ceiling)
		n.run(ceiling)
		if s := a.l.Status(); !s.Probing || !a.l.probeStart.Equal(second) {
			t.Fatalf("eight rekey timeouts after the last failure: %s, last probe started %v ago", statusString(s), n.now.Sub(a.l.probeStart))
		}
		n.run(linkTimeout / 2)
		held := n.now.Add(ceiling / 2)
		if s := a.l.Status(); s.Probing || !s.Seeking || !s.ProbeAfter.Equal(held) {
			t.Fatalf("after the hint's probe failed: %s, probes held back for %v, want %v", statusString(s), s.ProbeAfter.Sub(n.now), ceiling/2)
		}
		// The second hint arrives more than eight rekey timeouts after the
		// first, and leaves the step as the failure left it.
		hint()
		if a.l.probeStep != ceiling {
			t.Fatalf("after the second hint the probe step is %v, want %v", a.l.probeStep, ceiling)
		}
		n.run(2 * linkResend)
		n.hears(a)
		limit := second.Add(linkTimeout)
		if after := a.l.Status().ProbeAfter; !after.Equal(limit) {
			t.Fatalf("after the peer's record probes are held back for %v, want %v", after.Sub(n.now), limit.Sub(n.now))
		}
		n.run(limit.Sub(n.now))
		if !a.l.Status().Probing {
			t.Fatalf("when the limit ended: %s", statusString(a.l.Status()))
		}
		n.run(linkTimeout / 2)
		if s := a.l.Status(); s.Probing || !s.Seeking {
			t.Fatalf("half a rekey timeout after the probe started: %s", statusString(s))
		}
		further := n.now.Add(ceiling)
		if after := a.l.Status().ProbeAfter; !after.Equal(further) || !further.After(held) {
			t.Fatalf("after the probe that failed, probes are held back for %v, want %v; the delay set aside ends in %v",
				after.Sub(n.now), ceiling, held.Sub(n.now))
		}
		// When the delay ends it is not the limit that refuses a probe. So
		// many probes have failed on this channel that the end has sealed
		// its share of echoes, and seals another only after a record of the
		// peer's.
		n.run(further.Add(-time.Nanosecond).Sub(n.now))
		if _, err := a.l.Probe(n.now); !errors.Is(err, ErrProbeLimited) {
			t.Fatalf("Probe a nanosecond before the delay ended: %v, want ErrProbeLimited", err)
		}
		n.run(time.Nanosecond)
		if _, err := a.l.Probe(n.now); !errors.Is(err, ErrProbeSpent) {
			t.Fatalf("Probe when the delay ended: %v, want ErrProbeSpent", err)
		}
	})

	t.Run("a second record before the probe starts", func(t *testing.T) {
		n, limit, held := probeDelaySetAside(t)
		a := n.a
		n.run(2 * linkResend)
		n.hears(a)
		if after := a.l.Status().ProbeAfter; !after.Equal(limit) || !n.now.Before(limit) {
			t.Fatalf("after a second record probes are held back for %v, want %v", after.Sub(n.now), limit.Sub(n.now))
		}
		n.fate = loseHints
		n.run(limit.Sub(n.now))
		if s := a.l.Status(); s.Probing || s.Seeking || a.count(LinkRecovered) != 1 {
			t.Fatalf("when the limit ended: %s; events %v", statusString(s), a.events)
		}
		if after := a.l.Status().ProbeAfter; !after.Equal(held) {
			t.Fatalf("after the probe that passed, probes are held back until %v before the delay of the failed ones ends", held.Sub(after))
		}
		refusedUntil(t, n, a, held)
	})

	// adopt has the second end start a channel, which the first adopts.
	adopt := func(t *testing.T, n *linkSim) {
		t.Helper()
		a, b := n.a, n.b
		n.fate = loseHints
		replaced := a.count(LinkReplaced)
		n.rebuild(b)
		n.settleWithin("the channel the second end started", 5*linkResend)
		if s := a.l.Status(); a.count(LinkReplaced) != replaced+1 || s.Initiator {
			t.Fatalf("the first end adopted no channel of the second end's: %s; events %v", statusString(s), a.events)
		}
	}

	// The one probe was for the channel the record opened on. An adoption
	// before it has started ends the seek and puts the delay of the failed
	// probes back as it stood: on the new channel nothing starts a probe at
	// the limit, neither the application nor a frame with an unknown tag,
	// and the adoption itself starts none.
	t.Run("an adoption before the probe starts", func(t *testing.T) {
		n, limit, held := probeDelaySetAside(t)
		a := n.a
		adopt(t, n)
		if !n.now.Before(limit) {
			t.Fatalf("the adoption took until %v after the limit ended", n.now.Sub(limit))
		}
		if after := a.l.Status().ProbeAfter; !after.Equal(held) {
			t.Fatalf("after the adoption probes are held back for %v, want %v: the delay of the failed probes", after.Sub(n.now), held.Sub(n.now))
		}
		n.run(limit.Sub(n.now))
		if s := a.l.Status(); s.Probing || s.Seeking {
			t.Fatalf("when the limit ended: %s", statusString(s))
		}
		if _, err := a.l.Probe(n.now); !errors.Is(err, ErrProbeLimited) {
			t.Fatalf("Probe when the limit ended: %v, want ErrProbeLimited", err)
		}
		if out := n.receiveOn(a, junk); !errors.Is(out.Dropped, ErrNoChannel) || a.l.Status().Probing {
			t.Fatalf("a frame with an unknown tag when the limit ended: dropped %v; %s", out.Dropped, statusString(a.l.Status()))
		}
		refusedUntil(t, n, a, held)
	})

	// Without a record of the peer's there is no probe set aside: the delay
	// of the failed probes holds on the new channel as it stood.
	t.Run("an adoption with no record before it", func(t *testing.T) {
		n, _ := probesFailedToTheCeiling(t)
		a := n.a
		held := n.now.Add(ceiling)
		n.run(2 * linkResend)
		adopt(t, n)
		if after := a.l.Status().ProbeAfter; !after.Equal(held) {
			t.Fatalf("after the adoption probes are held back for %v, want %v", after.Sub(n.now), held.Sub(n.now))
		}
		refusedUntil(t, n, a, held)
	})
}

// recoveriesAfterFailedProbes runs a settled pair against a party on the
// path that holds no key and lets no handshake through. It sends the first
// end a frame with an unknown tag as soon as the limit on probes allows,
// which starts a probe, and drops every record until the probe has failed.
// The handshake that end asks for at once is lost, and its attempt dies one
// rekey timeout later. One rekey timeout after that, which is when the
// answer to a probe ends the seek, the party lets one record of the second
// end's through: the first end probes, the probe passes and the seek is
// over. Then it starts over. With hintEvery set, a hint that claims to come
// from the second end reaches the first that often as well.
//
// It returns the handshakes the first end started in d, the probes of that
// end that failed and the seeks of that end that a probe ended.
func recoveriesAfterFailedProbes(t *testing.T, hintEvery, d time.Duration) (handshakes, stalled, recovered int) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	// failing says a probe the party means to fail is running.
	failing := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind != pathRecord || failing, 0
	}
	junk := make([]byte, 40)
	junk[0] = 0xee
	var hinted time.Time
	base, failed, ended := a.handshakes, a.count(LinkStalled), a.count(LinkRecovered)
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		if hintEvery > 0 && !n.now.Before(hinted.Add(hintEvery)) {
			hinted = n.now
			n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
		}
		s := a.l.Status()
		switch {
		case failing:
			failing = s.Probing
		case s.Seeking:
			// An answer ends the seek when its probe started a rekey timeout
			// or more after the last attempt died. A record let through
			// before then would spend the probe on nothing.
			if !s.Up || s.Attempt || s.Probing || n.now.Before(a.l.attemptDied.Add(linkTimeout)) {
				break
			}
			n.hears(a)
		case n.common() && !s.Confirming && !s.Attempt:
			if !s.Probing && !n.now.Before(s.ProbeAfter) {
				n.receiveOn(a, junk)
			}
			// Whatever started it, a probe that starts at this moment fails.
			failing = a.l.Status().Probing && a.l.probeStart.Equal(n.now)
		}
	}
	return a.handshakes - base, a.count(LinkStalled) - failed, a.count(LinkRecovered) - ended
}

// A probe that passes does not bring back the delay that failed probes put
// on the next one, whatever asked for it. A party on the path that makes a
// probe fail, loses the handshake that follows, and then lets one record of
// the peer's through so that the next probe passes and the seek ends, over
// and over, would otherwise have a probe to fail every three and a half
// rekey timeouts, and one handshake for each. It draws no more than one and
// a half times the handshakes of a party that makes every confirmation
// fail, over two hundred rekey timeouts and over a thousand.
func TestLinkRecoveryDoesNotBringTheProbeDelayBack(t *testing.T) {
	for _, d := range []time.Duration{200 * linkTimeout, 1000 * linkTimeout} {
		baseline := confirmationsFailing(t, false, d)
		if baseline < 5 {
			t.Fatalf("only %d handshakes with every confirmation failing", baseline)
		}
		handshakes, stalled, recovered := recoveriesAfterFailedProbes(t, 0, d)
		t.Logf("%d rekey timeouts: %d handshakes, %d failed probes and %d seeks ended by a probe; %d handshakes with every confirmation failing (%.2f times)",
			d/linkTimeout, handshakes, stalled, recovered, baseline, float64(handshakes)/float64(baseline))
		// The schedule did what it is meant to: probes failed, each drew a
		// handshake, and most of the seeks were ended by a probe that passed.
		if recovered < 5 || stalled < recovered || handshakes < stalled {
			t.Fatalf("%d rekey timeouts: %d handshakes, %d failed probes, %d seeks ended by a probe: the schedule did not run",
				d/linkTimeout, handshakes, stalled, recovered)
		}
		if 2*handshakes > 3*baseline {
			t.Errorf("%d rekey timeouts: failing a probe and then letting one pass drew %d handshakes, more than one and a half times the %d of every confirmation failing",
				d/linkTimeout, handshakes, baseline)
		}
	}
}

// adoptionsBeforeTheLiftedProbe runs a settled pair against a party on the
// path that holds no key. It sends the first end a frame with an unknown tag
// as soon as the limit on probes allows, which starts a probe, and drops
// every record until the probe has failed. The first end asks for a
// handshake at once, and its application takes a tenth of a second to
// prepare one. In that time the party lets one record of the second end's
// through, which sets the delay of the failed probe aside for one probe of
// that channel. Then it lets a handshake succeed, so that the first end
// adopts another channel before that probe has started, and starts over on
// the new one.
//
// The handshake is the first end's own, or, with peerStarts set, one of the
// second end's, whose application asks for another channel at that moment
// while the first end cannot start one: the first end then adopts the
// second end's candidate.
//
// It returns the handshakes that end started in d, the probes of the first
// end that failed and the channels the first end adopted.
func adoptionsBeforeTheLiftedProbe(t *testing.T, peerStarts bool, d time.Duration) (handshakes, stalled, adopted int) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	starter := a
	if peerStarts {
		starter = b
	}
	// failing says a probe the party means to fail is running.
	failing := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind == pathHint || (f.kind == pathRecord && failing), 0
	}
	junk := make([]byte, 40)
	junk[0] = 0xee
	adoptions := func() int { return a.count(LinkUp) + a.count(LinkReplaced) }
	base, failed, up := starter.handshakes, a.count(LinkStalled), adoptions()
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		s := a.l.Status()
		switch {
		case failing:
			if failing = s.Probing; failing {
				break
			}
			// The probe failed and the first end asked for a handshake,
			// which nothing has started yet.
			if !s.Seeking || s.Attempt {
				t.Fatalf("after the probe failed: %s", statusString(s))
			}
			n.hears(a)
			if peerStarts {
				n.rebuild(b)
				break
			}
			a.canInitiate = true
			n.initiate(a)
			if !a.l.Status().Attempt {
				t.Fatalf("the first end started no handshake: %s", statusString(a.l.Status()))
			}
		case s.Seeking || b.l.Status().Seeking:
		case n.common() && !s.Confirming && !s.Attempt && !b.l.Status().Confirming:
			if !s.Probing && !n.now.Before(s.ProbeAfter) {
				n.receiveOn(a, junk)
			}
			// Whatever started it, a probe that starts at this moment fails,
			// and the request that follows finds the application not ready.
			if failing = a.l.Status().Probing && a.l.probeStart.Equal(n.now); failing {
				a.canInitiate = false
			}
		}
	}
	return starter.handshakes - base, a.count(LinkStalled) - failed, adoptions() - up
}

// An adoption does not bring back the delay that failed probes put on the
// next one either. A record of the peer's sets that delay aside for one
// probe of the channel it opened on, and an endpoint that adopts another
// channel before that probe has started holds the first probe of the new
// channel back for the whole delay. A party on the path that makes a probe
// fail, lets one record of the peer's through while the handshake is being
// prepared, and then lets the handshake succeed, over and over, would
// otherwise have a probe to fail one rekey timeout after the last on every
// new channel, and one handshake for each: two hundred in two hundred rekey
// timeouts and a thousand in a thousand, each adopted and each spending a
// one-time prekey. It draws 36 and 159, against the 31 and 131 of a party
// that makes every confirmation fail, whether the endpoint adopts its own
// attempt or the peer's candidate: with the step at its ceiling the delays
// are eight rekey timeouts and four in turn, since a probe that fails eight
// and a half rekey timeouts after the one before it finds the step halved by
// that time. The test holds it to one and a half times that number.
func TestLinkAdoptionDoesNotBringTheProbeDelayBack(t *testing.T) {
	for _, d := range []time.Duration{200 * linkTimeout, 1000 * linkTimeout} {
		baseline := confirmationsFailing(t, false, d)
		if baseline < 5 {
			t.Fatalf("only %d handshakes with every confirmation failing", baseline)
		}
		for _, peerStarts := range []bool{false, true} {
			who := "its own attempt"
			if peerStarts {
				who = "the peer's candidate"
			}
			handshakes, stalled, adopted := adoptionsBeforeTheLiftedProbe(t, peerStarts, d)
			t.Logf("%d rekey timeouts, adopting %s: %d handshakes, %d failed probes and %d adoptions; %d handshakes with every confirmation failing (%.2f times)",
				d/linkTimeout, who, handshakes, stalled, adopted, baseline, float64(handshakes)/float64(baseline))
			// The schedule did what it is meant to: probes failed, each drew
			// a handshake, and each handshake but the last was adopted.
			if stalled < 5 || handshakes < stalled || adopted < stalled-1 {
				t.Fatalf("%d rekey timeouts, adopting %s: %d handshakes, %d failed probes, %d adoptions: the schedule did not run",
					d/linkTimeout, who, handshakes, stalled, adopted)
			}
			if 2*handshakes > 3*baseline {
				t.Errorf("%d rekey timeouts, adopting %s: failing a probe and then letting a handshake succeed drew %d handshakes, more than one and a half times the %d of every confirmation failing",
					d/linkTimeout, who, handshakes, baseline)
			}
		}
	}
}

// A hint does not bring that delay back either. A hint is not authenticated,
// and if one that arrives eight rekey timeouts or more after the hint before
// it halved the probe step, on top of what time takes off, a party that
// forges one every eight rekey timeouts and two resend intervals beside the
// schedule of recoveriesAfterFailedProbes would have a probe to fail more
// often than the delay of failed probes alone allows: with a hint's half and
// a quarter off for each probe that passes, that schedule draws 54
// handshakes in two hundred rekey timeouts and 258 in a thousand, up to
// twice the 31 and 131 of a party that makes every confirmation fail. With
// the step coming down by time only it draws 34 and 148, no more than the
// same schedule without the hints. The test holds it to one and a half
// times the number of every confirmation failing.
func TestLinkForgedHintsDoNotBringTheProbeDelayBack(t *testing.T) {
	const every = 8*linkTimeout + 2*linkResend
	for _, d := range []time.Duration{200 * linkTimeout, 1000 * linkTimeout} {
		baseline := confirmationsFailing(t, false, d)
		if baseline < 5 {
			t.Fatalf("only %d handshakes with every confirmation failing", baseline)
		}
		handshakes, stalled, recovered := recoveriesAfterFailedProbes(t, every, d)
		t.Logf("%d rekey timeouts, a hint every %v: %d handshakes, %d failed probes and %d seeks ended by a probe; %d handshakes with every confirmation failing (%.2f times)",
			d/linkTimeout, every, handshakes, stalled, recovered, baseline, float64(handshakes)/float64(baseline))
		if recovered < 5 || stalled < recovered || handshakes < stalled {
			t.Fatalf("%d rekey timeouts: %d handshakes, %d failed probes, %d seeks ended by a probe: the schedule did not run",
				d/linkTimeout, handshakes, stalled, recovered)
		}
		if 2*handshakes > 3*baseline {
			t.Errorf("%d rekey timeouts: with a hint every %v the schedule drew %d handshakes, more than one and a half times the %d of every confirmation failing",
				d/linkTimeout, every, handshakes, baseline)
		}
	}
}

// passesBetweenFailedProbes runs a settled pair against a party on the path
// that holds no key and lets every handshake of the first end through. It
// sends the first end a frame with an unknown tag as soon as the limit on
// probes allows, which starts a probe. While a failure of that probe would
// hold the next one back for more than threshold, it lets the probe pass.
// Otherwise it drops every record until the probe has failed: the first end
// asks for a handshake at once, the party lets it succeed, and the first end
// adopts another channel.
//
// With giveUpEvery set, the party also makes the second end give a channel
// up that often. On such a channel it carries the echo of the first end's
// attempt, on which the second end adopts, and drops everything the first
// end seals after it: the second end's confirmation fails, its abandoned
// record tells the first end, and the first end asks again after a delay
// drawn from its confirmation step.
//
// It returns the handshakes the first end started in d, the probes of that
// end that failed, the channels it adopted and the channels it gave up.
func passesBetweenFailedProbes(t *testing.T, threshold, giveUpEvery, d time.Duration) (handshakes, stalled, adopted, givenUp int) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	// failing says a probe the party means to fail is running.
	failing := false
	// sealed counts the frames the first end sent under each tag, and doomed
	// says the party makes the second end give that channel up.
	type channel struct {
		sealed int
		doomed bool
	}
	channels := map[ChannelTag]*channel{}
	var doomedAt time.Time
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.kind == pathHint:
			return true, 0
		case f.kind == pathHandshake:
			return f.from != a, 0
		case failing:
			return true, 0
		case f.from != a:
			return false, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		c := channels[tag]
		if c == nil {
			c = &channel{}
			channels[tag] = c
			// The first frame the first end sends under a tag that is not
			// its current channel's is the echo of its attempt.
			if giveUpEvery > 0 && tag != a.l.Status().Tag && (doomedAt.IsZero() || n.now.Sub(doomedAt) >= giveUpEvery) {
				c.doomed, doomedAt = true, n.now
			}
		}
		c.sealed++
		return c.doomed && c.sealed > 1, 0
	}
	junk := make([]byte, 40)
	junk[0] = 0xee
	adoptions := func() int { return a.count(LinkUp) + a.count(LinkReplaced) }
	base, failed, up, down := a.handshakes, a.count(LinkStalled), adoptions(), a.count(LinkDown)
	for end := n.now.Add(d); n.now.Before(end); n.run(100 * time.Millisecond) {
		s := a.l.Status()
		switch {
		case failing:
			failing = s.Probing
		case s.Seeking || b.l.Status().Seeking:
		case n.common() && !s.Confirming && !s.Attempt && !b.l.Status().Confirming && !s.Probing:
			if n.now.Before(s.ProbeAfter) {
				break
			}
			// A probe that starts now and is not answered fails half a rekey
			// timeout from now, and holds the next one back for the probe
			// step as it is then.
			delay := a.l.probeStepAt(n.now.Add(linkTimeout / 2))
			n.receiveOn(a, junk)
			failing = a.l.Status().Probing && delay <= threshold
		}
	}
	return a.handshakes - base, a.count(LinkStalled) - failed, adoptions() - up, a.count(LinkDown) - down
}

// A probe that passes does not bring the probe step down, so the probes a
// party on the path lets pass do not pay for the ones it makes fail. A frame
// with an unknown tag starts a probe, and the party chooses which probes
// pass. If each pass took a quarter off the step, three of them would undo
// one failure: a party that lets probes pass while the step is above half a
// rekey timeout, and makes one fail and lets the handshake after it succeed
// whenever the step is at or below that, would hold the step there and draw
// 61 handshakes in two hundred rekey timeouts and 296 in a thousand, each
// adopted and each spending a one-time prekey, about twice the 31 and 131 of
// a party that makes every confirmation fail. With the step coming down by
// time only, by half for every eight rekey timeouts since the last probe
// failed, that schedule gets one failed probe per eight rekey timeouts and
// draws 27 and 127. The test holds it to one and a half times the number of
// every confirmation failing, at that threshold and at others, up to the
// ceiling of the step, where the party lets no probe pass and draws 36 and
// 159.
func TestLinkPassedProbesDoNotBringTheProbeDelayBack(t *testing.T) {
	for _, d := range []time.Duration{200 * linkTimeout, 1000 * linkTimeout} {
		baseline := confirmationsFailing(t, false, d)
		if baseline < 5 {
			t.Fatalf("only %d handshakes with every confirmation failing", baseline)
		}
		for _, threshold := range []time.Duration{linkTimeout / 4, linkTimeout / 2, linkTimeout, 2 * linkTimeout, linkBackoffCap * linkTimeout} {
			handshakes, stalled, adopted, _ := passesBetweenFailedProbes(t, threshold, 0, d)
			t.Logf("%d rekey timeouts, probes failed while the step is at most %v: %d handshakes, %d failed probes and %d adoptions; %d handshakes with every confirmation failing (%.2f times)",
				d/linkTimeout, threshold, handshakes, stalled, adopted, baseline, float64(handshakes)/float64(baseline))
			// The schedule did what it is meant to: probes failed, each drew
			// a handshake, and each handshake but the last was adopted.
			if stalled < 5 || handshakes < stalled || adopted < stalled-1 {
				t.Fatalf("%d rekey timeouts, probes failed while the step is at most %v: %d handshakes, %d failed probes, %d adoptions: the schedule did not run",
					d/linkTimeout, threshold, handshakes, stalled, adopted)
			}
			if 2*handshakes > 3*baseline {
				t.Errorf("%d rekey timeouts: failing a probe whenever the step is at most %v and letting the others pass drew %d handshakes, more than one and a half times the %d of every confirmation failing",
					d/linkTimeout, threshold, handshakes, baseline)
			}
		}
	}
}

// The probe step and the confirmation step are two charges, and a party on
// the path that works both draws from each what that step allows, and no
// more. Each step doubles with a failure and is halved by eight rekey
// timeouts without one, so a failure every eight rekey timeouts leaves a
// step where it was: the party can have one probe fail and one channel given
// up per eight rekey timeouts for as long as it likes, each at a short
// delay, and gets two handshakes per eight rekey timeouts, which is 50 in
// two hundred rekey timeouts and 250 in a thousand. The schedule of
// passesBetweenFailedProbes with a channel given up every eight rekey
// timeouts draws 52 and 250. The test holds it to that count and five more,
// which covers the failures that take the probe step from its start up to
// the threshold.
//
// If each probe that passes took a quarter off the probe step, the same
// schedule would draw 81 and 391, since the probes it lets pass would bring
// back a failed probe every three or four rekey timeouts.
func TestLinkFailedProbesAndGivenUpChannelsDrawFromTwoSteps(t *testing.T) {
	const every = linkBackoffCap * linkTimeout
	for _, d := range []time.Duration{200 * linkTimeout, 1000 * linkTimeout} {
		baseline := confirmationsFailing(t, false, d)
		handshakes, stalled, adopted, givenUp := passesBetweenFailedProbes(t, linkTimeout/2, every, d)
		t.Logf("%d rekey timeouts: %d handshakes, %d failed probes, %d adoptions and %d channels given up; %d handshakes with every confirmation failing (%.2f times)",
			d/linkTimeout, handshakes, stalled, adopted, givenUp, baseline, float64(handshakes)/float64(baseline))
		// The schedule did what it is meant to: probes failed and channels
		// were given up at about one each per eight rekey timeouts, and each
		// drew a handshake.
		if want := int(d/every) - 2; stalled < want || givenUp < want || handshakes < stalled+givenUp {
			t.Fatalf("%d rekey timeouts: %d handshakes, %d failed probes, %d channels given up: the schedule did not run",
				d/linkTimeout, handshakes, stalled, givenUp)
		}
		if allowed := 2*int(d/every) + 5; handshakes > allowed {
			t.Errorf("%d rekey timeouts: one failed probe and one channel given up per %v drew %d handshakes, more than the %d that two steps allow",
				d/linkTimeout, every, handshakes, allowed)
		}
	}
}

// A request for a probe that the limit held back is forgotten when a probe
// starts, whatever started it: that probe is the one the request asked for.
// A hint is remembered under the limit, and at the instant the limit ends a
// frame with an unknown tag starts the probe, before the timers run. That
// probe fails. When the limit next ends nothing asks for a probe, and none
// starts.
func TestLinkRememberedRequestIsAnsweredByAProbeAnotherTriggerStarted(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	n.fate = loseEverything
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout / 2)
	if a.count(LinkStalled) != 1 {
		t.Fatalf("half a rekey timeout after the probe started: %s; events %v", statusString(a.l.Status()), a.events)
	}
	// The limit of one probe per rekey timeout holds the hint's probe back.
	limit := a.l.Status().ProbeAfter
	if !n.now.Before(limit) {
		t.Fatalf("after the failed probe the limit on probes ended %v ago", n.now.Sub(limit))
	}
	n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
	if a.l.Status().Probing {
		t.Fatalf("a hint under the limit started a probe: %s", statusString(a.l.Status()))
	}
	if wake := a.l.Wake(); wake.IsZero() || wake.After(limit) {
		t.Fatalf("the hint is not remembered: the Link is next due %v after the limit ends", wake.Sub(limit))
	}
	// At the instant the limit ends, before any Tick, a frame with an
	// unknown tag starts the probe.
	n.run(limit.Sub(n.now) - time.Nanosecond)
	n.now = limit
	junk := make([]byte, 40)
	junk[0] = 0xee
	if n.receiveOn(a, junk); !a.l.Status().Probing || !a.l.probeStart.Equal(limit) {
		t.Fatalf("a frame with an unknown tag when the limit ended started no probe: %s", statusString(a.l.Status()))
	}
	n.run(linkTimeout / 2)
	if s := a.l.Status(); s.Probing || a.count(LinkStalled) != 2 {
		t.Fatalf("half a rekey timeout after the second probe started: %s; events %v", statusString(s), a.events)
	}
	// Nothing has asked for a probe since. Two rekey timeouts past the end
	// of the limit none has started.
	next := a.l.Status().ProbeAfter
	n.run(next.Sub(n.now) + 2*linkTimeout)
	if s := a.l.Status(); s.Probing || !a.l.probeStart.Equal(limit) || a.count(LinkStalled) != 2 {
		t.Fatalf("a probe started %v after the limit ended with nothing asking for it: %s; %d probes failed, want 2",
			a.l.probeStart.Sub(next), statusString(s), a.count(LinkStalled))
	}
}
