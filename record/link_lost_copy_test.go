// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// The tests in this file hold what SPEC.md section 17 and the package
// documentation say of a copy of a genuine record that the path lost: for
// how long an endpoint takes it as that record, what each endpoint reports
// when it does, and how long the pair is without a common channel
// afterwards.

// lostCopy is a settled pair whose one end, the initiator here, asked for
// another channel on a path that loses the copies of its handshake for a
// time and every record it seals on the attempt. The other end, the
// responder here, makes its candidate when the first copy arrives, and the
// echo that would have had it adopt never arrives.
type lostCopy struct {
	n        *linkSim
	ini, res *simEnd
	// old is the channel both ends hold and tag the attempt's. echo is the
	// first record the initiator sealed on the attempt, as it was sent.
	old, tag ChannelTag
	echo     []byte
	// started is when the attempt began. handshake holds its bytes, copies
	// counts how often the initiator sent them and lastCopy is when it last
	// did.
	started   time.Time
	handshake []byte
	copies    int
	lastCopy  time.Time
}

// newLostCopy makes the pair, has the end that is to start the attempt ask
// for another channel, and runs until that attempt has begun. The path
// loses the copies of the handshake that are sent less than accepted after
// the attempt began, so the responder's candidate is made that long into
// the attempt. responderStarts says whether the responder's application can
// start a handshake. A step above zero is the request step that the
// request of the attempt finds: the delay it draws is what the request
// after the attempt waits.
func newLostCopy(t *testing.T, initiatorIsFirst, responderStarts bool, accepted, step time.Duration) *lostCopy {
	t.Helper()
	c := &lostCopy{n: upLinkSim(t)}
	n := c.n
	c.ini, c.res = n.a, n.b
	if !initiatorIsFirst {
		c.ini, c.res = n.b, n.a
	}
	c.res.canInitiate = responderStarts
	n.exchange("before")
	c.old = c.ini.l.Status().Tag
	c.started = n.now
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.from == c.ini && f.kind == pathHandshake:
			if c.handshake == nil {
				c.handshake = bytes.Clone(f.data)
			}
			if !bytes.Equal(f.data, c.handshake) {
				return false, 0
			}
			c.copies, c.lastCopy = c.copies+1, n.now
			return n.now.Before(c.started.Add(accepted)), 0
		case f.from == c.ini && f.kind == pathRecord:
			tag := ChannelTag(f.data[:ChannelTagSize])
			if c.tag == (ChannelTag{}) && tag != c.old {
				c.tag = tag
			}
			if tag == c.tag && tag != c.old {
				if c.echo == nil {
					c.echo = bytes.Clone(f.data)
				}
				return true, 0
			}
		}
		return false, 0
	}
	n.rebuild(c.ini)
	if step > 0 {
		c.ini.l.mu.Lock()
		c.ini.l.step = step
		c.ini.l.mu.Unlock()
	}
	n.run(10 * time.Millisecond)
	if s := c.ini.l.Status(); !s.Attempt || c.handshake == nil {
		t.Fatalf("the attempt has not begun: %s", n.describe())
	}
	return c
}

// drawn returns the delay that the request of the attempt drew: the request
// after the attempt comes no earlier than that after the attempt's end.
func (c *lostCopy) drawn() time.Duration {
	c.ini.l.mu.Lock()
	defer c.ini.l.mu.Unlock()
	return c.ini.l.curDelay
}

// copyAt runs until at has passed since the attempt began and passes the
// copy of the lost echo to the responder. It returns the output and whether
// the responder adopted the attempt's channel.
func (c *lostCopy) copyAt(t *testing.T, at time.Duration) (out LinkOutput, adopted bool) {
	t.Helper()
	n := c.n
	if d := c.started.Add(at).Sub(n.now); d > 0 {
		n.run(d)
	}
	if c.echo == nil {
		t.Fatalf("the initiator sealed no echo on its attempt: %s", n.describe())
	}
	out = n.receive(c.res, c.echo)
	s := c.res.l.Status()
	return out, s.Up && s.Tag == c.tag
}

// hintsBeside notes when each hint of the responder's reaches the
// initiator from here on. The function it returns gives the first that
// reaches it once the initiator's seek, which began when the attempt did,
// has lasted eight rekey timeouts, as a time after the attempt began: such
// a hint brings the initiator's next request forward (Link.ReceiveHint).
func (c *lostCopy) hintsBeside() func() (time.Duration, bool) {
	var arrivals []time.Time
	c.n.sent = func(f *simFrame) {
		if f.from == c.res && f.kind == pathHint {
			arrivals = append(arrivals, f.at)
		}
	}
	return func() (time.Duration, bool) {
		for _, at := range arrivals {
			if since := at.Sub(c.started); since >= linkBackoffCap*linkTimeout {
				return since, true
			}
		}
		return 0, false
	}
}

// settlesAfter runs until the pair is on one channel and at rest, at most
// limit, and returns how long that took, or false.
func settlesAfter(n *linkSim, limit time.Duration) (time.Duration, bool) {
	start := n.now
	for n.now.Sub(start) <= limit {
		if n.settled() {
			return n.now.Sub(start), true
		}
		n.run(100 * time.Millisecond)
	}
	return 0, false
}

// The responder takes a copy of the lost echo for as long as it holds the
// candidate, which is one rekey timeout from the copy of the handshake it
// accepted: with that copy arriving h after the attempt began, the copy of
// the echo is adopted a nanosecond less than h after the attempt ended and
// dropped, with ErrNoChannel and no event, exactly h after it. The last
// copy of a handshake is sent one resend interval before the attempt ends,
// so the longest such time is one rekey timeout less one resend interval.
func TestLinkTakesACopyOfALostEchoUntilARekeyTimeoutAfterTheHandshakeCopyItAccepted(t *testing.T) {
	last := linkTimeout - linkResend
	for _, h := range []time.Duration{linkResend, 10 * linkResend, 20 * linkResend, last} {
		for _, late := range []bool{false, true} {
			// The request step at its ceiling: the initiator's next request
			// is further off than any candidate lives.
			c := newLostCopy(t, true, false, h, linkBackoffCap*linkTimeout)
			c.n.run(c.started.Add(linkTimeout).Sub(c.n.now))
			if s := c.ini.l.Status(); s.Attempt || !s.Seeking || !s.Up || s.Tag != c.old {
				t.Fatalf("one rekey timeout after the attempt began: %s; want the attempt over and the initiator seeking on the channel it had", statusString(s))
			}
			// The handshake is sent again every resend interval until its
			// answer opens, which is when the first copy arrives here.
			if c.copies != int(h/linkResend)+1 || !c.lastCopy.Equal(c.started.Add(h)) {
				t.Fatalf("the initiator sent its handshake %d times, the last %v after the attempt began; want %d times, the last at %v", c.copies, c.lastCopy.Sub(c.started), int(h/linkResend)+1, h)
			}
			at := linkTimeout + h - time.Nanosecond
			if late {
				at = linkTimeout + h
			}
			marks := len(c.res.events)
			out, adopted := c.copyAt(t, at)
			events := c.res.events[marks:]
			switch {
			case !late && (!adopted || !out.Opened || !slices.Equal(events, []LinkEvent{LinkReplaced})):
				t.Fatalf("the handshake accepted %v into the attempt, the copy of the echo %v after the attempt ended: adopted=%v opened=%v dropped=%v events=%v; want the candidate adopted and LinkReplaced",
					h, at-linkTimeout, adopted, out.Opened, out.Dropped, events)
			case late && (adopted || out.Opened || !errors.Is(out.Dropped, ErrNoChannel) || len(events) != 0 || c.res.l.Status().Tag != c.old):
				t.Fatalf("the handshake accepted %v into the attempt, the copy of the echo %v after the attempt ended: adopted=%v opened=%v dropped=%v events=%v; want it dropped with ErrNoChannel and the channel kept",
					h, at-linkTimeout, adopted, out.Opened, out.Dropped, events)
			}
		}
	}
	// No copy of the handshake is sent later than that: with every copy
	// lost, the last went out one resend interval before the attempt ended,
	// and the responder made no candidate.
	c := newLostCopy(t, true, false, linkTimeout, linkBackoffCap*linkTimeout)
	c.n.run(c.started.Add(2 * linkTimeout).Sub(c.n.now))
	if c.copies != int(linkTimeout/linkResend) || !c.lastCopy.Equal(c.started.Add(last)) || c.res.l.Status().Candidates != 0 || c.echo != nil {
		t.Fatalf("with every copy lost the initiator sent its handshake %d times, the last %v after the attempt began, and the responder holds %d candidates; want %d times, the last at %v, and none",
			c.copies, c.lastCopy.Sub(c.started), c.res.l.Status().Candidates, int(linkTimeout/linkResend), last)
	}
}

// The time in which the copy is taken also ends when the responder adopts
// the initiator's next attempt, which destroys the candidate. That attempt
// follows the request after the first one, the delay last drawn after the
// first attempt's end: one to one and a half times the request step as the
// request found it. With the step at its start that is one to one and a
// half resend intervals for the end with the lower key and two to three for
// the other; with a step of half a rekey timeout it is that or more; and
// with a step of one rekey timeout or more it is longer than any candidate
// lives, so the candidate's own time decides.
func TestLinkTakesACopyOfALostEchoUntilTheNextAttemptIsAdopted(t *testing.T) {
	const h = linkTimeout - linkResend
	for _, first := range []bool{true, false} {
		for _, step := range []time.Duration{0, linkTimeout / 2, linkTimeout, linkBackoffCap * linkTimeout} {
			probe := newLostCopy(t, first, true, h, step)
			drawn := probe.drawn()
			found := step
			if step == 0 {
				found = probe.ini.l.baseStep()
			}
			if drawn < found || drawn > found+found/2 {
				t.Fatalf("with the request step at %v the request of the attempt drew %v; want %v to %v", found, drawn, found, found+found/2)
			}
			window := min(h, drawn)
			label := fmt.Sprintf("the initiator has the lower key: %v, request step %v, delay drawn %v", probe.ini.l.lower, found, drawn)
			if _, adopted := probe.copyAt(t, linkTimeout+window-time.Millisecond); !adopted {
				t.Fatalf("%s: a copy of the echo %v after the attempt ended was not adopted: %s", label, window-time.Millisecond, probe.n.describe())
			}
			if drawn >= h {
				continue
			}
			after := newLostCopy(t, first, true, h, step)
			if again := after.drawn(); again != drawn {
				t.Fatalf("%s: the same pair drew %v the second time", label, again)
			}
			out, adopted := after.copyAt(t, linkTimeout+drawn+time.Millisecond)
			if s := after.res.l.Status(); adopted || !errors.Is(out.Dropped, ErrNoChannel) || !after.n.common() || s.Tag == after.old || s.Tag == after.tag {
				t.Fatalf("%s: a copy of the echo %v after the attempt ended, when the next attempt has been adopted: adopted=%v dropped=%v; want it dropped with ErrNoChannel and the pair on the channel of the next attempt: %s",
					label, drawn+time.Millisecond, adopted, out.Dropped, after.n.describe())
			}
		}
	}
}

// What each end reports. The responder reports LinkReplaced in the call
// that takes the copy and LinkDown exactly half a rekey timeout later, when
// the confirmation that nobody answers fails. The initiator reports nothing
// at the copy: Seal goes on succeeding on the channel it had, and the
// responder drops those records with ErrNoChannel. The records the
// responder seals on the channel it adopted reach the initiator under a tag
// it holds nothing for, which starts a probe of the channel it had, and
// that probe fails half a rekey timeout after the copy: LinkStalled. Where
// the responder cannot start a handshake its hints start further probes,
// each of which is reported as LinkStalled when it fails; where the hints
// are lost there are none.
func TestLinkCopyOfALostEchoIsReportedAsReplacedThenDownAtTheResponderAndAsStalledAtTheInitiator(t *testing.T) {
	for _, hints := range []bool{true, false} {
		c := newLostCopy(t, true, false, linkTimeout-linkResend, linkBackoffCap*linkTimeout)
		n, ini, res := c.n, c.ini, c.res
		fate := n.fate
		n.fate = func(f *simFrame) (bool, time.Duration) {
			if f.from == res && f.kind == pathHint && !hints {
				return true, 0
			}
			return fate(f)
		}
		n.run(c.started.Add(linkTimeout + 5*linkResend).Sub(n.now))
		marksI, marksR := len(ini.events), len(res.events)
		if _, adopted := c.copyAt(t, linkTimeout+5*linkResend); !adopted {
			t.Fatalf("the copy was not adopted: %s", n.describe())
		}
		copied := n.now
		if got := res.events[marksR:]; !slices.Equal(got, []LinkEvent{LinkReplaced}) {
			t.Fatalf("the responder's events in the call that took the copy: %v, want LinkReplaced", got)
		}
		frame, err := ini.l.Seal([]byte("on the channel both held"))
		if err != nil {
			t.Fatalf("the initiator's Seal after the copy: %v; it still holds the channel it had", err)
		}
		if got := n.receive(res, frame); got.Delivered || !errors.Is(got.Dropped, ErrNoChannel) {
			t.Fatalf("a record of the channel both held, at the responder after the copy: delivered=%v dropped=%v, want ErrNoChannel", got.Delivered, got.Dropped)
		}
		n.run(copied.Add(linkTimeout/2 - time.Nanosecond).Sub(n.now))
		if len(ini.events) != marksI || len(res.events) != marksR+1 {
			t.Fatalf("a nanosecond less than half a rekey timeout after the copy: the initiator's events %v, the responder's %v; want none and LinkReplaced alone", ini.events[marksI:], res.events[marksR:])
		}
		if s := ini.l.Status(); !s.Up || s.Tag != c.old || !s.Probing {
			t.Fatalf("the initiator before the half rekey timeout: %s; want it probing the channel it had", statusString(s))
		}
		n.run(time.Nanosecond)
		if got := res.events[marksR:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkDown}) {
			t.Fatalf("the responder's events half a rekey timeout after the copy: %v, want LinkReplaced and LinkDown", got)
		}
		if got := ini.events[marksI:]; !slices.Equal(got, []LinkEvent{LinkStalled}) {
			t.Fatalf("the initiator's events half a rekey timeout after the copy: %v, want LinkStalled", got)
		}
		// The hints of a responder that cannot start a handshake: the probe
		// of the first one waits for the limit of one probe per rekey
		// timeout and fails half a rekey timeout after it started.
		n.run(copied.Add(linkTimeout + linkTimeout/2).Sub(n.now))
		stalled := 0
		for _, event := range ini.events[marksI:] {
			if event == LinkStalled {
				stalled++
			}
		}
		if want := map[bool]int{true: 2, false: 1}[hints]; stalled != want || len(ini.events[marksI:]) != stalled {
			t.Fatalf("the responder's hints arrive: %v; one and a half rekey timeouts after the copy the initiator's events are %v; want LinkStalled %d times and nothing else", hints, ini.events[marksI:], want)
		}
		if s := ini.l.Status(); !s.Up || s.Tag != c.old || ini.l.Status().Attempt {
			t.Fatalf("the initiator one and a half rekey timeouts after the copy: %s; want it on the channel it had", statusString(s))
		}
	}
}

// How long the pair is without a common channel after the copy. Where the
// responder can start a handshake, its own gives the pair one channel
// again: its confirmation fails half a rekey timeout after the copy and the
// request that follows waits a delay drawn from the confirmation step, one
// to one and a half resend intervals, whatever the initiator's request step
// holds. Where it cannot, the pair waits for the initiator's next request,
// which comes the delay last drawn after the attempt's end: with the
// request step at its ceiling as far as thirteen rekey timeouts after the
// attempt began. The initiator has been seeking beside the channel it had
// since it asked for another, when the attempt began, so a hint of the
// responder's that reaches it once that seek is eight rekey timeouts old
// brings the request forward, where that comes first.
func TestLinkPairIsOnOneChannelAgainAfterACopyOfALostEchoAtTheNextHandshakeOfEitherEnd(t *testing.T) {
	const h = linkTimeout - linkResend
	const slack = 100 * time.Millisecond // the step settlesAfter looks at
	ceiling := linkBackoffCap * linkTimeout
	// The runs in which a hint brought the initiator's request forward.
	hintedSooner := 0
	defer func() {
		if !t.Failed() && hintedSooner == 0 {
			t.Errorf("in no run did a hint of the responder's bring the initiator's request forward")
		}
	}()
	for _, first := range []bool{true, false} {
		for _, step := range []time.Duration{4 * linkTimeout, ceiling} {
			c := newLostCopy(t, first, true, h, step)
			if _, adopted := c.copyAt(t, linkTimeout+h-linkResend/2); !adopted {
				t.Fatalf("the copy was not adopted: %s", c.n.describe())
			}
			ini, res := c.ini.handshakes, c.res.handshakes
			took, ok := settlesAfter(c.n, linkTimeout)
			if lo, hi := linkTimeout/2+linkResend, linkTimeout/2+linkResend+linkResend/2+slack; !ok || took < lo || took > hi {
				t.Fatalf("the responder can start a handshake, the initiator's request step is %v: the pair was on one channel again %v after the copy (settled: %v); want %v to %v", step, took, ok, lo, hi)
			}
			if c.ini.handshakes != ini || c.res.handshakes != res+1 {
				t.Fatalf("after the copy the initiator started %d handshakes and the responder %d; want the responder's one", c.ini.handshakes-ini, c.res.handshakes-res)
			}
			c.n.exchange("after the copy")

			c = newLostCopy(t, first, false, h, step)
			drawn := c.drawn()
			hinted := c.hintsBeside()
			if _, adopted := c.copyAt(t, linkTimeout+h-linkResend/2); !adopted {
				t.Fatalf("the copy was not adopted: %s", c.n.describe())
			}
			ini, res = c.ini.handshakes, c.res.handshakes
			if _, ok = settlesAfter(c.n, 14*linkTimeout); !ok {
				t.Fatalf("the responder cannot start a handshake: the pair was not on one channel again fourteen rekey timeouts after the copy: %s", c.n.describe())
			}
			since := c.n.now.Sub(c.started)
			want, how := linkTimeout+drawn, "the attempt and the delay its request drew"
			if at, ok := hinted(); ok && at < want {
				want, how = at, "the first hint of the responder's to reach the initiator once its seek was eight rekey timeouts old"
			}
			if since < want || since > want+slack || since > 13*linkTimeout+slack {
				t.Fatalf("the responder cannot start a handshake, the initiator's request drew %v: the pair was on one channel again %v after the attempt began; want %v, %s, and no more than thirteen rekey timeouts", drawn, since, want, how)
			}
			if want < linkTimeout+drawn {
				hintedSooner++
			}
			if c.ini.handshakes != ini+1 || c.res.handshakes != res {
				t.Fatalf("after the copy the initiator started %d handshakes and the responder %d; want the initiator's one", c.ini.handshakes-ini, c.res.handshakes-res)
			}
			c.n.exchange("after the copy")
		}
	}
}

// lostCopyRun is what a pair went through in one span of repeatedCopies.
type lostCopyRun struct {
	// The handshakes each end started in the span, the copies the responder
	// adopted, how often it reported that it had no channel, and for how
	// much of the span the two ends were on a common channel, looked at
	// every half second.
	initiator, responder int
	adopted, down        int
	common               time.Duration
}

// repeatedCopies runs a settled pair for span against a party on the path
// that works every attempt of the first end, whose application asked for
// another channel. It drops the copies of each handshake that are sent in
// the first twenty resend intervals of its attempt, every record the first
// end seals on the attempt, and every handshake of the second end. With
// copies it also passes the second end a copy of the first lost echo of
// each attempt, one resend interval after that attempt ended.
func repeatedCopies(t *testing.T, copies bool, span time.Duration) lostCopyRun {
	t.Helper()
	n := upLinkSim(t)
	ini, res := n.a, n.b
	n.exchange("before")
	started := n.now
	var current, echo []byte
	var began time.Time
	var tag ChannelTag
	passed := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.from == ini && f.kind == pathHandshake:
			if !bytes.Equal(f.data, current) {
				current, began, echo, passed, tag = bytes.Clone(f.data), n.now, nil, false, ChannelTag{}
			}
			return n.now.Before(began.Add(20 * linkResend)), 0
		case f.from == res && f.kind == pathHandshake:
			return true, 0
		case f.from == ini && f.kind == pathRecord:
			if of, pending := ini.attemptTag(); pending && ChannelTag(f.data[:ChannelTagSize]) == of {
				tag = of
				if echo == nil {
					echo = bytes.Clone(f.data)
				}
				return true, 0
			}
		}
		return false, 0
	}
	n.rebuild(ini)
	var run lostCopyRun
	baseI, baseR, downs := ini.handshakes, res.handshakes, res.count(LinkDown)
	for n.now.Before(started.Add(span)) {
		n.run(500 * time.Millisecond)
		if n.common() {
			run.common += 500 * time.Millisecond
		}
		if copies && echo != nil && !passed && !n.now.Before(began.Add(linkTimeout+linkResend)) {
			passed = true
			n.receive(res, echo)
			if s := res.l.Status(); s.Up && s.Tag == tag {
				run.adopted++
			}
		}
	}
	run.initiator, run.responder, run.down = ini.handshakes-baseI, res.handshakes-baseR, res.count(LinkDown)-downs
	return run
}

// A party on the path that drops the first copies of every handshake of one
// end, every echo of its attempts and every handshake of the other end
// leaves the pair on the channel it had, for good: nothing is adopted, and
// records flow both ways throughout. The same party, passing a copy of each
// lost echo one resend interval after its attempt ended, keeps the pair off
// a common channel for all but a hundredth of the time: the second end
// adopts each copy, gives the channel up half a rekey timeout later and
// starts a handshake of its own, which is dropped. Each end then starts
// handshakes at the pace of an end whose every handshake is lost, between
// 90 and 100 in a thousand rekey timeouts, which the delays of the request
// step bound; the copies add none at the first end.
func TestLinkPartyThatCopiesEveryLostEchoKeepsThePairOffACommonChannel(t *testing.T) {
	const span = 1000 * linkTimeout
	without := repeatedCopies(t, false, span)
	if without.common != span || without.adopted != 0 || without.down != 0 || without.responder != 0 {
		t.Fatalf("without the copies: on a common channel for %v of %v, %d copies adopted, the second end without a channel %d times and starting %d handshakes; want the pair on its channel throughout",
			without.common, span, without.adopted, without.down, without.responder)
	}
	with := repeatedCopies(t, true, span)
	if with.common > span/100 {
		t.Errorf("with the copies the pair was on a common channel for %v of %v; want no more than a hundredth", with.common, span)
	}
	// The attempt that is in flight when the span ends has no copy yet, and
	// the channel adopted last may not have been given up yet.
	if d := with.initiator - with.adopted; d < 0 || d > 1 {
		t.Errorf("with the copies the first end started %d handshakes and the second adopted %d copies; want one copy adopted for each handshake", with.initiator, with.adopted)
	}
	if d := with.adopted - with.down; d < 0 || d > 1 {
		t.Errorf("with the copies the second end adopted %d copies and reported %d times that it had no channel; want each channel it adopted given up", with.adopted, with.down)
	}
	for who, got := range map[string]int{"the first end without the copies": without.initiator, "the first end with the copies": with.initiator, "the second end with the copies": with.responder} {
		if got < 90 || got > 100 {
			t.Errorf("%s started %d handshakes in a thousand rekey timeouts; want 90 to 100, the pace of an end whose every handshake is lost", who, got)
		}
	}
	t.Logf("in %v: without the copies %d handshakes and %v on a common channel; with them %d and %d handshakes, %d copies adopted, %v on a common channel",
		span, without.initiator, without.common, with.initiator, with.responder, with.adopted, with.common)
}

// lostAtInitiator is the mirror of lostCopy: the responder adopted the
// attempt's channel on the initiator's echo, every record it sealed on that
// channel was lost, and it gave the channel up half a rekey timeout later,
// while the initiator's attempt still lives. The responder's application
// cannot start a handshake.
type lostAtInitiator struct {
	n        *linkSim
	ini, res *simEnd
	old      ChannelTag
	started  time.Time
	// The records the responder sealed on the channel and the path lost:
	// the ready that answered the initiator's echo, the first echo of its
	// own confirmation, a record of application data, and the abandoned
	// record it sealed when it gave the channel up.
	ready, echo, data, abandoned []byte
	// since is when the path stopped losing the responder's records, which
	// is when a test passes the initiator its copy, and hintAt when the
	// responder first sent a hint after that.
	since, hintAt time.Time
}

// copied marks the moment a test passes the initiator a copy: from here the
// path loses none of the responder's records.
func (m *lostAtInitiator) copied() { m.since = m.n.now }

// newLostAtInitiator makes that state and runs until twenty resend
// intervals after the attempt began. hints says whether the responder's
// hints arrive.
func newLostAtInitiator(t *testing.T, initiatorIsFirst, hints bool) *lostAtInitiator {
	t.Helper()
	m := &lostAtInitiator{n: upLinkSim(t)}
	n := m.n
	m.ini, m.res = n.a, n.b
	if !initiatorIsFirst {
		m.ini, m.res = n.b, n.a
	}
	m.res.canInitiate = false
	n.exchange("before")
	m.old = m.ini.l.Status().Tag
	m.started = n.now
	var lost [][]byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case m.since.IsZero() && f.from == m.res && f.kind == pathRecord && !f.isAnswer() && ChannelTag(f.data[:ChannelTagSize]) != m.old:
			lost = append(lost, bytes.Clone(f.data))
			return true, 0
		case f.from == m.res && f.kind == pathHint:
			if m.hintAt.IsZero() && !m.since.IsZero() && !n.now.Before(m.since) {
				m.hintAt = n.now
			}
			return !hints, 0
		}
		return false, 0
	}
	n.rebuild(m.ini)
	n.run(5 * linkResend)
	if s := m.res.l.Status(); !s.Up || s.Tag == m.old || !s.Confirming {
		t.Fatalf("five resend intervals into the attempt the responder has not adopted its channel: %s", n.describe())
	}
	data, err := m.res.l.Seal([]byte("data on the channel the responder adopted"))
	if err != nil {
		t.Fatal(err)
	}
	n.run(15 * linkResend)
	si, sr := m.ini.l.Status(), m.res.l.Status()
	if !si.Attempt || !si.Answered || !si.Up || si.Tag != m.old || sr.Up || len(lost) < 3 {
		t.Fatalf("twenty resend intervals into the attempt: %s; %d records of the responder lost; want the attempt alive and answered, and the responder without a channel", n.describe(), len(lost))
	}
	m.ready, m.echo, m.data, m.abandoned = lost[0], lost[1], data, lost[len(lost)-1]
	return m
}

// An initiator whose attempt still lives takes a copy of a record that the
// responder sealed on the attempt's channel and the path lost, although the
// responder has given that channel up. A copy of the ready that answered
// its echo has it adopt with nothing left to confirm, so it stops seeking
// on a channel nobody else holds: where the responder's hints arrive, the
// first one starts a probe, the probe fails half a rekey timeout later and
// the handshake that follows gives the pair one channel; where they are
// lost, the pair has none sixteen rekey timeouts later. A copy of the
// responder's echo, or of its data, has the initiator adopt and confirm:
// the confirmation fails half a rekey timeout later, LinkDown, and the
// request that follows waits one to one and a half resend intervals.
func TestLinkInitiatorTakesACopyOfALostRecordOfAChannelTheResponderGaveUp(t *testing.T) {
	const slack = 100 * time.Millisecond // the step settlesAfter looks at
	for _, first := range []bool{true, false} {
		for _, hints := range []bool{true, false} {
			m := newLostAtInitiator(t, first, hints)
			n, ini := m.n, m.ini
			marks := len(ini.events)
			m.copied()
			out := n.receive(ini, m.ready)
			s := ini.l.Status()
			if !out.Opened || !slices.Equal(ini.events[marks:], []LinkEvent{LinkReplaced}) || !s.Up || s.Tag == m.old || s.Confirming || s.Seeking || s.Attempt {
				t.Fatalf("a copy of the lost ready: opened=%v events=%v, %s; want the attempt adopted, nothing to confirm and no seek", out.Opened, ini.events[marks:], statusString(s))
			}
			took, ok := settlesAfter(n, 16*linkTimeout)
			switch {
			case !hints && ok:
				t.Fatalf("the hints are lost and the pair was on one channel %v after the copy of the ready; nothing tells the initiator that the responder is gone", took)
			case !hints:
				if s := ini.l.Status(); !s.Up || s.Seeking || len(ini.events) != marks+1 {
					t.Fatalf("the hints are lost: sixteen rekey timeouts after the copy the initiator is %s, events %v; want it on the channel it adopted, with nothing reported", statusString(s), ini.events[marks:])
				}
			case !ok:
				t.Fatalf("the hints arrive and the pair is not on one channel sixteen rekey timeouts after the copy of the ready: %s", n.describe())
			default:
				at := n.now.Sub(m.hintAt)
				if m.hintAt.IsZero() || at < linkTimeout/2 || at > linkTimeout/2+slack {
					t.Fatalf("the pair was on one channel %v after the copy of the ready and %v after the responder's first hint; want half a rekey timeout after that hint", took, at)
				}
				if got := ini.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkStalled, LinkReplaced}) {
					t.Fatalf("the initiator's events from the copy of the ready: %v; want the adoption, the failed probe and the next channel", got)
				}
				n.exchange("after the copy")
			}
		}
		for what, pick := range map[string]func(m *lostAtInitiator) []byte{
			"echo": func(m *lostAtInitiator) []byte { return m.echo },
			"data": func(m *lostAtInitiator) []byte { return m.data },
		} {
			m := newLostAtInitiator(t, first, false)
			n, ini := m.n, m.ini
			marks, base := len(ini.events), ini.handshakes
			m.copied()
			out := n.receive(ini, pick(m))
			if s := ini.l.Status(); !out.Opened || !slices.Equal(ini.events[marks:], []LinkEvent{LinkReplaced}) || !s.Up || s.Tag == m.old || !s.Confirming {
				t.Fatalf("a copy of the lost %s: opened=%v events=%v, %s; want the attempt adopted and a confirmation begun", what, out.Opened, ini.events[marks:], statusString(s))
			}
			took, ok := settlesAfter(n, linkTimeout)
			if lo, hi := linkTimeout/2+linkResend, linkTimeout/2+linkResend+linkResend/2+slack; !ok || took < lo || took > hi {
				t.Fatalf("a copy of the lost %s: the pair was on one channel %v after it (settled: %v); want %v to %v", what, took, ok, lo, hi)
			}
			if got := ini.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkDown, LinkUp}) || ini.handshakes != base+1 {
				t.Fatalf("a copy of the lost %s: the initiator's events %v, %d handshakes started; want the adoption, the channel given up, and the channel of one more handshake", what, got, ini.handshakes-base)
			}
			n.exchange("after the copy")
		}
	}
}

// A copy of the abandoned record that the responder sealed when it gave the
// channel up, and that the path lost, adopts nothing: it ends the attempt,
// as the record itself would have, the initiator keeps the channel it had,
// and its next request follows.
func TestLinkInitiatorAdoptsNothingOnACopyOfALostAbandonedRecord(t *testing.T) {
	for _, first := range []bool{true, false} {
		m := newLostAtInitiator(t, first, false)
		n, ini := m.n, m.ini
		marks := len(ini.events)
		m.copied()
		out := n.receive(ini, m.abandoned)
		if s := ini.l.Status(); out.Opened || out.Delivered || len(ini.events) != marks || !s.Up || s.Tag != m.old || s.Attempt || !s.Seeking {
			t.Fatalf("a copy of the lost abandoned record: opened=%v dropped=%v events=%v, %s; want the attempt over, nothing adopted and the channel it had kept", out.Opened, out.Dropped, ini.events[marks:], statusString(s))
		}
		if took, ok := settlesAfter(n, linkTimeout/2); !ok {
			t.Fatalf("the pair was not on one channel half a rekey timeout after the copy of the abandoned record: %s", n.describe())
		} else if got := ini.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced}) {
			t.Fatalf("the initiator's events after the copy of the abandoned record, the pair on one channel %v after it: %v; want the channel of its next handshake", took, got)
		}
		n.exchange("after the copy")
	}
}
