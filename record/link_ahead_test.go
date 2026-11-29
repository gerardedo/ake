// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// The tests in this file hold what a record of the channel in use does
// when it is refused as too far ahead at an end that seeks beside that
// channel, and what a hint does there: each brings the next request for a
// handshake forward, on the one allowance hints and such records share, in
// a seek that has lasted eight rekey timeouts, and the seek that the next
// failed probe begins waits for it.

// besideInput is an input that can bring the next request forward at an
// end that seeks beside its channel: a hint, or a forged record far ahead
// on that channel, which the end refuses as too far ahead.
type besideInput struct {
	name string
	hint bool
}

var besideInputs = []besideInput{
	{name: "a record refused as too far ahead"},
	{name: "a hint", hint: true},
}

// besideArrives passes e the input and lets the timers that are due run.
func (n *linkSim) besideArrives(e *simEnd, in besideInput, rng *rand.Rand) {
	n.t.Helper()
	if !in.hint {
		n.forgedAheadArrives(e, rng)
		return
	}
	n.arrive(&simFrame{at: n.now, from: e.peer, to: e, kind: pathHint})
	n.run(linkResend / 10)
}

// seekingBeside returns a strict simulation whose first end has been
// seeking beside its channel for age: a probe of its application failed,
// and nothing that either end sends has arrived since. The first end goes
// on starting handshakes, and each is lost.
func seekingBeside(t *testing.T, age time.Duration) *linkSim {
	t.Helper()
	n := newLinkSim(t)
	n.strict = true
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	n.fate = loseEverything
	a := n.a
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	for !a.l.Status().Seeking {
		if n.now.Sub(linkStart) > 4*linkTimeout {
			t.Fatalf("the probe did not fail: %s", statusString(a.l.Status()))
		}
		n.run(linkResend)
	}
	began := n.now
	n.run(began.Add(age).Sub(n.now))
	if s := a.l.Status(); !s.Up || !s.Seeking {
		t.Fatalf("after %v of seeking: %s", age, statusString(s))
	}
	return n
}

// waitsLong runs until e seeks with no attempt in flight and its next
// request is more than a rekey timeout away, and not before from. It
// returns the time of that request.
func (n *linkSim) waitsLong(e *simEnd, from time.Time) time.Time {
	n.t.Helper()
	for limit := n.now.Add(40 * linkTimeout); n.now.Before(limit); n.run(linkResend) {
		s := e.l.Status()
		if !n.now.Before(from) && s.Seeking && !s.Attempt && s.StartAfter.Sub(n.now) > linkTimeout {
			return s.StartAfter
		}
	}
	n.t.Fatalf("%s never waited more than a rekey timeout for its next request: %s", e.name, statusString(e.l.Status()))
	return time.Time{}
}

// forgedAheadArrives passes e a forged record far ahead on its channel and
// lets the timers that are due run.
func (n *linkSim) forgedAheadArrives(e *simEnd, rng *rand.Rand) {
	n.t.Helper()
	if out := n.receive(e, forgedAhead(e, rng)); out.Dropped == nil || out.Opened {
		n.t.Fatalf("%s: the forged record: opened %v, dropped %v", e.name, out.Opened, out.Dropped)
	}
	n.run(linkResend / 10)
}

// An end that has been seeking beside its channel for more than eight
// rekey timeouts, and whose next request is far off, makes that request at
// once when a record of the channel is refused as too far ahead, or when a
// hint arrives. A second such input within eight rekey timeouts of the
// first changes nothing, and one after them does again.
func TestLinkHintOrRecordAheadBesideAChannelBringsTheNextRequestForward(t *testing.T) {
	for _, in := range besideInputs {
		t.Run(in.name, func(t *testing.T) {
			n := seekingBeside(t, 9*linkTimeout)
			a := n.a
			rng := rand.New(rand.NewPCG(7, 1))
			n.waitsLong(a, n.now)
			started, first := a.handshakes, n.now
			n.besideArrives(a, in, rng)
			if a.handshakes != started+1 || !a.l.Status().Attempt {
				t.Fatalf("after %s: %d handshakes started, want one; %s", in.name, a.handshakes-started, statusString(a.l.Status()))
			}
			// The attempt is lost. Inside the eight rekey timeouts the same
			// input arrives again and the request stays where the ladder
			// put it.
			due := n.waitsLong(a, n.now)
			if !n.now.Before(first.Add(linkBackoffCap * linkTimeout)) {
				t.Fatalf("the wait after the lost attempt began %v after the first input", n.now.Sub(first))
			}
			started = a.handshakes
			n.besideArrives(a, in, rng)
			if got := a.l.Status().StartAfter; a.handshakes != started || !got.Equal(due) {
				t.Fatalf("%s again %v after the first: %d handshakes started, next request moved from %v away to %v away", in.name, n.now.Sub(first), a.handshakes-started, due.Sub(n.now), got.Sub(n.now))
			}
			// Eight rekey timeouts after the first, the next one counts again.
			n.waitsLong(a, first.Add(linkBackoffCap*linkTimeout))
			started = a.handshakes
			n.besideArrives(a, in, rng)
			if a.handshakes != started+1 {
				t.Fatalf("%s %v after the first: %d handshakes started, want one", in.name, n.now.Sub(first), a.handshakes-started)
			}
		})
	}
}

// In a seek that has not lasted eight rekey timeouts such a record, or a
// hint, leaves the request where it is. A seek that a failed probe began
// asked once at its start, and a party on the path that makes probes fail
// would otherwise draw a second handshake from each with an input it can
// forge.
func TestLinkHintOrRecordAheadLeavesAYoungSeekAlone(t *testing.T) {
	for _, in := range besideInputs {
		t.Run(in.name, func(t *testing.T) {
			n := seekingBeside(t, 3*linkTimeout)
			a := n.a
			rng := rand.New(rand.NewPCG(7, 2))
			var due time.Time
			for {
				s := a.l.Status()
				if s.Seeking && !s.Attempt && s.StartAfter.Sub(n.now) > 3*linkResend {
					due = s.StartAfter
					break
				}
				if n.now.Sub(linkStart) > 8*linkTimeout {
					t.Fatalf("the seek never waited three resend intervals for a request: %s", statusString(s))
				}
				n.run(linkResend / 2)
			}
			started := a.handshakes
			n.besideArrives(a, in, rng)
			if got := a.l.Status().StartAfter; a.handshakes != started || !got.Equal(due) {
				t.Fatalf("%s in a young seek: %d handshakes started, next request moved from %v away to %v away", in.name, a.handshakes-started, due.Sub(n.now), got.Sub(n.now))
			}
		})
	}
}

// After a hint or a record refused as too far ahead brought a request
// forward beside a channel, the seek that a failed probe begins does not
// ask at once: its first request waits until eight rekey timeouts after
// that input. The party on the path that forged it, let the handshake
// succeed, or the probe the hint asked for pass, and then made a probe fail
// would otherwise have two requests where the probe step allows one.
func TestLinkSeekAFailedProbeBeginsWaitsOutARequestBroughtForward(t *testing.T) {
	for _, in := range besideInputs {
		t.Run(in.name, func(t *testing.T) {
			seekAfterARequestBroughtForward(t, in)
		})
	}
}

func seekAfterARequestBroughtForward(t *testing.T, in besideInput) {
	n := seekingBeside(t, 9*linkTimeout)
	a := n.a
	rng := rand.New(rand.NewPCG(7, 3))
	n.waitsLong(a, n.now)
	forged := n.now
	// The path works again: the handshake that the input brings forward
	// arrives and the pair is on a new channel, or the probe that a hint
	// asked for passes first and the pair stays on its channel.
	n.fate = nil
	n.besideArrives(a, in, rng)
	n.settleWithin("the channel after the request brought forward", 2*linkTimeout)
	// A probe of the new channel fails inside the eight rekey timeouts.
	if after := a.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	wait := forged.Add(linkBackoffCap * linkTimeout)
	if !n.now.Add(linkTimeout).Before(wait) {
		t.Fatalf("the limit on probes ended %v after %s", n.now.Sub(forged), in.name)
	}
	n.fate = loseEverything
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	started, stalled := a.handshakes, a.count(LinkStalled)
	n.handle(a, out)
	n.run(linkTimeout/2 + linkResend)
	s := a.l.Status()
	if a.count(LinkStalled) != stalled+1 || !s.Seeking || !s.Up {
		t.Fatalf("after the probe nothing answered: %s; events %v", statusString(s), a.events)
	}
	if a.handshakes != started || !s.StartAfter.Equal(wait) {
		t.Fatalf("the seek began %v after %s: %d handshakes started, first request due %v after it; want none before eight rekey timeouts after it",
			n.now.Sub(forged), in.name, a.handshakes-started, s.StartAfter.Sub(forged))
	}
	n.run(wait.Sub(n.now) + linkResend/10)
	if a.handshakes != started+1 {
		t.Fatalf("eight rekey timeouts after %s: %d handshakes started, want one", in.name, a.handshakes-started)
	}
}

// aheadFigures are what SPEC.md section 13, "Limits", states that wait
// costs an honest pair, with a resend interval of one second and a rekey
// timeout of thirty: how long after the peer restarted the pair has a
// channel again, where the peer restarts five seconds after a request
// brought forward made the pair a channel and cannot start a handshake;
// and how long after the end of a cut of seventy seconds that begins then.
var aheadFigures = struct{ afterRestart, afterCut time.Duration }{
	afterRestart: 3*time.Minute + 55*time.Second,
	afterCut:     2*time.Minute + 45*time.Second,
}

// An honest pair pays for that wait. A record far ahead, as the peer's
// records are after a long cut, brings the first end's request forward,
// and the pair is on a new channel. Five seconds later the peer restarts
// and cannot start a handshake, or the path is cut for seventy seconds: the
// probe that finds it out fails inside the eight rekey timeouts, and the
// seek it begins asks when they are over.
func TestLinkWaitAfterARequestBroughtForwardIsWhatAnHonestPairPays(t *testing.T) {
	const ceiling = linkBackoffCap * linkTimeout
	// recovered returns a pair that a record far ahead brought back, five
	// seconds after it settled, and when the record arrived.
	recovered := func() (*linkSim, time.Time) {
		t.Helper()
		n := seekingBeside(t, 9*linkTimeout)
		n.waitsLong(n.a, n.now)
		forged := n.now
		n.fate = nil
		n.forgedAheadArrives(n.a, rand.New(rand.NewPCG(7, 9)))
		n.settleWithin("the channel of the request brought forward", 2*linkTimeout)
		n.run(5 * time.Second)
		return n, forged
	}

	n, forged := recovered()
	b := n.b
	b.canInitiate = false
	n.boot(b)
	restarted := n.now
	for !n.common() {
		if n.now.Sub(restarted) > ceiling+linkTimeout {
			t.Fatalf("no channel %v after the peer restarted: %s", n.now.Sub(restarted), n.describe())
		}
		n.run(100 * time.Millisecond)
	}
	took := n.now.Sub(restarted)
	t.Logf("the peer restarts five seconds after the request brought forward made a channel, and cannot start a handshake: a channel again %v after the restart, %v after the record", took, n.now.Sub(forged))
	if took.Round(time.Second) != aheadFigures.afterRestart {
		t.Errorf("a channel again %v after the peer restarted, and the specification states %v", took, aheadFigures.afterRestart)
	}
	if at := n.now.Sub(forged); at < ceiling || at > ceiling+2*linkResend {
		t.Errorf("a channel again %v after the record that brought a request forward, want when eight rekey timeouts are over", at)
	}

	n, forged = recovered()
	a := n.a
	n.fate = loseEverything
	for end := n.now.Add(70 * time.Second); n.now.Before(end); n.run(linkResend) {
		// The application probes its silent peer whenever the Link lets it.
		if out, err := a.l.Probe(n.now); err == nil {
			n.handle(a, out)
		}
	}
	n.fate = nil
	back := n.now
	for !n.settled() {
		if n.now.Sub(back) > ceiling+linkTimeout {
			t.Fatalf("not settled %v after the cut: %s", n.now.Sub(back), n.describe())
		}
		n.run(100 * time.Millisecond)
	}
	took = n.now.Sub(back)
	t.Logf("the path is cut for seventy seconds instead: settled %v after the end of the cut, %v after the record", took, n.now.Sub(forged))
	if took.Round(time.Second) != aheadFigures.afterCut {
		t.Errorf("settled %v after the end of the cut, and the specification states %v", took, aheadFigures.afterCut)
	}
}

// A seek younger than eight rekey timeouts gets nothing from a record far
// ahead, however far off its next request is. Here earlier trouble left the
// request step at its ceiling, a probe fails, and the handshake of the
// request the seek makes at once is lost: the next request is eight to
// twelve rekey timeouts after that attempt. A forged record arrives every
// resend interval, and the first that counts is the one that finds the seek
// eight rekey timeouts old, seven after the attempt ended.
func TestLinkYoungSeekWithAHighRequestStepWaitsForTheAgeAtWhichARecordCounts(t *testing.T) {
	const ceiling = linkBackoffCap * linkTimeout
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	// The step as an outage that is over left it.
	withLock(a.l, func() { a.l.step = a.l.ceiling() })
	n.fate = loseEverything
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	for !a.l.Status().Seeking {
		if n.now.Sub(linkStart) > 4*linkTimeout {
			t.Fatalf("the probe did not fail: %s", statusString(a.l.Status()))
		}
		n.run(linkResend / 10)
	}
	began, started := n.now, a.handshakes
	if !a.l.Status().Attempt {
		t.Fatalf("the seek asked for no handshake at its start: %s", statusString(a.l.Status()))
	}
	n.run(linkTimeout + linkResend)
	s := a.l.Status()
	if s.Attempt || s.StartAfter.Sub(began) < linkTimeout+ceiling {
		t.Fatalf("after the lost attempt: %s, next request %v after the seek began; want eight rekey timeouts or more after the attempt", statusString(s), s.StartAfter.Sub(began))
	}
	rng := rand.New(rand.NewPCG(7, 8))
	for a.handshakes == started {
		if n.now.Sub(began) > 2*ceiling {
			t.Fatalf("no second request %v after the seek began", n.now.Sub(began))
		}
		n.receive(a, forgedAhead(a, rng))
		n.run(linkResend)
	}
	age := n.now.Sub(began)
	t.Logf("with a record far ahead every resend interval, the second request came %v after the seek began, %v after its first attempt ended", age, age-linkTimeout)
	if age < ceiling || age > ceiling+2*linkResend {
		t.Errorf("the second request came %v after the seek began, want when the seek was eight rekey timeouts old", age)
	}
}

// That wait counts from the record that brought a request forward, and from
// no other. A second record inside the eight rekey timeouts is refused the
// allowance and moves nothing, and it does not move the wait either: a seek
// that a failed probe begins more than eight rekey timeouts after the first
// record, and less than that after the second, asks at once.
func TestLinkRecordRefusedAsTooFarAheadThatMovesNothingPutsNoWaitOnTheNextSeek(t *testing.T) {
	const ceiling = linkBackoffCap * linkTimeout
	n := seekingBeside(t, 9*linkTimeout)
	a := n.a
	rng := rand.New(rand.NewPCG(7, 5))
	n.waitsLong(a, n.now)
	first := n.now
	started := a.handshakes
	n.forgedAheadArrives(a, rng)
	if a.handshakes != started+1 {
		t.Fatalf("the first record: %d handshakes started, want one", a.handshakes-started)
	}
	// The attempt is lost. When the end waits for its next request, inside
	// the eight rekey timeouts, the second record leaves it there.
	due := n.waitsLong(a, n.now)
	second := n.now
	if !second.Before(first.Add(ceiling)) {
		t.Fatalf("the wait after the lost attempt began %v after the first record", second.Sub(first))
	}
	started = a.handshakes
	n.forgedAheadArrives(a, rng)
	if got := a.l.Status().StartAfter; a.handshakes != started || !got.Equal(due) {
		t.Fatalf("the second record, %v after the first: %d handshakes started, next request moved from %v away to %v away", second.Sub(first), a.handshakes-started, due.Sub(n.now), got.Sub(n.now))
	}
	// The handshake of the next request arrives, and the pair is on a new
	// channel. A probe of it fails more than eight rekey timeouts after
	// the first record and less than that after the second.
	n.fate = nil
	n.settleWithin("the channel of the next request", due.Sub(n.now)+2*linkTimeout)
	if after := a.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	if at := first.Add(ceiling - linkTimeout/2 + linkResend); at.After(n.now) {
		n.run(at.Sub(n.now))
	}
	if fails := n.now.Add(linkTimeout/2 + linkResend); !fails.After(first.Add(ceiling)) || !fails.Before(second.Add(ceiling)) {
		t.Fatalf("the probe would fail %v after the first record and %v after the second: the schedule does not put it between the two waits", fails.Sub(first), fails.Sub(second))
	}
	n.fate = loseEverything
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	started, stalled := a.handshakes, a.count(LinkStalled)
	n.handle(a, out)
	n.run(linkTimeout/2 + linkResend)
	s := a.l.Status()
	if a.count(LinkStalled) != stalled+1 || !s.Seeking || !s.Up {
		t.Fatalf("after the probe nothing answered: %s; events %v", statusString(s), a.events)
	}
	if a.handshakes != started+1 {
		t.Fatalf("the seek began %v after the record that brought a request forward and %v after one that moved nothing: %d handshakes started, want one at once",
			n.now.Sub(first), n.now.Sub(second), a.handshakes-started)
	}
}

// A seek that begins forgets the delay that a channel given up put on the
// request: it holds until the end next begins a seek. Here a responder
// gives a channel up with its confirmation step at the ceiling, adopts the
// initiator's next channel inside that delay, and then seeks beside it
// because its application asks. Eight rekey timeouts later, still inside
// the delay of the channel given up, a record refused as too far ahead
// brings the next request forward to that moment, and not to the end of a
// delay that belongs to a seek long over.
//
// The delay is drawn from eight to twelve rekey timeouts, and the schedule
// needs one of ten or more to outlast the eight of the seek: it takes the
// first jitter stream that draws one.
func TestLinkSeekThatBeginsForgetsTheDelayOfAChannelGivenUp(t *testing.T) {
	const ceiling = linkBackoffCap * linkTimeout
	var n *linkSim
	var low *simEnd
	var delay time.Time
	for stream := 0; ; stream++ {
		if stream == 16 {
			t.Fatal("no jitter stream of sixteen drew a delay of ten rekey timeouts for the channel given up")
		}
		n = newLinkSim(t)
		for _, e := range []*simEnd{n.a, n.b} {
			name := fmt.Sprintf("%s, stream %d", e.name, stream)
			e.options = func(o LinkOptions) LinkOptions {
				o.Rand = newStreamReader(name)
				return o
			}
		}
		held := n.capture()
		n.start()
		var high *simEnd
		low, high = n.lower()
		n.arrive(take(t, held, "handshake", handshakeFrom(high)))
		n.arrive(take(t, held, "answer", answerFrom(low)))
		n.arrive(take(t, held, "echo", recordFrom(high)))
		if s := low.l.Status(); !s.Up || !s.Confirming {
			t.Fatalf("responder after the echo: %s", statusString(s))
		}
		// The step as several channels given up in a row leave it.
		withLock(low.l, func() { low.l.confStep = low.l.ceiling() })
		n.now = n.now.Add(linkTimeout / 2)
		n.tick(low)
		low.l.mu.Lock()
		delay = low.l.heldUntil
		low.l.mu.Unlock()
		if s := low.l.Status(); s.Up || !s.Seeking || !delay.After(n.now.Add(ceiling-linkResend)) {
			t.Fatalf("after the failed confirmation: %s, the delay ends in %v", statusString(s), delay.Sub(n.now))
		}
		if delay.Sub(n.now) >= 10*linkTimeout {
			break
		}
	}
	// The path works, and the initiator's next attempt gives the pair a
	// channel inside the delay.
	n.fate = nil
	n.settleWithin("the next channel", 3*linkTimeout)
	// The responder's application asks for another channel, and every
	// handshake it starts is lost.
	n.fate = loseEverything
	n.rebuild(low)
	n.tick(low)
	began := n.now
	if s := low.l.Status(); !s.Up || !s.Seeking || !s.Attempt {
		t.Fatalf("after the rebuild: %s", statusString(s))
	}
	n.run(ceiling)
	// By now the lost attempts have doubled the request step far past three
	// resend intervals, so the first wait after an attempt is long enough,
	// and an attempt lasts one rekey timeout.
	for waited, s := time.Duration(0), low.l.Status(); s.Attempt || s.StartAfter.Sub(n.now) < 3*linkResend; s = low.l.Status() {
		if waited > 2*linkTimeout {
			t.Fatalf("the seek is %v old and for %v the end had an attempt in flight or its next request less than %v away: the attempts it lost did not lengthen its delays; %s",
				n.now.Sub(began), waited, 3*linkResend, statusString(s))
		}
		n.run(linkResend)
		waited += linkResend
	}
	if !n.now.Add(3 * linkResend).Before(delay) {
		t.Fatalf("the seek is %v old and waits for a request, %v after the delay of the channel given up ended: the delay drawn is too short for this schedule", n.now.Sub(began), n.now.Sub(delay))
	}
	started := low.handshakes
	n.forgedAheadArrives(low, rand.New(rand.NewPCG(7, 6)))
	if low.handshakes != started+1 {
		t.Fatalf("a record refused as too far ahead in a seek %v old: %d handshakes started, want one at once; the next request is %v away, and the delay of the channel given up before this seek ends in %v",
			n.now.Sub(began), low.handshakes-started, low.l.Status().StartAfter.Sub(n.now), delay.Sub(n.now))
	}
}

// A record refused as too far ahead brings no request to before the end of
// the delay that a channel given up put on it. An end that has been seeking
// beside its channel for more than eight rekey timeouts starts a handshake.
// The responder adopts the new channel, its confirmation fails, and its
// abandoned record opens on the first end's attempt, with the confirmation
// step where several channels given up in a row leave it: the next request
// waits eight rekey timeouts or more, beside the old channel, which the end
// still holds. A forged record far ahead on that channel is let use the
// allowance, and the request stays where the delay put it.
func TestLinkRecordRefusedAsTooFarAheadDoesNotCutShortTheDelayOfAChannelGivenUp(t *testing.T) {
	n := seekingBeside(t, 9*linkTimeout)
	// The confirmation step is set by hand below, which a strict simulation
	// would hold against the Link.
	n.strict = false
	a, b := n.a, n.b
	b.canInitiate = false
	old := a.l.Status().Tag
	due := n.waitsLong(a, n.now)
	withLock(a.l, func() { a.l.confStep = a.l.ceiling() })
	// Nothing arrives on the old channel. On the new one the responder's
	// answer arrives, and of what it seals after adopting nothing does but
	// the abandoned record, which it seals when it holds the channel no
	// more.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.kind != pathRecord {
			return f.kind == pathHint, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		if tag == old {
			return true, 0
		}
		if f.from == b && !f.isAnswer() {
			s := b.l.Status()
			return s.Up && s.Tag == tag, 0
		}
		return false, 0
	}
	started := a.handshakes
	n.run(due.Sub(n.now) + linkTimeout/2 + 2*linkResend)
	s := a.l.Status()
	if a.handshakes != started+1 || s.Attempt || !s.Up || !s.Seeking || s.Tag != old {
		t.Fatalf("after the abandoned record on the attempt: %d handshakes started; %s", a.handshakes-started, statusString(s))
	}
	a.l.mu.Lock()
	held, forward := a.l.heldUntil, a.l.broughtForward
	a.l.mu.Unlock()
	if held.Sub(n.now) < 7*linkTimeout || !forward.IsZero() || !s.StartAfter.Equal(held) {
		t.Fatalf("the delay of the channel given up ends in %v and the next request is due in %v; a request was brought forward before: %v",
			held.Sub(n.now), s.StartAfter.Sub(n.now), !forward.IsZero())
	}
	n.forgedAheadArrives(a, rand.New(rand.NewPCG(7, 5)))
	a.l.mu.Lock()
	forward = a.l.broughtForward
	a.l.mu.Unlock()
	if forward.IsZero() {
		t.Fatal("the forged record was not let use the allowance: the schedule does not reach the rule")
	}
	if got := a.l.Status().StartAfter; a.handshakes != started+1 || !got.Equal(held) {
		t.Fatalf("a record refused as too far ahead inside the delay of a channel given up: %d handshakes started, next request in %v; the delay ends in %v",
			a.handshakes-started-1, got.Sub(n.now), held.Sub(n.now))
	}
	// The request is made when the delay has ended.
	n.run(held.Sub(n.now) + linkResend/10)
	if a.handshakes != started+2 {
		t.Fatalf("at the end of the delay: %d handshakes started, want one", a.handshakes-started-1)
	}
}

// A hint and a record refused as too far ahead share one allowance. An end
// whose record brought a request forward, and which then lost its channel,
// is not moved by a hint inside the same eight rekey timeouts.
func TestLinkHintSharesTheAllowanceOfARecordRefusedAsTooFarAhead(t *testing.T) {
	n := seekingBeside(t, 9*linkTimeout)
	a, b := n.a, n.b
	rng := rand.New(rand.NewPCG(7, 4))
	n.waitsLong(a, n.now)
	forged := n.now
	n.forgedAheadArrives(a, rng)
	// The peer gives the channel up, and says so.
	c := b.l.current
	wire, err := c.drv.sealInner(driverAbandoned, nil)
	if err != nil {
		t.Fatal(err)
	}
	n.receive(a, frameFor(c.tag, wire))
	if s := a.l.Status(); s.Up || !s.Seeking {
		t.Fatalf("after the peer's abandoned record: %s", statusString(s))
	}
	due := n.waitsLong(a, n.now)
	if !n.now.Before(forged.Add(linkBackoffCap * linkTimeout)) {
		t.Fatalf("the wait after the lost attempt began %v after the forged record", n.now.Sub(forged))
	}
	started := a.handshakes
	n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
	n.run(linkResend / 10)
	if got := a.l.Status().StartAfter; a.handshakes != started || !got.Equal(due) {
		t.Fatalf("a hint %v after a record brought a request forward: %d handshakes started, next request moved from %v away to %v away", n.now.Sub(forged), a.handshakes-started, due.Sub(n.now), got.Sub(n.now))
	}
}
