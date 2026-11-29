// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// pathParty is a party on the path between the two ends of a simulation. It
// holds no key. It drops frames, chosen by what it can see of them and by
// the state of the first end, which a real one would have to guess, and it
// forges what needs no key. The second end's own handshakes never arrive,
// and neither do genuine hints.
type pathParty struct {
	// stream names the jitter stream both ends draw their delays from
	// (linkSim.stream).
	stream string
	// attempts: every handshake of the first end is lost, so that each of
	// its attempts is destroyed unadopted.
	attempts bool
	// confirmations: of every channel the first end starts, all that it
	// seals after its attempt's echo is lost, so that the responder's
	// confirmation fails and its abandoned record ends the channel at the
	// first end.
	confirmations bool
	// probes: while the first end runs a probe, every frame of the channel
	// it probes is lost, so that the probe fails.
	probes bool
	// junk: a frame whose tag names nothing reaches the first end every
	// resend interval, which starts a probe whenever the limit allows.
	junk bool
	// hints: a forged hint reaches the first end every resend interval,
	// whether it holds a channel or not.
	hints bool
	// ahead: a forged record that carries the tag of the first end's
	// channel and a sequence number far ahead reaches the first end every
	// resend interval.
	ahead bool
	// afterFirst: every handshake of the first end but its first is lost,
	// so that it holds a channel and each later attempt is destroyed
	// unadopted.
	afterFirst bool
	// whileFree: a handshake of the first end is lost while a forged hint
	// or record could still bring its next request forward, that is, while
	// none has in the last eight rekey timeouts. The party lets the
	// handshake that such a request starts succeed, ends the seek with it,
	// and has a failed probe begin the next.
	whileFree bool
	// whileYoung: a handshake of the first end is lost while it holds a
	// channel and its seek is younger than eight rekey timeouts, which is
	// the age from which a forged hint or record brings a request forward
	// beside a channel.
	whileYoung bool
}

// handshakes runs a pair against the party for d and returns the
// new-channel handshakes the first end started. The simulation is strict:
// it holds both Links to the rules at every step.
func (p pathParty) handshakes(t *testing.T, d time.Duration) int {
	t.Helper()
	n := newLinkSim(t)
	n.strict = true
	n.stream = p.stream
	a, b := n.a, n.b
	sealed := map[ChannelTag]int{}
	const ceiling = linkBackoffCap * linkTimeout
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch f.kind {
		case pathHint:
			return true, 0
		case pathHandshake:
			seeksBeside := a.l.Status().Up && a.l.Status().Seeking
			switch {
			case f.from == b || p.attempts:
				return true, 0
			case p.afterFirst && a.handshakes > 1:
				return true, 0
			case p.whileFree && seeksBeside && (a.kickAt.IsZero() || !n.now.Before(a.kickAt.Add(ceiling))):
				return true, 0
			case p.whileYoung && seeksBeside && n.now.Before(a.seekAt.Add(ceiling)):
				return true, 0
			}
			return false, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		if s := a.l.Status(); p.probes && s.Probing && s.Tag == tag {
			return true, 0
		}
		if f.from == b || !p.confirmations {
			return false, 0
		}
		sealed[tag]++
		return sealed[tag] != 1, 0
	}
	n.start()
	junk := make([]byte, 40)
	junk[0] = 0xee
	rng := rand.New(rand.NewPCG(1, 0x70617274))
	for end := n.now.Add(d); n.now.Before(end); n.run(linkResend) {
		if p.hints {
			n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
		}
		if p.junk {
			n.receive(a, junk)
		}
		if p.ahead && a.l.Status().Up {
			n.receive(a, forgedAhead(a, rng))
		}
	}
	return a.handshakes
}

// A hint to an end that holds no channel brings its next request forward,
// and not to before the end of the delay that a channel given up put on it.
// Here the responder's confirmation fails with the confirmation step at its
// ceiling, so the request waits eight rekey timeouts or more. A hint one
// resend interval later leaves the request where it is, and uses up the one
// request a hint may bring forward in eight rekey timeouts. The application
// can still have the request made at once, by starting the request step
// over.
func TestLinkHintDoesNotCutShortTheDelayOfAChannelGivenUp(t *testing.T) {
	for _, reset := range []bool{false, true} {
		n := newLinkSim(t)
		n.b.canInitiate = false
		held := n.capture()
		n.start()
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
		n.arrive(take(t, held, "answer", answerFrom(n.b)))
		n.arrive(take(t, held, "echo", recordFrom(n.a)))
		b := n.b
		if s := b.l.Status(); !s.Up || !s.Confirming {
			t.Fatalf("responder after the echo: %s", statusString(s))
		}
		// The step as several channels given up in a row leave it.
		withLock(b.l, func() { b.l.confStep = b.l.ceiling() })
		n.now = linkStart.Add(linkTimeout / 2)
		n.tick(b)
		due := b.l.Wake()
		if s := b.l.Status(); s.Up || !s.Seeking || due.Before(n.now.Add(linkBackoffCap*linkTimeout)) {
			t.Fatalf("after the failed confirmation: %s, next request in %v", statusString(s), due.Sub(n.now))
		}
		asked := b.hints
		n.now = n.now.Add(linkResend)
		n.arrive(&simFrame{at: n.now, from: n.a, to: b, kind: pathHint})
		if wake := b.l.Wake(); !wake.Equal(due) {
			t.Fatalf("a hint moved the request after a channel given up from %v away to %v away", due.Sub(n.now), wake.Sub(n.now))
		}
		n.tick(b)
		if b.hints != asked {
			t.Fatalf("a hint had %d requests made inside the delay of a channel given up", b.hints-asked)
		}
		if reset {
			n.resetBackoff(b)
			n.tick(b)
			if b.hints != asked+1 {
				t.Fatalf("%d requests after the application started the request step over, want one", b.hints-asked)
			}
			continue
		}
		n.now = due
		n.tick(b)
		if b.hints != asked+1 {
			t.Fatalf("%d requests at the end of the delay, want one", b.hints-asked)
		}
	}
}

// What that rule costs an honest pair. An end that restarts and cannot start
// a handshake has only its hint to send, and a peer that holds no channel
// and waits out the delay of a channel given up does not ask before that
// delay has ended, whatever hints arrive: the pair has a channel again when
// the delay is over, 1 to 1.5 times the peer's confirmation step after the
// channel was given up: 16 to 24 seconds with the step at 16 seconds, and
// 4 to 6 minutes with the step at its ceiling of eight rekey timeouts.
func TestLinkRestartedEndThatCannotInitiateWaitsOutThePeersDelayOfAChannelGivenUp(t *testing.T) {
	for _, step := range []time.Duration{16 * linkResend, linkBackoffCap * linkTimeout} {
		n := newLinkSim(t)
		n.b.canInitiate = false
		held := n.capture()
		n.start()
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
		n.arrive(take(t, held, "answer", answerFrom(n.b)))
		n.arrive(take(t, held, "echo", recordFrom(n.a)))
		a, b := n.a, n.b
		// The step as channels given up before this one left it.
		b.l.mu.Lock()
		b.l.confStep = step
		b.l.mu.Unlock()
		n.now = linkStart.Add(linkTimeout / 2)
		n.tick(b)
		if s := b.l.Status(); s.Up || !s.Seeking {
			t.Fatalf("step %v: after the failed confirmation: %s", step, statusString(s))
		}
		givenUp := n.now
		// The path works from here. The first end restarts and cannot start
		// a handshake, and the second can.
		n.fate = nil
		a.canInitiate, b.canInitiate = false, true
		n.run(linkResend)
		n.boot(a)
		restarted := n.now
		hinted := a.hints
		for !n.common() {
			if n.now.Sub(restarted) > 2*step+linkTimeout {
				t.Fatalf("step %v: no channel %v after the restart: %s", step, n.now.Sub(restarted), n.describe())
			}
			n.run(100 * time.Millisecond)
		}
		took, since := n.now.Sub(restarted), n.now.Sub(givenUp)
		t.Logf("the peer's confirmation step at %v: a channel %v after the restart, %v after the channel was given up; the restarted end sent %d hints", step, took, since, a.hints-hinted)
		if a.hints == hinted {
			t.Errorf("step %v: the restarted end sent no hint", step)
		}
		if since < step || since > step+step/2+2*linkResend {
			t.Errorf("step %v: the pair has a channel %v after the channel was given up, want %v to %v: the delay drawn from the confirmation step, which a hint does not cut short", step, since, step, step+step/2+2*linkResend)
		}
	}
}

// A hint every resend interval is a hint that is mostly wasted. The first
// one after the allowance is whole again uses it up, whether or not a
// request was waiting that it could move, and for the eight rekey timeouts
// that follow no hint moves anything. So against a party that makes every
// confirmation fail, every probe fail, or both, and lets every handshake
// arrive, such hints draw nothing: when the allowance comes back the end
// holds a channel, or waits out the delay of a channel given up, which a
// hint does not cut short, or has an attempt in flight. The one wait these
// hints do cut short is the one after an attempt destroyed unadopted, which
// this party brings about only where it loses every handshake.
//
// This is not the most that forged hints draw. A party that loses a
// handshake so that the attempt ends when the allowance is whole, and
// forges its hint then, adds one handshake per eight rekey timeouts to
// what the steps allow: timedParty is that one, and
// TestLinkTimedHintsAndRecordsAddTheRequestsTheyBringForward holds what it
// draws.
//
// The figures are handshakes started by one end in a thousand rekey
// timeouts, and each bound is the figure that "Limits" states for the
// schedule (linkFigures): a channel given up every eight rekey timeouts on
// average and a failed probe every six and a half, with the short delays
// of the first failures on top, and with every handshake lost a request
// every eleven, or every eight under hints.
func TestLinkHintEveryResendIntervalSpendsItsAllowanceWhereItMovesNothing(t *testing.T) {
	const span = linkFigureSpan
	f := linkFigures
	run := func(p pathParty) int { return p.handshakes(t, span) }
	// The figure that "Limits" states for confirmations and probes failing
	// under a hint every resend interval, over the jitter streams.
	var ranges figureRanges
	for _, stream := range figureStreams() {
		got := pathParty{stream: stream, confirmations: true, probes: true, hints: true}.handshakes(t, span)
		ranges.holds(t, f.hintedEveryInterval, "with every confirmation and every probe failing, under a hint every resend interval", stream, got)
	}
	ranges.exact(t)
	confirmations := run(pathParty{confirmations: true})
	confirmationsHinted := run(pathParty{confirmations: true, hints: true})
	probes := run(pathParty{probes: true, junk: true})
	probesHinted := run(pathParty{probes: true, junk: true, hints: true})
	all := run(pathParty{confirmations: true, probes: true, hints: true})
	allJunk := run(pathParty{confirmations: true, probes: true, hints: true, junk: true})
	lost := run(pathParty{attempts: true})
	lostHinted := run(pathParty{attempts: true, hints: true})
	t.Logf("handshakes of one end in %d rekey timeouts: every confirmation failing %d, with forged hints %d; every probe failing %d, with forged hints %d; confirmations and probes failing under forged hints %d, and with unknown tags as well %d; every handshake lost %d, with forged hints %d",
		span/linkTimeout, confirmations, confirmationsHinted, probes, probesHinted, all, allJunk, lost, lostHinted)
	for _, c := range []struct {
		what       string
		got, bound int
	}{
		{"with every confirmation failing", confirmations, f.confirmations.stated},
		{"with every confirmation failing, under forged hints", confirmationsHinted, confirmations + 2},
		{"with every probe failing", probes, f.probes.stated},
		{"with every probe failing, under forged hints", probesHinted, probes + 2},
		{"with every confirmation and every probe failing, under forged hints", all, confirmations + probes},
		{"with every confirmation and every probe failing, under forged hints and unknown tags", allJunk, confirmations + probes},
		{"with every handshake lost", lost, f.lost.stated},
		{"with every handshake lost, under forged hints", lostHinted, f.lostHinted.stated},
	} {
		if c.got > c.bound {
			t.Errorf("%s the first end started %d handshakes, want at most %d", c.what, c.got, c.bound)
		}
	}
	if confirmations < 100 || probes < 100 || lost < 70 {
		t.Errorf("the party drew %d, %d and %d handshakes: the schedules do not work the steps", confirmations, probes, lost)
	}
}

// A record that carries the tag of the channel in use and a number far
// ahead needs no key, and at an end that has been seeking beside that
// channel for eight rekey timeouts it brings the next request forward. A
// party on the path that forges one every resend interval, in the
// schedules of this test, draws no handshake with it beyond what the steps
// allow: not while it makes every probe fail, whether it lets the
// handshakes succeed, loses them until a forged record has brought a
// request forward, or loses them until the seek is old enough for one; and
// not while it makes confirmations fail as well. At an end that holds
// a channel and whose handshakes are all lost, the forged records get it
// what forged hints get it at an end that holds none, on the same
// allowance: one request in about eight rekey timeouts where the request
// step alone gives one in about eleven.
//
// These schedules are not the most that forged records draw either. Where
// every other handshake is lost, so that each seek lasts long enough for a
// record to count, they add to the failed probes
// (TestLinkTimedHintsAndRecordsAddTheRequestsTheyBringForward).
//
// The figures are handshakes started by one end in a thousand rekey
// timeouts, as in the test above.
func TestLinkRecordAheadEveryResendIntervalKeepsWithinTheStepsInTheseSchedules(t *testing.T) {
	const span = 1000 * linkTimeout
	run := func(p pathParty) int { return p.handshakes(t, span) }
	confirmations := run(pathParty{confirmations: true})
	probes := run(pathParty{probes: true, junk: true})
	probesAhead := run(pathParty{probes: true, junk: true, ahead: true})
	probesFree := run(pathParty{probes: true, junk: true, ahead: true, whileFree: true})
	probesYoung := run(pathParty{probes: true, junk: true, ahead: true, whileYoung: true})
	all := run(pathParty{confirmations: true, probes: true, hints: true, junk: true, ahead: true})
	allFree := run(pathParty{confirmations: true, probes: true, hints: true, junk: true, ahead: true, whileFree: true})
	allYoung := run(pathParty{confirmations: true, probes: true, hints: true, junk: true, ahead: true, whileYoung: true})
	lost := run(pathParty{probes: true, junk: true, afterFirst: true})
	lostAhead := run(pathParty{probes: true, junk: true, afterFirst: true, ahead: true})
	lostAheadHinted := run(pathParty{probes: true, junk: true, afterFirst: true, ahead: true, hints: true})
	t.Logf("handshakes of one end in %d rekey timeouts, under forged records far ahead: every probe failing %d (without them %d), with the handshakes lost until a forged record brought a request forward %d, and lost while the seek is young %d; confirmations and probes failing under forged hints and unknown tags %d, %d and %d; a channel held and every later handshake lost %d (without them %d), with forged hints as well %d",
		span/linkTimeout, probesAhead, probes, probesFree, probesYoung, all, allFree, allYoung, lostAhead, lost, lostAheadHinted)
	for _, c := range []struct {
		what       string
		got, bound int
	}{
		{"with every probe failing", probes, linkFigures.probes.stated},
		{"with every probe failing, under forged records far ahead", probesAhead, probes + 2},
		{"with every probe failing and the handshakes lost until a forged record far ahead brought a request forward", probesFree, probes + 2},
		{"with every probe failing and the handshakes lost while the seek is young, under forged records far ahead", probesYoung, probes + 2},
		{"with every confirmation and every probe failing, under forged hints, unknown tags and records far ahead", all, confirmations + probes},
		{"with every confirmation and every probe failing and the handshakes lost until a forged record far ahead brought a request forward", allFree, confirmations + probes},
		{"with every confirmation and every probe failing and the handshakes lost while the seek is young", allYoung, confirmations + probes},
		{"with a channel held and every later handshake lost", lost, linkFigures.lost.stated},
		{"with a channel held and every later handshake lost, under forged records far ahead", lostAhead, linkFigures.lostHinted.stated},
		{"with a channel held and every later handshake lost, under forged records far ahead and forged hints", lostAheadHinted, linkFigures.lostHinted.stated},
	} {
		if c.got > c.bound {
			t.Errorf("%s the first end started %d handshakes, want at most %d", c.what, c.got, c.bound)
		}
	}
	if probes < 100 || lost < 70 || lostAhead < lost+20 {
		t.Errorf("the party drew %d, %d and %d handshakes: the schedules do not work the steps, or the forged records brought no request forward", probes, lost, lostAhead)
	}
}

// A hint at an end that has been seeking beside its channel for eight
// rekey timeouts brings the next request forward as a record refused as too
// far ahead does there, on the one allowance. A party on the path that
// forges one every resend interval, at an end that holds a channel and
// whose later handshakes are all lost, gets one request in about eight
// rekey timeouts, where the request step alone gives one in about eleven:
// what forged hints get at an end that holds no channel, and no more. And
// in the schedules of the test above, where it makes every probe fail, it
// draws nothing beyond what the probe step allows: whether it lets the
// handshakes succeed, loses them until a hint has brought a request
// forward, or loses them until the seek is old enough for one.
//
// The figures are handshakes started by one end in a thousand rekey
// timeouts.
func TestLinkHintBesideAChannelEveryResendIntervalBringsNoMoreThanTheAllowance(t *testing.T) {
	const span = 1000 * linkTimeout
	run := func(p pathParty) int { return p.handshakes(t, span) }
	probes := run(pathParty{probes: true, junk: true})
	probesHinted := run(pathParty{probes: true, junk: true, hints: true})
	probesFree := run(pathParty{probes: true, junk: true, hints: true, whileFree: true})
	probesYoung := run(pathParty{probes: true, junk: true, hints: true, whileYoung: true})
	lost := run(pathParty{probes: true, junk: true, afterFirst: true})
	lostHinted := run(pathParty{probes: true, junk: true, afterFirst: true, hints: true})
	t.Logf("handshakes of one end in %d rekey timeouts, under forged hints: every probe failing %d (without them %d), with the handshakes lost until a hint brought a request forward %d, and lost while the seek is young %d; a channel held and every later handshake lost %d (without them %d)",
		span/linkTimeout, probesHinted, probes, probesFree, probesYoung, lostHinted, lost)
	for _, c := range []struct {
		what       string
		got, bound int
	}{
		{"with every probe failing, under forged hints", probesHinted, probes + 2},
		{"with every probe failing and the handshakes lost until a forged hint brought a request forward", probesFree, probes + 2},
		{"with every probe failing and the handshakes lost while the seek is young, under forged hints", probesYoung, probes + 2},
		{"with a channel held and every later handshake lost, under forged hints", lostHinted, linkFigures.lostHinted.stated},
	} {
		if c.got > c.bound {
			t.Errorf("%s the first end started %d handshakes, want at most %d", c.what, c.got, c.bound)
		}
	}
	if lostHinted < lost+20 {
		t.Errorf("with a channel held and every later handshake lost, forged hints drew %d handshakes and none %d: the hints brought no request forward beside the channel", lostHinted, lost)
	}
}

// probeCostFigures are the records that SPEC.md section 13, "Limits",
// states each end of an idle pair seals in an hour while a frame with an
// unknown tag reaches both ends every second: with every genuine frame
// held back 7.2 seconds, and on a path that holds nothing back; and with
// every genuine frame held back 7.2 seconds and a MaxSkip of 60, whose
// quarter a probe's count reaches. For each of the last two, the most
// records an end sealed within any one rekey timeout.
var probeCostFigures = struct{ held, prompt, heldAtTheQuarter, heldWindow, heldAtTheQuarterWindow uint64 }{
	held: 3600, prompt: 240, heldAtTheQuarter: 3720, heldWindow: 30, heldAtTheQuarterWindow: 32,
}

// mostInAWindow returns the most of the given times, in order, that lie in
// one half-open window [w, w+d): a window that holds the most can always
// begin at one of the times.
func mostInAWindow(times []time.Time, d time.Duration) int {
	most, j := 0, 0
	for i := range times {
		for j < len(times) && times[j].Before(times[i].Add(d)) {
			j++
		}
		most = max(most, j-i)
	}
	return most
}

// What probes cost in sequence numbers. A frame with an unknown tag starts
// one probe per rekey timeout, which on a path that holds nothing back is
// one echo, and one ready at the peer. A party that also holds every frame
// back for a little less than a quarter of a rekey timeout has the ready
// arrive when the probe has sealed all its resends, and the peer seal a
// ready for each.
//
// The bound on what an end seals within any half-open span [t, t+T) of one
// rekey timeout follows from the rules, where the Ticks run at the times
// Wake reports and the path holds every frame back by the same time.
// Probes start at least a rekey timeout apart and seal their echoes at
// their resend times within half of one, so such a span overlaps at most
// two probes of the end's: a probe that starts exactly a rekey timeout
// after the last is outside the span that the last began, which a closed
// span would not leave out. The resend times of those two that fall in it
// are at most ceil(T / (2 r)) together. Each of the two makes at most one
// resend more when a record of the peer's opens (rule 12), and only where
// its count has reached a quarter of MaxSkip. The readies answer the peer's
// echoes as they arrive, and on a path that holds every frame back by the
// same time the peer's echoes of one span arrive in one span: as many
// again. So an end seals at most 2 ceil(T / (2 r)) records in any such span
// where the count of no probe reaches the quarter, and four more where it
// does. A late Tick or a delay that varies can add to that
// (TestLinkProbesOnAPathThatHoldsFramesBackExceedTheBoundWithLateTicksOrAVaryingDelay). With MaxSkip at 64 the
// count of these probes, each answered, stays below the quarter; with 60 the
// quarter is the fifteen echoes of a probe, which reach it.
//
// Every record arrives, every probe passes, and the pair stays on its
// channel.
func TestLinkProbesOnAPathThatHoldsFramesBackSealAnEchoAndAReadyPerResendInterval(t *testing.T) {
	const span = time.Hour
	tries := uint64(linkTimeout / (2 * linkResend))
	for _, c := range []struct {
		hold   time.Duration
		skip   uint
		want   uint64
		each   uint64 // records an end seals per rekey timeout, on average
		window uint64 // the most an end seals within one rekey timeout
	}{
		{0, 0, probeCostFigures.prompt, 2, 2},
		{7200 * time.Millisecond, 0, probeCostFigures.held, 2 * tries, probeCostFigures.heldWindow},
		{7200 * time.Millisecond, 4 * uint(tries), probeCostFigures.heldAtTheQuarter, 2*tries + 1, probeCostFigures.heldAtTheQuarterWindow},
	} {
		n := newLinkSim(t)
		for _, e := range []*simEnd{n.a, n.b} {
			e.options = func(o LinkOptions) LinkOptions {
				o.Channel.MaxSkip = c.skip
				return o
			}
		}
		n.start()
		n.settleWithin("first channel", linkTimeout)
		n.run(linkTimeout)
		a, b := n.a, n.b
		tag := a.l.Status().Tag
		n.fate = func(*simFrame) (bool, time.Duration) { return false, c.hold }
		junk := make([]byte, 40)
		junk[0] = 0xee
		fromA, fromB := a.l.Status().NextSequence, b.l.Status().NextSequence
		// When each end sealed each record it sent on its channel: the Link
		// sends no record of its channel twice.
		times := map[*simEnd][]time.Time{}
		n.sent = func(f *simFrame) {
			if _, _, _, _, ok := recordHeader(f.data); ok {
				times[f.from] = append(times[f.from], n.now)
			}
		}
		for end := n.now.Add(span); n.now.Before(end); n.run(linkResend) {
			n.receive(a, junk)
			n.receive(b, junk)
		}
		sa, sb := a.l.Status(), b.l.Status()
		sealedA, sealedB := sa.NextSequence-fromA, sb.NextSequence-fromB
		t.Logf("every frame held back %v: the ends sealed %d and %d records in %v, %d and %d per rekey timeout", c.hold, sealedA, sealedB, span, sealedA/uint64(span/linkTimeout), sealedB/uint64(span/linkTimeout))
		if sa.Tag != tag || sb.Tag != tag || sa.Epoch != 0 || a.count(LinkStalled)+b.count(LinkStalled) != 0 {
			t.Fatalf("held %v: the pair did not stay on its channel: %s; events %v and %v", c.hold, n.describe(), a.events, b.events)
		}
		if sealedA != c.want || sealedB != c.want {
			t.Errorf("held %v: the ends sealed %d and %d records in %v, and the specification states %d", c.hold, sealedA, sealedB, span, c.want)
		}
		if per := c.each * uint64(span/linkTimeout); sealedA != per || sealedB != per {
			t.Errorf("held %v: the ends sealed %d and %d records, want %d per rekey timeout", c.hold, sealedA, sealedB, c.each)
		}
		// The bound the rules give for one rekey timeout, and what the
		// schedule drew in the window that holds the most.
		quarter := a.l.maxSkip / linkEchoResendShare
		bound := 2 * tries
		if quarter <= tries {
			bound += 4
		}
		windowA, windowB := uint64(mostInAWindow(times[a], linkTimeout)), uint64(mostInAWindow(times[b], linkTimeout))
		t.Logf("held %v, MaxSkip %d: the most the ends sealed within one rekey timeout is %d and %d (bound %d)", c.hold, a.l.maxSkip, windowA, windowB, bound)
		if uint64(len(times[a])) != sealedA || uint64(len(times[b])) != sealedB {
			t.Fatalf("held %v: the ends sent %d and %d records and sealed %d and %d: the times do not cover them", c.hold, len(times[a]), len(times[b]), sealedA, sealedB)
		}
		if windowA > bound || windowB > bound {
			t.Errorf("held %v: the ends sealed %d and %d records within one rekey timeout, more than the %d the rules allow", c.hold, windowA, windowB, bound)
		}
		if windowA != c.window || windowB != c.window {
			t.Errorf("held %v: the ends sealed at most %d and %d records within one rekey timeout, and the specification states %d", c.hold, windowA, windowB, c.window)
		}
	}
}

// probeWindowFigures are what SPEC.md section 13, "Limits", states of
// probeWindowHours hours of the schedule of the test above, each with its
// own draws, with MaxSkip at its default, where the bound it gives does not
// apply: one Tick in sixty run 50 to 300 milliseconds after the time Wake
// reported; and Ticks on time with each frame held back by a time drawn
// from 7.15 to 7.25 seconds, and from 5.5 to 7.5. For each, the most records
// an end sealed within one rekey timeout of the channel the pair began the
// hour on, in any of those hours; for the late Ticks also the hours in which
// a probe failed.
var probeWindowFigures = struct{ late, lateFailed, spreadNarrow, spreadWide int }{late: 33, lateFailed: 7, spreadNarrow: 31, spreadWide: 32}

// probeWindowHours is the number of hours, each with its own draws, that
// the figures of probeWindowFigures are taken over.
const probeWindowHours = 8

// probeWindowSchedule runs the schedule of
// TestLinkProbesOnAPathThatHoldsFramesBackSealAnEchoAndAReadyPerResendInterval
// for an hour, with each frame held back by hold and up to spread longer,
// and with one Tick in lateOneIn, where it is not zero, run 50 to 300
// milliseconds after the time Wake reports, as by a process that was not
// scheduled then, all drawn from a source seeded with seed. It returns the
// most records an end sealed within one half-open span of a rekey timeout
// on the channel the pair began on, the most within one closed span, and
// whether the pair stayed on that channel with no probe failing. The
// simulation is strict, so the limit of rule 12 on unanswered echoes is
// held at every step.
func probeWindowSchedule(t *testing.T, hold, spread time.Duration, lateOneIn int, seed uint64) (most, closed int, kept bool) {
	t.Helper()
	n := newLinkSim(t)
	n.strict = true
	n.label = fmt.Sprintf("held %v and up to %v longer, one Tick in %d late, seed %d: ", hold, spread, lateOneIn, seed)
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	a, b := n.a, n.b
	tag := a.l.Status().Tag
	rng := rand.New(rand.NewPCG(seed, 77))
	n.fate = func(*simFrame) (bool, time.Duration) {
		extra := hold
		if spread > 0 {
			extra += time.Duration(rng.Int64N(int64(spread)))
		}
		return false, extra
	}
	junk := make([]byte, 40)
	junk[0] = 0xee
	times := map[*simEnd][]time.Time{}
	n.sent = func(f *simFrame) {
		if _, sealedOn, _, _, ok := recordHeader(f.data); ok && sealedOn == tag {
			times[f.from] = append(times[f.from], n.now)
		}
	}
	late := 0
	for end := n.now.Add(time.Hour); n.now.Before(end); n.run(linkResend) {
		for _, e := range []*simEnd{a, b} {
			if n.now.Before(e.pausedUntil) {
				continue
			}
			n.receive(e, junk)
			if lateOneIn == 0 || rng.IntN(lateOneIn) != 0 {
				continue
			}
			// The Tick that Wake asks for within the next resend interval
			// runs late.
			if wake := e.l.Wake(); !wake.IsZero() && wake.After(n.now) && !wake.After(n.now.Add(linkResend)) {
				e.pausedUntil = wake.Add(50*time.Millisecond + time.Duration(rng.Int64N(int64(250*time.Millisecond))))
				late++
			}
		}
	}
	if lateOneIn != 0 && late == 0 {
		t.Fatalf("%sno Tick ran late", n.label)
	}
	sa, sb := a.l.Status(), b.l.Status()
	kept = sa.Tag == tag && sb.Tag == tag && a.count(LinkStalled)+b.count(LinkStalled) == 0
	most = max(mostInAWindow(times[a], linkTimeout), mostInAWindow(times[b], linkTimeout))
	closed = max(mostInAClosedWindow(times[a], linkTimeout), mostInAClosedWindow(times[b], linkTimeout))
	return most, closed, kept
}

// mostInAClosedWindow returns the most of the given times, in order, that
// lie in one closed window [w, w+d].
func mostInAClosedWindow(times []time.Time, d time.Duration) int {
	most, j := 0, 0
	for i := range times {
		for j < len(times) && !times[j].After(times[i].Add(d)) {
			j++
		}
		most = max(most, j-i)
	}
	return most
}

// The bound of the test above on what an end seals within one rekey timeout
// holds for Ticks run at the times Wake reports, on a path that holds every
// frame back by the same time. A Tick that runs late puts the resends after
// it later, and a delay that varies moves the arrivals of the peer's echoes,
// so that a span of one rekey timeout can hold more of both than the bound
// counts. The schedules here are those of SPEC.md section 13, "Limits":
// one Tick in sixty run 50 to 300 milliseconds late, and each frame held
// back by a time drawn from 7.15 to 7.25 seconds and from 5.5 to 7.5, with
// MaxSkip at its default, each for probeWindowHours hours with draws of
// their own. Each exceeds the bound and gives the figures the
// specification states. On that path a late Tick at either end can also
// make a probe fail; the
// strict simulation holds both ends to the limit of rule 12 on unanswered
// echoes at every step, whatever the Ticks do.
func TestLinkProbesOnAPathThatHoldsFramesBackExceedTheBoundWithLateTicksOrAVaryingDelay(t *testing.T) {
	tries := int(linkTimeout / (2 * linkResend))
	bound := 2 * tries
	for _, c := range []struct {
		what         string
		hold, spread time.Duration
		lateOneIn    int
		want, failed int
	}{
		{"one Tick in sixty late", 7200 * time.Millisecond, 0, 60, probeWindowFigures.late, probeWindowFigures.lateFailed},
		{"held 7.15 to 7.25 seconds", 7150 * time.Millisecond, 100 * time.Millisecond, 0, probeWindowFigures.spreadNarrow, 0},
		{"held 5.5 to 7.5 seconds", 5500 * time.Millisecond, 2 * time.Second, 0, probeWindowFigures.spreadWide, 0},
	} {
		most, failed := 0, 0
		for seed := range uint64(probeWindowHours) {
			got, _, kept := probeWindowSchedule(t, c.hold, c.spread, c.lateOneIn, seed)
			most = max(most, got)
			if !kept {
				failed++
			}
		}
		t.Logf("%s, %d hours: the most records an end sealed within one rekey timeout is %d, and the bound for Ticks on time and a fixed delay is %d; a probe failed in %d of the hours", c.what, probeWindowHours, most, bound, failed)
		if most <= bound {
			t.Errorf("%s: the ends sealed at most %d records within one rekey timeout, within the bound of %d: the schedule does not show what the specification says it does", c.what, most, bound)
		}
		if most != c.want || failed != c.failed {
			t.Errorf("%s: the ends sealed at most %d records within one rekey timeout, and a probe failed in %d of the %d hours; the specification states %d and %d", c.what, most, failed, probeWindowHours, c.want, c.failed)
		}
	}
}
