// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// lazyApplication is one manner in which the applications of a simulation
// answer the requests of their Links other than at once.
type lazyApplication struct {
	name string
	set  func(n *linkSim, rng *rand.Rand)
}

// lazyApplications are the manners the tests of a party on the path run
// with. Each is given a stream of draws of its own.
func lazyApplications() []lazyApplication {
	// nextRepeat is when the Link of e next repeats the request that stands.
	nextRepeat := func(e *simEnd) time.Time {
		e.l.mu.Lock()
		defer e.l.mu.Unlock()
		return e.l.nextNeed
	}
	return []lazyApplication{
		{"late by up to three rekey timeouts", func(n *linkSim, rng *rand.Rand) {
			n.answers = func(e *simEnd) bool {
				if e.answerAt.IsZero() {
					e.answerAt = n.now.Add(time.Duration(rng.Int64N(int64(3 * linkTimeout))))
				}
				return false
			}
		}},
		{"just before a repeat, or not at all", func(n *linkSim, rng *rand.Rand) {
			n.answers = func(e *simEnd) bool {
				if rng.IntN(2) != 0 {
					e.answerAt = nextRepeat(e).Add(-time.Nanosecond)
				}
				return false
			}
		}},
		{"every other request at once", func(n *linkSim, rng *rand.Rand) {
			turn := map[*simEnd]int{}
			n.answers = func(e *simEnd) bool {
				turn[e]++
				return turn[e]%2 == 0
			}
		}},
		{"its word that it cannot, then a start", func(n *linkSim, rng *rand.Rand) {
			n.answers = func(e *simEnd) bool {
				e.canInitiate = false
				n.initiate(e)
				e.canInitiate = true
				if e.answerAt.IsZero() {
					e.answerAt = n.now.Add(time.Duration(rng.Int64N(int64(linkTimeout))))
				}
				return false
			}
		}},
		{"late, and starts nobody asked for", func(n *linkSim, rng *rand.Rand) {
			n.lateUnasked = true
			n.answers = func(e *simEnd) bool {
				// Another start is always to come, asked for or not.
				e.answerAt = n.now.Add(time.Duration(rng.Int64N(int64(2 * linkTimeout))))
				return rng.IntN(3) == 0
			}
		}},
	}
}

// An application that answers the requests of its Link late, not at all,
// every other time, with its word that it cannot and a start after it, or
// with starts nobody asked for gets a party on the path no handshake that
// an application answering at once does not give it: under every schedule of
// the timed party, the first end starts no more handshakes in a thousand
// rekey timeouts than the most that "Limits" states for that schedule
// (linkFigures), and the pair no more than the most stated for the pair. A
// request that stands is repeated, and a repeat is the same request: it
// doubles nothing and admits the one attempt the request admitted. The
// simulation is strict, so every repeat is held to the delay the request
// drew and every start to the rules on starts.
func TestLinkLazyApplicationsDrawNoMoreHandshakesThanPromptOnes(t *testing.T) {
	f := linkFigures
	rows := []struct {
		p      timedParty
		figure linkFigure
	}{
		{timedParty{name: "confirmations", confirmations: true}, f.confirmations},
		{timedParty{name: "confirmations, every other handshake lost", confirmations: true, alternate: true}, f.ladder},
		{timedParty{name: "confirmations, every other handshake lost, hints", confirmations: true, alternate: true, hints: true}, f.ladderHinted},
		{timedParty{name: "probes", probes: true}, f.probes},
		{timedParty{name: "probes, every other handshake lost", probes: true, alternate: true}, f.probesLost},
		{timedParty{name: "probes, every other handshake lost, records ahead", probes: true, alternate: true, ahead: true}, f.probesAhead},
		{timedParty{name: "every handshake lost", all: true}, f.lost},
		{timedParty{name: "every handshake lost, hints", all: true, hints: true}, f.lostHinted},
		{timedParty{name: "confirmations, probes, hints", confirmations: true, probes: true, hints: true, ahead: true, slack: 2 * linkTimeout}, f.worst},
	}
	streams := figureStreams()[:2]
	if testing.Short() {
		streams = streams[:1]
	}
	repeats := 0
	for _, application := range lazyApplications() {
		set := func(n *linkSim) { application.set(n, rand.New(rand.NewPCG(11, 0x7a7a))) }
		for _, row := range rows {
			for _, stream := range streams {
				p := row.p
				p.stream, p.application = stream, set
				p.name = application.name + ", " + p.name
				got, _, n := p.handshakes(t, linkFigureSpan)
				repeats += n.repeats
				t.Logf("%s%-90s %4d handshakes, where applications that answer at once give at most %d; the two ends were asked %d times, %d of them repeats", stream, p.name, got, row.figure.most, len(n.a.asked)+len(n.b.asked), n.repeats)
				if got > row.figure.most {
					t.Errorf("%s%s: the first end started %d handshakes, more than the %d that applications which answer at once give at most", stream, p.name, got, row.figure.most)
				}
			}
		}
		p := timedParty{name: application.name + ", both ends", application: set, both: true, confirmations: true, spare: true, probes: true, hints: true, ahead: true, waits: true, slack: 2 * linkTimeout}
		first, second, n := p.handshakes(t, linkFigureSpan)
		repeats += n.repeats
		t.Logf("%-90s %d and %d handshakes, where applications that answer at once give the pair at most %d", p.name, first, second, f.pair.most)
		if first+second > f.pair.most {
			t.Errorf("%s: the pair started %d handshakes, more than the %d that applications which answer at once give at most", p.name, first+second, f.pair.most)
		}
	}
	if repeats == 0 {
		t.Error("no request that stood unanswered was repeated: the schedules do not reach what they are for")
	}
}

// A request that the application never answers is repeated at the delay it
// drew and not at every call: over two hundred rekey timeouts, with every
// handshake of the peer lost, the Link asks no more often than once per
// request step as the request found it, also under a forged hint every
// quarter of a resend interval, which brings one request forward per eight
// rekey timeouts and no more. The request step stays where the request found
// it, the Link starts nothing by itself, and while it seeks it always has a
// time at which it is due. When the application answers at last and the
// path works, the pair is settled on one channel within two rekey timeouts.
func TestLinkRequestNobodyAnswersIsRepeatedAtItsDelayAndAnsweredLateSettles(t *testing.T) {
	for _, hints := range []bool{false, true} {
		n := newLinkSim(t)
		n.strict = true
		n.label = fmt.Sprintf("a request nobody answers, forged hints %v: ", hints)
		a, b := n.a, n.b
		n.answers = func(e *simEnd) bool { return e != a }
		n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
		n.start()
		const span = 200 * linkTimeout
		const ceiling = linkBackoffCap * linkTimeout
		for end := n.now.Add(span); n.now.Before(end); n.run(linkResend / 4) {
			if hints {
				n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
			}
			s := a.l.Status()
			if wake := a.l.Wake(); s.Seeking && !s.Attempt && (wake.IsZero() || wake.Sub(n.now) > ceiling+ceiling/2) {
				n.fatalf("the Link seeks, holds no attempt, and is next due in %v: more than the longest delay a request draws", wake.Sub(n.now))
			}
		}
		base := a.baseStep()
		short, least := 0, span
		for i := 1; i < len(a.asked); i++ {
			gap := a.asked[i].Sub(a.asked[i-1])
			least = min(least, gap)
			if gap < base {
				short++
			}
		}
		step, _ := a.steps()
		t.Logf("%sasked %d times in %v, %d of them repeats; the shortest time between two requests is %v, and %d came less than the request step of %v after the one before", n.label, len(a.asked), span, n.repeats, least, short, base)
		forward := int(span/ceiling) + 1
		if most := int(span/base) + forward + 1; len(a.asked) > most {
			t.Errorf("%sthe Link asked %d times in %v; one request per %v and one brought forward per %v make at most %d", n.label, len(a.asked), span, base, ceiling, most)
		}
		if short > forward || (!hints && short != 0) {
			t.Errorf("%s%d requests came less than %v after the one before; only a hint brings one forward, once per %v, which makes at most %d", n.label, short, base, ceiling, forward)
		}
		if n.repeats != len(a.asked)-1 {
			t.Errorf("%sof %d requests the simulation followed %d as repeats of the one that stood; all but the first are", n.label, len(a.asked), n.repeats)
		}
		if step != base || a.handshakes != 0 {
			t.Errorf("%safter %v of a request nobody answered the request step is %v, want %v as the request found it; the end started %d handshakes, want none", n.label, span, step, base, a.handshakes)
		}
		// The application answers from here on, and the path works.
		n.answers, n.fate = nil, nil
		took := n.staysSettled(n.label+"once the application answers", 2*linkTimeout)
		if a.handshakes != 1 {
			t.Errorf("%sthe end whose application answered at last started %d handshakes, want the one that its standing request admits", n.label, a.handshakes)
		}
		t.Logf("%ssettled %v after the application began to answer", n.label, took)
	}
}
