// SPDX-License-Identifier: Apache-2.0

package record

import (
	"math/rand/v2"
	"testing"
	"time"
)

// timedParty is a party on the path that times what it forges. It holds no
// key. Where pathParty forges a hint every resend interval, and so spends
// the one request a hint may bring forward in eight rekey timeouts at a
// moment when no request is waiting, this one forges a hint, or a record far
// ahead, only when it moves a request: the end seeks, has no attempt, its
// next request is some way off, no delay of a channel given up stands in the
// way, and the allowance is whole. It loses a handshake so that the attempt
// dies when the allowance is whole again, and forges the hint then.
//
// It reads the Links' timers, which a real party would have to infer from
// the handshakes it sees. Genuine hints never arrive.
type timedParty struct {
	name string
	// stream names the jitter stream both ends draw their delays from
	// (linkSim.stream).
	stream string
	// both: the party works both ends. Otherwise it works the first, and
	// every handshake of the second is lost.
	both bool
	// confirmations: of every channel a worked end starts, all that the end
	// seals after its attempt's echo is lost, so that the responder's
	// confirmation fails and the channel is given up at both ends.
	confirmations bool
	// spare: with confirmations, a channel is let be when every worked end
	// could start a probe within a rekey timeout of its first record: the
	// party then makes that probe fail instead.
	spare bool
	// probes: a frame with an unknown tag reaches a worked end every resend
	// interval while it holds a channel and does not seek, and while a
	// worked end runs a probe every frame of the channel it probes is lost.
	probes bool
	// alternate: every other handshake of a worked end is lost.
	alternate bool
	// all: every handshake of a worked end is lost.
	all bool
	// refuses: the second end is configured with other options, its
	// handshakes arrive, and it refuses the first end's.
	refuses bool
	// hints: a forged hint reaches a worked end that holds no channel when
	// it moves a request, and a handshake of such an end is lost when a hint
	// will be let bring a request forward within slack of the attempt's end.
	hints bool
	slack time.Duration
	// ahead: a forged record far ahead on its channel reaches a worked end
	// that has been seeking beside that channel for eight rekey timeouts,
	// when it moves a request.
	ahead bool
	// besideHints: with ahead, what reaches the end then is a forged hint
	// in place of the record, which rule 13 lets do there what the record
	// does.
	besideHints bool
	// waits: a handshake of a worked end that holds no channel is lost, and
	// a hint to it held back, while its peer still has the request of a
	// channel given up to make.
	waits bool
	// application, when set, is given the simulation before it starts, to
	// have the applications of the two ends answer the requests of their
	// Links other than at once (linkSim.answers).
	application func(n *linkSim)
}

// timedView is what the party reads of one end.
type timedView struct {
	s                              LinkStatus
	need, held, forward, seekSince time.Time
	probeAllowed                   time.Time
	wanted                         bool
}

func timedLook(e *simEnd) timedView {
	if e.l == nil {
		// The end has not started yet.
		return timedView{}
	}
	v := timedView{s: e.l.Status()}
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	v.need, v.held, v.forward, v.seekSince = e.l.nextNeed, e.l.heldUntil, e.l.broughtForward, e.l.seekSince
	v.probeAllowed, v.wanted = e.l.probeAllowed, e.l.wanted
	return v
}

// handshakes runs a pair against the party for d and returns the
// new-channel handshakes each end started, with the simulation. The
// simulation is strict, except against an end that refuses, whose options
// are not the test's own.
func (p timedParty) handshakes(t *testing.T, d time.Duration) (first, second int, n *linkSim) {
	t.Helper()
	n = newLinkSim(t)
	n.strict = !p.refuses
	n.label = p.name + ": "
	n.stream = p.stream
	if p.application != nil {
		p.application(n)
	}
	ea, eb := n.a, n.b
	if p.refuses {
		eb.options = func(o LinkOptions) LinkOptions {
			o.Driver.AAD = []byte("other")
			return o
		}
	}
	worked := func(e *simEnd) bool { return e == ea || p.both }
	const ceiling = linkBackoffCap * linkTimeout
	// free reports whether a hint or a record may bring a request forward
	// at the given time.
	free := func(v timedView, at time.Time) bool {
		return v.forward.IsZero() || !at.Before(v.forward.Add(ceiling))
	}
	// owes reports whether the end holds no channel and the request that a
	// channel given up delays is still to be made.
	owes := func(v timedView) bool {
		return !v.s.Up && v.s.Seeking && !v.s.Attempt && !v.wanted && v.need.After(n.now) && v.need.Equal(v.held)
	}
	initiator := map[ChannelTag]*simEnd{}
	spared := map[ChannelTag]bool{}
	sealed := map[ChannelTag]int{}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		e := f.from
		switch f.kind {
		case pathHint:
			return true, 0
		case pathHandshake:
			if !worked(e) {
				return !p.refuses, 0
			}
			v, w := timedLook(e), timedLook(e.peer)
			switch {
			case p.all, p.alternate && e.handshakes%2 == 0:
				return true, 0
			case p.probes && worked(e.peer) && w.s.Probing:
				// The peer's probe is about to fail and begin a seek.
				return true, 0
			case p.hints && !p.refuses && !v.s.Up && free(v, n.now.Add(linkTimeout+p.slack)):
				// Against a peer that refuses there is nothing to lose it
				// for: the refusal ends the attempt at once and leaves the
				// longest wait there is.
				return true, 0
			case p.waits && !v.s.Up && owes(w):
				return true, 0
			}
			return false, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		if p.probes {
			for _, x := range []*simEnd{ea, eb} {
				if s := x.l.Status(); worked(x) && s.Probing && s.Tag == tag {
					return true, 0
				}
			}
		}
		if f.isAnswer() || f.data[ChannelTagSize] == frameRefusal {
			return false, 0
		}
		if _, known := initiator[tag]; !known {
			initiator[tag] = e
			soon := true
			for _, x := range []*simEnd{ea, eb} {
				if worked(x) && timedLook(x).probeAllowed.After(n.now.Add(linkTimeout)) {
					soon = false
				}
			}
			spared[tag] = p.spare && p.probes && soon
		}
		if !p.confirmations || spared[tag] || initiator[tag] != e || !worked(e) {
			return false, 0
		}
		sealed[tag]++
		return sealed[tag] != 1, 0
	}
	n.start()
	junk := make([]byte, 40)
	junk[0] = 0xee
	rng := rand.New(rand.NewPCG(1, 0x74696d65))
	// worth is how far off a request has to be for the party to spend the
	// allowance on it. Against a peer that refuses, every wait is eight to
	// twelve rekey timeouts from the request that the refused attempt
	// answered, and the allowance is whole again eight after a hint: a hint
	// forged then would move a request that is at most four rekey timeouts
	// off, and the party would draw one request per eight rekey timeouts.
	// It draws more by leaving that request to come by itself and forging
	// the hint after its refusal, with the whole wait ahead: two requests
	// per delay drawn.
	worth := 2 * linkResend
	if p.refuses {
		worth = ceiling / 2
	}
	for end := n.now.Add(d); n.now.Before(end); n.run(linkResend) {
		for _, e := range []*simEnd{ea, eb} {
			if !worked(e) {
				continue
			}
			v, w := timedLook(e), timedLook(e.peer)
			// moves: a hint or a record that arrives at this moment brings a
			// request forward.
			moves := v.s.Seeking && !v.s.Attempt && v.need.Sub(n.now) > worth && !n.now.Before(v.held) && free(v, n.now)
			if p.hints && !v.s.Up && moves && !(p.waits && owes(w)) {
				n.arrive(&simFrame{at: n.now, from: e.peer, to: e, kind: pathHint})
			}
			if p.probes && v.s.Up && !v.s.Seeking {
				n.receive(e, junk)
			}
			if p.ahead && v.s.Up && moves && !n.now.Before(v.seekSince.Add(ceiling)) {
				if p.besideHints {
					n.arrive(&simFrame{at: n.now, from: e.peer, to: e, kind: pathHint})
				} else {
					n.receive(e, forgedAhead(e, rng))
				}
			}
		}
	}
	return ea.handshakes, eb.handshakes, n
}

// A party on the path that times its forged hints and forged records draws
// more handshakes with them than it draws without: each one that brings a
// request forward is a handshake the delays would have made later, and it
// may do so once in eight rekey timeouts. So the three sources add. The
// request step and the confirmation step admit what failing confirmations
// and lost handshakes draw, which is most when every other handshake is
// lost: the channels given up are then more than eight rekey timeouts
// apart, the confirmation step stays at its start, and each lost attempt is
// charged to the request step. The probe step admits two failed probes in
// thirteen rekey timeouts, each of which begins a seek that asks at once.
// And a hint, or a record far ahead, brings one request forward per eight
// rekey timeouts. No schedule here draws more than the three together, and
// the one that works all three draws most of it.
//
// The figures are handshakes started by the first end in a thousand rekey
// timeouts. Each schedule draws the figure that "Limits" states for it
// (linkFigures) from the simulation's own jitter stream, and one within
// the range stated there from every other stream it is run with.
func TestLinkTimedHintsAndRecordsAddTheRequestsTheyBringForward(t *testing.T) {
	f := linkFigures
	// The most each source gives over the draws.
	ladderMost, probesMost := f.ladder.most, f.probes.most
	type row struct {
		what       string
		figure     linkFigure
		got, bound int
		// more is what the row has to draw at least: more than the schedule
		// it is compared with, by what the forged inputs add.
		more int
	}
	var ranges figureRanges
	defer ranges.exact(t)
	for _, stream := range figureStreams() {
		run := func(p timedParty) int {
			p.stream = stream
			got, _, _ := p.handshakes(t, linkFigureSpan)
			return got
		}
		confirmations := run(timedParty{name: "confirmations", confirmations: true})
		ladder := run(timedParty{name: "confirmations, every other handshake lost", confirmations: true, alternate: true})
		ladderHinted := run(timedParty{name: "confirmations, every other handshake lost, hints", confirmations: true, alternate: true, hints: true})
		probes := run(timedParty{name: "probes", probes: true})
		probesLost := run(timedParty{name: "probes, every other handshake lost", probes: true, alternate: true})
		probesAhead := run(timedParty{name: "probes, every other handshake lost, records ahead", probes: true, alternate: true, ahead: true})
		probesBeside := run(timedParty{name: "probes, every other handshake lost, hints beside the channel", probes: true, alternate: true, ahead: true, besideHints: true})
		lost := run(timedParty{name: "every handshake lost", all: true})
		lostHinted := run(timedParty{name: "every handshake lost, hints", all: true, hints: true})
		refused := run(timedParty{name: "refused", refuses: true})
		refusedHinted := run(timedParty{name: "refused, hints", refuses: true, hints: true})
		all := run(timedParty{name: "confirmations, probes, hints", confirmations: true, probes: true, hints: true, ahead: true, slack: 2 * linkTimeout})
		allBeside := run(timedParty{name: "confirmations, probes, hints, hints beside the channel", confirmations: true, probes: true, hints: true, ahead: true, besideHints: true, slack: 2 * linkTimeout})
		rows := []row{
			{"with every confirmation failing", f.confirmations, confirmations, ladderMost, 100},
			{"with every confirmation failing and every other handshake lost", f.ladder, ladder, ladderMost, confirmations + 20},
			{"with every confirmation failing and every other handshake lost, under timed hints", f.ladderHinted, ladderHinted, ladderMost + partyForward, ladder + 60},
			{"with every probe failing", f.probes, probes, probesMost, 100},
			{"with every probe failing and every other handshake lost", f.probesLost, probesLost, ladderMost + probesMost, probes + 10},
			{"with every probe failing and every other handshake lost, under timed records far ahead", f.probesAhead, probesAhead, ladderMost + probesMost + partyForward, probesLost + 30},
			{"with every probe failing and every other handshake lost, under timed hints beside the channel", f.probesBeside, probesBeside, ladderMost + probesMost + partyForward, probesLost + 30},
			{"with every handshake lost", f.lost, lost, ladderMost, 70},
			{"with every handshake lost, under timed hints", f.lostHinted, lostHinted, ladderMost + partyForward, lost + 25},
			{"against a peer that refuses", f.refused, refused, ladderMost, 90},
			{"against a peer that refuses, under timed hints", f.refusedHinted, refusedHinted, ladderMost + partyForward, refused + 80},
			{"with every confirmation and every probe failing, under timed hints", f.worst, all, partyLadder + partyProbes + partyForward, confirmations + probes + 60},
			{"with every confirmation and every probe failing, under timed hints, beside the channel too", f.worst, allBeside, partyLadder + partyProbes + partyForward, confirmations + probes + 60},
		}
		for _, c := range rows {
			t.Logf("%s%-90s %4d handshakes in %d rekey timeouts (bound %d)", stream, c.what, c.got, linkFigureSpan/linkTimeout, c.bound)
			ranges.holds(t, c.figure, c.what, stream, c.got)
			if c.got > c.bound {
				t.Errorf("%s%s the first end started %d handshakes, want at most %d", stream, c.what, c.got, c.bound)
			}
			if c.got < c.more {
				t.Errorf("%s%s the first end started %d handshakes, fewer than %d: the schedule does not work the steps, or what it forges brings no request forward", stream, c.what, c.got, c.more)
			}
		}
	}
}

// The same party at both ends draws from each end no more than the three
// sources give together, and from the pair no more than twice that. It lets
// a channel be when both ends can be made to probe it, loses a handshake
// while the other end still has the request of a channel given up to make,
// and forges its hints as above.
//
// The figures are handshakes started by both ends in a thousand rekey
// timeouts. What the pair draws changes with the delays drawn more than
// any figure of one end: the range that "Limits" states is held over the
// jitter streams, and the figure it states for each end in one run.
func TestLinkTimedPartyAtBothEndsDrawsNoMoreThanTwiceTheSourcesOfOne(t *testing.T) {
	f := linkFigures
	bound := partyLadder + partyProbes + partyForward
	var ranges figureRanges
	defer ranges.exact(t)
	for _, stream := range figureStreams() {
		p := timedParty{name: "both ends", stream: stream, both: true, confirmations: true, spare: true, probes: true, hints: true, ahead: true, waits: true, slack: 2 * linkTimeout}
		first, second, n := p.handshakes(t, linkFigureSpan)
		t.Logf("%sa party that works both ends: %d and %d handshakes, %d for the pair in %d rekey timeouts (bound %d); probes failed %d and %d, channels were given up %d and %d times",
			stream, first, second, first+second, linkFigureSpan/linkTimeout, 2*bound, n.a.count(LinkStalled), n.b.count(LinkStalled), n.a.count(LinkDown), n.b.count(LinkDown))
		ranges.holds(t, f.pair, "the pair, with both ends worked", stream, first+second)
		if stream == "" && (first != f.pairFirst || second != f.pairNext) {
			t.Errorf("the ends started %d and %d handshakes, and the figures stated for this run are %d and %d", first, second, f.pairFirst, f.pairNext)
		}
		if first > bound || second > bound {
			t.Errorf("%sthe ends started %d and %d handshakes, want at most %d each", stream, first, second, bound)
		}
	}
}
