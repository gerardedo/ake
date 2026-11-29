// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// linkSearchResult is what one seeded run reports.
type linkSearchResult struct {
	// settle is how long after the network turned honest the pair settled
	// on one channel, to stay, and bound what the run allowed it.
	settle, bound time.Duration
	// handshakes is the number of new-channel handshakes both ends started,
	// and recovered the number of LinkRecovered events.
	handshakes, recovered int
	// ceiling says a request step or a probe step stood at its ceiling when
	// the network turned honest.
	ceiling bool
	// unasked counts the starts the application made without being asked.
	unasked unaskedStarts
	// forwarded is the number of requests that records refused as too far
	// ahead brought forward, hintedBeside the number that hints brought
	// forward at an end that seeks beside its channel, and lateReady says
	// the run held the schedule of a ready that comes late.
	forwarded, hintedBeside int
	lateReady               bool
	// beyondChecked counts the repeats that a record of the peer's drew for
	// a running probe whose nonce the simulation held to that probe's, and
	// beyondUnread those it could not hold so (linkSim.beyondChecked).
	beyondChecked, beyondUnread int
	// atDeath counts the hints that arrived at the moment an attempt was
	// destroyed unadopted.
	atDeath hintsAtDeath
	// lazy says the applications of the run did not answer every request at
	// once, and repeats counts the requests that stood unanswered and that
	// the simulation followed a Tick repeat. waited is the part of bound
	// that is the applications' and not the Links': the time, until the pair
	// settled, that a request was before an application unanswered.
	lazy    bool
	repeats int
	waited  time.Duration
	// direct counts the acts of the run that were bound as one attempt on
	// the script's own delays (linkSearchAttempt).
	direct int
	// spent counts the acts that came to rest with an end up, seeking and
	// at its share of unanswered echoes (linkSim.spent), each of which a
	// rekey of the channel then ended, and rekeyed is the longest that took
	// from the start of the rekey.
	spent   int
	rekeyed time.Duration
	// heldHint says the hint that arrives right after the channel is given
	// up in the last act was let bring the request forward, which it may do
	// only to the end of the delay that channel put on the request.
	heldHint bool
}

// How the application of one end answers the requests of its Link in the
// hostile phase of a run.
const (
	// answersAtOnce: with a handshake, or with its word that it cannot.
	answersAtOnce = iota
	// answersLate: up to two rekey timeouts after the request.
	answersLate
	// answersNever: every request is left standing.
	answersNever
	// answersEveryOther: every second request at once, the others not at all.
	answersEveryOther
	// answersCannotThenStarts: it says that it cannot start a handshake, and
	// starts one up to a rekey timeout later.
	answersCannotThenStarts
	// answersAsDrawn: at once, up to twenty resend intervals late, or not at
	// all, drawn at every request.
	answersAsDrawn
	answerManners
)

// forgedAhead returns a frame that carries the tag of the channel e uses and
// the header of a record in the direction and epoch e opens, numbered far
// past anything the peer sealed. Nothing in it authenticates.
func forgedAhead(e *simEnd, rng *rand.Rand) []byte {
	s := e.l.Status()
	direction := byte(directionI2R)
	if s.Initiator {
		direction = directionR2I
	}
	h := header(direction, s.ReceiveEpoch, 1<<40+rng.Uint64N(1<<20))
	frame := append(s.Tag[:], frameRecord)
	frame = append(frame, h[:]...)
	// A zero IV, then 24 random bytes for the ciphertext and the tag.
	frame = append(frame, make([]byte, recordIVSize)...)
	for range 24 {
		frame = append(frame, byte(rng.Uint32()))
	}
	return frame
}

// holdsCandidate reports whether the Link of e holds a candidate under tag.
func (e *simEnd) holdsCandidate(tag ChannelTag) bool {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	for _, c := range e.l.candidates {
		if c.tag == tag {
			return true
		}
	}
	return false
}

// holdsUntil reports whether the Link of e holds a channel under tag that
// it can still hold at the time at: its current channel, or its attempt
// while that lives, one rekey timeout from when the simulation saw it
// start.
func (e *simEnd) holdsUntil(tag ChannelTag, at time.Time) bool {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	if e.l.current != nil && e.l.current.tag == tag {
		return true
	}
	return e.l.attempt != nil && e.l.attempt.tag == tag && !e.attemptSince.IsZero() && at.Before(e.attemptSince.Add(linkTimeout))
}

// linkSearchBound is how long a pair may take, on an honest network, until
// it is settled on one channel to stay. It is taken at the moment it is
// asked for, from the two ends as they are then: the wait the pair has
// before it, one attempt, and a margin.
//
// The wait is the time until the first handshake that is sure to be started
// on the honest network. An end that seeks and can start one asks when its
// delay is over; with two such ends the earlier request counts, since the
// channel it makes ends the other's seek. Where no end seeks, the wait is
// for whatever may still make one seek. The cases are in the code.
//
// Where the rules give a time whatever went before, the bound uses the
// rule and what the simulation saw, not what the Link has scheduled: an
// attempt ends one rekey timeout after it started, a probe and a
// confirmation half of one after they started, and the request after a
// failed probe is made at once, or eight rekey timeouts after a hint or a
// record refused as too far ahead last brought a request forward beside a
// channel. What depends on everything that went before
// comes from the simulation too: the time of the next request, the delay
// drawn at the last one, the request step and the confirmation step are
// those the simulation keeps from the calls it saw (simEnd), and it holds
// the Link to them at every step (linkSim.asks, linkSim.observe). A delay
// the Link drew is not seen, so the bound takes the longest it can be. A
// Link that ran late against any of these would not be excused by its own
// timers. The count of records refused as too far ahead is the simulation's
// as well: it runs from the first such record the simulation saw refused
// with none opened since. Of the Link itself the bound reads its status,
// which end has the lower key, and the tag of an attempt in flight, to tell
// the frames that are on their way to it.
//
// One attempt is one rekey timeout, the longest an attempt lives. On an
// honest network the first attempt after the wait is adopted, so nothing
// waits for a second one: a second would come a whole request step later,
// up to twelve rekey timeouts, and no run is allowed that.
//
// The margin is half a rekey timeout. It covers what runs beside the wait
// and not after it: candidates and held handshakes that expire, a rekey
// that completes or is given up, an answered attempt of the lower-key end
// that keeps it from following the peer's until it dies, and the
// confirmation of the channel adopted. All of these end within one rekey
// timeout of their start, and the attempt's own time covers most of it.
//
// With leftovers set, frames that a hostile network held back are still on
// their way. The last of them can be the echo that makes an end adopt a
// channel its peer has given up, or the record that says the peer gave one
// up: either ends in a channel given up, at most half a rekey timeout after
// the frame arrives, and a request one confirmation step after that; and the
// adoption destroys the candidates of that end, so that a handshake its
// peer started meanwhile is lost and the peer asks again after that
// attempt and the delay drawn at its request. Or it
// is the refusal of a peer whose options differed when it sent it, which
// puts the next request eight rekey timeouts away, or leaves it at a later
// time that stood, which the wait of that end counts already. The wait is
// at least that long.
//
// Where one handshake is all that is left to happen, the rekey timeout and
// the margin have nothing to cover, and the bound is the wait and what the
// script itself delays (linkSearchAttempt).
func linkSearchBound(n *linkSim, leftovers bool) time.Duration {
	if d, ok := linkSearchAttempt(n); ok {
		return d
	}
	// request is the time until an end that seeks next asks for a
	// handshake: the delay to its next request, counted from the end of its
	// attempt if one is in flight. seeks says that request is sure to come.
	// perhaps is the time until an end may come to ask without being sure
	// to: a request that a passing probe can still call off; the rest of a
	// confirmation and the confirmation step, in case the confirmation
	// fails; the rest of a probe, whose failure is followed by a request at
	// once; the probe that records refused as too far ahead start a rekey
	// timeout after the first of them.
	type waits struct {
		seeks            bool
		request, perhaps time.Duration
		probe            time.Duration // until the limit on probes ends
		held             time.Duration // until a seek that a failed probe begins may ask
	}
	// rest is what is left of something that lasts d from since. One that
	// is overdue, at an end whose process was not running, is decided at
	// the next Tick or one resend interval after it.
	rest := func(since time.Time, d time.Duration) time.Duration {
		return max(since.Add(d).Sub(n.now), linkResend)
	}
	of := func(e *simEnd) (w waits) {
		l := e.l
		s := l.Status()
		switch {
		case s.Attempt:
			// The delay drawn at the last request counts from the end of the
			// attempt, and a later time that stood is kept.
			w.seeks, w.request = true, max(rest(e.attemptSince, linkTimeout)+e.drawHi, e.needHi.Sub(n.now))
		case s.Seeking:
			w.seeks, w.request = true, max(e.needHi.Sub(n.now), 0)
			// A request that is before the application unanswered is made
			// already. What the pair waits for is the application, and that
			// time is counted where it passes (linkSim.staysSettled), not
			// here: the time held for the end is that of the repeat, which
			// the answer does not wait for.
			if e.owes() {
				w.request = 0
			}
		}
		// An end that seeks beside a channel because a probe failed, and
		// not because its application asked, stops seeking when a later
		// probe passes: its request may never come.
		if w.seeks && s.Up && !e.rebuilt {
			w.seeks, w.perhaps = false, w.request
		}
		if s.Confirming {
			w.perhaps = max(w.perhaps, rest(e.confirmSince, linkTimeout/2)+e.confStep+e.confStep/2)
		}
		// The request of a seek that a failed probe begins is made at once,
		// or, where a hint or a record refused as too far ahead brought a
		// request forward beside a channel less than eight rekey timeouts
		// before, when those are over.
		w.held = max(e.besideWait().Sub(n.now), 0)
		if s.Probing {
			w.perhaps = max(w.perhaps, rest(e.probeSince, linkTimeout/2), w.held)
		}
		if s.Up && !e.tooFarAt.IsZero() {
			w.perhaps = max(w.perhaps, e.tooFarAt.Add(linkTimeout).Sub(n.now)+linkTimeout/2, w.held)
		}
		w.probe = max(s.ProbeAfter.Sub(n.now), 0)
		return w
	}
	a, b := of(n.a), of(n.b)
	var late time.Duration
	if leftovers {
		var refused time.Duration
		for _, f := range n.queue {
			late = max(late, due(f).Sub(n.now))
			// A refusal from a life of the peer whose options differed ends
			// the attempt it answers, and the request after it waits eight
			// rekey timeouts from then, whatever the peer's options are by
			// now. A later time that stood is kept, and is in the wait of
			// that end (of).
			if f.kind == pathRecord && len(f.data) == ChannelTagSize+1+linkRefusalMACSize && f.data[ChannelTagSize] == frameRefusal {
				// One that is overdue, at an end that was paused, arrives now.
				refused = max(refused, max(due(f).Sub(n.now), 0)+linkBackoffCap*linkTimeout)
			}
		}
		if len(n.queue) != 0 {
			step := max(n.a.confStep, n.b.confStep)
			late += linkTimeout/2 + step + step/2
		}
		late = max(late, refused)
	}
	// The lower-key end ignores echoes on its candidates while an answered
	// attempt of its own lives, and destroys the candidates when that attempt
	// ends unadopted. An attempt of the other end that reaches it in that
	// time is lost without a word, and the other end asks again when that
	// attempt has run its rekey timeout and the delay after it, which is
	// drawn from its step as one more request at most has doubled it. Until
	// then no handshake is sure to make a channel.
	if low, high := n.lower(); low.l.Status().Answered {
		ceiling := linkBackoffCap * linkTimeout
		late = max(late, rest(low.attemptSince, linkTimeout)+linkTimeout+min(3*high.reqStep, ceiling+ceiling/2))
	}
	// An attempt in flight when the hostile phase ends is a leftover of it,
	// and it ends one rekey timeout after the simulation saw it start.
	if leftovers {
		ceiling := linkBackoffCap * linkTimeout
		low, _ := n.lower()
		for _, e := range []*simEnd{n.a, n.b} {
			if !e.l.Status().Attempt {
				continue
			}
			mine, theirs := &a, &b
			if e == n.b {
				mine, theirs = &b, &a
			}
			ends := rest(e.attemptSince, linkTimeout)
			toPeer := n.delayToB
			if e.peer == n.a {
				toPeer = n.delayToA
			}
			// Its echo can make the peer adopt a channel that is destroyed
			// with the attempt before the peer's ready arrives. The peer's
			// confirmation then fails, and its request waits the
			// confirmation step.
			step := max(n.a.confStep, n.b.confStep)
			late = max(late, ends+toPeer+linkTimeout/2+step+step/2)
			// A record still on its way to this attempt can have it adopted
			// on a channel the peer has given up. The seek of this end is
			// then over with no channel made, so its request is not sure,
			// and the adoption destroys its candidates.
			var stale time.Duration = -1
			for _, f := range n.queue {
				if f.to == e && f.kind == pathRecord && len(f.data) > ChannelTagSize && bytes.Equal(f.data[:ChannelTagSize], e.l.attempt.tag[:]) && f.data[ChannelTagSize] == frameRecord {
					stale = max(stale, due(f).Sub(n.now), 0)
				}
			}
			if stale >= 0 {
				mine.seeks, mine.perhaps = false, max(mine.perhaps, mine.request)
			}
			// A handshake of the peer's that reaches this end before then is
			// lost without a word: to that adoption, or, at the lower-key
			// end, when its answered attempt ends. The peer asks again after
			// its own attempt and the delay drawn at that request.
			hazard := stale
			if e == low {
				hazard = max(hazard, ends)
			}
			if hazard >= 0 && !(theirs.seeks && theirs.request >= hazard) {
				late = max(late, hazard+linkTimeout+min(3*e.peer.reqStep, ceiling+ceiling/2))
			}
		}
		// A record still on its way to a candidate of an end, an echo of a
		// life of the peer's that has given the channel up, has the end adopt
		// it, and the adoption destroys the end's other candidates. A
		// handshake of the peer's that reached the end before then is lost
		// with them, and the peer asks again after its attempt and the delay
		// drawn at that request, as for a record on its way to an attempt.
		// The peer seals a record on a channel of the end's candidate only as
		// the attempt it made it from, so a record whose channel the peer
		// still holds when it arrives, as that attempt or as its current
		// channel, is not such an echo: adopting it makes the channel the two
		// share. The 6,000 seeds from 2200000000, measured once, all settle
		// within their bounds without this case; seed 1500440759 does not,
		// and is the one known to need it: there such an echo reaches bob's
		// candidate after the network has turned honest, bob adopts it
		// (LinkReplaced), its confirmation fails (LinkDown), and the pair
		// settles on alice's next attempt, past what the other cases allow.
		for _, e := range []*simEnd{n.a, n.b} {
			theirs := &b
			if e == n.b {
				theirs = &a
			}
			hazard := time.Duration(-1)
			for _, f := range n.queue {
				if f.to != e || f.kind != pathRecord || len(f.data) <= ChannelTagSize || f.data[ChannelTagSize] != frameRecord {
					continue
				}
				if tag := ChannelTag(f.data[:ChannelTagSize]); e.holdsCandidate(tag) && !e.peer.holdsUntil(tag, due(f)) {
					hazard = max(hazard, due(f).Sub(n.now), 0)
				}
			}
			if hazard >= 0 && !(theirs.seeks && theirs.request >= hazard) {
				late = max(late, hazard+linkTimeout+min(3*e.peer.reqStep, ceiling+ceiling/2))
			}
		}
	}
	const attempt, margin = linkTimeout, linkTimeout / 2
	if n.a.canInitiate && n.b.canInitiate {
		switch {
		case a.seeks && b.seeks:
			return max(min(a.request, b.request), late) + attempt + margin
		case a.seeks:
			return max(a.request, late) + attempt + margin
		case b.seeks:
			return max(b.request, late) + attempt + margin
		}
		return max(a.perhaps, b.perhaps, late) + attempt + margin
	}
	// One end cannot start a handshake. If the other seeks, its request is
	// what the pair waits for. If it does not, it has to be made to: by the
	// hint that stands for the first end's request, which starts a probe
	// once the limit on probes allows, and the probe takes half a rekey
	// timeout to fail. When that probe passes instead, the two hold one
	// channel. A seek of the first end that its application asked for goes
	// on beside it. One that a failed probe began ends with a probe of that
	// end's own, under its own limit, where the end may still seal an echo;
	// an end that has half of MaxSkip in echoes unanswered seals none, and
	// its seek lasts until the channel's initiator rekeys or a handshake
	// replaces the channel (SPEC.md section 13, "A channel that cannot be
	// tested"). Either way the pair is at rest by then (linkSim.settledBut).
	able, unable := a, b
	if !n.a.canInitiate {
		able, unable = b, a
	}
	if able.seeks {
		return max(able.request, late) + attempt + margin
	}
	wait := max(able.perhaps, unable.perhaps, unable.request, able.probe, unable.probe, late)
	return max(wait+linkTimeout/2, able.held) + attempt + margin
}

// linkSearchAttempt is how long a pair may take to settle on an honest
// network where one handshake is all that is left to happen, and whether
// that is so: one end holds no channel, seeks, can start a handshake and has
// neither an attempt nor a candidate; the other holds a channel and has
// nothing going on, nothing that would start a probe of that channel, and
// has taken no handshake within the quarter of a rekey timeout that the
// limit on admissions counts over; and no frame is on its way.
//
// Nothing that lasts a rekey timeout is left in such a pair, so the time is
// the script's and not the Links': the wait for the request, as the
// simulation holds it; the handshake, the answer, the echo, the ready with
// the echo of the responder's confirmation, and the ready for that one,
// each of which takes the delay of its path and is sent at once; and the
// interval at which the settled pair is looked at (linkSettlePoll). The
// time the applications take is counted where it passes
// (linkSim.staysSettled), and a first copy of the handshake that arrives
// damaged is the caller's to allow for. A Link that is slow by itself, by
// more than the half of a step that the delay drawn for the request can be
// shorter than its longest, has nothing here to hide in.
func linkSearchAttempt(n *linkSim) (time.Duration, bool) {
	if len(n.queue) != 0 {
		return 0, false
	}
	e := n.a
	if e.l.Status().Up {
		e = n.b
	}
	peer := e.peer
	s, p := e.l.Status(), peer.l.Status()
	if s.Up || !s.Seeking || s.Attempt || s.Candidates != 0 || !e.canInitiate {
		return 0, false
	}
	if !p.Up || p.Seeking || p.Attempt || p.Candidates != 0 || p.Probing || p.Confirming || p.Rekeying {
		return 0, false
	}
	// A probe the peer was asked for, by the simulation's note, to which the
	// simulation holds the Link's own (linkSim.observe).
	if peer.probeAsked || !peer.tooFarAt.IsZero() {
		return 0, false
	}
	for _, at := range peer.taken {
		if n.now.Before(at.Add(linkTimeout / linkEvictDivisor)) {
			return 0, false
		}
	}
	wait := max(e.needHi.Sub(n.now), 0)
	if e.owes() {
		// The request is made, and the application's time is its own.
		wait = 0
	}
	there, back := n.delayToB, n.delayToA
	if e == n.b {
		there, back = back, there
	}
	return wait + 3*there + 2*back + linkSettlePoll, true
}

// linkSearchRun is one seeded run: a hostile phase, then an honest network.
//
// In the hostile phase frames are lost, held back, sent again and damaged;
// both ends restart, pause, and for a stretch run with options that differ;
// one direction or both go dead for a stretch; the peer sends ten handshakes
// at once; and anyone sends hints, junk and forged records far ahead on the
// channel in use. Half of the hints sent to an end that has an attempt in
// flight arrive at the moment that attempt is destroyed, and half of the
// handshakes an application starts unasked beside a request that is near
// come at the time of that request. In one run of four the phase holds an
// outage of fourteen
// to thirty rekey timeouts, long enough for the request and probe steps to
// reach their ceilings.
//
// The simulation is strict throughout (linkSim.strict): at every step it
// holds both Links to the times the rules give, by what it saw itself.
//
// At the moment the network turns honest the bound is taken
// (linkSearchBound), and the pair has to be settled within it and stay
// settled for a rekey timeout. In one run of five a second act follows: an
// outage in which a probe fails at an end that cannot start a handshake, so
// that only a later probe that passes can end that end's seek, and it has
// to, unless that end has used up its share of echoes (below). In one run
// of three the first copy of every handshake started on the
// honest network arrives with its first record damaged, and the bound is
// the same but for one resend interval. A settled pair is then left alone
// for an hour and has to stay as it is. In one run of four a long outage
// follows in which one end's application probes, and the channel has to be
// usable after it. In one run of four, where the pair is settled and the
// end can start a handshake, the schedule of a ready that comes late follows
// (see there). Every run then has a channel given up, an hour after
// any other, and the request that follows has to be due after one resend
// interval, and to stay there when a hint arrives at once; where the end
// that was told can start a handshake and its peer
// has nothing else going on, the pair is allowed that wait and the delays of
// the path for the one attempt, and no rekey timeout (linkSearchAttempt).
// Each act ends with the pair settled and a record delivered each
// way, and leaves the ends able to start a handshake as they were before
// it. No run ends with an end that seeks: the channel that replaces the one
// given up ends every seek, also that of an end whose application asked for
// another channel while it could start no handshake.
//
// One state is at rest with an end that seeks beside a channel both hold,
// and nobody asked for it (SPEC.md section 13, "A channel that cannot be
// tested"): the end seeks because a probe failed, cannot start a handshake,
// and has half of MaxSkip in echoes unanswered, so that it seals no echo
// and no probe of its own can end the seek. The simulation counts the
// echoes itself, from the frames it carries, and holds the Link's count to
// its own at every call (linkSim.echoes). By the same count it holds the
// Link to the three shares of MaxSkip that rule 12 names: which first echo
// and which repeat is sealed, the one repeat of a probe past a quarter
// included that a record of the peer's draws, in which call a repeat is
// sealed, and which probe is refused for the echoes (simEnd.echoRoom). An
// act that comes to rest so is
// held to what SPEC says of the state, so that a Link stuck for any other
// reason has nowhere to hide: Probe at that end returns ErrProbeSpent;
// records sealed at both ends are all delivered; and when the initiator of
// the channel then rekeys, the end raises LinkRecovered and the pair is
// settled within the delays of the path for the rekey and the one probe
// after it, with no channel adopted, no handshake for a new channel started
// and no one-time prekey spent but the one the rekey's own handshake takes.
//
// The applications are part of the schedule. In one run of three both
// answer every request of their Link at once. In the others each answers in
// a manner of its own through the hostile phase: at once, late, never, every
// other time, with its word that it cannot and a start after it, or as
// drawn at each request; and an answer that comes when its request is over
// may start a handshake nobody asked for. A request that is left standing
// is repeated by the Link, and the simulation holds every repeat to the
// delay the request drew and to a request step that stays as it was. Once
// the network is honest every application answers: at once, or within one
// resend interval, five, or a rekey timeout of each request. The time the
// pair is allowed to settle in grows by the time its applications took and
// by nothing else.
//
// Every choice is drawn from the seed, and every failure names it.
func linkSearchRun(t *testing.T, seed uint64) linkSearchResult {
	rng := rand.New(rand.NewPCG(seed, 0x6c696e6b))
	delays := []time.Duration{0, linkResend / 5, linkResend * 7 / 10, linkResend * 3 / 2, 3 * linkResend, 5 * linkResend}
	losses := []float64{0, 0.1, 0.3}

	n := newLinkSim(t)
	n.label = fmt.Sprintf("seed %d: ", seed)
	n.strict = true
	n.rests = true
	ends := []*simEnd{n.a, n.b}
	// In half of the runs the probe that an unknown tag starts is off, so
	// that a pair left on two channels can recover only by what each end
	// checks for itself. The other half runs a Link as it is used.
	off := rng.IntN(2) == 0
	n.a.noTagProbe, n.b.noTagProbe = off, off
	// One arrival in ten of a handshake has its first record damaged.
	n.damage = func() bool { return rng.IntN(10) == 0 }
	n.delayToA, n.delayToB = delays[rng.IntN(len(delays))], delays[rng.IntN(len(delays))]
	loss := losses[rng.IntN(len(losses))]

	// The shape of the hostile phase.
	hostile := 3 * linkTimeout
	var outageFrom, outageUntil time.Time
	var outageOf *simEnd // nil: both directions
	if rng.IntN(4) == 0 {
		outageFrom = linkStart.Add(2 * linkTimeout)
		outageUntil = outageFrom.Add(time.Duration(14+rng.IntN(17)) * linkTimeout)
		hostile = outageUntil.Sub(linkStart) + linkTimeout
		if side := rng.IntN(3); side < 2 {
			outageOf = ends[side]
		}
	}
	stall, stallEnd := rng.IntN(5) == 0, ends[rng.IntN(2)]
	oneSided, oneSidedEnd := rng.IntN(3) == 0, ends[rng.IntN(2)]

	// mute is the time until which everything an end sends is lost, and
	// correct the time at which an end whose options differ is restarted
	// with the right ones.
	mute := map[*simEnd]time.Time{}
	correct := map[*simEnd]time.Time{}
	mismatch := func(o LinkOptions) LinkOptions {
		o.Driver.RekeyTimeout = 20 * linkResend
		return o
	}
	inOutage := func() bool {
		return !n.now.Before(outageFrom) && n.now.Before(outageUntil)
	}
	var recorded []*simFrame
	n.sent = func(f *simFrame) {
		if len(recorded) < 400 {
			recorded = append(recorded, f)
		}
	}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if n.now.Before(mute[f.from]) || (inOutage() && (outageOf == nil || outageOf == f.from)) {
			return true, 0
		}
		if rng.Float64() < loss {
			return true, 0
		}
		if rng.Float64() < 0.2 {
			return false, time.Duration(rng.Int64N(int64(20 * time.Second)))
		}
		return false, 0
	}
	// arrives puts a frame nobody sealed on its way to e, where it arrives
	// like any other: after a pause, if e is paused.
	arrivesAt := func(e *simEnd, kind pathKind, data []byte, at time.Time) {
		n.queue = append(n.queue, &simFrame{at: at, seq: n.seq, from: e.peer, to: e, kind: kind, data: data})
		n.seq++
	}
	arrives := func(e *simEnd, kind pathKind, data []byte) { arrivesAt(e, kind, data, n.now) }
	// timed draws the choices of when a hint or an unasked start comes, apart
	// from the choices of what is done.
	timed := rand.New(rand.NewPCG(seed, 0x74696d6564))
	// How the applications answer is drawn from the seed as well, apart from
	// every other choice, so that a run whose applications answer at once is
	// the same run whatever is drawn here. In one run of three both do. In
	// the others each end has a manner of its own for the hostile phase, and
	// in half of those an answer that comes late and finds no request
	// standing starts a handshake all the same. answersWithin is the most an
	// application takes over a request once the network is honest.
	lazy := rand.New(rand.NewPCG(seed, 0x6c617a79))
	prompt := lazy.IntN(3) == 0
	manner := map[*simEnd]int{n.a: lazy.IntN(answerManners), n.b: lazy.IntN(answerManners)}
	lateUnasked := lazy.IntN(2) == 0
	answersWithin := []time.Duration{0, linkResend, 5 * linkResend, linkTimeout}[lazy.IntN(4)]
	// answersBy has the application of e answer within most, unless it has
	// an answer in mind already.
	answersBy := func(e *simEnd, most time.Duration) {
		if e.answerAt.IsZero() {
			e.answerAt = n.now.Add(time.Duration(lazy.Int64N(int64(most))))
		}
	}
	if !prompt {
		turn := map[*simEnd]int{}
		n.lateUnasked = lateUnasked
		n.answers = func(e *simEnd) bool {
			switch manner[e] {
			case answersAtOnce:
				return true
			case answersLate:
				answersBy(e, 2*linkTimeout)
			case answersNever:
			case answersEveryOther:
				turn[e]++
				return turn[e]%2 == 0
			case answersCannotThenStarts:
				if e.canInitiate {
					e.canInitiate = false
					n.initiate(e)
					e.canInitiate = true
				}
				answersBy(e, linkTimeout)
			case answersAsDrawn:
				switch lazy.IntN(3) {
				case 0:
					return true
				case 1:
					answersBy(e, 20*linkResend)
				}
			}
			return false
		}
	}
	n.start()
	sealed := 0
	for n.now.Sub(linkStart) < hostile {
		quiet := inOutage()
		pace := 5 * time.Second
		if quiet {
			pace = 20 * time.Second
		}
		n.run(time.Duration(rng.Int64N(int64(pace))))
		for _, e := range ends {
			if at, ok := correct[e]; ok && !n.now.Before(at) {
				delete(correct, e)
				e.options = nil
				n.boot(e)
			}
		}
		e := ends[rng.IntN(2)]
		action := rng.IntN(20)
		// During the outage the calls that start a Link's steps over are
		// rare, so that the steps reach their ceilings.
		if quiet && (action == 0 || action == 10 || action == 15) && rng.IntN(10) != 0 {
			action = 19
		}
		// A paused end's process makes no calls. What others send it waits.
		paused := n.now.Before(e.pausedUntil)
		switch action {
		case 0:
			e.pausedUntil = time.Time{}
			n.boot(e)
		case 1:
			if len(recorded) > 0 {
				n.inject(recorded[rng.IntN(len(recorded))], time.Duration(rng.Int64N(int64(3*time.Second))))
			}
		case 2:
			// In one hint of two, where the end has an attempt in flight,
			// the hint arrives at the moment that attempt is destroyed if
			// nothing has adopted it by then: one rekey timeout after it
			// started, before the timers run. That is when a hint is worth
			// most to whoever forges it: the request that the destruction
			// has just put a delay on is the one it brings forward.
			if at := e.attemptSince.Add(linkTimeout); !e.attemptSince.IsZero() && at.After(n.now) && timed.IntN(2) == 0 {
				arrivesAt(e, pathHint, nil, at)
				break
			}
			arrives(e, pathHint, nil)
		case 3:
			junk := make([]byte, 40)
			for i := range junk {
				junk[i] = byte(rng.Uint32())
			}
			arrives(e, pathRecord, junk)
		case 4:
			e.canInitiate = !e.canInitiate
		case 5:
			if !paused {
				n.rebuild(e)
			}
		case 6:
			// The application's own probe. A refusal starts nothing.
			if paused {
				break
			}
			if out, err := n.probes(e); err == nil {
				n.handle(e, out)
			} else if !errors.Is(err, ErrLinkState) && !errors.Is(err, ErrNoChannel) {
				t.Fatalf("seed %d: %s: Probe: %v", seed, e.name, err)
			}
		case 7:
			// The peer, which holds the keys, sends ten handshakes at once.
			// They are rekey handshakes for a channel nobody holds, so none
			// makes a candidate, and the limit on admissions is all that
			// bounds the one-time prekeys they spend.
			for range 10 {
				session, h := newLinkHandshake(t, e.peer.party, e.party, PurposeRekey, ChannelTag{0xbb, byte(rng.Uint32())}, e.l.optDigest)
				session.Zero()
				n.shakes = append(n.shakes, h)
				arrives(e, pathHandshake, handshakeName(len(n.shakes)-1))
			}
		case 8:
			// The application starts a handshake although the Link did not
			// ask for one at this moment. The simulation holds the Link to
			// what the rules make of it (linkSim.starts).
			if paused || !e.canInitiate {
				break
			}
			// In one such start of two, where the Link seeks, holds no
			// attempt, has no request standing and is to make its next one
			// within two rekey timeouts, the start comes at the time of
			// that request, before the timers have run: it is then the
			// request itself, and is charged as one. The time is moved
			// there by hand for its last nanosecond, since running the
			// simulation up to it would run the timers too.
			if s := e.l.Status(); s.Seeking && !s.Attempt && s.StartAfter.After(n.now) && s.StartAfter.Sub(n.now) <= 2*linkTimeout && timed.IntN(2) == 0 {
				at := s.StartAfter
				n.run(at.Sub(n.now) - time.Nanosecond)
				if s = e.l.Status(); s.Seeking && !s.Attempt && s.StartAfter.Equal(at) && !n.now.Before(e.pausedUntil) {
					n.now = at
				}
			}
			n.starts(e)
		case 9:
			// A rekey of whatever channel there is. A refusal starts nothing.
			initiator := n.a
			if !initiator.l.Status().Initiator {
				initiator = n.b
			}
			if initiator.l.Status().Up && !n.now.Before(initiator.pausedUntil) {
				_ = n.rekey()
			}
		case 10:
			if paused {
				break
			}
			n.resetBackoff(e)
		case 11:
			// The process stops for up to two and a half rekey timeouts.
			e.pausedUntil = n.now.Add(time.Duration(rng.Int64N(int64(linkTimeout * 5 / 2))))
		case 12:
			// Nothing the end sends arrives for up to two rekey timeouts.
			mute[e] = n.now.Add(time.Duration(rng.Int64N(int64(2 * linkTimeout))))
		case 13:
			if e.l.Status().Up {
				arrives(e, pathRecord, forgedAhead(e, rng))
			}
		case 14:
			// A probe that cannot pass, at an end that cannot start a
			// handshake: nothing arrives in either direction until it has
			// failed.
			if paused || !n.common() {
				break
			}
			if out, err := n.probes(e); err == nil {
				e.canInitiate = false
				until := n.now.Add(linkTimeout/2 + 2*linkResend)
				mute[n.a], mute[n.b] = until, until
				n.handle(e, out)
			}
		case 15:
			// The end restarts with options that differ, and is restarted
			// with the right ones up to three rekey timeouts later.
			if _, pending := correct[e]; pending {
				break
			}
			e.options = mismatch
			e.pausedUntil = time.Time{}
			n.boot(e)
			correct[e] = n.now.Add(time.Duration(rng.Int64N(int64(3 * linkTimeout))))
		default:
			if paused {
				break
			}
			if frame, err := e.l.Seal([]byte(fmt.Sprintf("%s %d", e.name, sealed))); err == nil {
				sealed++
				n.send(e, pathRecord, frame)
			}
		}
	}

	// From here the network is honest, both processes run, and both ends
	// have the same options. What was held back still arrives. In one run
	// of three, one end still cannot start a handshake, as when its peer's
	// one-time prekeys are used up: the other end alone has to bring the
	// pair back.
	n.fate, n.sent, n.damage = nil, nil, nil
	// What the rest of the run chooses is drawn from the seed too, apart
	// from the choices of the hostile phase.
	late := rand.New(rand.NewPCG(seed, 0x686f6e657374))
	// In one run of three the first copy to arrive of every handshake that
	// is started from here on has its first record damaged. The Link that
	// receives it holds the handshake and takes it with the next copy, one
	// resend interval later, so the attempt is the one that is adopted and
	// the bound is the same but for that interval. A Link that let the
	// attempt die would need a second handshake, a request step later, or
	// would never settle.
	var slack time.Duration
	if late.IntN(3) == 0 {
		slack = linkResend
		first, seen := len(n.shakes), map[int]bool{}
		n.damageOf = func(index int) bool {
			if index < first || seen[index] {
				return false
			}
			seen[index] = true
			return true
		}
	}
	quiet := late.IntN(4) == 0
	for _, e := range ends {
		e.pausedUntil = time.Time{}
		e.canInitiate = !oneSided || e != oneSidedEnd
		if e.options != nil {
			e.options = nil
			n.boot(e)
		}
	}
	// From here on every application answers every request: at once, or
	// within answersWithin of it. A request that the hostile phase left
	// before an application is answered the same way, and an answer that an
	// application had in mind for a request that is over is dropped.
	n.lateUnasked = false
	if n.answers != nil {
		n.answers = nil
		if answersWithin != 0 {
			n.answers = func(e *simEnd) bool {
				answersBy(e, answersWithin)
				return false
			}
		}
		for _, e := range ends {
			e.answerAt = time.Time{}
			switch {
			case !e.owes():
			case n.answers == nil:
				n.initiate(e)
			default:
				answersBy(e, answersWithin)
			}
		}
	}
	result := linkSearchResult{lazy: !prompt}
	for _, e := range ends {
		if ceiling := linkBackoffCap * linkTimeout; e.reqStep >= ceiling || e.probeStep >= ceiling {
			result.ceiling = true
		}
	}
	// The bound is taken here, at the moment the network turns honest, with
	// everything the hostile phase left behind still to be worked off.
	//
	// The bound is the Links'. Where the applications take time to answer,
	// the pair is allowed that time on top, as it passes and no more: the
	// time for which a request was before an application of either end
	// unanswered (linkSim.staysSettled). It is read from what the
	// applications of this run did, so a run whose applications answer at
	// once is allowed nothing, and one whose applications take up to five
	// resend intervals over each request is allowed what they took and not
	// a rekey timeout for good measure.
	// bound takes the bound of an act, and counts the acts that are bound as
	// one attempt on the script's own delays.
	bound := func(leftovers bool) time.Duration {
		if _, ok := linkSearchAttempt(n); ok {
			result.direct++
		}
		return linkSearchBound(n, leftovers) + slack
	}
	// untestable holds an act that came to rest with e up, seeking and at its
	// share of unanswered echoes to what SPEC says of that state, and ends
	// the state as SPEC says it ends.
	untestable := func(e *simEnd, what string) {
		t.Helper()
		result.spent++
		// The application's own probe is refused for the echoes, once the
		// limit on probes lets the call through.
		for calls := 1; ; calls++ {
			_, err := n.probes(e)
			if errors.Is(err, ErrProbeSpent) {
				break
			}
			if !errors.Is(err, ErrProbeLimited) || calls == 4 {
				t.Fatalf("%s: %s is up, seeking and has half of MaxSkip in echoes unanswered, and Probe, call %d, returned %v; want ErrProbeSpent; %s", what, e.name, calls, err, n.describe())
			}
			n.run(e.l.Status().ProbeAfter.Sub(n.now))
		}
		// Records are delivered in both directions all the same, and the
		// end stays as it is.
		for i := range 3 {
			n.exchange(fmt.Sprintf("%s, with %s at its share of echoes, exchange %d", what, e.name, i+1))
		}
		if !n.spent(e) {
			t.Fatalf("%s: %s was up, seeking and at its share of echoes, and is not after its probe was refused and records were delivered both ways: %s; its events %v", what, e.name, n.describe(), e.events)
		}
		// The initiator of the channel rekeys. The handshake takes the delay
		// of the path to the responder, the reply the delay back, and the
		// record that opens the initiator's new epoch the delay to the
		// responder again. That record opens at a responder at its share of
		// echoes and asks for a probe, whose echo is the first of the
		// responder's new sending epoch; the ready ends the seek. An
		// initiator at its share of echoes hears a record of the peer's only
		// with the one that opens the peer's new epoch, a delay later. A
		// first copy of the handshake that arrives damaged costs one resend
		// interval (slack).
		initiator := e
		if !e.l.Status().Initiator {
			initiator = e.peer
		}
		toEnd, toPeer := n.delayToA, n.delayToB
		if e == n.b {
			toEnd, toPeer = toPeer, toEnd
		}
		allowed := 3*toEnd + 2*toPeer
		if initiator == e {
			allowed = 3*toPeer + 3*toEnd
		}
		allowed += slack + linkSettlePoll
		adoptions := func() int {
			return n.a.count(LinkUp) + n.a.count(LinkReplaced) + n.b.count(LinkUp) + n.b.count(LinkReplaced)
		}
		prekeys := func() (taken int) {
			for _, h := range n.shakes {
				if h.spent {
					taken++
				}
			}
			return taken
		}
		recovered, adopted := e.count(LinkRecovered), adoptions()
		started, shakes, taken := n.a.handshakes+n.b.handshakes, len(n.shakes), prekeys()
		if err := n.rekey(); err != nil {
			t.Fatalf("%s: a rekey by %s, the initiator of the channel, with %s at its share of echoes: %v; %s", what, initiator.name, e.name, err, n.describe())
		}
		start := n.now
		for e.count(LinkRecovered) == recovered || !n.settledBut(true) {
			if n.now.Sub(start) > allowed {
				t.Fatalf("%s: %s was up, seeking and at its share of echoes, and %v after %s began a rekey the pair is not settled with that seek ended by a probe that passed; the path and the rules allow %v: %s; its events %v, the peer's %v",
					what, e.name, n.now.Sub(start), initiator.name, allowed, n.describe(), e.events, e.peer.events)
			}
			n.run(linkSettlePoll)
		}
		result.rekeyed = max(result.rekeyed, n.now.Sub(start))
		if got := e.count(LinkRecovered); got != recovered+1 || e.l.Status().Seeking {
			t.Fatalf("%s: after the rekey %s raised LinkRecovered %d times and is %s; want once, and no seek; events %v", what, e.name, got-recovered, statusString(e.l.Status()), e.events)
		}
		// The rekey is all it took: its own handshake and the one-time
		// prekey that handshake spends, and no channel beside the one both
		// held.
		if adoptions() != adopted || n.a.handshakes+n.b.handshakes != started || len(n.shakes) != shakes+1 || prekeys() != taken+1 {
			t.Fatalf("%s: the rekey that ended the seek of %s came with %d adoptions, %d handshakes for a new channel, %d handshakes in all and %d one-time prekeys spent; want none, none, and one of each for the rekey itself",
				what, e.name, adoptions()-adopted, n.a.handshakes+n.b.handshakes-started, len(n.shakes)-shakes, prekeys()-taken)
		}
	}
	// settles is staysSettled for an act of this run. A pair that is at rest
	// with an end at its share of echoes when the act has settled is held to
	// that state (untestable). The pair counts as settled for that reason
	// nowhere else: one found so between two acts would have gone
	// unexamined, and fails the run.
	examined := 0
	unexamined := func(what string) {
		t.Helper()
		if n.excused != examined {
			t.Fatalf("%s: the pair counted as settled %d times with an end at its share of echoes outside an act that examines that state: %s", what, n.excused-examined, n.describe())
		}
	}
	settles := func(what string, d time.Duration) time.Duration {
		t.Helper()
		unexamined(what)
		took := n.staysSettled(what, d)
		for _, e := range ends {
			if n.spent(e) {
				untestable(e, what)
			}
		}
		examined = n.excused
		return took
	}
	result.bound = bound(true)
	result.settle = settles(fmt.Sprintf("seed %d, honest network", seed), result.bound)
	result.waited = n.settledWaited
	result.bound += result.waited
	// The acts that follow are of applications that answer at once. An
	// answer that one still has in mind comes at its time.
	n.answers = nil
	// A hint that arrived while the limit on probes was in force is
	// remembered, and its probe starts when the limit allows, which failed
	// probes can have put up to eight rekey timeouts ahead. The status does
	// not show a remembered hint, so a settled pair can still have a probe
	// to come. probesPass waits out the probes that run or are remembered at
	// either end and requires each to pass: nothing about the pair changes,
	// and it is settled when they are over. A probe is over half a rekey
	// timeout after it started, and a remembered one starts when the limit
	// allows and is over half a rekey timeout later; one resend interval is
	// for the answer on its way.
	probesPass := func(what string) {
		t.Helper()
		for range 4 {
			var wait time.Duration
			for _, e := range ends {
				s := e.l.Status()
				if s.Probing {
					wait = max(wait, e.probeSince.Add(linkTimeout/2).Sub(n.now)+linkResend)
				}
				// A remembered probe, by the simulation's note: the Link's
				// own is held to it where it has any effect.
				if e.probeAsked && s.Up && !s.Attempt {
					wait = max(wait, max(s.ProbeAfter.Sub(n.now), 0)+linkTimeout/2+linkResend)
				}
				if after, due := n.tooFarProbeWait(e, s); due {
					wait = max(wait, after)
				}
			}
			if wait == 0 {
				return
			}
			before := n.changes()
			n.run(wait)
			if n.changes() != before {
				t.Fatalf("seed %d, %s: a probe on a settled pair did not pass: alice %v, bob %v", seed, what, n.a.events, n.b.events)
			}
			n.requireSettled(fmt.Sprintf("seed %d, %s, after its probes", seed, what))
		}
		// An end whose application asked for another channel and that cannot
		// start a handshake sends hints for as long as it seeks, and each
		// starts a probe at its peer: those do not run out.
		for _, e := range ends {
			if e.l.Status().Seeking && !e.canInitiate && e.rebuilt {
				return
			}
		}
		t.Fatalf("seed %d, %s: probes keep starting on a settled pair: %s", seed, what, n.describe())
	}
	// Nothing that arrives late unsettles it for good: a candidate made by
	// a late handshake is gone a rekey timeout later.
	probesPass("honest network")
	events := n.changes()
	n.run(2 * linkTimeout)
	n.requireSettled(fmt.Sprintf("seed %d, two timeouts on", seed))
	n.exchange(fmt.Sprintf("seed %d, on the honest network", seed))

	// A second act, in one run of five: an outage on the settled pair,
	// during which a probe fails at an end that cannot start a handshake.
	// That end then seeks beside a channel that works, and the only thing
	// that ends its seek is a later probe that passes. It is the end that
	// could not start a handshake before, if there was one, unless that end
	// seeks because its application asked, which no probe ends.
	if stall {
		e := stallEnd
		if oneSided {
			e = oneSidedEnd
		}
		if !e.l.Status().Seeking {
			// The probe the outage is to kill is the test's own: the call
			// that is accepted returns its echo. While the limit on probes
			// refuses the call the test waits for the limit to end, and
			// while a probe runs that a hint or a late frame started, which
			// answers the call with nothing to send, it waits for that one.
			var out LinkOutput
			for tries := 0; ; tries++ {
				var err error
				out, err = n.probes(e)
				if err == nil && len(out.Send) != 0 {
					break
				}
				if tries == 64 || (err != nil && !errors.Is(err, ErrProbeLimited)) {
					t.Fatalf("seed %d: %s: Probe on a settled pair, call %d: %v; %s", seed, e.name, tries+1, err, statusString(e.l.Status()))
				}
				if err != nil {
					n.run(e.l.Status().ProbeAfter.Sub(n.now))
				} else {
					n.run(linkResend)
				}
			}
			if !e.l.Status().Probing {
				t.Fatalf("seed %d: %s: Probe returned an echo and no probe runs", seed, e.name)
			}
			could := e.canInitiate
			e.canInitiate = false
			until := n.now.Add(linkTimeout/2 + 3*linkResend)
			n.fate = func(*simFrame) (bool, time.Duration) { return n.now.Before(until), 0 }
			recovered, stalled := e.count(LinkRecovered), e.count(LinkStalled)
			adopted := e.count(LinkUp) + e.count(LinkReplaced)
			peerStalled := e.peer.count(LinkStalled)
			n.handle(e, out)
			n.run(until.Sub(n.now))
			n.fate = nil
			if s := e.l.Status(); !s.Seeking || !s.Up || e.count(LinkStalled) != stalled+1 {
				t.Fatalf("seed %d: %s after a probe nothing answered: %s; events %v", seed, e.name, statusString(s), e.events)
			}
			again := bound(false)
			took := settles(fmt.Sprintf("seed %d, after the outage", seed), again)
			// The seek ends with a probe that passes. There is one other
			// honest end: the peer had a probe of its own under way, started
			// by a hint or a late frame before the outage, and the outage
			// killed that one too. The peer then seeks as well, it can start
			// a handshake, and the pair may settle on the channel that
			// handshake makes before any probe passes. An adoption counts
			// only then.
			passed := e.count(LinkRecovered) == recovered+1
			replaced := e.peer.count(LinkStalled) != peerStalled && e.count(LinkRecovered) == recovered &&
				e.count(LinkUp)+e.count(LinkReplaced) > adopted
			if (!passed && !replaced) || e.count(LinkStalled) != stalled+1 {
				t.Fatalf("seed %d: %s settled after the outage without a probe that passed: events %v; peer's %v", seed, e.name, e.events, e.peer.events)
			}
			// The slower of the two acts is the run's.
			if again-took < result.bound-result.settle {
				result.settle, result.bound, result.waited = took, again, 0
			}
			e.canInitiate = could
			probesPass("after the outage")
			events = n.changes()
			n.run(2 * linkTimeout)
			n.requireSettled(fmt.Sprintf("seed %d, two timeouts after the outage", seed))
			n.exchange(fmt.Sprintf("seed %d, after the outage", seed))
		}
	}
	n.run(time.Hour)
	n.requireSettled(fmt.Sprintf("seed %d, an hour on", seed))
	if got := n.changes(); got != events {
		t.Fatalf("seed %d: a settled pair changed: alice %v, bob %v", seed, n.a.events, n.b.events)
	}
	n.exchange(fmt.Sprintf("seed %d, an hour on", seed))

	// A further act, in one run of four: a long outage in which the
	// application of one end, which cannot start a handshake, probes six
	// times. Every probe fails. The echoes they seal must leave the channel
	// usable: the first record the end seals when the path is back opens at
	// the peer, on the channel both kept. Six probes that each sealed an echo
	// per resend interval would have carried the end's direction past what
	// the peer accepts.
	if e := ends[late.IntN(2)]; quiet && !e.l.Status().Seeking {
		could := e.canInitiate
		e.canInitiate = false
		tag := e.l.Status().Tag
		n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
		failed, probes := e.count(LinkStalled), 0
		for calls := 0; probes < 6 && calls < 64; calls++ {
			if after := e.l.Status().ProbeAfter; after.After(n.now) {
				n.run(after.Sub(n.now))
			}
			out, err := n.probes(e)
			if errors.Is(err, ErrProbeSpent) {
				break
			}
			if errors.Is(err, ErrProbeLimited) {
				continue
			}
			if err != nil {
				t.Fatalf("seed %d: %s: Probe in the quiet outage: %v", seed, e.name, err)
			}
			n.handle(e, out)
			n.run(linkTimeout/2 + 2*linkResend)
			probes++
		}
		// Every probe the application started failed. A probe that a hint
		// asked for before the outage, and that the limit held back, may
		// have started in it and failed as well.
		if got := e.count(LinkStalled) - failed; got < probes || got > probes+1 {
			t.Fatalf("seed %d: %s: %d probes failed in the quiet outage, the application started %d; events %v", seed, e.name, got, probes, e.events)
		}
		n.fate = nil
		const text = "after the quiet outage"
		frame, err := e.l.Seal([]byte(text))
		if err != nil {
			t.Fatalf("seed %d: %s seals after the quiet outage: %v", seed, e.name, err)
		}
		out := n.receive(e.peer, frame)
		if !out.Delivered || string(out.Plaintext) != text || e.l.Status().Tag != tag || e.peer.l.Status().Tag != tag {
			t.Fatalf("seed %d: the first record after the quiet outage: delivered=%v dropped=%v; %s", seed, out.Delivered, out.Dropped, n.describe())
		}
		// The end seeks beside a channel that works. It comes to rest like
		// any other: on that channel, when a probe passes, or on another.
		e.canInitiate = could
		settles(fmt.Sprintf("seed %d, after the quiet outage", seed), bound(false))
		probesPass("after the quiet outage")
		n.exchange(fmt.Sprintf("seed %d, after the quiet outage", seed))
	}

	// A further act, in one run of four: the schedule that leaves the most
	// echoes of one end unanswered. Neither end can start a handshake. One
	// end probes; its first echo arrives and the peer's ready is held back
	// until half a resend interval before the probe would fail, so that
	// the probe has sealed all its resends when it passes. From then on
	// nothing that end sends arrives, for three hundred rekey timeouts. Its
	// application probes whenever the Link lets it, and once it has spent
	// the echoes it seals unheard, a forged hint makes the peer probe every
	// rekey timeout, so that the end hears the peer's echoes and seals a
	// ready for each. Its own echoes and those readies together must leave
	// its direction within what the peer accepts: the first record its
	// application seals when the path is back opens, on the channel both
	// kept. An end that counted none of the resends as unanswered once the
	// ready came would have gone further. The end is one that can start a
	// handshake afterwards: its share of echoes is spent by then, so no
	// probe of its own can end its seek, and a new channel has to.
	if e := ends[late.IntN(2)]; late.IntN(4) == 0 && n.settled() && e.canInitiate {
		result.lateReady = true
		peer := e.peer
		couldE, couldPeer := e.canInitiate, peer.canInitiate
		e.canInitiate, peer.canInitiate = false, false
		tag := e.l.Status().Tag
		var out LinkOutput
		for tries := 0; ; tries++ {
			var err error
			out, err = n.probes(e)
			if err == nil && len(out.Send) != 0 {
				break
			}
			if tries == 64 || (err != nil && !errors.Is(err, ErrProbeLimited)) {
				t.Fatalf("seed %d: %s: Probe before the late ready, call %d: %v; %s", seed, e.name, tries+1, err, statusString(e.l.Status()))
			}
			if err != nil {
				n.run(e.l.Status().ProbeAfter.Sub(n.now))
			} else {
				n.run(linkResend)
			}
		}
		silent, sent := false, 0
		there, back := n.delayToB, n.delayToA
		if e == n.b {
			there, back = back, there
		}
		n.fate = func(f *simFrame) (bool, time.Duration) {
			switch {
			case f.kind != pathRecord:
				return true, 0
			case f.from == e:
				sent++
				return silent || sent > 1, 0
			case !silent:
				return false, linkTimeout/2 - linkResend/2 - there - back
			}
			return false, 0
		}
		stalled := e.count(LinkStalled)
		n.handle(e, out)
		n.run(linkTimeout / 2)
		if s := e.l.Status(); s.Probing || s.Seeking || e.count(LinkStalled) != stalled {
			t.Fatalf("seed %d: %s after a probe whose ready came late: %s; events %v", seed, e.name, statusString(s), e.events)
		}
		silent = true
		spent := false
		for end := n.now.Add(300 * linkTimeout); n.now.Before(end); n.run(linkTimeout) {
			out, err := n.probes(e)
			if err == nil {
				n.handle(e, out)
			}
			if spent = spent || errors.Is(err, ErrProbeSpent); spent {
				arrives(peer, pathHint, nil)
			}
		}
		n.run(linkTimeout)
		n.fate = nil
		const text = "after the late ready"
		frame, err := e.l.Seal([]byte(text))
		if err != nil {
			t.Fatalf("seed %d: %s seals after the late ready: %v", seed, e.name, err)
		}
		got := n.receive(peer, frame)
		if !got.Delivered || string(got.Plaintext) != text || e.l.Status().Tag != tag || peer.l.Status().Tag != tag {
			t.Fatalf("seed %d: the first record after a late ready and an outage of one direction: delivered=%v dropped=%v; %s", seed, got.Delivered, got.Dropped, n.describe())
		}
		e.canInitiate, peer.canInitiate = couldE, couldPeer
		settles(fmt.Sprintf("seed %d, after the late ready", seed), bound(false))
		probesPass("after the late ready")
		n.exchange(fmt.Sprintf("seed %d, after the late ready", seed))
	}

	// The confirmation step has had more than an hour to come back, which
	// is more than eight halvings of its ceiling: whatever the hostile
	// phase left it at, it is one resend interval again. The end that had
	// the most to bring back is told by its peer that the channel is given
	// up, and its next request is due after that step. The pair then
	// settles once more.
	if n.common() {
		e := n.a
		if n.b.l.confStep > e.l.confStep {
			e = n.b
		}
		c := e.peer.l.current
		wire, err := c.drv.sealInner(driverAbandoned, nil)
		if err != nil {
			t.Fatalf("seed %d: %s seals: %v", seed, e.peer.name, err)
		}
		before := e.l.confStep
		given := e.l.current
		out := n.receive(e, frameFor(c.tag, wire))
		wake := e.l.Wake()
		if delay := wake.Sub(n.now); !slices.Contains(out.Events, LinkDown) || !within(delay, linkResend) || e.l.confStep != 2*linkResend {
			t.Fatalf("seed %d: %s, told that the channel is given up an hour after the last one was: events %v dropped %v; next request in %v; confirmation step %v, before it %v",
				seed, e.name, out.Events, out.Dropped, delay, e.l.confStep, before)
		}
		if given == nil {
			t.Fatalf("seed %d: %s held no channel to give up", seed, e.name)
		}
		requireChannelDestroyed(t, fmt.Sprintf("seed %d: the channel %s gave up", seed, e.name), given.drv.ch)
		// A hint that arrives at once, at that end, which holds no channel,
		// brings its request forward no earlier than the end of the delay
		// that the channel given up put on it (rule 13): the request stays
		// where it is, whether or not the allowance let the hint act.
		kicked := e.kickAt
		n.arrive(&simFrame{at: n.now, seq: n.seq, from: e.peer, to: e, kind: pathHint})
		n.seq++
		if got := e.l.Wake(); !got.Equal(wake) {
			t.Fatalf("seed %d: %s, told that the channel is given up, had its next request due in %v; a hint then moved it to %v from now, before the end of the delay of the channel given up",
				seed, e.name, wake.Sub(n.now), got.Sub(n.now))
		}
		result.heldHint = !e.kickAt.Equal(kicked)
		settles(fmt.Sprintf("seed %d, after the channel was given up", seed), bound(false))
		probesPass("after the channel was given up")
		n.exchange(fmt.Sprintf("seed %d, after the channel was given up", seed))
	}
	// An end that seeks because its application asked for another channel,
	// and that cannot start a handshake, counts as settled in the acts
	// before the last (linkSim.settledBut): seeking is what it was asked to
	// do. It is not left at that. The channel given up in the last act is
	// replaced whichever end can start a handshake, and an adoption ends
	// every seek: no run ends with an end that seeks. Neither is an end at
	// its share of echoes left at that: each such state was examined and
	// ended by a rekey where it arose (untestable).
	unexamined(fmt.Sprintf("seed %d, at the end of the run", seed))
	for _, e := range ends {
		if s := e.l.Status(); s.Seeking {
			t.Fatalf("seed %d: %s still seeks at the end of the run: %s", seed, e.name, n.describe())
		}
	}
	for _, e := range ends {
		seen := map[string]bool{}
		for _, message := range e.delivered {
			if seen[message] {
				t.Fatalf("seed %d: %s was delivered %q twice", seed, e.name, message)
			}
			seen[message] = true
		}
		result.recovered += e.count(LinkRecovered)
	}
	result.handshakes = n.a.handshakes + n.b.handshakes
	result.unasked = n.unasked
	result.forwarded, result.hintedBeside = n.forwarded, n.hintedBeside
	result.beyondChecked, result.beyondUnread = n.beyondChecked, n.beyondUnread
	result.atDeath = n.atDeath
	result.repeats = n.repeats
	n.a.l.Zero()
	n.b.l.Zero()
	return result
}

// tooFarProbeWait returns how long a search waits for the probe that
// records of the channel refused as too far ahead ask for at e, whose status
// is s, until that probe is over, and whether one is to come at all. A
// probe is tried one rekey timeout after the first of those records, and
// every rekey timeout after that while the limit on probes holds it back,
// unless the limit on echoes leaves no room for its first echo: only a
// record of the peer's that opens gives room back, and that record ends the
// refusal as well, so the probe never starts (settledBut).
func (n *linkSim) tooFarProbeWait(e *simEnd, s LinkStatus) (time.Duration, bool) {
	if e.tooFarAt.IsZero() || !s.Up || !e.echoRoom(s, true) {
		return 0, false
	}
	try := e.tooFarAt.Add(linkTimeout)
	for try.Before(n.now) || try.Before(s.ProbeAfter) {
		try = try.Add(linkTimeout)
	}
	return try.Sub(n.now) + linkTimeout/2 + linkResend, true
}

// TestLinkSearch runs seeded hostile schedules against a pair of Links and
// requires each to end, once the network is honest, on one channel that then
// stays, within the time the rules allow it from where it stands at that
// moment (linkSearchBound), and the time its applications took to answer.
// In two runs of three the applications do not answer every request at
// once, and a search has to have followed a request that stood unanswered
// being repeated. AKE_LINK_SEARCH_SEEDS sets the number of seeds
// and AKE_LINK_SEARCH_FROM the first one, so that a large search can be
// split over processes; -short lowers the default. Every seed is checked in
// full either way.
func TestLinkSearch(t *testing.T) {
	seeds, from := 60, 0
	if testing.Short() {
		seeds = 12
	}
	if value, err := strconv.Atoi(os.Getenv("AKE_LINK_SEARCH_SEEDS")); err == nil && value > 0 {
		seeds = value
	}
	if value, err := strconv.Atoi(os.Getenv("AKE_LINK_SEARCH_FROM")); err == nil && value >= 0 {
		from = value
	}
	var worst, tightest linkSearchResult
	var worstSeed, tightestSeed uint64
	most, recovered, ceilings, counted := 0, 0, 0, 0
	forwarded, hintedBeside, lateReadies, beyondChecked, beyondUnread := 0, 0, 0, 0, 0
	// The runs whose hint after the channel given up in the last act was let
	// bring the request forward.
	heldHints := 0
	var unasked unaskedStarts
	var atDeath hintsAtDeath
	// Of the runs whose applications did not all answer at once: how many
	// there were, and the repeats of a standing request they held. And of
	// those whose applications took time to answer after the network had
	// turned honest: how many, the one whose applications took most, and
	// the one that came closest to what it was allowed.
	// beyond counts those that settled later than their Links alone were
	// allowed, within what their applications took on top.
	lazy, repeats, late, beyond := 0, 0, 0, 0
	// The acts that were bound as one attempt on the script's own delays.
	direct := 0
	// The runs in which an act came to rest with an end at its share of
	// unanswered echoes, and the longest a rekey took to end that state.
	spent := 0
	var rekeyed time.Duration
	var slowApp, tightLate linkSearchResult
	var slowAppSeed, tightLateSeed uint64
	// Each run registers its cleanup with the test it is given. A subtest per
	// batch lets those run as the search goes, so that a large search does
	// not keep every finished run in memory until the end.
	const batch = 100
	end := uint64(from + seeds)
	for start := uint64(from); start < end; start += batch {
		t.Run(strconv.FormatUint(start, 10), func(t *testing.T) {
			for seed := start; seed < min(start+batch, end); seed++ {
				result := linkSearchRun(t, seed)
				if result.settle > worst.settle {
					worst, worstSeed = result, seed
				}
				// The run that came closest to its bound, among those that
				// had anything left to settle.
				if result.settle > 0 && (counted == 0 || result.bound-result.settle < tightest.bound-tightest.settle) {
					tightest, tightestSeed = result, seed
				}
				if result.settle > 0 {
					counted++
				}
				most = max(most, result.handshakes)
				recovered += result.recovered
				unasked.early += result.unasked.early
				unasked.answered += result.unasked.answered
				unasked.charged += result.unasked.charged
				unasked.lapsed += result.unasked.lapsed
				if result.ceiling {
					ceilings++
				}
				forwarded += result.forwarded
				hintedBeside += result.hintedBeside
				beyondChecked += result.beyondChecked
				beyondUnread += result.beyondUnread
				atDeath.arrived += result.atDeath.arrived
				atDeath.forwarded += result.atDeath.forwarded
				if result.lateReady {
					lateReadies++
				}
				if result.heldHint {
					heldHints++
				}
				if result.lazy {
					lazy++
				}
				repeats += result.repeats
				direct += result.direct
				if result.spent > 0 {
					spent++
				}
				rekeyed = max(rekeyed, result.rekeyed)
				if result.waited > 0 {
					if late == 0 || result.bound-result.settle < tightLate.bound-tightLate.settle {
						tightLate, tightLateSeed = result, seed
					}
					if result.waited > slowApp.waited {
						slowApp, slowAppSeed = result, seed
					}
					late++
					if result.settle > result.bound-result.waited {
						beyond++
					}
				}
			}
		})
	}
	if t.Failed() {
		return
	}
	t.Logf("%d seeds from %d: all settled within their bounds; %d had something left to settle when the network turned honest; slowest %v of %v allowed (seed %d); closest to its bound %v of %v (seed %d); %d runs had a step at its ceiling when the network turned honest; %d seeks ended by a probe that passed; most handshakes in a run %d; of the starts nobody asked for, %d were refused as early, %d answered a request that stood and %d were the request whose time had come; records refused as too far ahead brought %d requests forward, and hints to an end seeking beside its channel %d; %d hints arrived at the moment an attempt was destroyed unadopted, and %d of them brought the next request forward; %d runs held the schedule of a late ready",
		seeds, from, counted, worst.settle, worst.bound, worstSeed, tightest.settle, tightest.bound, tightestSeed, ceilings, recovered, most, unasked.early, unasked.answered, unasked.charged, forwarded, hintedBeside, atDeath.arrived, atDeath.forwarded, lateReadies)
	t.Logf("in %d of the runs the applications did not all answer at once, and in %d they did; the Links repeated a request that stood unanswered %d times, each held to the delay it drew; in %d runs an application took time to answer after the network had turned honest, and %d of them settled later than their Links alone were allowed; an application took at most %v in a run, which settled in %v of %v allowed (seed %d); of those runs the closest to what it was allowed settled in %v of %v, %v of that for its applications (seed %d)",
		lazy, seeds-lazy, repeats, late, beyond, slowApp.waited, slowApp.settle, slowApp.bound, slowAppSeed, tightLate.settle, tightLate.bound, tightLate.waited, tightLateSeed)
	t.Logf("%d acts were bound as one attempt on the delays of the path, with no rekey timeout to hide in; %d starts found the attempt past its deadline before the timers had run, and began another", direct, unasked.lapsed)
	t.Logf("of the repeats that a record of the peer's drew for a running probe past a quarter of MaxSkip, %d were read and carried the nonce of the probe's first echo, and %d could not be held so: the peer's keys did not read the repeat or the first echo", beyondChecked, beyondUnread)
	// A search of the default size holds the nonce of such repeats: without
	// one read the rule that the repeat is of the probe's echo is held by
	// nothing here.
	if seeds >= 60 && beyondChecked == 0 {
		t.Errorf("in %d runs no repeat that a record of the peer's drew for a running probe was read and held to the nonce of the probe's first echo; %d could not be read", seeds, beyondUnread)
	}
	// An act that comes to rest with an end at its share of echoes is held
	// to that state wherever a run reaches it (untestable), and no search is
	// required to reach one: in 150,000 seeds and more, measured once, none
	// did. A scripted schedule reaches it
	// (TestLinkEndAtItsShareOfEchoesSeeksUntilTheInitiatorRekeys).
	if spent == 0 {
		t.Logf("no run came to rest with an end up, seeking and at its share of unanswered echoes")
	} else {
		t.Logf("%d runs came to rest with an end up, seeking and at its share of unanswered echoes; a rekey of the channel ended each, the slowest in %v", spent, rekeyed)
	}
	// A search of the default size has runs of both kinds, and its Links
	// repeat a request that stands: without a repeat the rule on repeats is
	// held by nothing here. A dozen seeds can all be of one kind.
	if seeds >= 60 && (repeats == 0 || lazy == 0 || lazy == seeds) {
		t.Errorf("in %d runs the applications did not all answer at once in %d, and %d requests that stood unanswered were repeated; want runs of both kinds, and repeats", seeds, lazy, repeats)
	}
	// A search of the default size holds acts in which one attempt is all
	// that is left, where a Link that is slow by itself shows.
	if seeds >= 60 && direct == 0 {
		t.Errorf("no act in %d runs was bound as one attempt on the delays of the path", seeds)
	}
	// A search of the default size has applications that take time to
	// answer on the honest network, where the bound is held.
	if seeds >= 60 && late == 0 {
		t.Errorf("in no run of %d did an application take time to answer after the network had turned honest", seeds)
	}
	// A search of the default size holds the schedule of a late ready.
	if seeds >= 60 && lateReadies == 0 {
		t.Errorf("no run of %d held the schedule of a ready that comes late", seeds)
	}
	// A search of the default size has a hint bring the request forward
	// right after a channel was given up, where only the delay of that
	// channel keeps the request where it is.
	t.Logf("in %d runs the hint that arrived right after the channel was given up in the last act was let bring the request forward, and left it where the delay of that channel put it", heldHints)
	if seeds >= 60 && heldHints == 0 {
		t.Errorf("in no run of %d was the hint that arrived right after a channel was given up let bring the request forward", seeds)
	}
	// A search of the default size makes starts that the Link did not ask
	// for, and some of them come before the time of the next request.
	if seeds >= 60 && unasked.early == 0 {
		t.Errorf("no run of %d made a start that was refused as early", seeds)
	}
	// A large search makes a start that is the request whose time had come,
	// and has a hint arrive at the moment an attempt is destroyed and bring
	// the next request forward.
	// A search of the default size has hints bring a request forward at an
	// end that seeks beside its channel.
	if seeds >= 60 && hintedBeside == 0 {
		t.Errorf("in no run of %d did a hint bring a request forward at an end that seeks beside its channel", seeds)
	}
	if seeds >= 500 && (unasked.charged == 0 || atDeath.forwarded == 0) {
		t.Errorf("in %d runs %d starts were the request whose time had come, and %d hints at the end of an attempt brought a request forward; want some of each", seeds, unasked.charged, atDeath.forwarded)
	}
	// A search of the default size from the first seed, or a larger one,
	// reaches a seek that a passing probe ended, and most of its runs have
	// something left to settle when the bound is taken.
	if recovered == 0 && seeds >= 60 && from == 0 {
		t.Errorf("no run of %d reached a seek that a passing probe ended", seeds)
	}
	if seeds >= 60 && counted < seeds/2 {
		t.Errorf("only %d runs of %d had anything left to settle when the bound was taken", counted, seeds)
	}
}

// Two schedules of the search in which an application starts a handshake at
// the end of a pause of its process, more than a rekey timeout after the
// attempt it held began and before the timers have run: the call destroys
// that attempt and begins another, which lasts a rekey timeout from the
// call, and the simulation holds the Link to the time of the second
// (linkSim.starts). The test requires that each run made such a start and
// that the Link accepted it.
func TestLinkSearchStartAtTheEndOfAPauseBeginsAnotherAttempt(t *testing.T) {
	for _, seed := range []uint64{102375882, 102389643} {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			if result := linkSearchRun(t, seed); result.unasked.lapsed == 0 {
				t.Fatalf("seed %d: no start of the run found the attempt past its deadline before the timers had run and was accepted; the run made %d starts nobody asked for that were accepted as the request whose time had come, and %d that answered a request", seed, result.unasked.charged, result.unasked.answered)
			}
		})
	}
}
