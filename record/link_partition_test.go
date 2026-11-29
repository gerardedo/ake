// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// partitionApp is how the applications of both ends behave in a partition
// schedule.
type partitionApp uint8

const (
	// appSeals seals one record a second and never probes.
	appSeals partitionApp = iota
	// appProbes also probes whenever no record of the peer's has opened for
	// ten seconds and the limit on probes allows, as the package
	// documentation advises for a peer that has gone quiet.
	appProbes
	// appHolds probes likewise, and seals nothing new between LinkStalled
	// and the event that ends it: it sends the last frame it sealed before
	// LinkStalled again instead.
	appHolds
)

func (a partitionApp) String() string {
	return [...]string{"never probing", "probing", "holding on a stall"}[a]
}

// partitionResult is what one partition schedule measured.
type partitionResult struct {
	// toBob and toAlice are how long after the path came back a record
	// sealed after that moment was delivered to each end.
	toBob, toAlice time.Duration
	// handshakes is the number of new-channel handshakes both ends started
	// after the path came back, and kept whether both ends are on the
	// channel they had before the cut.
	handshakes int
	kept       bool
	// inFlight is whether a channel attempt of either end was in flight at
	// the moment the path came back.
	inFlight bool
	// overtook is whether either end started a new-channel handshake after
	// the path came back and before any probe had failed since: an attempt
	// on the ends' own request delays, which the probes did not cause.
	// stalled is whether either end raised LinkStalled after the path came
	// back, and recovered whether either raised LinkRecovered then.
	overtook, stalled, recovered bool
	// tooFar is the number of records both ends refused as too far ahead
	// after the path came back. keptSealed is the number of messages that
	// the applications kept through a hold and sealed when it ended, and
	// keptDelivered the number of those that their peers were given.
	tooFar, keptSealed, keptDelivered int
}

// partitionSchedule is one partition schedule, as partitionRecoveryWith runs
// it.
type partitionSchedule struct {
	// stream names the jitter stream both Links draw their delays from
	// (linkSim.stream).
	stream string
	app    partitionApp
	// oneWay cuts only what alice sends; cut is how long the path is cut,
	// and late how much later than the record path the handshake path
	// comes back.
	oneWay    bool
	cut, late time.Duration
	// alone, when set, names the one end whose application probes: the
	// application of the other end seals as appSeals does.
	alone string
	// once has an application that holds on a stall send its last frame
	// again only in the first second of the hold, where it otherwise sends
	// it every second until the hold ends.
	once bool
	// release is what an application that holds does with the messages it
	// kept through the hold, one for each second, when the hold ends: zero
	// drops them, releaseAtOnce seals them all in that second, and a
	// number above zero seals that many of them each second, before the
	// message of that second.
	release int
	// loss and jitter are what the path does to the frames sent after it
	// came back: each is lost with probability loss, and the others take up
	// to jitter longer than the path's delay, both drawn from a source
	// seeded with seed.
	loss   float64
	jitter time.Duration
	seed   uint64
	// watch keeps the schedule running until that long after the path came
	// back, also after records flow both ways again.
	watch time.Duration
}

// releaseAtOnce has an application that held on a stall seal everything it
// kept as soon as the hold ends.
const releaseAtOnce = -1

// slower is the longer of the two directions.
func (r partitionResult) slower() time.Duration { return max(r.toBob, r.toAlice) }

// partitionRecovery runs a settled pair whose applications seal one record
// a second each way, with a resend interval of one second and a rekey
// timeout of thirty. It cuts the path for cut, one way (nothing alice sends
// arrives) or both, so that a direction runs more than MaxSkip past what
// the peer opened, and measures from the moment the path is back. The
// simulation is strict: it holds both Links to the rules at every step.
func partitionRecovery(t *testing.T, app partitionApp, oneWay bool, cut time.Duration) partitionResult {
	t.Helper()
	return partitionRecoveryOn(t, "", app, oneWay, cut, 0)
}

// partitionRecoveryLate is partitionRecovery with a handshake path that
// comes back late after the record path has: every handshake is lost until
// then.
func partitionRecoveryLate(t *testing.T, app partitionApp, oneWay bool, cut, late time.Duration) partitionResult {
	t.Helper()
	return partitionRecoveryOn(t, "", app, oneWay, cut, late)
}

// partitionRecoveryOn is partitionRecoveryLate with both Links drawing their
// delays from the named jitter stream (linkSim.stream).
func partitionRecoveryOn(t *testing.T, stream string, app partitionApp, oneWay bool, cut, late time.Duration) partitionResult {
	t.Helper()
	return partitionRecoveryWith(t, partitionSchedule{stream: stream, app: app, oneWay: oneWay, cut: cut, late: late})
}

// partitionRecoveryWith runs one partition schedule as partitionRecovery
// describes.
func partitionRecoveryWith(t *testing.T, s partitionSchedule) partitionResult {
	t.Helper()
	stream, app, oneWay, cut, late := s.stream, s.app, s.oneWay, s.cut, s.late
	n := newLinkSim(t)
	n.stream = stream
	n.strict = true
	n.label = fmt.Sprintf("%s%v, one way %v, cut %v: ", stream, app, oneWay, cut)
	n.delayToA, n.delayToB = partitionPathDelay, partitionPathDelay
	n.start()
	n.settleWithin("first channel", linkTimeout)
	type application struct {
		e          *simEnd
		events     int
		opened     int
		lastOpened time.Time
		nextProbe  time.Time
		stalled    bool
		// again is the last frame the application sealed: the one it
		// sends again while it holds on a stall. sentAgain says it has
		// sent it in the hold that runs.
		again     []byte
		sentAgain bool
		sealed    int
		// kept holds the messages of the seconds of a hold, which an
		// application that releases them seals when the hold ends.
		kept []string
	}
	apps := []*application{{e: n.a}, {e: n.b}}
	for _, p := range apps {
		p.lastOpened, p.opened, p.events = n.now, p.e.opened, len(p.e.events)
	}
	var keptSealed int
	// second is what each application does once a second.
	second := func() {
		for _, p := range apps {
			e := p.e
			for _, event := range e.events[p.events:] {
				switch event {
				case LinkStalled:
					if !p.stalled {
						p.sentAgain = false
					}
					p.stalled = true
				case LinkUp, LinkReplaced, LinkRecovered, LinkDown:
					p.stalled = false
				}
			}
			p.events = len(e.events)
			if e.opened != p.opened {
				p.opened, p.lastOpened = e.opened, n.now
			}
			if app == appHolds && p.stalled {
				if p.again != nil && !(s.once && p.sentAgain) {
					n.send(e, pathRecord, p.again)
					p.sentAgain = true
				}
				if s.release != 0 {
					p.kept = append(p.kept, fmt.Sprintf("kept %s %d", e.name, n.now.Sub(linkStart)))
				}
			} else {
				// What was kept through a hold, before the message of
				// this second: all of it, or as much as the pace allows.
				release := len(p.kept)
				if s.release > 0 {
					release = min(release, s.release)
				}
				for _, message := range p.kept[:release] {
					if frame, err := e.l.Seal([]byte(message)); err == nil {
						keptSealed++
						n.send(e, pathRecord, frame)
					}
				}
				p.kept = p.kept[release:]
				// A record says when it was sealed.
				if frame, err := e.l.Seal([]byte(fmt.Sprintf("%s %d %d", e.name, n.now.Sub(linkStart), p.sealed))); err == nil {
					p.sealed++
					p.again = frame
					n.send(e, pathRecord, frame)
				}
			}
			if app == appSeals || (s.alone != "" && e.name != s.alone) || n.now.Before(p.nextProbe) || !e.l.Status().Up || n.now.Sub(p.lastOpened) < 10*time.Second {
				continue
			}
			out, err := e.l.Probe(n.now)
			switch {
			case err == nil:
				p.nextProbe = n.now.Add(linkTimeout)
				n.handle(e, out)
			case errors.Is(err, ErrProbeLimited):
				if p.nextProbe = e.l.Status().ProbeAfter; !p.nextProbe.After(n.now) {
					p.nextProbe = n.now.Add(linkResend)
				}
			default:
				p.nextProbe = n.now.Add(linkTimeout)
			}
		}
	}
	for end := n.now.Add(5 * time.Second); n.now.Before(end); n.run(time.Second) {
		second()
	}
	tag := n.a.l.Status().Tag
	cutting := true
	var handshakesBack time.Time
	healed := rand.New(rand.NewPCG(s.seed, 0x9a7e))
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if cutting && (!oneWay || f.from == n.a) {
			return true, 0
		}
		if f.kind == pathHandshake && n.now.Before(handshakesBack) {
			return true, 0
		}
		var extra time.Duration
		if s.jitter > 0 {
			extra = time.Duration(healed.Int64N(int64(s.jitter)))
		}
		return s.loss > 0 && healed.Float64() < s.loss, extra
	}
	for end := n.now.Add(cut); n.now.Before(end); n.run(time.Second) {
		second()
	}
	cutting = false
	back := n.now
	handshakesBack = back.Add(late)
	before := n.a.handshakes + n.b.handshakes
	// arrived reports whether e was delivered a record sealed after the
	// path came back, among those delivered from the given one on.
	arrived := func(e *simEnd, from int) bool {
		for _, message := range e.delivered[from:] {
			var name string
			var at, number int64
			if _, err := fmt.Sscan(message, &name, &at, &number); err == nil && strings.HasPrefix(message, e.peer.name) && !linkStart.Add(time.Duration(at)).Before(back) {
				return true
			}
		}
		return false
	}
	var result partitionResult
	result.inFlight = n.a.l.Status().Attempt || n.b.l.Status().Attempt
	fromA, fromB := len(n.a.delivered), len(n.b.delivered)
	stallsA, stallsB := n.a.count(LinkStalled), n.b.count(LinkStalled)
	recoveries := n.a.count(LinkRecovered) + n.b.count(LinkRecovered)
	deliveredA, deliveredB := len(n.a.delivered), len(n.b.delivered)
	droppedA, droppedB := len(n.a.dropped), len(n.b.dropped)
	var atA, atB bool
	for ticks := 0; !(atA && atB) || n.now.Sub(back) < s.watch; ticks++ {
		if !(atA && atB) && n.now.Sub(back) > 40*linkTimeout {
			t.Fatalf("%srecords do not flow both ways again within forty rekey timeouts of the path coming back: %s", n.label, n.describe())
		}
		if ticks%4 == 0 {
			second()
		}
		n.run(250 * time.Millisecond)
		// A failed probe and the handshake its seek asks for come in one
		// step: the probe failed first.
		if !result.stalled && (n.a.count(LinkStalled) != stallsA || n.b.count(LinkStalled) != stallsB) {
			result.stalled = true
		}
		if !result.stalled && n.a.handshakes+n.b.handshakes != before {
			result.overtook = true
		}
		if !atB && arrived(n.b, fromB) {
			atB, result.toBob = true, n.now.Sub(back)
		}
		if !atA && arrived(n.a, fromA) {
			atA, result.toAlice = true, n.now.Sub(back)
		}
		fromA, fromB = len(n.a.delivered), len(n.b.delivered)
	}
	if n.a.count(LinkStalled) != stallsA || n.b.count(LinkStalled) != stallsB {
		result.stalled = true
	}
	result.recovered = n.a.count(LinkRecovered)+n.b.count(LinkRecovered) != recoveries
	for _, d := range []struct {
		e                  *simEnd
		delivered, dropped int
	}{{n.a, deliveredA, droppedA}, {n.b, deliveredB, droppedB}} {
		for _, err := range d.e.dropped[d.dropped:] {
			if errors.Is(err, ErrTooFarAhead) {
				result.tooFar++
			}
		}
		for _, message := range d.e.delivered[d.delivered:] {
			if strings.HasPrefix(message, "kept ") {
				result.keptDelivered++
			}
		}
	}
	result.keptSealed = keptSealed
	result.handshakes = n.a.handshakes + n.b.handshakes - before
	result.kept = n.a.l.Status().Tag == tag && n.b.l.Status().Tag == tag
	return result
}

// partitionCuts are the cuts the partition tests run: ten minutes and an
// hour, of both directions and of one.
var partitionCuts = []struct {
	oneWay bool
	cut    time.Duration
}{
	{false, 10 * time.Minute}, {false, time.Hour}, {true, 10 * time.Minute}, {true, time.Hour},
}

// After a cut long enough for a direction to run more than MaxSkip ahead,
// nothing the peer seals on the channel opens, so no probe can pass and no
// record tells a Link that seeks that the path is back. What does arrive is
// the peer's records, refused as too far ahead, and the first of them
// brings the next request for a handshake forward. An application that
// probed through the cut, whose Link therefore seeks with its request step
// at the ceiling, is back no later than one that never probed, whose Link
// starts a probe one rekey timeout after the first such record and seeks
// when it fails: two rekey timeouts are the margin.
//
// That is with both paths back together, so that the handshake of the
// request brought forward arrives. Where it is lost the order is the other
// way round (TestLinkProbingApplicationRecoversLaterWhereItsFirstHandshakeIsLost).
func TestLinkProbingApplicationRecoversFromALongCutNoLaterThanOneThatNeverProbes(t *testing.T) {
	for _, c := range partitionCuts {
		never := partitionRecovery(t, appSeals, c.oneWay, c.cut)
		probing := partitionRecovery(t, appProbes, c.oneWay, c.cut)
		holding := partitionRecovery(t, appHolds, c.oneWay, c.cut)
		t.Logf("one way %v, cut %v: records flow both ways again after %v (never probing; %d handshakes), %v (probing; %d), %v (holding on a stall; %d, channel kept %v)",
			c.oneWay, c.cut, never.slower(), never.handshakes, probing.slower(), probing.handshakes, holding.slower(), holding.handshakes, holding.kept)
		// One rekey timeout until the probe, half of one until it fails,
		// and the handshake.
		if never.slower() > 2*linkTimeout {
			t.Errorf("one way %v, cut %v: an application that never probes is back after %v, want within two rekey timeouts", c.oneWay, c.cut, never.slower())
		}
		if got := never.slower().Truncate(time.Second); got != partitionFigures.never {
			t.Errorf("one way %v, cut %v: an application that never probes is back after %v, and the documents state %v", c.oneWay, c.cut, never.slower(), partitionFigures.never)
		}
		for _, r := range []struct {
			app partitionApp
			got partitionResult
		}{{appProbes, probing}, {appHolds, holding}} {
			if r.got.toBob > never.toBob+2*linkTimeout || r.got.toAlice > never.toAlice+2*linkTimeout {
				t.Errorf("one way %v, cut %v, %v: records flow again after %v toward bob and %v toward alice; never probing it is %v and %v, and two rekey timeouts more are allowed",
					c.oneWay, c.cut, r.app, r.got.toBob, r.got.toAlice, never.toBob, never.toAlice)
			}
		}
	}
}

// The gain of probing through a long cut depends on the first handshake
// after it. The request that the first refused record brings forward is
// charged to a request step which the cut left at its ceiling, and such a
// record brings a request forward once in eight rekey timeouts. Where the
// handshake path comes back 35 seconds after the record path, that
// handshake is lost: the pair whose applications probed has records flowing
// both ways again when the allowance is whole, a little more than eight
// rekey timeouts after the path came back, and the pair whose applications
// never probed, whose request steps the cut did not raise, after the 46
// seconds it takes with both paths back together.
func TestLinkProbingApplicationRecoversLaterWhereItsFirstHandshakeIsLost(t *testing.T) {
	const late = 35 * time.Second
	for _, oneWay := range []bool{false, true} {
		never := partitionRecoveryLate(t, appSeals, oneWay, time.Hour, late)
		probing := partitionRecoveryLate(t, appProbes, oneWay, time.Hour, late)
		t.Logf("one way %v, cut 1h, handshake path back %v after the record path: records flow both ways again after %v (never probing; %d handshakes), %v (probing; %d)",
			oneWay, late, never.slower(), never.handshakes, probing.slower(), probing.handshakes)
		if never.slower() > 2*linkTimeout {
			t.Errorf("one way %v: an application that never probes is back after %v, want within two rekey timeouts", oneWay, never.slower())
		}
		if lo, hi := linkBackoffCap*linkTimeout, linkBackoffCap*linkTimeout+5*linkResend; probing.slower() < lo || probing.slower() > hi {
			t.Errorf("one way %v: an application that probes is back after %v, want %v to %v: when a record may bring a request forward again", oneWay, probing.slower(), lo, hi)
		}
		if got := never.slower().Truncate(time.Second); got != partitionFigures.never {
			t.Errorf("one way %v: an application that never probes is back after %v, and the documents state %v", oneWay, never.slower(), partitionFigures.never)
		}
		if got := probing.slower().Truncate(time.Second); got != partitionFigures.lateProbing {
			t.Errorf("one way %v: an application that probes is back after %v, and the documents state %v", oneWay, probing.slower(), partitionFigures.lateProbing)
		}
	}
}

// After each of partitionCuts, with both paths back together, a pair of
// which both applications probe, or only one does, has records flowing both
// ways again within the time the documents state, except where only one
// probes and the cut stopped only what that one sent (a cut of what alice
// sends, with only alice probing): that pair takes the time of a pair that
// does not probe. Every one of holdingStreams' jitter streams is run, and
// over all of them the slowest pair that probes is back in as many seconds
// begun as the documents state: the time is a bound that each of those
// streams of the Links' Rand keeps, on a path whose delay is fixed at
// partitionPathDelay, and no looser. A short run takes two streams and
// holds the bound only.
func TestLinkPairWithOneProbingApplicationRecoversAsTheDocumentsState(t *testing.T) {
	var slowest time.Duration
	for _, stream := range holdingStreams() {
		for _, c := range partitionCuts {
			for _, alone := range []string{"", "alice", "bob"} {
				got := partitionRecoveryWith(t, partitionSchedule{stream: stream, app: appProbes, alone: alone, oneWay: c.oneWay, cut: c.cut})
				if c.oneWay && alone == "alice" {
					if back := got.slower().Truncate(time.Second); back != partitionFigures.never {
						t.Errorf("%sone way %v, cut %v, only alice probing: the pair is back after %v; want %v", stream, c.oneWay, c.cut, got.slower(), partitionFigures.never)
					}
					continue
				}
				slowest = max(slowest, got.slower())
				if got.slower() > partitionFigures.within {
					t.Errorf("%sone way %v, cut %v, probing %q (empty for both): the pair is back after %v; want within %v", stream, c.oneWay, c.cut, alone, got.slower(), partitionFigures.within)
				}
			}
		}
	}
	t.Logf("the slowest pair that probes was back after %v", slowest)
	if !testing.Short() && wholeSeconds(slowest) != int(partitionFigures.within/time.Second) {
		t.Errorf("over %d jitter streams the slowest pair that probes was back after %v, %d seconds begun, and the documents state within %v", holdingStreamCount, slowest, wholeSeconds(slowest), partitionFigures.within)
	}
}

// On every jitter stream, after the late cut of an hour, a pair of which
// only one application probes is back after the time of a pair that never
// probes or after the shorter time where a request falls after the
// handshake path is back, for a cut of both directions whichever
// application probes; after the time of a pair that never probes for a cut
// of only what the probing application sends; and after the time of a pair
// whose applications both probe, or the shorter time, for a cut of only
// what the other one sends. On how many streams the shorter time comes is
// what the documents state. A short run takes two streams and does not
// count them.
func TestLinkPairWithOneProbingApplicationAfterALateCutTakesTheTimesTheDocumentsState(t *testing.T) {
	const late = 35 * time.Second
	for _, c := range []struct {
		oneWay        bool
		alone         string
		other         time.Duration
		answered      int
		answeredWords string
	}{
		{false, "alice", partitionFigures.never, partitionFigures.lateAloneBoth, "a cut of both directions"},
		{false, "bob", partitionFigures.never, partitionFigures.lateAloneBoth, "a cut of both directions"},
		{true, "alice", partitionFigures.never, 0, "a cut of what the probing application sends"},
		{true, "bob", partitionFigures.lateProbing, partitionFigures.lateAloneOther, "a cut of what the other application sends"},
	} {
		answered := 0
		for _, stream := range holdingStreams() {
			got := partitionRecoveryOnAlone(t, stream, c.alone, c.oneWay, time.Hour, late)
			switch back := got.slower().Truncate(time.Second); back {
			case c.other:
			case partitionFigures.lateAnswered:
				answered++
			default:
				t.Errorf("%s%s, only %s probing: the pair is back after %v; the documents state %v or %v", stream, c.answeredWords, c.alone, got.slower(), c.other, partitionFigures.lateAnswered)
			}
		}
		if !testing.Short() && answered != c.answered {
			t.Errorf("%s, only %s probing: the shorter time on %d of %d streams, and the documents state %d", c.answeredWords, c.alone, answered, holdingStreamCount, c.answered)
		}
	}
}

// partitionRecoveryOnAlone is partitionRecoveryOn for a pair of which only
// the application of the end named alone probes.
func partitionRecoveryOnAlone(t *testing.T, stream, alone string, oneWay bool, cut, late time.Duration) partitionResult {
	t.Helper()
	return partitionRecoveryWith(t, partitionSchedule{stream: stream, app: appProbes, alone: alone, oneWay: oneWay, cut: cut, late: late})
}

// On every jitter stream, after the same late cut, an application that
// never probes is back after the same time as on the default stream, and
// one that probes either after the time of the default stream or, where a
// request it had drawn falls after the handshake path is back, after the
// shorter time the documents state; the documents also state on how many
// of the streams that happens, for a cut of both directions and of one. A
// short run takes two streams and does not count them.
func TestLinkProbingApplicationRecoversAtOnceWhereARequestFallsAfterTheHandshakePathIsBack(t *testing.T) {
	const late = 35 * time.Second
	for _, oneWay := range []bool{false, true} {
		answered := 0
		for _, stream := range holdingStreams() {
			never := partitionRecoveryOn(t, stream, appSeals, oneWay, time.Hour, late)
			if got := never.slower().Truncate(time.Second); got != partitionFigures.never {
				t.Errorf("%sone way %v: an application that never probes is back after %v, and the documents state %v", stream, oneWay, never.slower(), partitionFigures.never)
			}
			probing := partitionRecoveryOn(t, stream, appProbes, oneWay, time.Hour, late)
			switch got := probing.slower().Truncate(time.Second); got {
			case partitionFigures.lateProbing:
			case partitionFigures.lateAnswered:
				answered++
			default:
				t.Errorf("%sone way %v: an application that probes is back after %v, and the documents state %v or %v", stream, oneWay, probing.slower(), partitionFigures.lateProbing, partitionFigures.lateAnswered)
			}
		}
		want := partitionFigures.lateAnsweredBoth
		if oneWay {
			want = partitionFigures.lateAnsweredOne
		}
		if !testing.Short() && answered != want {
			t.Errorf("one way %v: on %d of %d jitter streams a request fell after the handshake path was back, and the documents state %d", oneWay, answered, holdingStreamCount, want)
		}
	}
}

// An application that seals nothing new between LinkStalled and the event
// that ends it keeps its direction within what the peer accepts through a
// cut of both directions: the records it sealed before the first probe
// failed and the Link's echoes stay below MaxSkip together. When the path
// is back the frame it sends again opens at the peer, the peer's Link
// probes on it, and both seeks end on probes that pass. The pair is on the
// channel it had, without a handshake, a little more than one rekey timeout
// after the path came back at the latest: the probe waits for the limit of
// one per rekey timeout.
//
// That holds unless an attempt overtakes the probes. Both ends went on
// asking for handshakes through the cut, on their request steps, and each
// attempt lasts one rekey timeout of the eleven or so between two requests.
// An attempt that is in flight at that moment is retransmitted like any
// other, reaches the peer, and the pair goes on with the channel it makes:
// the old one is replaced, without a handshake started after the path came
// back, and what the application sent again on the old one is sealed anew
// by an application that follows LinkReplaced. No probe starts while an
// attempt is in flight, so where such an attempt ends unadopted the probe
// that keeps the old channel waits for it, and for the limit of one per
// rekey timeout after it: two rekey timeouts and five resend intervals are
// allowed there. An attempt that starts after the path came back and before
// the probes have passed replaces the channel likewise.
//
// The property is held on every one of holdingStreams' jitter streams: with
// no attempt in flight when the path came back and none started before the
// probes passed, the channel is kept, no probe fails after the path came
// back, no handshake is started, and records flow both ways again within a
// rekey timeout and five resend intervals. An attempt started before the
// probes passed is one that an end started on its own request delays,
// before any probe had failed since the path came back; one that a failed
// probe asked for is the property failing. The counts of each case
// and the times are held to the ranges the documents state.
//
// The cuts are sixty, from ten minutes to seventy-six in steps of
// sixty-seven seconds, so that the path comes back at many points of the
// ends' request delays, with and without an attempt in flight.
func TestLinkApplicationThatHoldsOnAStallKeepsItsChannelUnlessAnAttemptWasInFlightAtHealing(t *testing.T) {
	const said = "One that holds keeps its channel and spends no handshake after the path is back where no attempt is in flight then or starts before the probes pass, and its records flow again once the probes pass, which wait for the limit of one probe per RekeyTimeout."
	if !strings.Contains(foldDocument(t, "doc.go"), said) {
		t.Errorf("doc.go does not say: %s", said)
	}
	h := holdingFigures
	var ranges holdingRanges
	defer ranges.exact(t)
	for _, stream := range holdingStreams() {
		var inFlight, keptInFlight, started int
		var slowest, slowestInFlight time.Duration
		for k := range 60 {
			cut := 10*time.Minute + time.Duration(k)*67*time.Second
			got := partitionRecoveryOn(t, stream, appHolds, false, cut, 0)
			if got.slower() > 2*linkTimeout+5*linkResend {
				t.Errorf("%scut %v: records flow both ways again after %v, want within two rekey timeouts and five resend intervals", stream, cut, got.slower())
			}
			switch {
			case got.inFlight:
				inFlight++
				slowestInFlight = max(slowestInFlight, got.slower())
				if got.kept {
					keptInFlight++
				}
			case got.overtook:
				started++
			default:
				slowest = max(slowest, got.slower())
				if !got.kept || got.stalled || got.handshakes != 0 {
					t.Errorf("%scut %v: no attempt was in flight when the path came back and none started before the probes passed, and the channel was kept %v, a probe failed after the path came back %v, %d handshakes were started; want the channel kept, no probe failed and none", stream, cut, got.kept, got.stalled, got.handshakes)
				}
				if got.slower() > linkTimeout+5*linkResend {
					t.Errorf("%scut %v: records flow both ways again after %v, want within a rekey timeout and five resend intervals", stream, cut, got.slower())
				}
			}
		}
		t.Logf("%s60 cuts of both directions, 10 to 76 minutes: an attempt was in flight when the path came back in %d, and the channel was kept after %d of those; one started before the probes passed in %d; records flowed both ways again after at most %v in the others and %v with an attempt in flight",
			stream, inFlight, keptInFlight, started, slowest, slowestInFlight)
		if inFlight == 0 || inFlight+started == 60 {
			t.Errorf("%san attempt was in flight when the path came back in %d of 60 cuts and started before the probes passed in %d: the cuts do not reach both cases", stream, inFlight, started)
		}
		ranges.holds(t, "cuts with an attempt in flight", stream, h.sixtyInFlight, inFlight)
		ranges.holds(t, "of those, cuts after which the channel was kept", stream, h.sixtyKeptInFlight, keptInFlight)
		ranges.holds(t, "cuts with an attempt started before the probes passed", stream, h.sixtyStarted, started)
		ranges.holds(t, "seconds begun until records flowed both ways again, with no attempt", stream, h.sixtySlowest, wholeSeconds(slowest))
		ranges.holds(t, "seconds begun until records flowed both ways again, with an attempt in flight", stream, h.sixtySlowestInFlight, wholeSeconds(slowestInFlight))
	}
}

// wholeSeconds is a duration in whole seconds, a part of a second counted
// as one more: records that flowed again after it flowed again within that.
func wholeSeconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// holdingStreamCount is the number of jitter streams that the property and
// the figures of an application that holds on a stall are held over
// (linkSim.stream).
const holdingStreamCount = 16

// holdingStreams returns the names of those jitter streams: the
// simulation's own, which has no name, and others. A short run takes two of
// them.
func holdingStreams() []string {
	count := holdingStreamCount
	if testing.Short() {
		count = 2
	}
	streams := []string{""}
	for k := 1; k < count; k++ {
		streams = append(streams, fmt.Sprintf("stream %d: ", k))
	}
	return streams
}

// holdingRange is what the documents state of a figure that changes with
// the delays drawn: the least and the most it was over holdingStreamCount
// jitter streams.
type holdingRange struct{ least, most int }

// holdingRanges keeps, for each figure, the least and the most that the
// streams of one test gave, so that the ends of a stated range are held as
// well as its inside.
type holdingRanges struct {
	order []string
	drawn map[string]*holdingDrawn
}

// holdingDrawn is what one figure was over the streams that a test ran.
type holdingDrawn struct {
	stated      holdingRange
	least, most int
}

// holds requires that the figure of one stream is within its stated range,
// and notes it.
func (r *holdingRanges) holds(t *testing.T, what, stream string, stated holdingRange, got int) {
	t.Helper()
	if got < stated.least || got > stated.most {
		t.Errorf("%s%s: %d, outside the stated range of %d to %d", stream, what, got, stated.least, stated.most)
	}
	seen, ok := r.drawn[what]
	if !ok {
		if r.drawn == nil {
			r.drawn = map[string]*holdingDrawn{}
		}
		r.order = append(r.order, what)
		r.drawn[what] = &holdingDrawn{stated: stated, least: got, most: got}
		return
	}
	seen.least, seen.most = min(seen.least, got), max(seen.most, got)
}

// exact requires, of a run over all holdingStreamCount streams, that the
// least and the most of each figure are the two ends of its stated range:
// the range says what those streams gave, no less and no more. A short run
// holds each figure within its range only.
func (r *holdingRanges) exact(t *testing.T) {
	t.Helper()
	if testing.Short() {
		return
	}
	for _, what := range r.order {
		seen := r.drawn[what]
		t.Logf("%-80s %3d to %3d over %d jitter streams", what, seen.least, seen.most, holdingStreamCount)
		if seen.least != seen.stated.least || seen.most != seen.stated.most {
			t.Errorf("%s: %d to %d over %d jitter streams, and the range stated is %d to %d", what, seen.least, seen.most, holdingStreamCount, seen.stated.least, seen.stated.most)
		}
	}
}

// sixtyCut is the cut of the k-th of the sixty schedules of ten to
// seventy-six minutes.
func sixtyCut(k int) time.Duration { return 10*time.Minute + time.Duration(k)*67*time.Second }

// An application that holds on a stall sends its frame again at the
// interval at which it would have sealed one, until the event that ends the
// hold. Sent only in the first second of the hold, the frame is lost in the
// cut, and when the path is back nothing of the application's arrives that
// the peer could open: no record of its asks the peer's Link for a probe,
// and the channel is kept only where a probe passes before a handshake of
// either Link replaces it. The probes that failed in the cut hold the next
// ones back by a delay that grows with the cut, and the Links go on asking
// for handshakes, so that is seldom.
//
// Of the sixty cuts of ten to seventy-six minutes, those after which the
// frame sent every second kept the channel, with no attempt in flight at
// the end and none started before the probes passed, are run again with
// the frame sent once. The counts of both are held to the ranges the
// documents state.
func TestLinkHoldingApplicationKeepsItsChannelBySendingItsFrameUntilTheHoldEnds(t *testing.T) {
	h := holdingFigures
	var ranges holdingRanges
	defer ranges.exact(t)
	for _, stream := range holdingStreams() {
		var again, once int
		for k := range 60 {
			s := partitionSchedule{stream: stream, app: appHolds, cut: sixtyCut(k)}
			if got := partitionRecoveryWith(t, s); got.inFlight || got.overtook || !got.kept {
				continue
			}
			again++
			s.once = true
			if partitionRecoveryWith(t, s).kept {
				once++
			}
		}
		t.Logf("%s60 cuts of both directions, 10 to 76 minutes: the frame sent again every second kept the channel with no attempt in the way after %d, and sent once after %d of those", stream, again, once)
		if 2*once >= again {
			t.Errorf("%sthe frame sent once kept the channel after %d of the %d cuts after which the frame sent every second kept it, want fewer than half", stream, once, again)
		}
		ranges.holds(t, "cuts after which the frame sent every second kept the channel with no attempt", stream, h.sixtyAgainKept, again)
		ranges.holds(t, "of those, cuts after which the frame sent once kept it", stream, h.sixtyOnceKept, once)
	}
}

// After the event that ends a hold, an application seals what it kept at a
// pace that the path keeps in order within MaxSkip, as the package
// documentation says under "The two paths". On a path that, once it is
// back, delays each frame by 50 to 250 milliseconds, four kept messages a
// second beside the new one all open at the peer, nothing is refused, and
// the channel is kept wherever no attempt is in the way. Sealed in the
// second the hold ends, the kept messages reach that path as one burst that
// it reorders: every such schedule has records refused as too far ahead and
// kept messages that never open, and on some the refusals stop a direction
// and the channel is replaced where the paced release kept it.
func TestLinkHoldingApplicationSealsWhatItKeptAtThePaceOfThePath(t *testing.T) {
	var burstOnly int
	for i, stream := range []string{"", "stream 1: "} {
		for k := range 6 {
			cut := 10*time.Minute + time.Duration(k)*469*time.Second
			s := partitionSchedule{stream: stream, app: appHolds, cut: cut, release: 4, jitter: partitionJitter, seed: uint64(1000*i + k), watch: 5 * time.Minute}
			paced := partitionRecoveryWith(t, s)
			s.release = releaseAtOnce
			burst := partitionRecoveryWith(t, s)
			t.Logf("%scut %v: four kept messages a second: %d sealed, %d opened, %d records refused as too far ahead, channel kept %v; all at once: %d sealed, %d opened, %d refused, channel kept %v",
				stream, cut, paced.keptSealed, paced.keptDelivered, paced.tooFar, paced.kept, burst.keptSealed, burst.keptDelivered, burst.tooFar, burst.kept)
			if paced.keptSealed == 0 || paced.keptDelivered != paced.keptSealed || paced.tooFar != 0 {
				t.Errorf("%scut %v: sealed four a second, %d kept messages opened of the %d sealed, and %d records were refused as too far ahead; want every one opened and none refused", stream, cut, paced.keptDelivered, paced.keptSealed, paced.tooFar)
			}
			inTheWay := paced.inFlight || paced.overtook
			if !inTheWay && (!paced.kept || paced.handshakes != 0) {
				t.Errorf("%scut %v: sealed four a second, with no attempt in the way, the channel was kept %v and %d handshakes were started; want it kept and none", stream, cut, paced.kept, paced.handshakes)
			}
			if burst.tooFar == 0 || burst.keptDelivered >= burst.keptSealed {
				t.Errorf("%scut %v: sealed at once, %d kept messages opened of the %d sealed, and %d records were refused as too far ahead; want refusals and kept messages lost", stream, cut, burst.keptDelivered, burst.keptSealed, burst.tooFar)
			}
			if !inTheWay && paced.kept && !burst.kept {
				burstOnly++
			}
		}
	}
	if burstOnly == 0 {
		t.Error("in no schedule did the kept messages sealed at once cost the channel that the paced release kept")
	}
}

// On a path that loses frames, the frame sent again, the resend of rule 12
// that it draws, and the answers can be lost after the path is back as in
// the cut, and a probe that runs then can fail: LinkStalled after the path
// came back, and then either LinkRecovered, when a later probe passes on
// the channel the pair had, or a handshake that replaces it. The sixty cuts
// of ten to seventy-six minutes are run on a path that, once it is back,
// loses one frame in ten and delays the others by 50 to 250 milliseconds.
// Where no probe fails after the path came back and no attempt is in the
// way, the channel is kept with no handshake, as on a path that loses
// nothing. The counts of the others are held to the ranges the documents
// state.
func TestLinkHoldingOnAStallOnAPathThatLosesFrames(t *testing.T) {
	h := holdingFigures
	var ranges holdingRanges
	defer ranges.exact(t)
	for i, stream := range holdingStreams() {
		var stalled, kept, replaced int
		var slowest time.Duration
		for k := range 60 {
			s := partitionSchedule{stream: stream, app: appHolds, cut: sixtyCut(k), loss: 0.1, jitter: partitionJitter, seed: uint64(1000*i + k), watch: 5 * time.Minute}
			got := partitionRecoveryWith(t, s)
			switch {
			case got.inFlight || got.overtook:
			case !got.stalled:
				if !got.kept || got.handshakes != 0 {
					t.Errorf("%scut %v: no attempt was in the way and no probe failed after the path came back, and the channel was kept %v with %d handshakes; want it kept with none", stream, s.cut, got.kept, got.handshakes)
				}
			default:
				stalled++
				slowest = max(slowest, got.slower())
				switch {
				case got.kept && got.recovered:
					kept++
				case !got.kept && got.handshakes != 0:
					replaced++
				default:
					t.Errorf("%scut %v: a probe failed after the path came back, and the channel was kept %v, LinkRecovered raised %v, %d handshakes started; want the channel kept with LinkRecovered, or replaced by a handshake", stream, s.cut, got.kept, got.recovered, got.handshakes)
				}
			}
		}
		t.Logf("%s60 cuts of both directions, 10 to 76 minutes, losing one frame in ten once the path is back: a probe failed after the path came back in %d with no attempt in the way; the channel was kept after %d of those and replaced after %d; records flowed both ways again after at most %v in those", stream, stalled, kept, replaced, slowest)
		ranges.holds(t, "lossy: cuts with no attempt in which a probe failed after the path came back", stream, h.lossyStalled, stalled)
		ranges.holds(t, "lossy: of those, cuts after which the channel was kept", stream, h.lossyKept, kept)
		ranges.holds(t, "lossy: of those, cuts after which the channel was replaced", stream, h.lossyReplaced, replaced)
		// A stream on which no probe failed after the path came back has no
		// such time to give.
		if stalled > 0 {
			ranges.holds(t, "lossy: seconds begun until records flowed both ways again after the slowest of those", stream, h.lossyStalledSlowest, wholeSeconds(slowest))
		}
	}
}

// Holding on a stall keeps the channel where no attempt of either end
// overtakes the probes: none in flight when the path comes back, and none
// started before the probes have passed. Both Links go on asking for
// handshakes through the cut, at delays that double from one resend
// interval, so in the first eight rekey timeouts or so after the first
// probe failed one attempt follows another within less than the rekey
// timeout a probe can wait for its turn, and a path that comes back then is
// found by an attempt: the channel is seldom kept through a cut shorter
// than four minutes, and mostly through one of seven minutes or more. The
// property is held on every one of holdingStreams' jitter streams, and the
// counts to the ranges the documents state.
//
// The cuts are from twenty seconds to ten minutes in steps of 23 seconds.
func TestLinkHoldingOnAStallKeepsItsChannelWhereNoAttemptOvertakesTheProbes(t *testing.T) {
	h := holdingFigures
	var ranges holdingRanges
	defer ranges.exact(t)
	for _, stream := range holdingStreams() {
		var short, shortKept, long, longKept, started int
		for cut := 20 * time.Second; cut <= 10*time.Minute; cut += 23 * time.Second {
			got := partitionRecoveryOn(t, stream, appHolds, false, cut, 0)
			if !got.inFlight && got.overtook {
				started++
			}
			if !got.inFlight && !got.overtook && (!got.kept || got.stalled || got.handshakes != 0) {
				t.Errorf("%scut %v: no attempt was in flight when the path came back and none started before the probes passed, and the channel was kept %v, a probe failed after the path came back %v, %d handshakes were started; want the channel kept, no probe failed and none", stream, cut, got.kept, got.stalled, got.handshakes)
			}
			if got.slower() > 2*linkTimeout+5*linkResend {
				t.Errorf("%scut %v: records flow both ways again after %v, want within two rekey timeouts and five resend intervals", stream, cut, got.slower())
			}
			switch {
			case cut < 4*time.Minute:
				short++
				if got.kept {
					shortKept++
				}
			case cut >= 7*time.Minute:
				long++
				if got.kept {
					longKept++
				}
			}
		}
		t.Logf("%scuts of both directions, 20 seconds to 10 minutes: the channel was kept in %d of the %d shorter than four minutes and in %d of the %d of seven minutes or more", stream, shortKept, short, longKept, long)
		if short != h.short || long != h.long {
			t.Errorf("%d cuts shorter than four minutes and %d of seven minutes or more; the documents state %d and %d", short, long, h.short, h.long)
		}
		ranges.holds(t, "cuts shorter than four minutes after which the channel was kept", stream, h.shortKept, shortKept)
		ranges.holds(t, "cuts of seven minutes or more after which the channel was kept", stream, h.longKept, longKept)
		ranges.holds(t, "cuts with an attempt started before the probes passed", stream, h.shortStarted, started)
	}
}

// Two schedules of an application that holds on a stall, each on a jitter
// stream of its own, in which the path comes back while no attempt is in
// flight and none starts before the probes pass, and in which the pair is
// on the channel it had, with no handshake, within a rekey timeout and five
// resend intervals.
//
// In the first, a probe runs at each end when the path comes back. Its
// echoes were sealed into the cut and lost there, and the quarter of
// MaxSkip that rule 12 allows resends refuses it any more: the share was
// spent in the cut. The frame the peer sends again opens, and the probe
// resends its echo once more in that step, so it passes. Without that
// resend the probe fails on a channel that works, and a handshake replaces
// the channel minutes later.
//
// In the second, the first probe at each end starts less than a rekey
// timeout after an attempt of that end ended unadopted, so it does not end
// the seek when it passes. The echo of the peer's own probe is a record of
// the peer's that opens after it, and asks for the next probe, which starts
// one rekey timeout after the first and ends the seek.
func TestLinkHoldingOnAStallKeepsItsChannelWhenAProbeRunsAtHealing(t *testing.T) {
	for _, c := range []struct {
		stream string
		cut    time.Duration
	}{
		{"s2", 16*time.Minute + 42*time.Second},
		{"s1", 15*time.Minute + 35*time.Second},
	} {
		got := partitionRecoveryOn(t, c.stream, appHolds, false, c.cut, 0)
		t.Logf("jitter stream %q, cut %v: channel kept %v, %d handshakes after the path came back, an attempt in flight then %v; records flow both ways again after %v",
			c.stream, c.cut, got.kept, got.handshakes, got.inFlight, got.slower())
		if got.inFlight {
			t.Fatalf("jitter stream %q, cut %v: an attempt was in flight when the path came back; the schedule shows nothing", c.stream, c.cut)
		}
		if !got.kept || got.handshakes != 0 || got.slower() > linkTimeout+5*linkResend {
			t.Errorf("jitter stream %q, cut %v: channel kept %v, %d handshakes after the path came back, records flow both ways again after %v; want the channel kept, no handshake, and records within a rekey timeout and five resend intervals",
				c.stream, c.cut, got.kept, got.handshakes, got.slower())
		}
	}
}
