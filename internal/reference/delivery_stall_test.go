// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"math"
	"slices"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// deliveryCutPath is the path of the cuts the documents state figures for:
// it loses a tenth of the frames, and delays each by 10 to 250 ms.
var deliveryCutPath = deliveryPath{Loss: 0.10, Dup: 0.03, MinDelay: 10 * time.Millisecond, MaxDelay: 250 * time.Millisecond}

// deliveryCutCost is what one cut cost a pair, and what followed it.
type deliveryCutCost struct {
	kept           bool // both ends hold the channel they held before the cut
	handshakes     int  // performed by both ends from the start of the cut
	probes         int  // Link.Probe returned nil at a reported stall
	rebuilds       int
	stalls         int
	first, drained time.Duration
	// resend is the ends' ResendInterval, and resendWait the longest wait
	// before a frame that is not acknowledged is sent again.
	resend, resendWait time.Duration
}

// runDeliveryCutCost has both applications offer ten messages a second
// through a cut of d, over a path that loses a tenth, and until each has
// been handed a message after the cut. Then they offer nothing more and the
// backlog drains. toward is -1 for a cut of both directions, or the end that
// nothing reaches. tests says whether the applications test the channel at
// every reported stall (stalled) or wait.
func runDeliveryCutCost(t *testing.T, seed uint64, d time.Duration, toward int, tests bool) deliveryCutCost {
	t.Helper()
	return runDeliveryCutOver(t, seed, DeliveryOptions{}, deliveryCutPath, d, toward, tests, true)
}

// runDeliveryCutOver is runDeliveryCutCost with the Deliveries' options and
// the path given. Without drain it returns when each end has been handed a
// message after the cut, and the cost has no time for the backlog.
func runDeliveryCutOver(t *testing.T, seed uint64, opts DeliveryOptions, path deliveryPath, d time.Duration, toward int, tests, drain bool) deliveryCutCost {
	t.Helper()
	return runDeliveryCutThenPath(t, seed, opts, path, path, d, toward, tests, drain)
}

// runDeliveryCutThenPath is runDeliveryCutOver with another path from the
// moment the cut ends: the frames sent from then on are lost, duplicated and
// delayed as after says.
func runDeliveryCutThenPath(t *testing.T, seed uint64, opts DeliveryOptions, path, after deliveryPath, d time.Duration, toward int, tests, drain bool) deliveryCutCost {
	t.Helper()
	n := newDeliveryNet(t, seed, opts, path)
	n.tests = tests
	rate := [2]int{10, 10}
	n.traffic(20*time.Second, rate, nil)
	a, b := n.ends[0], n.ends[1]
	tag := a.link.Status().Tag
	if !a.link.Status().Up || b.link.Status().Tag != tag {
		t.Fatalf("seed %d: no channel before the cut: %+v and %+v", seed, a.link.Status(), b.link.Status())
	}
	handshakes := a.handshakes + b.handshakes
	for i := range 2 {
		n.cut[i] = toward < 0 || toward == i
	}
	cutAt := n.now
	n.traffic(d, rate, nil)
	// traffic offers in tenths of a second and stops at the last whole one:
	// the rest of d passes with nothing offered, so that the cut lasts d.
	n.advance(d - n.now.Sub(cutAt))
	if n.now.Sub(cutAt) != d {
		t.Fatalf("seed %d: a cut of %v lasted %v", seed, d, n.now.Sub(cutAt))
	}
	n.cut, n.path = [2]bool{}, after
	healed := n.now
	a.firstGot, b.firstGot = time.Time{}, time.Time{}
	for a.firstGot.IsZero() || b.firstGot.IsZero() {
		if n.now.Sub(healed) > 30*time.Minute {
			t.Fatalf("seed %d, cut %v toward %d, testing %v: no message handed over at both ends half an hour after the cut: %+v, %+v and %+v, %+v",
				seed, d, toward, tests, a.d.Status(), a.link.Status(), b.d.Status(), b.link.Status())
		}
		n.traffic(100*time.Millisecond, rate, nil)
	}
	cost := deliveryCutCost{first: max(a.firstGot.Sub(healed), b.firstGot.Sub(healed))}
	cost.resend, cost.resendWait = a.d.opts.ResendInterval, a.d.wait(deliveryBackoffCap)
	if drain {
		n.drain(time.Hour, "the backlog of the cut")
		cost.drained = n.now.Sub(healed)
	}
	cost.kept = a.link.Status().Tag == tag && b.link.Status().Tag == tag
	cost.handshakes = a.handshakes + b.handshakes - handshakes
	for _, e := range n.ends {
		cost.probes += e.probes
		cost.rebuilds += e.rebuilds
		cost.stalls += e.stalls[DeliveryUnacknowledged]
	}
	return cost
}

// What DeliveryUnacknowledged tells an application to do at a report is to
// wait, and waiting costs nothing through a cut: with ten messages a second
// offered each way into cuts of a minute to an hour, of both directions and
// of one, the applications that wait perform no handshake from the start of
// the cut to the end of the backlog, so they reserve none of the peer's
// one-time prekeys, both ends keep the channel they had, and every message
// is handed over once and in order (act). The stalls are reported all the
// same.
//
// The same cuts are run with applications that test the channel at every
// report, and the log has both: how many handshakes the test cost, how often
// the channel was kept, and how long after the cut the first message and
// the last of the backlog were handed over. Neither kind calls Rebuild.
//
// Every run draws from a seed and measures the same each time. A run that
// is not short takes the eight runs of each length that the documents
// state figures for, and holds them to those figures, which are the rows
// of deliveryCutFigures: the time to the first message for the ends that
// waited, and for those that probed the handshakes a run, the runs that
// kept their channel, and the time to the first message. A short run takes
// fewer runs and no cut of an hour, and
// holds only the ends that waited, to the time the documents state as the
// latest for these lengths. The three lengths are multiples of the longest
// wait before a frame is sent again, and the time to the first message
// depends on that: TestDeliveryFirstMessageAfterACutFollowsTheResendWait
// measures it over lengths that are not.
func TestDeliveryWaitingThroughACutPerformsNoHandshake(t *testing.T) {
	seeds, cuts := 4, []time.Duration{time.Minute, 10 * time.Minute, time.Hour}
	if testing.Short() {
		seeds, cuts = 2, cuts[:2]
	}
	for _, d := range cuts {
		for _, tests := range []bool{false, true} {
			var kept, handshakes, probes, stalls, runs int
			var first, drained time.Duration
			for _, toward := range []int{-1, 1} {
				for seed := range seeds {
					cost := runDeliveryCutCost(t, uint64(900+seed)+deliverySeedOffset(t), d, toward, tests)
					runs++
					if cost.kept {
						kept++
					}
					handshakes, probes, stalls = handshakes+cost.handshakes, probes+cost.probes, stalls+cost.stalls
					first, drained = max(first, cost.first), max(drained, cost.drained)
					if cost.rebuilds != 0 {
						t.Errorf("cut %v toward %d, seed %d, testing %v: Rebuild was called %d times, and the path came back by itself", d, toward, seed, tests, cost.rebuilds)
					}
					if tests {
						continue
					}
					if cost.handshakes != 0 || !cost.kept {
						t.Errorf("cut %v toward %d, seed %d: the applications waited, and the ends performed %d handshakes from the start of the cut, channel kept %v: want none and the same channel",
							d, toward, seed, cost.handshakes, cost.kept)
					}
					if d >= time.Minute && cost.stalls == 0 {
						t.Errorf("cut %v toward %d, seed %d: no stall was reported", d, toward, seed)
					}
				}
			}
			first = first.Round(100 * time.Millisecond)
			t.Logf("cut %-5v applications test the channel at a stall %-5v: channel kept in %d of %d runs, %d handshakes from the start of the cut (%.1f a run), %d stalls reported, %d probes started at them; first message handed over within %v of the path's return, backlog within %v",
				d, tests, kept, runs, handshakes, float64(handshakes)/float64(runs), stalls, probes, first, drained.Round(time.Second))
			if deliverySeedSet(t) == 0 && !tests && first > deliveryCutWaitFirstEven[1] {
				t.Errorf("cut %v: the ends that waited were handed the first message within %v of the path's return, and the documents state %v at the most (deliveryCutWaitFirstEven)", d, first, deliveryCutWaitFirstEven[1])
			}
			if testing.Short() {
				continue
			}
			if runs != deliveryCutRuns {
				t.Fatalf("cut %v was run %d times, and the documents state figures of %d runs (deliveryCutRuns)", d, runs, deliveryCutRuns)
			}
			if !holdsFigures(t) {
				continue
			}
			figure := deliveryCutFigures[slices.IndexFunc(deliveryCutFigures, func(f deliveryCutFigure) bool { return f.cut == d })]
			if !tests {
				if !figure.wait.holds(first) {
					t.Errorf("cut %v: the ends that waited were handed the first message within %v of the path's return, and the documents state %v (deliveryCutFigures)", d, first, figure.wait)
				}
				continue
			}
			a := int(math.Round(float64(handshakes) / float64(runs)))
			if a < figure.handshakes[0] || a > figure.handshakes[1] || kept < figure.kept[0] || kept > figure.kept[1] || !figure.first.holds(first) {
				t.Errorf("cut %v: the ends that probed performed %d handshakes a run, kept their channel in %d of %d runs and were handed the first message within %v; the documents state %v, %v and %v (deliveryCutFigures)",
					d, a, kept, runs, first, figure.handshakes, figure.kept, figure.first)
			}
		}
	}
}

// How soon after a cut the first message is handed to ends that waited is
// set by the longest wait before a frame is sent again, sixteen times
// ResendInterval, and by the time the path takes. A frame that was not
// acknowledged through the cut goes out once per that wait, the path
// returns at some point of it, and a first message is handed over when a
// frame sent after the return has crossed the path: toward the end that was
// cut off, and from it when the other end has to be acknowledged before it
// seals a message that is new. So the time rises and falls with the length
// of the cut, with a period of that wait, and a figure measured over lengths
// that are multiples of it is the figure of one point of the period.
//
// The cuts here are a minute, ten minutes and an hour lengthened by parts of
// the wait, toward either end and of both directions. Every run is held to
// no handshake and the channel kept, and to no time: the path loses a tenth
// of the frames after its return as before it, a frame that is lost is sent
// again a wait later, and nothing limits how many are lost. The latest of
// all runs is the figure the documents state as that of these runs, the
// range over the three sets of seeds (deliveryCutWaitFirst), to which a run
// of set 0 that is not short holds it; and the lengths that are no multiple
// of the wait have to take longer than the multiples do, which is what
// makes the figure of the multiples (deliveryCutWaitFirstEvenAll) a
// figure of its own. A short run takes a minute's cuts at three points of
// the period.
func TestDeliveryFirstMessageAfterACutFollowsTheResendWait(t *testing.T) {
	const wait = deliveryCutResendWait

	type sweep struct {
		base    time.Duration
		parts   []int // of sixteen parts of the wait, added to base
		towards []int
	}
	every := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	seeds, sweeps := 4, []sweep{
		{base: time.Minute, parts: every, towards: []int{-1, 0, 1}},
		{base: 10 * time.Minute, parts: every, towards: []int{-1, 0, 1}},
		{base: time.Hour, parts: []int{0, 6, 7, 8}, towards: []int{0, 1}},
	}
	if testing.Short() {
		seeds, sweeps = 2, []sweep{{base: time.Minute, parts: []int{0, 6, 7}, towards: []int{-1, 0, 1}}}
	}
	var latest, even, uneven time.Duration
	runs := 0
	for _, s := range sweeps {
		for _, part := range s.parts {
			d := s.base + time.Duration(part)*wait/16
			var first [3]time.Duration // by direction: both, toward the first end, toward the second
			for _, toward := range s.towards {
				for seed := range seeds {
					cost := runDeliveryCutCost(t, uint64(900+seed)+deliverySeedOffset(t), d, toward, false)
					runs++
					if cost.resendWait != wait || cost.resendWait != 16*cost.resend {
						t.Fatalf("the longest wait before a frame is sent again is %v with a ResendInterval of %v: the documents state sixteen times ResendInterval, %v with the default (deliveryCutResendWait)", cost.resendWait, cost.resend, wait)
					}
					first[toward+1] = max(first[toward+1], cost.first)
					if cost.handshakes != 0 || !cost.kept {
						t.Errorf("cut %v toward %d, seed %d: the applications waited, and the ends performed %d handshakes from the start of the cut, channel kept %v: want none and the same channel",
							d, toward, seed, cost.handshakes, cost.kept)
					}
				}
			}
			worst := max(first[0], first[1], first[2])
			latest = max(latest, worst)
			if d%wait == 0 {
				even = max(even, worst)
			} else {
				uneven = max(uneven, worst)
			}
			t.Logf("cut %-11v first message handed over within: both directions cut %-6v toward the first end %-6v toward the second %-6v (zero: not run)",
				d, first[0].Round(10*time.Millisecond), first[1].Round(10*time.Millisecond), first[2].Round(10*time.Millisecond))
		}
	}
	latest, even, uneven = latest.Round(100*time.Millisecond), even.Round(100*time.Millisecond), uneven.Round(100*time.Millisecond)
	t.Logf("%d runs: the first message within %v of the path's return; within %v for cuts whose length is a multiple of %v, and %v for the others", runs, latest, even, wait, uneven)
	held := deliverySeedSet(t) == 0
	if held && latest > deliveryCutWaitFirst[1] {
		t.Errorf("the ends that waited were handed the first message within %v of the path's return, and the documents state %v at the most (deliveryCutWaitFirst)", latest, deliveryCutWaitFirst[1])
	}
	if uneven <= even {
		t.Errorf("after cuts whose length is no multiple of %v the first message was handed over within %v, no later than after the multiples, %v: the time does not depend on the length as the documents state",
			wait, uneven, even)
	}
	if testing.Short() {
		return
	}
	if runs != deliveryCutSweepRuns {
		t.Errorf("%d runs were made, and the documents state %d (deliveryCutSweepRuns)", runs, deliveryCutSweepRuns)
	}
	if !held {
		return
	}
	if !deliveryCutWaitFirst.holds(latest) {
		t.Errorf("the ends that waited were handed the first message within %v of the path's return, and the documents state %v to %v (deliveryCutWaitFirst)", latest, deliveryCutWaitFirst[0], deliveryCutWaitFirst[1])
	}
	if !deliveryCutWaitFirstEvenAll.holds(even) {
		t.Errorf("after cuts whose length is a multiple of %v, toward either end and of both directions, the first message was handed over within %v, and the documents state %v to %v (deliveryCutWaitFirstEvenAll)", wait, even, deliveryCutWaitFirstEvenAll[0], deliveryCutWaitFirstEvenAll[1])
	}
}

// The figure of TestDeliveryFirstMessageAfterACutFollowsTheResendWait is
// that of its runs, on a path that loses a tenth, and of the default
// ResendInterval. Two things move it.
//
// Loss: a frame lost after the path's return is sent again a wait later, or
// an interval later when the peer reports a position past it, and no time
// bounds a run: nothing limits how many frames in a row are lost. Over
// paths that lose two and three tenths the latest run is the figure the
// documents state (deliveryCutLoss). Over a path that loses a tenth until
// the cut ends and six tenths from then on, some runs are handed the first
// message later than sixteen times ResendInterval plus the path's longest
// delay each way, which bounds the time where nothing is lost after the
// return (TestDeliveryFirstMessageAfterACutOnAPathThatLosesNothingAfterIt)
// and bounds nothing here. That path is also where the first
// unacknowledged frame gains from being sent for every later position: it
// is lost several times in a row, and each of its waits is double the one
// before.
//
// ResendInterval: the wait is sixteen times it, and the time follows. With
// 100 ms and with 1 s, on the path that loses a tenth, the latest run of
// each is the figure the documents state.
//
// The cuts are a minute with nothing to the whole wait added, in eighty
// steps for two and three tenths lost, forty for six tenths and thirty-two
// for the other intervals, toward either end and of both directions. Every
// run is held to no handshake and the channel kept. A run that is not short
// holds the runs to the figures the documents state as those of these runs
// (deliveryCutLoss, deliveryCutHeavyLoss, deliveryCutScale), which they
// measure every time, drawing from a seed; a short run takes a few of the
// cuts.
func TestDeliveryFirstMessageAfterACutUnderLossAndOtherResendIntervals(t *testing.T) {
	lossy := func(loss float64) deliveryPath {
		path := deliveryCutPath
		path.Loss = loss
		return path
	}
	// path is the path until the cut ends, and after the path from then on.
	type sweep struct {
		name        string
		path, after deliveryPath
		resend      time.Duration
		steps       int
	}
	sweeps := []sweep{
		{"loss", lossy(0.2), lossy(0.2), 250 * time.Millisecond, 80},
		{"loss", lossy(0.3), lossy(0.3), 250 * time.Millisecond, 80},
		{"heavy loss", deliveryCutPath, lossy(deliveryCutHeavyLoss.loss), 250 * time.Millisecond, 40},
		{"100 ms", deliveryCutPath, deliveryCutPath, 100 * time.Millisecond, 32},
		{"1 s", deliveryCutPath, deliveryCutPath, time.Second, 32},
	}
	seeds := 2
	// late counts the runs later than deliveryCutWaitFirst, and over those
	// later than sixteen times ResendInterval plus the path's longest delay
	// each way.
	type figure struct {
		runs, late, over int
		latest           time.Duration
	}
	figures := map[string]*figure{"loss": {}, "heavy loss": {}, "100 ms": {}, "1 s": {}}
	for _, s := range sweeps {
		opts := DeliveryOptions{ResendInterval: s.resend}
		wait := 16 * s.resend
		bound := wait + 2*s.path.MaxDelay
		f := figures[s.name]
		var latest time.Duration
		for step := 0; step <= s.steps; step++ {
			if testing.Short() && step%(s.steps/4) != 1 {
				continue
			}
			d := time.Minute + time.Duration(step)*wait/time.Duration(s.steps)
			for _, toward := range []int{-1, 0, 1} {
				for seed := range seeds {
					cost := runDeliveryCutThenPath(t, uint64(7000+seed)+deliverySeedOffset(t), opts, s.path, s.after, d, toward, false, false)
					f.runs++
					if cost.resendWait != wait {
						t.Fatalf("the longest wait before a frame is sent again is %v with a ResendInterval of %v, want sixteen times it", cost.resendWait, s.resend)
					}
					if cost.handshakes != 0 || !cost.kept {
						t.Errorf("loss %v, ResendInterval %v, cut %v toward %d, seed %d: the applications waited, and the ends performed %d handshakes from the start of the cut, channel kept %v: want none and the same channel",
							s.path.Loss, s.resend, d, toward, seed, cost.handshakes, cost.kept)
					}
					if cost.first > bound {
						f.over++
					}
					if cost.first > deliveryCutWaitFirst[1] {
						f.late++
					}
					latest = max(latest, cost.first)
				}
			}
		}
		f.latest = max(f.latest, latest)
		t.Logf("loss %v after the return, ResendInterval %v: the first message within %v of the path's return; sixteen intervals and the path's longest delay each way are %v", s.after.Loss, s.resend, latest.Round(10*time.Millisecond), bound)
	}
	loss, heavy, fast, slow := figures["loss"], figures["heavy loss"], figures["100 ms"], figures["1 s"]
	for _, f := range figures {
		f.latest = f.latest.Round(100 * time.Millisecond)
	}
	bound := deliveryCutResendWait + 2*deliveryCutPath.MaxDelay
	t.Logf("two and three tenths lost: %d runs, the first message within %v, %d of them later than %v and %d later than %v; six tenths lost: %d runs, within %v, %d later than %v; a ResendInterval of 100 ms: %d runs, within %v; of 1 s: %d runs, within %v",
		loss.runs, loss.latest, loss.late, deliveryCutWaitFirst[1], loss.over, bound, heavy.runs, heavy.latest, heavy.over, bound, fast.runs, fast.latest, slow.runs, slow.latest)
	if testing.Short() {
		return
	}
	if heavy.over == 0 && holdsFigures(t) {
		t.Errorf("with six tenths lost no run was handed the first message later than %v, sixteen times ResendInterval and the path's longest delay each way: the documents state that this bounds nothing under loss, and these runs do not show it", bound)
	}
	if loss.runs != deliveryCutLoss.runs || heavy.runs != deliveryCutHeavyLoss.runs || fast.runs != deliveryCutScale.runs || slow.runs != deliveryCutScale.runs {
		t.Errorf("%d, %d, %d and %d runs were made, and the documents state %d, %d and %d of each of the last two (deliveryCutLoss, deliveryCutHeavyLoss, deliveryCutScale)",
			loss.runs, heavy.runs, fast.runs, slow.runs, deliveryCutLoss.runs, deliveryCutHeavyLoss.runs, deliveryCutScale.runs)
	}
	if !holdsFigures(t) {
		return
	}
	if !deliveryCutLoss.first.holds(loss.latest) {
		t.Errorf("two and three tenths lost: the first message within %v; the documents state %v (deliveryCutLoss)", loss.latest, deliveryCutLoss.first)
	}
	if heavy.over < deliveryCutHeavyLoss.over[0] || heavy.over > deliveryCutHeavyLoss.over[1] || !deliveryCutHeavyLoss.first.holds(heavy.latest) {
		t.Errorf("six tenths lost: the first message within %v, %d runs later than %v; the documents state %v and %v (deliveryCutHeavyLoss)",
			heavy.latest, heavy.over, bound, deliveryCutHeavyLoss.first, deliveryCutHeavyLoss.over)
	}
	if !deliveryCutScale.fast.holds(fast.latest) || !deliveryCutScale.slow.holds(slow.latest) {
		t.Errorf("a ResendInterval of 100 ms: the first message within %v; of 1 s: within %v; the documents state %v and %v (deliveryCutScale)",
			fast.latest, slow.latest, deliveryCutScale.fast, deliveryCutScale.slow)
	}
}

// On a path that loses nothing after its return, the first message is
// handed to ends that waited within sixteen times ResendInterval plus the
// path's longest delay each way. The code gives that for ends that both
// hold a message sealed and unacknowledged when the path returns, as ends
// whose applications offered messages through the cut do:
//
//   - pump sends every such frame again when its wait is over and sets the
//     next wait to sixteen intervals at the most (wait), and Wake reports
//     that time, so each end has sent every frame it holds sealed within
//     sixteen intervals of the return, and the peer has them one delay
//     later;
//   - an end that was not handed all of those messages before is handed the
//     first it lacks when that frame opens;
//   - an end that was handed all of them, because the cut was toward its
//     peer alone, is handed the first message its peer seals after the
//     return. The peer seals it in the Receive that takes an
//     acknowledgement from one of this end's frames, which is within the
//     sixteen intervals and one delay, and it arrives one delay later.
//
// The last step takes one of this end's frames to acknowledge a message its
// peer still holds. Where none does, an acknowledgement sealed after the
// return has to cross first; no run here is such a one.
//
// The path loses a tenth until the cut ends and nothing from then on, and
// delays as before. The cuts are a minute with nothing to the whole wait
// added, toward either end and of both directions, with ResendIntervals of
// 250 ms, 100 ms and 1 s. Every run is held to the bound of its interval,
// to no handshake and to the channel kept. A run that is not short holds
// the number of runs and the latest with the default interval to what the
// documents state (deliveryCutClean); a short run takes a few of the cuts.
func TestDeliveryFirstMessageAfterACutOnAPathThatLosesNothingAfterIt(t *testing.T) {
	after := deliveryCutPath
	after.Loss = 0
	sweeps := []struct {
		resend time.Duration
		steps  int
	}{
		{250 * time.Millisecond, 40},
		{100 * time.Millisecond, 16},
		{time.Second, 16},
	}
	seeds, runs := 2, 0
	var latestDefault time.Duration
	for _, s := range sweeps {
		opts := DeliveryOptions{ResendInterval: s.resend}
		wait := 16 * s.resend
		bound := wait + 2*after.MaxDelay
		var latest time.Duration
		for step := 0; step <= s.steps; step++ {
			if testing.Short() && step%(s.steps/4) != 1 {
				continue
			}
			d := time.Minute + time.Duration(step)*wait/time.Duration(s.steps)
			for _, toward := range []int{-1, 0, 1} {
				for seed := range seeds {
					cost := runDeliveryCutThenPath(t, uint64(7000+seed)+deliverySeedOffset(t), opts, deliveryCutPath, after, d, toward, false, false)
					runs++
					if cost.resendWait != wait {
						t.Fatalf("the longest wait before a frame is sent again is %v with a ResendInterval of %v, want sixteen times it", cost.resendWait, s.resend)
					}
					if cost.handshakes != 0 || !cost.kept {
						t.Errorf("ResendInterval %v, cut %v toward %d, seed %d: the applications waited, and the ends performed %d handshakes from the start of the cut, channel kept %v: want none and the same channel",
							s.resend, d, toward, seed, cost.handshakes, cost.kept)
					}
					if cost.first > bound {
						t.Errorf("ResendInterval %v, cut %v toward %d, seed %d: the first message was handed over %v after the return of a path that lost nothing from then on: want it within sixteen times ResendInterval and the path's longest delay each way, %v",
							s.resend, d, toward, seed, cost.first, bound)
					}
					latest = max(latest, cost.first)
				}
			}
		}
		if s.resend == deliveryCutResendWait/16 {
			latestDefault = latest.Round(100 * time.Millisecond)
		}
		t.Logf("nothing lost after the return, ResendInterval %v: the first message within %v of the path's return, bound %v", s.resend, latest.Round(10*time.Millisecond), bound)
	}
	if testing.Short() {
		return
	}
	if runs != deliveryCutClean.runs || (holdsFigures(t) && !deliveryCutClean.first.holds(latestDefault)) {
		t.Errorf("nothing lost after the return: %d runs, the first message within %v with the default ResendInterval; the documents state %d and %v (deliveryCutClean)",
			runs, latestDefault, deliveryCutClean.runs, deliveryCutClean.first)
	}
}

// A Delivery that waits through a cut bounds its own numbering: it seals a
// message only while its channel's numbering is less than three quarters
// of MaxSkip past the position the peer reported, so every frame it sealed
// into the cut is one the peer opens when the path is back.
//
// Here the first end's Link has sealed 40 records that reach nobody when
// its application passes 20 messages to Send, with the default MaxSkip of
// 64. The Delivery seals 8 of them, which takes the distance to 48, and
// through an hour of the cut it sends those 8 frames again as the same
// bytes and seals nothing more: its in-flight limit of 16 would have let 16
// out. A stall is reported, and the applications wait. When the path is
// back all 20 are handed over, once and in order (act), on the channel the
// Link had and with no handshake performed.
func TestDeliverySealsNoMessageIntoACutFromThreeQuartersOfMaxSkip(t *testing.T) {
	const offered = 20
	maxSkip := uint64(record.DefaultReplayWindow)
	limit := maxSkip / 4 * 3
	h := newDeliveryByHand(t, 931, 2*time.Second)
	a, b := h.a, h.b
	tag := a.link.Status().Tag
	handshakes, got := a.handshakes+b.handshakes, b.got

	// Everything on its way is caught from here on: the cut.
	h.linkRecords(0, limit-8-h.distance(0))
	h.tick(0)
	base := a.link.Status().NextSequence
	a.records = map[string]struct{}{}
	for range offered {
		h.offer(0)
	}
	check := func(when string) {
		t.Helper()
		sealed, status := a.link.Status().NextSequence-base, a.d.Status()
		if sealed != 8 || len(a.records) != 8 || h.distance(0) != limit || status.Room != maxSkip-limit || status.Queued != offered {
			t.Fatalf("%s: the Delivery sealed %d records, %d different frames, at a distance of %d with room for %d and %d messages held: want 8 records, 8 frames, a distance of %d, room for %d and %d held",
				when, sealed, len(a.records), h.distance(0), status.Room, status.Queued, limit, maxSkip-limit, offered)
		}
	}
	check("as the messages are passed to Send")
	h.advance(time.Hour)
	check("an hour into the cut")
	if a.stalls[DeliveryUnacknowledged] == 0 {
		t.Error("no stall was reported in an hour of the cut")
	}
	if b.got != got {
		t.Fatalf("the second end was handed %d messages through the cut", b.got-got)
	}

	// The path is back. What was caught in the cut is lost.
	h.hold, h.caught = nil, [2][][]byte{}
	a.records = nil
	took := h.drain(10*time.Minute, "the messages held through the cut")
	if b.got-got != offered || a.link.Status().Tag != tag || b.link.Status().Tag != tag || a.handshakes+b.handshakes != handshakes {
		t.Fatalf("after the cut the second end was handed %d of %d messages, channel kept %v and %v, %d handshakes performed: want all of them on the same channel and no handshake",
			b.got-got, offered, a.link.Status().Tag == tag, b.link.Status().Tag == tag, a.handshakes+b.handshakes-handshakes)
	}
	t.Logf("%d messages passed to Send at a distance of %d: 8 sealed into an hour's cut, all handed over and acknowledged %v after the path's return", offered, limit-8, took.Round(100*time.Millisecond))
}
