// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"testing"
	"time"
)

// deliveryReaders is a pair of ends whose applications read slowly: twenty
// times a second an end takes as many of the frames that arrived for it as
// its rate allows, then runs its timers. An end with a rate of zero takes
// everything when it arrives. Both applications are offered rate messages a
// second for their peer.
type deliveryReaders struct {
	n      *deliveryNet
	frames [2]int // frames a second each end's application reads; 0: all
	rate   int    // messages a second offered each way
	// credit and offer carry the parts of a frame and of a message that a
	// turn leaves over.
	credit, offer [2]float64
}

// run runs the pair for d. stopped[i] has end i's process stopped: it reads
// nothing, offers nothing and runs no timer.
func (r *deliveryReaders) run(d time.Duration, stopped [2]bool) {
	const turn = 50 * time.Millisecond
	n := r.n
	n.t.Helper()
	for i, e := range n.ends {
		switch {
		case stopped[i] || r.frames[i] > 0:
			// The end is stopped for advance, which hands it nothing and
			// runs none of its timers: this loop makes its calls.
			e.paused = true
		case e.paused:
			n.resume(i)
		}
	}
	for range int(d / turn) {
		for i, e := range n.ends {
			if stopped[i] {
				continue
			}
			r.offer[i] += float64(r.rate) * turn.Seconds()
			was := e.paused
			e.paused = false
			for ; r.offer[i] >= 1; r.offer[i]-- {
				n.offer(i)
			}
			e.paused = was
		}
		n.advance(turn)
		for i, e := range n.ends {
			if stopped[i] || r.frames[i] == 0 {
				continue
			}
			e.paused = false
			r.credit[i] += float64(r.frames[i]) * turn.Seconds()
			take := min(int(r.credit[i]), len(e.inbox))
			// A reader that found less than it could take does not take
			// more later on that account.
			r.credit[i] = min(r.credit[i]-float64(take), 1)
			batch := e.inbox[:take]
			e.inbox = e.inbox[take:]
			for _, packet := range batch {
				n.receive(i, packet)
			}
			if wake := e.d.Wake(); !wake.IsZero() && !wake.After(n.now) {
				out, err := e.d.Tick(n.now)
				if err != nil {
					n.t.Fatal(err)
				}
				n.act(i, out)
			}
			n.flush(i)
			e.paused = true
		}
	}
}

// waiting returns how many messages wait at the two ends, offered and not
// acknowledged, and how many frames wait to be read by the slow ends.
func (r *deliveryReaders) waiting() (waiting, unread int) {
	for i, e := range r.n.ends {
		waiting += len(e.pending) + e.d.Status().Queued
		if r.frames[i] > 0 {
			unread += len(e.inbox)
		}
	}
	return waiting, unread
}

// deliveryDrain is one run of slow readers through a stop of the second
// end's process, and what it measured.
type deliveryDrain struct {
	frames [2]int
	rate   int
	stop   time.Duration
	path   deliveryPath

	before, after, unread int     // messages waiting before the stop and a quarter of an hour after it, and frames unread then
	perMessage            float64 // frames sent for each message handed over, after the stop
	stalls                int     // reported after the stop
	kept                  bool    // the channel
}

func (c deliveryDrain) String() string {
	return fmt.Sprintf("readers of %d and %d frames a second (0: all), %d messages a second each way, %.0f%% lost, %v to %v each way, the second end stopped for %v: %d messages waited before, %d a quarter of an hour after with %d frames unread, %.1f frames a message, %d stalls reported, channel kept %v",
		c.frames[0], c.frames[1], c.rate, c.path.Loss*100, c.path.MinDelay, c.path.MaxDelay, c.stop, c.before, c.after, c.unread, c.perMessage, c.stalls, c.kept)
}

// back reports whether the queue is back where it was before the stop: no
// more messages wait than did then, or than the two ends may have sealed at
// once, and the slow ends have read what arrived.
func (c deliveryDrain) back() bool {
	return c.after <= max(c.before, 32) && c.unread <= 4
}

// runDeliveryDrain runs c: a minute of steady traffic, the stop, and a
// quarter of an hour after it. Every message is handed over once and in
// order, which act holds.
func runDeliveryDrain(t *testing.T, seed uint64, c deliveryDrain) deliveryDrain {
	t.Helper()
	n := newDeliveryNet(t, seed, DeliveryOptions{}, c.path)
	a, b := n.ends[0], n.ends[1]
	up := func() bool {
		sa, sb := a.link.Status(), b.link.Status()
		return a.started && b.started && sa.Up && sb.Up && sa.Tag == sb.Tag && !sa.Confirming && !sb.Confirming && !sa.Seeking && !sb.Seeking
	}
	n.traffic(20*time.Second, [2]int{10, 10}, nil)
	for k := 0; k < 3000 && !up(); k++ {
		n.traffic(100*time.Millisecond, [2]int{1, 1}, nil)
	}
	if !up() {
		t.Fatalf("seed %d: no channel after five minutes: %+v and %+v", seed, a.link.Status(), b.link.Status())
	}
	tag := a.link.Status().Tag
	r := &deliveryReaders{n: n, frames: c.frames, rate: c.rate}
	r.run(time.Minute, [2]bool{})
	c.before, _ = r.waiting()
	r.run(c.stop, [2]bool{false, true})
	stalls := a.stalls[DeliveryUnacknowledged] + b.stalls[DeliveryUnacknowledged]
	frames, got := a.frames+b.frames, a.got+b.got
	r.run(15*time.Minute, [2]bool{})
	c.after, c.unread = r.waiting()
	if handed := a.got + b.got - got; handed > 0 {
		c.perMessage = float64(a.frames+b.frames-frames) / float64(handed)
	}
	c.stalls = a.stalls[DeliveryUnacknowledged] + b.stalls[DeliveryUnacknowledged] - stalls
	c.kept = a.link.Status().Tag == tag && b.link.Status().Tag == tag
	return c
}

// The paths of the grid of slow readers: one that loses nothing and delays
// by 5 to 20 ms, the same losing a tenth, and one that loses nothing and
// delays by 100 to 200 ms.
var (
	deliveryDrainShortPath = deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	deliveryDrainLossyPath = deliveryPath{Loss: 0.1, MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond}
	deliveryDrainLongPath  = deliveryPath{MinDelay: 100 * time.Millisecond, MaxDelay: 200 * time.Millisecond}
)

// The grid of slow readers: the three paths, the readers, in multiples of
// the messages a second offered, the messages a second offered each way,
// and how long the reader's process is stopped. Each is run with the first
// end reading everything and reading at the same rate as the second.
var (
	deliveryDrainPaths     = []deliveryPath{deliveryDrainShortPath, deliveryDrainLossyPath, deliveryDrainLongPath}
	deliveryDrainMultiples = []float64{0.8, 1, 1.5, 2, 3, 4, 5}
	deliveryDrainRates     = []int{10, 25, 50}
	deliveryDrainStops     = []time.Duration{2 * time.Second, 20 * time.Second, 90 * time.Second}
)

// deliveryDrainCellRuns is how many runs of the grid have one reader on one
// path, which a cell of the README's table counts.
func deliveryDrainCellRuns() int { return len(deliveryDrainRates) * len(deliveryDrainStops) * 2 }

// A queue that built up at a reader drains when the reader takes more
// frames a second than it is sent, and does not when it takes no more than
// the messages offered. What it is sent is one frame for each message, an
// acknowledgement by itself where no message of the other direction
// carries it, and the frames sent again. The first waits follow the time
// the reader takes to acknowledge, so on a short path that loses nothing
// little is sent again, and a reader of twice the messages a second has
// drained its queue a quarter of an hour after a stop. Elsewhere that is
// not guaranteed: where a tenth is lost more goes out again, the frames
// lost and the ones sent for a position, and on a path of 100 to 200 ms
// each way sixteen messages unacknowledged at once carry fewer than 50
// messages a second, so the end that offers 50 builds a queue of its own.
//
// The grid: readers of 0.8 to 5 times the messages a second at the second
// end, with the first end reading everything or reading at the same rate,
// 10, 25 and 50 messages a second each way, the second end's process
// stopped for 2, 20 and 90 seconds, on the three paths of the grid. In
// every run the pair keeps its channel. On the short path that loses
// nothing a run whose slow reader takes twice the messages a second and
// more has its queue back, with no stall reported after the stop. On every
// path a run whose reader takes no more than the messages has not: its
// queue only grows, as it does without any stop. The rest is what the
// documents give as measured, and the log has it for each multiple and
// path: of how many runs the queue was back.
//
// A short run takes a part of the grid.
func TestDeliveryQueueOfASlowReaderDrainsWhenItReadsTwiceTheMessages(t *testing.T) {
	multiples, rates, stops, paths := deliveryDrainMultiples, deliveryDrainRates, deliveryDrainStops, deliveryDrainPaths
	if testing.Short() {
		multiples, rates, stops, paths = []float64{1, 2}, []int{10}, []time.Duration{20 * time.Second}, paths[:1]
	}
	var cells []deliveryDrain
	for _, path := range paths {
		for _, rate := range rates {
			for _, multiple := range multiples {
				frames := int(multiple * float64(rate))
				for _, stop := range stops {
					for _, first := range []int{0, frames} {
						cells = append(cells, deliveryDrain{frames: [2]int{first, frames}, rate: rate, stop: stop, path: path})
					}
				}
			}
		}
	}
	t.Run("runs", func(t *testing.T) {
		for i := range cells {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				cells[i] = runDeliveryDrain(t, 9900+uint64(i)+deliverySeedOffset(t), cells[i])
			})
		}
	})
	type tally struct{ runs, back int }
	tallies := map[string]*tally{}
	var keys []string
	stated := [2]int{}
	for _, c := range cells {
		reads, multiple := c.frames[1], float64(c.frames[1])/float64(c.rate)
		key := fmt.Sprintf("%.0f%% lost, %v to %v each way, %d messages a second, readers of %.1f times the messages", c.path.Loss*100, c.path.MinDelay, c.path.MaxDelay, c.rate, multiple)
		if tallies[key] == nil {
			tallies[key] = &tally{}
			keys = append(keys, key)
		}
		tallies[key].runs++
		if c.back() {
			tallies[key].back++
		}
		switch {
		case !c.kept:
			t.Errorf("%v: the pair ended on another channel", c)
		case reads >= 2*c.rate && c.path == deliveryDrainShortPath:
			stated[0]++
			if !c.back() {
				t.Errorf("%v: want the queue back, with a reader of twice the messages and more on a short path that loses nothing", c)
			}
			if c.stalls != 0 {
				t.Errorf("%v: want no stall reported with the peer back and acknowledging", c)
			}
		case reads <= c.rate:
			stated[1]++
			if c.back() {
				t.Errorf("%v: the queue is back with a reader of no more than the messages, and the documents state that it is not", c)
			}
		}
	}
	for _, key := range keys {
		t.Logf("%s: the queue back in %d of %d runs", key, tallies[key].back, tallies[key].runs)
	}
	t.Logf("%d runs: %d with a reader of twice the messages and more on the short path that loses nothing, all with the queue back; %d with a reader of no more than the messages, none with it back", len(cells), stated[0], stated[1])
}
