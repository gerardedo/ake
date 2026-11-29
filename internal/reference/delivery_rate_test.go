// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"math"
	"testing"
	"time"
)

// The paths the documents state a rate for: one that loses nothing and
// delays by 10 to 50 ms (deliveryCleanPath), one that delays by 1 ms, one
// that loses a tenth of the frames and delays them by 10 to 250 ms, and,
// for the backlog, one that loses a fifth and delays by 10 to 400 ms.
var (
	deliveryRateShortPath = deliveryPath{MinDelay: time.Millisecond, MaxDelay: time.Millisecond}
	deliveryRateLossyPath = deliveryPath{Loss: 0.10, MinDelay: 10 * time.Millisecond, MaxDelay: 250 * time.Millisecond}
	deliveryRateRoughPath = deliveryPath{Loss: 0.20, MinDelay: 10 * time.Millisecond, MaxDelay: 400 * time.Millisecond}
)

// deliveryRate has the first end send as fast as its queue takes messages
// for two minutes, with the defaults, and returns the messages a second its
// peer was handed in that time. The application holds more messages than
// two minutes carry and offers them again whenever the queue has room.
func deliveryRate(t *testing.T, seed uint64, path deliveryPath) float64 {
	t.Helper()
	const d = 2 * time.Minute
	n := newDeliveryNet(t, seed, DeliveryOptions{}, path)
	n.traffic(5*time.Second, [2]int{1, 1}, nil)
	a, b := n.ends[0], n.ends[1]
	for range 40000 {
		n.offer(0)
	}
	got := b.got
	n.advance(d)
	if len(a.pending) == 0 {
		t.Fatalf("seed %d: the first end's application ran out of messages within %v, and the rate is not the path's", seed, d)
	}
	return float64(b.got-got) / d.Seconds()
}

// deliveryBacklogDrain has the first end's application offer ten messages a
// second through a cut of an hour, 36,000 of them, which it keeps and
// offers again as the queue takes them, and returns how long after the
// path's return the last of them was handed over and acknowledged. The
// applications wait through the cut, and the run requires that they
// performed no handshake and kept their channel.
func deliveryBacklogDrain(t *testing.T, seed uint64, path deliveryPath) time.Duration {
	t.Helper()
	n := newDeliveryNet(t, seed, DeliveryOptions{}, path)
	n.traffic(20*time.Second, [2]int{10, 10}, nil)
	a, b := n.ends[0], n.ends[1]
	tag, handshakes := a.link.Status().Tag, a.handshakes+b.handshakes
	n.cut = [2]bool{true, true}
	sent := a.sent
	n.traffic(time.Hour, [2]int{10, 0}, nil)
	if offered := a.sent - sent; offered != 36000 {
		t.Fatalf("seed %d: %d messages were offered into the cut, want the 36,000 the documents state", seed, offered)
	}
	n.cut = [2]bool{}
	took := n.drain(3*time.Hour, "the backlog of an hour")
	if a.link.Status().Tag != tag || b.link.Status().Tag != tag || a.handshakes+b.handshakes != handshakes {
		t.Fatalf("seed %d: the ends that waited performed %d handshakes from the start of the cut, channel kept %v and %v: want none and the same channel",
			seed, a.handshakes+b.handshakes-handshakes, a.link.Status().Tag == tag, b.link.Status().Tag == tag)
	}
	return took
}

// The rate of a Delivery follows the time to the peer and back: at most a
// quarter of MaxSkip messages are sealed and unacknowledged at once, and
// the next is sealed when an acknowledgement arrives. The figures the
// documents state as measured are the ranges of these runs over the three
// sets of seeds (deliverySeedSet): the messages a second handed over in two
// minutes with one end sending as fast as its queue takes them, three runs
// of each set on each path (deliveryRates), and the time in which the
// backlog of an hour's cut drained, one run of each set
// (deliveryBacklogs). A run of set 0 holds what it measures to those
// ranges; a short one runs one seed of each rate and no backlog.
func TestDeliveryRateAndBacklogAreTheFiguresTheDocumentsState(t *testing.T) {
	seeds := 3
	if testing.Short() {
		seeds = 1
	}
	held := deliverySeedSet(t) == 0
	for _, c := range []struct {
		name string
		path deliveryPath
		want [2]int
	}{
		{"a path that loses nothing and delays by 10 to 50 ms", deliveryCleanPath, deliveryRates.clean},
		{"a path that delays by 1 ms", deliveryRateShortPath, deliveryRates.short},
		{"a path that loses a tenth and delays by 10 to 250 ms", deliveryRateLossyPath, deliveryRates.lossy},
		{"a path that loses a fifth and delays by 10 to 400 ms", deliveryRateRoughPath, deliveryRates.rough},
	} {
		low, high := math.MaxInt, 0
		for seed := range seeds {
			rate := int(math.Round(deliveryRate(t, uint64(4200+seed)+deliverySeedOffset(t), c.path)))
			low, high = min(low, rate), max(high, rate)
		}
		t.Logf("%s: %d to %d messages a second in %d runs", c.name, low, high, seeds)
		if held && (low < c.want[0] || high > c.want[1]) {
			t.Errorf("%s: %d to %d messages a second in %d runs, and the documents state %d to %d (deliveryRates)", c.name, low, high, seeds, c.want[0], c.want[1])
		}
	}
	if testing.Short() {
		return
	}
	for _, c := range []struct {
		name string
		path deliveryPath
		want deliveryRange
	}{
		{"a path that loses nothing and delays by 10 to 50 ms", deliveryCleanPath, deliveryBacklogs.clean},
		{"a path that loses a tenth and delays by 10 to 250 ms", deliveryRateLossyPath, deliveryBacklogs.lossy},
		{"a path that loses a fifth and delays by 10 to 400 ms", deliveryRateRoughPath, deliveryBacklogs.rough},
	} {
		took := deliveryBacklogDrain(t, 4300+deliverySeedOffset(t), c.path).Round(time.Second)
		t.Logf("%s: the backlog of an hour's cut drained in %v", c.name, took)
		if held && !c.want.holds(took) {
			t.Errorf("%s: the backlog of an hour's cut drained in %v, and the documents state %v to %v (deliveryBacklogs)", c.name, took, c.want[0], c.want[1])
		}
	}
}
