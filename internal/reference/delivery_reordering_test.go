// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"math"
	"testing"
	"time"
)

// A frame that the peer's position has passed without an acknowledgement
// of its message is sent again one ResendInterval after it last went out,
// and on a path that reorders by more than that interval a frame that was
// only overtaken goes out twice. The test runs the schedule of the figures
// the documentation of Delivery and the README state for it: a path that
// loses nothing and delays each frame by 10 ms and a part, drawn at random,
// of a spread; ten seconds of ten messages a second each way, and then two
// minutes of the same, after which the pair drains; the eight seeds of
// deliveryReorderingSeeds for each spread, with the default ResendInterval
// and with one of 1 s. It counts the frames the first end's Delivery sent
// in the two minutes and the drain, a frame sent again included, for each
// message its peer was handed. Every message is handed over once and in
// order in every run (deliveryNet.act fails the test otherwise), and a run
// of set 0 that is not short holds the lowest and the highest of the eight
// seeds, and of the first two of them, to the row of
// deliveryReorderingFigures, which TestDeliveryDocumentsStateTheMeasuredFigures
// holds the documents to.
func TestDeliveryReorderingCostIsTheFiguresTheDocumentsState(t *testing.T) {
	skipInShortMode(t, "two minutes of traffic on each of eleven paths, eight seeds each")
	offset := deliverySeedOffset(t)
	for _, row := range deliveryReorderingFigures {
		measured, two := [2]int{math.MaxInt, 0}, [2]int{math.MaxInt, 0}
		for k, seed := range deliveryReorderingSeeds {
			path := deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 10*time.Millisecond + row.spread}
			n := newDeliveryNet(t, seed+offset, DeliveryOptions{ResendInterval: row.interval}, path)
			n.traffic(10*time.Second, [2]int{10, 10}, nil)
			a, b := n.ends[0], n.ends[1]
			own, got := a.own, b.got
			n.traffic(2*time.Minute, [2]int{10, 10}, nil)
			n.drain(10*time.Minute, "a path that reorders")
			handed := b.got - got
			if handed == 0 {
				t.Fatalf("ResendInterval %v, spread %v, seed %d: the peer was handed no message in two minutes", row.interval, row.spread, seed)
			}
			frames := int(math.Round(100 * float64(a.own-own) / float64(handed)))
			measured = [2]int{min(measured[0], frames), max(measured[1], frames)}
			if k < 2 {
				two = [2]int{min(two[0], frames), max(two[1], frames)}
			}
			t.Logf("ResendInterval %v, spread %v, seed %d: %d frames for %d messages handed over, %s a message",
				row.interval, row.spread, seed+offset, a.own-own, handed, hundredthsRange([2]int{frames, frames}))
		}
		if holdsFigures(t) && (measured != row.frames || two != row.two) {
			t.Errorf("ResendInterval %v, spread %v: an end sent %s frames a message over the eight seeds and %s over the first two, and deliveryReorderingFigures states %s and %s",
				row.interval, row.spread, hundredthsRange(measured), hundredthsRange(two), hundredthsRange(row.frames), hundredthsRange(row.two))
		}
	}
}
