// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"testing"
	"time"
)

// deliveryLostInTurnPath is the path of
// TestDeliveryLostAtTheTwoEndsInTurnHandsOverTheFiguresTheDocumentsState:
// it loses a tenth of the frames, duplicates three tenths and delays each
// by 5 to 600 ms.
var deliveryLostInTurnPath = deliveryPath{Loss: 0.10, Dup: 0.30, MinDelay: 5 * time.Millisecond, MaxDelay: 600 * time.Millisecond}

// deliveryLostInTurn is the schedule of that test and what it measures in
// set 0: the traffic before the first loss and after the second, the step
// and the longest of the gaps between the two losses, the runs, and the
// most messages handed over twice in one of them.
var deliveryLostInTurn = struct {
	before, after, step, longest time.Duration
	runs, twice                  int
}{before: 5 * time.Second, after: 10 * time.Second, step: 100 * time.Millisecond, longest: 3 * time.Second, runs: 120, twice: 14}

// The two ends lose their Deliveries in turn: five seconds of ten messages a
// second each way, one end makes a new Delivery, the traffic goes on, and
// the other end makes its new one 0.1 to 3 seconds later, in steps of
// 0.1 s; then ten seconds more of the traffic, and the pair settles. Each
// gap is run with either end first, and with a new Link at each loss and
// over the Link in use. The ledger holds every run to what a lost Delivery allows: each
// message handed over a second time is one its sender's output counted as
// Unconfirmed, the messages of each Delivery are handed over in order with
// no gap, and every message of the Deliveries that are still there is
// handed over. A run of set 0 that is not short holds the most messages
// handed over twice in a run to deliveryLostInTurn, which
// TestDeliveryDocumentsStateTheMeasuredFigures holds the documents to.
func TestDeliveryLostAtTheTwoEndsInTurnHandsOverTheFiguresTheDocumentsState(t *testing.T) {
	skipInShortMode(t, "120 runs of twenty seconds of traffic")
	offset := deliverySeedOffset(t)
	s := deliveryLostInTurn
	most, runs := 0, 0
	for _, link := range []bool{true, false} {
		for first := range 2 {
			for gap := s.step; gap <= s.longest; gap += s.step {
				what := fmt.Sprintf("a new Link %v, end %d first, %v between the two", link, first, gap)
				n := newDeliveryNet(t, 46000+offset+uint64(runs), DeliveryOptions{}, deliveryLostInTurnPath)
				l := newDeliveryLedger(t, n, what)
				l.run(s.before, [2]int{10, 10})
				l.lose(first, link)
				l.run(gap, [2]int{10, 10})
				l.lose(1-first, link)
				l.run(s.after, [2]int{10, 10})
				l.settle(10 * time.Minute)
				if !l.empty() {
					t.Fatalf("%s: messages wait ten minutes after the last was sent: %+v and %+v", what, n.ends[0].d.Status(), n.ends[1].d.Status())
				}
				l.kept()
				if l.violations > 0 {
					t.Fatalf("%s: %d violations", what, l.violations)
				}
				most = max(most, l.twice)
				runs++
			}
		}
	}
	t.Logf("%d runs: at most %d messages handed over twice in a run", runs, most)
	if holdsFigures(t) && (runs != deliveryLostInTurn.runs || most != deliveryLostInTurn.twice) {
		t.Errorf("%d runs handed over at most %d messages twice in a run, and deliveryLostInTurn states %d runs and %d",
			runs, most, deliveryLostInTurn.runs, deliveryLostInTurn.twice)
	}
}
