// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"testing"
	"time"
)

// deliveryLostAtOnce is the schedule of
// TestDeliveryLostAtBothEndsAtOnceHandsNoMessageOverTwice: the traffic
// before the two ends make their new Deliveries and after, and the runs,
// half with a new Link at each end and half over the Links in use. Its path
// is the one of deliveryLostInTurnPath.
var deliveryLostAtOnce = struct {
	before, after time.Duration
	runs          int
}{before: 5 * time.Second, after: 10 * time.Second, runs: 300}

// Both ends make a new Delivery at the same instant, after five seconds of
// ten messages a second each way on a path that loses a tenth of the frames,
// duplicates three tenths and delays them by 5 to 600 ms; then ten seconds
// more of the traffic, and the pair settles. Neither end has a stream to
// compare with, so neither output reports a new Delivery or counts a message
// as Unconfirmed, and no message is handed over twice: a new Delivery takes
// messages only from frames sealed for its own stream. The ledger holds the
// rest of what a lost Delivery allows: the messages of each Delivery handed
// over in order with no gap, and every message of the new Deliveries handed
// over. A run that is not short runs deliveryLostAtOnce.runs schedules,
// which TestDeliveryDocumentsStateTheMeasuredFigures holds the documents
// to; a short run runs ten of them.
func TestDeliveryLostAtBothEndsAtOnceHandsNoMessageOverTwice(t *testing.T) {
	s := deliveryLostAtOnce
	runs := s.runs
	if testing.Short() {
		runs = 10
	}
	offset := deliverySeedOffset(t)
	handed := 0
	for run := range runs {
		link := run%2 == 0
		what := fmt.Sprintf("run %d, a new Link %v", run, link)
		n := newDeliveryNet(t, 48000+offset+uint64(run), DeliveryOptions{}, deliveryLostInTurnPath)
		l := newDeliveryLedger(t, n, what)
		l.run(s.before, [2]int{10, 10})
		l.lose(0, link)
		l.lose(1, link)
		l.run(s.after, [2]int{10, 10})
		l.settle(10 * time.Minute)
		if !l.empty() {
			t.Fatalf("%s: messages wait ten minutes after the last was sent: %+v and %+v", what, n.ends[0].d.Status(), n.ends[1].d.Status())
		}
		l.kept()
		if l.violations > 0 {
			t.Fatalf("%s: %d violations", what, l.violations)
		}
		if l.twice != 0 {
			t.Fatalf("%s: %d messages were handed over twice, want none", what, l.twice)
		}
		for i, e := range n.ends {
			if e.peerRestarts != 0 || e.unconfirmed != 0 {
				t.Fatalf("%s: end %d reported %d new Deliveries at the peer and %d messages as unconfirmed, want none", what, i, e.peerRestarts, e.unconfirmed)
			}
		}
		handed += len(l.handed)
	}
	t.Logf("%d runs: %d messages handed over, none twice, no output reporting a new Delivery", runs, handed)
}
