// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"slices"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// DeliveryStatus.Room is zero once the Link has lost its channel. The pair
// brings its first channel up, and the path loses everything in both
// directions from the moment the responder holds that channel: the
// responder's confirmation goes unanswered, and half a rekey timeout later
// its Link gives the channel up with LinkDown. The responder's Delivery had
// counted the channel, and its numbering is below MaxSkip, so a Room
// counted as if the channel were still there would be above zero; Status
// reports zero.
func TestDeliveryRoomIsZeroAfterTheLinkLosesItsChannel(t *testing.T) {
	n := newDeliveryNet(t, 9100, DeliveryOptions{}, deliveryCleanPath)
	n.hold = func(int, linkItemKind, []byte) bool {
		for _, e := range n.ends {
			if s := e.link.Status(); s.Up && !s.Initiator {
				n.cut = [2]bool{true, true}
			}
		}
		return !n.cut[0]
	}
	var counted [2]bool
	downs := 0
	n.seen = func(i int, out DeliveryOutput) {
		e := n.ends[i]
		if e.d.up {
			counted[i] = true
			return
		}
		if !counted[i] || !slices.Contains(out.Link.Events, record.LinkDown) {
			return
		}
		counted[i] = false
		downs++
		if e.link.Status().Up {
			t.Fatalf("end %d's Link reported LinkDown and holds a channel: %+v", i, e.link.Status())
		}
		if e.d.next >= e.d.maxSkip {
			t.Fatalf("end %d's Delivery numbered %d records on the channel it lost, and the test needs fewer than MaxSkip (%d)", i, e.d.next, e.d.maxSkip)
		}
		if room := e.d.Status().Room; room != 0 {
			t.Fatalf("after LinkDown end %d's Delivery reports room for %d records, and it has no channel", i, room)
		}
	}
	n.advance(time.Minute)
	if downs == 0 {
		t.Fatalf("no Link gave up a channel its Delivery had counted within a minute: events %v and %v", n.ends[0].events, n.ends[1].events)
	}
	t.Logf("%d channels given up, Room zero after each", downs)
}
