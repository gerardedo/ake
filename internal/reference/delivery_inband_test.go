// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// deliveryInbandRun is what runDeliveryInband counted at each end, from the
// moment the two ends held their first channel.
type deliveryInbandRun struct {
	completed, aborted [2]int
	// lost is the sum of LinkOutput.Lost, and epochDrops the frames the
	// Link dropped with an error matching record.ErrEpoch: records of an
	// epoch the end had left when they arrived.
	lost, epochDrops [2]uint64
	// initiator is the end that started the channel, which alone starts
	// in-band rekeys.
	initiator int
}

// runDeliveryInband runs two Deliveries, strict, over Links whose parties'
// identities are their in-band signers, with a RekeyInterval of ten
// seconds: five seconds for the ends to settle on their first channel, then
// ten messages a second each way for two minutes over path, then until every
// message is handed over. While abort is set, every in-band frame is lost on
// the path until the channel's initiator reports an aborted in-band rekey.
// It fails the test for any event other than an in-band rekey completed or
// aborted, for a handshake after the first channel, for a stall, for fewer
// than eight rekeys completed at each end, six with abort, which loses the
// first attempt's timeout, and, from act, for a message handed over that is
// not the whole next one.
func runDeliveryInband(t *testing.T, seed uint64, path deliveryPath, abort bool) deliveryInbandRun {
	t.Helper()
	n := newDeliveryNet(t, seed, DeliveryOptions{}, path)
	n.inband, n.rekeyInterval, n.strict = true, 10*time.Second, true
	n.advance(5 * time.Second)
	var events, handshakes [2]int
	for i, e := range n.ends {
		if !e.link.Status().Up {
			t.Fatalf("end %d has no channel after five seconds", i)
		}
		events[i], handshakes[i] = len(e.events), e.handshakes
	}
	var run deliveryInbandRun
	if n.ends[1].link.Status().Initiator {
		run.initiator = 1
	}
	dropping := abort
	n.hold = func(_ int, kind linkItemKind, data []byte) bool {
		inband := kind == linkItemFrame && len(data) == record.ChannelTagSize+1+record.InbandOfferSize
		return !(dropping && inband)
	}
	n.seen = func(i int, out DeliveryOutput) {
		run.lost[i] += out.Link.Lost
		if errors.Is(out.Link.Dropped, record.ErrEpoch) {
			run.epochDrops[i]++
		}
		for _, event := range out.Link.Events {
			if event == record.LinkInbandRekeyAborted {
				dropping = false
			}
		}
	}
	n.traffic(2*time.Minute, [2]int{10, 10}, nil)
	n.drain(time.Minute, "traffic across in-band rekeys")
	for i, e := range n.ends {
		for _, event := range e.events[events[i]:] {
			switch event {
			case record.LinkInbandRekeyCompleted:
				run.completed[i]++
			case record.LinkInbandRekeyAborted:
				run.aborted[i]++
			default:
				t.Errorf("end %d reported %v", i, event)
			}
		}
		if e.handshakes != handshakes[i] {
			t.Errorf("end %d made %d handshakes, want none", i, e.handshakes-handshakes[i])
		}
	}
	floor := 8
	if abort {
		floor = 6
	}
	if run.completed[0] < floor || run.completed[0] != run.completed[1] {
		t.Fatalf("in-band rekeys completed: %d and %d, want the same at both ends, at least %d", run.completed[0], run.completed[1], floor)
	}
	a, b := n.ends[0].link.Status(), n.ends[1].link.Status()
	if a.Epoch != uint32(run.completed[0]) || b.Epoch != uint32(run.completed[0]) || a.Tag != b.Tag {
		t.Fatalf("the ends are on epochs %d and %d of channels %v and %v, want both on epoch %d of one channel", a.Epoch, b.Epoch, a.Tag, b.Tag, run.completed[0])
	}
	if noChannel, unacknowledged := n.stallCount(); noChannel+unacknowledged != 0 {
		t.Fatalf("stalls reported: %d without a channel, %d unacknowledged", noChannel, unacknowledged)
	}
	t.Logf("%d in-band rekeys completed and %v aborted; %d and %d messages handed over; %v counted lost, %v dropped for their epoch",
		run.completed[0], run.aborted, n.ends[0].got, n.ends[1].got, run.lost, run.epochDrops)
	return run
}

// Over a path that loses nothing and delays every frame by the same 20 ms,
// so that it keeps their order, the Links rekey in-band by themselves every
// RekeyInterval, each end reports every rekey completed and none aborted,
// the channel is kept with no handshake, no record is counted lost or
// dropped for its epoch, and every message is handed over once, whole and
// in order, with no stall reported.
func TestDeliveryAcrossInbandRekeys(t *testing.T) {
	run := runDeliveryInband(t, 1, deliveryEvenPath, false)
	if run.aborted != [2]int{} || run.lost != [2]uint64{} || run.epochDrops != [2]uint64{} {
		t.Fatalf("%v aborted, %v counted lost, %v dropped for their epoch: want none", run.aborted, run.lost, run.epochDrops)
	}
}

// Over a path that loses nothing and delays each frame by 10 to 50 ms, so
// that it reorders them, a record of the old epoch can arrive after the
// record that opens the new one. The receiver drops it for its epoch and
// counts it lost, as the documentation of record.Driver says of what a
// rekey leaves in flight, whatever the kind of the rekey, and the Delivery
// seals its message again: every message is handed over once, whole and in
// order, all the same, with no stall and no handshake, and at each end the
// count of records lost is the count of records dropped for their epoch.
func TestDeliveryAcrossInbandRekeysOnAPathThatReorders(t *testing.T) {
	run := runDeliveryInband(t, 2, deliveryCleanPath, false)
	if run.aborted != [2]int{} {
		t.Fatalf("%v in-band rekeys aborted, want none", run.aborted)
	}
	if run.lost != run.epochDrops {
		t.Fatalf("%v records counted lost and %v dropped for their epoch: want the same at each end", run.lost, run.epochDrops)
	}
}

// An in-band attempt whose frames are all lost aborts at its timeout: the
// channel's initiator reports LinkInbandRekeyAborted in DeliveryOutput.Link
// and the other end reports nothing of it. Once the frames get through
// again, the next attempts complete, the channel is kept, and every message
// is handed over once, whole and in order.
func TestDeliveryAcrossAnAbortedInbandRekey(t *testing.T) {
	run := runDeliveryInband(t, 3, deliveryEvenPath, true)
	want := [2]int{}
	want[run.initiator] = 1
	if run.aborted != want {
		t.Fatalf("in-band rekeys aborted: %v, want one at the channel's initiator, end %d", run.aborted, run.initiator)
	}
	if run.lost != [2]uint64{} {
		t.Fatalf("%v records counted lost on a path that keeps their order", run.lost)
	}
}
