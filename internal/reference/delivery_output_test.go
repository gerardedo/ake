// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"testing"
	"time"

	"edo.dev/ake/record"
)

// The Link's output that a Delivery passes on has no Send, no Plaintext and
// no Delivered, in any output of a schedule with traffic, a cut, probes and
// an idle time: the Link's frames are in the Delivery's Send, where an
// application that also sent Link.Send would put each on the path twice,
// and what the Link opened is a frame of the Delivery's, which no
// application reads. The rest of the Link's output is passed on: the
// schedule has outputs with the Link's frames first in Send, with Opened,
// with events, and with messages handed over.
func TestDeliveryOutputLinkHasNoFramesAndNoPlaintext(t *testing.T) {
	n := newDeliveryNet(t, 9570, DeliveryOptions{}, deliveryCleanPath)
	n.probe = true
	var outputs, linkFrames, opened, events, handed int
	n.seen = func(i int, out DeliveryOutput) {
		outputs++
		if out.Link.Send != nil || out.Link.Plaintext != nil || out.Link.Delivered {
			t.Fatalf("end %d: the output passes on a Link output with %d frames in Send, a plaintext of %d bytes (nil %v) and Delivered %v: want none of the three",
				i, len(out.Link.Send), len(out.Link.Plaintext), out.Link.Plaintext == nil, out.Link.Delivered)
		}
		if out.linkFrames > len(out.Send) {
			t.Fatalf("end %d: the output counts %d frames of the Link's among %d", i, out.linkFrames, len(out.Send))
		}
		linkFrames += out.linkFrames
		if out.Link.Opened {
			opened++
		}
		events += len(out.Link.Events)
		handed += len(out.Delivered)
	}
	rate := [2]int{10, 10}
	n.traffic(5*time.Second, rate, nil)
	n.cut = [2]bool{true, true}
	n.traffic(15*time.Second, rate, nil)
	n.cut = [2]bool{}
	n.drain(5*time.Minute, "after the cut")
	n.advance(time.Minute)
	if linkFrames == 0 || opened == 0 || events == 0 || handed == 0 {
		t.Fatalf("%d outputs held %d frames of the Link's, %d had Opened, with %d events and %d messages handed over: want some of each, or the schedule shows nothing",
			outputs, linkFrames, opened, events, handed)
	}
}

// A record whose plaintext has the length of a header and a kind that is
// neither a message nor an acknowledgement is no frame of a Delivery,
// whatever its other fields say: here they acknowledge the message that
// waits and state a position, for this Delivery's stream, and nothing of
// the Delivery moves.
func TestDeliveryTakesNothingFromAFrameOfAnotherKind(t *testing.T) {
	h := newDeliveryByHand(t, 9571, 2*time.Second)
	a, b := h.a, h.b
	h.offer(0)
	h.caught = [2][][]byte{}
	if a.d.Status().Queued != 1 {
		t.Fatalf("the first end holds %d messages unacknowledged, want the one", a.d.Status().Queued)
	}
	for _, kind := range []byte{0, 3, 0x7f, deliveryShort, deliveryShort | 3} {
		want := movedOf(a.d)
		frame := h.seal(1, kind, b.d.stream, a.d.stream, 0, b.d.acked+1, a.d.acked+1)
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		if changes := want.changes(movedOf(a.d)); changes != "" {
			t.Errorf("a frame of kind %#x that acknowledges the waiting message moved the Delivery: %s", kind, changes)
		}
	}
	// The same fields in an acknowledgement are taken.
	frame := h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, a.d.acked+1)
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
	if a.d.Status().Queued != 0 {
		t.Fatalf("an acknowledgement with the same fields left %d messages unacknowledged, want none", a.d.Status().Queued)
	}
}

// The position a frame states is counted in the sending epoch its sender
// names beside it, and a Delivery takes it only for the epoch it is sealing
// in: a position stated for another epoch counts records of another
// numbering, and the distance taken from it would be wrong by as much. The
// same position for the Delivery's own epoch is taken.
func TestDeliveryIgnoresAPositionStatedForAnotherEpoch(t *testing.T) {
	h := newDeliveryByHand(t, 9572, 2*time.Second)
	a, b := h.a, h.b
	states := func(epoch uint32, position uint64) {
		t.Helper()
		seenEpoch, seen := a.d.recvEpoch, a.d.recvNext
		a.d.recvEpoch, a.d.recvNext = epoch, position
		frame := h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
		a.d.recvEpoch, a.d.recvNext = seenEpoch, seen
		h.receive(1, deliveryPacket{to: 1, kind: linkItemFrame, data: frame})
	}
	h.linkRecords(1, 4)
	h.tick(1)
	own, next, position := b.link.Status().Epoch, b.link.Status().NextSequence, b.d.peerNext
	if position >= next {
		t.Fatalf("the second end counts the peer at %d of %d: want records the peer has not reported", position, next)
	}
	for _, epoch := range []uint32{own + 1, own + 2, ^uint32(0)} {
		states(epoch, next)
		if b.d.peerNext != position {
			t.Fatalf("a frame stated position %d for epoch %d while the Delivery seals in epoch %d: it counts the peer at %d, want %d as before", next, epoch, own, b.d.peerNext, position)
		}
	}
	states(own, next)
	if b.d.peerNext != next {
		t.Fatalf("a frame stated position %d for the Delivery's own epoch %d: it counts the peer at %d, want %d", next, own, b.d.peerNext, next)
	}
}

// The answer to a frame sealed for another stream is an acknowledgement
// that answers no frame of this Delivery's stream, and it is sealed while
// the distance is under seven eighths of MaxSkip, like any other: at 55
// records past the peer's position with the default MaxSkip it is sealed,
// and at 56 it is not. Only the acknowledgement of a frame sealed for this
// stream that opened for the first time goes on to MaxSkip
// (TestDeliveryAnswersAFrameThatOpenedWhileUnderMaxSkip).
func TestDeliveryAnswersAFrameForAnotherStreamUnderSevenEighthsOfMaxSkip(t *testing.T) {
	h := newDeliveryByHand(t, 9573, 2*time.Second)
	a, b := h.a, h.b
	limit := uint64(record.DefaultReplayWindow) / 8 * 7
	// A frame of the peer's Delivery that is sealed for another stream than
	// this one's and reports the position this end has already.
	another := func() {
		t.Helper()
		seen := b.d.recvNext
		b.d.recvNext = a.d.peerNext
		frame := h.seal(1, deliveryAck, b.d.stream, a.d.stream^1, 0, b.d.acked+1, b.d.delivered)
		b.d.recvNext = seen
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		h.advance(time.Second)
	}
	h.linkRecords(0, limit-1-h.distance(0))
	next := a.link.Status().NextSequence
	another()
	if sealed := a.link.Status().NextSequence - next; sealed != 1 {
		t.Fatalf("%d records past the peer's position, a frame sealed for another stream drew %d new records, want the answer", limit-1, sealed)
	}
	if h.distance(0) != limit {
		t.Fatalf("the numbering is %d past the peer's position, want %d", h.distance(0), limit)
	}
	another()
	if sealed := a.link.Status().NextSequence - next; sealed != 1 {
		t.Fatalf("%d records past the peer's position, a frame sealed for another stream drew %d new records, want none", limit, sealed-1)
	}
}
