// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// An idle Delivery that asks for the peer's position seals a new frame for
// it below seven eighths of MaxSkip, and from there on, where no number is
// left for it, sends the last frame it sealed again, as the same bytes and
// using no number, whether or not the peer has reported that frame. With
// the default MaxSkip, 55 records past the peer's position the asking is a
// new acknowledgement, and 56 records past it the last frame again.
func TestDeliveryAsksWithItsLastFrameFromSevenEighthsOfMaxSkip(t *testing.T) {
	sevenEighths := uint64(record.DefaultReplayWindow) / 8 * 7
	for _, c := range []struct {
		distance uint64
		again    bool
	}{{sevenEighths - 1, false}, {sevenEighths, true}} {
		h := newDeliveryByHand(t, 614, 2*time.Second)
		a := h.a
		h.linkRecords(0, c.distance-h.distance(0))
		last, next := bytes.Clone(a.d.last), a.link.Status().NextSequence
		if last == nil || a.d.lastAsks {
			t.Fatalf("%d records past the peer's position: the last frame is none, or one that asks for an answer itself", c.distance)
		}
		h.tick(0)
		h.caught[1] = nil
		h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay)
		if len(h.caught[1]) != 1 {
			t.Fatalf("%d records past the peer's position the asking Delivery sent %d frames within ResendInterval, want one", c.distance, len(h.caught[1]))
		}
		sent, used := h.caught[1][0], a.link.Status().NextSequence-next
		if again := bytes.Equal(sent, last); again != c.again || (again && used != 0) || (!again && used != 1) {
			t.Fatalf("%d records past the peer's position the frame that asks is the last frame again %v and used %d numbers; want the last frame again %v", c.distance, again, used, c.again)
		}
	}
}

// Every frame a Delivery seals carries what it owes. Where the answer to a
// frame sealed for another stream could not be sealed, because the
// distance had reached seven eighths of MaxSkip, it is owed, and the
// Delivery keeps asking for the peer's position while it is. The
// acknowledgement of a message of the peer's, which is sealed under
// MaxSkip, carries that answer, and nothing is owed after it: once the
// peer has stated the position that frame gave, an idle minute draws no
// frame.
func TestDeliveryFrameItSealsCarriesTheAnswerItOwed(t *testing.T) {
	h := newDeliveryByHand(t, 615, 2*time.Second)
	a, b := h.a, h.b
	h.linkRecords(0, uint64(record.DefaultReplayWindow)/8*7-h.distance(0))
	other := a.d.stream + 1
	if other == 0 {
		other = 2
	}
	elsewhere := h.seal(1, deliveryAck, b.d.stream, other, 0, b.d.acked+1, b.d.delivered)
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: elsewhere})
	// The frame states the peer's position, which may take the distance
	// down: it is brought back to seven eighths.
	h.linkRecords(0, uint64(record.DefaultReplayWindow)/8*7-h.distance(0))
	h.advance(a.d.opts.AckDelay + a.d.opts.ResendInterval)
	if !a.d.owed {
		t.Fatal("the answer to a frame sealed for another stream was not left owed at seven eighths of MaxSkip: the test shows nothing")
	}

	// A message of the peer's opens, and its acknowledgement is sealed.
	h.caught[1] = nil
	h.offer(1)
	h.pass(0)
	next := a.link.Status().NextSequence
	h.advance(a.d.opts.AckDelay + 50*time.Millisecond)
	if a.link.Status().NextSequence == next {
		t.Fatal("the message of the peer's drew no acknowledgement: the test shows nothing")
	}
	if a.d.owed {
		t.Error("the frame the Delivery sealed left the answer owed")
	}

	// The peer takes that frame, and a frame of its Delivery states the
	// position the frame gave.
	h.pass(1)
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)})
	if got := h.distance(0); got > 1 {
		t.Fatalf("the peer stated the first end's position, and the distance is %d", got)
	}
	own := a.own
	h.advance(time.Minute)
	if sent := a.own - own; sent != 0 {
		t.Fatalf("an idle minute after the distance came back down drew %d frames of the Delivery's, want none", sent)
	}
}
