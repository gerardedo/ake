// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"math"
	"testing"
	"time"

	"edo.dev/ake"
)

func TestDeliverySendRefusesMessageCounterExhaustionWithoutTakingTheMessage(t *testing.T) {
	h := newDeliveryByHand(t, 9271, 2*time.Second)
	a, b := h.a, h.b
	d := a.d
	d.acked = deliveryLastMessageID - 1
	d.nextID = deliveryLastMessageID
	d.opts.QueueLimit = 1
	b.d.delivered = deliveryLastMessageID - 1

	last, err := d.Send(h.now, []byte("last message"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.queue) != 1 || d.queue[0].id != deliveryLastMessageID || d.nextID != math.MaxUint64 {
		t.Fatalf("after the last message: %d queued with id %d, next id %d; want one queued with id %d and next id MaxUint64",
			len(d.queue), d.queue[0].id, d.nextID, deliveryLastMessageID)
	}
	if status := d.Status(); status.Sent != deliveryLastMessageID || status.Acknowledged != deliveryLastMessageID-1 {
		t.Fatalf("after the last message: status %+v; want sent %d and acknowledged %d",
			status, deliveryLastMessageID, deliveryLastMessageID-1)
	}
	if last.SealError != nil || len(last.Send) != 1 {
		t.Fatalf("sealing the last message: %d frames and error %v; want one frame and no error", len(last.Send), last.SealError)
	}

	before := movedOf(d)
	out, err := d.Send(h.now, []byte("one too many"))
	if !errors.Is(err, ErrDeliveryExhausted) {
		t.Fatalf("Send after the last message = %v, want ErrDeliveryExhausted", err)
	}
	if len(out.Send) != 0 || len(out.Delivered) != 0 || out.SealError != nil || out.PeerRestarted || out.Stalled != DeliveryNotStalled {
		t.Fatalf("refused Send returned output %+v, want none", out)
	}
	if after := movedOf(d); after != before {
		t.Fatalf("refused Send moved the Delivery:%s", before.changes(after))
	}

	out, err = d.Send(h.now, fakeLength(t, int(deliveryMaxMessage+1)))
	if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrDeliveryExhausted) || errors.Is(err, ErrDeliveryQueueFull) {
		t.Fatalf("oversized Send after exhaustion with a full queue: %v; want only ake.ErrUsage", err)
	}
	if after := movedOf(d); after != before {
		t.Fatalf("oversized refused Send moved the Delivery:%s", before.changes(after))
	}

	received, err := b.d.Receive(h.now, last.Send[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(received.Delivered) != 1 || b.d.delivered != deliveryLastMessageID {
		t.Fatalf("last message: handed %d and delivered through %d, want one and %d",
			len(received.Delivered), b.d.delivered, deliveryLastMessageID)
	}
	ackAt := h.now.Add(b.d.opts.AckDelay)
	ack, err := b.d.Tick(ackAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(ack.Send)-ack.linkFrames != 1 {
		t.Fatalf("acknowledging the last message: %d Delivery frames, want one", len(ack.Send)-ack.linkFrames)
	}
	if _, err := d.Receive(ackAt, ack.Send[ack.linkFrames]); err != nil {
		t.Fatal(err)
	}
	if status := d.Status(); status.Queued != 0 || status.Acknowledged != deliveryLastMessageID {
		t.Fatalf("after the last acknowledgement: status %+v; want an empty queue acknowledged through %d", status, deliveryLastMessageID)
	}

	// The next frame emitted by this stream carries first == MaxUint64.
	d.wantAck(ackAt)
	finalAt := ackAt.Add(d.opts.AckDelay)
	final, err := d.Tick(finalAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Send)-final.linkFrames != 1 {
		t.Fatalf("after the last acknowledgement: %d Delivery frames, want one", len(final.Send)-final.linkFrames)
	}
	if out, err := b.d.Receive(finalAt, final.Send[final.linkFrames]); err != nil || len(out.Delivered) != 0 || b.d.delivered != deliveryLastMessageID {
		t.Fatalf("frame whose first is MaxUint64: error %v, handed %d, delivered through %d; want no error, none and %d",
			err, len(out.Delivered), b.d.delivered, deliveryLastMessageID)
	}
}

func TestDeliveryDiagnosticCountersSaturate(t *testing.T) {
	h := newDeliveryByHand(t, 9272, 2*time.Second)
	a, b := h.a, h.b

	b.d.other = math.MaxUint64
	notFrame, err := a.link.Seal([]byte("not a delivery frame"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.d.Receive(h.now, notFrame); err != nil {
		t.Fatal(err)
	}
	if b.d.other != math.MaxUint64 {
		t.Fatalf("NotFrames wrapped to %d", b.d.other)
	}
	longNotFrame := make([]byte, deliveryHeaderSize)
	longNotFrameFrame, err := a.link.Seal(longNotFrame)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.d.Receive(h.now, longNotFrameFrame); err != nil {
		t.Fatal(err)
	}
	if b.d.other != math.MaxUint64 {
		t.Fatalf("NotFrames wrapped to %d on a header-sized non-frame", b.d.other)
	}

	b.d.handed = math.MaxUint64
	next := b.d.delivered + 1
	frame := h.seal(0, deliveryData, a.d.stream, b.d.stream, next, next, 0)
	out, err := b.d.Receive(h.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Delivered) != 1 || b.d.handed != math.MaxUint64 {
		t.Fatalf("one message at saturated Delivered: handed %d with count %d; want one and MaxUint64", len(out.Delivered), b.d.handed)
	}
}

// A peer that can authenticate frames can state that a lost Delivery no
// longer holds almost all of its stream, then send the receiver's entire
// ahead window from the high end down. MaxUint64 used to be accepted as a
// message number. Once the missing low message arrived, the receiver reached
// MaxUint64, and the next frame's delivered+1 comparison wrapped and reset its
// progress to zero.
func TestDeliveryAuthenticatedPeerCannotWrapMessageCounters(t *testing.T) {
	h := newDeliveryByHand(t, 9273, 2*time.Second)
	a, b := h.a, h.b

	open := func(kind byte, id, first uint64) DeliveryOutput {
		t.Helper()
		frame := h.seal(0, kind, a.d.stream, b.d.stream, id, first, 0)
		out, err := b.d.Receive(h.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	window := uint64(b.d.inFlight)
	if window < 2 {
		t.Fatalf("in-flight window %d, want at least two", window)
	}
	first := uint64(math.MaxUint64) - window + 1
	open(deliveryAck, 0, first)
	if want := first - 1; b.d.delivered != want {
		t.Fatalf("first message %d moved delivered to %d, want %d", first, b.d.delivered, want)
	}

	handed := 0
	for offset := uint64(0); offset < window; offset++ {
		id := uint64(math.MaxUint64) - offset
		handed += len(open(deliveryData, id, first).Delivered)
	}
	if handed != int(window-1) {
		t.Fatalf("%d high message ids handed over, want %d: MaxUint64 must be refused", handed, window-1)
	}
	if b.d.delivered != deliveryLastMessageID || len(b.d.held) != 0 {
		t.Fatalf("after the high window: delivered %d with %d held, want %d and none held",
			b.d.delivered, len(b.d.held), deliveryLastMessageID)
	}
	open(deliveryAck, 0, 1)
	if b.d.delivered != deliveryLastMessageID {
		t.Fatalf("a later first message reset delivered to %d, want %d", b.d.delivered, deliveryLastMessageID)
	}
}

func TestDeliveryReceivesTheLastMessageWithoutWindowArithmeticWrapping(t *testing.T) {
	h := newDeliveryByHand(t, 9274, 2*time.Second)
	a, b := h.a, h.b
	b.d.delivered = deliveryLastMessageID - 1

	frame := h.seal(0, deliveryData, a.d.stream, b.d.stream,
		deliveryLastMessageID, deliveryLastMessageID, 0)
	out, err := b.d.Receive(h.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Delivered) != 1 || b.d.delivered != deliveryLastMessageID {
		t.Fatalf("last message: handed %d and delivered through %d, want one and %d",
			len(out.Delivered), b.d.delivered, deliveryLastMessageID)
	}
}

// The parser cannot put MaxUint64 in held. Poisoning that internal map pins
// the receive loop's own arithmetic backstop independently: a later change
// to an insertion path must not make delivered+1 wrap here.
func TestDeliveryReceiveLoopStopsAtTheLastMessage(t *testing.T) {
	h := newDeliveryByHand(t, 9275, 2*time.Second)
	a, b := h.a, h.b
	b.d.delivered = deliveryLastMessageID
	poison := []byte("unreachable message")
	b.d.held[math.MaxUint64] = &poison
	before := b.d.handed

	frame := h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, math.MaxUint64, 0)
	out, err := b.d.Receive(h.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Delivered) != 0 || b.d.delivered != deliveryLastMessageID || b.d.handed != before || len(b.d.held) != 1 {
		t.Fatalf("at the last message: handed %d, delivered through %d, lifetime count %d from %d, %d held; want none, %d, unchanged and one held",
			len(out.Delivered), b.d.delivered, b.d.handed, before, len(b.d.held), deliveryLastMessageID)
	}
}

func TestDeliveryRejectsNonCanonicalAuthenticatedFrameCounters(t *testing.T) {
	h := newDeliveryByHand(t, 9276, 2*time.Second)
	a, b := h.a, h.b
	cases := []struct {
		name                   string
		kind                   byte
		stream, id, first, ack uint64
	}{
		{"zero sender stream", deliveryAck, 0, 0, 1, 0},
		{"zero data id", deliveryData, a.d.stream, 0, 1, 0},
		{"MaxUint64 data id", deliveryData, a.d.stream, math.MaxUint64, 1, 0},
		{"nonzero acknowledgement id", deliveryAck, a.d.stream, 1, 1, 0},
		{"zero first id", deliveryAck, a.d.stream, 0, 0, 0},
		{"MaxUint64 acknowledgement", deliveryAck, a.d.stream, 0, 1, math.MaxUint64},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			before := movedOf(b.d)
			frame := h.seal(0, test.kind, test.stream, b.d.stream, test.id, test.first, test.ack)
			out, err := b.d.Receive(h.now, frame)
			if err != nil {
				t.Fatal(err)
			}
			if !out.Link.Opened || len(out.Delivered) != 0 || out.PeerRestarted {
				t.Fatalf("authenticated malformed frame: opened %v, handed %d messages, peer restarted %v",
					out.Link.Opened, len(out.Delivered), out.PeerRestarted)
			}
			if after := movedOf(b.d); after != before {
				t.Fatalf("authenticated malformed frame moved the Delivery:%s", before.changes(after))
			}
		})
	}
}
