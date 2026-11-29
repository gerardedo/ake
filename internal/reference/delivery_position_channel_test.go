// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
)

// A frame the Delivery seals keeps the channel and the epoch of its record,
// which Link.SealNumbered returns with the position. Where they are not the
// ones the Delivery read from the status before it sealed, as when a
// channel or an epoch comes between the two, the frame is not sent: its
// header states the peer's position on the channel that was read. The
// status is read again at once, so the accounting starts over in the
// numbering the record was sealed in, with the record below its base, and
// the next frame is numbered in it.
//
// The status the Delivery read is made to name another epoch, and then
// another channel, than the one the Link seals in, which is what a status
// read before the change shows.
func TestDeliverySendsNoFrameSealedOnAnotherChannelOrEpochThanItRead(t *testing.T) {
	h := newDeliveryByHand(t, 624, 2*time.Second)
	a := h.a
	d := a.d
	for _, c := range []struct {
		name  string
		other func()
		// channel: the peer's numbering starts over as well.
		channel bool
	}{
		{"another epoch", func() { d.epoch++ }, false},
		{"another channel", func() { d.tag[0] ^= 1 }, true},
	} {
		d.sync(h.now)
		if d.last == nil {
			t.Fatalf("%s: the Delivery has sealed no frame on the channel", c.name)
		}
		recvEpoch, recvNext := d.recvEpoch, d.recvNext
		c.other()
		if frame := d.seal(&DeliveryOutput{}, deliveryAck, 0, nil); frame != nil {
			t.Fatalf("%s: the Delivery returned a frame sealed in a numbering it did not read", c.name)
		}
		st := a.link.Status()
		if d.tag != st.Tag || d.epoch != st.Epoch || d.next != st.NextSequence || d.base != st.NextSequence || d.last != nil {
			t.Fatalf("%s: the Delivery counts channel %v, epoch %d, next %d from %d, a last frame %v; the Link is on %v, epoch %d, next %d: want the accounting started over there",
				c.name, d.tag, d.epoch, d.next, d.base, d.last != nil, st.Tag, st.Epoch, st.NextSequence)
		}
		if c.channel && d.recvAny {
			t.Fatalf("%s: the Delivery keeps the peer's position on the channel it read", c.name)
		}
		if !c.channel && (d.recvEpoch != recvEpoch || d.recvNext != recvNext) {
			t.Fatalf("%s: the peer's position moved from epoch %d, %d to epoch %d, %d: the peer's numbering is the same channel's", c.name, recvEpoch, recvNext, d.recvEpoch, d.recvNext)
		}
		frame := d.seal(&DeliveryOutput{}, deliveryAck, 0, nil)
		if frame == nil {
			t.Fatalf("%s: the Delivery sealed nothing after it read the status again", c.name)
		}
		if epoch, seq := linkFramePosition(frame); epoch != st.Epoch || seq != st.NextSequence || d.lastSeq != seq {
			t.Fatalf("%s: the next frame is at epoch %d, sequence %d, counted at %d: want epoch %d, sequence %d", c.name, epoch, seq, d.lastSeq, st.Epoch, st.NextSequence)
		}
	}
}

// The call in which a seal finds its record on another channel or in
// another epoch than the status read seals every waiting message again, in
// the numbering the Link is in. Starting the accounting over drops the
// frames sealed before, and the message whose frame was not sent has none:
// none of them waits for a wait or a stall report to end before it goes
// out.
//
// The first end has two messages in flight, whose frames are caught, and a
// third is put in its queue. The status the Delivery read is made to name
// another epoch, and then another channel, and the Delivery pumps.
func TestDeliverySealsEveryMessageAgainInTheCallThatStartsItsAccountingOver(t *testing.T) {
	for _, c := range []struct {
		name  string
		other func(d *Delivery)
	}{
		{"another epoch", func(d *Delivery) { d.epoch++ }},
		{"another channel", func(d *Delivery) { d.tag[0] ^= 1 }},
	} {
		h := newDeliveryByHand(t, 626, 200*time.Millisecond)
		a := h.a
		d := a.d
		h.offer(0)
		h.offer(0)
		h.caught = [2][][]byte{}
		d.sync(h.now)
		if len(d.queue) != 2 || d.queue[0].frame == nil || d.queue[1].frame == nil {
			t.Fatalf("%s: %d messages wait, want two with their frames sealed", c.name, len(d.queue))
		}
		if next := a.link.Status().NextSequence; next+3 >= d.maxSkip/4*3 {
			t.Fatalf("%s: the Link's numbering is at %d, where a Delivery that counts it from zero seals no three messages: the test shows nothing", c.name, next)
		}
		data := []byte("the third message")
		d.queue = append(d.queue, &deliveryMessage{id: d.nextID, data: &data})
		d.nextID++
		c.other(d)
		var out DeliveryOutput
		d.pump(h.now, &out)
		st := a.link.Status()
		if d.tag != st.Tag || d.epoch != st.Epoch {
			t.Fatalf("%s: the Delivery counts on channel %v, epoch %d, and the Link is on %v, epoch %d", c.name, d.tag, d.epoch, st.Tag, st.Epoch)
		}
		for i, m := range d.queue {
			if m.frame == nil {
				t.Errorf("%s: message %d waits with no frame after the call", c.name, i+1)
				continue
			}
			if epoch, seq := linkFramePosition(m.frame); epoch != st.Epoch || seq < d.base {
				t.Errorf("%s: message %d is sealed at epoch %d, sequence %d, below the numbering the Delivery counts from (epoch %d, %d)", c.name, i+1, epoch, seq, st.Epoch, d.base)
			}
			if !slices.ContainsFunc(out.Send, func(f []byte) bool { return bytes.Equal(f, m.frame) }) {
				t.Errorf("%s: message %d's frame is not in the output", c.name, i+1)
			}
		}
	}
}

// A frame that opens on another channel than the one whose numbering the
// Delivery keeps, which LinkOutput.OpenedAt names, moves neither position:
// its record's position is not one of the peer's direction on that channel,
// and the position it states is not one of this end's. Its message is
// handed over all the same, since a stream numbers its messages whatever
// the channel.
//
// The second end's message opens at the first, whose answer is caught, so
// the first end's next message states a position of the second's that the
// second has not taken. That frame opens at the second end's Link, and the
// Delivery is given the output with another channel's tag. The
// documentation of Delivery states the rule, and the test holds the
// sentence.
func TestDeliveryTakesNoPositionFromAFrameThatOpenedOnAnotherChannel(t *testing.T) {
	if sentence := "and a frame that opened on another channel moves no position."; !strings.Contains(foldedDocument(t, "delivery.go"), sentence) {
		t.Errorf("delivery.go does not state: %s", sentence)
	}
	h := newDeliveryByHand(t, 625, 2*time.Second)
	b := h.b
	h.offer(1)
	h.pass(0)
	h.advance(time.Second)
	h.caught = [2][][]byte{}
	h.offer(0)
	if len(h.caught[1]) == 0 {
		t.Fatal("the first end sealed no frame for its message")
	}
	frame := h.caught[1][len(h.caught[1])-1]
	lo, err := b.link.Receive(h.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	b.d.sync(h.now)
	if !lo.Delivered || lo.OpenedAt.Tag != b.d.tag {
		t.Fatalf("the first end's frame did not open on the second end's channel: %+v", lo)
	}
	if seen := binary.BigEndian.Uint64(lo.Plaintext[53:]); seen <= b.d.peerNext {
		t.Fatalf("the frame states position %d, and the second end holds %d: the test shows nothing", seen, b.d.peerNext)
	}
	lo.OpenedAt.Tag[0] ^= 1
	recvAny, recvEpoch, recvNext, peerNext := b.d.recvAny, b.d.recvEpoch, b.d.recvNext, b.d.peerNext
	var out DeliveryOutput
	b.d.take(h.now, lo, frame, &out)
	if b.d.recvAny != recvAny || b.d.recvEpoch != recvEpoch || b.d.recvNext != recvNext || b.d.peerNext != peerNext {
		t.Fatalf("a frame that opened on another channel moved the positions: the peer's from %v, %d, %d to %v, %d, %d, and this end's from %d to %d",
			recvAny, recvEpoch, recvNext, b.d.recvAny, b.d.recvEpoch, b.d.recvNext, peerNext, b.d.peerNext)
	}
	if len(out.Delivered) != 1 {
		t.Fatalf("the frame handed over %d messages, want its one", len(out.Delivered))
	}
}
