// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// The fractions of MaxSkip that a Delivery counts in are whole numbers of
// records, each taken from MaxSkip divided by 4, by 8 or by 2 without the
// remainder: a quarter is MaxSkip/4, three quarters three times that, an
// eighth MaxSkip/8, seven eighths seven times that, and half MaxSkip/2. With
// a MaxSkip of 63, which no power of two divides, they are 15, 45, 7, 49
// and 31, and not the 47 and 55 that three quarters and seven eighths of 63
// come to, nor the 8 that an eighth of it rounds up to.
//
// Each limit is held one record below it and at it, with every MaxSkip here,
// none of which 8 divides: 60 to 63, 71, 100 and 127. With 63: fifteen
// messages are sealed and unacknowledged at once and no sixteenth. A message
// is sealed 44 records past the peer's position and none at 45. An idle
// Delivery asks for the peer's position at 31 and not at 30, and with a new
// record at 48 and not at 49. The answer to a frame sealed for another
// stream is sealed at 48 and not at 49, and so is the answer to a refused
// frame, of which seven are sealed and no eighth.
func TestDeliveryCountsItsFractionsOfMaxSkipWithoutTheRemainder(t *testing.T) {
	for _, maxSkip := range []uint{60, 61, 62, 63, 71, 100, 127} {
		t.Run(fmt.Sprint(maxSkip), func(t *testing.T) { deliveryFractionsOf(t, maxSkip) })
	}
	if q, tq, e, se, hf := uint(63/4), uint(63/4*3), uint(63/8), uint(63/8*7), uint(63/2); q != 15 || tq != 45 || e != 7 || se != 49 || hf != 31 {
		t.Fatalf("the fractions of 63 come to %d, %d, %d, %d and %d, and the documents state 15, 45, 7, 49 and 31", q, tq, e, se, hf)
	}
}

// deliveryFractionsOf holds a Delivery over Links made with maxSkip to the
// fractions of it, each one record below the limit and at it.
func deliveryFractionsOf(t *testing.T, maxSkip uint) {
	quarter, threeQuarters, half := uint64(maxSkip/4), uint64(maxSkip/4*3), uint64(maxSkip/2)
	eighth, sevenEighths := uint64(maxSkip/8), uint64(maxSkip/8*7)
	channel := record.ChannelOptions{MaxSkip: maxSkip}
	if maxSkip > 64 {
		// The replay window is no smaller than MaxSkip.
		channel.ReplayWindow = 128
	}
	by := func(t *testing.T, k uint64) *deliveryByHand {
		t.Helper()
		h := newDeliveryByHandOver(t, 9590+10*uint64(maxSkip)+k, 2*time.Second, channel)
		if d := h.a.d; d.maxSkip != uint64(maxSkip) || h.a.link.Status().MaxSkip != maxSkip {
			t.Fatalf("the Delivery counts with a MaxSkip of %d over a Link of %d, want %d", d.maxSkip, h.a.link.Status().MaxSkip, maxSkip)
		}
		return h
	}
	// sealedBy returns how many records the first end's Link sealed in f.
	sealedBy := func(h *deliveryByHand, f func()) uint64 {
		next := h.a.link.Status().NextSequence
		f()
		return h.a.link.Status().NextSequence - next
	}

	t.Run("a quarter of messages unacknowledged at once", func(t *testing.T) {
		h := by(t, 0)
		if d := h.distance(0); d > threeQuarters-quarter {
			t.Fatalf("the numbering is %d past the peer's position before any message, want room for %d messages", d, quarter)
		}
		sealed := sealedBy(h, func() {
			for range quarter + 3 {
				h.offer(0)
			}
		})
		if status := h.a.d.Status(); sealed != quarter || uint64(status.InFlight) != quarter || uint64(status.Queued) != quarter+3 {
			t.Fatalf("of %d messages %d were sealed, %d in flight and %d held: want %d, %d and all of them", quarter+3, sealed, status.InFlight, status.Queued, quarter, quarter)
		}
		// The peer is passed all but the first, and holds a quarter less
		// one ahead of the missing message.
		frames := h.caught[1]
		h.caught[1] = frames[1:]
		h.pass(1)
		if held := uint64(len(h.b.d.held)); held != quarter-1 {
			t.Fatalf("the peer holds %d messages ahead of the missing one, want %d", held, quarter-1)
		}
	})

	t.Run("three quarters: no message from there", func(t *testing.T) {
		h := by(t, 1)
		h.linkRecords(0, threeQuarters-3-h.distance(0))
		h.tick(0)
		sealed := sealedBy(h, func() {
			for range 6 {
				h.offer(0)
			}
		})
		if sealed != 3 || h.distance(0) != threeQuarters {
			t.Fatalf("%d records past the peer's position, %d of 6 messages were sealed and the distance is %d: want 3, which takes it to %d, and no more", threeQuarters-3, sealed, h.distance(0), threeQuarters)
		}
	})

	t.Run("half: asks from there", func(t *testing.T) {
		h := by(t, 2)
		a := h.a
		h.linkRecords(0, half-1-h.distance(0))
		if sealed := sealedBy(h, func() { h.tick(0); h.advance(time.Minute) }); sealed != 0 || h.distance(0) != half-1 {
			t.Fatalf("%d records past the peer's position, the idle Delivery sealed %d records in a minute and the distance is %d: want none", half-1, sealed, h.distance(0))
		}
		h.linkRecords(0, 1)
		h.caught = [2][][]byte{}
		sealed := sealedBy(h, func() { h.tick(0); h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay/2) })
		if sealed != 1 || len(h.caught[1]) == 0 {
			t.Fatalf("%d records past the peer's position, the idle Delivery sealed %d records within ResendInterval, %d frames on their way: want the one that asks", half, sealed, len(h.caught[1]))
		}
		if kind := h.plaintext(1, h.caught[1][0])[0]; kind != deliveryAck|deliveryShort {
			t.Fatalf("the record sealed %d past the peer's position has kind %#x, want an acknowledgement marked to be answered, %#x", half, kind, deliveryAck|deliveryShort)
		}
	})

	t.Run("seven eighths: no answer to another stream from there", func(t *testing.T) {
		h := by(t, 3)
		a, b := h.a, h.b
		// A frame of the peer's Delivery that is sealed for another stream
		// than this one's and reports the position this end has already.
		another := func() {
			t.Helper()
			seen := b.d.recvNext
			b.d.recvNext = a.d.peerNext
			frame := h.seal(1, deliveryAck, b.d.stream, a.d.stream^1, 0, b.d.acked+1, b.d.delivered)
			b.d.recvNext = seen
			h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
			h.advance(time.Second)
		}
		h.linkRecords(0, sevenEighths-1-h.distance(0))
		if sealed := sealedBy(h, another); sealed != 1 || h.distance(0) != sevenEighths {
			t.Fatalf("%d records past the peer's position, a frame sealed for another stream drew %d records and the distance is %d: want the answer, and %d", sevenEighths-1, sealed, h.distance(0), sevenEighths)
		}
		if sealed := sealedBy(h, another); sealed != 0 {
			t.Fatalf("%d records past the peer's position, a frame sealed for another stream drew %d records, want none", sevenEighths, sealed)
		}
	})

	// refused hands the first end a frame of the peer's Delivery that
	// reports the position this end has already, which leaves the last
	// frame this end sealed out of date, and then a frame its Link refuses
	// as a replay. It returns after the longest wait between two answers.
	refused := func(h *deliveryByHand) {
		t.Helper()
		a, b := h.a, h.b
		seen := b.d.recvNext
		b.d.recvNext = a.d.peerNext
		frame := h.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, b.d.delivered)
		b.d.recvNext = seen
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
		h.refuse(0)
		h.advance(a.d.wait(deliveryBackoffCap))
	}

	t.Run("an eighth of sealed answers to refused frames", func(t *testing.T) {
		h := by(t, 4)
		sealed := sealedBy(h, func() {
			for range 3 * eighth {
				refused(h)
			}
		})
		if sealed != eighth || h.a.d.unopened != eighth {
			t.Fatalf("%d refused frames, each after the last frame went out of date, drew %d sealed answers and the Delivery counts %d: want %d and no more", 3*eighth, sealed, h.a.d.unopened, eighth)
		}
	})

	t.Run("seven eighths: no sealed answer to a refused frame from there", func(t *testing.T) {
		h := by(t, 5)
		h.linkRecords(0, sevenEighths-1-h.distance(0))
		if sealed := sealedBy(h, func() { refused(h) }); sealed != 1 || h.distance(0) != sevenEighths {
			t.Fatalf("%d records past the peer's position, a refused frame drew %d records and the distance is %d: want the sealed answer, and %d", sevenEighths-1, sealed, h.distance(0), sevenEighths)
		}
		if sealed := sealedBy(h, func() { refused(h) }); sealed != 0 || h.a.d.unopened != 1 {
			t.Fatalf("%d records past the peer's position, a refused frame drew %d records and the Delivery counts %d sealed answers: want none sealed, with %d of them left to seal", sevenEighths, sealed, h.a.d.unopened, eighth-1)
		}
	})

	t.Run("seven eighths: asks with no new record from there", func(t *testing.T) {
		h := by(t, 6)
		a := h.a
		h.linkRecords(0, sevenEighths-1-h.distance(0))
		if sealed := sealedBy(h, func() { h.tick(0); h.advance(a.d.opts.ResendInterval + a.d.opts.AckDelay/2) }); sealed != 1 || h.distance(0) != sevenEighths {
			t.Fatalf("%d records past the peer's position, the idle Delivery sealed %d records within ResendInterval and the distance is %d: want the one that asks, and %d", sevenEighths-1, sealed, h.distance(0), sevenEighths)
		}
		h = by(t, 7)
		h.linkRecords(0, sevenEighths-h.distance(0))
		if sealed := sealedBy(h, func() { h.tick(0); h.advance(time.Minute) }); sealed != 0 {
			t.Fatalf("%d records past the peer's position, the idle Delivery sealed %d records in a minute, want none: it asks with the last frame it sealed, or not at all", sevenEighths, sealed)
		}
	})
}

// A record that the peer sealed on its Link directly is no frame of a
// Delivery. The Delivery takes nothing from it, hands nothing over, and
// counts it: DeliveryStatus.NotFrames is the trace it leaves, since the
// output passes no plaintext of the Link's on.
//
// Such a record is one whose plaintext is shorter than the header, whatever
// it begins with, or has the length of a header and more and either a first
// byte that is no kind of a frame or no marker after it. The plaintexts
// here are an empty one, a short text, the 60 bytes that the header of an
// acknowledgement of the waiting message has without its last byte, the
// same of a flagged acknowledgement and of a message, a whole header of
// kind 3 with a payload, a whole header with a first byte of zero, and the
// whole header of a message and of an acknowledgement whose marker has its
// last bit changed. The three of 60 bytes begin with a kind that a Delivery
// has, and their length alone says that they are no frame; the two after
// them have every field of a frame but the kind, and the last two every
// field but the marker. A whole acknowledgement with the same fields and
// the marker is taken, and is not counted.
func TestDeliveryCountsTheRecordsThatAreNoFrameOfADelivery(t *testing.T) {
	h := newDeliveryByHand(t, 9575, 2*time.Second)
	a, b := h.a, h.b
	h.offer(0)
	h.caught = [2][][]byte{}
	if status := a.d.Status(); status.Queued != 1 || status.NotFrames != 0 {
		t.Fatalf("the first end holds %d messages unacknowledged and counts %d records that are no frame: want one and none", status.Queued, status.NotFrames)
	}
	// header is the header of a frame of the second end's Delivery, of the
	// given kind, that acknowledges the message the first end holds.
	header := func(kind byte) []byte {
		p := make([]byte, deliveryHeaderSize)
		p[0] = kind
		copy(p[1:], deliveryMarker[:])
		binary.BigEndian.PutUint64(p[9:], b.d.stream)
		binary.BigEndian.PutUint64(p[17:], a.d.stream)
		binary.BigEndian.PutUint64(p[33:], b.d.acked+1)
		binary.BigEndian.PutUint64(p[41:], a.d.acked+1)
		binary.BigEndian.PutUint32(p[49:], b.d.recvEpoch)
		binary.BigEndian.PutUint64(p[53:], b.d.recvNext)
		return p
	}
	// unmarked is that header with the last bit of its marker changed.
	unmarked := func(kind byte) []byte {
		p := header(kind)
		p[8] ^= 1
		return p
	}
	for i, c := range []struct {
		name      string
		plaintext func() []byte
	}{
		{"an empty plaintext", func() []byte { return nil }},
		{"a short text", func() []byte { return []byte("not a delivery record") }},
		{"an acknowledgement's header without its last byte", func() []byte { return header(deliveryAck)[:deliveryHeaderSize-1] }},
		{"a flagged acknowledgement's header without its last byte", func() []byte { return header(deliveryAck | deliveryShort)[:deliveryHeaderSize-1] }},
		{"a message's header without its last byte", func() []byte { return header(deliveryData)[:deliveryHeaderSize-1] }},
		{"a header of kind 3 and a payload", func() []byte { return append(header(3), "payload"...) }},
		{"a whole header whose first byte is zero", func() []byte { return header(0) }},
		{"a message's header whose marker has a bit changed", func() []byte { return append(unmarked(deliveryData), "payload"...) }},
		{"an acknowledgement's header whose marker has a bit changed", func() []byte { return unmarked(deliveryAck) }},
	} {
		want := movedOf(a.d)
		frame, err := b.link.Seal(c.plaintext())
		if err != nil {
			t.Fatalf("%s: the Link did not seal it: %v", c.name, err)
		}
		out, err := a.d.Receive(h.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Link.Opened || out.Link.Dropped != nil {
			t.Fatalf("%s: the Link opened it %v and dropped it with %v, want a record that opens", c.name, out.Link.Opened, out.Link.Dropped)
		}
		if len(out.Delivered) != 0 || len(out.Send) != 0 || out.Link.Plaintext != nil || out.PeerRestarted {
			t.Errorf("%s: the output hands over %d messages, sends %d frames, passes the plaintext %q on and reports a new stream %v: want nothing", c.name, len(out.Delivered), len(out.Send), out.Link.Plaintext, out.PeerRestarted)
		}
		h.act(0, out)
		if changes := want.changes(movedOf(a.d)); changes != "" {
			t.Errorf("%s moved the Delivery: %s", c.name, changes)
		}
		if got := a.d.Status().NotFrames; got != uint64(i+1) {
			t.Errorf("after %s the Delivery counts %d records that are no frame, want %d", c.name, got, i+1)
		}
	}
	counted := a.d.Status().NotFrames
	frame, err := b.link.Seal(header(deliveryAck))
	if err != nil {
		t.Fatal(err)
	}
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
	if status := a.d.Status(); status.Queued != 0 || status.NotFrames != counted {
		t.Fatalf("an acknowledgement with the same fields left %d messages unacknowledged and the count of records that are no frame at %d: want none, and %d as before", status.Queued, status.NotFrames, counted)
	}
}

// A record that the peer's application sealed on its Link beside its
// Delivery, 109 bytes of text after a first byte that is no kind of a frame
// (zero, 3, 3 with the flag's bit, 0x7f and the letter a), is no frame. The
// Delivery counts it in NotFrames, reports no new stream of the peer's, and
// goes on receiving: three messages the peer sends after it are handed over
// and acknowledged within a minute.
func TestDeliveryKeepsReceivingAfterARecordThatBeginsWithAnotherByte(t *testing.T) {
	for _, first := range []byte{0, 3, 3 | deliveryShort, 0x7f, 'a'} {
		h := newDeliveryByHand(t, 9575, 2*time.Second)
		a, b := h.a, h.b
		before, got := a.d.Status(), a.got
		raw := append([]byte{first}, bytes.Repeat([]byte("application bytes "), 6)...)
		frame, err := b.link.Seal(raw)
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.d.Receive(h.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Link.Opened || out.PeerRestarted || len(out.Delivered) != 0 {
			t.Fatalf("first byte %#x: the Link opened the record %v; the output reports a new stream %v and hands over %d messages: want a record that opens, no new stream and nothing",
				first, out.Link.Opened, out.PeerRestarted, len(out.Delivered))
		}
		if counted := a.d.Status().NotFrames - before.NotFrames; counted != 1 {
			t.Fatalf("first byte %#x: the Delivery counts %d records that are no frame, want one", first, counted)
		}
		h.act(0, out)
		h.hold = nil
		for range 3 {
			h.offer(1)
		}
		h.advance(time.Minute)
		if queued := b.d.Status().Queued; queued != 0 || a.got-got != 3 {
			t.Fatalf("first byte %#x: after the record the peer holds %d messages unacknowledged and this end was handed %d: want none, and three",
				first, queued, a.got-got)
		}
	}
}

// A record that the peer's application sealed on its Link beside its
// Delivery, 109 bytes of text after a first byte that is the kind of a
// frame (a message, an acknowledgement, and each with the flag that asks
// for an answer), carries no marker, and is no frame: the Delivery counts
// it in NotFrames, reports no new stream of the peer's, and nothing of it
// moves (movedOf). Read as a frame, the text where a frame names its
// sender's stream would name another stream than the one received, and the
// output would report PeerRestarted for a Delivery of the peer's that was
// not lost. Three messages the peer sends after it are handed over and
// acknowledged within a minute.
func TestDeliveryCountsARecordThatBeginsWithTheKindOfAFrameWithoutTheMarker(t *testing.T) {
	for _, first := range []byte{deliveryData, deliveryAck, deliveryData | deliveryShort, deliveryAck | deliveryShort} {
		h := newDeliveryByHand(t, 9575, 2*time.Second)
		a, b := h.a, h.b
		before, want, got := a.d.Status(), movedOf(a.d), a.got
		raw := append([]byte{first}, bytes.Repeat([]byte("application bytes "), 6)...)
		frame, err := b.link.Seal(raw)
		if err != nil {
			t.Fatal(err)
		}
		out, err := a.d.Receive(h.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Link.Opened || out.PeerRestarted || len(out.Delivered) != 0 || len(out.Send) != 0 {
			t.Fatalf("first byte %#x: the Link opened the record %v; the output reports a new stream %v, hands over %d messages and sends %d frames: want a record that opens and nothing else",
				first, out.Link.Opened, out.PeerRestarted, len(out.Delivered), len(out.Send))
		}
		if counted := a.d.Status().NotFrames - before.NotFrames; counted != 1 {
			t.Fatalf("first byte %#x: the Delivery counts %d records that are no frame, want one", first, counted)
		}
		if changes := want.changes(movedOf(a.d)); changes != "" {
			t.Fatalf("first byte %#x: the record moved the Delivery: %s", first, changes)
		}
		h.act(0, out)
		h.hold = nil
		for range 3 {
			h.offer(1)
		}
		h.advance(time.Minute)
		if queued := b.d.Status().Queued; queued != 0 || a.got-got != 3 || a.peerRestarts != 0 {
			t.Fatalf("first byte %#x: after the record the peer holds %d messages unacknowledged, this end was handed %d and reported %d new streams: want none, three and none",
				first, queued, a.got-got, a.peerRestarts)
		}
	}
}

// A frame keeps the position of its record when another record takes a
// number between the Delivery's reading of the Link's status and its seal,
// as when another goroutine has the Link seal one during a call of the
// Delivery: the sender takes the frame's position from Link.SealNumbered
// and moves its numbering past it, and the receiver takes the frame, counts
// nothing in NotFrames, and sends back the position one past the frame's
// record, which LinkOutput.OpenedAt reported. The same holds with no record
// between. The documents count one cause of NotFrames.
func TestDeliveryTakesAFrameSealedAfterAnotherRecordTookTheNumberItsStatusShowed(t *testing.T) {
	h := newDeliveryByHand(t, 9576, 2*time.Second)
	a, b := h.a, h.b
	for _, between := range []bool{true, false} {
		before := a.d.Status().NotFrames
		b.d.sync(h.now)
		showed := b.d.next
		if between {
			// Another goroutine's record. It never reaches the peer.
			if _, err := b.link.Seal([]byte("sealed on the Link beside the Delivery's call")); err != nil {
				t.Fatal(err)
			}
		}
		frame := b.d.seal(&DeliveryOutput{}, deliveryAck, 0, nil)
		if frame == nil {
			t.Fatal("the Delivery sealed no frame")
		}
		next := b.link.Status().NextSequence
		if b.d.next != next || b.d.lastSeq != next-1 || (between && b.d.lastSeq != showed+1) {
			t.Errorf("record between %v: the sender counts its numbering at %d and its last frame at %d, with the Link's at %d and the status read before the seal at %d: want the frame's own record and the numbering past it",
				between, b.d.next, b.d.lastSeq, next, showed)
		}
		out, err := a.d.Receive(h.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Link.Opened || out.Link.Dropped != nil || len(out.Delivered) != 0 {
			t.Fatalf("record between %v: the Link opened the frame %v and dropped it with %v, and %d messages were handed over: want a frame that opens and no message", between, out.Link.Opened, out.Link.Dropped, len(out.Delivered))
		}
		h.act(0, out)
		if counted := a.d.Status().NotFrames - before; counted != 0 || a.d.recvNext != next || out.Link.OpenedAt.Sequence != next-1 {
			t.Errorf("record between %v: the frame opened at %+v, was counted %d times in NotFrames, and the receiver sends back position %d with the peer's numbering at %d: want it taken, not counted, and the position one past its record",
				between, out.Link.OpenedAt, counted, a.d.recvNext, next)
		}
	}
	readme, godoc := foldedDocument(t, "README.md"), foldedDocument(t, "delivery.go")
	if sentence := "So `NotFrames` rises for one cause: a peer that seals on its Link beside its `Delivery`."; !strings.Contains(readme, sentence) {
		t.Errorf("README.md does not state: %s", sentence)
	}
	if sentence := "One thing puts a record there: the peer's application sealed it on its Link directly, with no Delivery or beside one. A frame of the peer's Delivery is never counted"; !strings.Contains(godoc, sentence) {
		t.Errorf("delivery.go does not state: %s", sentence)
	}
}
