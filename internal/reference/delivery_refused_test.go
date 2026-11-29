// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// A message that arrives ahead of a missing one starts the limits on answers
// to refused frames over when it is taken, and not when it arrives a second
// time under another sequence number: the Delivery holds it already, the
// second frame moves no message, and a peer that seals one message again and
// again must not keep the waits short for whoever puts refused frames on the
// path.
func TestDeliveryLimitsOnAnswersToRefusedFramesStayForAMessageAlreadyHeld(t *testing.T) {
	h := newDeliveryByHand(t, 621, 2*time.Second)
	a, b := h.a, h.b
	// The first end's last frame becomes one the second end never opens.
	h.offer(1)
	h.pass(0)
	h.advance(time.Second)
	h.caught = [2][][]byte{}
	ahead := func() {
		t.Helper()
		h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: h.seal(1, deliveryData, b.d.stream, a.d.stream, a.d.delivered+2, b.d.acked+1, b.d.delivered)})
	}
	got := a.got
	ahead()
	if len(a.d.held) != 1 || a.got != got {
		t.Fatalf("a message one ahead of the one expected arrived: the Delivery holds %d and handed over %d, want 1 and none", len(a.d.held), a.got-got)
	}
	h.advance(time.Second)
	h.refuse(0)
	h.advance(a.d.wait(deliveryBackoffCap))
	if a.d.repeats != 1 || a.d.repeatAfter.IsZero() {
		t.Fatalf("after one refused frame the Delivery counts %d answers and waits until %v: want one and a wait", a.d.repeats, a.d.repeatAfter)
	}
	wait := a.d.repeatAfter
	ahead()
	if len(a.d.held) != 1 || a.got != got {
		t.Fatalf("the same message arrived again: the Delivery holds %d and handed over %d, want 1 and none", len(a.d.held), a.got-got)
	}
	if a.d.repeats != 1 || !a.d.repeatAfter.Equal(wait) {
		t.Fatalf("a message the Delivery held already arrived in a new frame: it counts %d answers to refused frames and waits until %v, want 1 and %v as before",
			a.d.repeats, a.d.repeatAfter, wait)
	}
}

// A record that the Link refuses as a replay draws an answer only when it is
// of the channel whose numbering the Delivery keeps: of another channel, its
// sender waits on that channel, and an answer on the one in use tells it
// nothing. Here the first end's probe goes unanswered, so its Link seeks a
// new channel beside the one in use; the second end answers the handshake,
// and the answer reaches the first end twice. The second copy is refused as
// a replay on the channel the Link seeks, and makes no answer due.
func TestDeliveryAnswersNoReplayOfARecordOfAnotherChannel(t *testing.T) {
	h := newDeliveryByHand(t, 623, 2*time.Second)
	a := h.a
	inUse := a.link.Status().Tag
	// Handshakes reach the peer; frames are caught as before.
	h.hold = func(to int, kind linkItemKind, data []byte) bool {
		if kind == linkItemFrame {
			h.caught[to] = append(h.caught[to], data)
			return false
		}
		return true
	}
	if err := h.callProbe(0, "Probe"); err != nil {
		t.Fatal(err)
	}
	var answer []byte
	for range 600 {
		h.advance(100 * time.Millisecond)
		for _, frame := range h.caught[0] {
			if record.ChannelTag(frame[:record.ChannelTagSize]) != inUse {
				answer = frame
			}
		}
		if answer != nil {
			break
		}
	}
	if answer == nil {
		t.Fatalf("no answer to a handshake of the first end's reached it in a minute: %+v", a.link.Status())
	}
	h.caught = [2][][]byte{}
	for n := range 2 {
		out, err := a.d.Receive(h.now, answer)
		if err != nil {
			t.Fatal(err)
		}
		h.act(0, out)
		if status := a.link.Status(); !status.Up || status.Tag != inUse {
			t.Fatalf("after copy %d of the answer the first end's Link is %+v: want the channel in use", n+1, status)
		}
		if n == 1 && !errors.Is(out.Link.Dropped, record.ErrReplay) {
			t.Fatalf("the second copy of the answer was dropped with %v, want a replay", out.Link.Dropped)
		}
		if !a.d.repeatAt.IsZero() {
			t.Fatalf("copy %d of the answer, on the channel the Link seeks, made an answer due at %v: want none", n+1, a.d.repeatAt)
		}
	}
}

// Every frame carries the acknowledgement, so a frame sealed while the
// answer to a refused frame is due is that answer: the Delivery sends
// nothing more for the refused frame, and does not count an answer. Here a
// refused frame arrives, and the application passes a message to Send before
// AckDelay is over: the message goes out once, and its frame is not sent
// again when the answer would have been due.
func TestDeliveryFrameSealedMeanwhileIsTheAnswerToARefusedFrame(t *testing.T) {
	h := newDeliveryByHand(t, 622, 2*time.Second)
	b := h.b
	h.unreportedAcknowledgement()
	h.refuse(1)
	if b.d.repeatAt.IsZero() {
		t.Fatal("a refused frame made no answer due")
	}
	own := b.own
	h.offer(1)
	if sent := b.own - own; sent != 1 {
		t.Fatalf("Send put %d frames on the path, want the message", sent)
	}
	if !b.d.repeatAt.IsZero() {
		t.Fatalf("the message was sealed and the answer to the refused frame is still due at %v", b.d.repeatAt)
	}
	// Past AckDelay and short of ResendInterval, after which the message
	// goes out again by itself.
	h.advance(b.d.opts.AckDelay + 50*time.Millisecond)
	if sent := b.own - own; sent != 1 || b.d.repeats != 0 {
		t.Fatalf("%v after the refused frame the Delivery has sent %d frames and counts %d answers to refused frames: want the message once and no answer",
			b.d.opts.AckDelay+50*time.Millisecond, sent, b.d.repeats)
	}
}
