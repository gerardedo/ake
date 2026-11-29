// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"testing"
	"time"
)

// The times passed to a Delivery must not go backwards. Where they are set
// back all the same, by ten minutes here, a wait that was running ends ten
// minutes later than it would have, and a wait that begins afterwards ends
// when it should: a Delivery keeps the time at which each wait ends, and
// compares it with the time of the call.
//
// A message is sealed, and its frame reaches nobody. With the times set
// back, the Tick at which the frame was due before sends nothing. A second
// message is passed at the times set back: its frame goes out, and again one
// ResendInterval later, by those times. The first frame goes out again when
// the times have come to where its wait ended, ten minutes and one interval
// after it went out by the times of the calls.
func TestDeliveryTimesSetBackLengthenTheWaitsThatWereRunning(t *testing.T) {
	const back = 10 * time.Minute
	h := newDeliveryByHand(t, 621, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	h.offer(0)
	first := a.d.queue[0]
	due := first.at
	if !due.Equal(h.now.Add(interval)) || first.tries != 1 {
		t.Fatalf("the first frame went out %d times and is due %v later, want once and one interval", first.tries, due.Sub(h.now))
	}
	// tick calls Tick with the given time and returns how many frames the
	// Delivery sent.
	tick := func(at time.Time) int {
		t.Helper()
		out, err := a.d.Tick(at)
		if err != nil {
			t.Fatalf("Tick with the times set back = %v", err)
		}
		own := a.own
		h.act(0, out)
		return a.own - own
	}
	early := h.now.Add(-back)
	if sent := tick(early.Add(interval)); sent != 0 || first.tries != 1 {
		t.Fatalf("one interval after the frame went out, by times set back %v, the Delivery sent %d frames and the frame counts %d sendings: want none, its wait ends at the time it was given", back, sent, first.tries)
	}
	out, err := a.d.Send(early.Add(interval), []byte("passed after the times were set back"))
	if err != nil {
		t.Fatalf("Send with the times set back = %v", err)
	}
	h.act(0, out)
	second := a.d.queue[1]
	if second.tries != 1 || !second.at.Equal(early.Add(2*interval)) {
		t.Fatalf("a message passed with the times set back went out %d times and is due %v after it: want once, and one interval", second.tries, second.at.Sub(early.Add(interval)))
	}
	if sent := tick(early.Add(2 * interval)); sent != 1 || second.tries != 2 || first.tries != 1 {
		t.Fatalf("one interval later by those times the Delivery sent %d frames, the second message counts %d sendings and the first %d: want the second once more and the first left waiting", sent, second.tries, first.tries)
	}
	if sent := tick(due.Add(-time.Nanosecond)); first.tries != 1 {
		t.Fatalf("a nanosecond before the time its wait ended at, the first frame counts %d sendings (%d frames sent), want it waiting", first.tries, sent)
	}
	if tick(due); first.tries != 2 {
		t.Fatalf("at the time its wait ended at, %v and one interval after it went out by the times of the calls, the first frame counts %d sendings: want it sent again", back, first.tries)
	}
}

// A frame the peer reports a position past is sent again with the times set
// back, and is not held to the interval after a sending that those times
// have not reached. Two messages are sealed and the peer is passed the
// second alone. Its acknowledgement reports a position past the first
// frame, and reaches the first end in a call whose time is ten minutes
// before the frames went out: the first frame goes out in that call.
func TestDeliveryTimesSetBackDoNotHoldAFrameThePeerReportsAPositionPast(t *testing.T) {
	const back = 10 * time.Minute
	h := newDeliveryByHand(t, 623, 2*time.Second)
	a, b := h.a, h.b
	h.opens(0)
	// First waits of a second, so that only the position ends a wait.
	a.d.slow = 2
	h.offer(0)
	h.offer(0)
	frames := h.caught[1]
	if len(frames) != 2 || len(a.d.queue) != 2 {
		t.Fatalf("%d frames on their way and %d messages held, want two of each", len(frames), len(a.d.queue))
	}
	first := a.d.queue[0]
	h.caught = [2][][]byte{}
	out, err := b.d.Receive(h.now, frames[1])
	if err != nil {
		t.Fatal(err)
	}
	h.act(1, out)
	if out, err = b.d.Tick(h.now.Add(b.d.opts.AckDelay)); err != nil {
		t.Fatal(err)
	}
	h.act(1, out)
	if len(h.caught[0]) != 1 {
		t.Fatalf("the peer sent %d frames for a message ahead of the one it expects, want its acknowledgement", len(h.caught[0]))
	}
	sends := first.sends
	if out, err = a.d.Receive(h.now.Add(-back), h.caught[0][0]); err != nil {
		t.Fatalf("Receive with the times set back = %v", err)
	}
	h.act(0, out)
	if a.d.peerNext <= first.seq+1 || first.sends != sends+1 {
		t.Fatalf("a position of %d, past the first frame numbered %d, in a call %v before the frame went out: the frame went out %d times against %d before, want once more, in that call", a.d.peerNext, first.seq, back, first.sends, sends)
	}
}

// With nothing waiting when the times are set back, nothing is late: every
// wait begins afterwards. One end's times are set back by ten minutes while
// it holds no message, has no acknowledgement due and its peer holds none.
// It is passed ten messages a second for half a minute, and its peer is
// handed every one of them within that time and a second.
func TestDeliveryTimesSetBackWithNothingWaitingDelayNothing(t *testing.T) {
	const back = 10 * time.Minute
	h := newDeliveryByHand(t, 622, 2*time.Second)
	a, b := h.a, h.b
	if a.d.Status().Queued != 0 || b.d.Status().Queued != 0 || !a.d.ackAt.IsZero() {
		t.Fatalf("the ends hold %d and %d messages and the first has an acknowledgement due %v: want nothing waiting", a.d.Status().Queued, b.d.Status().Queued, !a.d.ackAt.IsZero())
	}
	// local is the time end i passes to its calls.
	local := func(i int) time.Time {
		if i == 0 {
			return h.now.Add(-back)
		}
		return h.now
	}
	got, passed := b.got, 0
	for step := range 3100 {
		if step%10 == 0 && passed < 300 {
			out, err := a.d.Send(local(0), binary.BigEndian.AppendUint64(nil, a.sent))
			if err != nil {
				t.Fatalf("Send of message %d with the times set back = %v", passed, err)
			}
			a.sent++
			passed++
			h.act(0, out)
		}
		h.now = h.now.Add(10 * time.Millisecond)
		// The path carries every frame, ten milliseconds after it was sent.
		for i := range h.ends {
			frames := h.caught[i]
			h.caught[i] = nil
			for _, frame := range frames {
				out, err := h.ends[i].d.Receive(local(i), frame)
				if err != nil {
					t.Fatalf("Receive at end %d = %v", i, err)
				}
				h.act(i, out)
			}
		}
		for i, e := range h.ends {
			if wake := e.d.Wake(); !wake.IsZero() && !wake.After(local(i)) {
				out, err := e.d.Tick(local(i))
				if err != nil {
					t.Fatalf("Tick at end %d = %v", i, err)
				}
				h.act(i, out)
			}
		}
	}
	if handed := b.got - got; handed != 300 || a.d.Status().Queued != 0 {
		t.Fatalf("with its times set back by %v while nothing waited, the first end was passed %d messages in half a minute; its peer was handed %d of them and %d are unacknowledged a second later: want all handed over and acknowledged", back, passed, handed, a.d.Status().Queued)
	}
}
