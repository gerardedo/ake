// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// This file holds the tests of a Driver on a simulated clock that runs
// before the zero time, or reaches it exactly: a timer is armed or not
// whatever time it holds, and Wake keeps the zero time for no timer.

// zeroClockCases are the times at which the timers of these tests run out:
// well before the zero time, and exactly at it.
var zeroClockCases = []struct {
	name     string
	deadline time.Time
}{
	{"before the zero time", time.Time{}.Add(-time.Hour)},
	{"at the zero time", time.Time{}},
}

// wakeFor is what Wake reports for a timer that runs out at deadline: that
// time, or, for the zero time, the earliest time after it.
func wakeFor(deadline time.Time) time.Time {
	if deadline.IsZero() {
		return driverDueAtOnce
	}
	return deadline
}

// offerDueAt starts the schedule of the initiator a one RekeyInterval before
// now, has one application record flow each way, and returns the offer the
// Tick at now sends.
func offerDueAt(t *testing.T, a, b *Driver, now time.Time) []byte {
	t.Helper()
	start := now.Add(-a.interval)
	out, err := a.Tick(start)
	requireNoOutput(t, "the first Tick", out, err)
	requireData(t, a, b, start, "to the responder")
	requireData(t, b, a, start, "to the initiator")
	out, err = a.Tick(now)
	if err != nil || out.Event != DriverNoEvent {
		t.Fatalf("the due Tick = event %v, %v", out.Event, err)
	}
	offer := one(t, "the due Tick", out)
	requireInbandFrame(t, "the due Tick", offer, frameInbandOffer)
	return offer
}

// The responder destroys the candidate of an answer that no confirmation
// names one RekeyTimeout after the answer on a clock before the zero time as
// on any other, and where that time is the zero time itself: Wake reports
// the timer, as the earliest time after the zero time in the second case,
// and the Tick at the deadline destroys the candidate.
func TestDriverInbandCandidateTimerAtAndBeforeTheZeroTime(t *testing.T) {
	for _, c := range zeroClockCases {
		t.Run(c.name, func(t *testing.T) {
			a, b := inbandDrivers(t)
			now := c.deadline.Add(-testTimeout)
			offer := offerDueAt(t, a, b, now)
			answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
			requireInbandFrame(t, "the answer", answer, frameInbandAnswer)
			if b.ch.inband == nil {
				t.Fatal("the responder holds no candidate of its answer")
			}
			if wake := b.Wake(); !wake.Equal(wakeFor(c.deadline)) {
				t.Fatalf("after the answer the responder wakes at %v, want %v", wake, wakeFor(c.deadline))
			}
			if _, err := b.Tick(c.deadline.Add(-time.Nanosecond)); err != nil || b.ch.inband == nil {
				t.Fatalf("a Tick before the deadline: %v, candidate kept %v", err, b.ch.inband != nil)
			}
			if _, err := b.Tick(c.deadline); err != nil {
				t.Fatal(err)
			}
			if b.ch.inband != nil {
				t.Fatal("the candidate no confirmation named outlived its rekey timeout")
			}
			if wake := b.Wake(); !wake.IsZero() {
				t.Fatalf("after the timer the responder wakes at %v, want no timer", wake)
			}
			// The initiator's resend then gets an answer made anew, and the
			// exchange completes.
			resent := c.deadline.Add(testResend)
			again := one(t, "the resent offer", receive(t, "the resent offer", b, resent, offer))
			if string(again) == string(answer) {
				t.Fatal("the resent offer got the answer of the destroyed candidate")
			}
			confirmation := one(t, "the answer", receive(t, "the answer", a, now.Add(testResend), again))
			reply := one(t, "the confirmation", receive(t, "the confirmation", b, resent, confirmation))
			first := one(t, "the reply", receive(t, "the reply", a, now.Add(testResend), reply))
			if followed := receive(t, "the first record", b, resent, first); followed.Event != DriverInbandRekeyCompleted {
				t.Fatalf("the responder followed with event %v", followed.Event)
			}
		})
	}
}

// A responder whose answer's step is stuck past its deadline does not keep
// next-epoch keys on a clock before the zero time either, nor where the
// step's deadline is the zero time: Wake reports the step's deadline, and
// the Tick that finds it passed destroys the step's reservation.
func TestDriverInbandStuckAnswerAtAndBeforeTheZeroTime(t *testing.T) {
	for _, c := range zeroClockCases {
		t.Run(c.name, func(t *testing.T) {
			signer := &stubbornSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(signer.release) })
			chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
			a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
			// Registered last, so that it runs before the Zero cleanups.
			t.Cleanup(release)
			now := c.deadline.Add(-testTimeout)
			offer := offerDueAt(t, a, b, now)
			result := make(chan DriverOutput, 1)
			go func() {
				out, _ := b.Receive(now, offer)
				result <- out
			}()
			receiveWithin(t, signer.entered, "the answer's signer")
			reserved := func() bool {
				return callWithin(t, "the Channel's state", func() bool {
					b.ch.rekeyMu.Lock()
					defer b.ch.rekeyMu.Unlock()
					return b.ch.answering != nil
				})
			}
			if !reserved() {
				t.Fatal("the stuck step holds no reservation")
			}
			if wake := callWithin(t, "Wake", b.Wake); !wake.Equal(wakeFor(c.deadline)) {
				t.Fatalf("while the answer is made the responder wakes at %v, want %v", wake, wakeFor(c.deadline))
			}
			if _, err := tickWithin(t, b, c.deadline.Add(-time.Nanosecond)); err != nil || !reserved() {
				t.Fatalf("a Tick before the step's deadline: %v, reservation kept %v", err, reserved())
			}
			if _, err := tickWithin(t, b, c.deadline); err != nil {
				t.Fatal(err)
			}
			if reserved() {
				t.Fatal("the stuck step's reservation outlived the step's deadline")
			}
			if wake := callWithin(t, "Wake", b.Wake); !wake.IsZero() {
				t.Fatalf("after the expiring Tick the responder wakes at %v, want no timer", wake)
			}
			release()
			if out := receiveWithin(t, result, "the stuck answer's Receive"); len(out.Send) != 0 || !errors.Is(out.Dropped, ErrRekeyState) {
				t.Fatalf("the stuck answer = %d frames, dropped for %v", len(out.Send), out.Dropped)
			}
		})
	}
}

// An answer that the Channel kept although its step had expired is withheld
// and destroyed at the step's deadline, also where that deadline is at or
// before the zero time and the responder had no timer set.
func TestDriverInbandWithheldAnswerAtAndBeforeTheZeroTime(t *testing.T) {
	for _, c := range zeroClockCases {
		t.Run(c.name, func(t *testing.T) {
			_, b := inbandDrivers(t)
			now := c.deadline.Add(-testTimeout)
			b.mu.Lock()
			out, err := b.answerEnded(now, &inbandOp{deadline: c.deadline, expired: true}, InbandAnswer{}, nil, false)
			b.mu.Unlock()
			if err != nil || !errors.Is(out.Dropped, errInbandWithheld) || len(out.Send) != 0 {
				t.Fatalf("the expired step's answer = %d frames, dropped for %v, %v; want it withheld", len(out.Send), out.Dropped, err)
			}
			if wake := b.Wake(); !wake.Equal(wakeFor(c.deadline)) {
				t.Fatalf("with a withheld answer the responder wakes at %v, want %v", wake, wakeFor(c.deadline))
			}
			if _, err := b.Tick(c.deadline); err != nil {
				t.Fatal(err)
			}
			if b.answerWithheld || !b.Wake().IsZero() {
				t.Fatalf("after the timer: withheld %v, wake %v", b.answerWithheld, b.Wake())
			}
		})
	}
}
