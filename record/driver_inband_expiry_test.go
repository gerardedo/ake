// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// expireAtTheReservation has the next in-band step of the Driver d that may
// reserve an offer or an answer run d.Tick(at) just before the step takes
// the Channel's locks, after the place where a caller's context is read, as
// a Tick on another goroutine can. It returns the output of that Tick once
// the step has run it.
func expireAtTheReservation(t *testing.T, d *Driver, at time.Time) <-chan DriverOutput {
	t.Helper()
	ticked := make(chan DriverOutput, 1)
	var once sync.Once
	inbandBeforeReservation = func() {
		once.Do(func() {
			out, err := d.Tick(at)
			if err != nil {
				t.Errorf("the Tick at the step's deadline: %v", err)
			}
			ticked <- out
		})
	}
	t.Cleanup(func() { inbandBeforeReservation = nil })
	return ticked
}

// stepAfterExpiry returns what the step whose result comes on done
// returned. Where the step calls signer, which ignores its context and waits
// until it is released, held reports what the Channel holds while the
// signer waits, which must be nothing; the signer then returns a valid
// signature.
func stepAfterExpiry[T any](t *testing.T, signer *stubbornSigner, release func(), done <-chan T, held func() string) T {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-signer.entered:
		if what := held(); what != "" {
			t.Errorf("while the step's signer waits: %s", what)
		}
		release()
		return receiveWithin(t, done, "the step after its signer")
	case <-time.After(10 * time.Second):
		t.Fatal("the step neither returned nor called its signer within 10 s")
		var zero T
		return zero
	}
}

// inbandHeld reports what c holds of an in-band exchange: an offer, an
// answer being made, an in-band candidate or handshake candidates, read
// under its lock; the empty string where it holds none of them.
func inbandHeld(t *testing.T, c *Channel) string {
	t.Helper()
	return callWithin(t, "the Channel's state", func() string {
		c.rekeyMu.Lock()
		defer c.rekeyMu.Unlock()
		switch {
		case c.offer != nil:
			return "an offer"
		case c.answering != nil:
			return "an answer being made"
		case c.inband != nil:
			return "an in-band candidate"
		case len(c.candidates) != 0:
			return "handshake candidates"
		}
		return ""
	})
}

// inbandStepOf returns the in-band step d has running without its lock,
// read under the lock.
func inbandStepOf(t *testing.T, d *Driver) *inbandOp {
	t.Helper()
	return callWithin(t, "the Driver's step", func() *inbandOp {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.op
	})
}

// A Tick that ends the step of a Driver used by itself as the step is about
// to reserve, after the place where a caller's context is read and before
// the Channel's locks, leaves nothing behind, with a signer that ignores its
// context and then signs as well. On the initiator the Tick aborts the
// attempt at its deadline; on the responder it expires the answer's step
// and runs the candidate timer out at that deadline. The step reads the
// Driver's own context under the Channel's locks, so it finds the context
// ended there and reserves nothing, and the next exchange goes ahead.
func TestDriverInbandExpiryAsTheStepReserves(t *testing.T) {
	type result struct {
		out DriverOutput
		err error
	}
	t.Run("offer", func(t *testing.T) {
		signer := &stubbornSigner{id: testIdentity(t, initiatorIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
		release := sync.OnceFunc(func() { close(signer.release) })
		chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
		a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
		// Registered last, so that it runs before the Zero cleanups.
		t.Cleanup(release)
		due := startedSchedule(t, a, b)
		aborted := due.Add(testTimeout)
		ticked := expireAtTheReservation(t, a, aborted)
		done := make(chan result, 1)
		go func() {
			out, err := a.Tick(due)
			done <- result{out, err}
		}()
		if out := receiveWithin(t, ticked, "the Tick at the step's deadline"); out.Event != DriverInbandRekeyAborted {
			t.Fatalf("the Tick at the step's deadline reported %v, want the abort", out.Event)
		}
		r := stepAfterExpiry(t, signer, release, done, func() string { return inbandHeld(t, a.ch) })
		if r.err != nil || len(r.out.Send) != 0 || r.out.Event != DriverNoEvent {
			t.Fatalf("the expired step's Tick = %d frames, event %v, %v; want nothing", len(r.out.Send), r.out.Event, r.err)
		}
		if held, step := inbandHeld(t, a.ch), inbandStepOf(t, a); held != "" || step != nil || signer.calls.Load() != 0 {
			t.Fatalf("after the expired step: the Channel holds %q, step outstanding %v, %d signer calls; want nothing and no call", held, step != nil, signer.calls.Load())
		}
		release()
		out, err := tickWithin(t, a, aborted.Add(testRekeyInterval))
		if err != nil {
			t.Fatal(err)
		}
		requireInbandFrame(t, "the next attempt", one(t, "the next attempt", out), frameInbandOffer)
	})
	t.Run("answer", func(t *testing.T) {
		signer := &stubbornSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
		release := sync.OnceFunc(func() { close(signer.release) })
		chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
		a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
		// Registered last, so that it runs before the Zero cleanups.
		t.Cleanup(release)
		offer, now := dueOffer(t, a, b)
		expired := now.Add(testTimeout)
		ticked := expireAtTheReservation(t, b, expired)
		done := make(chan result, 1)
		go func() {
			out, err := b.Receive(now, offer)
			done <- result{out, err}
		}()
		if out := receiveWithin(t, ticked, "the Tick at the step's deadline"); out.Event != DriverNoEvent || len(out.Send) != 0 {
			t.Fatalf("the Tick at the step's deadline = %d frames, event %v; want nothing", len(out.Send), out.Event)
		}
		r := stepAfterExpiry(t, signer, release, done, func() string { return inbandHeld(t, b.ch) })
		if r.err != nil || len(r.out.Send) != 0 || !errors.Is(r.out.Dropped, context.Canceled) {
			t.Fatalf("the expired step's Receive = %d frames, dropped for %v, %v; want it dropped for its context", len(r.out.Send), r.out.Dropped, r.err)
		}
		if held, step := inbandHeld(t, b.ch), inbandStepOf(t, b); held != "" || step != nil || signer.calls.Load() != 0 {
			t.Fatalf("after the expired step: the Channel holds %q, step outstanding %v, %d signer calls; want nothing and no call", held, step != nil, signer.calls.Load())
		}
		release()
		resent := expired.Add(testResend)
		requireInbandFrame(t, "the resent offer", one(t, "the resent offer", receive(t, "the resent offer", b, resent, offer)), frameInbandAnswer)
	})
}
