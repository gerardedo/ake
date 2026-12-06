// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// This file holds the tests of the two phases of a Driver's in-band step, as
// a Link runs them: the first inside tickStep or receiveStep, the signer's
// call on the job alone, and finishStep, which installs what was signed only
// where the step's reservation still stands.

// offerJob returns the initiator's output that waits for the signature of
// the offer due at the time it also returns, and the offer's job.
func offerJob(t *testing.T, a, b *Driver) (DriverOutput, *inbandJob) {
	t.Helper()
	due := startedSchedule(t, a, b)
	requireData(t, b, a, driverEpochStart, "to the initiator")
	out, err := a.tickStep(due)
	if err != nil || out.job == nil || out.job.offer == nil || len(out.Send) != 0 || out.Event != DriverNoEvent {
		t.Fatalf("the due tickStep = %d frames, event %v, a job %v, %v; want the offer's job alone", len(out.Send), out.Event, out.job != nil, err)
	}
	return out, out.job
}

// offerHeld reports whether d's Channel holds an offer or its reservation,
// and whether that reservation holds keys.
func offerHeld(d *Driver) (held, keys bool) {
	d.ch.rekeyMu.Lock()
	defer d.ch.rekeyMu.Unlock()
	if d.ch.offer == nil {
		return false, false
	}
	return true, d.ch.offer.scalar != nil || d.ch.offer.kem != nil
}

// stepOutstanding reports whether d has an in-band step outstanding.
func stepOutstanding(d *Driver) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.op != nil
}

// The first phase of an offer's step reserves the attempt and draws its keys
// and sends nothing; the signer's call changes nothing of the Driver or the
// Channel; and the second phase installs the offer and gives the frame, the
// one the public Tick would have given.
func TestDriverOfferStepInTwoPhases(t *testing.T) {
	a, b := inbandDrivers(t)
	_, job := offerJob(t, a, b)
	if held, keys := offerHeld(a); !held || !keys {
		t.Fatalf("after the first phase the Channel holds a reservation %v with keys %v", held, keys)
	}
	if !a.Rekeying() || !stepOutstanding(a) {
		t.Fatal("after the first phase the attempt is not in progress")
	}
	// A second step does not start while this one is outstanding.
	again, err := a.tickStep(job.now)
	if err != nil || again.job != nil || len(again.Send) != 0 {
		t.Fatalf("a tickStep beside the outstanding step = %d frames, a job %v, %v", len(again.Send), again.job != nil, err)
	}
	job.sign()
	if job.err != nil || len(job.signature) != ake.SignatureSize {
		t.Fatalf("the signer returned %d bytes, %v", len(job.signature), job.err)
	}
	a.ch.rekeyMu.Lock()
	signed := a.ch.offer.signed
	a.ch.rekeyMu.Unlock()
	if signed {
		t.Fatal("the signer's call installed the offer")
	}
	out, err := a.finishStep(job)
	if err != nil || job.discarded != nil || out.Event != DriverNoEvent {
		t.Fatalf("finishStep = event %v, discarded %v, %v", out.Event, job.discarded, err)
	}
	offer := one(t, "finishStep", out)
	requireInbandFrame(t, "finishStep", offer, frameInbandOffer)
	if stepOutstanding(a) {
		t.Fatal("the finished step is still outstanding")
	}
	// The responder answers it: the offer is the genuine one.
	answered, err := b.Receive(job.now, offer)
	if err != nil || answered.Dropped != nil {
		t.Fatal(err, answered.Dropped)
	}
	requireInbandFrame(t, "the answer", one(t, "the answer", answered), frameInbandAnswer)
}

// A step whose reservation ended while its signer ran installs nothing and
// gives no frame, whatever the signer returned: the attempt withdrawn by a
// rekey from a handshake, aborted at its timeout by a Tick, which reported
// it, ended by the retirement of the Driver, or by Zero. The keys the
// reservation held are released by whatever ended it, before the step is
// finished, and the finished step says why it installed nothing.
func TestDriverOfferStepDiscardedWhenItsAttemptEnded(t *testing.T) {
	for name, c := range map[string]struct {
		between func(t *testing.T, a *Driver, job *inbandJob) DriverOutput
		why     error
		closed  bool
	}{
		"withdrawn by StartRekey": {
			between: func(t *testing.T, a *Driver, job *inbandJob) DriverOutput {
				fresh, peer := testSessions(t)
				peer.Zero()
				out, err := a.StartRekey(job.now, fresh)
				if err != nil {
					t.Fatal(err)
				}
				return out
			},
			why: errInbandWithdrawn,
		},
		"aborted by a Tick at its timeout": {
			between: func(t *testing.T, a *Driver, job *inbandJob) DriverOutput {
				out, err := a.tickStep(job.now.Add(testTimeout))
				if err != nil || out.Event != DriverInbandRekeyAborted || out.job != nil {
					t.Fatalf("the Tick at the timeout = event %v, a job %v, %v", out.Event, out.job != nil, err)
				}
				return out
			},
			why: errInbandWithdrawn,
		},
		"retired": {
			between: func(t *testing.T, a *Driver, job *inbandJob) DriverOutput {
				a.link = true
				a.retire()
				return DriverOutput{}
			},
			why: errInbandWithdrawn,
		},
		"zeroed": {
			between: func(t *testing.T, a *Driver, job *inbandJob) DriverOutput {
				a.Zero()
				return DriverOutput{}
			},
			why:    ErrClosed,
			closed: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := inbandDrivers(t)
			_, job := offerJob(t, a, b)
			job.sign()
			if job.err != nil {
				t.Fatal(job.err)
			}
			c.between(t, a, job)
			if held, keys := offerHeld(a); held || keys {
				t.Fatalf("before the step is finished the Channel holds a reservation %v with keys %v", held, keys)
			}
			if job.offer.held.scalar != nil || job.offer.held.kem != nil {
				t.Fatal("the reservation of the ended attempt still holds its keys")
			}
			out, err := a.finishStep(job)
			if c.closed != (err != nil) || (err != nil && !errors.Is(err, ErrClosed)) {
				t.Fatalf("finishStep: %v", err)
			}
			if len(out.Send) != 0 || out.Event != DriverNoEvent || out.inband != driverInbandNone || out.Dropped != nil {
				t.Fatalf("finishStep of an ended attempt = %d frames, event %v, signal %d, dropped %v; want nothing",
					len(out.Send), out.Event, out.inband, out.Dropped)
			}
			if !errors.Is(job.discarded, c.why) {
				t.Fatalf("the finished step says %v, want %v", job.discarded, c.why)
			}
			if held, _ := offerHeld(a); held || stepOutstanding(a) {
				t.Fatalf("after the step: an offer held %v, a step outstanding %v", held, stepOutstanding(a))
			}
		})
	}
}

// A step abandoned without its signer leaves no reservation and no step, and
// its attempt ends at its timeout as one whose signer never returned.
func TestDriverOfferStepAbandoned(t *testing.T) {
	a, b := inbandDrivers(t)
	_, job := offerJob(t, a, b)
	a.abandonStep(job)
	if held, _ := offerHeld(a); held || stepOutstanding(a) {
		t.Fatalf("after abandonStep: an offer held %v, a step outstanding %v", held, stepOutstanding(a))
	}
	if !a.Rekeying() {
		t.Fatal("the abandoned step's attempt ended before its timeout")
	}
	out, err := a.Tick(job.now.Add(testTimeout))
	if err != nil || out.Event != DriverInbandRekeyAborted || len(out.Send) != 0 {
		t.Fatalf("the Tick at the timeout = event %v, %d frames, %v", out.Event, len(out.Send), err)
	}
}

// The first phase of an answer's step verifies the offer, makes the exchange
// and reserves the answer, and sends nothing; the second installs the
// candidate and gives the answer. Where the candidates were discarded while
// the signer ran, as the retirement of the Driver does, the second phase
// keeps no candidate and gives no frame.
func TestDriverAnswerStepInTwoPhases(t *testing.T) {
	for _, discarded := range []bool{false, true} {
		name := "installed"
		if discarded {
			name = "discarded by a retirement"
		}
		t.Run(name, func(t *testing.T) {
			a, b := inbandDrivers(t)
			offer, now := dueOffer(t, a, b)
			out, err := b.receiveStep(now, offer)
			job := out.job
			if err != nil || job == nil || job.answer == nil || len(out.Send) != 0 || out.Dropped != nil {
				t.Fatalf("receiveStep of the offer = %d frames, dropped %v, a job %v, %v; want the answer's job alone", len(out.Send), out.Dropped, job != nil, err)
			}
			b.ch.rekeyMu.Lock()
			answering, kept := b.ch.answering, b.ch.inband
			b.ch.rekeyMu.Unlock()
			if answering == nil || kept != nil {
				t.Fatalf("after the first phase: an answer being made %v, a candidate kept %v", answering != nil, kept != nil)
			}
			// The same offer again is busy, and starts no second step.
			again, err := b.receiveStep(now, offer)
			if err != nil || again.job != nil || !errors.Is(again.Dropped, errInbandBusy) {
				t.Fatalf("the offer again beside the outstanding step: dropped %v, a job %v, %v", again.Dropped, again.job != nil, err)
			}
			job.sign()
			if job.err != nil {
				t.Fatal(job.err)
			}
			if discarded {
				b.link = true
				b.retire()
			}
			more, err := b.finishStep(job)
			if err != nil {
				t.Fatal(err)
			}
			b.ch.rekeyMu.Lock()
			answering, kept = b.ch.answering, b.ch.inband
			b.ch.rekeyMu.Unlock()
			if stepOutstanding(b) || answering != nil {
				t.Fatalf("after the step: a step outstanding %v, an answer being made %v", stepOutstanding(b), answering != nil)
			}
			if discarded {
				if len(more.Send) != 0 || kept != nil || !errors.Is(more.Dropped, ErrRekeyState) || !errors.Is(job.discarded, ErrRekeyState) {
					t.Fatalf("the step of a retired Driver: %d frames, a candidate kept %v, dropped %v, says %v",
						len(more.Send), kept != nil, more.Dropped, job.discarded)
				}
				return
			}
			if more.Dropped != nil || kept == nil || job.discarded != nil {
				t.Fatalf("finishStep: dropped %v, a candidate kept %v, says %v", more.Dropped, kept != nil, job.discarded)
			}
			answer := one(t, "finishStep", more)
			requireInbandFrame(t, "finishStep", answer, frameInbandAnswer)
			confirmed, err := a.Receive(now, answer)
			if err != nil || confirmed.Dropped != nil || len(confirmed.Send) != 1 {
				t.Fatalf("the initiator on the answer: %d frames, dropped %v, %v", len(confirmed.Send), confirmed.Dropped, err)
			}
		})
	}
}

// A Driver calls no method of an error its signer returned while it holds
// its lock: the error is read once, when the signer returns, and an error
// whose Error, Is and Unwrap call the Driver holds nothing up. The offer's
// attempt is aborted, and the offer whose answer's signer failed is dropped
// with the signer's error.
func TestDriverCallsNoMethodOfTheSignersErrorUnderItsLock(t *testing.T) {
	gate := newSignerGate()
	chA, chB := signedChannelsWith(t,
		gatedSigner{Identity: testIdentity(t, initiatorIdentityByte), gate: gate},
		gatedSigner{Identity: testIdentity(t, responderIdentityByte), gate: gate})
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	probe := func(d *Driver) (*callingError, *int, *int) {
		calls, held := new(int), new(int)
		return &callingError{called: func() {
			*calls++
			if !d.mu.TryLock() {
				*held++
				return
			}
			d.mu.Unlock()
			d.Wake()
			d.Rekeying()
		}}, calls, held
	}
	// The answer's signer first: the offer is a genuine one.
	offer, now := dueOffer(t, a, b)
	failure, calls, held := probe(b)
	gate.failure.Store(failure)
	out, err := b.Receive(now, offer)
	if err != nil || len(out.Send) != 0 || !errors.Is(out.Dropped, errInbandSigner) {
		t.Fatalf("the offer whose answer's signer failed: %d frames, dropped %v, %v", len(out.Send), out.Dropped, err)
	}
	if *calls == 0 || *held != 0 {
		t.Fatalf("the answer's signer's error had %d calls of its methods, %d of them with the Driver's lock held", *calls, *held)
	}
	// The offer's signer: the attempt in progress ends at its timeout, and
	// the next one, due an interval later, has its signer fail.
	aborted, err := a.Tick(now.Add(testTimeout))
	if err != nil || aborted.Event != DriverInbandRekeyAborted {
		t.Fatalf("the Tick at the timeout = event %v, %v", aborted.Event, err)
	}
	requireData(t, b, a, now.Add(testTimeout), "to the initiator")
	failure, calls, held = probe(a)
	gate.failure.Store(failure)
	next := now.Add(testTimeout).Add(a.interval)
	out, err = a.Tick(next)
	if err != nil || out.Event != DriverInbandRekeyAborted || len(out.Send) != 0 {
		t.Fatalf("the Tick whose offer's signer failed = event %v, %d frames, %v", out.Event, len(out.Send), err)
	}
	if *calls == 0 || *held != 0 {
		t.Fatalf("the offer's signer's error had %d calls of its methods, %d of them with the Driver's lock held", *calls, *held)
	}
}
