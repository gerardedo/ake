// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"edo.dev/ake/internal/linkseam"
)

// testRekeyInterval is the RekeyInterval of the in-band Driver tests: two
// rekey timeouts, so that an attempt ends before the next one is due.
const testRekeyInterval = time.Minute

// inbandDriverOptions are the Driver tests' options with testRekeyInterval.
func inbandDriverOptions() DriverOptions {
	return DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout, AAD: []byte("channel-7"), RekeyInterval: testRekeyInterval}
}

// newInbandDriver returns a Driver that owns c, with opts, zeroed when the
// test ends, within a bound after a failure (zeroAtCleanup).
func newInbandDriver(t *testing.T, c *Channel, opts DriverOptions) *Driver {
	t.Helper()
	d, err := NewDriver(c, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { zeroAtCleanup(t, d.Zero) })
	return d
}

// inbandDrivers returns the initiator's and the responder's Driver of a
// Channel pair whose ends have their identities as in-band signers.
func inbandDrivers(t *testing.T) (*Driver, *Driver) {
	t.Helper()
	chA, chB := signedChannels(t)
	return newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
}

// requireNoOutput fails the test unless out asks for nothing: no frame, no
// event, no delivery and no drop.
func requireNoOutput(t *testing.T, what string, out DriverOutput, err error) {
	t.Helper()
	if err != nil || len(out.Send) != 0 || out.Event != DriverNoEvent || out.Delivered || out.Dropped != nil || out.inband != driverInbandNone {
		t.Fatalf("%s = %d frames, event %v, delivered %v, dropped %v, signal %d, %v; want nothing", what, len(out.Send), out.Event, out.Delivered, out.Dropped, out.inband, err)
	}
}

// requireInbandFrame fails the test unless frame is a Driver's in-band frame
// of kind.
func requireInbandFrame(t *testing.T, what string, frame []byte, kind byte) {
	t.Helper()
	if len(frame) != inbandDriverFrameSize || frame[0] != kind {
		t.Fatalf("%s: a frame of %d bytes and kind %#x, want %d bytes of kind %#x", what, len(frame), frame[0], inbandDriverFrameSize, kind)
	}
}

// dueOffer starts the schedule of the initiator a at driverEpochStart, has
// one application record flow each way, and returns the offer the Tick at
// the due time sends, with that time.
func dueOffer(t *testing.T, a, b *Driver) ([]byte, time.Time) {
	t.Helper()
	now := driverEpochStart
	out, err := a.Tick(now)
	requireNoOutput(t, "the first Tick", out, err)
	requireData(t, a, b, now, "to the responder")
	requireData(t, b, a, now, "to the initiator")
	now = now.Add(a.interval)
	out, err = a.Tick(now)
	if err != nil || out.Event != DriverNoEvent {
		t.Fatalf("the due Tick = event %v, %v", out.Event, err)
	}
	offer := one(t, "the due Tick", out)
	requireInbandFrame(t, "the due Tick", offer, frameInbandOffer)
	if !a.Rekeying() {
		t.Fatal("the initiator does not report the in-band attempt")
	}
	return offer, now
}

// inbandBody returns the Channel frame a Driver's in-band frame carries.
func inbandBody(frame []byte) [InbandOfferSize]byte {
	return [InbandOfferSize]byte(frame[1:])
}

// asDriverFrame frames the Channel frame body under kind.
func asDriverFrame(kind byte, body *[InbandOfferSize]byte) []byte {
	return append([]byte{kind}, body[:]...)
}

// An in-band rekey that the schedule starts completes at both ends with
// nothing for the application to do but pass the frames on: offer, answer,
// confirmation, reply and the first record of the new epoch each way. The
// frames are the Channel's signed ones under the two new kinds. Data flows
// across the switch, each end reports the in-band completion and tells a
// Link the same, and the next rekey is due one interval later.
func TestDriverInbandRekeyCompletes(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	if offer, err := UnmarshalInbandOffer(offer[1:]); err != nil || offer.frame[7] != 1 {
		t.Fatalf("the offer does not carry attempt 1: %v", err)
	}
	answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
	requireInbandFrame(t, "the answer", answer, frameInbandAnswer)
	confirmed := receive(t, "the answer", a, now, answer)
	confirmation := one(t, "the answer", confirmed)
	if len(confirmation) != controlFrameSize || confirmation[0] != frameControl || confirmed.Event != DriverNoEvent {
		t.Fatalf("the answer led to a frame of %d bytes and kind %#x and event %v, want the confirmation", len(confirmation), confirmation[0], confirmed.Event)
	}
	requireData(t, a, b, now, "during, to the responder")
	requireData(t, b, a, now, "during, to the initiator")
	reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
	first := one(t, "the reply", receive(t, "the reply", a, now, reply))
	followed := receive(t, "the initiator's first record", b, now, first)
	if followed.Event != DriverInbandRekeyCompleted || followed.inband != driverInbandCompleted || b.Rekeying() {
		t.Fatalf("the responder followed with event %v and signal %d, rekeying %v", followed.Event, followed.inband, b.Rekeying())
	}
	done := receive(t, "the responder's first record", a, now, one(t, "the responder's first record", followed))
	if done.Event != DriverInbandRekeyCompleted || done.inband != driverInbandCompleted || a.Rekeying() || len(done.Send) != 0 {
		t.Fatalf("the initiator ended with event %v and signal %d, rekeying %v, %d frames", done.Event, done.inband, a.Rekeying(), len(done.Send))
	}
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
	requireData(t, a, b, now, "after, to the responder")
	requireData(t, b, a, now, "after, to the initiator")
	if wake := a.Wake(); !wake.Equal(now.Add(testRekeyInterval)) {
		t.Fatalf("after the rekey the initiator wakes at %v, want one interval on, %v", wake, now.Add(testRekeyInterval))
	}
	// The responder keeps its first record of the epoch for one rekey
	// timeout, and has no other timer.
	if wake := b.Wake(); !wake.Equal(now.Add(testTimeout)) {
		t.Fatalf("the responder asks to be woken at %v, want %v", wake, now.Add(testTimeout))
	}
}

// The initiator sends its offer again, the same bytes, every resend interval
// until an answer verifies, and withdraws the attempt one rekey timeout after
// it started it: DriverInbandRekeyAborted, the Channel's offer released, and
// no new attempt for a whole RekeyInterval.
func TestDriverInbandOfferIsResentUnchangedAndAbortedAtTheTimeout(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, start := dueOffer(t, a, b)
	if wake := a.Wake(); !wake.Equal(start.Add(testResend)) {
		t.Fatalf("the initiator wakes at %v, want %v", wake, start.Add(testResend))
	}
	out, err := a.Tick(start.Add(testResend - time.Nanosecond))
	requireNoOutput(t, "a Tick before the resend interval", out, err)
	for i := 1; i <= 3; i++ {
		now := start.Add(time.Duration(i) * testResend)
		out, err := a.Tick(now)
		if err != nil || !bytes.Equal(one(t, "a resend", out), offer) {
			t.Fatalf("resend %d: %v, or other bytes than the offer", i, err)
		}
	}
	end := start.Add(testTimeout)
	out, err = a.Tick(end)
	if err != nil || out.Event != DriverInbandRekeyAborted || out.inband != driverInbandAborted || len(out.Send) != 0 || a.Rekeying() {
		t.Fatalf("the Tick at the timeout = event %v, signal %d, %d frames, rekeying %v, %v", out.Event, out.inband, len(out.Send), a.Rekeying(), err)
	}
	if a.ch.offer != nil {
		t.Fatal("the Channel still holds the offer")
	}
	next := end.Add(testRekeyInterval)
	if wake := a.Wake(); !wake.Equal(next) {
		t.Fatalf("after the abort the initiator wakes at %v, want a whole interval on, %v", wake, next)
	}
	out, err = a.Tick(next.Add(-time.Nanosecond))
	requireNoOutput(t, "a Tick before the interval after the abort", out, err)
	out, err = a.Tick(next)
	if err != nil {
		t.Fatal(err)
	}
	again := one(t, "the next due Tick", out)
	requireInbandFrame(t, "the next attempt", again, frameInbandOffer)
	if again[8] != 2 {
		t.Fatalf("the next attempt carries attempt %d, want 2", again[8])
	}
}

// The responder answers a repeated offer with the bytes of its first answer,
// without a second verification or encapsulation, and at most once a resend
// interval, as it answers a repeated confirmation.
func TestDriverInbandResponderAnswersARepeatFromItsCache(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	seams := watchInbandSeams(t)
	answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
	soon := receive(t, "the offer again at once", b, now.Add(testResend-time.Nanosecond), offer)
	if len(soon.Send) != 0 {
		t.Fatal("a repeat within the resend interval is answered")
	}
	later := receive(t, "the offer a resend interval later", b, now.Add(testResend), offer)
	if !bytes.Equal(one(t, "the repeat", later), answer) {
		t.Fatal("the repeat is answered with other bytes")
	}
	if seams.verifyOffer.Load() != 1 || seams.encapsulate != 1 {
		t.Fatalf("%d verifications and %d encapsulations for one offer and its repeats, want 1 and 1", seams.verifyOffer.Load(), seams.encapsulate)
	}
}

// forgedOffer returns a copy of the offer frame of a Driver, signed by the
// holder's identity and tagged under the admission key of c, the responder's
// Channel: a frame that passes the tag and fails the signature.
func forgedOffer(t *testing.T, c *Channel, frame []byte) []byte {
	t.Helper()
	body := inbandBody(frame)
	resignOffer(t, testIdentity(t, holderIdentityByte), c, &body)
	return asDriverFrame(frameInbandOffer, &body)
}

// Each end verifies at most 4 signatures a resend interval that turn out not
// to be its peer's. Further in-band frames that pass the tag are dropped
// without a verification, a genuine one too, until the interval has passed.
// The responder's frames held back are offers, the initiator's answers.
func TestDriverInbandLimitsFailedVerifications(t *testing.T) {
	t.Run("responder", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		forged := forgedOffer(t, b.ch, offer)
		seams := watchInbandSeams(t)
		for i := range maxInbandFailures {
			out := dropped(t, "a forged offer", b, now, forged, ErrAuthentication)
			if !errors.Is(out.Dropped, ErrInbandSignature) || seams.verifications() != i+1 {
				t.Fatalf("forged offer %d: dropped for %v after %d verifications", i+1, out.Dropped, seams.verifications())
			}
		}
		for _, frame := range [][]byte{forged, offer} {
			out := dropped(t, "an offer over the limit", b, now.Add(testResend-time.Nanosecond), frame, ErrRekeyState)
			if !errors.Is(out.Dropped, errInbandLimited) || len(out.Send) != 0 {
				t.Fatalf("an offer over the limit: dropped for %v with %d frames", out.Dropped, len(out.Send))
			}
		}
		if seams.verifications() != maxInbandFailures || seams.publicKeyWork() != 0 {
			t.Fatalf("%d verifications and %d public-key operations, want %d and none", seams.verifications(), seams.publicKeyWork(), maxInbandFailures)
		}
		answer := one(t, "the offer a resend interval later", receive(t, "the offer a resend interval later", b, now.Add(testResend), offer))
		requireInbandFrame(t, "the answer", answer, frameInbandAnswer)
	})
	t.Run("initiator", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		body := inbandBody(answer)
		resignAnswer(t, testIdentity(t, holderIdentityByte), a.ch, a.ch.offer.frame[:inbandCoreSize], &body)
		forged := asDriverFrame(frameInbandAnswer, &body)
		seams := watchInbandSeams(t)
		for i := range maxInbandFailures {
			out := dropped(t, "a forged answer", a, now, forged, ErrAuthentication)
			if !errors.Is(out.Dropped, ErrInbandSignature) || seams.verifications() != i+1 {
				t.Fatalf("forged answer %d: dropped for %v after %d verifications", i+1, out.Dropped, seams.verifications())
			}
		}
		for _, frame := range [][]byte{forged, answer} {
			out := dropped(t, "an answer over the limit", a, now, frame, ErrRekeyState)
			if !errors.Is(out.Dropped, errInbandLimited) {
				t.Fatalf("an answer over the limit: dropped for %v", out.Dropped)
			}
		}
		if seams.verifications() != maxInbandFailures || seams.publicKeyWork() != 0 {
			t.Fatalf("%d verifications and %d public-key operations, want %d and none", seams.verifications(), seams.publicKeyWork(), maxInbandFailures)
		}
		confirmed := receive(t, "the answer a resend interval later", a, now.Add(testResend), answer)
		if c := one(t, "the answer", confirmed); c[0] != frameControl {
			t.Fatalf("the answer led to a frame of kind %#x, want the confirmation", c[0])
		}
	})
}

// The responder encapsulates for one new offer a resend interval: a second
// offer that verifies would need a second encapsulation, and in the same
// interval it is dropped before its signature is verified. An offer whose
// signature fails costs no part of that allowance.
func TestDriverInbandResponderEncapsulatesForOneNewOfferAnInterval(t *testing.T) {
	chA, chB := signedChannels(t)
	b := newInbandDriver(t, chB, inbandDriverOptions())
	first, err := chA.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := chA.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	second, err := chA.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	now := driverEpochStart
	seams := watchInbandSeams(t)
	forged := forgedOffer(t, chB, asDriverFrame(frameInbandOffer, &first.frame))
	dropped(t, "a forged offer", b, now, forged, ErrAuthentication)
	requireInbandFrame(t, "the first answer", one(t, "the first offer", receive(t, "the first offer", b, now, asDriverFrame(frameInbandOffer, &first.frame))), frameInbandAnswer)
	out := dropped(t, "a second offer in the interval", b, now.Add(testResend-time.Nanosecond), asDriverFrame(frameInbandOffer, &second.frame), ErrRekeyState)
	if !errors.Is(out.Dropped, errInbandLimited) || seams.verifyOffer.Load() != 2 || seams.encapsulate != 1 {
		t.Fatalf("the second offer: dropped for %v after %d verifications and %d encapsulations, want the limit, 2 and 1", out.Dropped, seams.verifyOffer.Load(), seams.encapsulate)
	}
	answer := one(t, "the second offer later", receive(t, "the second offer later", b, now.Add(testResend), asDriverFrame(frameInbandOffer, &second.frame)))
	requireInbandFrame(t, "the second answer", answer, frameInbandAnswer)
	if seams.encapsulate != 2 || b.ch.inband == nil || b.ch.inband.attempt != 2 {
		t.Fatalf("%d encapsulations, want 2, and the candidate of attempt 2", seams.encapsulate)
	}
}

// A Driver whose Channel has no in-band signer is the Driver of alpha.1: the
// two in-band kinds are unknown frames, refused as one of any unused kind
// is, and nothing is scheduled whatever the options say.
func TestDriverWithoutSignerDropsInbandFramesAndSchedulesNothing(t *testing.T) {
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	opts := inbandDriverOptions()
	opts.RekeyInterval, opts.RekeyAfterRecords = time.Second, 1
	a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
	now := driverEpochStart
	unknown, err := a.Receive(now, append([]byte{0x06}, make([]byte, InbandOfferSize)...))
	if err != nil || !errors.Is(unknown.Dropped, ErrMalformed) {
		t.Fatalf("a frame of kind 0x06 = %v, %v", unknown.Dropped, err)
	}
	for _, d := range []*Driver{a, b} {
		for _, kind := range []byte{frameInbandOffer, frameInbandAnswer} {
			for _, length := range []int{InbandOfferSize, 0, 7} {
				out, err := d.Receive(now, append([]byte{kind}, make([]byte, length)...))
				if err != nil || out.Dropped == nil || out.Dropped.Error() != unknown.Dropped.Error() || len(out.Send) != 0 || out.Event != DriverNoEvent || out.Opened {
					t.Fatalf("kind %#x of %d bytes = dropped for %v, %d frames, event %v, %v; want what kind 0x06 gets", kind, length, out.Dropped, len(out.Send), out.Event, err)
				}
			}
		}
	}
	for i := range 3 {
		requireData(t, a, b, now, "to the responder")
		requireData(t, b, a, now, "to the initiator")
		for _, d := range []*Driver{a, b} {
			if !d.Wake().IsZero() || d.Rekeying() {
				t.Fatalf("a Driver without a signer wakes at %v, rekeying %v", d.Wake(), d.Rekeying())
			}
			out, err := d.Tick(now.Add(time.Duration(i+1) * time.Hour))
			requireNoOutput(t, "a Tick of a Driver without a signer", out, err)
		}
	}
	if a.ch.offer != nil || a.ch.attempt != 0 {
		t.Fatal("a Driver without a signer started an in-band attempt")
	}
}

// StartRekey withdraws an in-band attempt that has not activated, an offer
// outstanding or a transition staged from an answer, and starts the
// handshake's; a late answer to the withdrawn offer is ignored, and a late
// confirmation of the withdrawn transition cannot complete it. Once the
// in-band transition has activated, StartRekey returns ErrRekeyState and
// leaves its Session.
func TestDriverStartRekeyCancelsAnUnactivatedInbandAttempt(t *testing.T) {
	t.Run("an outstanding offer", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		freshA, freshB := testSessions(t)
		if _, err := b.AddHandshake(now, freshB); err != nil {
			t.Fatal(err)
		}
		started, err := a.StartRekey(now, freshA)
		if err != nil {
			t.Fatal(err)
		}
		confirmation := one(t, "StartRekey", started)
		if a.ch.offer != nil || a.attemptInband {
			t.Fatal("the in-band offer outlived StartRekey")
		}
		late, err := a.Receive(now, answer)
		requireNoOutput(t, "the answer to the withdrawn offer", late, err)
		reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
		first := one(t, "the reply", receive(t, "the reply", a, now, reply))
		followed := receive(t, "the first record", b, now, first)
		done := receive(t, "the responder's first record", a, now, one(t, "the responder's first record", followed))
		if followed.Event != DriverRekeyCompleted || done.Event != DriverRekeyCompleted {
			t.Fatalf("the handshake's rekey ended with %v and %v", followed.Event, done.Event)
		}
		requireDriverEpochs(t, a, 1)
		requireDriverEpochs(t, b, 1)
	})
	t.Run("a staged transition", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		inbandConfirmation := one(t, "the answer", receive(t, "the answer", a, now, answer))
		freshA, freshB := testSessions(t)
		if _, err := b.AddHandshake(now, freshB); err != nil {
			t.Fatal(err)
		}
		started, err := a.StartRekey(now, freshA)
		if err != nil {
			t.Fatal(err)
		}
		confirmation := one(t, "StartRekey", started)
		if a.attemptInband || a.confirmation.Attempt != 2 {
			t.Fatalf("after StartRekey the initiator waits for attempt %d, in-band %v", a.confirmation.Attempt, a.attemptInband)
		}
		// The withdrawn in-band confirmation still commits the responder,
		// and its reply does not verify at the initiator.
		staleReply := one(t, "the withdrawn confirmation", receive(t, "the withdrawn confirmation", b, now, inbandConfirmation))
		dropped(t, "the reply to the withdrawn confirmation", a, now, staleReply, ErrRekeyConfirmation)
		reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
		first := one(t, "the reply", receive(t, "the reply", a, now, reply))
		followed := receive(t, "the first record", b, now, first)
		done := receive(t, "the responder's first record", a, now, one(t, "the responder's first record", followed))
		if followed.Event != DriverRekeyCompleted || done.Event != DriverRekeyCompleted {
			t.Fatalf("the handshake's rekey ended with %v and %v", followed.Event, done.Event)
		}
		requireDriverEpochs(t, a, 1)
		requireDriverEpochs(t, b, 1)
	})
	t.Run("an activated transition", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		confirmation := one(t, "the answer", receive(t, "the answer", a, now, answer))
		reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
		receive(t, "the reply", a, now, reply)
		freshA, _ := testSessions(t)
		if out, err := a.StartRekey(now, freshA); !errors.Is(err, ErrRekeyState) || len(out.Send) != 0 {
			t.Fatalf("StartRekey after the activation = %d frames, %v; want ErrRekeyState", len(out.Send), err)
		}
		if _, err := freshA.Binding(); err != nil {
			t.Fatalf("the refused StartRekey consumed its Session: %v", err)
		}
	})
}

// abortInband has the initiator a start an in-band attempt at now that no
// answer reaches, and returns the output of the Tick that ends it.
func abortInband(t *testing.T, a, b *Driver, now time.Time) DriverOutput {
	t.Helper()
	// Sealed by the initiator, whose Seal starts nothing.
	requireData(t, a, b, now, "traffic")
	out, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the due Tick", one(t, "the due Tick", out), frameInbandOffer)
	out, err = a.Tick(now.Add(testTimeout))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// abortHandshake has the initiator a start a handshake rekey at now whose
// confirmation reaches nothing, and returns the output of the Tick that ends
// it.
func abortHandshake(t *testing.T, a *Driver, now time.Time) DriverOutput {
	t.Helper()
	freshA, freshB := testSessions(t)
	freshB.Zero()
	if _, err := a.StartRekey(now, freshA); err != nil {
		t.Fatal(err)
	}
	out, err := a.Tick(now.Add(testTimeout))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// With a signer, three aborted attempts in a row, of either kind, report
// that the pair must be rebuilt; a completed rekey of either kind starts the
// count again. Without a signer, aborts never do (alpha.1).
func TestDriverRebuildsAfterThreeConsecutiveAborts(t *testing.T) {
	t.Run("in a row", func(t *testing.T) {
		a, b := inbandDrivers(t)
		now := driverEpochStart
		if _, err := a.Tick(now); err != nil {
			t.Fatal(err)
		}
		now = now.Add(testRekeyInterval)
		if out := abortInband(t, a, b, now); out.Event != DriverInbandRekeyAborted {
			t.Fatalf("the first abort reported %v", out.Event)
		}
		if out := abortHandshake(t, a, now.Add(testTimeout)); out.Event != DriverRekeyAborted {
			t.Fatalf("the second abort reported %v", out.Event)
		}
		now = now.Add(testTimeout + testRekeyInterval)
		out := abortInband(t, a, b, now)
		if out.Event != DriverRebuildRequired || out.inband != driverInbandAborted {
			t.Fatalf("the third abort reported %v with signal %d, want DriverRebuildRequired", out.Event, out.inband)
		}
		if _, err := a.Seal([]byte("x")); !errors.Is(err, ErrRebuildRequired) {
			t.Fatalf("Seal after the third abort = %v", err)
		}
		if !a.Wake().IsZero() || a.Rekeying() {
			t.Fatal("a Driver that must be rebuilt still has a timer or a rekey")
		}
	})
	t.Run("a completion between them", func(t *testing.T) {
		a, b := inbandDrivers(t)
		now := driverEpochStart
		if out := abortHandshake(t, a, now); out.Event != DriverRekeyAborted {
			t.Fatalf("the first abort reported %v", out.Event)
		}
		now = now.Add(testTimeout)
		if out := abortHandshake(t, a, now); out.Event != DriverRekeyAborted {
			t.Fatalf("the second abort reported %v", out.Event)
		}
		now = now.Add(testTimeout)
		freshA, freshB := testSessions(t)
		driveRekey(t, a, b, now, freshA, freshB)
		for i := range 2 {
			if out := abortHandshake(t, a, now.Add(time.Duration(i)*testTimeout)); out.Event != DriverRekeyAborted {
				t.Fatalf("abort %d after the completion reported %v", i+1, out.Event)
			}
		}
	})
	t.Run("without a signer", func(t *testing.T) {
		a, _ := testDrivers(t)
		now := driverEpochStart
		for i := range 4 {
			if out := abortHandshake(t, a, now.Add(time.Duration(i)*testTimeout)); out.Event != DriverRekeyAborted {
				t.Fatalf("abort %d reported %v", i+1, out.Event)
			}
		}
	})
}

// An in-band transition whose responder has not followed one rekey timeout
// after the initiator activated it reports that the pair must be rebuilt, as
// a handshake rekey's does, and tells a Link that it was the in-band
// follow timeout.
func TestDriverInbandFollowTimeoutRequiresARebuild(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
	confirmation := one(t, "the answer", receive(t, "the answer", a, now, answer))
	reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
	activated := now.Add(testResend)
	receive(t, "the reply", a, activated, reply)
	out, err := a.Tick(activated.Add(testTimeout - time.Nanosecond))
	if err != nil || out.Event != DriverNoEvent {
		t.Fatalf("a Tick before the timeout = %v, %v", out.Event, err)
	}
	out, err = a.Tick(activated.Add(testTimeout))
	if err != nil || out.Event != DriverRebuildRequired || out.inband != driverInbandFollowTimeout {
		t.Fatalf("the Tick at the timeout = event %v, signal %d, %v; want DriverRebuildRequired and the follow timeout", out.Event, out.inband, err)
	}

	// A handshake rekey's follow timeout carries no in-band signal.
	c, d := inbandDrivers(t)
	freshC, freshD := testSessions(t)
	if _, err := d.AddHandshake(now, freshD); err != nil {
		t.Fatal(err)
	}
	started, err := c.StartRekey(now, freshC)
	if err != nil {
		t.Fatal(err)
	}
	reply = one(t, "the confirmation", receive(t, "the confirmation", d, now, one(t, "StartRekey", started)))
	receive(t, "the reply", c, now, reply)
	out, err = c.Tick(now.Add(testTimeout))
	if err != nil || out.Event != DriverRebuildRequired || out.inband != driverInbandNone {
		t.Fatalf("the handshake rekey's follow timeout = event %v, signal %d, %v", out.Event, out.inband, err)
	}
}

// One rekey timeout after its in-band answer, a responder that no
// confirmation has named destroys its candidates through
// DiscardRekeyCandidates: also beside a commitment, which it keeps and which
// AbortRekey would refuse to touch.
func TestDriverInbandResponderDiscardsCandidatesAtItsTimeout(t *testing.T) {
	t.Run("uncommitted", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		if wake := b.Wake(); !wake.Equal(now.Add(testTimeout)) {
			t.Fatalf("the responder wakes at %v, want %v", wake, now.Add(testTimeout))
		}
		out, err := b.Tick(now.Add(testTimeout - time.Nanosecond))
		requireNoOutput(t, "a Tick before the timeout", out, err)
		if b.ch.inband == nil {
			t.Fatal("the candidate is gone before the timeout")
		}
		out, err = b.Tick(now.Add(testTimeout))
		requireNoOutput(t, "the Tick at the timeout", out, err)
		if b.ch.inband != nil || !b.Wake().IsZero() {
			t.Fatalf("the candidate outlived the timeout, wake %v", b.Wake())
		}
		// The initiator's confirmation finds nothing and is kept.
		confirmation := one(t, "the answer", receive(t, "the answer", a, now, answer))
		late := receive(t, "the late confirmation", b, now.Add(testTimeout), confirmation)
		if len(late.Send) != 0 || !b.keptLive {
			t.Fatal("the late confirmation was answered or not kept")
		}
	})
	t.Run("beside a commitment", func(t *testing.T) {
		chA, chB := signedChannels(t)
		b := newInbandDriver(t, chB, inbandDriverOptions())
		now := driverEpochStart
		freshA, freshB := testSessions(t)
		staged, err := chA.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.AddHandshake(now, freshB); err != nil {
			t.Fatal(err)
		}
		one(t, "the confirmation", receive(t, "the confirmation", b, now, controlFrame(controlConfirmation, staged)))
		if err := chA.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		offer, err := chA.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answered := now.Add(testResend)
		receive(t, "the offer beside the commitment", b, answered, asDriverFrame(frameInbandOffer, &offer.frame))
		if b.ch.inband == nil || !b.Rekeying() {
			t.Fatal("no in-band candidate beside the commitment")
		}
		if _, err := b.Tick(answered.Add(testTimeout)); err != nil {
			t.Fatal(err)
		}
		if b.ch.inband != nil || !b.ch.peerConfirmationLive || !b.Rekeying() {
			t.Fatalf("after the timeout: candidate %v, committed %v", b.ch.inband != nil, b.ch.peerConfirmationLive)
		}
	})
}

// blockingVerification replaces the verification of in-band offers, for the
// rest of the test, by one that signals entered and waits for release.
func blockingVerification(t *testing.T) (entered chan struct{}, release func()) {
	t.Helper()
	verify := linkseam.VerifyInbandOffer
	held := make(chan struct{})
	entered = make(chan struct{}, 4)
	t.Cleanup(func() { linkseam.VerifyInbandOffer = verify })
	linkseam.VerifyInbandOffer = func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
		entered <- struct{}{}
		<-held
		return verify(peer, binding, instance, offer, signature)
	}
	release = sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	return entered, release
}

// requireDriverTraffic seals a record each way between a and b and opens it,
// and fails the test unless that is done within a deadline: a call that
// waits for a signer or a verification does not finish.
func requireDriverTraffic(t *testing.T, a, b *Driver, now time.Time) {
	t.Helper()
	finished := make(chan error, 1)
	go func() {
		for _, pair := range [][2]*Driver{{a, b}, {b, a}} {
			frame, err := pair[0].Seal([]byte("meanwhile"))
			if err != nil {
				finished <- err
				return
			}
			out, err := pair[1].Receive(now, frame)
			if err != nil || !out.Delivered {
				finished <- errors.Join(err, out.Dropped, errors.New("not delivered"))
				return
			}
		}
		pair := [2]*Driver{a, b}
		for _, d := range pair {
			d.Wake()
			d.Rekeying()
		}
		finished <- nil
	}()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Seal, Receive, Wake or Rekeying waited for an in-band signature or verification")
	}
}

// Signing and verifying run without the Driver's lock: while a signer or a
// verification is held, Seal, the Receive of records, Wake and Rekeying go
// on, at both ends. The signer's context ends when the Driver is zeroed and
// when a Tick finds the attempt's rekey timeout passed, and the call that
// waited for it returns no offer.
func TestDriverInbandSignerDoesNotBlockTheDriver(t *testing.T) {
	type ticked struct {
		out DriverOutput
		err error
	}
	// setup returns a pair whose initiator's signer holds every call, and
	// starts a Tick at the due time in the background.
	setup := func(t *testing.T) (a, b *Driver, signer *testSigner, release func(), due time.Time, result chan ticked) {
		signer, release = holdingSigner(t, initiatorIdentityByte)
		chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
		a, b = newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
		// Registered last, so that it runs before the Zero cleanups.
		t.Cleanup(release)
		now := driverEpochStart
		if _, err := a.Tick(now); err != nil {
			t.Fatal(err)
		}
		requireData(t, a, b, now, "traffic")
		due = now.Add(testRekeyInterval)
		result = make(chan ticked, 1)
		go func() {
			out, err := a.Tick(due)
			result <- ticked{out, err}
		}()
		receiveWithin(t, signer.entered, "the offer's signer")
		return a, b, signer, release, due, result
	}
	t.Run("the initiator's signer", func(t *testing.T) {
		a, b, _, release, due, result := setup(t)
		requireDriverTraffic(t, a, b, due)
		if wake := callWithin(t, "Wake", a.Wake); !wake.Equal(due.Add(testTimeout)) {
			t.Fatalf("while the offer is signed the initiator wakes at %v, want the attempt's timeout %v", wake, due.Add(testTimeout))
		}
		release()
		r := receiveWithin(t, result, "the Tick that waited for the signer")
		if r.err != nil {
			t.Fatal(r.err)
		}
		requireInbandFrame(t, "the Tick that waited for the signer", one(t, "the Tick", r.out), frameInbandOffer)
	})
	t.Run("the responder's verification", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		entered, release := blockingVerification(t)
		answered := make(chan ticked, 1)
		go func() {
			out, err := b.Receive(now, offer)
			answered <- ticked{out, err}
		}()
		receiveWithin(t, entered, "the offer's verification")
		requireDriverTraffic(t, a, b, now)
		second := callWithin(t, "the second offer's Receive", func() ticked {
			out, err := b.Receive(now, offer)
			return ticked{out, err}
		})
		if second.err != nil || !errors.Is(second.out.Dropped, errInbandBusy) {
			t.Fatalf("a second offer while one is verified = %v, %v; want it dropped as busy", second.out.Dropped, second.err)
		}
		release()
		r := receiveWithin(t, answered, "the answer's Receive")
		if r.err != nil || r.out.Dropped != nil {
			t.Fatal(r.err, r.out.Dropped)
		}
		requireInbandFrame(t, "the answer", one(t, "the offer", r.out), frameInbandAnswer)
	})
	t.Run("Zero ends the signer's context", func(t *testing.T) {
		a, _, signer, _, _, result := setup(t)
		callWithin(t, "Zero", func() bool {
			a.Zero()
			return true
		})
		select {
		case r := <-result:
			if len(r.out.Send) != 0 {
				t.Fatalf("the Tick returned %d frames after Zero", len(r.out.Send))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the signer's context did not end at Zero")
		}
		if signer.calls.Load() != 1 {
			t.Fatalf("%d signer calls", signer.calls.Load())
		}
	})
	t.Run("the rekey timeout ends the signer's context", func(t *testing.T) {
		a, _, _, _, due, result := setup(t)
		out, err := tickWithin(t, a, due.Add(testTimeout))
		if err != nil || out.Event != DriverInbandRekeyAborted {
			t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
		}
		select {
		case r := <-result:
			if r.err != nil || len(r.out.Send) != 0 || r.out.Event != DriverNoEvent {
				t.Fatalf("the Tick that waited for the signer = %d frames, event %v, %v; want nothing", len(r.out.Send), r.out.Event, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the signer's context did not end at the rekey timeout")
		}
		if a.ch.offer != nil || a.Rekeying() {
			t.Fatal("the aborted attempt left an offer or a rekey")
		}
	})
}

// The kept slot of a responder with a signer is alpha.1's: an unmatched
// confirmation takes it only with a greater attempt number than the one it
// holds.
func TestDriverInbandKeepsTheGreaterAttemptInTheKeptSlot(t *testing.T) {
	_, b := inbandDrivers(t)
	now := driverEpochStart
	for _, c := range []struct {
		attempt, kept uint32
	}{{7, 7}, {5, 7}, {9, 9}, {8, 9}} {
		value := RekeyConfirmation{Epoch: 1, Attempt: c.attempt, Tag: [32]byte{byte(c.attempt)}}
		out := receive(t, "an unmatched confirmation", b, now, controlFrame(controlConfirmation, value))
		if len(out.Send) != 0 || !b.keptLive || b.kept.Attempt != c.kept {
			t.Fatalf("after attempt %d the slot holds %d (live %v), want %d", c.attempt, b.kept.Attempt, b.keptLive, c.kept)
		}
	}
}

// Every frame of an in-band kind but one of exactly the Driver's in-band
// length is malformed, and so is an offer sent to the initiator or an answer
// to the responder; none costs a verification or public-key work.
func TestDriverInbandFrameChecks(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
	seams := watchInbandSeams(t)
	for _, c := range []struct {
		what  string
		to    *Driver
		frame []byte
	}{
		{"a short offer", b, offer[:len(offer)-1]},
		{"a long offer", b, append(bytes.Clone(offer), 0)},
		{"a short answer", a, answer[:len(answer)-1]},
		{"an offer to the initiator", a, offer},
		{"an answer to the responder", b, answer},
	} {
		dropped(t, c.what, c.to, now, c.frame, ErrMalformed)
	}
	if seams.verifications() != 0 || seams.publicKeyWork() != 0 {
		t.Fatalf("%d verifications and %d public-key operations", seams.verifications(), seams.publicKeyWork())
	}
}

// The two in-band events have fixed names, which MarshalText writes and
// UnmarshalText reads back.
func TestDriverInbandEventNames(t *testing.T) {
	for event, name := range map[DriverEvent]string{
		DriverInbandRekeyCompleted: "in-band rekey completed",
		DriverInbandRekeyAborted:   "in-band rekey aborted",
	} {
		text, err := event.MarshalText()
		if err != nil || string(text) != name || event.String() != name {
			t.Fatalf("DriverEvent %d is written as %q, %v; want %q", uint8(event), text, err, name)
		}
		var read DriverEvent
		if err := read.UnmarshalText(text); err != nil || read != event {
			t.Fatalf("%q is read as %v, %v", text, read, err)
		}
	}
}
