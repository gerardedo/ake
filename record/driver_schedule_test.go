// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math"
	"testing"
	"time"

	"edo.dev/ake"
)

// The schedule's options: zero means 2 minutes and 2^20 records, a negative
// interval is refused with or without a signer, and a Driver of either role
// takes the values.
func TestDriverScheduleDefaults(t *testing.T) {
	for _, signed := range []bool{false, true} {
		chA, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
		if signed {
			chA, _ = signedChannels(t)
		}
		opts := inbandDriverOptions()
		opts.RekeyInterval = -time.Nanosecond
		if _, err := NewDriver(chA, opts); !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("a negative RekeyInterval (signer %v): %v, want ake.ErrUsage", signed, err)
		}
	}
	chA, chB := signedChannels(t)
	opts := DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout}
	a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
	for _, d := range []*Driver{a, b} {
		if d.interval != defaultRekeyInterval || defaultRekeyInterval != 2*time.Minute || d.afterRecords != defaultRekeyAfterRecords || defaultRekeyAfterRecords != 1<<20 {
			t.Fatalf("defaults %v and %d", d.interval, d.afterRecords)
		}
	}
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	requireData(t, a, b, now, "traffic")
	if wake := a.Wake(); !wake.Equal(now.Add(2 * time.Minute)) {
		t.Fatalf("the first due check is at %v, want 2 minutes on", wake)
	}
}

// An idle initiator asks to be woken once an interval, and each of those
// Ticks moves the check one interval on and sends nothing. Before it has
// been given the time it asks for a Tick at once. The responder asks for
// nothing.
func TestDriverScheduleIdleCostsNoFrames(t *testing.T) {
	a, b := inbandDrivers(t)
	if wake := a.Wake(); wake.IsZero() || !wake.Before(driverEpochStart) {
		t.Fatalf("a new initiator wakes at %v, want a time already passed", wake)
	}
	now := driverEpochStart
	for i := range 6 {
		out, err := a.Tick(now)
		requireNoOutput(t, "an idle Tick", out, err)
		next := now.Add(testRekeyInterval)
		if wake := a.Wake(); !wake.Equal(next) {
			t.Fatalf("idle Tick %d: wake %v, want %v", i, wake, next)
		}
		now = next
	}
	out, err := b.Tick(now)
	requireNoOutput(t, "the responder's Tick", out, err)
	if !b.Wake().IsZero() {
		t.Fatalf("the idle responder wakes at %v", b.Wake())
	}
}

// Only application records count as traffic: after a handshake rekey, whose
// confirmations and epoch openers flowed, a record that did not open and a
// Link record, the due Tick sends nothing; one application record later it
// starts the rekey.
func TestDriverScheduleCountsOnlyApplicationRecords(t *testing.T) {
	a, b := inbandDrivers(t)
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	freshA, freshB := testSessions(t)
	driveRekey(t, a, b, now, freshA, freshB)
	garbage, err := b.Seal([]byte("never sent"))
	if err != nil {
		t.Fatal(err)
	}
	garbage[len(garbage)-1] ^= 1
	dropped(t, "a record that does not open", a, now, garbage, ErrAuthentication)
	if _, err := a.sealInner(driverEcho, make([]byte, linkNonceSize)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(testRekeyInterval)
	out, err := a.Tick(now)
	requireNoOutput(t, "the due Tick with no application record", out, err)
	sealed, err := a.Seal([]byte("one record"))
	if err != nil {
		t.Fatal(err)
	}
	receive(t, "the record", b, now, sealed)
	now = now.Add(testRekeyInterval)
	out, err = a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the due Tick after one record", one(t, "the due Tick", out), frameInbandOffer)
}

// A due rekey starts at the Receive of an authenticated application record,
// whose output carries the offer beside the plaintext. Seal never starts
// one, nor does the Receive of a record that does not open or of a control
// frame, nor the responder's Receive.
func TestDriverScheduleReceiveStarts(t *testing.T) {
	a, b := inbandDrivers(t)
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * testRekeyInterval)
	sealed, err := a.Seal([]byte("from the initiator"))
	if err != nil || a.Rekeying() {
		t.Fatalf("Seal at the due time: rekeying %v, %v", a.Rekeying(), err)
	}
	if out := receive(t, "the initiator's record", b, now, sealed); len(out.Send) != 0 {
		t.Fatal("the responder's Receive sent something")
	}
	stale := RekeyConfirmation{Epoch: 1, Attempt: 1}
	if out, err := a.Receive(now, controlFrame(controlReply, stale)); err != nil || len(out.Send) != 0 || a.Rekeying() {
		t.Fatalf("a reply nobody awaits started something: %d frames, %v", len(out.Send), err)
	}
	reply, err := b.Seal([]byte("from the responder"))
	if err != nil {
		t.Fatal(err)
	}
	out := receive(t, "the responder's record", a, now, reply)
	if !out.Delivered || string(out.Plaintext) != "from the responder" {
		t.Fatal("the record that started the rekey was not delivered")
	}
	requireInbandFrame(t, "the Receive at the due time", one(t, "the Receive", out), frameInbandOffer)
	if !a.Rekeying() {
		t.Fatal("the Receive started no attempt")
	}
}

// RekeyAfterRecords makes a rekey due once that many application records,
// sealed and opened together, have passed in the epoch, before the interval
// ends. Wake then reports a time already passed, and a Tick starts the
// rekey.
func TestDriverScheduleAfterRecords(t *testing.T) {
	chA, chB := signedChannels(t)
	opts := inbandDriverOptions()
	opts.RekeyInterval, opts.RekeyAfterRecords = time.Hour, 3
	a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	requireData(t, a, b, now, "one")
	requireData(t, b, a, now, "two")
	now = now.Add(time.Second)
	out, err := a.Tick(now)
	requireNoOutput(t, "a Tick after two records", out, err)
	sealed, err := a.Seal([]byte("three"))
	if err != nil {
		t.Fatal(err)
	}
	if wake := a.Wake(); wake.After(now) {
		t.Fatalf("after the third record the initiator wakes at %v, after %v", wake, now)
	}
	receive(t, "the third record", b, now, sealed)
	out, err = a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the Tick after three records", one(t, "the Tick", out), frameInbandOffer)
}

// After an aborted in-band attempt nothing starts the next for a whole
// RekeyInterval: neither a Tick, nor a Receive, nor the record count.
func TestDriverScheduleWaitsAFullIntervalAfterAnAbort(t *testing.T) {
	chA, chB := signedChannels(t)
	opts := inbandDriverOptions()
	opts.RekeyAfterRecords = 1
	a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	// Sealed by the initiator, whose Seal starts nothing.
	requireData(t, a, b, now, "traffic")
	out, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the Tick", one(t, "the Tick", out), frameInbandOffer)
	aborted := now.Add(testTimeout)
	if out, err := a.Tick(aborted); err != nil || out.Event != DriverInbandRekeyAborted {
		t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
	}
	before := aborted.Add(testRekeyInterval - time.Nanosecond)
	sealed, err := b.Seal([]byte("traffic"))
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "a record before the interval", a, before, sealed); len(out.Send) != 0 {
		t.Fatal("a Receive started an attempt before the interval")
	}
	out, err = a.Tick(before)
	requireNoOutput(t, "a Tick before the interval", out, err)
	out, err = a.Tick(aborted.Add(testRekeyInterval))
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the Tick at the interval", one(t, "the Tick", out), frameInbandOffer)
}

// A clock that jumps forward starts one attempt, however many intervals it
// skipped, and its Ticks at that time start no other; one that steps back
// starts nothing and keeps the due time.
func TestDriverScheduleClockJumps(t *testing.T) {
	t.Run("forward", func(t *testing.T) {
		a, b := inbandDrivers(t)
		now := driverEpochStart
		if _, err := a.Tick(now); err != nil {
			t.Fatal(err)
		}
		requireData(t, a, b, now, "traffic")
		late := now.Add(1000 * testRekeyInterval)
		out, err := a.Tick(late)
		if err != nil {
			t.Fatal(err)
		}
		requireInbandFrame(t, "the Tick after the jump", one(t, "the Tick", out), frameInbandOffer)
		for range 3 {
			out, err := a.Tick(late)
			requireNoOutput(t, "another Tick at that time", out, err)
		}
		later := late.Add(1000 * testRekeyInterval)
		out, err = a.Tick(later)
		if err != nil || out.Event != DriverInbandRekeyAborted || len(out.Send) != 0 {
			t.Fatalf("the Tick after a second jump = %v with %d frames, %v; want the abort and nothing else", out.Event, len(out.Send), err)
		}
		out, err = a.Tick(later)
		requireNoOutput(t, "a Tick after the abort", out, err)
	})
	t.Run("back", func(t *testing.T) {
		a, b := inbandDrivers(t)
		now := driverEpochStart
		if _, err := a.Tick(now); err != nil {
			t.Fatal(err)
		}
		requireData(t, a, b, now, "traffic")
		out, err := a.Tick(now.Add(-time.Hour))
		requireNoOutput(t, "a Tick an hour back", out, err)
		if wake := a.Wake(); !wake.Equal(now.Add(testRekeyInterval)) {
			t.Fatalf("after the step back the initiator wakes at %v", wake)
		}
		out, err = a.Tick(now.Add(testRekeyInterval))
		if err != nil {
			t.Fatal(err)
		}
		requireInbandFrame(t, "the due Tick", one(t, "the Tick", out), frameInbandOffer)
	})
}

// When the attempt numbers are used up, the due Tick starts nothing and
// reports nothing, and the schedule stops: no more wakes for it.
func TestDriverScheduleStopsWhenAttemptsAreUsedUp(t *testing.T) {
	a, b := inbandDrivers(t)
	now := driverEpochStart
	if _, err := a.Tick(now); err != nil {
		t.Fatal(err)
	}
	requireData(t, a, b, now, "traffic")
	a.ch.rekeyMu.Lock()
	a.ch.attempt = math.MaxUint32
	a.ch.rekeyMu.Unlock()
	out, err := a.Tick(now.Add(testRekeyInterval))
	requireNoOutput(t, "the due Tick with no attempt number left", out, err)
	if a.Rekeying() || !a.Wake().IsZero() {
		t.Fatalf("after exhaustion: rekeying %v, wake %v", a.Rekeying(), a.Wake())
	}
	out, err = a.Tick(now.Add(10 * testRekeyInterval))
	requireNoOutput(t, "a later Tick", out, err)
}

// The responder never offers: with traffic and any number of intervals
// passed, its Ticks and its Receives send nothing.
func TestDriverScheduleResponderNeverOffers(t *testing.T) {
	a, b := inbandDrivers(t)
	now := driverEpochStart
	for i := range 4 {
		now = now.Add(time.Duration(i) * testRekeyInterval)
		out, err := b.Tick(now)
		requireNoOutput(t, "the responder's Tick", out, err)
		sealed, err := a.Seal([]byte("to the responder"))
		if err != nil {
			t.Fatal(err)
		}
		if out := receive(t, "a record", b, now, sealed); len(out.Send) != 0 {
			t.Fatal("the responder's Receive sent something")
		}
		if _, err := b.Seal([]byte("to the initiator")); err != nil {
			t.Fatal(err)
		}
		if !b.Wake().IsZero() || b.Rekeying() {
			t.Fatalf("the responder wakes at %v, rekeying %v", b.Wake(), b.Rekeying())
		}
	}
}
