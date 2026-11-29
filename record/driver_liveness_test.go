// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// Rekeying describes a Driver that can still make progress. One that has
// reported a rebuild, or been zeroed, has no rekey in progress.
func TestDriverRekeyingIsFalseOnceUnusable(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied, err := b.Receive(now, one(t, "StartRekey", started))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Receive(now, one(t, "confirmation", replied)); err != nil {
		t.Fatal(err)
	}
	if !a.Rekeying() || !b.Rekeying() {
		t.Fatalf("mid-rekey: initiator %v, responder %v; want both true", a.Rekeying(), b.Rekeying())
	}

	out, err := a.Tick(now.Add(testTimeout))
	if err != nil || out.Event != DriverRebuildRequired {
		t.Fatalf("Tick at the timeout = %v, %v; want DriverRebuildRequired", out.Event, err)
	}
	if a.Rekeying() {
		t.Error("Rekeying is true after a rebuild was reported")
	}
	b.Zero()
	if b.Rekeying() {
		t.Error("Rekeying is true after Zero")
	}
}

// A responder whose initiator vanished after the reply stays committed for as
// long as it takes, asks for no timer, and keeps working on the current
// epoch. The initiator's next attempt, however late, completes.
func TestDriverCommittedResponderKeepsWorking(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, "confirmation", b, now, one(t, "StartRekey", started)) // the reply is lost
	if out, err := a.Tick(now.Add(testTimeout)); err != nil || out.Event != DriverRekeyAborted {
		t.Fatalf("Tick at the timeout = %v, %v; want DriverRekeyAborted", out.Event, err)
	}

	now = now.Add(1000 * time.Hour)
	if _, err := b.Tick(now); err != nil {
		t.Fatal(err)
	}
	if !b.Rekeying() || !b.Wake().IsZero() {
		t.Fatalf("long after: rekeying=%v wake=%v; want committed with no timer", b.Rekeying(), b.Wake())
	}
	requireData(t, a, b, now, "to the committed responder")
	requireData(t, b, a, now, "from the committed responder")

	nextA, nextB := testSessions(t)
	driveRekey(t, a, b, now, nextA, nextB)
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
}

// A record sealed on the old epoch that arrives after the receiver followed a
// rekey is dropped with an error matching ErrEpoch and will never open. The
// same plaintext sealed again is delivered.
func TestDriverDropsOldEpochRecordsAfterARekey(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	late, err := a.Seal([]byte("in flight"))
	if err != nil {
		t.Fatal(err)
	}
	fromB, err := b.Seal([]byte("in flight the other way"))
	if err != nil {
		t.Fatal(err)
	}
	freshA, freshB := testSessions(t)
	driveRekey(t, a, b, now, freshA, freshB)

	dropped(t, "old-epoch record at the responder", b, now, late, ErrEpoch)
	dropped(t, "the same frame again", b, now, late, ErrEpoch)
	dropped(t, "old-epoch record at the initiator", a, now, fromB, ErrEpoch)
	requireData(t, a, b, now, "in flight")
	requireData(t, b, a, now, "in flight the other way")
}

// The responder's deadline for candidates runs from the last handshake, so a
// candidate that has only just been added is not destroyed with an old one.
func TestDriverCandidateDeadlineRestartsWithEachHandshake(t *testing.T) {
	_, b := testDrivers(t)
	start := driverEpochStart
	_, first := testSessions(t)
	if _, err := b.AddHandshake(start, first); err != nil {
		t.Fatal(err)
	}
	later := start.Add(testTimeout - 4*time.Second)
	_, second := testSessions(t)
	if _, err := b.AddHandshake(later, second); err != nil {
		t.Fatal(err)
	}
	if want := later.Add(testTimeout); b.Wake() != want {
		t.Fatalf("wake after the second handshake = %v, want %v", b.Wake(), want)
	}
	if _, err := b.Tick(start.Add(testTimeout)); err != nil || len(b.ch.candidates) != 2 {
		t.Fatalf("one timeout after the first handshake: %d candidates, %v; want 2", len(b.ch.candidates), err)
	}
	if _, err := b.Tick(later.Add(testTimeout)); err != nil || len(b.ch.candidates) != 0 {
		t.Fatalf("one timeout after the last handshake: %d candidates, %v; want 0", len(b.ch.candidates), err)
	}
}

// The responder keeps its first record of a new epoch for one RekeyTimeout
// after it followed. Replays of the initiator's first record draw it at most
// once per interval and never extend that time, with or without a Tick.
func TestDriverKeepsFirstRecordForOneTimeoutWhateverArrives(t *testing.T) {
	a, b := testDrivers(t)
	start := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(start, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(start, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied, err := b.Receive(start, one(t, "StartRekey", started))
	if err != nil {
		t.Fatal(err)
	}
	activated, err := a.Receive(start, one(t, "confirmation", replied))
	if err != nil {
		t.Fatal(err)
	}
	initiatorFirst := one(t, "reply", activated)
	if _, err := b.Receive(start, initiatorFirst); err != nil {
		t.Fatal(err)
	}

	// Someone replays the initiator's first record once per interval for
	// more than three timeouts. The responder is never ticked.
	retransmissions := 0
	steps := int(3*testTimeout/testResend) + 10
	for i := 1; i <= steps; i++ {
		now := start.Add(time.Duration(i) * testResend)
		out := dropped(t, "replayed first record", b, now, initiatorFirst, ErrReplay)
		retransmissions += len(out.Send)
		if kept := b.first != nil; kept != now.Before(start.Add(testTimeout)) {
			t.Fatalf("%v after following: first record kept = %v", now.Sub(start), kept)
		}
	}
	if want := int(testTimeout/testResend) - 1; retransmissions != want {
		t.Fatalf("%d retransmissions, want %d: one per interval for one timeout", retransmissions, want)
	}
}
