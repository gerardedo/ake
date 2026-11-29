// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// sealData seals count application records on d and returns their frames.
func sealData(t *testing.T, d *Driver, count int) [][]byte {
	t.Helper()
	frames := make([][]byte, 0, count)
	for range count {
		frame, err := d.Seal([]byte("payload"))
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, frame)
	}
	return frames
}

// lossRekey runs one rekey with no frame lost and returns the output of each
// endpoint on the record that opened its new receiving epoch.
func lossRekey(t *testing.T, a, b *Driver, now time.Time) (atResponder, atInitiator DriverOutput) {
	t.Helper()
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	atResponder = receive(t, "initiator's opener", b, now, one(t, "reply", activated))
	atInitiator = receive(t, "responder's opener", a, now, one(t, "initiator's opener", atResponder))
	return atResponder, atInitiator
}

// The record that opens an epoch tells the receiver how many application
// records the sender had sealed, and the receiver reports the ones it never
// opened. Records that are not application data are not counted, so a rekey
// in which nothing was lost reports nothing.
func TestDriverReportsRecordsLostBeforeARekey(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart

	toB := sealData(t, a, 5)
	for _, frame := range [][]byte{toB[0], toB[2], toB[4]} {
		receive(t, "data to the responder", b, now, frame)
	}
	toA := sealData(t, b, 4)
	for _, frame := range toA[:3] {
		receive(t, "data to the initiator", a, now, frame)
	}

	atB, atA := lossRekey(t, a, b, now)
	if atB.Lost != 2 || atB.LossUnknown || atB.LossAnomaly {
		t.Fatalf("responder: lost %d unknown=%v anomaly=%v; want 2 lost", atB.Lost, atB.LossUnknown, atB.LossAnomaly)
	}
	if atA.Lost != 1 || atA.LossUnknown || atA.LossAnomaly {
		t.Fatalf("initiator: lost %d unknown=%v anomaly=%v; want 1 lost", atA.Lost, atA.LossUnknown, atA.LossAnomaly)
	}

	// The lost records of the first epoch arrive late: they are refused and
	// stay counted as lost.
	dropped(t, "record of the epoch left behind", b, now, toB[1], ErrEpoch)

	requireData(t, a, b, now, "second epoch, to responder")
	requireData(t, b, a, now, "second epoch, to initiator")
	atB, atA = lossRekey(t, a, b, now)
	if atB.Lost != 0 || atA.Lost != 0 || atB.LossAnomaly || atA.LossAnomaly {
		t.Fatalf("a rekey with nothing lost reported %d and %d lost", atB.Lost, atA.Lost)
	}
	if !a.Wake().IsZero() {
		t.Fatalf("initiator still asks to be woken at %v", a.Wake())
	}
}

// When the record that opens an epoch never arrives, the receiver follows on
// another record and cannot know the count. It says so once, after one
// timeout, and the opener of the next epoch reports the whole difference,
// because both counts run over the life of the channel.
func TestDriverReportsALossItCouldNotCountAtTheNextRekey(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart

	toB := sealData(t, a, 6)
	receive(t, "data to the responder", b, now, toB[0])
	receive(t, "data to the responder", b, now, toB[5])

	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	// The initiator activates. Its opener is lost, and so is every
	// retransmission of it; a data record of the new epoch gets through.
	receive(t, "reply", a, now, one(t, "confirmation", replied))
	data := sealData(t, a, 1)
	followed := receive(t, "data of the new epoch", b, now, data[0])
	if followed.Event != DriverRekeyCompleted || !followed.Delivered {
		t.Fatalf("data of the new epoch: event=%v delivered=%v", followed.Event, followed.Delivered)
	}
	if followed.Lost != 0 || followed.LossUnknown || followed.LossAnomaly {
		t.Fatalf("followed without the opener: lost %d unknown=%v anomaly=%v", followed.Lost, followed.LossUnknown, followed.LossAnomaly)
	}
	receive(t, "responder's opener", a, now, one(t, "data of the new epoch", followed))

	if wake := b.Wake(); wake.IsZero() || wake.After(now.Add(testTimeout)) {
		t.Fatalf("responder's wake time %v does not cover the missing opener", wake)
	}
	if out, err := b.Tick(now.Add(testTimeout - time.Nanosecond)); err != nil || out.LossUnknown {
		t.Fatalf("before the timeout: unknown=%v, %v", out.LossUnknown, err)
	}
	if out, err := b.Tick(now.Add(testTimeout)); err != nil || !out.LossUnknown || out.Lost != 0 {
		t.Fatalf("at the timeout: unknown=%v lost=%d, %v", out.LossUnknown, out.Lost, err)
	}
	if out, err := b.Tick(now.Add(2 * testTimeout)); err != nil || out.LossUnknown {
		t.Fatalf("reported a second time: unknown=%v, %v", out.LossUnknown, err)
	}

	// Four of six were lost in the first epoch, none in the second.
	later := now.Add(3 * testTimeout)
	atB, _ := lossRekey(t, a, b, later)
	if atB.Lost != 4 || atB.LossUnknown || atB.LossAnomaly {
		t.Fatalf("next rekey: lost %d unknown=%v anomaly=%v; want 4 lost", atB.Lost, atB.LossUnknown, atB.LossAnomaly)
	}
}

// A count lower than what the receiver opened cannot come from a peer that
// follows the framing. It is reported as an anomaly and never as a number.
func TestDriverReportsACountBelowItsOwnAsAnAnomaly(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	for _, frame := range sealData(t, a, 3) {
		receive(t, "data to the responder", b, now, frame)
	}
	a.sealMu.Lock()
	a.appSealed = 1
	a.sealMu.Unlock()

	atB, atA := lossRekey(t, a, b, now)
	if !atB.LossAnomaly || atB.Lost != 0 || atB.LossUnknown {
		t.Fatalf("responder: lost %d unknown=%v anomaly=%v; want an anomaly", atB.Lost, atB.LossUnknown, atB.LossAnomaly)
	}
	if atA.LossAnomaly || atA.Lost != 0 {
		t.Fatalf("initiator: lost %d anomaly=%v; want neither", atA.Lost, atA.LossAnomaly)
	}
}

// An opener that arrives a second time, or after the first report of its
// epoch, is not read again.
func TestDriverReadsTheCountOfAnEpochOnce(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	sealData(t, a, 2)

	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	opener := one(t, "reply", activated)
	if out := receive(t, "opener", b, now, opener); out.Lost != 2 {
		t.Fatalf("opener reported %d lost, want 2", out.Lost)
	}
	if out := dropped(t, "opener again", b, now, opener, ErrReplay); out.Lost != 0 || out.LossAnomaly {
		t.Fatalf("a replayed opener reported lost=%d anomaly=%v", out.Lost, out.LossAnomaly)
	}
}

// An opener that arrives after its deadline, with no Tick in between, states
// the count. The output that carries the count does not also say that the
// loss is unknown, and nothing says so afterwards.
func TestDriverLateOpenerReportsTheCountAndNotAnUnknownLoss(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	sealData(t, a, 3)

	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	opener := one(t, "reply", activated)
	// A data record of the new epoch overtakes the opener, and the responder
	// follows on it.
	data, err := a.Seal([]byte("new epoch"))
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "data ahead of the opener", b, now, data); !out.Delivered || out.Lost != 0 || out.LossUnknown {
		t.Fatalf("data ahead of the opener: %+v", out)
	}
	late := now.Add(4 * testTimeout)
	out := receive(t, "late opener", b, late, opener)
	if out.Lost != 3 || out.LossUnknown || out.LossAnomaly {
		t.Fatalf("late opener: lost=%d unknown=%v anomaly=%v; want 3 and neither", out.Lost, out.LossUnknown, out.LossAnomaly)
	}
	ticked, err := b.Tick(late.Add(testTimeout))
	if err != nil || ticked.LossUnknown {
		t.Fatalf("Tick after the count was read: unknown=%v, %v", ticked.LossUnknown, err)
	}
}

// An opener that arrives after the loss has been reported as unknown still
// states the count. Its output carries the number and neither flag, nothing
// is reported afterwards, and the next rekey reports only the records lost
// since, because the count it read is not counted again.
func TestDriverOpenerAfterAnUnknownLossReportsTheCount(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart

	toB := sealData(t, a, 3)
	receive(t, "data to the responder", b, now, toB[0])
	receive(t, "data to the responder", b, now, toB[2])

	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	// The path holds the initiator's opener back, and the responder follows
	// on a data record of the new epoch.
	opener := one(t, "reply", activated)
	data := sealData(t, a, 1)
	followed := receive(t, "data ahead of the opener", b, now, data[0])
	if !followed.Delivered || followed.Lost != 0 || followed.LossUnknown || followed.LossAnomaly {
		t.Fatalf("data ahead of the opener: delivered=%v lost=%d unknown=%v anomaly=%v", followed.Delivered, followed.Lost, followed.LossUnknown, followed.LossAnomaly)
	}
	receive(t, "responder's opener", a, now, one(t, "data ahead of the opener", followed))

	unknown, err := b.Tick(now.Add(testTimeout))
	if err != nil || !unknown.LossUnknown || unknown.Lost != 0 || unknown.LossAnomaly {
		t.Fatalf("at the timeout: unknown=%v lost=%d anomaly=%v, %v", unknown.LossUnknown, unknown.Lost, unknown.LossAnomaly, err)
	}

	late := now.Add(testTimeout + testResend)
	out := receive(t, "opener after the unknown loss", b, late, opener)
	if out.Lost != 1 || out.LossUnknown || out.LossAnomaly {
		t.Fatalf("opener after the unknown loss: lost=%d unknown=%v anomaly=%v; want 1 and neither", out.Lost, out.LossUnknown, out.LossAnomaly)
	}
	ticked, err := b.Tick(late.Add(testTimeout))
	if err != nil || ticked.Lost != 0 || ticked.LossUnknown || ticked.LossAnomaly {
		t.Fatalf("Tick after the count was read: lost=%d unknown=%v anomaly=%v, %v", ticked.Lost, ticked.LossUnknown, ticked.LossAnomaly, err)
	}

	// Two of four records of the new epoch are lost.
	toB = sealData(t, a, 4)
	receive(t, "data to the responder", b, late, toB[1])
	receive(t, "data to the responder", b, late, toB[3])
	atB, _ := lossRekey(t, a, b, late.Add(2*testTimeout))
	if atB.Lost != 2 || atB.LossUnknown || atB.LossAnomaly {
		t.Fatalf("next rekey: lost %d unknown=%v anomaly=%v; want 2 lost", atB.Lost, atB.LossUnknown, atB.LossAnomaly)
	}
}
