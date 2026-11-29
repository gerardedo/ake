// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"
)

// ExhaustDriverSendForTest places the current Driver at its last
// representable send count for the external Delivery integration test.
func ExhaustDriverSendForTest(l *Link) {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.current.drv
	d.sealMu.Lock()
	defer d.sealMu.Unlock()
	d.appSealed = math.MaxUint64
}

func TestDriverLifetimeApplicationCountAcrossRekeys(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	a.appSealed, b.appOpened = math.MaxUint64-2, math.MaxUint64-2
	requireData(t, a, b, now, "penultimate record")
	if atB, _ := lossRekey(t, a, b, now); atB.Lost != 0 || atB.LossAnomaly {
		t.Fatalf("penultimate count: lost %d, anomaly %v", atB.Lost, atB.LossAnomaly)
	}
	sealData(t, a, 1) // The final record is lost.
	for _, wantLost := range []uint64{1, 0} {
		next, err := a.NextSequence()
		if err != nil {
			t.Fatal(err)
		}
		frame, pos, err := a.SealNumbered(nil)
		if !errors.Is(err, ErrExhausted) || frame != nil || pos != (RecordPosition{}) {
			t.Fatalf("SealNumbered after the last record: %v, %v, %v", frame, pos, err)
		}
		if after, err := a.NextSequence(); err != nil || after != next || a.appSealed != math.MaxUint64 {
			t.Fatalf("refusal at sequence %d: next %d, count %d, error %v", next, after, a.appSealed, err)
		}
		atB, _ := lossRekey(t, a, b, now)
		if atB.Lost != wantLost || atB.LossAnomaly || atB.LossUnknown || b.reportedSent != math.MaxUint64 {
			t.Fatalf("opener: lost %d (want %d), anomaly %v, unknown %v, sent %d",
				atB.Lost, wantLost, atB.LossAnomaly, atB.LossUnknown, b.reportedSent)
		}
	}
	requireData(t, b, a, now, "reverse direction")
}

func TestDriverReceiveLifetimeApplicationCountAtPromotion(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	// The receiver can deliver one more record. The sender's count is one
	// lower so it can also supply an authenticated record beyond that limit.
	a.appSealed, b.appOpened = math.MaxUint64-2, math.MaxUint64-1
	requireData(t, a, b, now, "last delivery")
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
	frame, pos, err := a.SealNumbered([]byte("data ahead of the opener"))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := slices.Clone(frame)
	corrupt[len(corrupt)-1] ^= 1
	if out := dropped(t, "corrupt frame", b, now, corrupt, ErrAuthentication); out.Opened || b.recvEpoch != 0 {
		t.Fatalf("corrupt frame: opened %v, epoch %d", out.Opened, b.recvEpoch)
	}
	out := dropped(t, "first record of the next epoch", b, now, frame, ErrExhausted)
	if !out.Opened || out.OpenedAt != pos || out.Plaintext != nil || out.Event != DriverRekeyCompleted ||
		b.appOpened != math.MaxUint64 || b.cumPrev != math.MaxUint64 {
		t.Fatalf("exhausted receive: opened %v at %v, plaintext %q, event %v, counts %d and %d",
			out.Opened, out.OpenedAt, out.Plaintext, out.Event, b.appOpened, b.cumPrev)
	}
	receive(t, "responder's opener", a, now, one(t, "promotion", out))
	if replay := dropped(t, "same record again", b, now, frame, ErrReplay); replay.Opened {
		t.Fatal("replay opened")
	}
	// The opener still reports the peer's understated count as an anomaly.
	late := receive(t, "late opener", b, now, one(t, "reply", activated))
	if !late.LossAnomaly || late.Lost != 0 || late.LossUnknown {
		t.Fatalf("understated count: lost %d, anomaly %v, unknown %v", late.Lost, late.LossAnomaly, late.LossUnknown)
	}
}

// A count that goes backwards between two openers cannot come from a peer
// that follows the framing, whose count only grows. It is reported as an
// anomaly, and never as the number its difference to the earlier count
// would wrap to.
func TestDriverReportsACountBelowTheLastOneAsAnAnomaly(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	for _, frame := range sealData(t, a, 5) {
		receive(t, "data to the responder", b, now, frame)
	}
	if atB, _ := lossRekey(t, a, b, now); atB.Lost != 0 || atB.LossAnomaly {
		t.Fatalf("first rekey: lost %d anomaly=%v; want neither", atB.Lost, atB.LossAnomaly)
	}

	// The peer's count falls from 5 to 3, and nothing more was opened here.
	a.sealMu.Lock()
	a.appSealed = 3
	a.sealMu.Unlock()
	atB, atA := lossRekey(t, a, b, now)
	if !atB.LossAnomaly || atB.Lost != 0 || atB.LossUnknown {
		t.Fatalf("a count below the last one: lost %d unknown=%v anomaly=%v; want an anomaly", atB.Lost, atB.LossUnknown, atB.LossAnomaly)
	}
	if atA.LossAnomaly || atA.Lost != 0 {
		t.Fatalf("initiator: lost %d anomaly=%v; want neither", atA.Lost, atA.LossAnomaly)
	}

	// The anomaly is the new point of reference: a count that grows from it
	// reports what was lost since.
	sealData(t, a, 2)
	if atB, _ := lossRekey(t, a, b, now); atB.Lost != 2 || atB.LossAnomaly {
		t.Fatalf("rekey after the anomaly: lost %d anomaly=%v; want 2 lost", atB.Lost, atB.LossAnomaly)
	}
}

// An epoch has one opener, and only the first record of that type in an
// epoch is read. A second one, which only a peer that does not follow the
// framing seals, reports nothing and does not move the counts the next
// report starts from.
func TestDriverIgnoresASecondOpenerInOneEpoch(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	toB := sealData(t, a, 4)
	receive(t, "data to the responder", b, now, toB[0])
	if atB, _ := lossRekey(t, a, b, now); atB.Lost != 3 {
		t.Fatalf("first rekey: lost %d, want 3", atB.Lost)
	}

	for _, count := range []uint64{9, 0} {
		var payload [epochCountSize]byte
		binary.BigEndian.PutUint64(payload[:], count)
		a.sealMu.Lock()
		second, err := a.seal(driverEpoch, payload[:])
		a.sealMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		out := receive(t, "a second opener", b, now, second)
		if !out.Opened || out.Delivered || out.Lost != 0 || out.LossAnomaly || out.LossUnknown {
			t.Fatalf("a second opener stating %d: opened=%v delivered=%v lost=%d anomaly=%v unknown=%v; want it ignored",
				count, out.Opened, out.Delivered, out.Lost, out.LossAnomaly, out.LossUnknown)
		}
	}

	// One more record is sealed and lost; the next rekey reports that one
	// and nothing else.
	sealData(t, a, 1)
	if atB, _ := lossRekey(t, a, b, now); atB.Lost != 1 || atB.LossAnomaly {
		t.Fatalf("rekey after the second opener: lost %d anomaly=%v; want 1 lost", atB.Lost, atB.LossAnomaly)
	}
}
