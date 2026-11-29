// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
)

const (
	testResend  = time.Second
	testTimeout = 30 * time.Second
)

var driverEpochStart = time.Unix(1_800_000_000, 0)

// testDrivers returns the initiator's and the responder's Driver of a fresh
// Channel pair.
func testDrivers(t *testing.T) (*Driver, *Driver) {
	t.Helper()
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	opts := DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout, AAD: []byte("channel-7")}
	a, err := NewDriver(chA, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewDriver(chB, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Zero)
	t.Cleanup(b.Zero)
	return a, b
}

// one requires out to hold exactly one record to send and returns it.
func one(t *testing.T, what string, out DriverOutput) []byte {
	t.Helper()
	if len(out.Send) != 1 {
		t.Fatalf("%s: %d records to send, want 1", what, len(out.Send))
	}
	return out.Send[0]
}

// receive passes wire to d and requires it to open.
func receive(t *testing.T, what string, d *Driver, now time.Time, wire []byte) DriverOutput {
	t.Helper()
	out, err := d.Receive(now, wire)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	if out.Dropped != nil {
		t.Fatalf("%s: dropped: %v", what, out.Dropped)
	}
	return out
}

// dropped passes wire to d and requires the call to succeed and the record to
// be dropped for the reason want, with nothing delivered.
func dropped(t *testing.T, what string, d *Driver, now time.Time, wire []byte, want error) DriverOutput {
	t.Helper()
	out, err := d.Receive(now, wire)
	if err != nil {
		t.Fatalf("%s: Receive = %v, want a nil error and a dropped record", what, err)
	}
	if !errors.Is(out.Dropped, want) {
		t.Fatalf("%s: dropped for %v, want %v", what, out.Dropped, want)
	}
	if out.Delivered {
		t.Fatalf("%s: a dropped record was delivered", what)
	}
	return out
}

// requireData requires a data record sealed by from to be delivered by to.
func requireData(t *testing.T, from, to *Driver, now time.Time, payload string) {
	t.Helper()
	wire, err := from.Seal([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	out := receive(t, "data record", to, now, wire)
	if !out.Delivered || string(out.Plaintext) != payload || len(out.Send) != 0 {
		t.Fatalf("data record delivered=%v %q with %d records to send, want %q", out.Delivered, out.Plaintext, len(out.Send), payload)
	}
}

func requireDriverEpochs(t *testing.T, d *Driver, want uint32) {
	t.Helper()
	send, err := d.Epoch()
	if err != nil {
		t.Fatal(err)
	}
	receive, err := d.ReceiveEpoch()
	if err != nil {
		t.Fatal(err)
	}
	if send != want || receive != want {
		t.Fatalf("send epoch %d, receive epoch %d; want both %d", send, receive, want)
	}
}

// A rekey over a path that loses nothing takes four records: confirmation,
// reply, and the first record of the new epoch in each direction. Data flows
// before, during and after.
func TestDriverRekeyWithoutLoss(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	requireData(t, a, b, now, "before, to responder")
	requireData(t, b, a, now, "before, to initiator")

	freshA, freshB := testSessions(t)
	if !a.Wake().IsZero() || !b.Wake().IsZero() {
		t.Fatalf("idle Drivers ask to be woken at %v and %v", a.Wake(), b.Wake())
	}
	if out, err := b.AddHandshake(now, freshB); err != nil || len(out.Send) != 0 || b.Wake().IsZero() {
		t.Fatalf("AddHandshake = %d records, wake %v, %v; want none, a wake time and no error", len(out.Send), b.Wake(), err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Rekeying() || a.Wake() != now.Add(testResend) {
		t.Fatalf("after StartRekey: rekeying=%v wake=%v", a.Rekeying(), a.Wake())
	}
	requireData(t, a, b, now, "during, to responder")

	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	if replied.Delivered || replied.Event != DriverNoEvent || !b.Rekeying() {
		t.Fatalf("confirmation: delivered=%v event=%v rekeying=%v", replied.Delivered, replied.Event, b.Rekeying())
	}
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	if activated.Event != DriverNoEvent || !a.Rekeying() {
		t.Fatalf("reply: event=%v rekeying=%v; the initiator still waits for the responder", activated.Event, a.Rekeying())
	}
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if followed.Event != DriverRekeyCompleted || b.Rekeying() {
		t.Fatalf("initiator's first record: event=%v rekeying=%v", followed.Event, b.Rekeying())
	}
	done := receive(t, "responder's first record", a, now, one(t, "initiator's first record", followed))
	if done.Event != DriverRekeyCompleted || a.Rekeying() || len(done.Send) != 0 || !a.Wake().IsZero() {
		t.Fatalf("responder's first record: event=%v rekeying=%v send=%d wake=%v", done.Event, a.Rekeying(), len(done.Send), a.Wake())
	}
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
	requireData(t, a, b, now, "after, to responder")
	requireData(t, b, a, now, "after, to initiator")

	// A second rekey follows the same way.
	nextA, nextB := testSessions(t)
	driveRekey(t, a, b, now, nextA, nextB)
	requireDriverEpochs(t, a, 2)
	requireDriverEpochs(t, b, 2)
}

// driveRekey runs one rekey with nothing lost.
func driveRekey(t *testing.T, a, b *Driver, now time.Time, freshA, freshB *ake.Session) {
	t.Helper()
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	done := receive(t, "responder's first record", a, now, one(t, "initiator's first record", followed))
	if done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}
}

// A confirmation that arrives before its handshake is kept, and answered as
// soon as the handshake is added. A second early confirmation with a lower
// attempt number does not take its place.
func TestDriverKeepsEarlyConfirmation(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart

	// The first attempt's handshake never arrives, and the initiator
	// withdraws it. Its confirmation arrives late, after the second's.
	firstA, firstB := testSessions(t)
	firstB.Zero()
	first, err := a.StartRekey(now, firstA)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := a.Tick(now.Add(testTimeout)); err != nil || out.Event != DriverRekeyAborted {
		t.Fatalf("Tick at the timeout = %v, %v; want DriverRekeyAborted", out.Event, err)
	}
	now = now.Add(testTimeout)

	secondA, secondB := testSessions(t)
	second, err := a.StartRekey(now, secondA)
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "early confirmation", b, now, one(t, "second StartRekey", second)); len(out.Send) != 0 {
		t.Fatal("the responder answered a confirmation before its handshake")
	}
	if !b.keptLive || b.kept.Attempt != 2 {
		t.Fatalf("kept=%v attempt=%d, want the second attempt's confirmation", b.keptLive, b.kept.Attempt)
	}
	if out := receive(t, "late confirmation of the withdrawn attempt", b, now, one(t, "first StartRekey", first)); len(out.Send) != 0 {
		t.Fatal("the responder answered the withdrawn attempt")
	}
	if b.kept.Attempt != 2 {
		t.Fatalf("a lower attempt replaced the kept confirmation: attempt %d", b.kept.Attempt)
	}

	added, err := b.AddHandshake(now, secondB)
	if err != nil {
		t.Fatal(err)
	}
	if b.keptLive {
		t.Fatal("the kept confirmation was not released when it matched")
	}
	activated := receive(t, "reply", a, now, one(t, "AddHandshake", added))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}
}

// The initiator resends its confirmation at each interval until the reply
// verifies, and the responder answers every copy with the same reply, so a
// lost confirmation and a lost reply are both recovered.
func TestDriverResendsConfirmationUntilTheReplyVerifies(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartRekey(now, freshA); err != nil { // this confirmation is lost
		t.Fatal(err)
	}
	if out, err := a.Tick(now.Add(testResend / 2)); err != nil || len(out.Send) != 0 {
		t.Fatalf("Tick before the interval sent %d records, %v", len(out.Send), err)
	}

	now = now.Add(testResend)
	resent, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	lostReply := receive(t, "resent confirmation", b, now, one(t, "first resend", resent))
	one(t, "reply to the resent confirmation", lostReply) // lost on its way back

	now = now.Add(testResend)
	resent, err = a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	again := receive(t, "second resent confirmation", b, now, one(t, "second resend", resent))
	activated := receive(t, "reply", a, now, one(t, "repeat of the confirmation", again))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}
}

// An attempt whose reply never verifies is withdrawn at the timeout. The
// responder, left committed, is released by the confirmation of the next
// attempt.
func TestDriverAbortsAtTimeoutAndNextAttemptSupersedes(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	firstA, firstB := testSessions(t)
	if _, err := b.AddHandshake(now, firstB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, firstA)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, "confirmation", b, now, one(t, "StartRekey", started)) // the reply is lost for good
	if !b.Rekeying() {
		t.Fatal("the responder is not committed")
	}
	other, _ := testSessions(t)
	if _, err := a.StartRekey(now, other); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("StartRekey during an attempt = %v, want ErrRekeyState", err)
	}
	if _, err := other.Binding(); err != nil {
		t.Fatalf("a refused StartRekey consumed its Session: %v", err)
	}

	now = now.Add(testTimeout)
	out, err := a.Tick(now)
	if err != nil || out.Event != DriverRekeyAborted || a.Rekeying() || !a.Wake().IsZero() {
		t.Fatalf("Tick at the timeout = event %v, rekeying %v, wake %v, %v", out.Event, a.Rekeying(), a.Wake(), err)
	}
	requireData(t, a, b, now, "the old epoch still works")
	requireData(t, b, a, now, "in both directions")

	secondA, secondB := testSessions(t)
	driveRekey(t, a, b, now, secondA, secondB)
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
}

// The initiator retransmits the same first record of the new epoch until the
// responder has followed.
func TestDriverRetransmitsInitiatorFirstRecord(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	first := one(t, "reply", activated) // lost

	now = now.Add(testResend)
	resent, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one(t, "Tick", resent), first) {
		t.Fatal("the retransmission is not the same record")
	}
	followed := receive(t, "retransmitted first record", b, now, resent.Send[0])
	if followed.Event != DriverRekeyCompleted {
		t.Fatalf("responder event %v", followed.Event)
	}
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("initiator event %v", done.Event)
	}
}

// While the responder has not followed, the initiator retransmits its first
// record of the new epoch at every resend interval, counted from the timers
// that last sent it: timers that run a nanosecond before the interval has
// passed send nothing, those that run at it send the same bytes once, and
// so on up to the last interval before the rekey timeout, at which the
// Driver requires a rebuild and sends nothing.
func TestDriverInitiatorRetransmitsItsFirstRecordEveryResendIntervalUntilThePeerFollows(t *testing.T) {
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
	replied := receive(t, "confirmation", b, start, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, start, one(t, "confirmation", replied))
	first := one(t, "reply", activated) // lost, and so is every copy
	intervals := int(testTimeout / testResend)
	for k := 1; k < intervals; k++ {
		at := start.Add(time.Duration(k) * testResend)
		if out, err := a.Tick(at.Add(-time.Nanosecond)); err != nil || len(out.Send) != 0 {
			t.Fatalf("Tick a nanosecond before %d resend intervals after the reply sent %d frames, %v; the first record was last sent %v before", k, len(out.Send), err, testResend-time.Nanosecond)
		}
		out, err := a.Tick(at)
		if err != nil || len(out.Send) != 1 || !bytes.Equal(out.Send[0], first) {
			t.Fatalf("Tick %d resend intervals after the reply sent %d frames, %v; want the first record of the new epoch, as the same bytes, once", k, len(out.Send), err)
		}
		if wake := a.Wake(); !wake.Equal(at.Add(testResend)) {
			t.Fatalf("after the retransmission %d resend intervals after the reply, Wake is %v later; want one resend interval", k, wake.Sub(at))
		}
	}
	if out, err := a.Tick(start.Add(testTimeout)); err != nil || out.Event != DriverRebuildRequired || len(out.Send) != 0 {
		t.Fatalf("Tick one rekey timeout after the reply = event %v, %d frames, %v; want DriverRebuildRequired and nothing sent", out.Event, len(out.Send), err)
	}
}

// The responder's first record of the new epoch is lost and the responder
// sends nothing else. The initiator's retransmitted first record is refused
// by the responder as a replay, and the responder answers that refusal with
// its own kept record, at most once per interval. That completes the
// initiator.
func TestDriverResponderAnswersRetransmissionWithItsFirstRecord(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	responderFirst := one(t, "follow", followed) // lost

	// Within the interval the responder does not answer again.
	if early := dropped(t, "replay within the interval", b, now, activated.Send[0], ErrReplay); len(early.Send) != 0 {
		t.Fatalf("replay within the interval drew %d records, want none", len(early.Send))
	}

	now = now.Add(testResend)
	resent, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	// The record is dropped as a replay, and the same output carries the
	// answer: an application that skipped a dropped record's output would
	// never send it.
	answer := dropped(t, "retransmitted first record on a responder that followed", b, now, one(t, "Tick", resent), ErrReplay)
	if !bytes.Equal(one(t, "answer to the retransmission", answer), responderFirst) {
		t.Fatal("the responder did not answer with its kept first record")
	}
	if done := receive(t, "responder's first record", a, now, answer.Send[0]); done.Event != DriverRekeyCompleted {
		t.Fatalf("initiator event %v", done.Event)
	}
	requireDriverEpochs(t, a, 1)

	// One timeout after it followed, the responder stops keeping the record.
	if b.first == nil {
		t.Fatal("the responder dropped its first record early")
	}
	if _, err := b.Tick(now.Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if b.first != nil {
		t.Fatal("the responder still keeps its first record after a quiet timeout")
	}
}

// The responder answers the initiator's retransmitted first record also when
// its replay window has moved past that record: the initiator has sealed
// more records in the new epoch than the window holds, all of which opened,
// and the retransmission is then refused as too old and not as a replay.
func TestDriverResponderAnswersARetransmissionItsWindowHasMovedPast(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	responderFirst := one(t, "follow", followed) // lost

	for _, frame := range sealData(t, a, DefaultReplayWindow+1) {
		if out := receive(t, "data of the new epoch", b, now, frame); !out.Delivered || len(out.Send) != 0 {
			t.Fatalf("data of the new epoch: delivered=%v with %d records to send", out.Delivered, len(out.Send))
		}
	}

	now = now.Add(testResend)
	resent, err := a.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	answer := dropped(t, "retransmitted first record below the replay window", b, now, one(t, "Tick", resent), ErrTooOld)
	if !bytes.Equal(one(t, "answer to the retransmission", answer), responderFirst) {
		t.Fatal("the responder did not answer with its kept first record")
	}
	if done := receive(t, "responder's first record", a, now, answer.Send[0]); done.Event != DriverRekeyCompleted {
		t.Fatalf("initiator event %v", done.Event)
	}
}

// The initiator's rekey is complete when a record of the responder's new
// epoch opens, and not when one of the old epoch does. The initiator's first
// record of the new epoch is lost here and the responder goes on sealing in
// the old epoch: the initiator delivers that data, goes on resending its
// first record, and requires a rebuild one rekey timeout after the reply.
func TestDriverInitiatorDoesNotCompleteARekeyOnAnOldEpochRecord(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	first := one(t, "reply", activated) // lost
	if activated.Event != DriverNoEvent || !a.Rekeying() {
		t.Fatalf("reply: event=%v rekeying=%v; want no event and the rekey still running", activated.Event, a.Rekeying())
	}

	old, err := b.Seal([]byte("old epoch"))
	if err != nil {
		t.Fatal(err)
	}
	out := receive(t, "old-epoch data", a, now, old)
	if !out.Delivered || out.Event != DriverNoEvent || !a.Rekeying() {
		t.Fatalf("an old-epoch record while the initiator waits for the responder to follow: delivered=%v event=%v rekeying=%v; want it delivered, no event, and the rekey still running", out.Delivered, out.Event, a.Rekeying())
	}
	if receiving, err := a.ReceiveEpoch(); err != nil || receiving != 0 {
		t.Fatalf("ReceiveEpoch after the old-epoch record = %d, %v; want 0", receiving, err)
	}

	resent, err := a.Tick(now.Add(testResend))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(one(t, "Tick one resend interval on", resent), first) {
		t.Fatal("the initiator did not resend its first record after the old-epoch record")
	}
	late, err := a.Tick(now.Add(testTimeout))
	if err != nil || late.Event != DriverRebuildRequired {
		t.Fatalf("Tick one rekey timeout after the reply = event %v, %v; want DriverRebuildRequired", late.Event, err)
	}
}

// An initiator whose rekey completed on a record that was not the
// responder's opener has one timer left: the rekey timeout after which the
// loss it cannot count is reported. Wake names that time, and the Tick at it
// makes the report.
func TestDriverInitiatorWakesForAnOpenerThatDoesNotArrive(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	one(t, "follow", followed) // the responder's opener, lost

	data := sealData(t, b, 1)
	done := receive(t, "data of the responder's new epoch", a, now, data[0])
	if done.Event != DriverRekeyCompleted || !done.Delivered || done.LossUnknown {
		t.Fatalf("data of the responder's new epoch: event=%v delivered=%v unknown=%v", done.Event, done.Delivered, done.LossUnknown)
	}
	if wake := a.Wake(); !wake.Equal(now.Add(testTimeout)) {
		t.Fatalf("the initiator's wake time is %v after the record; want %v, when the missing opener is reported", wake.Sub(now), testTimeout)
	}
	if out, err := a.Tick(now.Add(testTimeout)); err != nil || !out.LossUnknown {
		t.Fatalf("Tick at the wake time: unknown=%v, %v", out.LossUnknown, err)
	}
	if wake := a.Wake(); !wake.IsZero() {
		t.Fatalf("after the report the initiator still asks to be woken, %v after the record", wake.Sub(now))
	}
}

// If the responder never follows, the initiator reports that the pair must be
// rebuilt, and every later call that needs the pair says so.
func TestDriverReportsRebuildWhenResponderNeverFollows(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	receive(t, "reply", a, now, one(t, "confirmation", replied)) // nothing reaches the responder again

	out, err := a.Tick(now.Add(testTimeout))
	if err != nil || out.Event != DriverRebuildRequired {
		t.Fatalf("Tick at the timeout = %v, %v; want DriverRebuildRequired", out.Event, err)
	}
	if _, err := a.Seal([]byte("x")); !errors.Is(err, ErrRebuildRequired) {
		t.Errorf("Seal = %v, want ErrRebuildRequired", err)
	}
	if _, err := a.Receive(now, nil); !errors.Is(err, ErrRebuildRequired) {
		t.Errorf("Receive = %v, want ErrRebuildRequired", err)
	}
	if _, err := a.Tick(now); !errors.Is(err, ErrRebuildRequired) {
		t.Errorf("Tick = %v, want ErrRebuildRequired", err)
	}
	next, _ := testSessions(t)
	if _, err := a.StartRekey(now, next); !errors.Is(err, ErrRebuildRequired) {
		t.Errorf("StartRekey = %v, want ErrRebuildRequired", err)
	}
	if _, err := a.AddHandshake(now, next); !errors.Is(err, ErrRebuildRequired) {
		t.Errorf("AddHandshake = %v, want ErrRebuildRequired", err)
	}
	// The accessors still answer: the epochs for a log line, and no rekey and
	// no timer for a Driver that can make no progress.
	if send, err := a.Epoch(); err != nil || send != 1 {
		t.Errorf("Epoch = %d, %v; want 1", send, err)
	}
	if receive, err := a.ReceiveEpoch(); err != nil || receive != 0 {
		t.Errorf("ReceiveEpoch = %d, %v; want 0", receive, err)
	}
	if a.Rekeying() || !a.Wake().IsZero() {
		t.Errorf("after a rebuild was reported: rekeying=%v wake=%v", a.Rekeying(), a.Wake())
	}
	// The number the next record would have had is past the record that
	// opened the epoch the Driver activated.
	if sequence, err := a.NextSequence(); err != nil || sequence == 0 {
		t.Errorf("NextSequence = %d, %v; want the number after the epoch's first record and no error", sequence, err)
	}
}

// The rekey timeout for the responder to follow runs from the reply and not
// from StartRekey: a reply that arrives a third of the timeout after the
// start leaves the initiator waiting when the timeout has passed since the
// start, and one nanosecond before it has passed since the reply, and the
// rebuild is reported when it has.
func TestDriverWaitsOneTimeoutFromTheReplyForTheResponderToFollow(t *testing.T) {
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
	replied := start.Add(testTimeout / 3)
	reply := receive(t, "confirmation", b, replied, one(t, "StartRekey", started))
	receive(t, "reply", a, replied, one(t, "confirmation", reply)) // nothing reaches the responder again

	for _, at := range []time.Time{start.Add(testTimeout), replied.Add(testTimeout - time.Nanosecond)} {
		out, err := a.Tick(at)
		if err != nil || out.Event != DriverNoEvent || !a.Rekeying() {
			t.Fatalf("Tick %v after the start and %v after the reply = %v, %v, rekeying=%v; want the initiator still waiting for the responder",
				at.Sub(start), at.Sub(replied), out.Event, err, a.Rekeying())
		}
	}
	if wake := a.Wake(); wake.After(replied.Add(testTimeout)) {
		t.Fatalf("the initiator is next due %v after the reply, later than the timeout it waits", wake.Sub(replied))
	}
	out, err := a.Tick(replied.Add(testTimeout))
	if err != nil || out.Event != DriverRebuildRequired {
		t.Fatalf("Tick one timeout after the reply = %v, %v; want DriverRebuildRequired", out.Event, err)
	}
}

// Candidates that no confirmation names are destroyed at the responder's
// timeout; a committed responder keeps its commitment.
func TestDriverResponderDestroysUnnamedCandidates(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	_, orphan := testSessions(t)
	added, err := b.AddHandshake(now, orphan)
	if err != nil {
		t.Fatal(err)
	}
	if len(added.Send) != 0 || b.Wake() != now.Add(testTimeout) || len(b.ch.candidates) != 1 {
		t.Fatalf("wake %v, %d candidates", b.Wake(), len(b.ch.candidates))
	}
	if _, err := b.Tick(now.Add(testTimeout - time.Nanosecond)); err != nil || len(b.ch.candidates) != 1 {
		t.Fatalf("the candidate was destroyed before the timeout: %v", err)
	}
	if _, err := b.Tick(now.Add(testTimeout)); err != nil || len(b.ch.candidates) != 0 || !b.Wake().IsZero() {
		t.Fatalf("after the timeout: %d candidates, wake %v, %v", len(b.ch.candidates), b.Wake(), err)
	}

	now = now.Add(testTimeout)
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	if _, err := b.Tick(now.Add(10 * testTimeout)); err != nil || !b.Rekeying() || !b.Wake().IsZero() {
		t.Fatalf("a committed responder timed out: rekeying=%v wake=%v %v", b.Rekeying(), b.Wake(), err)
	}
}

// Calls made on the wrong role are refused without consuming the Session,
// and each role refuses the control frame that only it sends.
func TestDriverRoles(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.StartRekey(now, freshB); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("StartRekey on the responder = %v, want ake.ErrUsage", err)
	}
	if _, err := a.AddHandshake(now, freshA); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("AddHandshake on the initiator = %v, want ake.ErrUsage", err)
	}
	for name, session := range map[string]*ake.Session{"initiator's": freshA, "responder's": freshB} {
		if _, err := session.Binding(); err != nil {
			t.Fatalf("the refused call consumed the %s Session: %v", name, err)
		}
	}

	// A confirmation sent to the initiator, and a reply sent to the
	// responder, are frames neither role ever receives: a reflection, or a
	// peer that is not following the framing.
	strayConfirmation := controlFrame(controlConfirmation, RekeyConfirmation{Epoch: 1, Attempt: 1})
	if out := dropped(t, "confirmation on the initiator", a, now, strayConfirmation, ErrMalformed); len(out.Send) != 0 || a.Rekeying() {
		t.Fatal("the initiator acted on a confirmation")
	}
	strayReply := controlFrame(controlReply, RekeyConfirmation{Epoch: 1, Attempt: 1})
	if out := dropped(t, "reply on the responder", b, now, strayReply, ErrMalformed); len(out.Send) != 0 || b.Rekeying() {
		t.Fatal("the responder acted on a reply")
	}
}

// Application data survives the framing exactly, including an empty
// plaintext. A record of an unknown type, or with no type, opened and is
// dropped as not a Driver record, which is neither a failure of the call nor
// the malformed encoding of a record that never authenticated. A record
// sealed under other associated data does not open.
func TestDriverFraming(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	for _, payload := range [][]byte{nil, {0x00}, {0x01}, {0x03, 0xff}, bytes.Repeat([]byte{0xab}, 4096)} {
		wire, err := a.Seal(payload)
		if err != nil {
			t.Fatal(err)
		}
		out := receive(t, "data", b, now, wire)
		if !out.Delivered || !bytes.Equal(out.Plaintext, payload) {
			t.Fatalf("payload % x delivered=%v as % x", payload, out.Delivered, out.Plaintext)
		}
	}

	a.sealMu.Lock()
	unknown, err := a.seal(0x7f, []byte("x"))
	a.sealMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if out := dropped(t, "unknown type", b, now, unknown, ErrDriverRecord); errors.Is(out.Dropped, ErrMalformed) {
		t.Fatal("ErrDriverRecord matches ErrMalformed")
	}
	// The record opened, so it holds its place in the replay window.
	dropped(t, "unknown type, again", b, now, unknown, ErrReplay)
	untyped, err := a.ch.Seal(nil, a.aad)
	if err != nil {
		t.Fatal(err)
	}
	dropped(t, "record without a type", b, now, recordFrame(untyped), ErrDriverRecord)
	foreign, err := a.ch.Seal([]byte{driverData, 'x'}, []byte("other associated data"))
	if err != nil {
		t.Fatal(err)
	}
	dropped(t, "record under other associated data", b, now, recordFrame(foreign), ErrAuthentication)

	// A sealed record of a reserved type that carries a well-formed rekey
	// value is an unknown type like any other and starts nothing.
	for _, reserved := range []byte{0x01, 0x02} {
		a.sealMu.Lock()
		sealed, err := a.seal(reserved, make([]byte, RekeyConfirmationSize))
		a.sealMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if out := dropped(t, "reserved record type", b, now, sealed, ErrDriverRecord); len(out.Send) != 0 || b.Rekeying() {
			t.Fatalf("reserved type %#x drew %d frames, rekeying=%v", reserved, len(out.Send), b.Rekeying())
		}
	}

	// Frames nobody sealed: decided before anything is authenticated.
	bare, err := a.ch.Seal([]byte{driverData, 'x'}, a.aad)
	if err != nil {
		t.Fatal(err)
	}
	for name, frame := range map[string][]byte{
		"empty frame":                  {},
		"unknown frame kind":           {0x02, 1, 2, 3},
		"a bare Channel record":        bare,
		"record frame with no record":  {frameRecord},
		"record frame that is not one": append([]byte{frameRecord}, "not a record"...),
		"short control frame":          {frameControl, controlConfirmation, 1, 2, 3},
		"long control frame":           append(controlFrame(controlConfirmation, RekeyConfirmation{}), 0),
		"control frame, bad direction": append([]byte{frameControl, 0x02}, make([]byte, RekeyConfirmationSize)...),
	} {
		dropped(t, name, b, now, frame, ErrMalformed)
	}
	requireData(t, a, b, now, "the channel still works")
}

// recordFrame returns a Channel record as the Driver frames it.
func recordFrame(wire []byte) []byte {
	return append([]byte{frameRecord}, wire...)
}

// An unknown record type that is the first record to open on the next epoch
// is still a record of that epoch: the responder follows on it, and the
// output that reports the drop also carries the event and the record to send.
func TestDriverFollowsOnAnUnknownRecordType(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	receive(t, "reply", a, now, one(t, "confirmation", replied))
	a.sealMu.Lock()
	unknown, err := a.seal(0x7f, nil)
	a.sealMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	out := dropped(t, "unknown type on the new epoch", b, now, unknown, ErrDriverRecord)
	if out.Event != DriverRekeyCompleted || len(out.Send) != 1 {
		t.Fatalf("event %v with %d records to send; want the responder to follow", out.Event, len(out.Send))
	}
	if done := receive(t, "responder's first record", a, now, out.Send[0]); done.Event != DriverRekeyCompleted {
		t.Fatalf("initiator event %v", done.Event)
	}
}

// A refused StartRekey or AddHandshake returns an empty output beside its
// error, so that nothing in it can be acted on by mistake.
func TestDriverRefusedCallsReturnAnEmptyOutput(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartRekey(now, freshA); err != nil {
		t.Fatal(err)
	}
	empty := func(out DriverOutput) bool {
		return out.Plaintext == nil && !out.Delivered && out.Send == nil && out.Event == DriverNoEvent && out.Dropped == nil
	}
	nextA, nextB := testSessions(t)
	if out, err := a.StartRekey(now, nextA); !errors.Is(err, ErrRekeyState) || !empty(out) {
		t.Fatalf("StartRekey during an attempt = %+v, %v; want an empty output and ErrRekeyState", out, err)
	}
	if out, err := a.AddHandshake(now, nextA); !errors.Is(err, ake.ErrUsage) || !empty(out) {
		t.Fatalf("AddHandshake on the initiator = %+v, %v; want an empty output and ake.ErrUsage", out, err)
	}
	if out, err := b.StartRekey(now, nextB); !errors.Is(err, ake.ErrUsage) || !empty(out) {
		t.Fatalf("StartRekey on the responder = %+v, %v; want an empty output and ake.ErrUsage", out, err)
	}
	// The timers the refused calls did not touch are still reported.
	if a.Wake() != now.Add(testResend) || b.Wake() != now.Add(testTimeout) {
		t.Fatalf("wake after refused calls: initiator %v, responder %v", a.Wake(), b.Wake())
	}
}

func TestDriverOptionsNilAndZero(t *testing.T) {
	ch, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	for name, opts := range map[string]DriverOptions{
		"no resend interval":       {RekeyTimeout: time.Second},
		"negative resend interval": {ResendInterval: -1, RekeyTimeout: time.Second},
		"timeout equal to resend":  {ResendInterval: time.Second, RekeyTimeout: time.Second},
		"timeout below resend":     {ResendInterval: time.Second, RekeyTimeout: time.Millisecond},
	} {
		if d, err := NewDriver(ch, opts); !errors.Is(err, ake.ErrUsage) || d != nil {
			t.Errorf("%s: NewDriver = %v, %v; want ake.ErrUsage", name, d, err)
		}
	}
	good := DriverOptions{ResendInterval: time.Second, RekeyTimeout: time.Minute}
	if _, err := NewDriver(nil, good); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("NewDriver(nil) = %v, want ake.ErrUsage", err)
	}
	if _, err := ch.Seal(nil, nil); err != nil {
		t.Fatalf("a refused NewDriver disturbed the Channel: %v", err)
	}

	now := driverEpochStart
	for name, d := range map[string]*Driver{"nil": nil, "zero value": new(Driver)} {
		if _, err := d.Seal(nil); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.Seal = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.Receive(now, nil); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.Receive = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.Tick(now); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.Tick = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.StartRekey(now, nil); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.StartRekey = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.AddHandshake(now, nil); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.AddHandshake = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.Epoch(); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.Epoch = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.ReceiveEpoch(); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.ReceiveEpoch = %v, want ake.ErrUsage", name, err)
		}
		if _, err := d.NextSequence(); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s Driver.NextSequence = %v, want ake.ErrUsage", name, err)
		}
		if d.Rekeying() {
			t.Errorf("%s Driver reports a rekey", name)
		}
		if !d.Wake().IsZero() {
			t.Errorf("%s Driver asks to be woken", name)
		}
		d.Zero()
	}

	d, err := NewDriver(ch, good)
	if err != nil {
		t.Fatal(err)
	}
	d.Zero()
	d.Zero()
	if _, err := d.Seal(nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Seal after Zero = %v, want ErrClosed", err)
	}
	if _, err := d.Tick(now); !errors.Is(err, ErrClosed) {
		t.Errorf("Tick after Zero = %v, want ErrClosed", err)
	}
	if _, err := d.Receive(now, nil); !errors.Is(err, ErrClosed) {
		t.Errorf("Receive after Zero = %v, want ErrClosed", err)
	}
	if !d.Wake().IsZero() {
		t.Error("a zeroed Driver asks to be woken")
	}
	if _, err := NewDriver(ch, good); !errors.Is(err, ErrClosed) {
		t.Errorf("NewDriver on a zeroed Channel = %v, want ErrClosed", err)
	}
}

// A Driver zeroed in the middle of a rekey asks to be woken no more, at
// either end, although what it held for the rekey had timers of its own (the
// initiator's attempt, the responder's candidate): Wake is the zero time
// after Zero, and Tick then reports ErrClosed.
func TestDriverWakeIsZeroAfterZeroMidRekey(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartRekey(now, freshA); err != nil {
		t.Fatal(err)
	}
	if !a.Rekeying() || a.Wake().IsZero() || b.Wake().IsZero() {
		t.Fatalf("mid-rekey: initiator rekeying %v, wake %v and %v", a.Rekeying(), a.Wake(), b.Wake())
	}
	for name, d := range map[string]*Driver{"initiator": a, "responder": b} {
		d.Zero()
		if wake := d.Wake(); !wake.IsZero() {
			t.Errorf("the %s zeroed mid-rekey asks to be woken at %v", name, wake)
		}
		if _, err := d.Tick(now.Add(testTimeout)); !errors.Is(err, ErrClosed) {
			t.Errorf("Tick on the %s zeroed mid-rekey = %v, want ErrClosed", name, err)
		}
	}
}

// testPendingHandshake returns the initiator's Session of a fresh handshake
// and the responder's PendingSession for it, before any record has opened.
func testPendingHandshake(t *testing.T) (*ake.Session, *ake.PendingSession) {
	t.Helper()
	a := testIdentityFromByte(t, 0xa1)
	b := testIdentityFromByte(t, 0xb2)
	var err error
	t.Cleanup(a.Zero)
	t.Cleanup(b.Zero)
	params := ake.SignParams{Context: "record-test-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0).UTC()}
	spk, err := b.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(spk.Zero)
	otks, err := b.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ake.NewBundle(b, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: b.Public(),
		Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := otks[0].Public()
	otk, err := record.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	const appInfo = "record-test-session-v1"
	initiator, initial, err := ake.Initiate(a, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: appInfo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiator.Zero)
	store := &memoryStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otks[0].ID(): otks[0]}}
	pending, err := ake.Accept(context.Background(), b, spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: a.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pending.Zero)
	return initiator, pending
}

// The purpose of a handshake travels in its first record, authenticated by
// the handshake's own key, and the Session it yields is the one a rekey or a
// new Channel consumes.
func TestHandshakePurposeRoundTrip(t *testing.T) {
	for _, purpose := range []HandshakePurpose{PurposeNewChannel, PurposeRekey} {
		initiator, pending := testPendingHandshake(t)
		nonce, ciphertext, err := SealHandshakePurpose(initiator, purpose)
		if err != nil {
			t.Fatal(err)
		}
		responder, got, err := OpenHandshakePurpose(pending, nonce, ciphertext)
		if err != nil || got != purpose {
			t.Fatalf("OpenHandshakePurpose = %v, %v; want %v", got, err, purpose)
		}
		a, err := NewChannel(initiator, ChannelOptions{})
		if err != nil {
			t.Fatal(err)
		}
		b, err := NewChannel(responder, ChannelOptions{})
		if err != nil {
			t.Fatal(err)
		}
		exchangeCurrentEpochRecords(t, a, b)
		a.Zero()
		b.Zero()
	}
	if PurposeRekey.String() != "rekey" || PurposeNewChannel.String() != "new channel" || HandshakePurpose(9).String() != "HandshakePurpose(9)" {
		t.Error("HandshakePurpose.String")
	}
}

func TestHandshakePurposeRefusals(t *testing.T) {
	initiator, pending := testPendingHandshake(t)
	if _, _, err := SealHandshakePurpose(nil, PurposeRekey); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("SealHandshakePurpose(nil) = %v, want ake.ErrUsage", err)
	}
	if _, _, err := SealHandshakePurpose(initiator, 0); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("SealHandshakePurpose with no purpose = %v, want ake.ErrUsage", err)
	}
	if _, _, err := OpenHandshakePurpose(nil, nil, nil); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("OpenHandshakePurpose(nil) = %v, want ake.ErrUsage", err)
	}

	// A first record that is not a purpose record does not open, because the
	// associated data differs, and the pending session can still be opened
	// by the real one.
	nonce, ciphertext, err := initiator.Seal([]byte{byte(PurposeRekey)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenHandshakePurpose(pending, nonce, ciphertext); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a record under other associated data = %v, want ake.ErrAuthentication", err)
	}
	nonce, ciphertext, err = SealHandshakePurpose(initiator, PurposeRekey)
	if err != nil {
		t.Fatal(err)
	}
	session, purpose, err := OpenHandshakePurpose(pending, nonce, ciphertext)
	if err != nil || purpose != PurposeRekey {
		t.Fatalf("the purpose record after a failed open = %v, %v", purpose, err)
	}
	session.Zero()

	// A record under the purpose label that carries anything but one known
	// byte is malformed, and the Session it promoted is not handed out.
	for _, plaintext := range [][]byte{nil, {0x00}, {0x7f}, {byte(PurposeRekey), 0x00}} {
		initiator, pending := testPendingHandshake(t)
		nonce, ciphertext, err := initiator.Seal(plaintext, []byte(handshakePurposeLabel))
		if err != nil {
			t.Fatal(err)
		}
		session, _, err := OpenHandshakePurpose(pending, nonce, ciphertext)
		if !errors.Is(err, ErrMalformed) || session != nil {
			t.Errorf("purpose record % x = %v, %v; want ErrMalformed and no Session", plaintext, session, err)
		}
	}
}

// Driver calls may be made from several goroutines: data is sealed and
// received in both directions, and Tick and the accessors are called, while
// rekeys run. Each direction delivers in order, as a transport would.
func TestDriverConcurrentUse(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	var toB, toA sync.Mutex
	var stop atomic.Bool
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	report := func(err error) {
		select {
		case failures <- err:
		default:
		}
	}
	for _, direction := range []struct {
		order    *sync.Mutex
		from, to *Driver
	}{{&toB, a, b}, {&toA, b, a}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				direction.order.Lock()
				wire, err := direction.from.Seal([]byte("traffic"))
				if err == nil {
					var out DriverOutput
					out, err = direction.to.Receive(now, wire)
					if err == nil && out.Dropped != nil {
						err = fmt.Errorf("traffic record was dropped: %w", out.Dropped)
					}
					if err == nil && (!out.Delivered || string(out.Plaintext) != "traffic") {
						err = errors.New("traffic record was not delivered intact")
					}
				}
				direction.order.Unlock()
				if err != nil {
					report(err)
					return
				}
			}
		}()
	}
	for _, d := range []*Driver{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if _, err := d.Tick(now); err != nil {
					report(err)
					return
				}
				d.Rekeying()
				d.Wake()
				if _, err := d.Epoch(); err != nil {
					report(err)
					return
				}
			}
		}()
	}

	// Each step seals a record in one direction and delivers it in the
	// other, so it holds both directions for its duration; the traffic runs
	// between the steps.
	step := func(what string, call func() (DriverOutput, error)) DriverOutput {
		t.Helper()
		toB.Lock()
		toA.Lock()
		defer toA.Unlock()
		defer toB.Unlock()
		out, err := call()
		if err != nil {
			stop.Store(true)
			t.Fatalf("%s: %v", what, err)
		}
		return out
	}
	for round := range 8 {
		freshA, freshB := testSessions(t)
		step("AddHandshake", func() (DriverOutput, error) { return b.AddHandshake(now, freshB) })
		var done DriverOutput
		step("rekey", func() (DriverOutput, error) {
			out, err := a.StartRekey(now, freshA)
			// Each record of the exchange must open and must draw exactly
			// the next one, except the last, which draws nothing.
			for i, to := range []*Driver{b, a, b, a} {
				if err != nil {
					return out, err
				}
				if len(out.Send) != 1 {
					return out, fmt.Errorf("step %d of the exchange produced %d records, want 1", i, len(out.Send))
				}
				out, err = to.Receive(now, out.Send[0])
				if err == nil && out.Dropped != nil {
					err = fmt.Errorf("step %d of the exchange was dropped: %w", i, out.Dropped)
				}
			}
			done = out
			return done, err
		})
		if done.Event != DriverRekeyCompleted {
			stop.Store(true)
			t.Fatalf("round %d: rekey ended with %v", round, done.Event)
		}
	}
	stop.Store(true)
	wg.Wait()
	select {
	case err := <-failures:
		t.Fatalf("a concurrent call failed: %v", err)
	default:
	}
	requireDriverEpochs(t, a, 8)
	requireDriverEpochs(t, b, 8)
}

// simPacket is a record in flight in the lossy-network simulation.
type simPacket struct {
	due  int
	wire []byte
}

// simHandshake is the responder's half of a rekey handshake in flight.
type simHandshake struct {
	due     int
	session *ake.Session
}

// Two Drivers over a network that loses, duplicates, delays and reorders
// records, and delays or loses rekey handshakes, with data flowing both
// ways. The application does nothing but pass records and call Tick. Every
// attempt must end in a completed rekey or a clean abort, never in a
// rebuild; no data record may be delivered twice; and once the network is
// quiet both endpoints must be on the same epoch with no rekey in progress.
func TestDriverOverLossyNetwork(t *testing.T) {
	seeds := 12
	if testing.Short() {
		seeds = 3
	}
	for seed := range seeds {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			runDriverSimulation(t, uint64(seed), false)
		})
		// A responder with nothing of its own to send exercises the rule
		// that it answers the initiator's retransmission: nothing else it
		// sends would let the initiator follow.
		t.Run(fmt.Sprintf("seed=%d/quiet responder", seed), func(t *testing.T) {
			runDriverSimulation(t, uint64(seed), true)
		})
	}
}

func runDriverSimulation(t *testing.T, seed uint64, quietResponder bool) {
	const (
		steps    = 1500
		loss     = 0.25
		dup      = 0.10
		maxDelay = 3
		tick     = time.Second
	)
	rng := rand.New(rand.NewPCG(seed, 0x6472697665722d31))
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	opts := DriverOptions{ResendInterval: 2 * tick, RekeyTimeout: 80 * tick, AAD: []byte("sim")}
	a, err := NewDriver(chA, opts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewDriver(chB, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Zero()
	defer b.Zero()

	var toA, toB []simPacket
	var handshakes []simHandshake
	lossy := true
	step := 0
	now := func() time.Time { return driverEpochStart.Add(time.Duration(step) * tick) }
	send := func(queue *[]simPacket, records [][]byte) {
		for _, wire := range records {
			copies := 1
			if lossy && rng.Float64() < loss {
				copies = 0
			} else if lossy && rng.Float64() < dup {
				copies = 2
			}
			for range copies {
				delay := 1
				if lossy {
					delay += rng.IntN(maxDelay)
				}
				*queue = append(*queue, simPacket{due: step + delay, wire: wire})
			}
		}
	}
	seen := map[string]bool{}
	completedA, completedB, aborted := 0, 0, 0
	handle := func(name string, out DriverOutput, queue *[]simPacket) {
		t.Helper()
		switch out.Event {
		case DriverRekeyCompleted:
			if name == "initiator" {
				completedA++
			} else {
				completedB++
			}
		case DriverRekeyAborted:
			aborted++
		case DriverRebuildRequired:
			t.Fatalf("step %d: the %s needs a rebuild", step, name)
		}
		if out.Delivered {
			payload := string(out.Plaintext)
			if seen[name+payload] {
				t.Fatalf("step %d: the %s delivered %q twice", step, name, payload)
			}
			seen[name+payload] = true
		}
		send(queue, out.Send)
	}
	deliver := func(name string, d *Driver, queue, reverse *[]simPacket) {
		t.Helper()
		var later []simPacket
		for _, packet := range *queue {
			if packet.due > step {
				later = append(later, packet)
				continue
			}
			out, err := d.Receive(now(), packet.wire)
			if err != nil {
				t.Fatalf("step %d: the %s's Receive = %v", step, name, err)
			}
			// Duplicates, records that arrive too late, stragglers of an old
			// epoch, and a delayed confirmation or reply of an attempt that
			// is over are what this network produces. Anything else that is
			// dropped would be a defect.
			if dropped := out.Dropped; dropped != nil && !errors.Is(dropped, ErrReplay) && !errors.Is(dropped, ErrTooOld) && !errors.Is(dropped, ErrEpoch) && !errors.Is(dropped, ErrRekeyConfirmation) {
				t.Fatalf("step %d: the %s dropped a record with %v", step, name, dropped)
			}
			handle(name, out, reverse)
		}
		*queue = later
	}
	sealed := 0
	for step = 0; step < steps || len(toA)+len(toB)+len(handshakes) > 0 || a.Rekeying() || b.Rekeying(); step++ {
		if step > steps+2000 {
			t.Fatalf("the network is quiet but a rekey is still in progress: initiator %v, responder %v", a.Rekeying(), b.Rekeying())
		}
		lossy = step < steps

		deliver("responder", b, &toB, &toA)
		deliver("initiator", a, &toA, &toB)

		var laterHandshakes []simHandshake
		for _, handshake := range handshakes {
			if handshake.due > step {
				laterHandshakes = append(laterHandshakes, handshake)
				continue
			}
			out, err := b.AddHandshake(now(), handshake.session)
			if err != nil {
				if !errors.Is(err, ErrRekeyState) {
					t.Fatalf("step %d: AddHandshake = %v", step, err)
				}
				handshake.session.Zero()
			}
			handle("responder", out, &toA)
		}
		handshakes = laterHandshakes

		if lossy {
			for _, direction := range []struct {
				from  *Driver
				queue *[]simPacket
			}{{a, &toB}, {b, &toA}} {
				if quietResponder && direction.from == b {
					continue
				}
				if rng.IntN(3) == 0 {
					sealed++
					wire, err := direction.from.Seal(fmt.Appendf(nil, "data-%d", sealed))
					if err != nil {
						t.Fatalf("step %d: Seal = %v", step, err)
					}
					send(direction.queue, [][]byte{wire})
				}
			}
			if !a.Rekeying() && rng.IntN(40) == 0 {
				freshA, freshB := testSessions(t)
				out, err := a.StartRekey(now(), freshA)
				switch {
				case err == nil:
					handle("initiator", out, &toB)
					if rng.Float64() < 0.15 {
						freshB.Zero() // this handshake never arrives
					} else {
						handshakes = append(handshakes, simHandshake{due: step + rng.IntN(8), session: freshB})
					}
				case errors.Is(err, ErrRekeyState):
					// The previous rekey has not completed in both directions.
					freshA.Zero()
					freshB.Zero()
				default:
					t.Fatalf("step %d: StartRekey = %v", step, err)
				}
			}
		}

		outA, err := a.Tick(now())
		if err != nil {
			t.Fatalf("step %d: initiator Tick = %v", step, err)
		}
		handle("initiator", outA, &toB)
		outB, err := b.Tick(now())
		if err != nil {
			t.Fatalf("step %d: responder Tick = %v", step, err)
		}
		handle("responder", outB, &toA)
	}

	sendA, _ := a.Epoch()
	receiveA, _ := a.ReceiveEpoch()
	sendB, _ := b.Epoch()
	receiveB, _ := b.ReceiveEpoch()
	if sendA != receiveA || sendA != sendB || sendB != receiveB {
		t.Fatalf("epochs after the network went quiet: initiator %d/%d, responder %d/%d", sendA, receiveA, sendB, receiveB)
	}
	if completedA == 0 || uint32(completedA) != sendA || completedB != completedA {
		t.Fatalf("%d rekeys completed on the initiator and %d on the responder, on epoch %d (%d aborted)", completedA, completedB, sendA, aborted)
	}
	requireData(t, a, b, now(), "after the simulation, to the responder")
	requireData(t, b, a, now(), "after the simulation, to the initiator")
	t.Logf("%d rekeys completed, %d attempts aborted, %d data records sealed, %d delivered", completedA, aborted, sealed, len(seen))
}
