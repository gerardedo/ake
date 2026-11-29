// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"edo.dev/ake"
)

// The tests in this file each hold one sentence of SPEC.md section 10 or 12
// about what a Channel or a Driver does at an edge.

// An epoch opener is read only when its payload is exactly 8 bytes. One
// with a shorter or a longer payload opens, is a record of its epoch, and
// says nothing: the responder follows on it, no loss is reported and none is
// called an anomaly, and the opener of 8 bytes that arrives after it is
// still the one that states the count. The longer payload here begins with
// 8 bytes that would read as a count of 1000.
func TestDriverReadsAnOpenerOfExactlyEightBytesAndNoOther(t *testing.T) {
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

	long := make([]byte, epochCountSize+1)
	binary.BigEndian.PutUint64(long, 1000)
	for _, payload := range [][]byte{make([]byte, epochCountSize-1), long, nil} {
		a.sealMu.Lock()
		frame, err := a.seal(driverEpoch, payload)
		a.sealMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		out := receive(t, "an opener of another length", b, now, frame)
		if !out.Opened || out.Delivered || out.Lost != 0 || out.LossAnomaly || out.LossUnknown || out.Dropped != nil {
			t.Fatalf("an opener with a payload of %d bytes: opened=%v delivered=%v lost=%d anomaly=%v unknown=%v dropped=%v; want a record that opens and states nothing",
				len(payload), out.Opened, out.Delivered, out.Lost, out.LossAnomaly, out.LossUnknown, out.Dropped)
		}
	}
	requireDriverEpochs(t, b, 1)
	if out := receive(t, "the opener of 8 bytes", b, now, opener); out.Lost != 2 || out.LossAnomaly {
		t.Fatalf("the opener of 8 bytes, after three of other lengths: lost %d anomaly=%v; want the 2 records that were sealed and never opened", out.Lost, out.LossAnomaly)
	}
}

// The limit of one reply per resend interval is for a repeat of the
// confirmation the responder answered last, and for nothing else. The
// confirmation of the initiator's next attempt is answered in the step
// that takes it, also a nanosecond after the reply to the attempt before
// was sent again.
func TestDriverAnswersTheConfirmationOfAnotherAttemptWithoutWaiting(t *testing.T) {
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
	first := one(t, "StartRekey", started)
	receive(t, "confirmation", b, now, first) // the reply is lost

	now = now.Add(testTimeout)
	if out, err := a.Tick(now); err != nil || out.Event != DriverRekeyAborted {
		t.Fatalf("Tick at the timeout = event %v, %v", out.Event, err)
	}
	secondA, secondB := testSessions(t)
	if _, err := b.AddHandshake(now, secondB); err != nil {
		t.Fatal(err)
	}
	started, err = a.StartRekey(now, secondA)
	if err != nil {
		t.Fatal(err)
	}
	second := one(t, "the second StartRekey", started)

	// A copy of the first confirmation draws its reply again: the last one
	// was sent a rekey timeout ago.
	again := one(t, "the first confirmation again", receive(t, "the first confirmation again", b, now, first))
	// A second copy at once draws nothing.
	if out := receive(t, "the first confirmation a third time", b, now, first); len(out.Send) != 0 || out.Dropped != nil {
		t.Fatalf("a repeat within the resend interval: %d frames, dropped=%v; want it accepted and not answered", len(out.Send), out.Dropped)
	}
	// The confirmation of the next attempt is another confirmation.
	now = now.Add(1)
	out := receive(t, "the second confirmation", b, now, second)
	if len(out.Send) != 1 || out.Dropped != nil {
		t.Fatalf("the confirmation of the next attempt, a nanosecond after a reply was sent: %d frames, dropped=%v; want its reply at once", len(out.Send), out.Dropped)
	}
	reply := out.Send[0]
	if len(reply) != controlFrameSize || reply[0] != frameControl || reply[1] != controlReply || bytes.Equal(reply, again) {
		t.Fatalf("the answer to the second confirmation is %x; want a reply frame other than the first attempt's %x", reply, again)
	}
	activated := receive(t, "the second reply", a, now, reply)
	followed := receive(t, "the initiator's opener", b, now, one(t, "the second reply", activated))
	receive(t, "the responder's opener", a, now, one(t, "the initiator's opener", followed))
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
}

// A Driver seals and opens every record with one associated data: the
// Driver's label and the ChannelAAD of its options, framed as ake.BuildAAD
// frames them. A Channel used directly opens a Driver's record with that
// value and with no other, and a record it seals with that value is the
// Driver's.
func TestDriverRecordsCarryTheLabelAndTheOptionsAADAsTheirCallerAAD(t *testing.T) {
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	a, err := NewDriver(chA, DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout, AAD: []byte("channel-7")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Zero)
	want, err := ake.BuildAAD([]byte("ake-record-driver-v1"), []byte("channel-7"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := ake.BuildAAD([]byte("ake-record-driver-v1"), []byte("channel-8"))
	if err != nil {
		t.Fatal(err)
	}
	for name, aad := range map[string][]byte{"no associated data": nil, "the ChannelAAD alone": []byte("channel-7"), "another ChannelAAD under the label": other} {
		frame, err := a.Seal([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := chB.Open(frame[1:], aad); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("a Driver's record opened with %s: %v, want ErrAuthentication", name, err)
		}
	}
	frame, err := a.Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if frame[0] != frameRecord {
		t.Fatalf("a sealed frame begins with kind %#x", frame[0])
	}
	plaintext, err := chB.Open(frame[1:], want)
	if err != nil || !bytes.Equal(plaintext, []byte{driverData, 'x'}) {
		t.Fatalf("a Driver's record opened with the label and the ChannelAAD: %x, %v; want the type byte and the payload", plaintext, err)
	}
	wire, err := chB.Seal([]byte{driverData, 'y'}, want)
	if err != nil {
		t.Fatal(err)
	}
	out := receive(t, "a record sealed on the Channel", a, driverEpochStart, append([]byte{frameRecord}, wire...))
	if !out.Delivered || string(out.Plaintext) != "y" {
		t.Fatalf("a record sealed on the Channel with that associated data: delivered=%v %q", out.Delivered, out.Plaintext)
	}
}

// ErrClosed is one error with one text for a Channel, a Driver and a Link:
// each returns that value after its own Zero, and the text names none of
// the three.
func TestErrClosedIsOneErrorWithOneTextForChannelDriverAndLink(t *testing.T) {
	const text = "ake/record: channel closed"
	chA, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	chA.Zero()
	_, channelErr := chA.Seal([]byte("x"), nil)
	a, _ := testDrivers(t)
	a.Zero()
	_, driverErr := a.Seal([]byte("x"))
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	l, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	l.Zero()
	_, linkErr := l.Seal([]byte("x"))
	for name, err := range map[string]error{"Channel": channelErr, "Driver": driverErr, "Link": linkErr} {
		if err != ErrClosed || err.Error() != text {
			t.Errorf("%s.Seal after Zero = %v; want ErrClosed itself, whose text is %q", name, err, text)
		}
	}
}

// Under StrictOrder a record is refused as a replay when it is numbered
// below the next one expected and as out of order when it is numbered above
// it, however far: none is refused as too old, although it is more than the
// replay window behind, and none as too far ahead, although it is more
// than MaxSkip ahead.
func TestStrictOrderRefusesBelowAsAReplayAndAboveAsOutOfOrderHoweverFar(t *testing.T) {
	const window, skip = 4, 2
	options := ChannelOptions{StrictOrder: true, ReplayWindow: window, MaxSkip: skip}
	a, b := testChannels(t, options, options)
	const count = 3 * window
	var records [][]byte
	for range count {
		record, err := a.Seal([]byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	for _, ahead := range []int{1, skip, skip + 1, count - 1} {
		_, err := b.Open(records[ahead], nil)
		if !errors.Is(err, ErrOutOfOrder) || errors.Is(err, ErrTooFarAhead) {
			t.Fatalf("the record numbered %d before any opened: %v, want ErrOutOfOrder", ahead, err)
		}
	}
	for i, record := range records {
		if _, err := b.Open(record, nil); err != nil {
			t.Fatalf("record %d in order: %v", i, err)
		}
	}
	for _, behind := range []int{count - 1, count - 1 - window, 0} {
		_, err := b.Open(records[behind], nil)
		if !errors.Is(err, ErrReplay) || errors.Is(err, ErrTooOld) {
			t.Fatalf("the record numbered %d after %d opened: %v, want ErrReplay", behind, count, err)
		}
	}
}
