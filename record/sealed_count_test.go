// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
)

// NextSequence is the sequence number the next record sealed gets, which is
// the number of records sealed in the sending epoch: zero on a new Channel,
// one after one Seal, and zero again in the epoch a rekey starts.
func TestChannelNextSequenceCountsFromZeroInEachEpoch(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	want := func(what string, c *Channel, count uint64) {
		t.Helper()
		got, err := c.NextSequence()
		if err != nil || got != count {
			t.Fatalf("%s: NextSequence = %d, %v; want %d", what, got, err, count)
		}
	}
	want("a new initiator", a, 0)
	want("a new responder", b, 0)
	wire, err := a.Seal([]byte("one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want("after one Seal", a, 1)
	if h := header(directionI2R, initialEpoch, 0); string(wire[:HeaderSize]) != string(h[:]) {
		t.Fatalf("the first record's header is %x, want sequence number zero", wire[:HeaderSize])
	}
	if _, err := b.Open(wire, nil); err != nil {
		t.Fatal(err)
	}
	want("after opening a record", b, 0)
	second, err := a.Seal([]byte("two"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want("after two Seals", a, 2)
	// The number NextSequence gave before the Seal is the one the record got.
	if h := header(directionI2R, initialEpoch, 1); string(second[:HeaderSize]) != string(h[:]) {
		t.Fatalf("the second record's header is %x, want sequence number one", second[:HeaderSize])
	}

	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	want("the initiator in the epoch its rekey started", a, 0)
	first, err := a.Seal([]byte("first of the epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want("after one Seal in that epoch", a, 1)
	if h := header(directionI2R, initialEpoch+1, 0); string(first[:HeaderSize]) != string(h[:]) {
		t.Fatalf("the first record of the epoch has the header %x, want sequence number zero", first[:HeaderSize])
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	want("the responder in the epoch the rekey started", b, 0)
}

// Driver.NextSequence is the Channel's, and numbers the Driver's own records
// with the application's. A rekey starts the numbers over, and the Driver
// seals the first record of the new epoch itself: that record has the number
// zero at each end, so NextSequence is one when the rekey has completed, and
// the application's first record of the epoch gets the number one.
func TestDriverNextSequenceCountsFromZeroInEachEpoch(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	want := func(what string, d *Driver, count uint64) {
		t.Helper()
		got, err := d.NextSequence()
		if err != nil || got != count {
			t.Fatalf("%s: NextSequence = %d, %v; want %d", what, got, err, count)
		}
	}
	// numbered requires frame to be a record with the given header.
	numbered := func(what string, frame []byte, direction byte, epoch uint32, sequence uint64) {
		t.Helper()
		h := header(direction, epoch, sequence)
		if len(frame) < 1+HeaderSize || frame[0] != frameRecord || string(frame[1:1+HeaderSize]) != string(h[:]) {
			t.Fatalf("%s: the frame begins %x, want a record with the header %x", what, frame[:min(len(frame), 1+HeaderSize)], h)
		}
	}
	want("a new initiator", a, 0)
	want("a new responder", b, 0)
	requireData(t, a, b, now, "one")
	want("after one Seal", a, 1)
	want("after opening a record", b, 0)
	requireData(t, a, b, now, "two")
	requireData(t, b, a, now, "back")
	want("after two Seals", a, 2)
	want("after one Seal", b, 1)

	// The rekey, step by step, so that the first record of the epoch at each
	// end is seen.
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
	openerA := one(t, "reply", activated)
	numbered("the initiator's first record of the epoch", openerA, directionI2R, 1, 0)
	want("the initiator once it sealed that record", a, 1)
	followed := receive(t, "initiator's first record", b, now, openerA)
	openerB := one(t, "initiator's first record", followed)
	numbered("the responder's first record of the epoch", openerB, directionR2I, 1, 0)
	want("the responder once it sealed that record", b, 1)
	if done := receive(t, "responder's first record", a, now, openerB); done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}
	requireDriverEpochs(t, a, 1)
	requireDriverEpochs(t, b, 1)
	want("the initiator after a rekey", a, 1)
	want("the responder after a rekey", b, 1)

	wire, err := a.Seal([]byte("three"))
	if err != nil {
		t.Fatal(err)
	}
	numbered("the application's first record of the epoch", wire, directionI2R, 1, 1)
	want("after one Seal in the new epoch", a, 2)
	if out := receive(t, "data record", b, now, wire); !out.Delivered || string(out.Plaintext) != "three" {
		t.Fatalf("the application's record in the new epoch: delivered=%v %q", out.Delivered, out.Plaintext)
	}
}

// LinkStatus.NextSequence is that of the channel in use. On a path that
// loses nothing a new channel has cost its initiator two records, the echo
// and the ready for the responder's confirmation, and its responder three:
// the answer, the ready and the echo of its confirmation. Each record of
// the application adds one, and a rekey starts the numbers over.
func TestLinkNextSequenceCountsFromZeroInEachEpoch(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	want := func(what string, e *simEnd, count uint64) {
		t.Helper()
		if got := e.l.Status().NextSequence; got != count {
			t.Fatalf("%s: NextSequence = %d, want %d", what, got, count)
		}
	}
	if (LinkStatus{}).NextSequence != 0 {
		t.Fatal("the zero status counts records")
	}
	want("the initiator of a new channel", initiator, 2)
	want("the responder of a new channel", responder, 3)
	frame, err := initiator.l.Seal([]byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	want("the initiator after one Seal", initiator, 3)
	if out := n.receiveOn(responder, frame); !out.Delivered {
		t.Fatalf("dropped: %v", out.Dropped)
	}
	want("the responder after opening a record", responder, 3)

	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(3 * linkResend)
	for _, e := range []*simEnd{initiator, responder} {
		if s := e.l.Status(); s.Epoch != 1 || s.ReceiveEpoch != 1 || s.Rekeying {
			t.Fatalf("%s after the rekey: %+v", e.name, s)
		}
		// The first record of the epoch is the Driver's own.
		want(e.name+" after the rekey", e, 1)
	}
	if frame, err = responder.l.Seal([]byte("two")); err != nil {
		t.Fatal(err)
	}
	want("the responder after one Seal in the new epoch", responder, 2)
	// The record the application sealed got the number after the Driver's.
	h := header(directionR2I, 1, 1)
	if got := frame[ChannelTagSize+1 : ChannelTagSize+1+HeaderSize]; string(got) != string(h[:]) {
		t.Fatalf("the responder's record in the new epoch has the header %x, want %x", got, h)
	}
	if out := n.receiveOn(initiator, frame); !out.Delivered {
		t.Fatalf("dropped: %v", out.Dropped)
	}
	want("the initiator after opening a record", initiator, 1)
}
