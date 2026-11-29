// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// channelPosition is what a Channel reports of where it stands: its sending
// and receiving epochs and the sequence number of its next record.
type channelPosition struct {
	send, receive uint32
	next          uint64
}

func positionOf(t *testing.T, c *Channel) channelPosition {
	t.Helper()
	send, err := c.Epoch()
	if err != nil {
		t.Fatal(err)
	}
	receive, err := c.ReceiveEpoch()
	if err != nil {
		t.Fatal(err)
	}
	next, err := c.NextSequence()
	if err != nil {
		t.Fatal(err)
	}
	return channelPosition{send: send, receive: receive, next: next}
}

// requireSealsAndOpens requires c to seal a record that peer opens, and to
// open one that peer seals.
func requireSealsAndOpens(t *testing.T, c, peer *Channel) {
	t.Helper()
	for _, pair := range []struct {
		what     string
		from, to *Channel
	}{{"to the peer", c, peer}, {"from the peer", peer, c}} {
		sealed, err := pair.from.Seal([]byte(pair.what), nil)
		if err != nil {
			t.Fatalf("Seal of a record %s: %v", pair.what, err)
		}
		if opened, err := pair.to.Open(sealed, nil); err != nil || string(opened) != pair.what {
			t.Fatalf("Open of a record %s: %q, %v", pair.what, opened, err)
		}
	}
}

// NewDriver refuses, as the caller's mistake, a live Channel that has left
// epoch 0 or has a rekey under way, at every step of the procedure on either
// endpoint. A Driver starts idle at receive epoch 0: it holds no attempt for
// a transition the Channel staged or committed, and it would take the first
// record of a later epoch for the start of a new one. The refusal changes
// nothing: the Channel reports the same epochs and sequence, still seals and
// opens, and takes the next step of the procedure.
func TestNewDriverRefusesAChannelPastEpochZeroOrMidRekey(t *testing.T) {
	// settled returns a pair that completed one rekey, each endpoint at
	// epoch 1 in both directions.
	settled := func(t *testing.T) (*Channel, *Channel) {
		t.Helper()
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		sA, sB := testSessions(t)
		stageRekeyPair(t, a, b, sA, sB)
		activateRekeyPair(t, a, b)
		back, err := b.Seal([]byte("first record of epoch 1 to the initiator"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Open(back, nil); err != nil {
			t.Fatal(err)
		}
		for _, c := range []*Channel{a, b} {
			if at := positionOf(t, c); at.send != 1 || at.receive != 1 {
				t.Fatalf("a settled pair at send epoch %d, receive epoch %d; want both 1", at.send, at.receive)
			}
		}
		return a, b
	}
	for _, c := range []struct {
		name string
		// setup returns the Channel given to NewDriver, its peer, and the
		// next step of the procedure, which runs after the two have sealed
		// and opened a record each way; next is nil for a pair that has no
		// step left.
		setup func(t *testing.T) (given, peer *Channel, next func(t *testing.T))
	}{
		{"initiator after StageRekey", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			confirmation, err := a.StageRekey(sA)
			if err != nil {
				t.Fatal(err)
			}
			return a, b, func(t *testing.T) {
				if err := b.AddRekeyCandidate(sB); err != nil {
					t.Fatal(err)
				}
				verifyRekeyPair(t, a, b, confirmation)
				if _, err := a.ActivateRekey(); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"responder after AddRekeyCandidate", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			confirmation, err := a.StageRekey(sA)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.AddRekeyCandidate(sB); err != nil {
				t.Fatal(err)
			}
			return b, a, func(t *testing.T) {
				if _, err := b.AcceptRekeyConfirmation(confirmation); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"responder after AcceptRekeyConfirmation", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			confirmation, err := a.StageRekey(sA)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.AddRekeyCandidate(sB); err != nil {
				t.Fatal(err)
			}
			reply, err := b.AcceptRekeyConfirmation(confirmation)
			if err != nil {
				t.Fatal(err)
			}
			return b, a, func(t *testing.T) {
				if err := a.VerifyRekeyConfirmation(reply); err != nil {
					t.Fatal(err)
				}
				activateRekeyPair(t, a, b)
			}
		}},
		{"initiator after VerifyRekeyConfirmation", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			stageRekeyPair(t, a, b, sA, sB)
			return a, b, func(t *testing.T) {
				activateRekeyPair(t, a, b)
			}
		}},
		{"initiator after ActivateRekey, responder not yet followed", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			stageRekeyPair(t, a, b, sA, sB)
			if _, err := a.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
			// The record the initiator seals in the exchange below is of
			// epoch 1, and promotes the responder's receiving direction.
			return a, b, func(t *testing.T) {
				if _, err := b.ActivateRekey(); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"responder promoted, before its ActivateRekey", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			stageRekeyPair(t, a, b, sA, sB)
			if _, err := a.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
			first, err := a.Seal([]byte("first record of epoch 1"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.Open(first, nil); err != nil {
				t.Fatal(err)
			}
			return b, a, func(t *testing.T) {
				if _, err := b.ActivateRekey(); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"responder after its ActivateRekey, initiator not yet promoted", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, sB := testSessions(t)
			stageRekeyPair(t, a, b, sA, sB)
			activateRekeyPair(t, a, b)
			return b, a, nil
		}},
		{"initiator of a pair settled at epoch 1", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := settled(t)
			return a, b, nil
		}},
		{"responder of a pair settled at epoch 1", func(t *testing.T) (*Channel, *Channel, func(*testing.T)) {
			a, b := settled(t)
			return b, a, nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			given, peer, next := c.setup(t)
			before := positionOf(t, given)
			d, err := NewDriver(given, DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout})
			if d != nil || !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrClosed) {
				t.Fatalf("NewDriver = a Driver %v, %v; want none and an error wrapping ake.ErrUsage", d != nil, err)
			}
			if after := positionOf(t, given); after != before {
				t.Fatalf("the refused Channel stood at %+v and stands at %+v", before, after)
			}
			requireSealsAndOpens(t, given, peer)
			if next != nil {
				next(t)
			}
		})
	}
}

// NewDriver takes a Channel at epoch 0 with no rekey under way, whatever it
// did before at epoch 0: records it sealed and opened directly, which do not
// enter the Driver's counts, and rekey attempts that AbortRekey ended, after
// which the Driver's first attempt carries the next attempt number. In each
// case the first Driver record reports no loss, a Tick one RekeyTimeout
// later reports no unknown loss, and a Driver rekey completes with the loss
// it should report.
func TestNewDriverTakesAChannelAtEpochZeroWithNoRekeyUnderWay(t *testing.T) {
	for _, c := range []struct {
		name string
		// prepare acts on the initiator a and the responder b before they
		// are given to NewDriver.
		prepare     func(t *testing.T, a, b *Channel)
		wantAttempt uint32
	}{
		{"a fresh pair", func(*testing.T, *Channel, *Channel) {}, 1},
		{"records sealed and opened at epoch 0", func(t *testing.T, a, b *Channel) {
			for range 3 {
				requireSealsAndOpens(t, a, b)
			}
		}, 1},
		{"an attempt aborted on each endpoint", func(t *testing.T, a, b *Channel) {
			sA, sB := testSessions(t)
			if _, err := a.StageRekey(sA); err != nil {
				t.Fatal(err)
			}
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
			if err := b.AddRekeyCandidate(sB); err != nil {
				t.Fatal(err)
			}
			if err := b.AbortRekey(); err != nil {
				t.Fatal(err)
			}
		}, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
			c.prepare(t, chA, chB)
			opts := DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout}
			a, err := NewDriver(chA, opts)
			if err != nil {
				t.Fatalf("NewDriver on the initiator: %v", err)
			}
			t.Cleanup(a.Zero)
			b, err := NewDriver(chB, opts)
			if err != nil {
				t.Fatalf("NewDriver on the responder: %v", err)
			}
			t.Cleanup(b.Zero)
			now := driverEpochStart
			for _, pair := range []struct {
				what     string
				from, to *Driver
			}{{"to the responder", a, b}, {"to the initiator", b, a}} {
				wire, err := pair.from.Seal([]byte(pair.what))
				if err != nil {
					t.Fatal(err)
				}
				out := receive(t, "first Driver record "+pair.what, pair.to, now, wire)
				if !out.Delivered || out.Lost != 0 || out.LossUnknown || out.LossAnomaly {
					t.Fatalf("first Driver record %s: delivered %v, Lost %d, LossUnknown %v, LossAnomaly %v; want delivered and no loss",
						pair.what, out.Delivered, out.Lost, out.LossUnknown, out.LossAnomaly)
				}
				ticked, err := pair.to.Tick(now.Add(testTimeout))
				if err != nil {
					t.Fatal(err)
				}
				if ticked.LossUnknown || ticked.Lost != 0 {
					t.Fatalf("Tick one RekeyTimeout after the first Driver record %s: Lost %d, LossUnknown %v; want no loss", pair.what, ticked.Lost, ticked.LossUnknown)
				}
			}

			// One record to the responder is lost; the rekey reports it.
			if _, err := a.Seal([]byte("lost")); err != nil {
				t.Fatal(err)
			}
			later := now.Add(2 * testTimeout)
			freshA, freshB := testSessions(t)
			if _, err := b.AddHandshake(later, freshB); err != nil {
				t.Fatal(err)
			}
			started, err := a.StartRekey(later, freshA)
			if err != nil {
				t.Fatalf("StartRekey: %v", err)
			}
			frame := one(t, "StartRekey", started)
			confirmation, err := UnmarshalRekeyConfirmation(frame[2:])
			if err != nil {
				t.Fatal(err)
			}
			if confirmation.Epoch != 1 || confirmation.Attempt != c.wantAttempt {
				t.Fatalf("the confirmation names epoch %d, attempt %d; want epoch 1, attempt %d", confirmation.Epoch, confirmation.Attempt, c.wantAttempt)
			}
			replied := receive(t, "confirmation", b, later, frame)
			activated := receive(t, "reply", a, later, one(t, "confirmation", replied))
			followed := receive(t, "initiator's epoch opener", b, later, one(t, "reply", activated))
			done := receive(t, "responder's epoch opener", a, later, one(t, "initiator's epoch opener", followed))
			if followed.Lost != 1 || followed.LossUnknown || followed.LossAnomaly {
				t.Fatalf("the responder reports Lost %d, LossUnknown %v, LossAnomaly %v; want Lost 1", followed.Lost, followed.LossUnknown, followed.LossAnomaly)
			}
			if done.Lost != 0 || done.LossUnknown || done.LossAnomaly {
				t.Fatalf("the initiator reports Lost %d, LossUnknown %v, LossAnomaly %v; want no loss", done.Lost, done.LossUnknown, done.LossAnomaly)
			}
			requireDriverEpochs(t, a, 1)
			requireDriverEpochs(t, b, 1)
		})
	}
}

// NewDriver judges a Channel's epochs only once it is live: a Channel that
// was zeroed with a rekey under way, and one that no constructor made, are
// refused with ErrClosed and not with ake.ErrUsage.
func TestNewDriverRefusesAClosedChannelBeforeJudgingItsEpochs(t *testing.T) {
	for _, c := range []struct {
		name    string
		channel func(t *testing.T) *Channel
	}{
		{"initiator zeroed after StageRekey", func(t *testing.T) *Channel {
			a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
			sA, _ := testSessions(t)
			if _, err := a.StageRekey(sA); err != nil {
				t.Fatal(err)
			}
			a.Zero()
			return a
		}},
		{"responder zeroed after AddRekeyCandidate", func(t *testing.T) *Channel {
			_, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			_, sB := testSessions(t)
			if err := b.AddRekeyCandidate(sB); err != nil {
				t.Fatal(err)
			}
			b.Zero()
			return b
		}},
		{"a Channel no constructor made", func(*testing.T) *Channel {
			return new(Channel)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := NewDriver(c.channel(t), DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout})
			if d != nil || !errors.Is(err, ErrClosed) || errors.Is(err, ake.ErrUsage) {
				t.Fatalf("NewDriver = a Driver %v, %v; want none and ErrClosed", d != nil, err)
			}
		})
	}
}
