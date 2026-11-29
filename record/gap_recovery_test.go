// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
)

// sealMany seals n records on from and returns their bytes in order.
func sealMany(t *testing.T, from *Channel, n int) [][]byte {
	t.Helper()
	sealed := make([][]byte, n)
	for i := range sealed {
		wire, err := from.Seal([]byte("data"), nil)
		if err != nil {
			t.Fatal(err)
		}
		sealed[i] = wire
	}
	return sealed
}

// A gap of more than MaxSkip records stops a receiving direction. Records
// sealed afterwards are even further ahead, so sending more does not help;
// what helps is one of the missing records, retransmitted unchanged, close
// enough to the receiver's position to be within MaxSkip. Each such record
// lets the receiver advance by up to MaxSkip+1.
func TestGapBeyondMaxSkipNeedsTheMissingRecords(t *testing.T) {
	const skip = 8
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{MaxSkip: skip})

	lost := sealMany(t, a, skip+1) // sequence numbers 0..skip never arrive
	after := sealMany(t, a, 3)     // skip+1 and later: more than skip ahead
	for i, wire := range after {
		if _, err := b.Open(wire, nil); !errors.Is(err, ErrTooFarAhead) {
			t.Fatalf("record %d past the gap = %v, want ErrTooFarAhead", i, err)
		}
	}
	// Sealing the same data again produces later sequence numbers.
	for i, wire := range sealMany(t, a, 3) {
		if _, err := b.Open(wire, nil); !errors.Is(err, ErrTooFarAhead) {
			t.Fatalf("freshly sealed record %d = %v, want ErrTooFarAhead", i, err)
		}
	}
	// One missing record, retransmitted as sealed, moves the receiver far
	// enough for everything refused so far.
	if _, err := b.Open(lost[skip], nil); err != nil {
		t.Fatalf("retransmitted missing record: %v", err)
	}
	for i, wire := range after {
		if _, err := b.Open(wire, nil); err != nil {
			t.Fatalf("record %d past the gap after the retransmission: %v", i, err)
		}
	}
}

// A rekey whose confirmations travel in records does not resume a direction
// stopped by such a gap: the confirmation, or the reply, has to cross that
// direction in a record, and that record is refused like any other. A Driver
// carries them outside the record sequence and does resume it; see
// TestDriverRekeyRevivesAStoppedDirection.
func TestRekeyDoesNotCrossAStoppedDirection(t *testing.T) {
	const skip = 8
	t.Run("initiator to responder", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{MaxSkip: skip})
		sealMany(t, a, skip+1) // lost
		freshA, freshB := testSessions(t)
		confirmation, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		for range 3 { // the confirmation and its resends
			if _, err := b.Open(sealRekeyValue(t, a, confirmation), nil); !errors.Is(err, ErrTooFarAhead) {
				t.Fatalf("confirmation record across the gap = %v, want ErrTooFarAhead", err)
			}
		}
		if b.peerConfirmationLive {
			t.Fatal("the responder committed without receiving a confirmation")
		}
	})
	t.Run("responder to initiator", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{MaxSkip: skip}, ChannelOptions{})
		sealMany(t, b, skip+1) // lost
		freshA, freshB := testSessions(t)
		confirmation, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		reply, err := b.AcceptRekeyConfirmation(openRekeyValue(t, b, sealRekeyValue(t, a, confirmation)))
		if err != nil {
			t.Fatal(err)
		}
		for range 3 { // the reply, sent again for each resent confirmation
			if _, err := a.Open(sealRekeyValue(t, b, reply), nil); !errors.Is(err, ErrTooFarAhead) {
				t.Fatalf("reply record across the gap = %v, want ErrTooFarAhead", err)
			}
		}
		if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("initiator ActivateRekey without a reply = %v, want ErrRekeyState", err)
		}
	})
}

// After ActivateRekey the peer follows on the first record of the new epoch
// that it can open. If the first MaxSkip+1 records of the new epoch are lost,
// records sealed later are refused as too far ahead, and the peer never
// follows however many are sent. The first record of the new epoch,
// retransmitted unchanged, opens on a peer that has not yet followed and
// lets it follow.
func TestFirstNewEpochRecordRetransmittedUnchangedLetsPeerFollow(t *testing.T) {
	const skip = 8
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{MaxSkip: skip})
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	early := sealMany(t, a, skip+1) // the first records of the new epoch, lost
	for i, wire := range sealMany(t, a, 3) {
		if _, err := b.Open(wire, nil); !errors.Is(err, ErrTooFarAhead) {
			t.Fatalf("later new-epoch record %d = %v, want ErrTooFarAhead", i, err)
		}
	}
	if receive, _ := b.ReceiveEpoch(); receive != 0 {
		t.Fatalf("responder receive epoch %d although no new-epoch record opened", receive)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("responder ActivateRekey before any new-epoch record = %v, want ErrRekeyState", err)
	}

	if _, err := b.Open(early[0], nil); err != nil {
		t.Fatalf("first new-epoch record, retransmitted: %v", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	// A further retransmission of the same bytes is a harmless replay.
	if _, err := b.Open(early[0], nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("first new-epoch record again = %v, want ErrReplay", err)
	}
	// The peer has followed, but the gap in the new epoch is still a gap:
	// later records open only once a missing record near enough has arrived.
	if _, err := b.Open(sealMany(t, a, 1)[0], nil); !errors.Is(err, ErrTooFarAhead) {
		t.Fatalf("record past the remaining gap = %v, want ErrTooFarAhead", err)
	}
	if _, err := b.Open(early[skip], nil); err != nil {
		t.Fatalf("a later missing record, retransmitted: %v", err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	if receive, _ := a.ReceiveEpoch(); receive != 1 {
		t.Fatalf("initiator receive epoch %d, want 1", receive)
	}
}

// The responder's first record of the new epoch is what completes the
// initiator. If it is lost and the responder sends nothing else, the
// initiator's retransmissions change nothing by themselves: the responder
// refuses them as replays, or as too old once its window has moved on. Those
// refusals are the responder's cue to retransmit its own first record, which
// completes the transition; a further copy is refused and changes nothing.
func TestLostResponderRecordIsRecoveredByItsRetransmission(t *testing.T) {
	for _, tc := range []struct {
		name string
		// later is how many further initiator records the responder opens
		// before the initiator's first record is retransmitted to it.
		later int
		want  error
	}{
		{"within the replay window", 0, ErrReplay},
		{"past the replay window", 12, ErrTooOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{ReplayWindow: 8, MaxSkip: 8})
			freshA, freshB := testSessions(t)
			stageRekeyPair(t, a, b, freshA, freshB)
			if _, err := a.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
			initiatorFirst := sealMany(t, a, 1)[0]
			if _, err := b.Open(initiatorFirst, nil); err != nil {
				t.Fatal(err)
			}
			if _, err := b.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
			responderFirst := sealMany(t, b, 1)[0] // lost on its way
			if send, receive := mustEpochs(t, b); send != receive {
				t.Fatalf("responder on send epoch %d, receive epoch %d after activating", send, receive)
			}
			for i, wire := range sealMany(t, a, tc.later) {
				if _, err := b.Open(wire, nil); err != nil {
					t.Fatalf("later initiator record %d: %v", i, err)
				}
			}

			// The initiator keeps retransmitting; nothing moves.
			for range 3 {
				if _, err := b.Open(initiatorFirst, nil); !errors.Is(err, tc.want) {
					t.Fatalf("retransmitted initiator record = %v, want %v", err, tc.want)
				}
			}
			if send, receive := mustEpochs(t, a); send != 1 || receive != 0 {
				t.Fatalf("initiator on send epoch %d, receive epoch %d; want 1, 0", send, receive)
			}
			if err := a.AbortRekey(); !errors.Is(err, ErrRekeyState) {
				t.Fatalf("initiator AbortRekey after activating = %v, want ErrRekeyState", err)
			}

			// The responder answers the refusal with its kept first record.
			if _, err := a.Open(responderFirst, nil); err != nil {
				t.Fatalf("responder's first record, retransmitted: %v", err)
			}
			if send, receive := mustEpochs(t, a); send != 1 || receive != 1 {
				t.Fatalf("initiator on send epoch %d, receive epoch %d; want 1, 1", send, receive)
			}
			if _, err := a.Open(responderFirst, nil); !errors.Is(err, ErrReplay) {
				t.Fatalf("a further copy of the responder's first record = %v, want ErrReplay", err)
			}
			exchangeCurrentEpochRecords(t, a, b)
		})
	}
}

// mustEpochs returns the sending and receiving epochs of c.
func mustEpochs(t *testing.T, c *Channel) (send, receive uint32) {
	t.Helper()
	send, err := c.Epoch()
	if err != nil {
		t.Fatal(err)
	}
	receive, err = c.ReceiveEpoch()
	if err != nil {
		t.Fatal(err)
	}
	return send, receive
}

// With StrictOrder one lost record stops the direction: every later record
// is refused until that exact record arrives. StrictOrder therefore needs a
// transport that delivers every record, in order.
func TestStrictOrderStopsOnOneLostRecord(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{StrictOrder: true})
	lost := sealMany(t, a, 1)
	later := sealMany(t, a, 4)
	for i, wire := range later {
		if _, err := b.Open(wire, nil); !errors.Is(err, ErrOutOfOrder) {
			t.Fatalf("record %d after a lost one = %v, want ErrOutOfOrder", i, err)
		}
	}
	if _, err := b.Open(lost[0], nil); err != nil {
		t.Fatalf("the lost record, retransmitted: %v", err)
	}
	for i, wire := range later {
		if _, err := b.Open(wire, nil); err != nil {
			t.Fatalf("record %d in order after the retransmission: %v", i, err)
		}
	}
}
