// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// requireNoRekeyState requires that the Channel holds nothing of a rekey: no
// candidates, no pending transition, no confirmation and no attempt number
// taken, with both directions still on the first epoch.
func requireNoRekeyState(t testing.TB, c *Channel) {
	t.Helper()
	requireCandidates(t, c)
	if c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive || c.peerConfirmationLive {
		t.Fatal("a refused call made something pending")
	}
	if c.attempt != 0 {
		t.Fatalf("a refused call moved the attempt counter to %d", c.attempt)
	}
	if c.sendEpoch != 0 || c.recv.epoch != 0 {
		t.Fatalf("a refused call moved the epochs to %d, %d", c.sendEpoch, c.recv.epoch)
	}
}

// StageRekey is the initiator's call. On a responder Channel it is caller
// misuse: the Session, which is the responder's own and would be accepted by
// AddRekeyCandidate, stays usable and the Channel is unchanged.
func TestStageRekeyOnResponderChannelIsUsage(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	defer freshA.Zero()
	defer freshB.Zero()
	activeSecret, sendChain := b.rekeySecret, b.sendChain

	confirmation, err := b.StageRekey(freshB)
	if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRekeyState) || errors.Is(err, ErrSessionBinding) {
		t.Fatalf("StageRekey on a responder Channel = %v, want ake.ErrUsage", err)
	}
	if confirmation != (RekeyConfirmation{}) {
		t.Fatal("StageRekey on a responder Channel returned a confirmation")
	}
	if _, err := freshB.Binding(); err != nil {
		t.Fatalf("refused StageRekey consumed the Session: %v", err)
	}
	requireNoRekeyState(t, b)
	if b.rekeySecret != activeSecret || b.sendChain != sendChain {
		t.Fatal("refused StageRekey changed the active epoch")
	}

	// The same Session is still good for the call that belongs to this role.
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatalf("AddRekeyCandidate after the refusal = %v", err)
	}
	requireCandidates(t, b, b.candidates[0])
	requireNoRekeyState(t, a)
}

// AddRekeyCandidate is the responder's call. On an initiator Channel it is
// caller misuse: the Session, which is the initiator's own and would be
// accepted by StageRekey, stays usable and the Channel is unchanged.
func TestAddRekeyCandidateOnInitiatorChannelIsUsage(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	defer freshA.Zero()
	defer freshB.Zero()
	activeSecret, sendChain := a.rekeySecret, a.sendChain

	err := a.AddRekeyCandidate(freshA)
	if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRekeyState) || errors.Is(err, ErrSessionBinding) {
		t.Fatalf("AddRekeyCandidate on an initiator Channel = %v, want ake.ErrUsage", err)
	}
	if _, err := freshA.Binding(); err != nil {
		t.Fatalf("refused AddRekeyCandidate consumed the Session: %v", err)
	}
	requireNoRekeyState(t, a)
	if a.rekeySecret != activeSecret || a.sendChain != sendChain {
		t.Fatal("refused AddRekeyCandidate changed the active epoch")
	}

	// The same Session is still good for the call that belongs to this role,
	// and the attempt it starts is the first.
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatalf("StageRekey after the refusal = %v", err)
	}
	if confirmation.Epoch != 1 || confirmation.Attempt != 1 {
		t.Fatalf("StageRekey after the refusal = epoch %d attempt %d, want 1, 1", confirmation.Epoch, confirmation.Attempt)
	}
	requireNoRekeyState(t, b)
}

// The responder's trigger for ActivateRekey is visible from the epochs alone:
// ReceiveEpoch equals Epoch through staging and commitment, is one ahead
// exactly after the initiator's first staged-epoch record opens, and equals
// it again once the responder has activated. ActivateRekey succeeds in the
// one state where they differ and is refused in the others.
func TestResponderActivatesWhenReceiveEpochLeads(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	epochs := func() (send, receive uint32) {
		t.Helper()
		send, err := b.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		receive, err = b.ReceiveEpoch()
		if err != nil {
			t.Fatal(err)
		}
		return send, receive
	}
	requireWaiting := func(when string) {
		t.Helper()
		if send, receive := epochs(); send != receive {
			t.Fatalf("%s: responder on send epoch %d, receive epoch %d; want them equal", when, send, receive)
		}
		if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("%s: responder ActivateRekey = %v, want ErrRekeyState", when, err)
		}
	}
	requireWaiting("idle")

	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	requireWaiting("candidate added")
	verifyRekeyPair(t, a, b, confirmation)
	requireWaiting("committed")
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	requireWaiting("initiator activated, no record yet")

	first, err := a.Seal([]byte("first record on the new epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	if send, receive := epochs(); receive != send+1 {
		t.Fatalf("after the first staged-epoch record: send epoch %d, receive epoch %d; want receive one ahead", send, receive)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatalf("responder ActivateRekey with the receiving epoch ahead = %v", err)
	}
	requireWaiting("activated")

	// The responder's first record on the new epoch completes the initiator.
	if send, _ := a.Epoch(); send != 1 {
		t.Fatalf("initiator send epoch %d, want 1", send)
	}
	if receive, _ := a.ReceiveEpoch(); receive != 0 {
		t.Fatalf("initiator receive epoch %d before the responder's record, want 0", receive)
	}
	reply, err := b.Seal([]byte("responder's first record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(reply, nil); err != nil {
		t.Fatal(err)
	}
	if receive, _ := a.ReceiveEpoch(); receive != 1 {
		t.Fatalf("initiator receive epoch %d after the responder's record, want 1", receive)
	}
}

// The record layer cannot tell a rebuild from a rekey. A handshake the
// initiator uses for a new Channel passes the responder's old Channel as a
// rekey candidate, and the new Channel's records then never open there. When
// the responder builds a new Channel from the same Session instead, they do.
// The application has to say which is meant.
func TestRebuildHandshakeIsIndistinguishableFromRekeyHandshake(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rebuilds bool // the responder acts on a "new channel" mark
	}{
		{"responder treats it as a rekey", false},
		{"responder rebuilds", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldA, oldB := testChannels(t, ChannelOptions{}, ChannelOptions{})
			exchangeCurrentEpochRecords(t, oldA, oldB)
			freshA, freshB := testSessions(t)

			// The initiator rebuilds: a new Channel from the fresh Session.
			newA, err := NewChannel(freshA, ChannelOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer newA.Zero()
			oldA.Zero()
			receiver := oldB
			if tc.rebuilds {
				newB, err := NewChannel(freshB, ChannelOptions{})
				if err != nil {
					t.Fatal(err)
				}
				defer newB.Zero()
				oldB.Zero()
				receiver = newB
			} else if err := oldB.AddRekeyCandidate(freshB); err != nil {
				t.Fatalf("the old Channel refused the handshake as a candidate: %v", err)
			}

			opened := 0
			for i, wire := range sealMany(t, newA, 5) {
				_, err := receiver.Open(wire, nil)
				switch {
				case err == nil:
					opened++
				case tc.rebuilds:
					t.Fatalf("record %d on the rebuilt pair: %v", i, err)
				case !errors.Is(err, ErrAuthentication) && !errors.Is(err, ErrReplay):
					t.Fatalf("record %d of the new Channel on the old one = %v, want a refusal to drop", i, err)
				}
			}
			if want := map[bool]int{true: 5, false: 0}[tc.rebuilds]; opened != want {
				t.Fatalf("%d records opened, want %d", opened, want)
			}
		})
	}
}

// A nil Session is caller misuse on the responder's call too, and adds no
// candidate.
func TestAddRekeyCandidateRejectsNilSessionAsUsage(t *testing.T) {
	_, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	if err := b.AddRekeyCandidate(nil); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("AddRekeyCandidate(nil) = %v, want ake.ErrUsage", err)
	}
	requireNoRekeyState(t, b)
}
