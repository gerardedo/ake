// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"testing"

	"edo.dev/ake"
)

func TestRekeyConfirmationEncoding(t *testing.T) {
	want := RekeyConfirmation{Epoch: 0x01020304, Attempt: 0x05060708}
	for i := range want.Tag {
		want.Tag[i] = byte(0xa0 + i)
	}
	wire := want.Marshal()
	if RekeyConfirmationSize != 40 || len(wire) != RekeyConfirmationSize ||
		!bytes.Equal(wire[:8], []byte{1, 2, 3, 4, 5, 6, 7, 8}) || !bytes.Equal(wire[8:], want.Tag[:]) {
		t.Fatalf("Marshal = %x", wire)
	}
	got, err := UnmarshalRekeyConfirmation(wire)
	if err != nil || got != want {
		t.Fatalf("UnmarshalRekeyConfirmation = %v, %v", got, err)
	}
	// Every other length is malformed, including an epoch and a tag without
	// the attempt number.
	withoutAttempt := append(append([]byte(nil), wire[:4]...), wire[8:]...)
	for _, malformed := range [][]byte{nil, {}, wire[:8], withoutAttempt, wire[:RekeyConfirmationSize-1], append(wire, 0)} {
		if got, err := UnmarshalRekeyConfirmation(malformed); !errors.Is(err, ErrMalformed) || got != (RekeyConfirmation{}) {
			t.Errorf("UnmarshalRekeyConfirmation(%d bytes) = %v, %v; want the zero value and ErrMalformed", len(malformed), got, err)
		}
	}
}

func TestVerifyRekeyConfirmationStates(t *testing.T) {
	var absent *Channel
	if err := absent.VerifyRekeyConfirmation(RekeyConfirmation{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("nil Channel = %v, want ake.ErrUsage", err)
	}
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	if err := a.VerifyRekeyConfirmation(RekeyConfirmation{}); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("nothing staged = %v, want ErrRekeyState", err)
	}
	freshA, freshB := testSessions(t)
	confirmationA, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	confirmationB, err := b.AcceptRekeyConfirmation(confirmationA)
	if err != nil {
		t.Fatal(err)
	}
	if confirmationA == confirmationB {
		t.Fatal("initiator and responder confirmations are equal")
	}
	wrongEpoch := confirmationB
	wrongEpoch.Epoch++
	if err := a.VerifyRekeyConfirmation(wrongEpoch); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("wrong epoch = %v, want ErrRekeyConfirmation", err)
	}
	if confirmationB.Attempt != confirmationA.Attempt || confirmationA.Attempt != 1 {
		t.Fatalf("attempt numbers = %d and %d, want 1 in both", confirmationA.Attempt, confirmationB.Attempt)
	}
	wrongAttempt := confirmationB
	wrongAttempt.Attempt++
	if err := a.VerifyRekeyConfirmation(wrongAttempt); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("wrong attempt = %v, want ErrRekeyConfirmation", err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey before confirmation = %v, want ErrRekeyState", err)
	}
	verifyRekeyPair(t, a, b, confirmationA)

	// Activation consumes the recorded verification state.
	activateRekeyPair(t, a, b)
	if err := a.VerifyRekeyConfirmation(confirmationB); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("after activation = %v, want ErrRekeyState", err)
	}
	a.Zero()
	if err := a.VerifyRekeyConfirmation(confirmationB); !errors.Is(err, ErrClosed) {
		t.Fatalf("after Zero = %v, want ErrClosed", err)
	}
}

// An authorization is good for one activation of one transition. A later
// rekey on the same Channel needs its own: neither the initiator's verified
// reply nor the responder's receive promotion from the completed transition
// may carry over, and the completed transition's reply does not verify again.
func TestSecondRekeyNeedsItsOwnVerification(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	firstA, firstB := testSessions(t)
	firstConfirmation := stageRekeyPair(t, a, b, firstA, firstB)
	firstReply := b.localConfirmation
	activateRekeyPair(t, a, b)
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("second ActivateRekey of one transition = %v, want ErrRekeyState", err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("second responder ActivateRekey of one transition = %v, want ErrRekeyState", err)
	}
	exchangeCurrentEpochRecords(t, a, b)

	secondA, secondB := testSessions(t)
	secondConfirmation, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("second ActivateRekey without verification = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(firstReply); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("first transition's reply against the second = %v, want ErrRekeyConfirmation", err)
	}
	if _, err := b.AcceptRekeyConfirmation(firstConfirmation); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("first transition's confirmation against the second = %v, want ErrRekeyConfirmation", err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after stale values = %v, want ErrRekeyState", err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("responder ActivateRekey on the first transition's promotion = %v, want ErrRekeyState", err)
	}
	verifyRekeyPair(t, a, b, secondConfirmation)
	if epoch := activateRekeyPair(t, a, b); epoch != 2 {
		t.Fatalf("second rekey epoch = %d, want 2", epoch)
	}
	exchangeCurrentEpochRecords(t, a, b)
}

// An abort discards the authorization along with the staged epoch, so a
// transition staged afterwards cannot be activated on the strength of a
// verification made for the aborted one. The responder's commitment to the
// aborted attempt ends when the next attempt's confirmation supersedes it.
func TestAbortRekeyDiscardsAuthorization(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	firstA, firstB := testSessions(t)
	stageRekeyPair(t, a, b, firstA, firstB) // initiator authorized, responder committed
	firstReply := b.localConfirmation
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}

	secondA, secondB := testSessions(t)
	secondConfirmation, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after abort and restage without verification = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(firstReply); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("aborted attempt's reply against the restage = %v, want ErrRekeyConfirmation", err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after the aborted attempt's reply = %v, want ErrRekeyState", err)
	}
	// The responder is still committed to the aborted attempt and cannot
	// withdraw on its own; the restage's confirmation releases it.
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("responder AbortRekey before the next confirmation = %v, want ErrRekeyCommitted", err)
	}
	reply := verifyRekeyPair(t, a, b, secondConfirmation)
	if reply == firstReply || reply.Attempt != 2 || b.peerConfirmation != secondConfirmation {
		t.Fatalf("responder did not move its commitment to the restage: reply %v", reply)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// From the second rekey on, a confirmation that arrives before the local
// StageRekey must be reported as "nothing staged", not as stale, and a
// confirmation left over from the finished transition is stale whether or
// not anything is staged.
func TestVerifyRekeyConfirmationAfterCompletedRekey(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	firstA, firstB := testSessions(t)
	staleA := stageRekeyPair(t, a, b, firstA, firstB)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)

	secondA, secondB := testSessions(t)
	defer secondB.Zero()
	earlyA, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(earlyA); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("confirmation before the local stage, after a completed rekey = %v, want ErrRekeyState", err)
	}
	if _, err := b.AcceptRekeyConfirmation(staleA); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("stale confirmation with nothing staged = %v, want ErrRekeyConfirmation", err)
	}
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(staleA); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("stale confirmation against the new stage = %v, want ErrRekeyConfirmation", err)
	}
	if b.peerConfirmationVerified {
		t.Fatal("a stale confirmation committed the responder")
	}
	reply, err := b.AcceptRekeyConfirmation(earlyA)
	if err != nil {
		t.Fatalf("buffered confirmation after the local stage = %v", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
}

// The responder's only authorization is the initiator's first authenticated
// staged-epoch record. Accepting the initiator's confirmation commits the
// responder but does not let it activate, so it never enters an epoch the
// initiator could still withdraw. After that record it can no longer abort
// and must complete the transition.
func TestResponderActivatesOnlyAfterStagedEpochRecord(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmationA, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after staging = %v, want ErrRekeyState", err)
	}
	reply, err := b.AcceptRekeyConfirmation(confirmationA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after accepting the confirmation = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	first, err := a.Seal([]byte("staged epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey before the staged-epoch record arrived = %v, want ErrRekeyState", err)
	}
	if epoch, err := b.Epoch(); err != nil || epoch != 0 {
		t.Fatalf("responder send epoch after refused activations = %d, %v", epoch, err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("first staged-epoch record: %v", err)
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) || !errors.Is(err, ErrRekeyState) {
		t.Fatalf("AbortRekey after receive promotion = %v, want ErrRekeyCommitted", err)
	}
	if epoch, err := b.ActivateRekey(); err != nil || epoch != 1 {
		t.Fatalf("ActivateRekey after an authenticated staged-epoch record = %d, %v", epoch, err)
	}
	exchangeCurrentEpochRecords(t, a, b)
}

// The procedure never produces a staged-epoch record before the initiator
// activates, so this forces the responder's sending direction into the staged
// epoch the way only a responder that departs from the procedure could. The
// initiator refuses the record and changes nothing: it is neither authorized
// nor moved into the epoch, so it can still abort, and it can still complete
// the transition in the normal order.
func TestInitiatorRefusesStagedEpochRecordBeforeActivating(t *testing.T) {
	setup := func(t *testing.T) (a, b *Channel, reply RekeyConfirmation, early []byte) {
		a, b = testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		confirmationA, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		reply, err = b.AcceptRekeyConfirmation(confirmationA)
		if err != nil {
			t.Fatal(err)
		}
		early = earlyStagedEpochRecord(t, b, []byte("responder first"), nil)

		staged := a.pendingRecv
		stagedChain, rekeySecret, pendingSecret := staged.chain, a.rekeySecret, a.pendingRekeySecret
		// Twice: a refusal must not leave anything behind that lets a repeat
		// through.
		for range 2 {
			if _, err := a.Open(early, nil); !errors.Is(err, ErrEpoch) || errors.Is(err, ErrRekeyStalled) {
				t.Fatalf("staged-epoch record before the initiator activated = %v, want a bare ErrEpoch", err)
			}
		}
		if a.recv.epoch != 0 || a.sendEpoch != 0 || a.pendingRecv != staged || !a.pendingSendLive {
			t.Fatal("refused staged-epoch record moved the initiator")
		}
		if staged.chain != stagedChain || staged.next != 0 || staged.replaySeen.seen || len(staged.ahead) != 0 || len(staged.skipped) != 0 {
			t.Fatal("refused staged-epoch record changed the staged receive state")
		}
		if a.rekeySecret != rekeySecret || a.pendingRekeySecret != pendingSecret || !a.pendingRekeyLive {
			t.Fatal("refused staged-epoch record advanced the rekey secret")
		}
		if a.graceLive || a.oldSinceActivate != 0 || a.peerConfirmationVerified {
			t.Fatal("refused staged-epoch record changed the transition state")
		}
		if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("initiator ActivateRekey on a staged-epoch record alone = %v, want ErrRekeyState", err)
		}
		return a, b, reply, early
	}

	t.Run("can still abort", func(t *testing.T) {
		a, _, _, early := setup(t)
		if err := a.AbortRekey(); err != nil {
			t.Fatalf("initiator AbortRekey after a refused staged-epoch record = %v", err)
		}
		if !rekeyIdle(a) || a.sendEpoch != 0 {
			t.Fatal("initiator is not idle on the old epoch after its abort")
		}
		if _, err := a.Open(early, nil); !errors.Is(err, ErrEpoch) {
			t.Fatalf("staged-epoch record after the abort = %v, want ErrEpoch", err)
		}
		again, peer := testSessions(t)
		peer.Zero()
		if _, err := a.StageRekey(again); err != nil {
			t.Fatalf("StageRekey after the abort = %v", err)
		}
	})

	t.Run("can still complete", func(t *testing.T) {
		a, b, reply, early := setup(t)
		if err := a.VerifyRekeyConfirmation(reply); err != nil {
			t.Fatal(err)
		}
		if epoch, err := a.ActivateRekey(); err != nil || epoch != 1 {
			t.Fatalf("initiator ActivateRekey after the verified reply = %d, %v", epoch, err)
		}
		// Once the initiator has activated, the same record is the ordinary
		// promoting record.
		if plaintext, err := a.Open(early, nil); err != nil || string(plaintext) != "responder first" {
			t.Fatalf("staged-epoch record after the initiator activated = %q, %v", plaintext, err)
		}
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
		if epoch := completeRekey(t, a, b); epoch != 2 {
			t.Fatalf("further rekey epoch = %d, want 2", epoch)
		}
	})
}

// A forged staged-epoch record must not authorize activation.
func TestForgedStagedEpochRecordDoesNotAuthorizeActivation(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	forged, err := a.Seal([]byte("staged epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	forged[len(forged)-1] ^= 1
	if _, err := b.Open(forged, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged staged-epoch record = %v, want ErrAuthentication", err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after a forged staged-epoch record = %v, want ErrRekeyState", err)
	}
}

// exchangeCurrentEpochRecords completes a transition: each endpoint
// authenticates one record from its peer, so both receive directions promote.
func exchangeCurrentEpochRecords(t testing.TB, a, b *Channel) {
	t.Helper()
	toB, err := a.Seal([]byte("to responder"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(toB, nil); err != nil {
		t.Fatal(err)
	}
	toA, err := b.Seal([]byte("to initiator"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(toA, nil); err != nil {
		t.Fatal(err)
	}
}

func TestNewRejectsNilSessionAsUsage(t *testing.T) {
	if _, err := NewChannel(nil, ChannelOptions{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("NewChannel(nil) = %v, want ake.ErrUsage", err)
	}
}

// A nil Session is caller misuse, not a closed Session: the documented action
// for ErrSessionClosed, a fresh handshake, would be the wrong advice. A closed
// Session keeps reporting ErrSessionClosed, and neither refusal stages
// anything.
func TestStageRekeyRejectsNilSessionAsUsage(t *testing.T) {
	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	if _, err := a.StageRekey(nil); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("StageRekey(nil) = %v, want ake.ErrUsage", err)
	}
	closed, peer := testSessions(t)
	defer peer.Zero()
	closed.Zero()
	if _, err := a.StageRekey(closed); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("StageRekey(closed Session) = %v, want ake.ErrSessionClosed", err)
	}
	if err := a.AbortRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("AbortRekey after refused stages = %v, want ErrRekeyState (nothing staged)", err)
	}
}
