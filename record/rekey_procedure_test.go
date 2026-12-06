// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math/rand/v2"
	"sync"
	"testing"

	"edo.dev/ake"
)

// sealRekeyValue carries a confirmation or reply in a record on the sender's
// active epoch, as an application would.
func sealRekeyValue(t testing.TB, from *Channel, value RekeyConfirmation) []byte {
	t.Helper()
	wire, err := from.Seal(value.Marshal(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func openRekeyValue(t testing.TB, to *Channel, wire []byte) RekeyConfirmation {
	t.Helper()
	plaintext, err := to.Open(wire, nil)
	if err != nil {
		t.Fatalf("open rekey control record: %v", err)
	}
	value, err := UnmarshalRekeyConfirmation(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func rekeyIdle(c *Channel) bool {
	return !c.pendingSendLive && c.pendingRecv == nil && !c.pendingRekeyLive &&
		!c.peerConfirmationLive && c.sendEpoch == c.recv.epoch
}

// requireConverged requires both endpoints to have no transition in progress
// on the wanted epoch and more than RekeyGrace records to open in each
// direction.
func requireConverged(t testing.TB, a, b *Channel, epoch uint32) {
	t.Helper()
	for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
		if !rekeyIdle(c) || c.sendEpoch != epoch {
			t.Fatalf("%s not idle on epoch %d: send=%d receive=%d staged send=%v staged receive=%v",
				name, epoch, c.sendEpoch, c.recv.epoch, c.pendingSendLive, c.pendingRecv != nil)
		}
	}
	for _, pair := range [][2]*Channel{{a, b}, {b, a}} {
		for i := range DefaultRekeyGrace + 6 {
			wire, err := pair[0].Seal([]byte("data"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pair[1].Open(wire, nil); err != nil {
				t.Fatalf("record %d on epoch %d did not open: %v", i, epoch, err)
			}
		}
	}
}

// completeRekey runs one whole rekey by the documented procedure and returns
// the epoch both endpoints reached.
func completeRekey(t testing.TB, a, b *Channel) uint32 {
	t.Helper()
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	epoch := activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	return epoch
}

func TestRekeySentinelRelations(t *testing.T) {
	if !errors.Is(ErrRekeyCommitted, ErrRekeyCommitted) || !errors.Is(ErrRekeyCommitted, ErrRekeyState) {
		t.Error("ErrRekeyCommitted does not match itself and ErrRekeyState")
	}
	if errors.Is(ErrRekeyState, ErrRekeyCommitted) || errors.Is(ErrRekeyConfirmation, ErrRekeyState) || errors.Is(ErrRekeyState, ErrRekeyConfirmation) {
		t.Error("ErrRekeyState, ErrRekeyCommitted and ErrRekeyConfirmation match more than documented")
	}
	if !errors.Is(ErrRekeyUnmatched, ErrRekeyUnmatched) || !errors.Is(ErrRekeyUnmatched, ErrRekeyState) ||
		errors.Is(ErrRekeyState, ErrRekeyUnmatched) || errors.Is(ErrRekeyUnmatched, ErrRekeyCommitted) ||
		errors.Is(ErrRekeyCommitted, ErrRekeyUnmatched) || errors.Is(ErrRekeyUnmatched, ErrRekeyConfirmation) {
		t.Error("ErrRekeyUnmatched must match itself and ErrRekeyState and nothing else")
	}
	if !errors.Is(ErrRekeyStalled, ErrRekeyStalled) || !errors.Is(ErrRekeyStalled, ErrEpoch) || errors.Is(ErrEpoch, ErrRekeyStalled) {
		t.Error("ErrRekeyStalled must match itself and ErrEpoch, and ErrEpoch must not match it")
	}
}

// A confirmation from an aborted attempt at the same epoch arrives after the
// responder answered the current one and the initiator activated. Its attempt
// number is lower than the committed one, so it is stale: the responder drops
// it, may not abort, and the pair converges on the new epoch.
func TestStaleConfirmationAfterAbortConverges(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})

	firstA, firstB := testSessions(t)
	firstB.Zero() // the responder never obtains this Session
	firstConfirmation, err := a.StageRekey(firstA)
	if err != nil {
		t.Fatal(err)
	}
	staleConfirmation := sealRekeyValue(t, a, firstConfirmation) // delayed
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}

	secondA, secondB := testSessions(t)
	secondConfirmation, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	current := sealRekeyValue(t, a, secondConfirmation)
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	reply, err := b.AcceptRekeyConfirmation(openRekeyValue(t, b, current))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}

	stale := openRekeyValue(t, b, staleConfirmation)
	if stale.Attempt != 1 || secondConfirmation.Attempt != 2 {
		t.Fatalf("attempt numbers = %d then %d, want 1 then 2", stale.Attempt, secondConfirmation.Attempt)
	}
	if _, err := b.AcceptRekeyConfirmation(stale); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("stale confirmation = %v, want ErrRekeyConfirmation", err)
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
	}
	if !b.pendingSendLive || b.pendingRecv == nil || b.peerConfirmation != secondConfirmation {
		t.Fatal("a stale confirmation disturbed the committed transition")
	}

	first, err := a.Seal([]byte("epoch 1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
	if epoch := completeRekey(t, a, b); epoch != 2 {
		t.Fatalf("further rekey epoch = %d, want 2", epoch)
	}
}

// The endpoints stage crossed handshakes, the initiator times out and retries,
// and its confirmation records arrive in the wrong order. The retry's
// handshake becomes a second candidate beside the crossed one, the responder
// answers the confirmation it kept, and it drops the confirmation of the
// withdrawn attempt as stale.
func TestCrossedThenReorderedConfirmationsConverge(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})

	firstA, firstPeer := testSessions(t)     // the initiator's attempt 1
	crossedPeer, crossedB := testSessions(t) // the responder's crossed attempt
	firstPeer.Zero()
	crossedPeer.Zero()
	firstConfirmation, err := a.StageRekey(firstA)
	if err != nil {
		t.Fatal(err)
	}
	delayedConfirmation := sealRekeyValue(t, a, firstConfirmation)
	if err := b.AddRekeyCandidate(crossedB); err != nil {
		t.Fatal(err)
	}
	// The responder has matched nothing, so it sends nothing. The initiator
	// times out, withdraws, and retries with a third handshake.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	retryA, retryB := testSessions(t)
	retryConfirmation, err := a.StageRekey(retryA)
	if err != nil {
		t.Fatal(err)
	}
	// The retry's confirmation overtakes its handshake: it does not match the
	// crossed candidate, and the responder keeps it without acting on it.
	kept := openRekeyValue(t, b, sealRekeyValue(t, a, retryConfirmation))
	if _, err := b.AcceptRekeyConfirmation(kept); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("retry confirmation against the crossed candidate = %v, want ErrRekeyState", err)
	}
	// The retry's handshake arrives and is staged beside the crossed one.
	crossed := b.candidates[0]
	if err := b.AddRekeyCandidate(retryB); err != nil {
		t.Fatalf("AddRekeyCandidate beside an unanswered candidate = %v", err)
	}
	if len(b.candidates) != 2 || b.candidates[0] != crossed || crossed.root == ([32]byte{}) {
		t.Fatal("the retry's handshake displaced the crossed candidate")
	}
	reply, err := b.AcceptRekeyConfirmation(kept)
	if err != nil {
		t.Fatalf("kept confirmation after staging = %v", err)
	}
	// Now the delayed confirmation of attempt 1 arrives.
	if _, err := b.AcceptRekeyConfirmation(openRekeyValue(t, b, delayedConfirmation)); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("delayed confirmation = %v, want ErrRekeyConfirmation", err)
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
	}
	if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
	if epoch := completeRekey(t, a, b); epoch != 2 {
		t.Fatalf("further rekey epoch = %d, want 2", epoch)
	}
}

// After a completed rekey the initiator starts another, times out before the
// responder has answered it, and withdraws. The responder then receives the
// withdrawn attempt's handshake and confirmation, in either order, and commits
// to it. It stays on the common epoch with records flowing, its reply
// authorizes nothing, and the next attempt supersedes the commitment.
func TestResponderCommittedToWithdrawnAttemptIsSuperseded(t *testing.T) {
	for _, confirmationFirst := range []bool{true, false} {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		if epoch := completeRekey(t, a, b); epoch != 1 {
			t.Fatalf("first rekey epoch = %d", epoch)
		}

		lateA, lateB := testSessions(t)
		confirmation, err := a.StageRekey(lateA)
		if err != nil {
			t.Fatal(err)
		}
		sealedConfirmation := sealRekeyValue(t, a, confirmation)
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}

		received := openRekeyValue(t, b, sealedConfirmation)
		if confirmationFirst {
			if _, err := b.AcceptRekeyConfirmation(received); !errors.Is(err, ErrRekeyState) {
				t.Fatalf("confirmation before the stage = %v, want ErrRekeyState", err)
			}
		}
		if err := b.AddRekeyCandidate(lateB); err != nil {
			t.Fatal(err)
		}
		reply, err := b.AcceptRekeyConfirmation(received)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("responder ActivateRekey of a withdrawn attempt = %v, want ErrRekeyState", err)
		}
		if err := a.VerifyRekeyConfirmation(reply); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("reply after the initiator's abort = %v, want ErrRekeyState", err)
		}
		// The responder is committed to an attempt nobody will activate; the
		// current epoch keeps working in both directions.
		if !b.peerConfirmationLive || b.sendEpoch != 1 || b.recv.epoch != 1 || !rekeyIdle(a) {
			t.Fatal("responder is not committed on the common epoch with an idle initiator")
		}
		exchangeCurrentEpochRecords(t, a, b)
		withdrawn := b.pendingRecv
		if epoch := completeRekey(t, a, b); epoch != 2 {
			t.Fatalf("further rekey epoch = %d, want 2", epoch)
		}
		if withdrawn.chain != ([32]byte{}) {
			t.Fatal("the superseded transition's receive chain was not destroyed")
		}
		requireConverged(t, a, b, 2)
	}
}

// The initiator gives up after the responder committed, for example because
// the reply was lost. It sends nothing. The responder stays committed with
// the old epoch usable in both directions, and the confirmation of the next
// attempt, which carries a higher attempt number and names another candidate,
// releases it: the superseded transition's secrets are destroyed and the new
// attempt completes without any further round.
func TestHigherAttemptConfirmationSupersedesCommitment(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	firstReply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	// The reply never arrives.
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) || !errors.Is(err, ErrRekeyState) {
		t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
	}
	if !b.pendingSendLive || b.pendingRecv == nil || !b.pendingRekeyLive {
		t.Fatal("refused AbortRekey changed the staged transition")
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatalf("initiator AbortRekey = %v", err)
	}
	if err := a.AbortRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("second AbortRekey = %v, want ErrRekeyState", err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey of a withdrawn attempt = %v, want ErrRekeyState", err)
	}
	exchangeCurrentEpochRecords(t, a, b) // the old epoch keeps working

	superseded := b.pendingRecv
	supersededSend, supersededSecret, activeSecret := b.pendingSend, b.pendingRekeySecret, b.rekeySecret
	supersededAdmitKey, activeAdmitKey := b.pendingAdmitKey, b.admitKey
	nextA, nextB := testSessions(t)
	next, err := a.StageRekey(nextA)
	if err != nil {
		t.Fatal(err)
	}
	if next.Epoch != confirmation.Epoch || next.Attempt != confirmation.Attempt+1 {
		t.Fatalf("next attempt = epoch %d attempt %d, want epoch %d attempt %d", next.Epoch, next.Attempt, confirmation.Epoch, confirmation.Attempt+1)
	}
	if err := b.AddRekeyCandidate(nextB); err != nil {
		t.Fatalf("AddRekeyCandidate on a committed responder = %v", err)
	}
	if b.pendingRecv != superseded || b.pendingSend != supersededSend || b.peerConfirmation != confirmation || len(b.candidates) != 1 {
		t.Fatal("staging a candidate disturbed the commitment")
	}
	candidate := b.candidates[0]
	wantSend, wantReceive, wantSecret := candidate.send, candidate.receive, candidate.rekeySecret
	wantAdmitKey := candidate.admitKey
	reply, err := b.AcceptRekeyConfirmation(openRekeyValue(t, b, sealRekeyValue(t, a, next)))
	if err != nil {
		t.Fatalf("confirmation with a higher attempt number = %v", err)
	}
	if reply == firstReply || reply.Attempt != next.Attempt || reply.Epoch != next.Epoch {
		t.Fatalf("superseding reply = %v", reply)
	}
	if superseded.chain != ([32]byte{}) || superseded.epoch != 0 || b.pendingRecv == superseded {
		t.Fatal("the superseded transition's receive state was not destroyed")
	}
	if b.pendingSend != wantSend || b.pendingRecv.chain != wantReceive || b.pendingRekeySecret != wantSecret ||
		b.pendingSend == supersededSend || b.pendingRekeySecret == supersededSecret {
		t.Fatal("the pending transition is not the named candidate's")
	}
	if wantAdmitKey == ([32]byte{}) || b.pendingAdmitKey != wantAdmitKey || b.pendingAdmitKey == supersededAdmitKey ||
		b.pendingAdmitKey != a.pendingAdmitKey || b.admitKey != activeAdmitKey {
		t.Fatal("the pending admission key is not the named candidate's")
	}
	if *candidate != (rekeyCandidate{}) || len(b.candidates) != 0 {
		t.Fatal("the committed candidate, with its epoch root, was not erased")
	}
	if b.peerConfirmation != next || b.localConfirmation != reply || b.rekeySecret != activeSecret || b.sendEpoch != 0 || b.recv.epoch != 0 {
		t.Fatal("superseding changed more than the commitment")
	}
	// The superseded attempt's confirmation is now stale.
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("superseded attempt's confirmation = %v, want ErrRekeyConfirmation", err)
	}
	if err := a.VerifyRekeyConfirmation(firstReply); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("superseded attempt's reply = %v, want ErrRekeyConfirmation", err)
	}
	if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A lost reply is resent by offering the same confirmation again.
func TestAcceptRekeyConfirmationRepeatsReply(t *testing.T) {
	var absent *Channel
	if _, err := absent.AcceptRekeyConfirmation(RekeyConfirmation{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("nil Channel = %v, want ake.ErrUsage", err)
	}
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("nothing staged = %v, want ErrRekeyState", err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	wrong := confirmation
	wrong.Tag[0] ^= 1
	if reply, err := b.AcceptRekeyConfirmation(wrong); !errors.Is(err, ErrRekeyState) || reply != (RekeyConfirmation{}) {
		t.Fatalf("mismatch = %v, %v; want the zero value and ErrRekeyState", reply, err)
	}
	if b.peerConfirmationVerified || b.peerConfirmationLive || len(b.candidates) != 1 {
		t.Fatal("a mismatch committed the responder")
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil || reply.Tag == ([32]byte{}) || reply.Tag == confirmation.Tag || reply.Epoch != 1 || reply.Attempt != confirmation.Attempt {
		t.Fatalf("AcceptRekeyConfirmation = %v, %v", reply, err)
	}
	for range 3 {
		again, err := b.AcceptRekeyConfirmation(confirmation)
		if err != nil || again != reply {
			t.Fatalf("repeated AcceptRekeyConfirmation = %v, %v; want the same reply", again, err)
		}
	}
	// A mismatch after the commitment changes nothing: with the committed
	// attempt number it is stale.
	if _, err := b.AcceptRekeyConfirmation(wrong); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("later mismatch = %v, want ErrRekeyConfirmation", err)
	}
	if again, err := b.AcceptRekeyConfirmation(confirmation); err != nil || again != reply {
		t.Fatalf("AcceptRekeyConfirmation after a later mismatch = %v, %v; want the same reply", again, err)
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("AbortRekey after a later mismatch = %v, want ErrRekeyCommitted", err)
	}
	// Accepting never authorizes the responder's own activation.
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("responder ActivateRekey after accepting = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	first, err := a.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	// The reply stays available until the responder itself activates.
	if again, err := b.AcceptRekeyConfirmation(confirmation); err != nil || again != reply {
		t.Fatalf("AcceptRekeyConfirmation after promotion = %v, %v", again, err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	// Once the transition has completed its confirmation names a past epoch.
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("AcceptRekeyConfirmation after activation = %v, want ErrRekeyConfirmation", err)
	}
	b.Zero()
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrClosed) {
		t.Fatalf("after Zero = %v, want ErrClosed", err)
	}
}

// Each role has its own calls. The other role's call is a usage error that
// changes nothing.
func TestRekeyRoleMisuseIsUsageError(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	if err := b.VerifyRekeyConfirmation(confirmation); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("responder VerifyRekeyConfirmation = %v, want ake.ErrUsage", err)
	}
	if b.peerConfirmationVerified || b.peerConfirmationLive || b.pendingSendLive || len(b.candidates) != 1 {
		t.Fatal("responder VerifyRekeyConfirmation committed the responder")
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	staged := a.pendingRecv
	for _, value := range []RekeyConfirmation{reply, confirmation} {
		if got, err := a.AcceptRekeyConfirmation(value); !errors.Is(err, ake.ErrUsage) || got != (RekeyConfirmation{}) {
			t.Fatalf("initiator AcceptRekeyConfirmation = %v, %v; want ake.ErrUsage", got, err)
		}
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("initiator AcceptRekeyConfirmation authorized an activation: %v", err)
	}
	if !a.pendingSendLive || a.pendingRecv != staged || a.peerConfirmationVerified {
		t.Fatal("initiator AcceptRekeyConfirmation changed the staged transition")
	}
	verifyRekeyPair(t, a, b, confirmation)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Once the reply has verified, a stale or foreign value that arrives later is
// dropped without revoking the authorization.
func TestLaterMismatchKeepsInitiatorAuthorization(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation := stageRekeyPair(t, a, b, freshA, freshB)
	wrongTag := b.localConfirmation
	wrongTag.Tag[31] ^= 1
	wrongEpoch := b.localConfirmation
	wrongEpoch.Epoch++
	wrongAttempt := b.localConfirmation
	wrongAttempt.Attempt++
	for _, stale := range []RekeyConfirmation{wrongTag, wrongEpoch, wrongAttempt, confirmation, {}} {
		if err := a.VerifyRekeyConfirmation(stale); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("non-matching value = %v, want ErrRekeyConfirmation", err)
		}
	}
	if epoch, err := a.ActivateRekey(); err != nil || epoch != 1 {
		t.Fatalf("ActivateRekey after later mismatches = %d, %v", epoch, err)
	}
}

// TestConcurrentRekeyCallsKeepInvariants runs every rekey call, Seal and Open
// from many goroutines at once. The goroutines respect only the message
// types: confirmations go to AcceptRekeyConfirmation and replies to
// VerifyRekeyConfirmation; one further step offers confirmations and replies
// whose attempt number was altered, which must never be accepted. Timing,
// order, loss and duplication are arbitrary. Throughout, the responder's
// sending epoch never passes the initiator's and every call returns only a
// documented error; afterwards the documented recovery steps bring the pair
// to a common epoch, and a concurrent Zero closes both ends.
func TestConcurrentRekeyCallsKeepInvariants(t *testing.T) {
	opts := ChannelOptions{ReplayWindow: MaxReplayWindow, MaxSkip: MaxReplayWindow}
	a, b := testChannels(t, opts, opts)
	const (
		attempts   = 10
		workers    = 6
		iterations = 300
	)
	var (
		mu            sync.Mutex
		initiatorNext []*ake.Session
		responderNext []*ake.Session
		confirmations []RekeyConfirmation
		replies       []RekeyConfirmation
		toInitiator   [][]byte
		toResponder   [][]byte
		activations   int
	)
	for range attempts {
		freshA, freshB := testSessions(t)
		initiatorNext = append(initiatorNext, freshA)
		responderNext = append(responderNext, freshB)
	}
	takeSession := func(queue *[]*ake.Session) *ake.Session {
		mu.Lock()
		defer mu.Unlock()
		if len(*queue) == 0 {
			return nil
		}
		session := (*queue)[0]
		*queue = (*queue)[1:]
		return session
	}
	// A refused StageRekey or AddRekeyCandidate leaves its Session live, so
	// the attempt is offered again later; ErrClosed ends it. An
	// AddRekeyCandidate beside a committed transition or other candidates
	// succeeds like any other.
	finishStage := func(queue *[]*ake.Session, session *ake.Session, err error) {
		if errors.Is(err, ErrRekeyState) {
			if _, exportErr := session.Export("still-live"); exportErr != nil {
				t.Errorf("refused StageRekey or AddRekeyCandidate consumed its Session: %v", exportErr)
			}
			mu.Lock()
			*queue = append([]*ake.Session{session}, *queue...)
			mu.Unlock()
			return
		}
		session.Zero()
	}
	add := func(list *[]RekeyConfirmation, value RekeyConfirmation) {
		mu.Lock()
		*list = append(*list, value)
		mu.Unlock()
	}
	pick := func(r *rand.Rand, list *[]RekeyConfirmation) (RekeyConfirmation, bool) {
		mu.Lock()
		defer mu.Unlock()
		if len(*list) == 0 {
			return RekeyConfirmation{}, false
		}
		// Half of the picks are the newest value, the rest any earlier one, so
		// current and stale values both arrive.
		if r.IntN(2) == 0 {
			return (*list)[len(*list)-1], true
		}
		return (*list)[r.IntN(len(*list))], true
	}
	only := func(t *testing.T, call string, err error, allowed ...error) {
		t.Helper()
		if err == nil {
			return
		}
		for _, target := range allowed {
			if errors.Is(err, target) {
				return
			}
		}
		t.Errorf("%s = %v", call, err)
	}
	// The responder follows: read its epoch first, so a concurrent initiator
	// activation can only widen the margin.
	follows := func(t *testing.T, extra ...error) {
		t.Helper()
		responderEpoch, errB := b.Epoch()
		initiatorEpoch, errA := a.Epoch()
		only(t, "responder Epoch", errB, extra...)
		only(t, "initiator Epoch", errA, extra...)
		if errA == nil && errB == nil && responderEpoch > initiatorEpoch {
			t.Errorf("responder sends on epoch %d while the initiator sends on %d", responderEpoch, initiatorEpoch)
		}
	}
	step := func(t *testing.T, r *rand.Rand, extra ...error) {
		t.Helper()
		allow := func(sentinels ...error) []error { return append(sentinels, extra...) }
		switch r.IntN(14) {
		case 0:
			if session := takeSession(&initiatorNext); session != nil {
				confirmation, err := a.StageRekey(session)
				only(t, "initiator StageRekey", err, allow(ErrRekeyState)...)
				if err == nil {
					add(&confirmations, confirmation)
				}
				finishStage(&initiatorNext, session, err)
			}
		case 1:
			if session := takeSession(&responderNext); session != nil {
				err := b.AddRekeyCandidate(session)
				only(t, "AddRekeyCandidate", err, allow(ErrRekeyState)...)
				finishStage(&responderNext, session, err)
			}
		case 2, 3:
			if confirmation, ok := pick(r, &confirmations); ok {
				reply, err := b.AcceptRekeyConfirmation(confirmation)
				only(t, "AcceptRekeyConfirmation", err, allow(ErrRekeyConfirmation, ErrRekeyState)...)
				if err == nil {
					add(&replies, reply)
				}
			}
		case 4, 5:
			if reply, ok := pick(r, &replies); ok {
				only(t, "VerifyRekeyConfirmation", a.VerifyRekeyConfirmation(reply), allow(ErrRekeyConfirmation, ErrRekeyState)...)
			}
		case 6:
			_, err := a.ActivateRekey()
			only(t, "initiator ActivateRekey", err, allow(ErrRekeyState)...)
			if err == nil {
				mu.Lock()
				activations++
				mu.Unlock()
			}
		case 7:
			_, err := b.ActivateRekey()
			only(t, "responder ActivateRekey", err, allow(ErrRekeyState)...)
		case 8:
			if r.IntN(8) == 0 {
				only(t, "initiator AbortRekey", a.AbortRekey(), allow(ErrRekeyState)...)
			}
		case 9:
			if r.IntN(8) == 0 {
				only(t, "responder AbortRekey", b.AbortRekey(), allow(ErrRekeyState)...)
			}
		case 10:
			// The tag authenticates the attempt number: a real confirmation
			// or reply with another number, higher or lower, matches only
			// with probability about 2^-256 for ideal outputs, so in effect
			// it supersedes nothing and authorizes nothing.
			delta := uint32(1 + r.IntN(3))
			if r.IntN(2) == 0 {
				delta = -delta
			}
			if confirmation, ok := pick(r, &confirmations); ok {
				confirmation.Attempt += delta
				_, err := b.AcceptRekeyConfirmation(confirmation)
				if err == nil {
					t.Error("AcceptRekeyConfirmation accepted an altered attempt number")
				}
				only(t, "AcceptRekeyConfirmation of an altered attempt number", err, allow(ErrRekeyConfirmation, ErrRekeyState)...)
			}
			if reply, ok := pick(r, &replies); ok {
				reply.Attempt += delta
				err := a.VerifyRekeyConfirmation(reply)
				if err == nil {
					t.Error("VerifyRekeyConfirmation accepted an altered attempt number")
				}
				only(t, "VerifyRekeyConfirmation of an altered attempt number", err, allow(ErrRekeyConfirmation, ErrRekeyState)...)
			}
		case 11:
			wire, err := a.Seal([]byte("from initiator"), nil)
			only(t, "initiator Seal", err, extra...)
			if err == nil {
				mu.Lock()
				toResponder = append(toResponder, wire)
				mu.Unlock()
			}
		case 12:
			wire, err := b.Seal([]byte("from responder"), nil)
			only(t, "responder Seal", err, extra...)
			if err == nil {
				mu.Lock()
				toInitiator = append(toInitiator, wire)
				mu.Unlock()
			}
		case 13:
			to, queue, want := b, &toResponder, "from initiator"
			if r.IntN(2) == 0 {
				to, queue, want = a, &toInitiator, "from responder"
			}
			mu.Lock()
			var wire []byte
			if len(*queue) != 0 {
				wire = (*queue)[r.IntN(len(*queue))]
			}
			mu.Unlock()
			if wire != nil {
				plaintext, err := to.Open(wire, nil)
				only(t, "Open", err, allow(ErrReplay, ErrEpoch, ErrTooOld)...)
				if err == nil && string(plaintext) != want {
					t.Errorf("Open = %q, want %q", plaintext, want)
				}
			}
		}
		follows(t, extra...)
	}
	hammer := func(t *testing.T, seed uint64, during func(), extra ...error) {
		t.Helper()
		var wg sync.WaitGroup
		for worker := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r := rand.New(rand.NewPCG(seed, uint64(worker)))
				for range iterations {
					step(t, r, extra...)
				}
			}()
		}
		if during != nil {
			during()
		}
		wg.Wait()
	}

	hammer(t, 1, nil)
	if t.Failed() {
		return
	}

	// Recover by the documented steps. The initiator withdraws whatever it
	// still has staged and sends nothing about it; its next record lets a
	// committed responder follow a transition that was activated.
	if a.pendingSendLive {
		if err := a.AbortRekey(); err != nil {
			t.Fatalf("initiator AbortRekey before activation = %v", err)
		}
	}
	lead, err := a.Seal([]byte("lead"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(lead, nil); err != nil {
		t.Fatalf("responder cannot open the initiator's current epoch: %v", err)
	}
	if b.pendingSendLive {
		if _, err := b.ActivateRekey(); err != nil {
			// Not promoted, so the responder is committed to an attempt the
			// initiator withdrew. It stays committed on the current epoch
			// until the next attempt supersedes it.
			if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
				t.Fatalf("responder that could not follow is not committed: %v", err)
			}
		}
	}
	follow, err := b.Seal([]byte("follow"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(follow, nil); err != nil {
		t.Fatalf("initiator cannot open the responder's current epoch: %v", err)
	}
	epoch, err := a.Epoch()
	if err != nil {
		t.Fatal(err)
	}
	if int(epoch) != activations {
		t.Fatalf("initiator epoch %d after %d successful activations", epoch, activations)
	}
	if !rekeyIdle(a) || b.sendEpoch != epoch || b.recv.epoch != epoch {
		t.Fatalf("pair is not on epoch %d: initiator idle=%v, responder send=%d receive=%d", epoch, rekeyIdle(a), b.sendEpoch, b.recv.epoch)
	}
	// The next attempt completes whatever the responder still holds.
	if next := completeRekey(t, a, b); next != epoch+1 {
		t.Fatalf("rekey after the concurrent phase = %d, want %d", next, epoch+1)
	}
	requireConverged(t, a, b, epoch+1)
	t.Logf("%d of %d attempts activated under concurrency", activations, attempts)

	// Zero may land between any two calls.
	for range 3 {
		freshA, freshB := testSessions(t)
		initiatorNext = append(initiatorNext, freshA)
		responderNext = append(responderNext, freshB)
	}
	hammer(t, 2, func() {
		a.Zero()
		b.Zero()
	}, ErrClosed)
	for _, session := range append(initiatorNext, responderNext...) {
		session.Zero()
	}
	for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
		if err := c.AbortRekey(); !errors.Is(err, ErrClosed) {
			t.Fatalf("%s AbortRekey after Zero = %v, want ErrClosed", name, err)
		}
	}
	if _, err := b.AcceptRekeyConfirmation(RekeyConfirmation{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("AcceptRekeyConfirmation after Zero = %v, want ErrClosed", err)
	}
	if err := a.VerifyRekeyConfirmation(RekeyConfirmation{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("VerifyRekeyConfirmation after Zero = %v, want ErrClosed", err)
	}
}
