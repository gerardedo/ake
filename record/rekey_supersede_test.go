// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math"
	"testing"

	"edo.dev/ake"
)

// candidateConfirmation computes, from a responder candidate's own root, the
// initiator confirmation that would name it with the given attempt number. No
// initiator that follows the procedure issues such a value for an attempt
// number it did not use; tests use it to reach states the procedure excludes.
func candidateConfirmation(t testing.TB, b *Channel, candidate *rekeyCandidate, attempt uint32) RekeyConfirmation {
	t.Helper()
	tag, err := deriveRekeyConfirmation(&candidate.root, b.binding, candidate.epoch, attempt, b.recvDir)
	if err != nil {
		t.Fatal(err)
	}
	return RekeyConfirmation{Epoch: candidate.epoch, Attempt: attempt, Tag: tag}
}

// withdrawnAttempt has the initiator stage and then withdraw one attempt. It
// returns the attempt's confirmation and the responder's Session for its
// handshake, which the caller delivers late or never.
func withdrawnAttempt(t testing.TB, a *Channel) (RekeyConfirmation, *ake.Session) {
	t.Helper()
	sessionA, sessionB := testSessions(t)
	confirmation, err := a.StageRekey(sessionA)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	return confirmation, sessionB
}

// The handshake of an attempt the initiator gave up arrives late, after the
// responder has staged the current attempt's handshake. It becomes one more
// candidate and displaces nothing, so the current attempt completes without
// an extra round. The same holds when it arrives after the responder has
// committed to the current attempt.
func TestDelayedHandshakeOfOlderAttemptDoesNotDisplaceCurrent(t *testing.T) {
	for _, afterCommit := range []bool{false, true} {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		_, delayedB := withdrawnAttempt(t, a)

		currentA, currentB := testSessions(t)
		confirmation, err := a.StageRekey(currentA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(currentB); err != nil {
			t.Fatal(err)
		}
		current := b.candidates[0]
		wantReceive := current.receive
		if afterCommit {
			if _, err := b.AcceptRekeyConfirmation(confirmation); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.AddRekeyCandidate(delayedB); err != nil {
			t.Fatalf("delayed handshake of the older attempt = %v", err)
		}
		if afterCommit {
			if b.pendingRecv == nil || b.pendingRecv.chain != wantReceive || b.peerConfirmation != confirmation || len(b.candidates) != 1 {
				t.Fatal("the delayed handshake disturbed the commitment to the current attempt")
			}
		} else {
			if len(b.candidates) != 2 {
				t.Fatalf("responder holds %d candidates, want 2", len(b.candidates))
			}
			requireCandidates(t, b, current, b.candidates[1])
		}
		// One exchange, no timeout, no retry.
		reply, err := b.AcceptRekeyConfirmation(openRekeyValue(t, b, sealRekeyValue(t, a, confirmation)))
		if err != nil {
			t.Fatalf("the current attempt's confirmation after a delayed handshake = %v", err)
		}
		if b.pendingRecv.chain != wantReceive {
			t.Fatal("the responder committed to the delayed handshake")
		}
		if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
			t.Fatal(err)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
		if len(b.candidates) != 0 {
			t.Fatal("the delayed handshake's candidate outlived the transition")
		}
	}
}

// Only a higher attempt number supersedes. The responder is committed to
// attempt 2 and still holds the candidate of the withdrawn attempt 1. That
// attempt's real confirmation, delayed, carries the lower number; a value
// computed for the same candidate with the committed number carries an equal
// one. Both are stale, and the commitment and the candidate stay as they were.
func TestLowerOrEqualAttemptDoesNotSupersede(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	olderConfirmation, olderB := withdrawnAttempt(t, a)
	if err := b.AddRekeyCandidate(olderB); err != nil {
		t.Fatal(err)
	}
	older := b.candidates[0]

	currentA, currentB := testSessions(t)
	confirmation := stageRekeyPair(t, a, b, currentA, currentB)
	if olderConfirmation.Attempt != 1 || confirmation.Attempt != 2 || olderConfirmation.Epoch != confirmation.Epoch {
		t.Fatalf("attempts = %d then %d, epochs %d and %d", olderConfirmation.Attempt, confirmation.Attempt, olderConfirmation.Epoch, confirmation.Epoch)
	}
	committed := snapshotStaged(t, b)
	requireCandidates(t, b, older)
	// The delayed confirmation is the genuine one for a candidate the
	// responder holds: only its number keeps it from superseding.
	if got := candidateConfirmation(t, b, older, 1); got != olderConfirmation {
		t.Fatal("the older confirmation does not name the older candidate")
	}
	for name, stale := range map[string]RekeyConfirmation{
		"lower": olderConfirmation,
		"equal": candidateConfirmation(t, b, older, confirmation.Attempt),
	} {
		if reply, err := b.AcceptRekeyConfirmation(stale); !errors.Is(err, ErrRekeyConfirmation) || reply != (RekeyConfirmation{}) {
			t.Fatalf("%s attempt number = %v, %v; want ErrRekeyConfirmation", name, reply, err)
		}
		requireStagedUnchanged(t, b, committed)
		requireCandidates(t, b, older)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// The tag authenticates the attempt number. A confirmation whose Attempt
// field was raised or lowered in transit matches no candidate, whether the
// responder is committed or not, so it can neither commit nor supersede.
func TestAlteredAttemptNumberDoesNotMatch(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	withdrawnAttempt(t, a) // the attempt under test is number 2
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	candidate := b.candidates[0]
	for _, attempt := range []uint32{0, confirmation.Attempt - 1, confirmation.Attempt + 1, math.MaxUint32} {
		altered := confirmation
		altered.Attempt = attempt
		if reply, err := b.AcceptRekeyConfirmation(altered); !errors.Is(err, ErrRekeyState) || reply != (RekeyConfirmation{}) {
			t.Fatalf("attempt %d in place of %d = %v, %v; want ErrRekeyState", attempt, confirmation.Attempt, reply, err)
		}
		if b.peerConfirmationLive || b.pendingSendLive {
			t.Fatal("an altered attempt number committed the responder")
		}
		requireCandidates(t, b, candidate)
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	// A second candidate is available to supersede with, but the committed
	// confirmation with a raised number does not name it or anything else.
	otherA, otherB := testSessions(t)
	otherA.Zero()
	if err := b.AddRekeyCandidate(otherB); err != nil {
		t.Fatal(err)
	}
	committed := snapshotStaged(t, b)
	raised := confirmation
	raised.Attempt++
	if _, err := b.AcceptRekeyConfirmation(raised); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("committed confirmation with a raised attempt number = %v, want ErrRekeyState", err)
	}
	requireStagedUnchanged(t, b, committed)
	// The reply's number is authenticated the same way.
	alteredReply := reply
	alteredReply.Attempt++
	if err := a.VerifyRekeyConfirmation(alteredReply); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("reply with an altered attempt number = %v, want ErrRekeyConfirmation", err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after an altered reply = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Once the receiving direction has promoted to the committed transition, the
// initiator has activated it and nothing may take it away.
//
// Through the API the state cannot even be approached: promotion destroys the
// candidates, and a confirmation for the epoch just entered is stale. The
// second subtest forces a candidate for the following epoch into the Channel
// to reach the superseding step itself, which must refuse and change nothing.
func TestSupersedingRefusedAfterReceivePromotion(t *testing.T) {
	setup := func(t *testing.T) (a, b *Channel, other *rekeyCandidate, committed RekeyConfirmation) {
		a, b = testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		committed = stageRekeyPair(t, a, b, freshA, freshB)
		otherA, otherB := testSessions(t)
		otherA.Zero()
		if err := b.AddRekeyCandidate(otherB); err != nil {
			t.Fatal(err)
		}
		other = b.candidates[0]
		if _, err := a.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		return a, b, other, committed
	}
	promote := func(t *testing.T, a, b *Channel) {
		t.Helper()
		first, err := a.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Open(first, nil); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("stale by epoch", func(t *testing.T) {
		a, b, other, committed := setup(t)
		// Computed before promotion, while the candidate still has its root.
		superseding := candidateConfirmation(t, b, other, committed.Attempt+1)
		promote(t, a, b)
		pendingSend, secret := b.pendingSend, b.rekeySecret
		if reply, err := b.AcceptRekeyConfirmation(superseding); !errors.Is(err, ErrRekeyConfirmation) || reply != (RekeyConfirmation{}) {
			t.Fatalf("superseding confirmation after receive promotion = %v, %v; want ErrRekeyConfirmation", reply, err)
		}
		if !b.pendingSendLive || b.pendingSend != pendingSend || b.rekeySecret != secret || b.peerConfirmation != committed {
			t.Fatal("a refused superseding confirmation changed the transition the responder must complete")
		}
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatalf("ActivateRekey after a refused superseding confirmation = %v", err)
		}
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("superseding step", func(t *testing.T) {
		a, b, _, committed := setup(t)
		promote(t, a, b)
		// A candidate for the epoch after the one the receiving direction
		// entered; AddRekeyCandidate refuses to create one in this state.
		forced := &rekeyCandidate{epoch: b.recv.epoch + 1}
		for i := range forced.root {
			forced.root[i], forced.send[i], forced.receive[i], forced.rekeySecret[i] = 1, 2, 3, 4
		}
		kept := *forced
		b.candidates = append(b.candidates, forced)
		superseding := candidateConfirmation(t, b, forced, committed.Attempt+1)
		pendingSend, secret := b.pendingSend, b.rekeySecret
		if reply, err := b.AcceptRekeyConfirmation(superseding); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) || reply != (RekeyConfirmation{}) {
			t.Fatalf("superseding a transition the receiving direction entered = %v, %v; want a bare ErrRekeyState", reply, err)
		}
		if !b.pendingSendLive || b.pendingSend != pendingSend || b.pendingRecv != nil || b.rekeySecret != secret ||
			b.peerConfirmation != committed || len(b.candidates) != 1 || *forced != kept {
			t.Fatal("the refused superseding step changed state")
		}
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatalf("ActivateRekey after the refused superseding step = %v", err)
		}
		// Completion sweeps whatever candidates are left.
		if *forced != (rekeyCandidate{}) || len(b.candidates) != 0 {
			t.Fatal("ActivateRekey kept a candidate")
		}
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})
}

// A confirmation that arrives before its handshake is refused with
// ErrRekeyState, as often as it is offered and without any effect, and is
// accepted once AddRekeyCandidate has produced the candidate it names.
func TestConfirmationBeforeHandshakeIsAcceptedAfterAddRekeyCandidate(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	early := openRekeyValue(t, b, sealRekeyValue(t, a, confirmation))
	unrelatedA, unrelatedB := testSessions(t)
	unrelatedA.Zero()
	for i := range 3 {
		if reply, err := b.AcceptRekeyConfirmation(early); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) || reply != (RekeyConfirmation{}) {
			t.Fatalf("confirmation before its handshake = %v, %v; want a bare ErrRekeyState", reply, err)
		}
		if b.peerConfirmationLive || b.pendingSendLive {
			t.Fatal("an early confirmation committed the responder")
		}
		// Another handshake arriving meanwhile does not make it match.
		if i == 0 {
			if err := b.AddRekeyCandidate(unrelatedB); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	reply, err := b.AcceptRekeyConfirmation(early)
	if err != nil {
		t.Fatalf("kept confirmation after its handshake = %v", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// What happens when an application drops a confirmation that overtook its
// handshake, where the documentation says to keep it: the handshake that
// arrives afterwards becomes a candidate nothing names, the responder stays
// silent, and that attempt is lost to the initiator's timeout. Nothing else
// is: the next attempt completes at once and sweeps the orphan.
func TestDroppedEarlyConfirmationCostsOnlyThatAttempt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("confirmation before its handshake = %v, want ErrRekeyState", err)
	}
	// The application drops the confirmation here. The handshake arrives.
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	orphan := b.candidates[0]
	if b.peerConfirmationLive || b.pendingSendLive {
		t.Fatal("the responder committed without a confirmation")
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("initiator ActivateRekey without a reply = %v, want ErrRekeyState", err)
	}
	exchangeCurrentEpochRecords(t, a, b)   // the old epoch keeps working
	if err := a.AbortRekey(); err != nil { // the initiator's timeout
		t.Fatal(err)
	}
	completed, stageErr := documentedAttempt(t, a, b)
	if !completed {
		t.Fatalf("the next attempt did not complete: AddRekeyCandidate = %v", stageErr)
	}
	if *orphan != (rekeyCandidate{}) {
		t.Fatal("the unnamed candidate was not destroyed")
	}
	requireConverged(t, a, b, 1)
}

// The initiator's half of the remedy: when the responder dropped a
// confirmation that overtook its handshake, the same confirmation sent again
// after the handshake arrived completes that very attempt. No abort, no new
// handshake and no further one-time prekey are needed, and a repeat after the
// commit gets the same reply.
func TestResentConfirmationRecoversAttemptAfterEarlyDrop(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("confirmation before its handshake = %v, want ErrRekeyState", err)
	}
	// The responder drops the value; the handshake then arrives.
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	// The initiator resends the unchanged confirmation.
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatalf("resent confirmation after the handshake: %v", err)
	}
	if again, err := b.AcceptRekeyConfirmation(confirmation); err != nil || again != reply {
		t.Fatalf("a further resend = %v, %v; want the same reply", again, err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
	if got := a.attempt; got != 1 {
		t.Fatalf("the initiator used %d attempts, want the first one to complete", got)
	}
}

// A confirmation for an epoch beyond the next one can never match: candidates
// exist only one epoch ahead, and the initiator cannot stage further before
// the responder has followed. It is discarded like a stale one, in every
// responder state, so an application never keeps it.
func TestConfirmationBeyondNextEpochIsDiscarded(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	completeRekey(t, a, b) // both on epoch 1; the next epoch is 2
	beyond := []RekeyConfirmation{
		{Epoch: 3, Attempt: 9},
		{Epoch: maxEpoch, Attempt: 9},
		{Epoch: maxEpoch + 1, Attempt: 9},
		{Epoch: math.MaxUint32, Attempt: math.MaxUint32},
	}
	requireDiscarded := func(when string) {
		t.Helper()
		for _, confirmation := range beyond {
			reply, err := b.AcceptRekeyConfirmation(confirmation)
			if !errors.Is(err, ErrRekeyConfirmation) || errors.Is(err, ErrRekeyState) || reply != (RekeyConfirmation{}) {
				t.Fatalf("%s: confirmation for epoch %d = %v, %v; want ErrRekeyConfirmation", when, confirmation.Epoch, reply, err)
			}
		}
	}
	requireDiscarded("nothing staged")

	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	candidate := b.candidates[0]
	requireDiscarded("candidate staged")
	requireCandidates(t, b, candidate)
	verifyRekeyPair(t, a, b, confirmation)
	committed := snapshotStaged(t, b)
	requireDiscarded("committed")
	requireStagedUnchanged(t, b, committed)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 2)
}

// A confirmation for the next epoch that matches no candidate gets
// ErrRekeyUnmatched whether it is early or damaged; the two cannot be told
// apart. The sentinel is distinct from the other ErrRekeyState refusals and
// the call changes nothing.
func TestUnmatchedConfirmationHasItsOwnSentinel(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	requireUnmatched := func(when string, value RekeyConfirmation) {
		t.Helper()
		reply, err := b.AcceptRekeyConfirmation(value)
		if !errors.Is(err, ErrRekeyUnmatched) || !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyConfirmation) || errors.Is(err, ErrRekeyCommitted) || reply != (RekeyConfirmation{}) {
			t.Fatalf("%s = %v, %v; want ErrRekeyUnmatched", when, reply, err)
		}
	}
	damagedTag := confirmation
	damagedTag.Tag[0] ^= 1
	damagedAttempt := confirmation
	damagedAttempt.Attempt++

	requireUnmatched("early confirmation", confirmation)
	requireUnmatched("damaged confirmation without a candidate", damagedTag)
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	candidate := b.candidates[0]
	requireUnmatched("damaged tag beside its candidate", damagedTag)
	requireUnmatched("damaged attempt number beside its candidate", damagedAttempt)
	requireCandidates(t, b, candidate)
	if b.peerConfirmationLive || b.pendingSendLive {
		t.Fatal("an unmatched confirmation committed the responder")
	}
	// Other refusals of the same family are not ErrRekeyUnmatched.
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyUnmatched) {
		t.Fatalf("responder ActivateRekey with nothing committed = %v, want plain ErrRekeyState", err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// earlyConfirmation is the documented way to hold unmatched confirmations: one
// slot, the highest attempt number wins.
type earlyConfirmation struct {
	value RekeyConfirmation
	held  bool
}

// offer passes value to the responder and applies the documented keeping
// rule to the result. It returns the reply when the responder committed.
func (e *earlyConfirmation) offer(t testing.TB, b *Channel, value RekeyConfirmation) (RekeyConfirmation, bool) {
	t.Helper()
	reply, err := b.AcceptRekeyConfirmation(value)
	switch {
	case err == nil:
		if e.held && e.value == value {
			*e = earlyConfirmation{}
		}
		return reply, true
	case errors.Is(err, ErrRekeyUnmatched):
		if !e.held || value.Attempt > e.value.Attempt {
			*e = earlyConfirmation{value: value, held: true}
		}
	case errors.Is(err, ErrRekeyConfirmation):
		if e.held && e.value == value {
			*e = earlyConfirmation{}
		}
	default:
		t.Fatalf("AcceptRekeyConfirmation = %v", err)
	}
	return RekeyConfirmation{}, false
}

// retry offers the held value again, as the application does after each
// successful AddRekeyCandidate.
func (e *earlyConfirmation) retry(t testing.TB, b *Channel) (RekeyConfirmation, bool) {
	t.Helper()
	if !e.held {
		return RekeyConfirmation{}, false
	}
	return e.offer(t, b, e.value)
}

// One kept value is enough. The confirmation of a withdrawn attempt is
// replaced by the next attempt's, which then matches when its handshake
// arrives; the application never holds more than one.
func TestKeepingOnlyHighestAttemptCompletesRekey(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	var kept earlyConfirmation

	firstA, firstB := testSessions(t)
	firstB.Zero() // this handshake never reaches the responder
	first, err := a.StageRekey(firstA)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kept.offer(t, b, first); ok || !kept.held || kept.value != first {
		t.Fatal("the early confirmation of the first attempt was not kept")
	}
	if err := a.AbortRekey(); err != nil { // the initiator's timeout
		t.Fatal(err)
	}

	secondA, secondB := testSessions(t)
	second, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := kept.offer(t, b, second); ok || kept.value != second {
		t.Fatal("the higher attempt did not replace the kept confirmation")
	}
	// A delayed copy of the withdrawn attempt's confirmation does not take
	// the slot back.
	if _, ok := kept.offer(t, b, first); ok || kept.value != second {
		t.Fatal("a lower attempt replaced the kept confirmation")
	}
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	reply, ok := kept.retry(t, b)
	if !ok || kept.held {
		t.Fatal("the kept confirmation did not match after its handshake")
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A damaged value with the highest possible attempt number occupies the one
// slot and never matches. It blocks nothing: the genuine confirmation,
// resent after the handshake, matches on arrival, and the damaged value is
// dropped as stale once the transition completes.
func TestDamagedKeptConfirmationBlocksNothing(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	var kept earlyConfirmation
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	damaged := RekeyConfirmation{Epoch: confirmation.Epoch, Attempt: math.MaxUint32, Tag: confirmation.Tag}
	if _, ok := kept.offer(t, b, damaged); ok || kept.value != damaged {
		t.Fatal("the damaged value was not kept as unmatched")
	}
	// The genuine confirmation arrives early too and loses the slot.
	if _, ok := kept.offer(t, b, confirmation); ok || kept.value != damaged {
		t.Fatal("the genuine early confirmation took the slot from a higher attempt")
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	if _, ok := kept.retry(t, b); ok || !kept.held {
		t.Fatal("the damaged value matched or was dropped before becoming stale")
	}
	reply, ok := kept.offer(t, b, confirmation) // the initiator's resend
	if !ok {
		t.Fatal("the resent confirmation did not match")
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	if _, ok := kept.retry(t, b); ok || kept.held {
		t.Fatal("the damaged value was not dropped as stale after the transition")
	}
	requireConverged(t, a, b, 1)
}

// A confirmation for an epoch the receiving direction has reached is stale,
// with or without candidates and whether or not the responder is committed.
func TestConfirmationForPastEpochIsStale(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	firstA, firstB := testSessions(t)
	first := stageRekeyPair(t, a, b, firstA, firstB)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)

	past := []RekeyConfirmation{first, {Epoch: 0, Attempt: 9}, {Epoch: 1, Attempt: 9}, {}}
	requireStale := func(when string) {
		t.Helper()
		for _, confirmation := range past {
			if reply, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyConfirmation) || reply != (RekeyConfirmation{}) {
				t.Fatalf("%s: confirmation for epoch %d = %v, %v; want ErrRekeyConfirmation", when, confirmation.Epoch, reply, err)
			}
		}
	}
	requireStale("nothing staged")
	// A confirmation for the next epoch with nothing staged is not stale.
	if _, err := b.AcceptRekeyConfirmation(RekeyConfirmation{Epoch: 2, Attempt: 9}); !errors.Is(err, ErrRekeyUnmatched) {
		t.Fatalf("confirmation for the next epoch with nothing staged = %v, want ErrRekeyUnmatched", err)
	}

	secondA, secondB := testSessions(t)
	second, err := a.StageRekey(secondA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(secondB); err != nil {
		t.Fatal(err)
	}
	candidate := b.candidates[0]
	requireStale("candidate staged")
	requireCandidates(t, b, candidate)
	verifyRekeyPair(t, a, b, second)
	committed := snapshotStaged(t, b)
	requireStale("committed")
	requireStagedUnchanged(t, b, committed)
	if epoch := activateRekeyPair(t, a, b); epoch != 2 {
		t.Fatalf("second rekey epoch = %d, want 2", epoch)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 2)
}

// The responder keeps at most 4 candidates. A fifth handshake destroys the
// oldest and keeps the others in order; a confirmation naming the destroyed
// candidate matches each kept candidate only with probability about 2^-256
// for ideal outputs, and one naming a kept candidate still commits.
func TestCandidateLimitEvictsOldestFirst(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	const total = maxRekeyCandidates + 2
	if maxRekeyCandidates != 4 {
		t.Fatalf("maxRekeyCandidates = %d, the documentation says 4", maxRekeyCandidates)
	}
	var confirmations [total]RekeyConfirmation
	var staged [total]*rekeyCandidate
	for i := range total {
		var sessionB *ake.Session
		if i < total-1 {
			confirmations[i], sessionB = withdrawnAttempt(t, a)
		} else {
			// The last attempt stays staged on the initiator.
			sessionA, peer := testSessions(t)
			sessionB = peer
			var err error
			if confirmations[i], err = a.StageRekey(sessionA); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.AddRekeyCandidate(sessionB); err != nil {
			t.Fatalf("handshake %d: AddRekeyCandidate = %v", i, err)
		}
		staged[i] = b.candidates[len(b.candidates)-1]
		if want := min(i+1, maxRekeyCandidates); len(b.candidates) != want {
			t.Fatalf("after %d handshakes the responder holds %d candidates, want %d", i+1, len(b.candidates), want)
		}
		// Exactly the oldest ones beyond the limit are gone, erased.
		evicted := max(0, i+1-maxRekeyCandidates)
		for j := range evicted {
			if *staged[j] != (rekeyCandidate{}) {
				t.Fatalf("after %d handshakes candidate %d was not erased", i+1, j)
			}
		}
		requireCandidates(t, b, staged[evicted:i+1]...)
	}
	if b.pendingSendLive || b.pendingRecv != nil || b.peerConfirmationLive {
		t.Fatal("candidates touched the pending transition")
	}
	// The two oldest attempts lost their candidates.
	for _, i := range []int{0, 1} {
		if _, err := b.AcceptRekeyConfirmation(confirmations[i]); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("confirmation naming evicted candidate %d = %v, want ErrRekeyState", i, err)
		}
	}
	// The newest names a kept candidate and completes.
	reply, err := b.AcceptRekeyConfirmation(confirmations[total-1])
	if err != nil {
		t.Fatalf("confirmation naming the newest candidate = %v", err)
	}
	if *staged[total-1] != (rekeyCandidate{}) {
		t.Fatal("the committed candidate was not erased")
	}
	requireCandidates(t, b, staged[2:total-1]...)
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Candidates hold secrets of an epoch that may never be used, so every exit
// erases them: the receive promotion and the ActivateRekey that complete a
// transition, the responder's own abort, and Zero.
func TestCandidatesAreDestroyedWithTheirSecrets(t *testing.T) {
	// stage leaves the responder committed to one attempt with two further
	// candidates beside it, or, uncommitted, with three candidates.
	stage := func(t *testing.T, commit bool) (a, b *Channel, candidates []*rekeyCandidate) {
		a, b = testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		confirmation, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			otherA, otherB := testSessions(t)
			otherA.Zero()
			if err := b.AddRekeyCandidate(otherB); err != nil {
				t.Fatal(err)
			}
		}
		if commit {
			verifyRekeyPair(t, a, b, confirmation)
		}
		candidates = append(candidates, b.candidates...)
		requireCandidates(t, b, candidates...)
		return a, b, candidates
	}
	requireErased := func(t *testing.T, b *Channel, candidates []*rekeyCandidate) {
		t.Helper()
		if len(b.candidates) != 0 {
			t.Fatalf("%d candidates left", len(b.candidates))
		}
		for i, candidate := range candidates {
			if *candidate != (rekeyCandidate{}) {
				t.Fatalf("candidate %d kept its epoch root, chains or rekey secret", i)
			}
		}
	}

	t.Run("receive promotion", func(t *testing.T) {
		a, b, candidates := stage(t, true)
		if _, err := a.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		first, err := a.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		// A forged staged-epoch record promotes nothing and destroys nothing.
		forged := append([]byte(nil), first...)
		forged[len(forged)-1] ^= 1
		if _, err := b.Open(forged, nil); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("forged staged-epoch record = %v, want ErrAuthentication", err)
		}
		requireCandidates(t, b, candidates...)
		if _, err := b.Open(first, nil); err != nil {
			t.Fatal(err)
		}
		requireErased(t, b, candidates)
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	// The procedure leaves ActivateRekey nothing to sweep, because the
	// promotion it waits for already did. This forces candidates back in to
	// show that completion destroys them on its own account.
	t.Run("completion", func(t *testing.T) {
		a, b, _ := stage(t, true)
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
		forced := []*rekeyCandidate{{epoch: 1}, {epoch: 2}}
		for _, candidate := range forced {
			candidate.root[0], candidate.send[0], candidate.receive[0], candidate.rekeySecret[0] = 1, 2, 3, 4
		}
		b.candidates = append(b.candidates, forced...)
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		requireErased(t, b, forced)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("responder abort", func(t *testing.T) {
		_, b, candidates := stage(t, false)
		if err := b.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		requireErased(t, b, candidates)
	})

	t.Run("committed responder abort keeps them", func(t *testing.T) {
		_, b, candidates := stage(t, true)
		if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
			t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
		}
		requireCandidates(t, b, candidates...)
	})

	t.Run("Zero", func(t *testing.T) {
		for _, commit := range []bool{false, true} {
			_, b, candidates := stage(t, commit)
			pending := b.pendingRecv
			b.Zero()
			requireErased(t, b, candidates)
			if commit && pending.chain != ([32]byte{}) {
				t.Fatal("Zero kept the committed transition's receive chain")
			}
			if b.pendingSend != ([32]byte{}) || b.pendingRekeySecret != ([32]byte{}) || b.peerConfirmationLive {
				t.Fatal("Zero kept pending rekey state")
			}
		}
	})
}

// The initiator's attempt numbers start at 1 and only go up: an abort does
// not give a number back, and neither a completed rekey nor a new epoch
// restarts the count. The responder's replies repeat them.
func TestInitiatorAttemptNumbersOnlyIncrease(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	var last uint32
	next := func(wantEpoch uint32) (RekeyConfirmation, *ake.Session) {
		t.Helper()
		sessionA, sessionB := testSessions(t)
		confirmation, err := a.StageRekey(sessionA)
		if err != nil {
			t.Fatal(err)
		}
		if confirmation.Attempt != last+1 || confirmation.Epoch != wantEpoch {
			t.Fatalf("attempt after %d = number %d for epoch %d, want %d for epoch %d",
				last, confirmation.Attempt, confirmation.Epoch, last+1, wantEpoch)
		}
		last = confirmation.Attempt
		return confirmation, sessionB
	}
	abort := func() {
		t.Helper()
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
	}
	complete := func(wantEpoch uint32) {
		t.Helper()
		confirmation, sessionB := next(wantEpoch)
		if err := b.AddRekeyCandidate(sessionB); err != nil {
			t.Fatal(err)
		}
		if reply := verifyRekeyPair(t, a, b, confirmation); reply.Attempt != confirmation.Attempt {
			t.Fatalf("reply carries attempt %d, want %d", reply.Attempt, confirmation.Attempt)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
	}
	for range 2 { // 1, 2: aborted
		_, sessionB := next(1)
		sessionB.Zero()
		abort()
	}
	complete(1) // 3
	_, sessionB := next(2)
	sessionB.Zero()
	abort()     // 4
	complete(2) // 5
	// A refused StageRekey takes no number.
	staged, peer := next(3) // 6
	peer.Zero()
	refusedA, refusedB := testSessions(t)
	defer refusedA.Zero()
	defer refusedB.Zero()
	if _, err := a.StageRekey(refusedA); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("StageRekey over a staged attempt = %v, want ErrRekeyState", err)
	}
	if a.attempt != staged.Attempt {
		t.Fatalf("a refused StageRekey moved the counter to %d", a.attempt)
	}
	abort()
	complete(3) // 7
	if last != 7 || a.attempt != 7 {
		t.Fatalf("counter = %d after 7 attempts", a.attempt)
	}
	// The responder numbers nothing.
	if b.attempt != 0 {
		t.Fatalf("responder attempt counter = %d", b.attempt)
	}
	requireConverged(t, a, b, 3)
}

// The last attempt number is usable. After it the initiator's StageRekey
// returns ErrExhausted and leaves its Session and the Channel as they were;
// the responder, which takes no numbers, is not limited by its own counter.
func TestInitiatorAttemptNumberExhaustion(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	a.attempt = math.MaxUint32 - 1
	b.attempt = math.MaxUint32
	lastA, lastB := testSessions(t)
	confirmation := stageRekeyPair(t, a, b, lastA, lastB)
	if confirmation.Attempt != math.MaxUint32 {
		t.Fatalf("last attempt number = %d", confirmation.Attempt)
	}
	// Abort it: the number is spent all the same.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	spentA, spentB := testSessions(t)
	defer spentA.Zero()
	defer spentB.Zero()
	for range 2 {
		if got, err := a.StageRekey(spentA); !errors.Is(err, ErrExhausted) || got != (RekeyConfirmation{}) {
			t.Fatalf("StageRekey after the last attempt number = %v, %v; want ErrExhausted", got, err)
		}
		if _, err := spentA.Export("still-live"); err != nil {
			t.Fatalf("exhausted StageRekey consumed the Session: %v", err)
		}
		if !rekeyIdle(a) || a.attempt != math.MaxUint32 || a.pendingSend != ([32]byte{}) {
			t.Fatal("exhausted StageRekey changed the Channel")
		}
	}
	// The current epoch stays usable; only a rebuilt pair can rekey again.
	exchangeCurrentEpochRecords(t, a, b)
	if epoch, err := a.Epoch(); err != nil || epoch != 0 {
		t.Fatalf("epoch after exhaustion = %d, %v", epoch, err)
	}
}

// The liveness check an application runs on its own timer after activating:
// the transition has completed when ReceiveEpoch equals Epoch. The package
// reports nothing about a peer that stays silent, so the comparison is the
// only signal; it turns true exactly when the peer's first record on the new
// epoch has authenticated.
func TestRekeyCompletionIsReceiveEpochEqualToEpoch(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{RekeyGrace: 2}, ChannelOptions{})
	completed := func(c *Channel) bool {
		t.Helper()
		send, err := c.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		receive, err := c.ReceiveEpoch()
		if err != nil {
			t.Fatal(err)
		}
		return send == receive
	}
	if !completed(a) || !completed(b) {
		t.Fatal("a fresh pair does not report a completed state")
	}
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	// Staging and the confirmation exchange move neither epoch.
	if !completed(a) || !completed(b) {
		t.Fatal("staging changed an epoch")
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if completed(a) {
		t.Fatal("initiator reports completion right after its own ActivateRekey")
	}
	// A responder that never follows: the initiator keeps sending and
	// resending on the new epoch, nothing comes back, no call returns an
	// error, and the check stays false. That is the state to rebuild from
	// when the application's timeout ends.
	var sent [][]byte
	for range 5 {
		wire, err := a.Seal([]byte("resend"), nil)
		if err != nil {
			t.Fatalf("Seal while the responder is silent = %v", err)
		}
		sent = append(sent, wire)
		if completed(a) {
			t.Fatal("initiator reports completion while the responder is silent")
		}
	}
	// ErrRekeyStalled is not that signal. A responder that is about to
	// follow, with old-epoch records still in flight, causes it.
	var stalled bool
	for range 4 {
		old, err := b.Seal([]byte("in flight"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.Open(old, nil); errors.Is(err, ErrRekeyStalled) {
			stalled = true
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if !stalled || completed(a) {
		t.Fatalf("stalled=%v completed=%v, want a stalled initiator that is not complete", stalled, completed(a))
	}
	// The responder follows after all.
	if _, err := b.Open(sent[0], nil); err != nil {
		t.Fatal(err)
	}
	if completed(b) {
		t.Fatal("responder reports completion between its promotion and its ActivateRekey")
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if !completed(b) {
		t.Fatal("responder does not report completion after following")
	}
	if completed(a) {
		t.Fatal("initiator reports completion before any new-epoch record arrived")
	}
	follow, err := b.Seal([]byte("follow"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(follow, nil); err != nil {
		t.Fatal(err)
	}
	if !completed(a) || !completed(b) {
		t.Fatal("the pair does not report completion after exchanging new-epoch records")
	}
	requireConverged(t, a, b, 1)
}
