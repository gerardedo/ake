// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// stagedSnapshot is everything a pending transition consists of: the
// initiator's staged attempt or the responder's committed one.
type stagedSnapshot struct {
	send        [32]byte
	receive     *receiveState
	receiveKey  [32]byte
	rekeySecret [32]byte
	admitKey    [32]byte
	peer, local RekeyConfirmation
	committed   bool
}

func snapshotStaged(t testing.TB, c *Channel) stagedSnapshot {
	t.Helper()
	if !c.pendingSendLive || c.pendingRecv == nil || !c.pendingRekeyLive || !c.peerConfirmationLive {
		t.Fatal("no transition is pending")
	}
	return stagedSnapshot{
		send: c.pendingSend, receive: c.pendingRecv, receiveKey: c.pendingRecv.chain,
		rekeySecret: c.pendingRekeySecret, admitKey: c.pendingAdmitKey, peer: c.peerConfirmation, local: c.localConfirmation,
		committed: c.peerConfirmationVerified,
	}
}

func requireStagedUnchanged(t testing.TB, c *Channel, want stagedSnapshot) {
	t.Helper()
	if !c.pendingSendLive || c.pendingRecv != want.receive || !c.pendingRekeyLive || !c.peerConfirmationLive {
		t.Fatal("the pending transition was dropped or replaced")
	}
	if got := snapshotStaged(t, c); got != want {
		t.Fatal("the pending transition changed")
	}
}

// requireCandidates requires the responder to hold exactly these candidates,
// in this order, with their secrets intact.
func requireCandidates(t testing.TB, c *Channel, want ...*rekeyCandidate) {
	t.Helper()
	if len(c.candidates) != len(want) {
		t.Fatalf("responder holds %d candidates, want %d", len(c.candidates), len(want))
	}
	for i, candidate := range want {
		if c.candidates[i] != candidate {
			t.Fatalf("candidate %d was displaced", i)
		}
		if candidate.root == ([32]byte{}) || candidate.send == ([32]byte{}) || candidate.receive == ([32]byte{}) || candidate.rekeySecret == ([32]byte{}) ||
			candidate.admitKey == ([32]byte{}) {
			t.Fatalf("candidate %d lost its secrets", i)
		}
	}
}

// documentedAttempt runs one rekey attempt by the documented procedure over a
// reliable, in-order record channel. The initiator stages and sends its
// confirmation; the responder passes the handshake to AddRekeyCandidate and,
// if that fails, zeroes the Session; a confirmation it cannot match is never
// a reason to abort. Without a reply the initiator aborts, as on its
// timeout, and sends nothing. It reports whether the attempt completed and
// what the responder's AddRekeyCandidate returned.
func documentedAttempt(t *testing.T, a, b *Channel) (bool, error) {
	t.Helper()
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatalf("initiator StageRekey: %v", err)
	}
	stageErr := b.AddRekeyCandidate(freshB)
	if stageErr != nil {
		freshB.Zero()
	}
	received := openRekeyValue(t, b, sealRekeyValue(t, a, confirmation))
	reply, acceptErr := b.AcceptRekeyConfirmation(received)
	if acceptErr == nil {
		if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
			t.Fatalf("VerifyRekeyConfirmation: %v", err)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		return true, nil
	}
	if !errors.Is(acceptErr, ErrRekeyConfirmation) && !errors.Is(acceptErr, ErrRekeyState) {
		t.Fatalf("AcceptRekeyConfirmation: %v", acceptErr)
	}
	if stageErr == nil {
		t.Fatalf("responder staged the attempt but did not match its confirmation: %v", acceptErr)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatalf("initiator AbortRekey: %v", err)
	}
	return false, stageErr
}

// The responder stages a handshake whose reply the initiator never received:
// the initiator gave up on the handshake and never staged it, so nothing it
// sends will ever name that candidate. The next attempt completes at once
// beside it, and completion destroys the orphan.
func TestOrphanedResponderCandidateDoesNotBlockNextAttempt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	orphanA, orphanB := testSessions(t)
	orphanA.Zero() // the initiator abandons the handshake
	if err := b.AddRekeyCandidate(orphanB); err != nil {
		t.Fatal(err)
	}
	orphan := b.candidates[0]
	exchangeCurrentEpochRecords(t, a, b) // the old epoch keeps working meanwhile

	completed, stageErr := documentedAttempt(t, a, b)
	if !completed {
		t.Fatalf("attempt after an orphaned responder candidate did not complete: AddRekeyCandidate = %v", stageErr)
	}
	if *orphan != (rekeyCandidate{}) || len(b.candidates) != 0 {
		t.Fatal("the orphaned candidate was not destroyed when the transition completed")
	}
	requireConverged(t, a, b, 1)
	if epoch := completeRekey(t, a, b); epoch != 2 {
		t.Fatalf("further rekey epoch = %d, want 2", epoch)
	}
}

// The network holds one out-of-band handshake until the pair has completed a
// later rekey. The initiator withdrew that attempt at epoch 1; the late
// handshake becomes a candidate for epoch 2 under the carried secret of epoch
// 1, which no confirmation names. The confirmation the responder kept for it
// is stale by its epoch, and the next attempt completes beside the orphan.
func TestDelayedHandshakeAcrossEpochDoesNotBlockNextAttempt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	lateA, lateB := testSessions(t)
	confirmation, err := a.StageRekey(lateA)
	if err != nil {
		t.Fatal(err)
	}
	// The confirmation arrives; its handshake is held back.
	early := openRekeyValue(t, b, sealRekeyValue(t, a, confirmation))
	if _, err := b.AcceptRekeyConfirmation(early); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("confirmation before its handshake = %v, want ErrRekeyState", err)
	}
	// The initiator times out and withdraws.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if epoch := completeRekey(t, a, b); epoch != 1 {
		t.Fatalf("epoch %d, want 1", epoch)
	}

	// The held handshake is released and becomes a candidate for epoch 2.
	if err := b.AddRekeyCandidate(lateB); err != nil {
		t.Fatalf("late handshake after an epoch change = %v", err)
	}
	if len(b.candidates) != 1 || b.candidates[0].epoch != 2 || b.pendingSendLive {
		t.Fatal("late handshake is not an uncommitted candidate for epoch 2")
	}
	// The confirmation the responder kept names a past epoch: discard it.
	if _, err := b.AcceptRekeyConfirmation(early); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("kept confirmation after the epoch change = %v, want ErrRekeyConfirmation", err)
	}

	completed, stageErr := documentedAttempt(t, a, b)
	if !completed {
		t.Fatalf("attempt after a delayed handshake did not complete: AddRekeyCandidate = %v", stageErr)
	}
	requireConverged(t, a, b, 2)
}

// A party that holds only the initiator's old-epoch sending chain reads the
// initiator's confirmation, which is public, and forges a record that carries
// it with a raised attempt number, hoping to supersede the commitment. The
// committed responder must keep the transition the initiator has activated:
// the tag authenticates the attempt number, so the value matches no
// candidate, and unchanged it is only the committed confirmation again.
func TestOldEpochKeyHolderCannotSupersedeCommitment(t *testing.T) {
	const typeConfirmation = 1
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	// A second, unnamed candidate gives a forged confirmation something to
	// aim at.
	otherA, otherB := testSessions(t)
	otherA.Zero()
	if err := b.AddRekeyCandidate(otherB); err != nil {
		t.Fatal(err)
	}
	// The observer copies the initiator's epoch-0 sending chain and position.
	forger := &Channel{channelState: &channelState{sendLive: true, sendDir: a.sendDir, sendEpoch: a.sendEpoch, sendSeq: a.sendSeq, channelKeys: &channelKeys{sendChain: a.sendChain}}}
	reader := &Channel{channelState: &channelState{recvLive: true, recvDir: a.sendDir, maxSkip: DefaultReplayWindow, channelKeys: &channelKeys{recv: receiveState{
		epoch: a.sendEpoch, next: a.sendSeq, chain: a.sendChain, replaySeen: newReplayWindow(DefaultReplayWindow),
	}}}}
	sealed, err := a.Seal(append([]byte{typeConfirmation}, confirmation.Marshal()...), nil)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := reader.Open(sealed, nil)
	if err != nil {
		t.Fatalf("observer cannot read the old epoch: %v", err)
	}
	plaintext, err := b.Open(sealed, nil)
	if err != nil {
		t.Fatal(err)
	}
	received, err := UnmarshalRekeyConfirmation(plaintext[1:])
	if err != nil {
		t.Fatal(err)
	}
	reply, err := b.AcceptRekeyConfirmation(received)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	committed := snapshotStaged(t, b)
	other := b.candidates[0]

	// The forged record overtakes the initiator's first record of the new
	// epoch. It is a valid old-epoch record, a few sequence numbers ahead of
	// the ones the initiator used.
	for range 3 {
		if _, err := forger.Seal([]byte("skip"), nil); err != nil {
			t.Fatal(err)
		}
	}
	raised, err := UnmarshalRekeyConfirmation(observed[1:])
	if err != nil || raised != confirmation {
		t.Fatalf("observed confirmation = %v, %v", raised, err)
	}
	raised.Attempt++
	forged, err := forger.Seal(append([]byte{typeConfirmation}, raised.Marshal()...), nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := b.Open(forged, nil)
	if err != nil || opened[0] != typeConfirmation {
		t.Fatalf("forged old-epoch record = %x, %v", opened, err)
	}
	asConfirmation, err := UnmarshalRekeyConfirmation(opened[1:])
	if err != nil {
		t.Fatal(err)
	}
	raisedReply := reply
	raisedReply.Attempt++
	for _, value := range []RekeyConfirmation{asConfirmation, raisedReply} {
		if got, err := b.AcceptRekeyConfirmation(value); !errors.Is(err, ErrRekeyState) || got != (RekeyConfirmation{}) {
			t.Fatalf("a confirmation with a raised attempt number = %v, %v; want ErrRekeyState for a value that names no candidate", got, err)
		}
		requireStagedUnchanged(t, b, committed)
		requireCandidates(t, b, other)
	}
	// Replayed unchanged, the confirmation only repeats the reply.
	if again, err := b.AcceptRekeyConfirmation(confirmation); err != nil || again != reply {
		t.Fatalf("replayed confirmation = %v, %v; want the stored reply", again, err)
	}
	requireStagedUnchanged(t, b, committed)

	first, err := a.Seal([]byte("first on epoch 1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("the initiator's first staged-epoch record: %v", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// AddRekeyCandidate adds a candidate beside one the responder has not
// answered: nothing is displaced, the Channel's active and pending state is
// untouched, and the candidate the confirmation names works end to end.
func TestAddRekeyCandidateAddsCandidateBesideUncommittedOne(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	abandonedA, abandonedB := testSessions(t)
	abandonedA.Zero()
	if err := b.AddRekeyCandidate(abandonedB); err != nil {
		t.Fatal(err)
	}
	old := b.candidates[0]
	activeSecret, sendChain := b.rekeySecret, b.sendChain

	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatalf("AddRekeyCandidate beside an uncommitted candidate = %v", err)
	}
	if _, err := freshB.Export("consumed"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("AddRekeyCandidate left its Session open: %v", err)
	}
	if len(b.candidates) != 2 {
		t.Fatalf("responder holds %d candidates, want 2", len(b.candidates))
	}
	added := b.candidates[1]
	requireCandidates(t, b, old, added)
	if added.root == old.root || added.send == old.send || added.receive == old.receive || added.rekeySecret == old.rekeySecret ||
		added.epoch != 1 || old.epoch != 1 {
		t.Fatal("the candidates are not two independent stages for the next epoch")
	}
	if b.pendingSendLive || b.pendingRecv != nil || b.pendingRekeyLive || b.peerConfirmationLive || b.pendingSend != ([32]byte{}) {
		t.Fatal("an uncommitted candidate touched the pending transition")
	}
	if b.rekeySecret != activeSecret || b.sendChain != sendChain || b.sendEpoch != 0 || b.recv.epoch != 0 {
		t.Fatal("staging a candidate changed the active epoch")
	}

	verifyRekeyPair(t, a, b, confirmation)
	// The named candidate was committed and erased; the other one stays.
	if *added != (rekeyCandidate{}) {
		t.Fatal("the committed candidate was not erased")
	}
	requireCandidates(t, b, old)
	activateRekeyPair(t, a, b)
	if *old != (rekeyCandidate{}) || len(b.candidates) != 0 {
		t.Fatal("the unnamed candidate outlived the completed transition")
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A committed responder still stages: the new candidate is kept beside the
// commitment, which stays exactly as it was. Once the receiving direction
// has promoted, AddRekeyCandidate refuses and leaves the Session usable until the
// responder has activated.
func TestCommittedResponderStagesCandidateBesideCommitment(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	committed := snapshotStaged(t, b)

	otherA, otherB := testSessions(t)
	defer otherA.Zero()
	if err := b.AddRekeyCandidate(otherB); err != nil {
		t.Fatalf("AddRekeyCandidate on a committed responder = %v", err)
	}
	if _, err := otherB.Export("consumed"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("AddRekeyCandidate on a committed responder left its Session open: %v", err)
	}
	requireStagedUnchanged(t, b, committed)
	if len(b.candidates) != 1 {
		t.Fatalf("responder holds %d candidates, want 1", len(b.candidates))
	}
	candidate := b.candidates[0]
	requireCandidates(t, b, candidate)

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
	if *candidate != (rekeyCandidate{}) || len(b.candidates) != 0 {
		t.Fatal("promotion kept a candidate staged for the epoch just entered")
	}
	// Promoted, not yet activated: the transition must be completed.
	lateA, lateB := testSessions(t)
	defer lateA.Zero()
	defer lateB.Zero()
	if err := b.AddRekeyCandidate(lateB); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("AddRekeyCandidate after receive promotion = %v, want a bare ErrRekeyState", err)
	}
	if _, err := lateB.Export("still-live"); err != nil {
		t.Fatalf("refused AddRekeyCandidate consumed the Session: %v", err)
	}
	if len(b.candidates) != 0 {
		t.Fatal("a refused AddRekeyCandidate left a candidate")
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// An AddRekeyCandidate that is refused for its Session leaves the candidates
// and a committed transition exactly as they were, so the attempt they belong
// to still completes.
func TestRefusedAddRekeyCandidateKeepsCandidatesAndCommitment(t *testing.T) {
	cases := []struct {
		name     string
		session  func(t *testing.T, a, b *Channel) *ake.Session
		want     error
		consumed bool
	}{
		{name: "another channel's binding", want: ErrSessionBinding, session: func(t *testing.T, _, _ *Channel) *ake.Session {
			peer, session := testSessionsWithApp(t, "record-test-session-v1/parallel-channel")
			peer.Zero()
			return session
		}},
		{name: "wrong role", want: ErrSessionBinding, session: func(t *testing.T, _, _ *Channel) *ake.Session {
			session, peer := testSessions(t)
			peer.Zero()
			return session
		}},
		{name: "closed Session", want: ake.ErrSessionClosed, consumed: true, session: func(t *testing.T, _, _ *Channel) *ake.Session {
			peer, session := testSessions(t)
			peer.Zero()
			session.Zero()
			return session
		}},
		{name: "nil Session", want: ake.ErrUsage, session: func(*testing.T, *Channel, *Channel) *ake.Session { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			refused := tc.session(t, a, b)
			freshA, freshB := testSessions(t)
			confirmation, err := a.StageRekey(freshA)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.AddRekeyCandidate(freshB); err != nil {
				t.Fatal(err)
			}
			candidate := b.candidates[0]
			refuse := func() {
				t.Helper()
				if err := b.AddRekeyCandidate(refused); !errors.Is(err, tc.want) {
					t.Fatalf("AddRekeyCandidate = %v, want %v", err, tc.want)
				}
				if refused != nil {
					_, err := refused.Export("still-live")
					if tc.consumed != errors.Is(err, ake.ErrSessionClosed) {
						t.Fatalf("Session after the refusal: %v", err)
					}
				}
			}
			// Uncommitted: the candidate stays and nothing becomes pending.
			refuse()
			requireCandidates(t, b, candidate)
			if b.pendingSendLive || b.pendingRecv != nil || b.peerConfirmationLive {
				t.Fatal("a refused AddRekeyCandidate made something pending")
			}
			// Committed: the commitment stays and no candidate appears.
			verifyRekeyPair(t, a, b, confirmation)
			committed := snapshotStaged(t, b)
			refuse()
			requireStagedUnchanged(t, b, committed)
			requireCandidates(t, b)
			if refused != nil {
				refused.Zero()
			}
			activateRekeyPair(t, a, b)
			exchangeCurrentEpochRecords(t, a, b)
			requireConverged(t, a, b, 1)
		})
	}
}

// An initiator vanishes from an attempt after the responder committed: the
// reply was lost, the initiator timed out, and it sends nothing about it. The
// responder stays committed while the old epoch keeps carrying records. The
// initiator's next attempt completes at once, with no rebuild and no extra
// round: its confirmation supersedes the commitment.
func TestVanishedAttemptIsRecoveredByNextAttempt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(confirmation); err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil { // the reply never arrived
		t.Fatal(err)
	}
	committed := snapshotStaged(t, b)

	// However long the initiator stays away, the responder holds its
	// commitment and the old epoch works.
	for range 3 {
		exchangeCurrentEpochRecords(t, a, b)
		if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
			t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
		}
		requireStagedUnchanged(t, b, committed)
	}
	if a.sendEpoch != 0 || b.sendEpoch != 0 || !rekeyIdle(a) {
		t.Fatal("the pair left epoch 0 or the initiator is not idle")
	}

	completed, stageErr := documentedAttempt(t, a, b)
	if !completed {
		t.Fatalf("the next attempt did not complete: AddRekeyCandidate = %v", stageErr)
	}
	if committed.receive.chain != ([32]byte{}) {
		t.Fatal("the vanished attempt's staged receive chain was not destroyed")
	}
	requireConverged(t, a, b, 1)
	if epoch := completeRekey(t, a, b); epoch != 2 {
		t.Fatalf("further rekey epoch = %d, want 2", epoch)
	}
}

// An uncommitted responder may still withdraw on its own, for example on a
// timeout, and the initiator never replaces its own stage.
func TestUncommittedResponderAbortAndInitiatorRestage(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	if _, err := a.StageRekey(freshA); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	candidate := b.candidates[0]
	if err := b.AbortRekey(); err != nil {
		t.Fatalf("uncommitted responder AbortRekey = %v", err)
	}
	if !rekeyIdle(b) || len(b.candidates) != 0 || *candidate != (rekeyCandidate{}) {
		t.Fatal("responder is not idle, with its candidate erased, after its own abort")
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("responder AbortRekey with no candidates = %v, want a bare ErrRekeyState", err)
	}
	staged := snapshotStaged(t, a)
	again, peer := testSessions(t)
	defer again.Zero()
	defer peer.Zero()
	if _, err := a.StageRekey(again); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("initiator StageRekey over its own stage = %v, want a bare ErrRekeyState", err)
	}
	if _, err := again.Export("still-live"); err != nil {
		t.Fatalf("refused StageRekey consumed the Session: %v", err)
	}
	requireStagedUnchanged(t, a, staged)
}

// A responder whose receiving direction has entered a transition it has not
// activated is refused with ErrRekeyState and keeps the Session. Once it has
// activated, the same Session is accepted: the refusal named a missing step,
// not a defect of the handshake.
func TestRefusedCandidateSessionIsAcceptedAfterTheMissingStep(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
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
	if err := a.VerifyRekeyConfirmation(openRekeyValue(t, a, sealRekeyValue(t, b, reply))); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	first, err := a.Seal([]byte("first staged-epoch record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}

	// The handshake of the next attempt arrives before the responder has
	// activated.
	nextA, nextB := testSessions(t)
	defer nextA.Zero()
	if err := b.AddRekeyCandidate(nextB); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("AddRekeyCandidate before the responder activated = %v, want ErrRekeyState", err)
	}
	if _, err := nextB.Export("still-live"); err != nil {
		t.Fatalf("the refused AddRekeyCandidate consumed the Session: %v", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(nextB); err != nil {
		t.Fatalf("the same Session after ActivateRekey = %v, want it accepted", err)
	}
	if len(b.candidates) != 1 {
		t.Fatalf("responder holds %d candidates, want 1", len(b.candidates))
	}
}

// Each endpoint's rekey calls check only its own state. At epoch 0 the
// initiator stages before any record has opened. After a rekey, a responder
// that has activated takes the handshake of the next attempt before the
// initiator has authenticated a record of the new epoch: the handshake is
// kept as a candidate and nothing else changes. The initiator's StageRekey is
// refused with ErrRekeyState, without consuming its Session, until it has
// authenticated such a record, and the confirmation it sends then names that
// candidate.
func TestCandidateBeforeTheInitiatorFollowsWaitsForItsNextAttempt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatalf("StageRekey at epoch 0 before any record = %v, want it accepted", err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	first, err := a.Seal([]byte("first staged-epoch record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}

	// The responder is at epoch 1 in both directions; the initiator sends at
	// epoch 1 and has authenticated no record of it.
	nextA, nextB := testSessions(t)
	defer nextA.Zero()
	if err := b.AddRekeyCandidate(nextB); err != nil {
		t.Fatalf("AddRekeyCandidate before the initiator followed = %v, want it accepted", err)
	}
	if len(b.candidates) != 1 {
		t.Fatalf("responder holds %d candidates, want 1", len(b.candidates))
	}
	candidate := b.candidates[0]
	if b.sendEpoch != 1 || b.recv.epoch != 1 || b.pendingSendLive || b.pendingRecv != nil || b.peerConfirmationLive {
		t.Fatal("the candidate changed the responder's epochs or staged a transition")
	}
	if _, err := a.StageRekey(nextA); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("StageRekey before the initiator followed = %v, want ErrRekeyState", err)
	}
	if _, err := nextA.Export("still-live"); err != nil {
		t.Fatalf("the refused StageRekey consumed the Session: %v", err)
	}
	if a.sendEpoch != 1 || a.recv.epoch != 0 || a.pendingSendLive || a.peerConfirmationLive {
		t.Fatal("the refused StageRekey changed the initiator's state")
	}

	// The initiator follows on the responder's record; both directions of the
	// new epoch carry records beside the held candidate.
	exchangeCurrentEpochRecords(t, b, a)
	requireCandidates(t, b, candidate)
	if a.recv.epoch != 1 {
		t.Fatalf("initiator receives at epoch %d after the responder's record, want 1", a.recv.epoch)
	}

	next, err := a.StageRekey(nextA)
	if err != nil {
		t.Fatalf("StageRekey after the initiator followed = %v, want it accepted", err)
	}
	verifyRekeyPair(t, a, b, next)
	if epoch := activateRekeyPair(t, a, b); epoch != 2 {
		t.Fatalf("epoch after the held candidate's attempt = %d, want 2", epoch)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 2)
}
