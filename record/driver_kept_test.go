// SPDX-License-Identifier: Apache-2.0

package record

import (
	"math"
	"regexp"
	"testing"
	"time"
)

// The responder keeps one confirmation that arrived before its handshake,
// and another one takes its place only with a higher attempt number. A
// confirmation frame is not sealed, so anyone on the path can send one with
// the attempt number of the confirmation that is kept and a tag of its own:
// it does not displace the kept one, and the handshake that arrives next is
// answered with the reply to the initiator's confirmation.
func TestDriverKeepsItsConfirmationAgainstAnotherWithTheSameAttempt(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	genuine := one(t, "StartRekey", started)
	if out := receive(t, "early confirmation", b, now, genuine); len(out.Send) != 0 {
		t.Fatal("the responder answered a confirmation before its handshake")
	}
	if !b.keptLive {
		t.Fatal("the responder did not keep the early confirmation")
	}
	kept := b.kept

	invented := kept
	invented.Tag[0] ^= 1
	out, err := b.Receive(now, controlFrame(controlConfirmation, invented))
	if err != nil || out.Dropped != nil || len(out.Send) != 0 || out.Event != DriverNoEvent {
		t.Fatalf("invented confirmation with the kept attempt number: %v, dropped %v, %d frames, event %v", err, out.Dropped, len(out.Send), out.Event)
	}
	if !b.keptLive || b.kept != kept {
		t.Fatalf("a confirmation with the same attempt number, %d, took the place of the kept one", kept.Attempt)
	}

	added, err := b.AddHandshake(now, freshB)
	if err != nil {
		t.Fatal(err)
	}
	reply := one(t, "AddHandshake after the invented confirmation", added)
	if b.keptLive {
		t.Fatal("the kept confirmation was not released when it matched")
	}
	activated := receive(t, "reply", a, now, reply)
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("rekey ended with %v", done.Event)
	}
}

// rekeyCompletionAfterStaging runs a rekey whose responder stages its
// handshake stagedAfter, less than one resend interval, after the
// initiator's early confirmation reached it, with or without a forged
// control frame in the kept slot before that confirmation, and with the
// first lost of the initiator's resends lost on the way. The initiator's
// timers run when its Wake says. It returns how long after the staging the
// rekey completes.
func rekeyCompletionAfterStaging(t *testing.T, forge bool, stagedAfter time.Duration, lost int) time.Duration {
	t.Helper()
	a, b := testDrivers(t)
	now := driverEpochStart
	forged := RekeyConfirmation{Epoch: 1, Attempt: math.MaxUint32}
	if forge {
		if out := receive(t, "forged confirmation", b, now, controlFrame(controlConfirmation, forged)); len(out.Send) != 0 {
			t.Fatal("the responder answered a forged confirmation")
		}
	}
	freshA, freshB := testSessions(t)
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "early confirmation", b, now, one(t, "StartRekey", started)); len(out.Send) != 0 {
		t.Fatal("the responder answered a confirmation before its handshake")
	}
	if forge && (!b.keptLive || b.kept != forged) {
		t.Fatalf("the slot holds %+v (live %v), want the forgery", b.kept, b.keptLive)
	}
	staged := now.Add(stagedAfter)
	if out, err := a.Tick(staged); err != nil || len(out.Send) != 0 || out.Event != DriverNoEvent {
		t.Fatalf("the initiator's timers at the staging: %v, %d frames, event %v", err, len(out.Send), out.Event)
	}
	added, err := b.AddHandshake(staged, freshB)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[bool]int{false: 1, true: 0}[forge]; len(added.Send) != want {
		t.Fatalf("the handshake drew %d frames (forgery in the slot: %v); want %d", len(added.Send), forge, want)
	}
	at := staged
	var reply []byte
	if !forge {
		reply = added.Send[0]
	}
	for reply == nil {
		at = a.Wake()
		resent, err := a.Tick(at)
		if err != nil {
			t.Fatal(err)
		}
		if resent.Event != DriverNoEvent {
			t.Fatalf("the initiator's timers %v after the staging ended the attempt with %v", at.Sub(staged), resent.Event)
		}
		frame := one(t, "Tick", resent)
		if lost > 0 {
			lost--
			continue
		}
		reply = one(t, "the reply to the resend", receive(t, "resent confirmation", b, at, frame))
	}
	activated := receive(t, "reply", a, at, reply)
	followed := receive(t, "initiator's first record", b, at, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, at, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("the rekey ended with %v", done.Event)
	}
	return at.Sub(staged)
}

// The kept slot is not authenticated (SPEC.md section 11, "Keeping an
// unmatched confirmation"): one forged control frame for the next epoch,
// with the highest attempt number, takes it, the initiator's early
// confirmation is not kept, and its handshake draws no reply. The
// initiator's next resend matches the staged handshake and the rekey
// completes. The initiator times that resend from its last send of the
// confirmation, not from the staging: a handshake staged three quarters of
// a resend interval after the early confirmation completes a quarter of an
// interval after the staging, one staged with the early confirmation one
// interval after it, and each resend lost adds one interval. Without the
// forgery each completes at the staging.
func TestDriverRekeyWhoseKeptSlotAForgeryTookCompletesOnTheResend(t *testing.T) {
	for _, c := range []struct {
		stagedAfter time.Duration
		lost        int
	}{
		{0, 0},
		{3 * testResend / 4, 0},
		{3 * testResend / 4, 1},
	} {
		without := rekeyCompletionAfterStaging(t, false, c.stagedAfter, 0)
		with := rekeyCompletionAfterStaging(t, true, c.stagedAfter, c.lost)
		want := time.Duration(c.lost+1)*testResend - c.stagedAfter
		if without != 0 || with != want {
			t.Errorf("a handshake staged %v after the early confirmation, %d resends lost: the rekey completed %v after the staging without the forgery and %v with it; want at the staging and %v after it",
				c.stagedAfter, c.lost, without, with, want)
		}
	}
}

// keptSlotDelayWords returns what SPEC.md section 11 and the comments of
// the record layer say of how much later than otherwise a forgery in the
// kept slot makes a rekey complete, read from Drivers: "one" where it is
// one resend interval wherever the handshake is staged, "at most one" where
// it is one interval for a handshake staged with the early confirmation and
// less for one staged later; and "one more" where each resend lost adds one
// interval.
func keptSlotDelayWords(t *testing.T) (bound, perLost string) {
	t.Helper()
	longest, shortest := time.Duration(0), time.Duration(math.MaxInt64)
	for _, stagedAfter := range []time.Duration{0, testResend / 4, testResend / 2, 3 * testResend / 4} {
		delay := rekeyCompletionAfterStaging(t, true, stagedAfter, 0) - rekeyCompletionAfterStaging(t, false, stagedAfter, 0)
		longest, shortest = max(longest, delay), min(shortest, delay)
	}
	switch {
	case longest == testResend && shortest == testResend:
		bound = "one"
	case longest == testResend && shortest > 0:
		bound = "at most one"
	default:
		t.Fatalf("a forgery in the kept slot puts the rekey off by %v to %v, with a resend interval of %v; no words for that", shortest, longest, testResend)
	}
	if extra := rekeyCompletionAfterStaging(t, true, 0, 1) - rekeyCompletionAfterStaging(t, true, 0, 0); extra != testResend {
		t.Fatalf("a lost resend puts the rekey off by %v, with a resend interval of %v; no words for that", extra, testResend)
	}
	return bound, "one more"
}

// SPEC.md section 11, ErrRekeyUnmatched, AcceptRekeyConfirmation and the
// Driver's handling of an unmatched confirmation say how much later than
// otherwise a forgery in the kept slot makes a rekey complete, in words
// that are what a Driver does.
func TestDocumentsSayHowMuchLaterAForgeryInTheKeptSlotMakesARekeyComplete(t *testing.T) {
	bound, perLost := keptSlotDelayWords(t)
	row := statedNumber{
		`completes on the initiator's next resend, [^.]*?: (at most one|one) (?:\x60ResendInterval\x60|ResendInterval|resend interval) later than it would have, if that resend arrives, and ([a-z ]+?) for each resend lost`,
		[]string{bound, perLost},
	}
	for _, d := range []struct {
		document string
		text     string
		places   int
	}{
		{"SPEC.md", specOutsideTheLink(t), 1},
		{"record.go", foldDocument(t, "record.go"), 2},
		{"driver.go", foldDocument(t, "driver.go"), 1},
	} {
		checkStatedNumbers(t, d.document, d.text, []statedNumber{row})
		if n := len(regexp.MustCompile(row.pattern).FindAllString(d.text, -1)); n != d.places {
			t.Errorf("%s says it in %d places, want %d", d.document, n, d.places)
		}
	}
}

// A commit discards the kept confirmation only where it is the one that
// committed (SPEC.md section 11, "Keeping an unmatched confirmation": the
// kept value is discarded when it matches or can never apply). Here a value
// that anyone on the path could send is kept, with an attempt number the
// initiator will not reach, and the initiator's own confirmation then
// matches the staged handshake and commits: the kept value stays in the
// slot until the transition completes.
func TestDriverKeepsItsConfirmationWhenAnotherCommits(t *testing.T) {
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
	genuine := one(t, "StartRekey", started)
	invented := RekeyConfirmation{Epoch: 1, Attempt: 1000, Tag: [32]byte{1}}
	if out := receive(t, "invented confirmation", b, now, controlFrame(controlConfirmation, invented)); len(out.Send) != 0 {
		t.Fatal("the responder answered an invented confirmation")
	}
	if !b.keptLive || b.kept != invented {
		t.Fatal("the responder did not keep the invented confirmation: the test shows nothing")
	}
	reply := one(t, "the genuine confirmation", receive(t, "genuine confirmation", b, now, genuine))
	if !b.committed {
		t.Fatal("the genuine confirmation did not commit the responder")
	}
	if !b.keptLive || b.kept != invented {
		t.Fatalf("the commit of another confirmation discarded the kept one: kept %v, %+v", b.keptLive, b.kept)
	}
	activated := receive(t, "reply", a, now, reply)
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("the rekey ended with %v", done.Event)
	}
}

// No confirmation is kept across a transition the responder follows
// (SPEC.md section 11, "Keeping an unmatched confirmation"). One that
// anyone on the path put in the slot during a rekey, with an attempt number
// higher than any the initiator will reach, is gone when the responder
// follows: the next rekey's confirmation, arriving before its handshake,
// is kept in its place and answered when the handshake is added, as it
// would be had nothing been put in the slot.
func TestDriverKeepsNoConfirmationAcrossTheTransitionItFollows(t *testing.T) {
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
	reply := one(t, "confirmation", receive(t, "confirmation", b, now, one(t, "StartRekey", started)))
	invented := RekeyConfirmation{Epoch: 1, Attempt: 1000, Tag: [32]byte{1}}
	if out := receive(t, "invented confirmation", b, now, controlFrame(controlConfirmation, invented)); len(out.Send) != 0 {
		t.Fatal("the responder answered an invented confirmation")
	}
	if !b.keptLive || b.kept != invented {
		t.Fatal("the responder did not keep the invented confirmation: the test shows nothing")
	}
	activated := receive(t, "reply", a, now, reply)
	followed := receive(t, "initiator's first record", b, now, one(t, "reply", activated))
	if done := receive(t, "responder's first record", a, now, one(t, "follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("the first rekey ended with %v", done.Event)
	}

	nextA, nextB := testSessions(t)
	second, err := a.StartRekey(now, nextA)
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "early confirmation", b, now, one(t, "second StartRekey", second)); len(out.Send) != 0 {
		t.Fatal("the responder answered a confirmation before its handshake")
	}
	added, err := b.AddHandshake(now, nextB)
	if err != nil {
		t.Fatal(err)
	}
	if len(added.Send) != 1 {
		t.Fatalf("the handshake of the second rekey drew %d frames; want the reply to its confirmation, kept in the slot the first rekey's invented value has left", len(added.Send))
	}
	activated = receive(t, "second reply", a, now, added.Send[0])
	followed = receive(t, "initiator's second first record", b, now, one(t, "second reply", activated))
	if done := receive(t, "responder's second first record", a, now, one(t, "second follow", followed)); done.Event != DriverRekeyCompleted {
		t.Fatalf("the second rekey ended with %v", done.Event)
	}
}
