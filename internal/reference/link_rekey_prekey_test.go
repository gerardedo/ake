// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// rekeyPrekeyPair returns a settled LinkPair between two parties that each
// published sixteen one-time prekeys into dir, and the parties, the first
// one first.
func rekeyPrekeyPair(t *testing.T, dir *reference.Directory) (*reference.LinkPair, [2]*reference.Party) {
	t.Helper()
	var parties [2]*reference.Party
	for i, name := range []string{"alice", "bob"} {
		p, err := reference.NewParty(name, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		parties[i] = p
	}
	if err := parties[0].Trust("bob", parties[1].PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := parties[1].Trust("alice", parties[0].PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	for _, p := range parties {
		if err := p.Publish(16); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := reference.NewLinkPair(parties[0], parties[1], "rekey prekeys")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pair.Close)
	settle(t, pair, 20, "at the start")
	return pair, parties
}

// oneTimeKeysLeft returns how many of the party's one-time prekeys the
// directory still holds.
func oneTimeKeysLeft(t *testing.T, dir *reference.Directory, id string) int {
	t.Helper()
	n, err := dir.OneTimeKeyCount(id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// A rekey asked for while one runs is refused before a one-time prekey of
// the peer is reserved: the refusal matches record.ErrLinkState and
// record.ErrRekeyState, its text names package record once after this
// package's prefix, the directory holds the peer's prekeys the first
// rekey left, and that rekey completes.
func TestLinkPairStartRekeyDuringARekeyReservesNoPrekey(t *testing.T) {
	dir := reference.NewDirectory()
	pair, parties := rekeyPrekeyPair(t, dir)
	first, _ := pair.Status()
	responder := parties[0]
	if first.Initiator {
		responder = parties[1]
	}
	before := oneTimeKeysLeft(t, dir, responder.ID)
	if err := pair.StartRekey(); err != nil {
		t.Fatal(err)
	}
	if got := oneTimeKeysLeft(t, dir, responder.ID); got != before-1 {
		t.Fatalf("the rekey left %d of the responder's %d one-time prekeys; want one reserved", got, before)
	}
	err := pair.StartRekey()
	if got := oneTimeKeysLeft(t, dir, responder.ID); got != before-1 {
		t.Errorf("a refused rekey left %d of the responder's one-time prekeys, and the rekey before it %d: the refused one reserved a prekey", got, before-1)
	}
	if !errors.Is(err, record.ErrRekeyState) || !errors.Is(err, record.ErrLinkState) {
		t.Fatalf("StartRekey while a rekey runs: %v, want an error matching ErrRekeyState and ErrLinkState", err)
	}
	if want := "reference: ake/record: link refuses this step now: a rekey of the channel has not completed"; err.Error() != want {
		t.Errorf("StartRekey while a rekey runs reads %q, want %q", err, want)
	}
	var completed [2]bool
	for step := 0; !completed[0] || !completed[1]; step++ {
		if step == 10 {
			t.Fatalf("the rekey did not complete at both ends: %v", completed)
		}
		report := pair.Advance(time.Second)
		for i := range 2 {
			completed[i] = completed[i] || hasLinkEvent(report.Events[i], record.LinkRekeyCompleted)
		}
	}
	requirePairCarriesData(t, pair, "after the rekey")
}

// A rekey asked for while the end that started the channel has a channel
// attempt in flight is refused with an error wrapping
// record.ErrAttemptPending, its text after this package's prefix, before a
// one-time prekey of the peer is reserved. The other end restarts and
// finds no prekey of the first's to start a handshake with: its hint has
// the first end probe its channel, the probe fails, and the first end
// starts an attempt beside the channel it holds.
func TestLinkPairStartRekeyDuringAnAttemptReservesNoPrekey(t *testing.T) {
	dir := reference.NewDirectory()
	pair, parties := rekeyPrekeyPair(t, dir)
	first, _ := pair.Status()
	initiator, restarted := 0, 1
	if !first.Initiator {
		initiator, restarted = 1, 0
	}
	dir.Remove(parties[initiator].ID)
	if err := pair.Restart(restarted == 0); err != nil {
		t.Fatal(err)
	}
	status := func() record.LinkStatus {
		a, b := pair.Status()
		return [2]record.LinkStatus{a, b}[initiator]
	}
	limit := int(reference.DriverRekeyTimeout/time.Second) + 20
	for step := 0; ; step++ {
		if s := status(); s.Up && s.Initiator && s.Attempt {
			break
		}
		if step == limit {
			t.Fatalf("the end that started the channel had no attempt in flight beside it within %d seconds of the restart: %+v", limit, status())
		}
		pair.Advance(time.Second)
	}
	before := oneTimeKeysLeft(t, dir, parties[restarted].ID)
	err := pair.StartRekey()
	if !errors.Is(err, record.ErrAttemptPending) {
		t.Fatalf("StartRekey during a channel attempt: %v, want ErrAttemptPending", err)
	}
	if want := "reference: ake/record: link refuses this step now: a channel attempt is pending"; err.Error() != want {
		t.Errorf("StartRekey during a channel attempt reads %q, want %q", err, want)
	}
	if got := oneTimeKeysLeft(t, dir, parties[restarted].ID); got != before {
		t.Fatalf("a refused rekey left %d of the peer's %d one-time prekeys: it reserved one", got, before)
	}
	settle(t, pair, limit, "after the attempt")
	requirePairCarriesData(t, pair, "after the attempt")
}
