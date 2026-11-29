// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"edo.dev/ake"
)

// TestAsyncRotateStragglerAfterLostCommit contrasts two straggler states: b
// never receives PREPARE, while c stages and ACKs PREPARE in time but loses
// COMMIT. Since a+c are the only possible quorum, a committed decision proves
// c's ACK reached the coordinator. Before Recover, c holds the new epoch as a
// pending candidate while its active epoch is still the old one.
func TestAsyncRotateStragglerAfterLostCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Three-member cluster. b drops PREPARE entirely. c ACKs PREPARE promptly
		// but its COMMIT is lost (linkCommitDrop), so a+c are the only possible
		// quorum. The coordinator commits, yet c does not converge and retains the
		// committed epoch as an unactivated pending candidate.
		c3 := newTestCluster(t)
		for _, id := range []string{"a", "b", "c"} {
			if _, err := c3.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before3 := epochOf(t, c3, "a")
		r3 := c3.NewAsyncRotator()
		r3.AckWait = 200 * time.Millisecond
		r3.setFault("b", linkDrop)
		r3.setFault("c", linkCommitDrop)
		committed, stragglers, err := r3.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("a+c quorum should commit")
		}
		newEpoch := epochOf(t, c3, "a")
		if newEpoch == before3 {
			t.Fatal("coordinator did not advance")
		}
		if len(stragglers) != 2 || stragglers[0] != "b" || stragglers[1] != "c" {
			t.Fatalf("stragglers = %v, want [b c]", stragglers)
		}
		if got := epochOf(t, c3, "c"); got != before3 {
			t.Fatalf("straggler c epoch = %q, want prior epoch %q", got, before3)
		}
		mb, ok := c3.Member("b")
		if !ok {
			t.Fatal("no member b")
		}
		if mb.pendingKey != nil || mb.pendingKeyID != "" {
			t.Fatalf("b dropped PREPARE but staged a candidate (id=%q, pending!=nil=%v)",
				mb.pendingKeyID, mb.pendingKey != nil)
		}
		if epochOf(t, c3, "b") != before3 {
			t.Fatal("PREPARE-drop member b left its prior epoch")
		}
		// c ACKed PREPARE, so it staged the new epoch as a pending candidate but
		// never activated it because its COMMIT was dropped.
		mc, ok := c3.Member("c")
		if !ok {
			t.Fatal("no member c")
		}
		if mc.pendingKey == nil || mc.pendingKeyID != newEpoch {
			t.Fatalf("c should hold the committed epoch %q staged as pending (got id=%q, pending!=nil=%v)",
				newEpoch, mc.pendingKeyID, mc.pendingKey != nil)
		}
		// Recover discards c's dangling pending epoch and syncs the committed one.
		if err := c3.Recover("c"); err != nil {
			t.Fatal(err)
		}
		if got := epochOf(t, c3, "c"); got != newEpoch {
			t.Fatalf("recovered c epoch = %q, want committed epoch %q", got, newEpoch)
		}
		if epochOf(t, c3, "b") != before3 {
			t.Fatal("unrecovered PREPARE-drop member b unexpectedly converged")
		}
	})
}

// TestNoReservedKeyReissue runs many concurrent fetchers against a
// party that keeps republishing, and asserts that no one-time key ID is ever
// issued to two successful reservations — a reserved key must never be
// re-listed by a concurrent republish.
func TestNoReservedKeyReissue(t *testing.T) {
	dir := NewDirectory()
	p, err := NewParty("server", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(50); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	seen := map[string]int{}
	var publisherWG sync.WaitGroup
	var fetcherWG sync.WaitGroup
	stop := make(chan struct{})
	publishAttempted := make(chan struct{})
	var publishAttemptOnce sync.Once
	workerErr := make(chan error, 1)
	reportErr := func(err error) {
		select {
		case workerErr <- err:
		default:
		}
	}

	// Republisher: keeps adding fresh keys and re-listing still-listed ones.
	publisherWG.Add(1)
	go func() {
		defer publisherWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
				publishAttemptOnce.Do(func() { close(publishAttempted) })
				if err := p.Publish(10); err != nil {
					reportErr(err)
					return
				}
			}
		}
	}()

	// Fetchers: reserve keys concurrently.
	for i := 0; i < 8; i++ {
		fetcherWG.Add(1)
		go func() {
			defer fetcherWG.Done()
			for j := 0; j < 500; j++ {
				_, otkWire, err := dir.FetchForHandshake("server")
				if err != nil {
					if strings.Contains(err.Error(), "no one-time prekey") {
						continue
					}
					reportErr(err)
					return
				}
				record, err := ake.UnmarshalOneTimePreKey(otkWire)
				if err != nil {
					reportErr(err)
					return
				}
				mu.Lock()
				seen[record.ID.String()]++
				mu.Unlock()
			}
		}()
	}
	// Wait for both sides to enter their work and for every bounded fetcher to
	// finish, then stop the republisher. This gives deterministic overlap
	// without using a wall-clock sleep as a scheduling assertion.
	<-publishAttempted
	fetcherWG.Wait()
	close(stop)
	publisherWG.Wait()
	select {
	case err := <-workerErr:
		t.Fatalf("concurrent publish/fetch failed: %v", err)
	default:
	}
	if len(seen) == 0 {
		t.Fatal("concurrent exercise made no successful one-time-key reservations")
	}

	for id, n := range seen {
		if n > 1 {
			t.Fatalf("one-time key %q reserved %d times (reissued)", id, n)
		}
	}
}

// TestFailedSPKRotationLeavesStateIntact: a corrupt stored bundle makes
// the republish fail; RotateSignedPreKey must error without mutating the live
// signed prekey, so the previously published grace key is not discarded.
func TestFailedSPKRotationLeavesStateIntact(t *testing.T) {
	dir := NewDirectory()
	p, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(2); err != nil {
		t.Fatal(err)
	}
	beforeCurrent := p.prekeys.CurrentID()
	beforePrevious := p.prekeys.PreviousID()
	// Corrupt the stored bundle so Directory.Update fails on unmarshal.
	dir.Publish("bob", []byte{0x01, 0x02, 0x03})
	if err := p.RotateSignedPreKey(); err == nil {
		t.Fatal("rotation over a corrupt bundle should fail")
	}
	if p.prekeys.CurrentID() != beforeCurrent {
		t.Fatal("failed rotation changed the current signed prekey")
	}
	if p.prekeys.PreviousID() != beforePrevious {
		t.Fatal("failed rotation moved the previous signed prekey")
	}
}

func TestSPKRotationScrubsOnlyUnreservedOldEpochKeys(t *testing.T) {
	dir := NewDirectory()
	p, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(3); err != nil {
		t.Fatal(err)
	}
	_, reservedWire, err := dir.FetchForHandshake("bob")
	if err != nil {
		t.Fatal(err)
	}
	reservedRecord, err := ake.UnmarshalOneTimePreKey(reservedWire)
	if err != nil {
		t.Fatal(err)
	}
	reserved := p.otks[reservedRecord.ID]
	var listedID ake.OneTimePreKeyID
	var listed *ake.OneTimePreKeyPair
	for id, key := range p.otks {
		if id != reservedRecord.ID {
			listedID, listed = id, key
			break
		}
	}
	if reserved == nil || listed == nil {
		t.Fatal("test setup did not retain reserved and listed OTKs")
	}
	if err := p.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if p.otks[reservedRecord.ID] != reserved {
		t.Fatal("rotation discarded a reserved old-epoch OTK needed by an in-flight handshake")
	}
	if _, _, err := reserved.Private(); err != nil {
		t.Fatalf("reserved old-epoch OTK was scrubbed: %v", err)
	}
	if _, ok := p.otks[listedID]; ok {
		t.Fatal("rotation retained an unpublished old-epoch OTK")
	}
	if _, _, err := listed.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("unpublished old-epoch OTK remains usable: %v", err)
	}
	if err := p.DropPreviousSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.otks[reservedRecord.ID]; ok {
		t.Fatal("closing grace retained a reserved old-epoch OTK")
	}
	if _, ok := p.consumed[reservedRecord.ID]; !ok {
		t.Fatal("closing grace did not tombstone a reserved old-epoch OTK")
	}
	if _, _, err := reserved.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("closing grace left reserved old-epoch OTK usable: %v", err)
	}
}

// TestGroupReplayRejected: opening the same group message twice on the
// same member is rejected by the replay guard.
func TestGroupReplayRejected(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := c.Member("a")
	b, _ := c.Member("b")
	gm, err := a.GroupSeal([]byte("broadcast"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.GroupOpen(gm); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GroupOpen(gm); err == nil {
		t.Fatal("replayed group message accepted")
	}
}

// TestRecipientMismatchRejected: an envelope whose RecipientID names a
// different party is rejected, even though the AEAD would otherwise open.
func TestRecipientMismatchRejected(t *testing.T) {
	dir := NewDirectory()
	a, _ := NewParty("alice", dir)
	b, _ := NewParty("bob", dir)
	trustPair(t, a, b)
	if err := b.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := a.Send("bob", []byte("for bob"))
	if err != nil {
		t.Fatal(err)
	}
	env.RecipientID = "mallory" // contradictory routing metadata
	if _, err := b.Receive(env); err == nil {
		t.Fatal("envelope addressed elsewhere was accepted")
	}
	// Sanity: with the correct recipient it opens.
	env.RecipientID = "bob"
	if _, err := b.Receive(env); err != nil {
		t.Fatalf("correctly addressed envelope rejected: %v", err)
	}
}
