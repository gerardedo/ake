// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

// fastRotator returns a rotator whose ACK deadline sits well above prompt
// delivery and well below the "slow" delay. Every test that uses it runs
// inside synctest.Test: the clock there advances only when all goroutines are
// blocked, so a deadline can expire only because of a modeled delay, never
// because the machine is busy.
func fastRotator(c *Cluster) *AsyncRotator {
	r := c.NewAsyncRotator()
	r.AckWait = 100 * time.Millisecond
	r.SlowWait = 800 * time.Millisecond
	return r
}

func epochOf(t *testing.T, c *Cluster, id string) string {
	t.Helper()
	m, ok := c.Member(id)
	if !ok {
		t.Fatalf("no member %q", id)
	}
	return m.GroupKeyID()
}

// TestAsyncRotateHappyPath: every member ACKs in time, so the rotation
// commits and the whole cluster advances to the new epoch.
func TestAsyncRotateHappyPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before := epochOf(t, c, "a")
		committed, _, err := fastRotator(c).Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("all-ACK rotation did not commit")
		}
		for _, id := range c.Members() {
			if e := epochOf(t, c, id); e == before || e != epochOf(t, c, "a") {
				t.Fatalf("member %q not on the committed epoch (%q)", id, e)
			}
		}
	})
}

// TestAsyncRotateHappyPathBeyondOTKBatch pins the coordinator ACK-capacity
// boundary. Each non-coordinator sends a strict-4DH ACK, so a roster larger
// than clusterOTKs+1 requires the rotator to provision more than the normal
// fixed OTK batch before starting the concurrent fan-in.
func TestAsyncRotateHappyPathBeyondOTKBatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// The boundary is one roster member more than the fixed batch can
		// answer. The full run goes a whole batch past it; a short run
		// crosses it by the smallest margin.
		memberCount := 2*clusterOTKs + 2
		if testing.Short() {
			memberCount = clusterOTKs + 2
		}

		c := newTestCluster(t)
		coord, err := c.Join("member-000")
		if err != nil {
			t.Fatal(err)
		}
		priorEpoch := coord.GroupKeyID()
		for i := 1; i < memberCount; i++ {
			id := fmt.Sprintf("member-%03d", i)
			p, err := NewParty(id, c.dir)
			if err != nil {
				t.Fatal(err)
			}
			// One key is enough for PREPARE; sendControl replenishes the
			// member before the later COMMIT delivery.
			if err := p.Publish(1); err != nil {
				t.Fatal(err)
			}
			p.setInitialKey(c.initialKeyID, c.initialKey)
			p.setGroupKey(priorEpoch, coord.groupKey)
			trustPair(t, coord, p)
			c.members[id] = p
		}

		if got, err := c.dir.OneTimeKeyCount(coord.ID); err != nil {
			t.Fatal(err)
		} else if got != clusterOTKs || got >= memberCount-1 {
			t.Fatalf("test did not cross coordinator OTK boundary: have %d keys for %d ACKs", got, memberCount-1)
		}

		r := c.NewAsyncRotator()
		r.AckWait = time.Hour
		started := time.Now()
		committed, stragglers, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatalf("healthy rotation reached ACK deadline: virtual elapsed = %v", elapsed)
		}
		if !committed {
			t.Fatal("all-ACK rotation beyond the fixed OTK batch did not commit")
		}
		if len(stragglers) != 0 {
			t.Fatalf("healthy rotation reported stragglers: %v", stragglers)
		}
		committedEpoch := coord.GroupKeyID()
		if committedEpoch == priorEpoch {
			t.Fatal("committed rotation did not advance the coordinator")
		}
		for _, id := range c.Members() {
			if got := epochOf(t, c, id); got != committedEpoch {
				t.Fatalf("member %q epoch = %q, want committed epoch %q", id, got, committedEpoch)
			}
		}
	})
}

// TestAsyncRotateQuorumFallback: a minority of members are slow, so their
// ACKs miss the deadline. The coordinator still reaches a quorum and
// commits; the slow members are stragglers that Recover afterwards.
func TestAsyncRotateQuorumFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c", "d", "e"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before := epochOf(t, c, "a")
		r := fastRotator(c)
		r.setFault("d", linkSlow)
		r.setFault("e", linkSlow)
		committed, _, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if !committed {
			t.Fatal("quorum (3/5) should commit")
		}
		newEpoch := epochOf(t, c, "a")
		if newEpoch == before {
			t.Fatal("committed rotation did not advance the coordinator")
		}
		// Slow ACKs arrive after the decision, but Rotate must still open them to
		// consume and scrub the coordinator OTKs they reserved. With no in-flight
		// handshakes, every retained private OTK must still be publicly listed.
		coord := c.members[c.coordinator]
		listed, err := c.dir.OneTimeKeyCount(coord.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(coord.otks); got != listed {
			t.Fatalf("coordinator retained %d private OTKs but lists %d after late ACK drain", got, listed)
		}
		// Stragglers stayed behind, then recover to the committed epoch.
		for _, id := range []string{"d", "e"} {
			if epochOf(t, c, id) == newEpoch {
				t.Fatalf("straggler %q unexpectedly committed", id)
			}
			if err := c.Recover(id); err != nil {
				t.Fatal(err)
			}
			if epochOf(t, c, id) != newEpoch {
				t.Fatalf("straggler %q did not recover", id)
			}
		}
	})
}

// TestAsyncRotateInvalidLateACKRetiresReservation pins failure-path ownership:
// a late ACK that cannot authenticate does not count toward the decision, but
// the coordinator still tombstones and scrubs the OTK that ACK reserved.
func TestAsyncRotateInvalidLateACKRetiresReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}

		r := fastRotator(c)
		r.setFault("c", linkSlowInvalidACK)
		committed, stragglers, err := r.Rotate()
		if !committed {
			t.Fatal("a+b quorum should remain committed after an invalid late ACK")
		}
		if err == nil {
			t.Fatal("invalid late ACK was not reported")
		}
		if len(stragglers) != 1 || stragglers[0] != "c" {
			t.Fatalf("stragglers = %v, want [c]", stragglers)
		}

		coord := c.members[c.coordinator]
		listed, countErr := c.dir.OneTimeKeyCount(coord.ID)
		if countErr != nil {
			t.Fatal(countErr)
		}
		if got := len(coord.otks); got != listed {
			t.Fatalf("coordinator retained %d private OTKs but lists %d after rejected late ACK", got, listed)
		}
	})
}

// TestAsyncRotateAbort: a majority are unreachable, so a quorum cannot be
// reached. The rotation aborts and every member keeps its current epoch.
func TestAsyncRotateAbort(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c", "d", "e"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before := epochOf(t, c, "a")
		r := fastRotator(c)
		r.setFault("c", linkDrop)
		r.setFault("d", linkDrop)
		r.setFault("e", linkSlow)
		committed, _, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		if committed {
			t.Fatal("rotation without a quorum should abort")
		}
		// Reachable members that ACKed discarded their pending; the coordinator
		// and the ACKed member keep the original epoch.
		if epochOf(t, c, "a") != before {
			t.Fatal("aborted rotation changed the coordinator's epoch")
		}
		if epochOf(t, c, "b") != before {
			t.Fatal("aborted rotation left an ACKed member on a new epoch")
		}
		// The slow member (e) staged the candidate after the decision. The abort
		// sweep must clear it, so no member is left with a stale pending candidate.
		if e := c.members["e"]; e.pendingKey != nil {
			t.Fatal("aborted rotation left the slow member's pending candidate staged")
		}
	})
}

// TestAsyncRotatePartition: a dropped link means a member never stages or
// ACKs at all (distinct from a slow member that stages late).
func TestAsyncRotatePartition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before := epochOf(t, c, "a")
		r := fastRotator(c)
		r.setFault("c", linkDrop)
		committed, _, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		// a + b = 2 = quorum(3), so it commits; c is partitioned and recovers.
		if !committed {
			t.Fatal("2/3 should commit")
		}
		if epochOf(t, c, "c") == epochOf(t, c, "a") {
			t.Fatal("partitioned member unexpectedly committed")
		}
		if epochOf(t, c, "a") == before {
			t.Fatal("coordinator did not advance")
		}
		if err := c.Recover("c"); err != nil {
			t.Fatal(err)
		}
		if epochOf(t, c, "c") != epochOf(t, c, "a") {
			t.Fatal("partitioned member did not recover")
		}
	})
}

// TestAsyncRotatePrepareSendFailureReturnsPromptly verifies that a PREPARE
// rejected before dispatch is treated as unreachable rather than as an ACK
// that remains outstanding until the deadline. The reachable quorum still
// commits, and the member with the withdrawn bundle is reported as a
// straggler.
func TestAsyncRotatePrepareSendFailureReturnsPromptly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		for _, id := range []string{"a", "b", "c"} {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		member, _ := c.Member("c")
		priorEpoch := member.GroupKeyID()
		c.Directory().Remove("c")

		r := c.NewAsyncRotator()
		r.AckWait = 4 * time.Second
		started := time.Now()
		committed, stragglers, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		// synctest's clock advances only if Rotate durably blocks on its ACK
		// deadline. Zero virtual time therefore proves the failed PREPARE was
		// excluded from the successfully-dispatched ACK set without imposing a
		// wall-clock performance bound on crypto or the test runner.
		if elapsed := time.Since(started); elapsed != 0 {
			t.Fatalf("rotation waited for an undispatched PREPARE: virtual elapsed = %v", elapsed)
		}
		if !committed {
			t.Fatal("reachable a+b quorum should commit")
		}
		if len(stragglers) != 1 || stragglers[0] != "c" {
			t.Fatalf("stragglers = %v, want [c]", stragglers)
		}
		committedEpoch := epochOf(t, c, "a")
		if committedEpoch == priorEpoch {
			t.Fatal("committed rotation did not advance the coordinator")
		}
		if got := member.GroupKeyID(); got != priorEpoch {
			t.Fatalf("withdrawn member epoch = %q, want prior epoch %q", got, priorEpoch)
		}
		if member.pendingKey != nil || member.pendingKeyID != "" {
			t.Fatalf("undispatched member staged a pending epoch (id=%q, pending!=nil=%v)",
				member.pendingKeyID, member.pendingKey != nil)
		}

		// Recovery uses the same strict-4DH control path, so it fails closed
		// until the straggler restores an OTK-bearing bundle. That failure must
		// leave both its active and pending state unchanged.
		if err := c.Recover("c"); err == nil {
			t.Fatal("Recover succeeded without a published bundle")
		}
		if got := member.GroupKeyID(); got != priorEpoch {
			t.Fatalf("failed Recover changed active epoch to %q", got)
		}
		if member.pendingKey != nil || member.pendingKeyID != "" {
			t.Fatal("failed Recover created pending state")
		}

		// Also pin failure atomicity for a member that staged a PREPARE before
		// becoming unreachable (the lost-COMMIT straggler shape).
		pendingID := "staged-before-recovery"
		pendingKey := make([]byte, GroupKeyLen)
		pendingKey[0] = 0xa5
		member.stagePendingKey(pendingID, pendingKey)
		if err := c.Recover("c"); err == nil {
			t.Fatal("Recover with staged state succeeded without a published bundle")
		}
		if got := member.GroupKeyID(); got != priorEpoch {
			t.Fatalf("failed Recover with staged state changed active epoch to %q", got)
		}
		if member.pendingKeyID != pendingID || !bytes.Equal(member.pendingKey, pendingKey) {
			t.Fatal("failed Recover discarded or changed the staged epoch")
		}

		if err := member.Publish(clusterOTKs); err != nil {
			t.Fatalf("restore withdrawn bundle: %v", err)
		}
		if err := c.Recover("c"); err != nil {
			t.Fatalf("Recover after republish: %v", err)
		}
		if got := member.GroupKeyID(); got != committedEpoch {
			t.Fatalf("recovered member epoch = %q, want committed epoch %q", got, committedEpoch)
		}
		if member.pendingKey != nil || member.pendingKeyID != "" {
			t.Fatal("successful Recover left the stale pending epoch staged")
		}
	})
}
