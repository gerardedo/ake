// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"strings"
	"testing"
)

func newTestCluster(t *testing.T) *Cluster {
	t.Helper()
	c, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestEmptyMemberIDRejected pins that an empty member id is rejected at both
// entry points — it would collide with the no-coordinator sentinel.
func TestEmptyMemberIDRejected(t *testing.T) {
	c := newTestCluster(t)
	if _, err := c.Join(""); err == nil {
		t.Fatal("Cluster.Join accepted an empty member id")
	}
	if _, err := NewParty("", NewDirectory()); err == nil {
		t.Fatal("NewParty accepted an empty member id")
	}
}

// TestClusterControlPlaneUsesOTKFromFirstDelivery pins that Join's first group
// key delivery uses the library's mandatory hybrid OTK path.
func TestClusterControlPlaneUsesOTKFromFirstDelivery(t *testing.T) {
	c := newTestCluster(t)
	founder, err := c.Join("founder")
	if err != nil {
		t.Fatal(err)
	}
	newcomer, err := c.Join("newcomer")
	if err != nil {
		t.Fatal(err)
	}
	_ = founder
	if len(newcomer.consumed) == 0 {
		t.Fatal("newcomer's first control-plane delivery did not consume an OTK")
	}
}

// TestClusterControlPlaneRejectsStrippedBundle removes every OTK from a
// non-empty, otherwise valid member bundle. Recovery must fail closed rather
// than deliver the group key without a one-time prekey or silently treat stripping as a low
// inventory event.
func TestClusterControlPlaneRejectsStrippedBundle(t *testing.T) {
	c := newTestCluster(t)
	if _, err := c.Join("coordinator"); err != nil {
		t.Fatal(err)
	}
	member, err := c.Join("member")
	if err != nil {
		t.Fatal(err)
	}
	dir := c.Directory()
	dir.mu.Lock()
	if len(dir.otks[member.ID]) == 0 {
		dir.mu.Unlock()
		t.Fatal("test bundle unexpectedly has no one-time keys")
	}
	dir.otks[member.ID] = nil
	dir.mu.Unlock()

	consumedBefore := len(member.consumed)
	if err := c.Recover(member.ID); err == nil {
		t.Fatal("cluster recovered without a one-time prekey")
	} else if !strings.Contains(err.Error(), "no one-time prekey") {
		t.Fatalf("stripped bundle failed for the wrong reason: %v", err)
	}
	if len(member.consumed) != consumedBefore {
		t.Fatal("failed control delivery consumed an OTK")
	}
	if n, err := c.Directory().OneTimeKeyCount(member.ID); err != nil || n != 0 {
		t.Fatalf("stripped bundle was silently replenished: count=%d err=%v", n, err)
	}
}

// TestClusterControlPlaneReplenishesLowPool exercises the cluster-integrated
// low-watermark path. Once a strict-4DH control send reserves a key and takes
// the listing below the watermark, the recipient republishes a fresh batch
// without relisting that in-flight key.
func TestClusterControlPlaneReplenishesLowPool(t *testing.T) {
	c := newTestCluster(t)
	if _, err := c.Join("coordinator"); err != nil {
		t.Fatal(err)
	}
	member, err := c.Join("member")
	if err != nil {
		t.Fatal(err)
	}
	for {
		n, err := c.Directory().OneTimeKeyCount(member.ID)
		if err != nil {
			t.Fatal(err)
		}
		if n == clusterOTKLowWatermark {
			break
		}
		if n < clusterOTKLowWatermark {
			t.Fatalf("inventory skipped below watermark: %d", n)
		}
		if _, otkWire, err := c.Directory().FetchForHandshake(member.ID); err != nil {
			t.Fatal(err)
		} else if len(otkWire) == 0 {
			t.Fatal("inventory exhausted before reaching watermark")
		}
	}
	if err := c.Recover(member.ID); err != nil {
		t.Fatal(err)
	}
	want := clusterOTKLowWatermark - 1 + clusterOTKs
	if got, err := c.Directory().OneTimeKeyCount(member.ID); err != nil || got != want {
		t.Fatalf("inventory after control-plane replenishment=%d, want %d (err=%v)", got, want, err)
	}
}

// TestGroupPerSenderKeys pins the per-sender subkey derivation: two members
// sealing the same plaintext under one epoch produce different ciphertexts
// (disjoint keys/nonce domains), cross-member open works, and relabeling a
// message's Sender breaks the open (the subkey and AAD both bind it).
func TestGroupPerSenderKeys(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b"} {
		if _, err := c.Join(id); err != nil {
			t.Fatalf("join %s: %v", id, err)
		}
	}
	a, _ := c.Member("a")
	b, _ := c.Member("b")

	ma, err := a.GroupSeal([]byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	mb, err := b.GroupSeal([]byte("same"))
	if err != nil {
		t.Fatal(err)
	}
	if ma.Sender != "a" || mb.Sender != "b" {
		t.Fatalf("sender not recorded: %q / %q", ma.Sender, mb.Sender)
	}
	if bytes.Equal(ma.Ciphertext, mb.Ciphertext) {
		t.Fatal("two senders produced identical ciphertext under one epoch (subkeys not disjoint)")
	}
	// Directly: the two senders derive different subkeys from the same epoch
	// key, so their nonce domains are disjoint.
	ka, err := groupSenderKey(a.groupKey, a.groupKeyID, "a")
	if err != nil {
		t.Fatal(err)
	}
	kb, err := groupSenderKey(b.groupKey, b.groupKeyID, "b")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ka, kb) {
		t.Fatal("per-sender subkeys are identical (nonce domains not disjoint)")
	}
	if pt, err := b.GroupOpen(ma); err != nil || !bytes.Equal(pt, []byte("same")) {
		t.Fatalf("b open a's message: %v", err)
	}
	if pt, err := a.GroupOpen(mb); err != nil || !bytes.Equal(pt, []byte("same")) {
		t.Fatalf("a open b's message: %v", err)
	}
	forged := *ma
	forged.Sender = "b" // relabel: derives b's subkey, but sealed under a's
	if _, err := b.GroupOpen(&forged); err == nil {
		t.Fatal("relabeled-sender message opened")
	}
}

// meshOK asserts every ordered pair of members can complete a pairwise
// ake round trip (full mesh), and that every member shares the same group
// key epoch and can group-seal a message every other member opens.
func meshOK(t *testing.T, c *Cluster) {
	t.Helper()
	ids := c.Members()
	// Pairwise full mesh.
	for _, from := range ids {
		for _, to := range ids {
			if from == to {
				continue
			}
			fp, _ := c.Member(from)
			tp, _ := c.Member(to)
			msg := []byte(from + "->" + to)
			env, err := fp.Send(to, msg)
			if err != nil {
				t.Fatalf("mesh %s->%s send: %v", from, to, err)
			}
			got, err := tp.Receive(env)
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("mesh %s->%s receive: %v", from, to, err)
			}
		}
	}
	// Shared group-key epoch across all members.
	var epoch string
	for i, id := range ids {
		m, _ := c.Member(id)
		if i == 0 {
			epoch = m.GroupKeyID()
		} else if m.GroupKeyID() != epoch {
			t.Fatalf("member %s on epoch %q, expected %q", id, m.GroupKeyID(), epoch)
		}
	}
	// Group broadcast: one member seals, all others open.
	sender, _ := c.Member(ids[0])
	gm, err := sender.GroupSeal([]byte("group-broadcast"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids[1:] {
		m, _ := c.Member(id)
		pt, err := m.GroupOpen(gm)
		if err != nil || !bytes.Equal(pt, []byte("group-broadcast")) {
			t.Fatalf("member %s group-open: %v", id, err)
		}
	}
}

func TestClusterScaleUpMeshScaleDown(t *testing.T) {
	c := newTestCluster(t)
	// Scale up to a 4-member cluster, checking the mesh at each size.
	for _, id := range []string{"n1", "n2", "n3", "n4"} {
		if _, err := c.Join(id); err != nil {
			t.Fatalf("join %s: %v", id, err)
		}
		meshOK(t, c)
	}
	epochBefore, _ := c.Member("n1")
	before := epochBefore.GroupKeyID()

	// A departing member captures a group message it can currently open.
	leaver, _ := c.Member("n3")
	gmOld, err := leaver.GroupSeal([]byte("pre-leave"))
	if err != nil {
		t.Fatal(err)
	}

	// Scale down: n3 leaves. The group re-keys.
	if err := c.Leave("n3"); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Member("n3"); ok {
		t.Fatal("n3 still present after leave")
	}
	meshOK(t, c)

	// The re-key produced a new epoch.
	after, _ := c.Member("n1")
	if after.GroupKeyID() == before {
		t.Fatal("group key epoch unchanged after member left")
	}

	// The departed member cannot open a message sealed under the new epoch.
	remaining, _ := c.Member("n1")
	gmNew, err := remaining.GroupSeal([]byte("post-leave-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaver.GroupOpen(gmNew); err == nil {
		t.Fatal("departed member opened post-rotation group message")
	}
	// The departed member still holds its old epoch (can open the old one).
	if _, err := leaver.GroupOpen(gmOld); err != nil {
		t.Fatalf("departed member lost its retired epoch: %v", err)
	}

	// A directory fetch for the departed member now fails.
	if _, _, err := c.Directory().FetchForHandshake("n3"); err == nil {
		t.Fatal("departed member's bundle still fetchable")
	}
}

func TestClusterCoordinatorLeave(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b", "c"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	// "a" is coordinator (first to join). It leaves; a successor re-keys.
	if err := c.Leave("a"); err != nil {
		t.Fatal(err)
	}
	meshOK(t, c)
}

// TestClusterRecovery demonstrates both recovery paths: a member that
// misses a rotation (transient partition) can still exchange traffic under
// the eternal initial key, and then syncs the current group key from a
// peer to rejoin the current epoch.
func TestClusterRecovery(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"n1", "n2", "n3"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	behind, _ := c.Member("n3")
	staleEpoch := behind.GroupKeyID()

	// Rotate while n3 is unreachable (partition). n1/n2 advance; n3 stays.
	if err := c.RekeyExcluding("n3"); err != nil {
		t.Fatal(err)
	}
	current, _ := c.Member("n1")
	if behind.GroupKeyID() != staleEpoch {
		t.Fatal("partitioned member unexpectedly advanced")
	}
	if current.GroupKeyID() == staleEpoch {
		t.Fatal("cluster did not advance past the stale epoch")
	}

	// n3 cannot open current-epoch group traffic while partitioned...
	gm, err := current.GroupSeal([]byte("current-epoch"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := behind.GroupOpen(gm); err == nil {
		t.Fatal("partitioned member opened current-epoch traffic")
	}
	// ...but the eternal initial key still works as the recovery fallback.
	fb, err := current.GroupSealFallback([]byte("fallback-reachable"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := behind.GroupOpen(fb)
	if err != nil || string(pt) != "fallback-reachable" {
		t.Fatalf("fallback key did not reach partitioned member: %v", err)
	}

	// Key-sync recovery: n3 rejoins the current epoch.
	if err := c.Recover("n3"); err != nil {
		t.Fatal(err)
	}
	if behind.GroupKeyID() != current.GroupKeyID() {
		t.Fatal("recovery did not sync the current epoch")
	}
	if _, err := behind.GroupOpen(gm); err != nil {
		t.Fatalf("recovered member still cannot open current traffic: %v", err)
	}
}

// TestClusterQuorumRekey demonstrates the quorum rule on rotation: a
// rotation that still reaches a majority commits (stragglers recover
// later), while one that cannot reach a majority aborts and leaves every
// member on its current key rather than half-applying.
func TestClusterQuorumRekey(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"m1", "m2", "m3", "m4", "m5"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	start, _ := c.Member("m1")
	epoch0 := start.GroupKeyID()

	// Minority unreachable (2 of 5): reachable = 3 = quorum(5) → commits.
	if err := c.RekeyExcluding("m4", "m5"); err != nil {
		t.Fatalf("rotation with a quorum should commit: %v", err)
	}
	m1, _ := c.Member("m1")
	if m1.GroupKeyID() == epoch0 {
		t.Fatal("quorum rotation did not advance the epoch")
	}
	epoch1 := m1.GroupKeyID()
	// Stragglers are stale and recover.
	m4, _ := c.Member("m4")
	if m4.GroupKeyID() != epoch0 {
		t.Fatal("straggler unexpectedly advanced")
	}
	if err := c.Recover("m4"); err != nil {
		t.Fatal(err)
	}
	if m4.GroupKeyID() != epoch1 {
		t.Fatal("straggler did not recover to the committed epoch")
	}
	if err := c.Recover("m5"); err != nil { // bring the whole cluster to epoch1
		t.Fatal(err)
	}

	// Majority unreachable (3 of 5): reachable = 2 < quorum(5)=3 → aborts.
	if err := c.RekeyExcluding("m2", "m3", "m4"); err == nil {
		t.Fatal("rotation without a quorum should abort")
	}
	if m1.GroupKeyID() != epoch1 {
		t.Fatal("aborted rotation changed the coordinator's key")
	}
	m5, _ := c.Member("m5")
	if m5.GroupKeyID() != epoch1 {
		t.Fatal("aborted rotation left a member on a mismatched epoch")
	}
}

// TestClusterRekeyNeverHalfApplies drives a delivery failure at every
// position during a rotation and asserts the cluster is never left in a
// mixed, half-committed epoch state: either a quorum still committed (with
// the failed member a straggler that can Recover) or the rotation aborted
// with every member on the original epoch.
func TestClusterRekeyNeverHalfApplies(t *testing.T) {
	for failIdx := 0; failIdx < 3; failIdx++ { // one victim per non-coordinator
		c := newTestCluster(t)
		ids := []string{"a", "b", "c", "d"}
		for _, id := range ids {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		before, _ := c.Member("a")
		epoch0 := before.GroupKeyID()

		// Break one non-coordinator member's delivery by removing its bundle.
		victim := ids[1+failIdx%3] // b, c, or d
		c.Directory().Remove(victim)

		err := c.RekeyExcluding() // attempt to rotate to everyone
		epochs := map[string]string{}
		distinct := map[string]struct{}{}
		for _, id := range ids {
			m, _ := c.Member(id)
			epochs[id] = m.GroupKeyID()
			distinct[m.GroupKeyID()] = struct{}{}
		}
		if err != nil {
			// Aborted: everyone must be on the original epoch.
			for id, e := range epochs {
				if e != epoch0 {
					t.Fatalf("fail@%s abort: %s on %q, expected original %q", victim, id, e, epoch0)
				}
			}
			continue
		}
		// Committed: at most two epochs exist — the new one and the
		// victim's retired one — never a third (no partial third-party
		// commit). The victim recovers cleanly.
		if len(distinct) > 2 {
			t.Fatalf("fail@%s commit: %d distinct epochs, half-applied: %v", victim, len(distinct), epochs)
		}
		if epochs[victim] != epoch0 {
			t.Fatalf("fail@%s: victim advanced without a successful delivery", victim)
		}
		// The victim's bundle is restored and it recovers to the new epoch.
		vp, _ := c.Member(victim)
		if err := vp.Publish(clusterOTKs); err != nil {
			t.Fatal(err)
		}
		if err := c.Recover(victim); err != nil {
			t.Fatalf("fail@%s recover: %v", victim, err)
		}
		coord, _ := c.Member("a")
		if vp.GroupKeyID() != coord.GroupKeyID() {
			t.Fatalf("fail@%s: victim did not recover to the committed epoch", victim)
		}
	}
}

// TestClusterJoinBackwardSecrecy checks that a member that joins cannot decrypt
// group traffic sealed before it joined,
// because the join rotates to a fresh epoch the joiner receives instead of
// the pre-join key.
func TestClusterJoinBackwardSecrecy(t *testing.T) {
	c := newTestCluster(t)
	if _, err := c.Join("founder"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Join("early"); err != nil {
		t.Fatal(err)
	}
	early, _ := c.Member("early")
	preJoin, err := early.GroupSeal([]byte("pre-join-secret"))
	if err != nil {
		t.Fatal(err)
	}
	// A newcomer joins after the message was sealed.
	late, err := c.Join("late")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := late.GroupOpen(preJoin); err == nil {
		t.Fatal("late joiner decrypted pre-join group traffic")
	}
	// It can, of course, take part in current-epoch traffic.
	meshOK(t, c)
}

// TestClusterLeaveTransactional drives a Leave whose rotation cannot reach
// a quorum of the remaining members, and asserts it does NOT half-revoke:
// the member stays in the cluster on the current key (so it can be retried)
// rather than being removed while still holding a live key.
func TestClusterLeaveTransactional(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b", "c"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	before := epochOf(t, c, "a")

	// Removing "b"'s bundle makes the rotation to the remaining {a,b} fail to
	// reach it, so only the coordinator stages — below quorum(2).
	c.Directory().Remove("b")
	if err := c.Leave("c"); err == nil {
		t.Fatal("below-quorum Leave should fail")
	}
	// No half-revocation: c is still a member, and nothing rotated.
	if _, ok := c.Member("c"); !ok {
		t.Fatal("c removed despite the aborted rotation")
	}
	if epochOf(t, c, "a") != before {
		t.Fatal("aborted Leave rotated the coordinator's key")
	}
	// The (still-present) member can still read current traffic — the state
	// is consistent, not a member-removed-but-key-live split.
	cm, _ := c.Member("c")
	am, _ := c.Member("a")
	gm, err := am.GroupSeal([]byte("still-a-member"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cm.GroupOpen(gm); err != nil {
		t.Fatalf("consistent state broken: %v", err)
	}

	// Restore reachability and retry: now Leave succeeds and c is revoked.
	bm, _ := c.Member("b")
	if err := bm.Publish(clusterOTKs); err != nil {
		t.Fatal(err)
	}
	if err := c.Leave("c"); err != nil {
		t.Fatalf("retry Leave failed: %v", err)
	}
	if _, ok := c.Member("c"); ok {
		t.Fatal("c not removed after successful Leave")
	}
	gm2, err := am.GroupSeal([]byte("post-leave"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cm.GroupOpen(gm2); err == nil {
		t.Fatal("revoked member opened post-leave traffic")
	}
}

// TestPendingEpochBinding pins that commit/abort act only on the epoch they
// name: a stale decision for a superseded proposal is ignored, so a delayed
// COMMIT(E1) cannot activate a newer pending E2, and a delayed ABORT(E1)
// cannot drop it.
func TestPendingEpochBinding(t *testing.T) {
	p := &Party{partyKeyHolder: &partyKeyHolder{new(partyKeys)}}
	k1 := make([]byte, GroupKeyLen)
	k2 := make([]byte, GroupKeyLen)
	for i := range k1 {
		k1[i], k2[i] = 1, 2
	}
	p.stagePendingKey("E1", k1)
	p.stagePendingKey("E2", k2) // supersedes the E1 proposal

	if p.commitPending("E1") {
		t.Fatal("stale COMMIT(E1) activated a superseded proposal")
	}
	if p.GroupKeyID() == "E1" {
		t.Fatal("group key advanced to the stale epoch")
	}
	if p.abortPending("E1") {
		t.Fatal("stale ABORT(E1) discarded the live E2 proposal")
	}
	// The correct decision for the live epoch works.
	if !p.commitPending("E2") {
		t.Fatal("COMMIT(E2) for the live proposal did not activate")
	}
	if p.GroupKeyID() != "E2" {
		t.Fatal("group key not advanced to the committed epoch")
	}
}

func TestClusterLateJoinerAfterTraffic(t *testing.T) {
	c := newTestCluster(t)
	if _, err := c.Join("first"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Join("second"); err != nil {
		t.Fatal(err)
	}
	// Traffic flows before the late joiner arrives.
	meshOK(t, c)
	if _, err := c.Join("latecomer"); err != nil {
		t.Fatal(err)
	}
	meshOK(t, c) // latecomer is fully meshed and on the current epoch
}
