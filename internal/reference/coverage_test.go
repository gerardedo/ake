// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"testing"
)

// TestClusterLeaveToEmpty covers scaling all the way down: the last member
// leaving clears the roster and the coordinator without a rotation.
func TestClusterLeaveToEmpty(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Leave("b"); err != nil { // 2 -> 1 (rotates to the remaining member)
		t.Fatal(err)
	}
	if err := c.Leave("a"); err != nil { // 1 -> 0 (no rotation, just clears)
		t.Fatal(err)
	}
	if len(c.Members()) != 0 {
		t.Fatalf("expected empty cluster, got %v", c.Members())
	}
	if _, ok := c.Member("a"); ok {
		t.Fatal("member remained after leaving to empty")
	}
	// Leaving an already-absent member errors.
	if err := c.Leave("a"); err == nil {
		t.Fatal("leaving a non-member should error")
	}
}

// TestGroupOpenRejections covers GroupOpen's non-happy branches: an unknown
// epoch and a malformed nonce.
func TestGroupOpenRejections(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"a", "b"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	m, _ := c.Member("a")
	gm, err := m.GroupSeal([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	// Unknown epoch → mismatch error (neither current nor initial key).
	foreign := *gm
	foreign.KeyID = "gk-does-not-exist"
	if _, err := m.GroupOpen(&foreign); err == nil {
		t.Fatal("unknown epoch opened")
	}
	// Malformed nonce → rejected, not a panic.
	badNonce := *gm
	badNonce.Nonce = gm.Nonce[:len(gm.Nonce)-1]
	if _, err := m.GroupOpen(&badNonce); err == nil {
		t.Fatal("short nonce opened")
	}
	// A member holding no group key at all cannot open.
	empty := &Party{}
	if _, err := empty.GroupOpen(gm); err == nil {
		t.Fatal("keyless party opened a group message")
	}
}

// TestReplenishIfLow covers both branches of the low-watermark policy: above
// the watermark it is a no-op, below it publishes a fresh batch.
func TestReplenishIfLow(t *testing.T) {
	dir := NewDirectory()
	b, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(5); err != nil {
		t.Fatal(err)
	}
	// Above the watermark: no replenishment.
	did, err := b.ReplenishIfLow(3, 10)
	if err != nil {
		t.Fatal(err)
	}
	if did {
		t.Fatal("replenished while above the watermark")
	}
	// Drain below the watermark via handshakes, then it should replenish.
	a, err := NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	trustPair(t, a, b)
	for i := 0; i < 4; i++ {
		env, err := a.Send("bob", []byte("drain"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := b.Receive(env); err != nil {
			t.Fatal(err)
		}
	}
	did, err = b.ReplenishIfLow(3, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !did {
		t.Fatal("did not replenish below the watermark")
	}
	if n, _ := dir.OneTimeKeyCount("bob"); n < 3 {
		t.Fatalf("inventory %d after replenish", n)
	}
}
