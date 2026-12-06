// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// Once an initiator has verified a peer's bundle, an older bundle of that
// peer is refused, even one young enough for VerifyOptions.MaxAge and with a
// one-time prekey of its own epoch: the directory serves the bundle and a
// one-time prekey from before the peer rotated, after the initiator has seen
// the rotated one. The floor survives Party.Restart, as it would in a
// deployment's durable state.
func TestSendRefusesAPeerBundleOlderThanOneItVerified(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("first epoch")); err != nil {
		t.Fatal(err)
	}
	// What the directory served before the rotation, kept to be served again.
	oldBundle, oldOTK, err := dir.FetchForHandshake("bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("second epoch")); err != nil {
		t.Fatal(err)
	}
	rollBack := func() {
		dir.mu.Lock()
		dir.bundles["bob"] = append([]byte(nil), oldBundle...)
		dir.otks["bob"] = [][]byte{append([]byte(nil), oldOTK...)}
		dir.mu.Unlock()
	}

	rollBack()
	if _, err := alice.Send("bob", []byte("rolled back")); !errors.Is(err, ake.ErrStaleBundle) {
		t.Fatalf("Send against a bundle older than one already verified = %v, want ake.ErrStaleBundle", err)
	}
	if err := alice.Restart(); err != nil {
		t.Fatal(err)
	}
	rollBack()
	if _, err := alice.Send("bob", []byte("rolled back after a restart")); !errors.Is(err, ake.ErrStaleBundle) {
		t.Fatalf("Send after Restart against the older bundle = %v, want ake.ErrStaleBundle", err)
	}
}

// The floor is one peer's. Once Alice has verified Bob's rotated bundle,
// Carol's bundle, which is older than it, still verifies, and Carol's floor
// leaves Bob's where it is.
func TestOnePeersFloorLeavesAnotherPeersAlone(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	carol := newTestParty(t, "carol", dir)
	trustPair(t, alice, bob)
	trustPair(t, alice, carol)
	if err := carol.Publish(4); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("rotated")); err != nil {
		t.Fatal(err)
	}
	bobFloor := alice.backend.peerFloor(peerFloorKey{party: "bob", identity: bob.PublicIdentity(), context: SignContext})
	carolBundle, _, err := dir.FetchForHandshake("carol")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ake.UnmarshalBundle(carolBundle)
	if err != nil {
		t.Fatal(err)
	}
	if !timestampBefore(parsed.Timestamp, bobFloor) {
		t.Fatalf("Carol's bundle of %v is not older than Bob's floor of %v, so the test shows nothing", parsed.Timestamp, bobFloor)
	}
	if _, err := alice.Send("carol", []byte("older than Bob's floor")); err != nil {
		t.Fatalf("Send to a peer whose bundle is older than another peer's floor = %v", err)
	}
	if after := alice.backend.peerFloor(peerFloorKey{party: "bob", identity: bob.PublicIdentity(), context: SignContext}); !after.Equal(bobFloor) {
		t.Fatalf("Bob's floor moved from %v to %v when Alice verified Carol's bundle", bobFloor, after)
	}
}
