// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"container/list"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"edo.dev/ake"
)

func trustPair(t testing.TB, a, b *Party) {
	t.Helper()
	if err := a.Trust(b.ID, b.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := b.Trust(a.ID, a.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
}

func TestReceiveRetainsPendingSessionForFirstRecordRetransmission(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("retry me"))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := *env
	corrupt.Ciphertext = append([]byte(nil), env.Ciphertext...)
	corrupt.Ciphertext[len(corrupt.Ciphertext)-1] ^= 1
	if _, err := bob.Receive(&corrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("corrupt first record = %v, want ErrAuthentication", err)
	}
	if len(bob.pending) != 1 {
		t.Fatalf("pending confirmations = %d, want 1", len(bob.pending))
	}
	msg, err := ake.UnmarshalInitialMessage(env.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	if !bob.backend.isTombstoned(msg.OneTimePreKeyID) {
		t.Fatal("failed first record did not leave the OTK tombstoned")
	}
	// The retained state is keyed by authenticated content, not by the
	// randomized signature witness. Once Accept authenticated that content,
	// retransmission does not need to reproduce the original witness bytes.
	retry := *env
	retry.InitialMessage = append([]byte(nil), env.InitialMessage...)
	retry.InitialMessage[len(retry.InitialMessage)-1] ^= 1
	if pendingKeyOfWire(t, retry.InitialMessage) != pendingKeyOfWire(t, env.InitialMessage) {
		t.Fatal("signature witness changed the pending-handshake key")
	}
	plaintext, err := bob.Receive(&retry)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "retry me" {
		t.Fatalf("retransmitted plaintext = %q", plaintext)
	}
	if len(bob.pending) != 0 {
		t.Fatalf("successful retransmission retained %d pending confirmations", len(bob.pending))
	}
}

// pendingKeyOfWire returns the pending-handshake cache key of an encoded
// InitialMessage, as Party.Receive computes it.
func pendingKeyOfWire(t testing.TB, wire []byte) string {
	t.Helper()
	msg, err := ake.UnmarshalInitialMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pendingHandshakeKey(msg)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The pending-handshake key is the library's digest of the message's
// canonical signed-content prefix, and two handshakes from one sender to one
// recipient have different keys.
func TestPendingHandshakeKeyIsTheInitialMessageDigest(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	first, err := alice.Send("bob", []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := alice.Send("bob", []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	message, err := ake.UnmarshalInitialMessage(first.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := message.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if got := pendingKeyOfWire(t, first.InitialMessage); got != string(digest[:]) {
		t.Fatal("the pending-handshake key is not the message's signed-content digest")
	}
	if pendingKeyOfWire(t, first.InitialMessage) == pendingKeyOfWire(t, second.InitialMessage) {
		t.Fatal("two handshakes share a pending-handshake key")
	}
}

func TestOpenedHandshakeReplayCacheIsBoundedFIFO(t *testing.T) {
	p := &Party{seen: make(map[string]*list.Element)}
	for i := 0; i <= openedHandshakeLimit; i++ {
		p.rememberHandshake(fmt.Sprintf("fingerprint-%d", i))
	}
	if len(p.seen) != openedHandshakeLimit || p.seenOrder.Len() != openedHandshakeLimit {
		t.Fatalf("replay cache = %d/%d, want %d", len(p.seen), p.seenOrder.Len(), openedHandshakeLimit)
	}
	if p.hasSeenHandshake("fingerprint-0") {
		t.Fatal("replay cache retained its oldest fingerprint past the bound")
	}
	if !p.hasSeenHandshake("fingerprint-1") || !p.hasSeenHandshake(fmt.Sprintf("fingerprint-%d", openedHandshakeLimit)) {
		t.Fatal("replay cache evicted a fingerprint other than its oldest")
	}
}

func TestOpenedHandshakeReplayFallsBackToTombstoneAfterEviction(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("opened once"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(env); err != nil {
		t.Fatal(err)
	}
	fingerprint := handshakeFingerprint(env)
	if !bob.hasSeenHandshake(fingerprint) {
		t.Fatal("successful receive did not enter the replay cache")
	}
	for i := 0; i < openedHandshakeLimit; i++ {
		bob.rememberHandshake(fmt.Sprintf("filler-%d", i))
	}
	if bob.hasSeenHandshake(fingerprint) {
		t.Fatal("oldest successful receive was not evicted")
	}
	if _, err := bob.Receive(env); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("replay after fingerprint eviction = %v, want ErrAuthentication", err)
	}
}

func TestCloseScrubsRetainedPendingSession(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("retry me"))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := *env
	corrupt.Ciphertext = append([]byte(nil), env.Ciphertext...)
	corrupt.Ciphertext[len(corrupt.Ciphertext)-1] ^= 1
	if _, err := bob.Receive(&corrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("corrupt first record = %v, want ErrAuthentication", err)
	}
	held := bob.pending[pendingKeyOfWire(t, env.InitialMessage)].session
	if held == nil {
		t.Fatal("failed first record was not retained")
	}
	if err := bob.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := held.Open(env.Nonce, env.Ciphertext, nil); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("retained pending session after Close = %v, want ErrSessionClosed", err)
	}
}

func TestPendingHandshakeExpiryScrubsSession(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("expire me"))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := *env
	corrupt.Ciphertext = append([]byte(nil), env.Ciphertext...)
	corrupt.Ciphertext[len(corrupt.Ciphertext)-1] ^= 1
	if _, err := bob.Receive(&corrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("corrupt first record = %v, want ErrAuthentication", err)
	}
	key := pendingKeyOfWire(t, env.InitialMessage)
	held := bob.pending[key]
	bob.expirePendingHandshake(key, held)
	if len(bob.pending) != 0 {
		t.Fatal("expired pending confirmation was retained")
	}
	if _, _, err := held.session.Open(env.Nonce, env.Ciphertext, nil); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("expired pending session = %v, want ErrSessionClosed", err)
	}
}

func TestPendingHandshakeTimerEnforcesLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &Party{pending: make(map[string]*pendingHandshake)}
		p.retainPendingHandshake("pending", ake.PublicIdentity{}, &ake.PendingSession{})
		time.Sleep(pendingHandshakeTTL - time.Nanosecond)
		synctest.Wait()
		p.pendingMu.Lock()
		before := len(p.pending)
		p.pendingMu.Unlock()
		if before != 1 {
			t.Fatalf("pending confirmations before deadline = %d, want 1", before)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		p.pendingMu.Lock()
		after := len(p.pending)
		p.pendingMu.Unlock()
		if after != 0 {
			t.Fatalf("pending confirmations after deadline = %d, want 0", after)
		}
	})
}

func TestFullPendingHandshakeCacheDoesNotBlockValidFirstRecord(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	for i := range pendingHandshakeLimit {
		bob.retainPendingHandshake(fmt.Sprintf("pending-%d", i), ake.PublicIdentity{byte(i)}, &ake.PendingSession{})
	}
	env, err := alice.Send("bob", []byte("capacity"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ake.UnmarshalInitialMessage(env.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := bob.Receive(env)
	if err != nil {
		t.Fatalf("valid first record with full pending cache: %v", err)
	}
	if string(plaintext) != "capacity" {
		t.Fatalf("plaintext = %q, want capacity", plaintext)
	}
	if !bob.backend.isTombstoned(msg.OneTimePreKeyID) {
		t.Fatal("valid first record did not consume the incoming OTK")
	}
	if len(bob.pending) != pendingHandshakeLimit {
		t.Fatalf("successful open changed pending cache size to %d", len(bob.pending))
	}
}

func TestPendingHandshakeRetentionEvictsOldestSamePeer(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	bob.retainPendingHandshake("other-oldest", ake.PublicIdentity{0xff}, &ake.PendingSession{})
	for i := range pendingHandshakePerPeerLimit {
		bob.retainPendingHandshake(fmt.Sprintf("alice-%d", i), alice.PublicIdentity(), &ake.PendingSession{})
	}
	aliceEnv, err := alice.Send("bob", []byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	aliceEnv.Ciphertext[0] ^= 1
	aliceMsg, err := ake.UnmarshalInitialMessage(aliceEnv.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(aliceEnv); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("corrupted first record = %v, want ErrAuthentication", err)
	}
	if !bob.backend.isTombstoned(aliceMsg.OneTimePreKeyID) {
		t.Fatal("corrupted first record did not consume the incoming OTK")
	}
	if len(bob.pending) != pendingHandshakePerPeerLimit+1 {
		t.Fatalf("per-peer eviction left %d entries", len(bob.pending))
	}
	if bob.pending["other-oldest"] == nil {
		t.Fatal("same-peer pressure evicted an unrelated older handshake")
	}
	if bob.pending["alice-0"] != nil {
		t.Fatal("oldest same-peer pending handshake was not evicted")
	}
	if bob.pending[pendingKeyOfWire(t, aliceEnv.InitialMessage)] == nil {
		t.Fatal("new failed confirmation was not retained")
	}
}

func TestPendingHandshakeRetentionEvictsAndScrubsOldestGlobal(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	carol := newTestParty(t, "carol", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	trustPair(t, carol, bob)
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	aliceEnv, err := alice.Send("bob", []byte("alice"))
	if err != nil {
		t.Fatal(err)
	}
	aliceCorrupt := *aliceEnv
	aliceCorrupt.Ciphertext = bytes.Clone(aliceEnv.Ciphertext)
	aliceCorrupt.Ciphertext[0] ^= 1
	if _, err := bob.Receive(&aliceCorrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("alice corrupted first record = %v, want ErrAuthentication", err)
	}
	aliceKey := pendingKeyOfWire(t, aliceEnv.InitialMessage)
	held := bob.pending[aliceKey]
	if held == nil {
		t.Fatal("alice pending handshake was not retained")
	}
	for i := 1; i < pendingHandshakeLimit; i++ {
		bob.retainPendingHandshake(fmt.Sprintf("pending-%d", i), ake.PublicIdentity{byte(i + 1)}, &ake.PendingSession{})
	}

	carolEnv, err := carol.Send("bob", []byte("carol"))
	if err != nil {
		t.Fatal(err)
	}
	carolCorrupt := *carolEnv
	carolCorrupt.Ciphertext = bytes.Clone(carolEnv.Ciphertext)
	carolCorrupt.Ciphertext[0] ^= 1
	if _, err := bob.Receive(&carolCorrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("carol corrupted first record = %v, want ErrAuthentication", err)
	}
	if len(bob.pending) != pendingHandshakeLimit {
		t.Fatalf("global eviction left %d entries", len(bob.pending))
	}
	if bob.pending[aliceKey] != nil {
		t.Fatal("oldest global pending handshake was not evicted")
	}
	if bob.pending[pendingKeyOfWire(t, carolEnv.InitialMessage)] == nil {
		t.Fatal("new global pending handshake was not retained")
	}
	aad, err := handshakeAAD("alice", "bob")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := held.session.Open(aliceEnv.Nonce, aliceEnv.Ciphertext, aad); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("evicted pending session = %v, want ErrSessionClosed", err)
	}
}

// Identities that fill the cache between them must lose their own entries
// before a peer holding a single, older one does.
func TestPendingHandshakeRetentionEvictsFromHeaviestPeer(t *testing.T) {
	bob := newTestParty(t, "bob", NewDirectory())
	honest := ake.PublicIdentity{0xaa}
	bob.retainPendingHandshake("honest", honest, &ake.PendingSession{})
	colluder := func(i int) ake.PublicIdentity { return ake.PublicIdentity{0x01, byte(i)} }
	for i := 0; len(bob.pending) < pendingHandshakeLimit; i++ {
		peer := colluder(i / pendingHandshakePerPeerLimit)
		bob.retainPendingHandshake(fmt.Sprintf("colluder-%d", i), peer, &ake.PendingSession{})
	}
	for i := range 2 * pendingHandshakeLimit {
		bob.retainPendingHandshake(fmt.Sprintf("newcomer-%d", i), ake.PublicIdentity{0x02, byte(i), byte(i >> 8)}, &ake.PendingSession{})
		if len(bob.pending) != pendingHandshakeLimit {
			t.Fatalf("cache holds %d entries after newcomer %d", len(bob.pending), i)
		}
		if bob.pending["honest"] != nil {
			continue
		}
		// The honest entry may go only once nobody holds more than one.
		for key, pending := range bob.pending {
			count := 0
			for _, other := range bob.pending {
				if other.initiator == pending.initiator {
					count++
				}
			}
			if count > 1 {
				t.Fatalf("honest entry evicted at newcomer %d while %q's peer still held %d", i, key, count)
			}
		}
		return
	}
	t.Fatal("honest entry was never the oldest among single-entry peers")
}

func TestLifecycle(t *testing.T) {
	dir := NewDirectory()
	alice, err := NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.Publish(4); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(6); err != nil {
		t.Fatal(err)
	}
	trustPair(t, alice, bob)

	env, err := alice.Send("bob", []byte("hello bob"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ake.UnmarshalInitialMessage(env.InitialMessage)
	if err != nil || msg.OneTimePreKeyID == (ake.OneTimePreKeyID{}) {
		t.Fatalf("strict 4DH message: id=%q err=%v", msg.OneTimePreKeyID, err)
	}
	if pt, err := bob.Receive(env); err != nil || !bytes.Equal(pt, []byte("hello bob")) {
		t.Fatalf("receive: plaintext=%q err=%v", pt, err)
	}
	if _, err := bob.Receive(env); err == nil {
		t.Fatal("replayed envelope accepted")
	}

	reply, err := bob.Send("alice", []byte("hello alice"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := alice.Receive(reply); err != nil || !bytes.Equal(pt, []byte("hello alice")) {
		t.Fatalf("reply: plaintext=%q err=%v", pt, err)
	}

	inFlight, err := alice.Send("bob", []byte("pre-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if pt, err := bob.Receive(inFlight); err != nil || !bytes.Equal(pt, []byte("pre-rotation")) {
		t.Fatalf("rotation grace: plaintext=%q err=%v", pt, err)
	}
	post, err := alice.Send("bob", []byte("post-rotation"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(post); err != nil {
		t.Fatal(err)
	}
	if err := bob.DropPreviousSignedPreKey(); err != nil {
		t.Fatal(err)
	}

	stale, err := alice.Send("bob", []byte("stale"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if err := bob.DropPreviousSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(stale); err == nil {
		t.Fatal("old-epoch envelope opened after grace window closed")
	}

	eve, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := eve.Publish(1); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("for bob")); !errors.Is(err, ErrIdentityPinMismatch) {
		t.Fatalf("identity substitution: want ErrIdentityPinMismatch, got %v", err)
	}
}

func TestRestartRestoresManagedEpochsAndTombstones(t *testing.T) {
	dir := NewDirectory()
	alice, err := NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	trustPair(t, alice, bob)
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	inFlight, err := alice.Send("bob", []byte("before restart"))
	if err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	current, previous := bob.prekeys.CurrentID(), bob.prekeys.PreviousID()
	if current == (ake.SignedPreKeyID{}) || previous == (ake.SignedPreKeyID{}) {
		t.Fatal("rotation did not create current and grace epochs")
	}
	if err := bob.Restart(); err != nil {
		t.Fatal(err)
	}
	if bob.prekeys.CurrentID() != current || bob.prekeys.PreviousID() != previous {
		t.Fatalf("restart epochs = (%q, %q), want (%q, %q)", bob.prekeys.CurrentID(), bob.prekeys.PreviousID(), current, previous)
	}
	if plaintext, err := bob.Receive(inFlight); err != nil || string(plaintext) != "before restart" {
		t.Fatalf("receive through restored grace epoch: plaintext=%q err=%v", plaintext, err)
	}
	if err := bob.Restart(); err != nil {
		t.Fatal(err)
	}
	if len(bob.seen) != 0 {
		t.Fatal("restart retained volatile handshake fingerprints")
	}
	msg, err := ake.UnmarshalInitialMessage(inFlight.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	if !bob.backend.isTombstoned(msg.OneTimePreKeyID) {
		t.Fatal("restart lost the consumed OTK tombstone")
	}
	if _, err := bob.Receive(inFlight); err == nil {
		t.Fatal("restart restored an OTK whose tombstone had committed")
	}
	if err := bob.Publish(1); err != nil {
		t.Fatalf("replenish after restart: %v", err)
	}
	afterRestart, err := alice.Send("bob", []byte("after restart"))
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := bob.Receive(afterRestart); err != nil || string(plaintext) != "after restart" {
		t.Fatalf("receive after restart replenishment: plaintext=%q err=%v", plaintext, err)
	}
}

func TestStrictModeRefusesEmptyOTKInventory(t *testing.T) {
	dir := NewDirectory()
	alice, _ := NewParty("alice", dir)
	bob, _ := NewParty("bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dir.FetchForHandshake("bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("must not downgrade")); err == nil || !strings.Contains(err.Error(), "no one-time prekey") {
		t.Fatalf("empty inventory did not fail closed: %v", err)
	}
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("strict 4dh"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(env); err != nil {
		t.Fatal(err)
	}
}

func TestConfiguredIdentityNotPoisonedByForgedInitiatorID(t *testing.T) {
	dir := NewDirectory()
	bob, _ := NewParty("bob", dir)
	if err := bob.Publish(3); err != nil {
		t.Fatal(err)
	}
	mallory, _ := NewParty("mallory", dir)
	carol, _ := NewParty("carol", dir)
	if err := mallory.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	trustPair(t, carol, bob)
	env, err := mallory.Send("bob", []byte("poison"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := ake.UnmarshalInitialMessage(env.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}
	msg.InitiatorID = "carol"
	env.SenderID = "carol"
	env.InitialMessage, err = msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(env); !errors.Is(err, ErrIdentityPinMismatch) {
		t.Fatalf("forged initiator id: want identity mismatch, got %v", err)
	}
	real, err := carol.Send("bob", []byte("real carol"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := bob.Receive(real); err != nil || !bytes.Equal(pt, []byte("real carol")) {
		t.Fatalf("real identity locked out: plaintext=%q err=%v", pt, err)
	}
}

func TestMonotonicTombstoneSurvivesPrivateRecordRollback(t *testing.T) {
	dir := NewDirectory()
	alice, _ := NewParty("alice", dir)
	bob, _ := NewParty("bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	var id ake.OneTimePreKeyID
	for keyID := range bob.otks {
		id = keyID
	}
	if id == (ake.OneTimePreKeyID{}) {
		t.Fatal("missing private OTK")
	}
	bob.consumed[id] = struct{}{} // durable state is newer than private-key snapshot
	env, err := alice.Send("bob", []byte("rolled back"))
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := ake.UnmarshalInitialMessage(env.InitialMessage)
	if msg.OneTimePreKeyID != id {
		t.Fatalf("selected OTK=%q, want %q", msg.OneTimePreKeyID, id)
	}
	if _, err := bob.Receive(env); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("rolled-back private key not stopped opaquely by tombstone: %v", err)
	}
	if _, ok := bob.otks[id]; !ok {
		t.Fatal("test did not retain the rolled-back private record")
	}
}

func TestReceiveRejectsSenderMismatch(t *testing.T) {
	dir := NewDirectory()
	alice, _ := NewParty("alice", dir)
	bob, _ := NewParty("bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	env.SenderID = "mallory"
	if _, err := bob.Receive(env); err == nil {
		t.Fatal("sender mismatch accepted")
	}
}

func TestSendUnknownParty(t *testing.T) {
	alice, _ := NewParty("alice", NewDirectory())
	if _, err := alice.Send("nobody", []byte("x")); !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("send to untrusted party = %v, want ErrIdentityUnknown", err)
	}
}

func TestExplicitTrustRequiredOnBothSides(t *testing.T) {
	dir := NewDirectory()
	alice, _ := NewParty("alice", dir)
	bob, _ := NewParty("bob", dir)
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send("bob", []byte("x")); !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("send without trust = %v, want ErrIdentityUnknown", err)
	}
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	env, err := alice.Send("bob", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(env); !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("receive without trust = %v, want ErrIdentityUnknown", err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if plaintext, err := bob.Receive(env); err != nil || string(plaintext) != "x" {
		t.Fatalf("receive after trust: plaintext=%q err=%v", plaintext, err)
	}
}

func TestTrustRefusesIdentityReplacement(t *testing.T) {
	dir := NewDirectory()
	alice, _ := NewParty("alice", dir)
	bob, _ := NewParty("bob", dir)
	mallory, _ := NewParty("mallory", dir)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := alice.Trust("bob", mallory.PublicIdentity()); !errors.Is(err, ErrIdentityPinMismatch) {
		t.Fatalf("replace trusted identity = %v, want ErrIdentityPinMismatch", err)
	}
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatalf("repeat identical trust binding: %v", err)
	}
}
