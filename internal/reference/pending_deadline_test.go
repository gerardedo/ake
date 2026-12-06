// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"edo.dev/ake"
)

// A retained handshake opens only before its deadline. The timer removes
// the entry then, but a retry can take the lock before the timer's callback
// runs. The test stops the timer to stand for a callback that has not run:
// the retry finds the deadline passed itself, removes and zeroes the entry,
// and is refused as a handshake with nothing retained is, whose one-time
// prekey is spent.
func TestPendingHandshakeRetryAfterItsDeadlineIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := NewDirectory()
		alice := newTestParty(t, "alice", dir)
		bob := newTestParty(t, "bob", dir)
		trustPair(t, alice, bob)
		if err := bob.Publish(2); err != nil {
			t.Fatal(err)
		}
		session, wire := plantPendingHandshake(t, alice, bob)
		bob.pendingMu.Lock()
		var planted *ake.PendingSession
		for _, pending := range bob.pending {
			pending.timer.Stop()
			planted = pending.session
		}
		bob.pendingMu.Unlock()

		time.Sleep(pendingHandshakeTTL)
		plaintext, err := retransmit(t, session, wire, "alice", bob, "after the deadline")
		if err == nil {
			t.Fatalf("a retained handshake released %q after its deadline", plaintext)
		}
		if !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("a retry after the deadline = %v, want ake.ErrAuthentication", err)
		}
		if retained := pendingCount(bob); retained != 0 {
			t.Fatalf("after its deadline bob retains %d pending handshakes", retained)
		}
		if _, _, err := planted.Open(nil, nil, nil); !errors.Is(err, ake.ErrSessionClosed) {
			t.Fatalf("the expired PendingSession opens with %v, want ake.ErrSessionClosed: it was not zeroed", err)
		}
	})
}

// Before its deadline the same retry opens.
func TestPendingHandshakeRetryBeforeItsDeadlineOpens(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := NewDirectory()
		alice := newTestParty(t, "alice", dir)
		bob := newTestParty(t, "bob", dir)
		trustPair(t, alice, bob)
		if err := bob.Publish(2); err != nil {
			t.Fatal(err)
		}
		session, wire := plantPendingHandshake(t, alice, bob)
		time.Sleep(pendingHandshakeTTL - time.Second)
		plaintext, err := retransmit(t, session, wire, "alice", bob, "before the deadline")
		if err != nil || string(plaintext) != "before the deadline" {
			t.Fatalf("a retry before the deadline = %q, %v", plaintext, err)
		}
	})
}
