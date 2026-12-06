// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// plantPendingHandshake has from initiate a handshake toward to and deliver
// it with a first record that to cannot open, so that to retains the
// PendingSession. It returns the initiator's Session and the encoded
// InitialMessage for a later retransmission.
func plantPendingHandshake(t *testing.T, from, to *Party) (*ake.Session, []byte) {
	t.Helper()
	session, msg, err := from.initiateSession(to.ID, SessionInfo)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Zero)
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	nonce, unopenable, err := session.Seal([]byte("planted"), []byte("not the associated data of an envelope"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := to.Receive(&Envelope{SenderID: from.ID, RecipientID: to.ID, InitialMessage: wire, Nonce: nonce, Ciphertext: unopenable}); err == nil {
		t.Fatal("a first record sealed under other associated data opened")
	}
	if retained := pendingCount(to); retained != 1 {
		t.Fatalf("%s retains %d pending handshakes, want 1", to.ID, retained)
	}
	return session, wire
}

func pendingCount(p *Party) int {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	return len(p.pending)
}

// retransmit seals plaintext under session and delivers it to to with the
// retained handshake's InitialMessage.
func retransmit(t *testing.T, session *ake.Session, wire []byte, from string, to *Party, plaintext string) ([]byte, error) {
	t.Helper()
	aad, err := handshakeAAD(from, to.ID)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := session.Seal([]byte(plaintext), aad)
	if err != nil {
		t.Fatal(err)
	}
	return to.Receive(&Envelope{SenderID: from, RecipientID: to.ID, InitialMessage: wire, Nonce: nonce, Ciphertext: ciphertext})
}

// A member that is about to be removed has every remaining member retain
// handshakes of its own while it is trusted: each carries a valid
// InitialMessage and a first record the receiver cannot open. Once Leave has
// committed, the removed member sends one of those InitialMessages again
// with a record of its choosing. The receiver refuses it, because Leave
// evicted and zeroed every handshake it retained for the removed member.
func TestLeaveEvictsTheRemovedMembersPendingHandshakes(t *testing.T) {
	c := newTestCluster(t)
	t.Cleanup(c.destroy)
	for _, id := range []string{"a", "b", "m"} {
		p, err := c.Join(id)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
	}
	a, _ := c.Member("a")
	m, _ := c.Member("m")
	session, wire := plantPendingHandshake(t, m, a)
	a.pendingMu.Lock()
	var planted *ake.PendingSession
	for _, pending := range a.pending {
		planted = pending.session
	}
	a.pendingMu.Unlock()

	if err := c.Leave("m"); err != nil {
		t.Fatal(err)
	}
	plaintext, err := retransmit(t, session, wire, "m", a, "chosen after removal")
	if err == nil {
		t.Fatalf("a released %q from a removed member", plaintext)
	}
	if !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("the removed member's retransmission = %v, want ErrIdentityUnknown", err)
	}
	if retained := pendingCount(a); retained != 0 {
		t.Fatalf("after Leave a retains %d of the removed member's pending handshakes", retained)
	}
	if _, _, err := planted.Open(nil, nil, nil); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the evicted PendingSession opens with %v, want ake.ErrSessionClosed: it was not zeroed", err)
	}
}

// A retained handshake opens only while its initiator's name maps to the
// identity that handshake carries. Where the pin changed or went away
// without an eviction, the retry refuses the record, and the entry is
// removed and zeroed.
func TestPendingHandshakeRetryRechecksTheTrustedIdentity(t *testing.T) {
	for name, change := range map[string]struct {
		withdraw func(receiver *Party, otherKey ake.PublicIdentity)
		want     error
	}{
		"pin removed": {
			withdraw: func(receiver *Party, _ ake.PublicIdentity) { delete(receiver.peers, "alice") },
			want:     ErrIdentityUnknown,
		},
		"name bound to another identity": {
			withdraw: func(receiver *Party, otherKey ake.PublicIdentity) { receiver.peers["alice"] = otherKey },
			want:     ErrIdentityPinMismatch,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := NewDirectory()
			alice := newTestParty(t, "alice", dir)
			bob := newTestParty(t, "bob", dir)
			other := newTestParty(t, "other", dir)
			trustPair(t, alice, bob)
			if err := bob.Publish(2); err != nil {
				t.Fatal(err)
			}
			session, wire := plantPendingHandshake(t, alice, bob)
			change.withdraw(bob, other.PublicIdentity())
			plaintext, err := retransmit(t, session, wire, "alice", bob, "after the pin changed")
			if err == nil {
				t.Fatalf("a retained handshake released %q after its pin changed", plaintext)
			}
			if !errors.Is(err, change.want) {
				t.Fatalf("retry after the pin changed = %v, want %v", err, change.want)
			}
			if retained := pendingCount(bob); retained != 0 {
				t.Fatalf("the refused retry left %d pending handshakes", retained)
			}
		})
	}
}

// untrust removes the pin and evicts and zeroes the peer's retained
// handshakes, and leaves another peer's alone.
func TestUntrustEvictsOnlyThatPeersPendingHandshakes(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	carol := newTestParty(t, "carol", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	trustPair(t, carol, bob)
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	plantPendingHandshake(t, alice, bob)
	carolSession, carolWire := func() (*ake.Session, []byte) {
		session, msg, err := carol.initiateSession("bob", SessionInfo)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(session.Zero)
		wire, err := msg.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		nonce, unopenable, err := session.Seal([]byte("planted"), []byte("not the associated data of an envelope"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bob.Receive(&Envelope{SenderID: "carol", RecipientID: "bob", InitialMessage: wire, Nonce: nonce, Ciphertext: unopenable}); err == nil {
			t.Fatal("a first record sealed under other associated data opened")
		}
		return session, wire
	}()
	if retained := pendingCount(bob); retained != 2 {
		t.Fatalf("bob retains %d pending handshakes, want 2", retained)
	}
	bob.untrust("alice")
	if _, err := bob.trustedIdentity("alice"); !errors.Is(err, ErrIdentityUnknown) {
		t.Fatalf("alice's pin after untrust: %v", err)
	}
	if retained := pendingCount(bob); retained != 1 {
		t.Fatalf("after untrust bob retains %d pending handshakes, want carol's alone", retained)
	}
	plaintext, err := retransmit(t, carolSession, carolWire, "carol", bob, "still trusted")
	if err != nil || string(plaintext) != "still trusted" {
		t.Fatalf("carol's retained handshake after alice's removal = %q, %v", plaintext, err)
	}
}
