// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"testing"
	"time"
)

// After a rotation a message built from the previous bundle names the
// previous signed prekey. Accept with the newer key is an authentication
// failure that consumes nothing, and Accept with the key the message names
// still succeeds afterwards.
func TestAcceptNeedsTheSignedPreKeyTheMessageNames(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	defer rotated.Zero()
	if rotated.ID() == msg.SignedPreKeyID {
		t.Fatal("the rotated signed prekey has the id the message names")
	}

	if _, err := Accept(context.Background(), f.b, rotated, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Accept with the rotated signed prekey = %v, want ErrAuthentication", err)
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("Accept with the wrong signed prekey consumed the one-time prekey")
	}

	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("Accept with the signed prekey the message names = %v", err)
	}
	pending.Zero()
}
