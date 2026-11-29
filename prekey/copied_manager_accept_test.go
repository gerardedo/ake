// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// valueCopy returns a copy of *p, made as a caller's code makes one by
// dereferencing. It is generic so that go vet's copylocks check, which
// reports such a copy in a caller's code, has no lock type to report here.
func valueCopy[T any](p *T) *T { c := *p; return &c }

// Close on a copy of a Manager returns ErrInvalidState and scrubs nothing:
// a handshake that names the epoch the original serves is accepted through
// the original's WithSignedPreKey afterwards, and the original closes.
func TestCloseOnACopiedManagerLeavesTheOriginalAccepting(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	m, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(ake.SignParams{Context: "copied-manager-v1", PartyID: "bob", Timestamp: now.Add(-time.Minute)}, 2)
	if err != nil {
		t.Fatal(err)
	}
	public := r.Public()
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(ctx); err != nil {
		t.Fatal(err)
	}

	if err := valueCopy(m).Close(); !errors.Is(err, prekey.ErrInvalidState) {
		t.Errorf("Close on a copy of a Manager = %v, want ErrInvalidState", err)
	}

	peer, err := public.Bundle.Verify(ake.VerifyOptions{
		Context: "copied-manager-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now, MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	otk, err := public.OneTimePreKeys[0].Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	session, message, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "copied-manager-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	err = m.WithSignedPreKey(message.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
		store := &backendStore{backend: backend, identity: bob, epoch: message.SignedPreKeyID}
		pending, err := ake.Accept(ctx, bob, spk, store, message, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "copied-manager-v1",
		})
		if err != nil {
			return err
		}
		pending.Zero()
		return nil
	})
	if err != nil {
		t.Errorf("Accept through the original after Close on its copy: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Errorf("Close on the original after Close on its copy: %v", err)
	}
}
