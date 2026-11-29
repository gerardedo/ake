// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"edo.dev/ake"
)

func TestExampleStoreDigestMismatchIsBackendPrivate(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	spk, err := identity.NewSignedPreKey(ake.SignParams{
		Context: "example-store-test-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	keys, err := identity.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	key := keys[0]
	defer key.Zero()
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{key.ID(): key},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	public := key.Public()
	wrong := public.Digest()
	wrong[0] ^= 1
	pair, err := store.TakeAndTombstone(context.Background(), key.ID(), wrong)
	if pair != nil || err == nil {
		t.Fatalf("digest mismatch = %v, %v; want nil pair and error", pair, err)
	}
	if errors.Is(err, ake.ErrKeyMismatch) || errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
		t.Fatalf("digest mismatch exposed an ake sentinel: %v", err)
	}
}

func examplePendingPair(appInfo string) (initiator *ake.Session, pending *ake.PendingSession, cleanup func(), err error) {
	alice, err := ake.NewIdentity()
	if err != nil {
		return nil, nil, nil, err
	}
	bob, err := ake.NewIdentity()
	if err != nil {
		alice.Zero()
		return nil, nil, nil, err
	}
	var spk *ake.SignedPreKeyPair
	var otk *ake.OneTimePreKeyPair
	cleanup = func() {
		if pending != nil {
			pending.Zero()
		}
		if initiator != nil {
			initiator.Zero()
		}
		if otk != nil {
			otk.Zero()
		}
		if spk != nil {
			spk.Zero()
		}
		alice.Zero()
		bob.Zero()
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()

	now := time.Unix(1_800_000_000, 0).UTC()
	params := ake.SignParams{Context: "method-example-v1", PartyID: "bob", Timestamp: now}
	spk, err = bob.NewSignedPreKey(params)
	if err != nil {
		return nil, nil, cleanup, err
	}
	otks, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		return nil, nil, cleanup, err
	}
	otk = otks[0]
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		return nil, nil, cleanup, err
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID,
		ExpectedIdentity: bob.Public(), Now: now.Add(time.Second),
		MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	record := otk.Public()
	verifiedOTK, err := record.Verify(verified)
	if err != nil {
		return nil, nil, cleanup, err
	}
	initiator, initial, err := ake.Initiate(alice, verified, verifiedOTK, ake.InitiateOptions{
		InitiatorID: "alice", AppInfo: appInfo,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otk.ID(): otk},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	pending, err = ake.Accept(context.Background(), bob, spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		return nil, nil, cleanup, err
	}
	return initiator, pending, cleanup, nil
}

func exampleConfirmedPair(appInfo string) (initiator, responder *ake.Session, cleanup func(), err error) {
	initiator, pending, pendingCleanup, err := examplePendingPair(appInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	cleanup = func() {
		if responder != nil {
			responder.Zero()
		}
		pendingCleanup()
	}
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	nonce, ciphertext, err := initiator.Seal([]byte("confirm"), nil)
	if err != nil {
		return nil, nil, cleanup, err
	}
	responder, _, err = pending.Open(nonce, ciphertext, nil)
	if err != nil {
		return nil, nil, cleanup, err
	}
	return initiator, responder, cleanup, nil
}

// ExampleSession_Export shows a reusable, transcript-bound application key.
// Both authenticated endpoints derive the same value under the same label.
func ExampleSession_Export() {
	// exampleConfirmedPair runs the handshake shown in the package example.
	alice, bob, cleanup, err := exampleConfirmedPair("method-example/export")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	aliceKey, err := alice.Export("example-file-key-v1")
	if err != nil {
		panic(err)
	}
	defer clear(aliceKey[:])
	bobKey, err := bob.Export("example-file-key-v1")
	if err != nil {
		panic(err)
	}
	defer clear(bobKey[:])
	fmt.Println(aliceKey == bobKey)

	// Output: true
}

// ExamplePendingSession_ExportUnconfirmed shows the consume-once handoff for
// an external protocol that performs its own possession confirmation.
func ExamplePendingSession_ExportUnconfirmed() {
	// examplePendingPair runs the handshake shown in the package example up to
	// Accept, leaving the responder unconfirmed.
	alice, bobPending, cleanup, err := examplePendingPair("method-example/external")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	aliceKey, err := alice.ConsumeExport("example-external-root-v1")
	if err != nil {
		panic(err)
	}
	defer clear(aliceKey[:])
	bobKey, err := bobPending.ExportUnconfirmed("example-external-root-v1")
	if err != nil {
		panic(err)
	}
	defer clear(bobKey[:])
	fmt.Println(aliceKey == bobKey)

	// Output: true
}
