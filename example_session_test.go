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

// examplePendingPair runs the handshake shown in the package example up to
// the responder's Accept, between two identities of its own: Alice's Session
// and Bob's PendingSession. It returns a cleanup that zeroes them, the
// prekeys and the identities, whatever the caller has consumed. On an error
// it has zeroed everything already and returns no cleanup.
func examplePendingPair(appInfo string) (*ake.Session, *ake.PendingSession, func(), error) {
	// Each handle is registered as soon as it is made, in a list of its own,
	// so a failure at any later step releases what came before it.
	var owned []func()
	cleanup := func() {
		for i := len(owned) - 1; i >= 0; i-- {
			owned[i]()
		}
	}
	fail := func(err error) (*ake.Session, *ake.PendingSession, func(), error) {
		cleanup()
		return nil, nil, nil, err
	}

	alice, err := ake.NewIdentity()
	if err != nil {
		return fail(err)
	}
	owned = append(owned, alice.Zero)
	bob, err := ake.NewIdentity()
	if err != nil {
		return fail(err)
	}
	owned = append(owned, bob.Zero)
	now := time.Unix(1_800_000_000, 0).UTC()
	params := ake.SignParams{Context: "method-example-v1", PartyID: "bob", Timestamp: now}
	spk, err := bob.NewSignedPreKey(params)
	if err != nil {
		return fail(err)
	}
	owned = append(owned, spk.Zero)
	otks, err := bob.NewOneTimePreKeys(spk, 1)
	if err != nil {
		return fail(err)
	}
	otk := otks[0]
	owned = append(owned, otk.Zero)
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		return fail(err)
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID,
		ExpectedIdentity: bob.Public(), Now: now.Add(time.Second),
		MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		return fail(err)
	}
	record := otk.Public()
	verifiedOTK, err := record.Verify(verified)
	if err != nil {
		return fail(err)
	}
	initiator, initial, err := ake.Initiate(alice, verified, verifiedOTK, ake.InitiateOptions{
		InitiatorID: "alice", AppInfo: appInfo,
	})
	if err != nil {
		return fail(err)
	}
	owned = append(owned, initiator.Zero)
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otk.ID(): otk},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	pending, err := ake.Accept(context.Background(), bob, spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		return fail(err)
	}
	owned = append(owned, pending.Zero)
	return initiator, pending, cleanup, nil
}

// exampleConfirmedPair runs the handshake of examplePendingPair through
// Bob's opening of Alice's first record: Bob has confirmed Alice, and Alice
// has not yet confirmed Bob, since she opens no record of his. The cleanup
// and the errors are those of examplePendingPair.
func exampleConfirmedPair(appInfo string) (*ake.Session, *ake.Session, func(), error) {
	initiator, pending, pendingCleanup, err := examplePendingPair(appInfo)
	if err != nil {
		return nil, nil, nil, err
	}
	nonce, ciphertext, err := initiator.Seal([]byte("confirm"), nil)
	if err != nil {
		pendingCleanup()
		return nil, nil, nil, err
	}
	responder, _, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		pendingCleanup()
		return nil, nil, nil, err
	}
	cleanup := func() {
		responder.Zero()
		pendingCleanup()
	}
	return initiator, responder, cleanup, nil
}

// ExampleSession_Export shows a reusable, transcript-bound application key.
// Both authenticated endpoints derive the same value under the same label.
func ExampleSession_Export() {
	// exampleConfirmedPair runs the handshake shown in the package example as
	// far as Bob's confirmation of Alice: Bob has opened Alice's first
	// record, and Alice has opened none of Bob's. Exporting needs no more,
	// but Alice has no evidence yet that Bob holds the key. The package
	// example goes on to Bob's reply, which gives her that; an application
	// whose use of the key needs it waits for such a reply first.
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
