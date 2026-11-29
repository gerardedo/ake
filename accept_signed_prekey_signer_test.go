// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"testing"
)

// A signed prekey keeps the identity that signed it, whether
// NewSignedPreKey made it or SignedPreKeyFromPrivate restored it. Accept and
// OpenEnvelope given another Identity with it refuse the call as the
// caller's mistake, ErrUsage and no other error, before they read the
// message and without calling the store, as NewBundle and NewOneTimePreKeys
// do for the same mistake. The genuine message is still accepted afterwards
// with the right Identity.
func TestAcceptAndOpenEnvelopeRefuseASignedPreKeyOfAnotherIdentityAsUsage(t *testing.T) {
	ctx := context.Background()
	f := newProtocolFixture(t)
	other, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	if _, err := NewBundle(other, f.spk); !matchesOnly(t, err, "ErrUsage") {
		t.Fatalf("NewBundle with another identity's signed prekey = %v, want ErrUsage", err)
	}
	if _, err := other.NewOneTimePreKeys(f.spk, 1); !matchesOnly(t, err, "ErrUsage") {
		t.Fatalf("NewOneTimePreKeys with another identity's signed prekey = %v, want ErrUsage", err)
	}
	good, _ := restoreFixture(t, f)
	restored, err := f.b.SignedPreKeyFromPrivate(good)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Zero()

	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	opts := protocolAcceptOptions(f)
	for _, spk := range []struct {
		name string
		pair *SignedPreKeyPair
	}{{"made by NewSignedPreKey", f.spk}, {"restored by SignedPreKeyFromPrivate", restored}} {
		// The honest message, and one that every later check refuses: what
		// the message holds does not change the error.
		for _, m := range []struct {
			name    string
			message *InitialMessage
		}{{"the honest message", msg}, {"a message with nothing in it", &InitialMessage{}}} {
			store := &countingStore{inner: f.store}
			pending, err := Accept(ctx, other, spk.pair, store, m.message, opts)
			if pending != nil || !matchesOnly(t, err, "ErrUsage") {
				t.Errorf("Accept with another Identity and a signed prekey %s, %s: a session %v, error %v; want ErrUsage and no other", spk.name, m.name, pending != nil, err)
			}
			if store.lookups != 0 || store.takes != 0 {
				t.Errorf("Accept with another Identity and a signed prekey %s, %s called Lookup %d and TakeAndTombstone %d times, want neither", spk.name, m.name, store.lookups, store.takes)
			}
		}
	}

	envelopeOpts := AcceptOptions{ExpectedInitiatorID: "alice", ExpectedIdentity: f.a.Public(), ExpectedAppInfo: "note-v1"}
	envelopeOTKs, err := f.b.NewOneTimePreKeys(f.spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	envelopeRecord := envelopeOTKs[0].Public()
	verifiedOTK, err := envelopeRecord.Verify(f.peer)
	if err != nil {
		t.Fatal(err)
	}
	envelopeStore := newMemoryPreKeyStore(envelopeOTKs[0])
	env, err := SealEnvelope(f.a, f.peer, verifiedOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "note-v1"}, []byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, spk := range []*SignedPreKeyPair{f.spk, restored} {
		store := &countingStore{inner: envelopeStore}
		plaintext, err := OpenEnvelope(ctx, other, spk, store, env, envelopeOpts, nil)
		if plaintext != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("OpenEnvelope with another Identity and its signed prekey: plaintext %q, error %v; want ErrUsage and no other", plaintext, err)
		}
		if store.lookups != 0 || store.takes != 0 {
			t.Errorf("OpenEnvelope with another Identity called Lookup %d and TakeAndTombstone %d times, want neither", store.lookups, store.takes)
		}
	}

	pending, err := Accept(ctx, f.b, restored, f.store, msg, opts)
	if err != nil {
		t.Fatalf("Accept with the signer and its restored signed prekey after the refusals: %v", err)
	}
	pending.Zero()
	plaintext, err := OpenEnvelope(ctx, f.b, f.spk, envelopeStore, env, envelopeOpts, nil)
	if err != nil || string(plaintext) != "hello" {
		t.Fatalf("OpenEnvelope with the signer after the refusals = %q, %v", plaintext, err)
	}
}
