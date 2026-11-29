// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The documentation of OneTimePreKeyStore tells a store that Lookup does no
// work on the record it returns, and says what an honest initiator is
// answered when a store returns a damaged record as it is. Accept answers
// so: damage to a public key of the record, which the initiator's signature
// covers, reads as a signature that does not verify, and damage to the
// record's own signature alone is a failure of the store. Neither reaches
// TakeAndTombstone.
func TestStoreThatReturnsADamagedRecordIsAnsweredAsDocumented(t *testing.T) {
	contract := foldDocument(t, "agree.go")
	for _, words := range []string{
		"Lookup runs before the sender is authenticated.",
		"it must cost the same whether or not the record exists",
		"it must do no work that depends on what the record holds",
		"does not verify it against the identity",
		"A store detects damage to what it keeps by its own integrity protection at rest",
		"fails with ErrAuthentication when the damage is to the record's X25519 or ML-KEM public key",
		"with an error matching ErrStore when it is to the record's own signature alone",
	} {
		if !strings.Contains(contract, words) {
			t.Errorf("the documentation of OneTimePreKeyStore does not say: %q", words)
		}
	}

	f := newProtocolFixture(t)
	_, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		part   string
		damage func(*OneTimePreKey)
		exact  error
		kind   error
	}{
		{"X25519 public key", func(r *OneTimePreKey) { r.X25519[0] ^= 1 }, ErrAuthentication, ErrAuthentication},
		{"ML-KEM public key", func(r *OneTimePreKey) { r.MLKEM[len(r.MLKEM)-1] ^= 1 }, ErrAuthentication, ErrAuthentication},
		{"signature", func(r *OneTimePreKey) { r.Signature[0] ^= 1 }, nil, ErrStore},
	} {
		record := f.otk.Public()
		record.Signature = append([]byte(nil), record.Signature...)
		c.damage(&record)
		store := &trackingRecordStore{record: record, pair: f.otk}
		pending, err := Accept(context.Background(), f.b, f.spk, store, message, protocolAcceptOptions(f))
		if !errors.Is(err, c.kind) || (c.exact != nil && err != c.exact) {
			t.Errorf("Accept with a stored record whose %s is damaged: %v, want %v", c.part, err, c.kind)
		}
		if pending != nil {
			t.Errorf("Accept returned a pending session for a stored record whose %s is damaged", c.part)
		}
		if !store.lookup || store.take {
			t.Errorf("a stored record whose %s is damaged: Lookup called %v, TakeAndTombstone called %v, want true and false", c.part, store.lookup, store.take)
		}
	}
}
