// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"testing"
)

// contextBlindStore is a store that never looks at the context it is given.
// It counts the calls it receives and, when cancelInLookup is set, cancels
// the caller's context from inside Lookup, which is where a context ends
// when it ends between the two calls of one Accept.
type contextBlindStore struct {
	*memoryPreKeyStore
	cancelInLookup context.CancelFunc
	lookups, takes int
}

func (s *contextBlindStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.lookups++
	record, err := s.memoryPreKeyStore.Lookup(ctx, id)
	if s.cancelInLookup != nil {
		s.cancelInLookup()
	}
	return record, err
}

func (s *contextBlindStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.takes++
	return s.memoryPreKeyStore.TakeAndTombstone(ctx, id, digest)
}

// acceptsLater checks that msg, refused for its context alone, is accepted
// by a call with a live context and that the session it yields opens the
// initiator's first record.
func acceptsLater(t *testing.T, f *protocolFixture, store OneTimePreKeyStore, initiator *Session, msg *InitialMessage) {
	t.Helper()
	pending, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("Accept with a live context after the refusal = %v", err)
	}
	defer pending.Zero()
	nonce, ciphertext, err := initiator.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf("first record after the later Accept = %v", err)
	}
	responder.Zero()
	if string(plaintext) != "first" {
		t.Fatalf("first record = %q", plaintext)
	}
	if !f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("the accepted message did not consume its one-time prekey")
	}
}

// A context that is done before the call is answered by Accept itself: a
// store that ignores its context is not asked anything, the error is the
// context's own, and the one-time prekey is still there for a later call.
func TestAcceptWithADoneContextConsumesNothing(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, release := context.WithTimeout(context.Background(), 0)
	defer release()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"cancelled", cancelled, context.Canceled},
		{"deadline", expired, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			initiator, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if err != nil {
				t.Fatal(err)
			}
			defer initiator.Zero()
			store := &contextBlindStore{memoryPreKeyStore: f.store}

			pending, err := Accept(tc.ctx, f.b, f.spk, store, msg, protocolAcceptOptions(f))
			if pending != nil {
				pending.Zero()
				t.Fatal("Accept returned a session for a context that was already done")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Accept with a done context = %v, want %v", err, tc.want)
			}
			if errors.Is(err, ErrStore) {
				t.Fatalf("Accept with a done context = %v, which blames the store it did not call", err)
			}
			if store.lookups != 0 || store.takes != 0 {
				t.Fatalf("store was called with a done context: %d lookups, %d takes", store.lookups, store.takes)
			}
			if f.store.wasConsumed(msg.OneTimePreKeyID) {
				t.Fatal("Accept with a done context consumed the one-time prekey")
			}
			acceptsLater(t, f, store, initiator, msg)
		})
	}
}

// A context that ends after the record was looked up and before it is
// consumed stops Accept at the last point where nothing is spent.
func TestAcceptWithAContextThatEndsAfterLookupConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &contextBlindStore{memoryPreKeyStore: f.store, cancelInLookup: cancel}

	pending, err := Accept(ctx, f.b, f.spk, store, msg, protocolAcceptOptions(f))
	if pending != nil {
		pending.Zero()
		t.Fatal("Accept returned a session although its context ended before consumption")
	}
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrStore) {
		t.Fatalf("Accept with a context cancelled during Lookup = %v, want context.Canceled alone", err)
	}
	if store.lookups != 1 || store.takes != 0 {
		t.Fatalf("store saw %d lookups and %d takes, want 1 and 0", store.lookups, store.takes)
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("Accept consumed the one-time prekey after its context ended")
	}

	store.cancelInLookup = nil
	acceptsLater(t, f, store, initiator, msg)
}

// OpenEnvelope gives its context to the same two store calls, so a done
// context leaves the envelope's one-time prekey unspent and the envelope
// opens later.
func TestOpenEnvelopeWithADoneContextConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	env, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-envelope-v1"}, []byte("sealed"), nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = "test-envelope-v1"

	for _, cancelInLookup := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		store := &contextBlindStore{memoryPreKeyStore: f.store}
		if cancelInLookup {
			store.cancelInLookup = cancel
		} else {
			cancel()
		}
		plaintext, err := OpenEnvelope(ctx, f.b, f.spk, store, env, opts, nil)
		cancel()
		if plaintext != nil || !errors.Is(err, context.Canceled) || errors.Is(err, ErrStore) {
			t.Fatalf("OpenEnvelope (cancelled in Lookup: %v) = %q, %v, want context.Canceled alone", cancelInLookup, plaintext, err)
		}
		if store.takes != 0 || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
			t.Fatalf("OpenEnvelope (cancelled in Lookup: %v) consumed the one-time prekey", cancelInLookup)
		}
	}

	plaintext, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, env, opts, nil)
	if err != nil || string(plaintext) != "sealed" {
		t.Fatalf("OpenEnvelope with a live context after the refusals = %q, %v", plaintext, err)
	}
}
