// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// cancelledStore fails the call it is told to fail with an error of its own
// that wraps context.Canceled.
type cancelledStore struct {
	inner      OneTimePreKeyStore
	failLookup bool
}

func (s *cancelledStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	if s.failLookup {
		return OneTimePreKey{}, fmt.Errorf("backend request 41 aborted: %w", context.Canceled)
	}
	return s.inner.Lookup(ctx, id)
}

func (s *cancelledStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	return nil, fmt.Errorf("backend request 42 aborted: %w", context.Canceled)
}

// The documentation of ErrStore gives, as an example, the text of the error
// Accept returns for a store whose failure wraps context.Canceled. Accept
// returns that text exactly, whichever of the two calls failed, and nothing
// of the store's own text.
func TestErrStoreTextIsTheExampleItsDocumentationGives(t *testing.T) {
	documentation := foldDocument(t, "errors.go")
	example := readSentence(t, "errors.go", documentation, `follows the error's own text, as in "([^"]+)"\.`)[0]

	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, failLookup := range []bool{true, false} {
		pending, err := Accept(context.Background(), f.b, f.spk, &cancelledStore{inner: f.store, failLookup: failLookup}, msg, protocolAcceptOptions(f))
		if pending != nil || !errors.Is(err, ErrStore) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Accept with a store that fails (Lookup %v) with context.Canceled: a session %v, error %v", failLookup, pending != nil, err)
		}
		if err.Error() != example {
			t.Errorf("Accept with a store that fails (Lookup %v) with context.Canceled reads %q, and the documentation of ErrStore gives %q", failLookup, err.Error(), example)
		}
	}
}
