// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// refusedForDoneContext runs call with a cancelled context against a backend
// that ignores its context, and checks that the context's error came back
// and that the backend was not called.
func refusedForDoneContext(t *testing.T, name string, backend *memoryBackend, call func(context.Context) error) {
	t.Helper()
	before := backendEvents(backend)
	if err := call(cancelledContext()); !errors.Is(err, context.Canceled) {
		t.Errorf("%s with a done context = %v, want context.Canceled", name, err)
	}
	if after := backendEvents(backend); after != before {
		t.Errorf("%s with a done context made %d backend call(s)", name, after-before)
	}
}

// Every step of a rotation refuses a context that is already done before it
// calls the backend, and leaves the Rotation where it was: the step that was
// valid before is the one that is valid after.
func TestRotationStepsWithADoneContextDoNotCallTheBackend(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}

	refusedForDoneContext(t, "Stage", backend, r.Stage)
	// Stage was not attempted, so an Abort still needs no backend call, with
	// whatever context.
	if err := r.Abort(cancelledContext()); err != nil {
		t.Fatalf("Abort before any Stage call, done context = %v, want nil", err)
	}
	if n := backendEvents(backend); n != 0 {
		t.Fatalf("Abort before any Stage call made %d backend call(s)", n)
	}

	r, err = m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	refusedForDoneContext(t, "Publish", backend, r.Publish)
	refusedForDoneContext(t, "Abort", backend, r.Abort)
	// The refused Publish left the candidate staged, not half published: an
	// Abort is still accepted.
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("Abort after a Publish refused for its context = %v", err)
	}

	r, err = m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	refusedForDoneContext(t, "Publish", backend, r.Publish)
	if err := r.Publish(context.Background()); err != nil {
		t.Fatalf("Publish with a live context after the refusal = %v", err)
	}
	if got := m.CurrentID(); got != r.Public().ID {
		t.Fatalf("CurrentID = %q, want the published candidate %q", got, r.Public().ID)
	}
}

// A Publish that must be repeated stays so across a done context, and an
// Abort that must be repeated likewise: neither call reaches the backend.
func TestRotationRetriesWithADoneContextKeepTheirState(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.publishErr = errBackend
	if err := r.Publish(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Publish = %v, want the backend's error", err)
	}
	backend.publishErr = nil
	refusedForDoneContext(t, "Publish retry", backend, r.Publish)
	if err := r.Abort(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Abort after an ambiguous Publish = %v, want ErrInvalidState", err)
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Fatalf("Publish retry with a live context = %v", err)
	}
	if err := m.RetirePrevious(cancelledContext()); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("RetirePrevious without a grace epoch, done context = %v, want ErrEpochUnavailable", err)
	}

	r, err = m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.discardErr = errBackend
	if err := r.Abort(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Abort = %v, want the backend's error", err)
	}
	backend.discardErr = nil
	refusedForDoneContext(t, "Abort retry", backend, r.Abort)
	if err := r.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Publish after an attempted Abort = %v, want ErrInvalidState", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("Abort retry with a live context = %v", err)
	}

	// A Stage that failed may have left the private epoch in the backend, so
	// the Abort after it calls Backend.Discard and needs a live context.
	r, err = m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	backend.stageErr = errBackend
	if err := r.Stage(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Stage = %v, want the backend's error", err)
	}
	backend.stageErr = nil
	refusedForDoneContext(t, "Abort after a failed Stage", backend, r.Abort)
	if err := r.Stage(context.Background()); err != nil {
		t.Fatalf("Stage again after an Abort refused for its context = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("Abort with a live context = %v", err)
	}
}

// RetirePrevious with a done context does not call the backend and leaves
// the grace epoch in use, where a context that the backend reports closes
// it; the retirement then succeeds with a live context.
func TestRetirePreviousWithADoneContextKeepsTheGraceEpoch(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)

	refusedForDoneContext(t, "RetirePrevious", backend, m.RetirePrevious)
	if got := m.PreviousID(); got != first.ID {
		t.Fatalf("PreviousID = %q, want the grace epoch %q", got, first.ID)
	}
	if err := m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Fatalf("grace epoch after a retirement refused for its context = %v, want it available", err)
	}
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("RetirePrevious with a live context = %v", err)
	}
	if got := m.PreviousID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("PreviousID after retirement = %q", got)
	}
}

// Commit with a done context does not call the backend; the Replenishment
// stays pending with its keys and commits with a live context.
func TestReplenishmentCommitWithADoneContextDoesNotCallTheBackend(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}

	refusedForDoneContext(t, "Commit", backend, batch.Commit)
	if got := m.PendingReplenishment(); got != batch {
		t.Fatal("the Replenishment is not pending after a Commit refused for its context")
	}
	if err := batch.Commit(context.Background()); err != nil {
		t.Fatalf("Commit with a live context = %v", err)
	}
	backend.mu.Lock()
	held := len(backend.staged[m.CurrentID()].OneTimePreKeys)
	backend.mu.Unlock()
	if held != 3 {
		t.Fatalf("backend holds %d one-time prekeys, want the first one and the batch of 2", held)
	}
}
