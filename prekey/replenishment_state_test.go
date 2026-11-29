// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
)

// holdReplenishment starts a PrepareReplenishment of n keys on m and holds
// it where it has marked the replenishment in progress and released the
// Manager's lock, before it generates any key. finish lets it go on and
// returns what it returned.
func holdReplenishment(t *testing.T, m *Manager, n int) (finish func() (*Replenishment, error)) {
	t.Helper()
	type result struct {
		batch *Replenishment
		err   error
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	m.mu.Lock()
	m.replenishmentStarted = func() {
		close(entered)
		<-release
	}
	m.mu.Unlock()
	done := make(chan result, 1)
	go func() {
		batch, err := m.PrepareReplenishment(n)
		done <- result{batch, err}
	}()
	select {
	case <-entered:
	case got := <-done:
		t.Fatalf("PrepareReplenishment returned before it began generating keys: %v", got.err)
	}
	released := false
	finish = func() (*Replenishment, error) {
		if !released {
			released = true
			close(release)
		}
		got := <-done
		return got.batch, got.err
	}
	t.Cleanup(func() {
		if !released {
			_, _ = finish()
		}
	})
	return finish
}

// RetirePrevious refuses while PrepareReplenishment is generating a batch,
// as it does while a Replenishment is pending: the batch is installed when
// its keys exist, and a retirement that started in between would be with
// the backend together with the Replenish that follows. The refusal comes
// before the backend is called, and the grace epoch stays as available as
// it was.
func TestRetirePreviousIsRefusedWhileAReplenishmentIsBeingGenerated(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	grace := m.CurrentID()
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	retires := func() int {
		backend.mu.Lock()
		defer backend.mu.Unlock()
		return len(slices.DeleteFunc(slices.Clone(backend.events), func(event string) bool { return !strings.HasPrefix(event, "retire:") }))
	}
	before := retires()

	finish := holdReplenishment(t, m, 1)
	err := m.RetirePrevious(context.Background())
	if !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("RetirePrevious while a replenishment is being generated = %v, want ErrReplenishmentPending", err)
	}
	if got := retires(); got != before {
		t.Fatalf("the refused RetirePrevious called Backend.Retire %d times", got-before)
	}
	if m.PreviousID() != grace {
		t.Fatalf("the refused RetirePrevious left previous epoch %q, want %q", m.PreviousID(), grace)
	}
	if err := m.WithSignedPreKey(grace, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Fatalf("the grace epoch after the refused RetirePrevious: %v", err)
	}

	batch, err := finish()
	if err != nil {
		t.Fatalf("the PrepareReplenishment held during the refused RetirePrevious: %v", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("RetirePrevious once no replenishment is being generated: %v", err)
	}
}

// Close refuses while PrepareReplenishment is generating a batch, as its
// documentation says: a nil PendingReplenishment with ErrReplenishmentPending
// means a PrepareReplenishment is still running. The Manager stays open and
// its signed prekey live, the held PrepareReplenishment returns its batch,
// and Close succeeds once that batch is aborted.
func TestCloseIsRefusedWhileAReplenishmentIsBeingGenerated(t *testing.T) {
	_, _, m := newTestManager(t)
	_, published := stageAndPublish(t, m, testParams(0), 1)

	finish := holdReplenishment(t, m, 2)
	if err := m.Close(); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("Close while a replenishment is being generated = %v, want ErrReplenishmentPending", err)
	}
	if pending := m.PendingReplenishment(); pending != nil {
		t.Fatal("PendingReplenishment returned a Replenishment that PrepareReplenishment has not returned")
	}
	if got := m.CurrentID(); got != published.ID {
		t.Fatalf("after the refused Close the current epoch is %q, want %q", got, published.ID)
	}
	if err := m.WithSignedPreKey(published.ID, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Fatalf("the current epoch after the refused Close: %v", err)
	}

	batch, err := finish()
	if err != nil {
		t.Fatalf("the PrepareReplenishment held during the refused Close: %v", err)
	}
	if len(batch.Public()) != 2 {
		t.Fatalf("the held PrepareReplenishment returned %d records, want 2", len(batch.Public()))
	}
	if err := m.Close(); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("Close with the batch pending = %v, want ErrReplenishmentPending", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close once the batch is aborted: %v", err)
	}
}

// A Backend.Replenish that panics, or ends its goroutine, is a call whose
// effect is unknown, and the Replenishment records it as it records a
// Commit that returned an error: in the state of a failed Commit, from
// which Commit and Abort are both allowed. The exported methods allow the
// same from a Replenishment that was never committed, so the test reads the
// state itself, and then makes the Commit that a caller makes next.
func TestReplenishmentAfterAnAbnormalBackendExitIsInTheStateOfAFailedCommit(t *testing.T) {
	for _, exit := range []struct {
		name string
		fn   func()
	}{
		{name: "panic", fn: func() { panic("backend stopped") }},
		{name: "Goexit", fn: runtime.Goexit},
	} {
		t.Run(exit.name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			_, _ = stageAndPublish(t, m, testParams(0), 1)
			batch, err := m.PrepareReplenishment(1)
			if err != nil {
				t.Fatal(err)
			}
			state := func() replenishmentState {
				batch.mu.Lock()
				defer batch.mu.Unlock()
				return batch.state
			}
			if got := state(); got != replenishmentPrepared {
				t.Fatalf("a prepared replenishment is in state %d, want %d", got, replenishmentPrepared)
			}
			backend.replenishHook = exit.fn
			runAbnormal(t, func() { _ = batch.Commit(context.Background()) })
			if got := state(); got != replenishmentRetry {
				t.Fatalf("after Backend.Replenish did not return, the replenishment is in state %d, want %d, the state of a failed Commit", got, replenishmentRetry)
			}
			if m.PendingReplenishment() != batch {
				t.Fatal("the replenishment is not pending after Backend.Replenish did not return")
			}
			backend.replenishHook = nil
			if err := batch.Commit(context.Background()); err != nil {
				t.Fatalf("Commit after Backend.Replenish did not return: %v", err)
			}
			if m.PendingReplenishment() != nil {
				t.Fatal("a replenishment is pending after its Commit succeeded")
			}
		})
	}
}
