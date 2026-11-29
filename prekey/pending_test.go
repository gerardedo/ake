// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"edo.dev/ake"
)

// contextBackend answers Publish and Replenish with the context's error once
// the context has ended, as a backend that does I/O would, and changes
// nothing in that case. The Manager makes no call with a context that was
// done when the call began, so the context ends while the call is in
// progress: arrived,
// when set, runs at the start of Publish and Replenish and is where a test
// cancels it.
type contextBackend struct {
	*memoryBackend
	arrived func()
}

func (b *contextBackend) Publish(ctx context.Context, p PublicEpoch) error {
	if b.arrived != nil {
		b.arrived()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Publish(ctx, p)
}

func (b *contextBackend) Replenish(ctx context.Context, batch *PrivateReplenishment) error {
	if b.arrived != nil {
		b.arrived()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Replenish(ctx, batch)
}

func newContextManager(t *testing.T) (*contextBackend, *Manager) {
	t.Helper()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Zero)
	backend := &contextBackend{memoryBackend: new(memoryBackend)}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	return backend, m
}

// contextEndingInBackend returns a live context that b cancels when its next
// Publish or Replenish arrives, and only that one.
func contextEndingInBackend(b *contextBackend) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	b.arrived = func() {
		b.arrived = nil
		cancel()
	}
	return ctx
}

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// assertRotationPending checks that the Manager refuses everything a pending
// rotation blocks and that it hands back that same Rotation.
func assertRotationPending(t *testing.T, m *Manager, want *Rotation) {
	t.Helper()
	if _, err := m.PrepareRotation(testParams(50), 1); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("PrepareRotation with a pending rotation = %v, want ErrRotationPending", err)
	}
	if _, err := m.PrepareReplenishment(1); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("PrepareReplenishment with a pending rotation = %v, want ErrRotationPending", err)
	}
	if err := m.Close(); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("Close with a pending rotation = %v, want ErrRotationPending", err)
	}
	if got := m.PendingRotation(); got != want {
		t.Fatalf("PendingRotation = %p, want the Rotation that PrepareRotation returned, %p", got, want)
	}
	if got := m.PendingReplenishment(); got != nil {
		t.Fatal("PendingReplenishment returned a value while only a rotation is pending")
	}
}

// A caller whose Publish fails, whose Abort is then refused, and which
// returns without keeping the Rotation has not lost the Manager: the Manager
// hands the Rotation back, the retry finishes it, and Close succeeds.
func TestRotationDroppedAfterFailedPublishIsRecoveredFromManager(t *testing.T) {
	backend, m := newContextManager(t)

	// The caller's code: rotate, give up on the first error.
	rotate := func(ctx context.Context) (ake.SignedPreKeyID, error) {
		r, err := m.PrepareRotation(testParams(0), 1)
		if err != nil {
			return ake.SignedPreKeyID{}, err
		}
		id := r.Public().ID
		if err := r.Stage(ctx); err != nil {
			return id, errors.Join(err, r.Abort(context.Background()))
		}
		if err := r.Publish(ctx); err != nil {
			return id, errors.Join(err, r.Abort(context.Background()))
		}
		return id, nil
	}

	// The context ends while the backend's Publish is in progress, so Stage
	// succeeds and Publish alone fails.
	candidate, err := rotate(contextEndingInBackend(backend))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("rotation whose context ends in Publish = %v, want context.Canceled", err)
	}
	if !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Abort after the failed Publish = %v, want ErrInvalidState", err)
	}
	if got := m.CurrentID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("failed Publish activated %q", got)
	}

	// Everything the caller could try next without the Rotation is refused.
	if _, err := rotate(context.Background()); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("next rotation = %v, want ErrRotationPending", err)
	}
	pending := m.PendingRotation()
	if pending == nil {
		t.Fatal("the Manager does not hand back the pending Rotation")
	}
	assertRotationPending(t, m, pending)
	if got := pending.Public().ID; got != candidate {
		t.Fatalf("pending rotation is for %q, want %q", got, candidate)
	}

	// The documented next step: Abort stays refused, Publish finishes it.
	if err := pending.Abort(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Abort of the recovered Rotation = %v, want ErrInvalidState", err)
	}
	if err := pending.Stage(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Stage of the recovered Rotation = %v, want ErrInvalidState", err)
	}
	assertRotationPending(t, m, pending)
	if err := pending.Publish(context.Background()); err != nil {
		t.Fatalf("Publish of the recovered Rotation = %v", err)
	}
	if got := m.PendingRotation(); got != nil {
		t.Fatal("PendingRotation still returns the published Rotation")
	}
	if got := m.CurrentID(); got != candidate {
		t.Fatalf("current = %q, want %q", got, candidate)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close after the rotation was resolved = %v", err)
	}
	if got := m.PendingRotation(); got != nil {
		t.Fatal("PendingRotation on a closed Manager returned a value")
	}
}

// After each way a Rotation call can fail, the Rotation is still pending,
// the Manager returns that same Rotation, the calls the method's
// documentation rules out return ErrInvalidState and change nothing, the
// call it names finishes the Rotation, and Close then succeeds.
func TestRotationFailuresLeaveDocumentedNextStep(t *testing.T) {
	background := context.Background()
	stage := func(r *Rotation) error { return r.Stage(background) }
	publish := func(r *Rotation) error { return r.Publish(background) }
	abort := func(r *Rotation) error { return r.Abort(background) }
	type call struct {
		name string
		fn   func(*Rotation) error
	}
	for _, tc := range []struct {
		name string
		// fail brings the Rotation into the failed state and repairs the
		// backend again.
		fail    func(t *testing.T, backend *memoryBackend, r *Rotation)
		refused []call
		// resolve lists the calls that finish the Rotation, in order.
		resolve   []call
		published bool
	}{
		{
			name: "failed Stage then Stage and Publish",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				backend.stageErr = errBackend
				if err := r.Stage(background); !errors.Is(err, errBackend) {
					t.Fatalf("Stage = %v, want the backend's error", err)
				}
				backend.stageErr = nil
			},
			refused:   []call{{"Publish", publish}},
			resolve:   []call{{"Stage", stage}, {"Publish", publish}},
			published: true,
		},
		{
			name: "failed Stage then Abort",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				backend.stageErr = errBackend
				if err := r.Stage(background); !errors.Is(err, errBackend) {
					t.Fatalf("Stage = %v, want the backend's error", err)
				}
				backend.stageErr = nil
			},
			refused: []call{{"Publish", publish}},
			resolve: []call{{"Abort", abort}},
		},
		{
			name: "Publish that did not commit then Publish",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				if err := r.Stage(background); err != nil {
					t.Fatal(err)
				}
				backend.publishErr = fmt.Errorf("refused: %w", ErrNotPublished)
				if err := r.Publish(background); !errors.Is(err, ErrNotPublished) {
					t.Fatalf("Publish = %v, want ErrNotPublished", err)
				}
				backend.publishErr = nil
			},
			refused:   []call{{"Stage", stage}},
			resolve:   []call{{"Publish", publish}},
			published: true,
		},
		{
			name: "Publish that did not commit then Abort",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				if err := r.Stage(background); err != nil {
					t.Fatal(err)
				}
				backend.publishErr = fmt.Errorf("refused: %w", ErrNotPublished)
				if err := r.Publish(background); !errors.Is(err, ErrNotPublished) {
					t.Fatalf("Publish = %v, want ErrNotPublished", err)
				}
				backend.publishErr = nil
			},
			refused: []call{{"Stage", stage}},
			resolve: []call{{"Abort", abort}},
		},
		{
			name: "ambiguous Publish then Publish",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				if err := r.Stage(background); err != nil {
					t.Fatal(err)
				}
				backend.publishErr = errBackend
				if err := r.Publish(background); !errors.Is(err, errBackend) {
					t.Fatalf("Publish = %v, want the backend's error", err)
				}
				backend.publishErr = nil
			},
			refused:   []call{{"Stage", stage}, {"Abort", abort}},
			resolve:   []call{{"Publish", publish}},
			published: true,
		},
		{
			name: "Publish that did not commit after an ambiguous one then Publish",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				if err := r.Stage(background); err != nil {
					t.Fatal(err)
				}
				backend.publishErr = errBackend
				if err := r.Publish(background); !errors.Is(err, errBackend) {
					t.Fatalf("Publish = %v, want the backend's error", err)
				}
				backend.publishErr = fmt.Errorf("refused: %w", ErrNotPublished)
				if err := r.Publish(background); !errors.Is(err, ErrNotPublished) {
					t.Fatalf("second Publish = %v, want ErrNotPublished", err)
				}
				backend.publishErr = nil
			},
			refused:   []call{{"Stage", stage}, {"Abort", abort}},
			resolve:   []call{{"Publish", publish}},
			published: true,
		},
		{
			name: "failed Abort then Abort",
			fail: func(t *testing.T, backend *memoryBackend, r *Rotation) {
				if err := r.Stage(background); err != nil {
					t.Fatal(err)
				}
				backend.discardErr = errBackend
				if err := r.Abort(background); !errors.Is(err, errBackend) {
					t.Fatalf("Abort = %v, want the backend's error", err)
				}
				backend.discardErr = nil
			},
			refused: []call{{"Stage", stage}, {"Publish", publish}},
			resolve: []call{{"Abort", abort}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			if got := m.PendingRotation(); got != nil {
				t.Fatal("PendingRotation before PrepareRotation returned a value")
			}
			prepared, err := m.PrepareRotation(testParams(0), 1)
			if err != nil {
				t.Fatal(err)
			}
			candidate := prepared.Public().ID
			assertRotationPending(t, m, prepared)
			tc.fail(t, backend, prepared)

			// From here on the test uses only what the Manager hands back.
			assertRotationPending(t, m, prepared)
			pending := m.PendingRotation()
			for _, refused := range tc.refused {
				if err := refused.fn(pending); !errors.Is(err, ErrInvalidState) {
					t.Fatalf("%s = %v, want ErrInvalidState", refused.name, err)
				}
				assertRotationPending(t, m, prepared)
			}
			for _, next := range tc.resolve {
				assertRotationPending(t, m, prepared)
				if err := next.fn(pending); err != nil {
					t.Fatalf("%s = %v", next.name, err)
				}
			}
			if got := m.PendingRotation(); got != nil {
				t.Fatal("PendingRotation returns a finished Rotation")
			}
			want := ake.SignedPreKeyID{}
			if tc.published {
				want = candidate
			}
			if got := m.CurrentID(); got != want {
				t.Fatalf("current = %q, want %q", got, want)
			}
			for _, finished := range []call{{"Stage", stage}, {"Publish", publish}, {"Abort", abort}} {
				if err := finished.fn(pending); !errors.Is(err, ErrInvalidState) {
					t.Fatalf("%s on a finished Rotation = %v, want ErrInvalidState", finished.name, err)
				}
			}
			if got := pending.Public().ID; got != candidate {
				t.Fatalf("Public on a finished Rotation names %q, want %q", got, candidate)
			}
			if err := m.Close(); err != nil {
				t.Fatalf("Close after the rotation was resolved = %v", err)
			}
		})
	}
}

// assertReplenishmentPending checks that the Manager refuses everything a
// pending replenishment blocks and that it hands back that same
// Replenishment.
func assertReplenishmentPending(t *testing.T, m *Manager, want *Replenishment) {
	t.Helper()
	if _, err := m.PrepareReplenishment(1); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("PrepareReplenishment with a pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if _, err := m.PrepareRotation(testParams(50), 1); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("PrepareRotation with a pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("RetirePrevious with a pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := m.Close(); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("Close with a pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if got := m.PendingReplenishment(); got != want {
		t.Fatalf("PendingReplenishment = %p, want the Replenishment that PrepareReplenishment returned, %p", got, want)
	}
	if got := m.PendingRotation(); got != nil {
		t.Fatal("PendingRotation returned a value while only a replenishment is pending")
	}
}

// A caller whose Commit fails and which returns the error without keeping
// the Replenishment has not lost the Manager: the Manager hands it back,
// either documented call finishes it, and Close succeeds.
func TestReplenishmentDroppedAfterFailedCommitIsRecoveredFromManager(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resolve func(*Replenishment) error
		// added is the number of one-time prekeys the backend holds beyond
		// the first epoch's one.
		added int
	}{
		{name: "Commit", resolve: func(r *Replenishment) error { return r.Commit(context.Background()) }, added: 2},
		{name: "Abort", resolve: func(r *Replenishment) error { return r.Abort() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, m := newContextManager(t)
			_, first := stageAndPublish(t, m, testParams(0), 1)
			_, _ = stageAndPublish(t, m, testParams(1), 1)

			// The caller's code: replenish, return the first error.
			replenish := func(ctx context.Context) error {
				batch, err := m.PrepareReplenishment(2)
				if err != nil {
					return err
				}
				return batch.Commit(ctx)
			}
			if err := replenish(contextEndingInBackend(base)); !errors.Is(err, context.Canceled) {
				t.Fatalf("replenishment whose context ends in the backend = %v, want context.Canceled", err)
			}
			if err := replenish(context.Background()); !errors.Is(err, ErrReplenishmentPending) {
				t.Fatalf("next replenishment = %v, want ErrReplenishmentPending", err)
			}
			pending := m.PendingReplenishment()
			if pending == nil {
				t.Fatal("the Manager does not hand back the pending Replenishment")
			}
			assertReplenishmentPending(t, m, pending)
			if got := pending.EpochID(); got != m.CurrentID() {
				t.Fatalf("pending replenishment is for %q, want the current epoch %q", got, m.CurrentID())
			}

			if err := tc.resolve(pending); err != nil {
				t.Fatalf("%s of the recovered Replenishment = %v", tc.name, err)
			}
			if got := m.PendingReplenishment(); got != nil {
				t.Fatal("PendingReplenishment returns a finished Replenishment")
			}
			base.mu.Lock()
			held := len(base.staged[m.CurrentID()].OneTimePreKeys)
			base.mu.Unlock()
			if held != 1+tc.added {
				t.Fatalf("backend holds %d one-time prekeys for the current epoch, want %d", held, 1+tc.added)
			}
			if err := replenish(context.Background()); err != nil {
				t.Fatalf("replenishment after the pending one was resolved = %v", err)
			}
			if err := m.RetirePrevious(context.Background()); err != nil {
				t.Fatalf("RetirePrevious after the replenishment was resolved = %v", err)
			}
			if got := m.PreviousID(); got == first.ID {
				t.Fatal("the grace epoch was not retired")
			}
			if err := m.Close(); err != nil {
				t.Fatalf("Close after the replenishment was resolved = %v", err)
			}
			if got := m.PendingReplenishment(); got != nil {
				t.Fatal("PendingReplenishment on a closed Manager returned a value")
			}
		})
	}
}

// After each way Commit can fail, the Replenishment is still pending, the
// Manager returns that same Replenishment, and both Commit and Abort are
// valid on it. Once one of them succeeded, both return ErrInvalidState.
func TestReplenishmentFailuresLeaveDocumentedNextStep(t *testing.T) {
	commit := func(r *Replenishment) error { return r.Commit(context.Background()) }
	abort := func(r *Replenishment) error { return r.Abort() }
	failures := []struct {
		name string
		// fail makes one Commit fail and repairs the backend again.
		fail func(t *testing.T, backend *commitReplenishErrorBackend, r *Replenishment)
	}{
		{name: "definite", fail: func(t *testing.T, backend *commitReplenishErrorBackend, r *Replenishment) {
			backend.replenishErr = fmt.Errorf("refused: %w", ErrNotReplenished)
			if err := r.Commit(context.Background()); !errors.Is(err, ErrNotReplenished) {
				t.Fatalf("Commit = %v, want ErrNotReplenished", err)
			}
			backend.replenishErr = nil
		}},
		{name: "ambiguous and not committed", fail: func(t *testing.T, backend *commitReplenishErrorBackend, r *Replenishment) {
			backend.replenishErr = errBackend
			if err := r.Commit(context.Background()); !errors.Is(err, errBackend) {
				t.Fatalf("Commit = %v, want the backend's error", err)
			}
			backend.replenishErr = nil
		}},
		{name: "ambiguous and committed", fail: func(t *testing.T, backend *commitReplenishErrorBackend, r *Replenishment) {
			backend.fail = true
			if err := r.Commit(context.Background()); !errors.Is(err, errBackend) {
				t.Fatalf("Commit = %v, want the backend's error", err)
			}
			backend.fail = false
		}},
	}
	for _, failure := range failures {
		for _, next := range []struct {
			name string
			fn   func(*Replenishment) error
		}{{"Commit", commit}, {"Abort", abort}} {
			t.Run(failure.name+" then "+next.name, func(t *testing.T) {
				_, base, m := newTestManager(t)
				backend := &commitReplenishErrorBackend{memoryBackend: base}
				m.backend = newManagerBackend(backend)
				_, _ = stageAndPublish(t, m, testParams(0), 1)
				_, _ = stageAndPublish(t, m, testParams(1), 1)
				if got := m.PendingReplenishment(); got != nil {
					t.Fatal("PendingReplenishment before PrepareReplenishment returned a value")
				}
				prepared, err := m.PrepareReplenishment(1)
				if err != nil {
					t.Fatal(err)
				}
				assertReplenishmentPending(t, m, prepared)
				failure.fail(t, backend, prepared)
				assertReplenishmentPending(t, m, prepared)
				// A second failure of the same kind changes nothing either.
				failure.fail(t, backend, prepared)
				assertReplenishmentPending(t, m, prepared)

				pending := m.PendingReplenishment()
				if err := next.fn(pending); err != nil {
					t.Fatalf("%s = %v", next.name, err)
				}
				if got := m.PendingReplenishment(); got != nil {
					t.Fatal("PendingReplenishment returns a finished Replenishment")
				}
				if err := commit(pending); !errors.Is(err, ErrInvalidState) {
					t.Fatalf("Commit on a finished Replenishment = %v, want ErrInvalidState", err)
				}
				if err := abort(pending); !errors.Is(err, ErrInvalidState) {
					t.Fatalf("Abort on a finished Replenishment = %v, want ErrInvalidState", err)
				}
				if got := pending.EpochID(); got != m.CurrentID() {
					t.Fatalf("EpochID on a finished Replenishment = %q, want %q", got, m.CurrentID())
				}
				if len(pending.Public()) != 1 {
					t.Fatal("Public on a finished Replenishment lost its records")
				}
				if err := m.Close(); err != nil {
					t.Fatalf("Close after the replenishment was resolved = %v", err)
				}
			})
		}
	}
}

// The accessors of a nil or zero Manager return nil.
func TestPendingAccessorsOnNilAndZeroManager(t *testing.T) {
	var absent *Manager
	if absent.PendingRotation() != nil || absent.PendingReplenishment() != nil {
		t.Fatal("nil Manager returned a pending operation")
	}
	var zero Manager
	if zero.PendingRotation() != nil || zero.PendingReplenishment() != nil {
		t.Fatal("zero Manager returned a pending operation")
	}
}

// The batch identity covers the epoch, so equal records offered to two
// epochs are two batches and a backend's record of one does not answer for
// the other.
func TestReplenishmentBatchIDBindsEpoch(t *testing.T) {
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := batch.Abort(); err != nil {
			t.Errorf("Abort: %v", err)
		}
	}()
	records := batch.Public()
	other, err := ake.ParseSignedPreKeyID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	if other == first.ID {
		t.Fatal("the two epoch ids are equal")
	}
	if replenishmentBatchID(first.ID, records) != batch.batchID {
		t.Fatal("prepared batch does not carry the identity of its epoch and records")
	}
	if replenishmentBatchID(other, records) == batch.batchID {
		t.Fatal("replenishment BatchID does not bind the epoch id")
	}
	if replenishmentBatchID(ake.SignedPreKeyID{}, records) == batch.batchID {
		t.Fatal("replenishment BatchID of the zero epoch id equals that of a real epoch")
	}
}

// A replenishment cannot be prepared while a retirement is with the backend:
// RetirePrevious refuses while a replenishment is pending, and without the
// matching refusal here a Replenish and a Retire could run together.
func TestPrepareReplenishmentIsRefusedDuringRetirement(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	backend.retireHook = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() { done <- m.RetirePrevious(context.Background()) }()
	<-entered
	batch, err := m.PrepareReplenishment(1)
	pending := m.PendingReplenishment()
	close(release)
	if retireErr := <-done; retireErr != nil {
		t.Fatalf("RetirePrevious = %v", retireErr)
	}
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("PrepareReplenishment during retirement = %v, want ErrBusy", err)
	}
	if batch != nil || pending != nil {
		t.Fatal("a refused PrepareReplenishment left a replenishment behind")
	}
	backend.retireHook = nil
	next, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatalf("PrepareReplenishment after the retirement = %v", err)
	}
	if err := next.Abort(); err != nil {
		t.Fatal(err)
	}
}
