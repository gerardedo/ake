// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"edo.dev/ake"
)

// contextUsingBackend is a backend that uses the context of every call
// without checking it first, as a backend is entitled to: a nil context
// reaching any of its methods panics.
type contextUsingBackend struct {
	*memoryBackend
}

func (b contextUsingBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Stage(ctx, p)
}

func (b contextUsingBackend) Publish(ctx context.Context, p PublicEpoch) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Publish(ctx, p)
}

func (b contextUsingBackend) Discard(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Discard(ctx, id)
}

func (b contextUsingBackend) Retire(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Retire(ctx, id)
}

func (b contextUsingBackend) Replenish(ctx context.Context, batch *PrivateReplenishment) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return b.memoryBackend.Replenish(ctx, batch)
}

func newContextUsingManager(t *testing.T) (*memoryBackend, *Manager) {
	t.Helper()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Zero)
	base := new(memoryBackend)
	m, err := NewManager(id, contextUsingBackend{base}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return base, m
}

func backendEvents(b *memoryBackend) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.events)
}

// refusedForNilContext runs call, which passes a nil context, and checks
// that it returned an error matching ake.ErrUsage alone, without a panic and
// without a call to the backend.
func refusedForNilContext(t *testing.T, name string, backend *memoryBackend, call func() error) {
	t.Helper()
	before := backendEvents(backend)
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s with a nil context panicked: %v", name, r)
			}
		}()
		err = call()
	}()
	if !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("%s with a nil context = %v, want ake.ErrUsage", name, err)
	}
	for _, other := range []error{ErrInvalidState, ErrBusy, ErrClosed, ErrEpochUnavailable, ErrNotPublished, ErrNotReplenished} {
		if errors.Is(err, other) {
			t.Fatalf("%s with a nil context = %v, which also matches %v", name, err, other)
		}
	}
	if after := backendEvents(backend); after != before {
		t.Fatalf("%s with a nil context made %d backend calls", name, after-before)
	}
}

func rotationSnapshot(r *Rotation) (rotationState, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state, r.stageAttempted
}

// A nil context is a nil required argument. Every operation that takes one
// returns an error matching ake.ErrUsage before it reads or changes anything:
// the backend is not called, the operation is in the state it was in, and
// the call that was valid next still is.
func TestNilContextIsUsageErrorAndChangesNothing(t *testing.T) {
	var nilContext context.Context
	ctx := context.Background()
	backend, m := newContextUsingManager(t)

	// A prepared rotation: no call has reached the backend.
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	checkRotation := func(step string, wantState rotationState, wantAttempted bool) {
		t.Helper()
		if state, attempted := rotationSnapshot(r); state != wantState || attempted != wantAttempted {
			t.Fatalf("%s: rotation state %d, stage attempted %v; want %d, %v", step, state, attempted, wantState, wantAttempted)
		}
		if m.PendingRotation() != r {
			t.Fatalf("%s: the rotation is not the pending one", step)
		}
		if _, err := r.spk.Private(); err != nil {
			t.Fatalf("%s: the candidate signed prekey: %v", step, err)
		}
	}
	for name, call := range map[string]func() error{
		"Stage":   func() error { return r.Stage(nilContext) },
		"Publish": func() error { return r.Publish(nilContext) },
		"Abort":   func() error { return r.Abort(nilContext) },
	} {
		refusedForNilContext(t, name+" of a prepared rotation", backend, call)
		checkRotation(name+" of a prepared rotation", rotationPrepared, false)
		if len(r.otks) != 1 {
			t.Fatalf("%s of a prepared rotation scrubbed the candidate's one-time prekeys", name)
		}
	}

	// A rotation whose Stage failed: Abort has to ask the backend, and a
	// refused call leaves that so.
	stageFailed := errors.New("stage failed")
	backend.mu.Lock()
	backend.stageErr = stageFailed
	backend.mu.Unlock()
	if err := r.Stage(ctx); err != stageFailed {
		t.Fatalf("Stage = %v, want the backend's error as it is", err)
	}
	backend.mu.Lock()
	backend.stageErr = nil
	backend.mu.Unlock()
	refusedForNilContext(t, "Abort after a failed Stage", backend, func() error { return r.Abort(nilContext) })
	checkRotation("Abort after a failed Stage", rotationPrepared, true)
	refusedForNilContext(t, "Stage after a failed Stage", backend, func() error { return r.Stage(nilContext) })
	checkRotation("Stage after a failed Stage", rotationPrepared, true)

	// A staged rotation.
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"Stage":   func() error { return r.Stage(nilContext) },
		"Publish": func() error { return r.Publish(nilContext) },
		"Abort":   func() error { return r.Abort(nilContext) },
	} {
		refusedForNilContext(t, name+" of a staged rotation", backend, call)
		checkRotation(name+" of a staged rotation", rotationStaged, true)
	}

	// A rotation whose Publish failed ambiguously is resolved by Publish
	// alone, before and after a refused call.
	publishUnknown := errors.New("publish outcome unknown")
	backend.mu.Lock()
	backend.publishErr = publishUnknown
	backend.mu.Unlock()
	if err := r.Publish(ctx); err != publishUnknown {
		t.Fatalf("Publish = %v, want the backend's error as it is", err)
	}
	backend.mu.Lock()
	backend.publishErr = nil
	backend.mu.Unlock()
	refusedForNilContext(t, "Publish after an ambiguous Publish", backend, func() error { return r.Publish(nilContext) })
	checkRotation("Publish after an ambiguous Publish", rotationPublishRetry, true)
	refusedForNilContext(t, "Abort after an ambiguous Publish", backend, func() error { return r.Abort(nilContext) })
	checkRotation("Abort after an ambiguous Publish", rotationPublishRetry, true)
	if m.CurrentID() != (ake.SignedPreKeyID{}) {
		t.Fatal("a refused Publish activated the candidate")
	}
	if err := r.Publish(ctx); err != nil {
		t.Fatalf("Publish after the refused calls: %v", err)
	}
	first := r.Public().ID
	if m.CurrentID() != first || m.PendingRotation() != nil {
		t.Fatal("the rotation did not finish after the refused calls")
	}

	// A finished rotation still reports the missing context first.
	refusedForNilContext(t, "Publish of a finished rotation", backend, func() error { return r.Publish(nilContext) })

	// A rotation whose Abort failed is resolved by Abort alone.
	r, err = m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	discardFailed := errors.New("discard failed")
	backend.mu.Lock()
	backend.discardErr = discardFailed
	backend.mu.Unlock()
	if err := r.Abort(ctx); err != discardFailed {
		t.Fatalf("Abort = %v, want the backend's error as it is", err)
	}
	backend.mu.Lock()
	backend.discardErr = nil
	backend.mu.Unlock()
	refusedForNilContext(t, "Abort after a failed Abort", backend, func() error { return r.Abort(nilContext) })
	checkRotation("Abort after a failed Abort", rotationDiscardRetry, true)
	if err := r.Abort(ctx); err != nil {
		t.Fatalf("Abort after the refused call: %v", err)
	}

	// A replenishment keeps its keys and stays pending.
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	checkBatch := func(step string, wantState replenishmentState) {
		t.Helper()
		batch.mu.Lock()
		state, keys := batch.state, len(batch.keys)
		batch.mu.Unlock()
		if state != wantState || keys != 2 {
			t.Fatalf("%s: replenishment state %d with %d keys; want %d with 2", step, state, keys, wantState)
		}
		if m.PendingReplenishment() != batch {
			t.Fatalf("%s: the replenishment is not the pending one", step)
		}
		if _, _, err := batch.keys[0].Private(); err != nil {
			t.Fatalf("%s: a key of the batch: %v", step, err)
		}
	}
	refusedForNilContext(t, "Commit of a prepared replenishment", backend, func() error { return batch.Commit(nilContext) })
	checkBatch("Commit of a prepared replenishment", replenishmentPrepared)
	replenishUnknown := errors.New("replenish outcome unknown")
	backend.mu.Lock()
	backend.replenishErr = replenishUnknown
	backend.mu.Unlock()
	if err := batch.Commit(ctx); err != replenishUnknown {
		t.Fatalf("Commit = %v, want the backend's error as it is", err)
	}
	backend.mu.Lock()
	backend.replenishErr = nil
	backend.mu.Unlock()
	refusedForNilContext(t, "Commit after a failed Commit", backend, func() error { return batch.Commit(nilContext) })
	checkBatch("Commit after a failed Commit", replenishmentRetry)
	if err := batch.Commit(ctx); err != nil {
		t.Fatalf("Commit after the refused calls: %v", err)
	}

	// A retirement refused for its context leaves the grace epoch served.
	second, err := m.PrepareRotation(testParams(2), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := second.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	if m.PreviousID() != first {
		t.Fatal("the first epoch is not the grace epoch")
	}
	checkGrace := func(step string, wantRetry bool) {
		t.Helper()
		m.mu.Lock()
		previous := m.previous
		m.mu.Unlock()
		if previous == nil || previous.retiring || previous.retired || previous.retireRetry != wantRetry {
			t.Fatalf("%s: the grace epoch changed", step)
		}
		if m.PreviousID() != first {
			t.Fatalf("%s: the grace epoch is not the first epoch", step)
		}
	}
	refusedForNilContext(t, "RetirePrevious", backend, func() error { return m.RetirePrevious(nilContext) })
	checkGrace("RetirePrevious", false)
	if err := m.WithSignedPreKey(first, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Fatalf("the grace epoch after a refused RetirePrevious: %v", err)
	}
	retireFailed := errors.New("retire failed")
	backend.mu.Lock()
	backend.retireErr = retireFailed
	backend.mu.Unlock()
	if err := m.RetirePrevious(ctx); err != retireFailed {
		t.Fatalf("RetirePrevious = %v, want the backend's error as it is", err)
	}
	backend.mu.Lock()
	backend.retireErr = nil
	backend.mu.Unlock()
	refusedForNilContext(t, "RetirePrevious after a failed one", backend, func() error { return m.RetirePrevious(nilContext) })
	checkGrace("RetirePrevious after a failed one", true)
	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatalf("RetirePrevious after the refused calls: %v", err)
	}
	if m.PreviousID() != (ake.SignedPreKeyID{}) {
		t.Fatal("the grace epoch was not retired")
	}

	// Where there is nothing to act on, the missing context is still what
	// the error reports.
	refusedForNilContext(t, "RetirePrevious without a grace epoch", backend, func() error { return m.RetirePrevious(nilContext) })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	refusedForNilContext(t, "RetirePrevious of a closed Manager", backend, func() error { return m.RetirePrevious(nilContext) })
}

// The operations checked above are every exported method of this package
// that takes a context.
func TestEveryMethodWithAContextIsKnown(t *testing.T) {
	contextType := reflect.TypeOf((*context.Context)(nil)).Elem()
	var got []string
	for _, receiver := range []any{
		(*Manager)(nil), (*Rotation)(nil), (*Replenishment)(nil), (*PrivateOneTimePreKey)(nil),
		(*PrivateEpoch)(nil), (*PrivateReplenishment)(nil), (*PublicEpoch)(nil),
	} {
		typ := reflect.TypeOf(receiver)
		for i := range typ.NumMethod() {
			method := typ.Method(i)
			for in := 1; in < method.Type.NumIn(); in++ {
				if method.Type.In(in) == contextType {
					got = append(got, typ.Elem().Name()+"."+method.Name)
					break
				}
			}
		}
	}
	sort.Strings(got)
	want := "Manager.RetirePrevious Replenishment.Commit Rotation.Abort Rotation.Publish Rotation.Stage"
	if strings.Join(got, " ") != want {
		t.Fatalf("methods that take a context = %q, want %q", strings.Join(got, " "), want)
	}
}

// PendingRotation and PendingReplenishment read what PrepareRotation,
// PrepareReplenishment, Abort, Publish and Commit write, so they are safe to
// call while operations begin and end on another goroutine. Under the race
// detector this test fails if either accessor reads without the Manager's
// lock.
func TestPendingAccessorsDuringOperations(t *testing.T) {
	_, _, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	problems := make(chan string, 4)
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if r := m.PendingRotation(); r != nil && r.Public().ID == (ake.SignedPreKeyID{}) {
					problems <- "PendingRotation returned a Rotation without an epoch"
					return
				}
				if r := m.PendingReplenishment(); r != nil && r.EpochID() == (ake.SignedPreKeyID{}) {
					problems <- "PendingReplenishment returned a Replenishment without an epoch"
					return
				}
			}
		}()
	}

	var failure string
	for i := 1; i <= 20 && failure == ""; i++ {
		rotation, err := m.PrepareRotation(testParams(i), 1)
		if err != nil {
			failure = "PrepareRotation: " + err.Error()
			break
		}
		if got := m.PendingRotation(); got != rotation {
			failure = "PendingRotation is not the Rotation PrepareRotation returned"
		}
		if err := rotation.Abort(context.Background()); err != nil {
			failure = "Abort of the rotation: " + err.Error()
			break
		}
		batch, err := m.PrepareReplenishment(1)
		if err != nil {
			failure = "PrepareReplenishment: " + err.Error()
			break
		}
		if got := m.PendingReplenishment(); got != batch {
			failure = "PendingReplenishment is not the Replenishment PrepareReplenishment returned"
		}
		if i%2 == 0 {
			err = batch.Commit(context.Background())
		} else {
			err = batch.Abort()
		}
		if err != nil {
			failure = "resolving the replenishment: " + err.Error()
		}
	}
	// The readers are stopped before the test can fail, so that no goroutine
	// is left reading a Manager the test has finished with.
	close(stop)
	readers.Wait()
	close(problems)
	if failure != "" {
		t.Fatal(failure)
	}
	for problem := range problems {
		t.Fatal(problem)
	}
	if m.PendingRotation() != nil || m.PendingReplenishment() != nil {
		t.Fatal("an operation is pending after every one was resolved")
	}
}
