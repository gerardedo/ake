// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
)

// copyOf returns a copy of *p, made as a caller's code makes one by
// dereferencing. It is generic so that go vet's copylocks check, which
// reports such a copy in a caller's code, has no lock type to report here.
func copyOf[T any](p *T) *T { c := *p; return &c }

// withinAMinute runs call and fails the test if it has not returned within
// a minute, as a call that waits for a lock copied while held would not.
func withinAMinute(t *testing.T, what string, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatalf("%s has not returned after a minute", what)
	}
}

// backendCalls returns the number of calls the backend has received.
func backendCalls(b *memoryBackend) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.events)
}

// A copy of a Rotation is refused in every state the original can be
// copied in, also while a call on the original holds its lock: Stage,
// Publish and Abort return ErrInvalidState, Public returns an empty epoch,
// the backend is not called, and the original keeps its keys and its place
// as the pending Rotation, so it stages and publishes afterwards.
func TestCopiedRotationIsRefusedAndTheOriginalKeepsWorking(t *testing.T) {
	ctx := context.Background()
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	public := r.Public()
	refused := func(when string, c *Rotation, pending *Rotation) {
		t.Helper()
		calls := backendCalls(backend)
		withinAMinute(t, "a call on a copy of a Rotation "+when, func() {
			for name, call := range map[string]func(context.Context) error{"Abort": c.Abort, "Stage": c.Stage, "Publish": c.Publish} {
				if err := call(ctx); !errors.Is(err, ErrInvalidState) {
					t.Errorf("%s on a copy of a Rotation %s = %v, want ErrInvalidState", name, when, err)
				}
			}
			if got := c.Public(); got.ID != (ake.SignedPreKeyID{}) || len(got.OneTimePreKeys) != 0 {
				t.Errorf("Public on a copy of a Rotation %s = %v, want an empty epoch", when, got.ID)
			}
		})
		if got := backendCalls(backend); got != calls {
			t.Errorf("calls on a copy of a Rotation %s reached the backend %d times", when, got-calls)
		}
		if m.PendingRotation() != pending {
			t.Errorf("calls on a copy of a Rotation %s changed the pending Rotation", when)
		}
	}

	refused("that was prepared", copyOf(r), r)
	r.mu.Lock()
	locked := copyOf(r)
	r.mu.Unlock()
	refused("made while its lock was held", locked, r)
	if got := r.Public(); got.ID != public.ID || len(got.OneTimePreKeys) != len(public.OneTimePreKeys) {
		t.Fatalf("Public on the original after calls on its copies = %v, want %v", got.ID, public.ID)
	}
	if err := r.Stage(ctx); err != nil {
		t.Fatalf("Stage on the original after calls on its copies: %v", err)
	}
	refused("that was staged", copyOf(r), r)
	if err := r.Publish(ctx); err != nil {
		t.Fatalf("Publish on the original after calls on its copies: %v", err)
	}
	if m.CurrentID() != public.ID {
		t.Fatalf("CurrentID after the original published = %v, want %v", m.CurrentID(), public.ID)
	}
	refused("that was published", copyOf(r), nil)
	if err := m.WithSignedPreKey(public.ID, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Errorf("WithSignedPreKey on the epoch the original published: %v", err)
	}
}

// A copy of a Replenishment is refused in every state the original can be
// copied in, also while a call on the original holds its lock: Commit and
// Abort return ErrInvalidState, EpochID returns the zero id and Public nil,
// the backend is not called, and the original keeps its keys and its place
// as the pending Replenishment, so it commits afterwards.
func TestCopiedReplenishmentIsRefusedAndTheOriginalKeepsWorking(t *testing.T) {
	ctx := context.Background()
	_, backend, m := newTestManager(t)
	stageAndPublish(t, m, testParams(0), 1)
	r, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(when string, c *Replenishment, pending *Replenishment) {
		t.Helper()
		calls := backendCalls(backend)
		withinAMinute(t, "a call on a copy of a Replenishment "+when, func() {
			if err := c.Abort(); !errors.Is(err, ErrInvalidState) {
				t.Errorf("Abort on a copy of a Replenishment %s = %v, want ErrInvalidState", when, err)
			}
			if err := c.Commit(ctx); !errors.Is(err, ErrInvalidState) {
				t.Errorf("Commit on a copy of a Replenishment %s = %v, want ErrInvalidState", when, err)
			}
			if c.EpochID() != (ake.SignedPreKeyID{}) || c.Public() != nil {
				t.Errorf("the accessors of a copy of a Replenishment %s return its batch", when)
			}
		})
		if got := backendCalls(backend); got != calls {
			t.Errorf("calls on a copy of a Replenishment %s reached the backend %d times", when, got-calls)
		}
		if m.PendingReplenishment() != pending {
			t.Errorf("calls on a copy of a Replenishment %s changed the pending Replenishment", when)
		}
	}

	refused("that was prepared", copyOf(r), r)
	r.mu.Lock()
	locked := copyOf(r)
	r.mu.Unlock()
	refused("made while its lock was held", locked, r)
	if err := r.Commit(ctx); err != nil {
		t.Fatalf("Commit on the original after calls on its copies: %v", err)
	}
	backend.mu.Lock()
	_, committed := backend.replenished[r.batchID]
	backend.mu.Unlock()
	if !committed {
		t.Fatal("the backend holds no batch the original committed")
	}
	refused("that was committed", copyOf(r), nil)
}

// A copy of a Manager is refused in every state the original can be copied
// in, also while a call on the original holds its lock and while a callback
// of the original's uses an epoch: PrepareRotation, PrepareReplenishment,
// WithSignedPreKey, RetirePrevious and Close return the error the
// documentation of Manager and of Close names, the accessors return zero
// values, and neither the backend, nor the clock, nor the callback is
// called. Close on a copy scrubs nothing: the original still hands out
// signed prekeys that make a bundle, retires its grace epoch and closes.
func TestCopiedManagerIsRefusedAndTheOriginalKeepsServing(t *testing.T) {
	text := foldedComments(t, "manager.go")
	named := func(pattern string) string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if found == nil || documentedErrors[found[1]] == nil {
			t.Fatalf("manager.go has no sentence of the form %s that names an error this test knows", pattern)
		}
		return found[1]
	}
	want := named(`PrepareRotation, PrepareReplenishment, WithSignedPreKey, RetirePrevious and Close on it return (\w+) for arguments that pass the checks returning ake\.ErrUsage`)
	if closeOnACopy := named(`On a copy of the Manager, Close returns (\w+) and scrubs nothing`); closeOnACopy != want {
		t.Fatalf("the documentation of Manager names %s and that of Close names %s for Close on a copy", want, closeOnACopy)
	}
	ctx := context.Background()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := new(memoryBackend)
	var clockMu sync.Mutex
	clockCalls := 0
	m, err := NewManager(id, backend, nil, WithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		clockCalls++
		return time.Now()
	}))
	if err != nil {
		t.Fatal(err)
	}
	clockRead := func() int {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clockCalls
	}
	_, previous := stageAndPublish(t, m, testParams(0), 1)
	_, current := stageAndPublish(t, m, testParams(1), 1)

	refused := func(when string, c *Manager) {
		t.Helper()
		calls, clock := backendCalls(backend), clockRead()
		pending := m.PendingReplenishment()
		used := false
		withinAMinute(t, "a call on a copy of a Manager "+when, func() {
			_, prepareErr := c.PrepareRotation(testParams(9), 1)
			_, replenishErr := c.PrepareReplenishment(1)
			for name, err := range map[string]error{
				"PrepareRotation":      prepareErr,
				"PrepareReplenishment": replenishErr,
				"WithSignedPreKey": c.WithSignedPreKey(current.ID, func(*ake.SignedPreKeyPair) error {
					used = true
					return nil
				}),
				"RetirePrevious": c.RetirePrevious(ctx),
				"Close":          c.Close(),
			} {
				if !matchesExactly(err, want) {
					t.Errorf("%s on a copy of a Manager %s = %v; the documentation names %s", name, when, err, want)
				}
			}
			if c.CurrentID() != (ake.SignedPreKeyID{}) || c.PreviousID() != (ake.SignedPreKeyID{}) || c.PendingRotation() != nil || c.PendingReplenishment() != nil {
				t.Errorf("the accessors of a copy of a Manager %s return its state", when)
			}
		})
		if used {
			t.Errorf("WithSignedPreKey on a copy of a Manager %s called its callback", when)
		}
		if got := backendCalls(backend); got != calls {
			t.Errorf("calls on a copy of a Manager %s reached the backend %d times", when, got-calls)
		}
		if got := clockRead(); got != clock {
			t.Errorf("calls on a copy of a Manager %s read the clock %d times", when, got-clock)
		}
		if m.CurrentID() != current.ID || m.PreviousID() != previous.ID || m.PendingReplenishment() != pending {
			t.Errorf("calls on a copy of a Manager %s changed the original", when)
		}
	}
	makesABundle := func(epoch ake.SignedPreKeyID) {
		t.Helper()
		err := m.WithSignedPreKey(epoch, func(spk *ake.SignedPreKeyPair) error {
			_, err := ake.NewBundle(id, spk)
			return err
		})
		if err != nil {
			t.Errorf("the original's signed prekey %s after calls on its copies: %v", epoch, err)
		}
	}

	refused("that serves two epochs", copyOf(m))
	m.mu.Lock()
	locked := copyOf(m)
	m.mu.Unlock()
	refused("made while its lock was held", locked)
	inUse := make(chan *Manager)
	release, returned := make(chan struct{}), make(chan error)
	go func() {
		returned <- m.WithSignedPreKey(current.ID, func(*ake.SignedPreKeyPair) error {
			inUse <- copyOf(m)
			<-release
			return nil
		})
	}()
	refused("made while a callback used an epoch", <-inUse)
	close(release)
	if err := <-returned; err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	refused("that holds a pending Replenishment", copyOf(m))
	if err := r.Abort(); err != nil {
		t.Fatal(err)
	}
	makesABundle(current.ID)
	makesABundle(previous.ID)

	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatalf("RetirePrevious on the original after calls on its copies: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close on the original after calls on its copies: %v", err)
	}
	if err := copyOf(m).Close(); !matchesExactly(err, want) {
		t.Errorf("Close on a copy of a closed Manager = %v; the documentation names %s", err, want)
	}
}
