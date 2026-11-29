// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// heldBackend holds the first call of one method until the test releases it,
// and counts every call that reaches any method while it does. It holds no
// lock of its own while it waits, so a second call that the Manager lets
// through is counted and answered, not blocked.
type heldBackend struct {
	*memoryBackend
	method  string
	entered chan struct{}
	release chan struct{}
	held    atomic.Bool
	during  atomic.Int32
}

var errReachedBackend = errors.New("a second call reached the backend")

func holdBackend(m *Manager, memory *memoryBackend, method string) *heldBackend {
	b := &heldBackend{memoryBackend: memory, method: method, entered: make(chan struct{}), release: make(chan struct{})}
	m.backend = newManagerBackend(b)
	return b
}

// enter reports whether the call may go on to the backend's own method.
func (b *heldBackend) enter(method string) error {
	if method == b.method && b.held.CompareAndSwap(false, true) {
		close(b.entered)
		<-b.release
		return nil
	}
	select {
	case <-b.release:
		return nil
	default:
	}
	b.during.Add(1)
	return errReachedBackend
}

func (b *heldBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	if err := b.enter("Stage"); err != nil {
		return err
	}
	return b.memoryBackend.Stage(ctx, p)
}

func (b *heldBackend) Publish(ctx context.Context, p PublicEpoch) error {
	if err := b.enter("Publish"); err != nil {
		return err
	}
	return b.memoryBackend.Publish(ctx, p)
}

func (b *heldBackend) Discard(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := b.enter("Discard"); err != nil {
		return err
	}
	return b.memoryBackend.Discard(ctx, id)
}

func (b *heldBackend) Retire(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := b.enter("Retire"); err != nil {
		return err
	}
	return b.memoryBackend.Retire(ctx, id)
}

func (b *heldBackend) Replenish(ctx context.Context, batch *PrivateReplenishment) error {
	if err := b.enter("Replenish"); err != nil {
		return err
	}
	return b.memoryBackend.Replenish(ctx, batch)
}

// While one call of a Rotation, a Replenishment or a retirement is inside the
// backend, every other call on the same object is refused with ErrBusy and
// does not reach the backend: one Manager makes one Backend call at a time.
// The call that was inside the backend then finishes as if nothing had been
// tried.
func TestCallDuringABackendCallIsRefusedAsBusy(t *testing.T) {
	ctx := context.Background()
	type attempt struct {
		name string
		call func() error
	}
	rotationCalls := func(r *Rotation) []attempt {
		return []attempt{
			{"Stage", func() error { return r.Stage(ctx) }},
			{"Publish", func() error { return r.Publish(ctx) }},
			{"Abort", func() error { return r.Abort(ctx) }},
		}
	}
	for _, tc := range []struct {
		name   string
		method string
		// begin prepares the Manager and returns the call to hold inside
		// the backend and the calls to try while it is held.
		begin func(t *testing.T, m *Manager) (first func() error, during []attempt)
		// after checks the Manager once the held call has returned.
		after func(t *testing.T, m *Manager)
	}{
		{
			name: "Rotation.Stage", method: "Stage",
			begin: func(t *testing.T, m *Manager) (func() error, []attempt) {
				r, err := m.PrepareRotation(testParams(0), 1)
				if err != nil {
					t.Fatal(err)
				}
				return func() error { return r.Stage(ctx) }, rotationCalls(r)
			},
			after: func(t *testing.T, m *Manager) {
				if err := m.PendingRotation().Publish(ctx); err != nil {
					t.Fatalf("Publish after the held Stage: %v", err)
				}
			},
		},
		{
			name: "Rotation.Publish", method: "Publish",
			begin: func(t *testing.T, m *Manager) (func() error, []attempt) {
				r, err := m.PrepareRotation(testParams(0), 1)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.Stage(ctx); err != nil {
					t.Fatal(err)
				}
				return func() error { return r.Publish(ctx) }, rotationCalls(r)
			},
			after: func(t *testing.T, m *Manager) {
				if m.CurrentID().IsZero() || m.PendingRotation() != nil {
					t.Fatal("the held Publish did not activate its epoch")
				}
			},
		},
		{
			name: "Rotation.Abort", method: "Discard",
			begin: func(t *testing.T, m *Manager) (func() error, []attempt) {
				r, err := m.PrepareRotation(testParams(0), 1)
				if err != nil {
					t.Fatal(err)
				}
				if err := r.Stage(ctx); err != nil {
					t.Fatal(err)
				}
				return func() error { return r.Abort(ctx) }, rotationCalls(r)
			},
			after: func(t *testing.T, m *Manager) {
				if !m.CurrentID().IsZero() || m.PendingRotation() != nil {
					t.Fatal("the held Abort did not release its candidate")
				}
			},
		},
		{
			name: "Replenishment.Commit", method: "Replenish",
			begin: func(t *testing.T, m *Manager) (func() error, []attempt) {
				_, _ = stageAndPublish(t, m, testParams(0), 1)
				batch, err := m.PrepareReplenishment(2)
				if err != nil {
					t.Fatal(err)
				}
				return func() error { return batch.Commit(ctx) }, []attempt{
					{"Commit", func() error { return batch.Commit(ctx) }},
					{"Abort", batch.Abort},
				}
			},
			after: func(t *testing.T, m *Manager) {
				if m.PendingReplenishment() != nil {
					t.Fatal("the held Commit did not finish its batch")
				}
			},
		},
		{
			name: "Manager.RetirePrevious", method: "Retire",
			begin: func(t *testing.T, m *Manager) (func() error, []attempt) {
				_, _ = stageAndPublish(t, m, testParams(0), 1)
				_, _ = stageAndPublish(t, m, testParams(1), 1)
				return func() error { return m.RetirePrevious(ctx) }, []attempt{
					{"RetirePrevious", func() error { return m.RetirePrevious(ctx) }},
					{"PrepareReplenishment", func() error { _, err := m.PrepareReplenishment(1); return err }},
					{"Close", m.Close},
				}
			},
			after: func(t *testing.T, m *Manager) {
				if !m.PreviousID().IsZero() {
					t.Fatal("the held RetirePrevious did not retire the grace epoch")
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, memory, m := newTestManager(t)
			first, during := tc.begin(t, m)
			held := holdBackend(m, memory, tc.method)
			done := make(chan error, 1)
			go func() { done <- first() }()
			// The call to hold either reaches the backend or returns: one
			// that returns without a backend call leaves nothing to hold,
			// and waiting for it to enter would last until the test's
			// timeout.
			select {
			case <-held.entered:
			case err := <-done:
				t.Fatalf("%s = %s without a call of the backend's %s: there is no call to hold, and the test tries nothing", tc.name, errorText(err), tc.method)
			}

			var problems []string
			for _, a := range during {
				// A call that was let through has changed the object, and
				// what the next one returns says nothing more.
				if len(problems) > 0 {
					break
				}
				// Twice: a refused call must leave the object refusing.
				for range 2 {
					if err := a.call(); !errors.Is(err, ErrBusy) {
						problems = append(problems, a.name+" = "+errorText(err)+", want ErrBusy")
					}
				}
			}
			reached := held.during.Load()
			close(held.release)
			err := <-done
			for _, problem := range problems {
				t.Errorf("during %s: %s", tc.name, problem)
			}
			if reached != 0 {
				t.Errorf("during %s: %d further calls reached the backend", tc.name, reached)
			}
			if t.Failed() {
				return
			}
			if err != nil {
				t.Fatalf("%s, held inside the backend while other calls were refused: %v", tc.name, err)
			}
			tc.after(t, m)
		})
	}
}

// A Publish that succeeded finishes by changing the Rotation and the Manager,
// each under its own lock, while other goroutines call the Rotation and read
// the Manager. Under the race detector this test fails if either is changed
// without its lock.
func TestPublishFinishesUnderBothLocks(t *testing.T) {
	ctx := context.Background()
	_, _, m := newTestManager(t)
	for i := range 8 {
		if !m.PreviousID().IsZero() {
			if err := m.RetirePrevious(ctx); err != nil {
				t.Fatal(err)
			}
		}
		r, err := m.PrepareRotation(testParams(i), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Stage(ctx); err != nil {
			t.Fatal(err)
		}

		stop := make(chan struct{})
		var probes sync.WaitGroup
		var rotationCalls, managerReads atomic.Int64
		unexpected := make(chan error, 1)
		probes.Add(2)
		go func() {
			defer probes.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A staged, publishing or published Rotation refuses Stage
				// after reading its state, without a backend call.
				if err := r.Stage(ctx); !errors.Is(err, ErrInvalidState) && !errors.Is(err, ErrBusy) {
					select {
					case unexpected <- err:
					default:
					}
					return
				}
				rotationCalls.Add(1)
			}
		}()
		go func() {
			defer probes.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _, _ = m.CurrentID(), m.PreviousID(), m.PendingRotation()
				managerReads.Add(1)
			}
		}()
		// Both probes have run before the Publish and run again after it.
		waitPast := func(rotation, manager int64) {
			for rotationCalls.Load() <= rotation || managerReads.Load() <= manager {
				select {
				case err := <-unexpected:
					close(stop)
					probes.Wait()
					t.Fatalf("Stage of a staged Rotation = %v, want ErrInvalidState or ErrBusy", err)
				default:
					runtime.Gosched()
				}
			}
		}
		waitPast(0, 0)
		publishErr := r.Publish(ctx)
		// A call that had read before the Publish finished may still be
		// counted once, so each probe is waited for twice.
		waitPast(rotationCalls.Load()+1, managerReads.Load()+1)
		close(stop)
		probes.Wait()
		if publishErr != nil {
			t.Fatal(publishErr)
		}
		if m.CurrentID() != r.Public().ID || m.PendingRotation() != nil {
			t.Fatal("the published epoch is not the current one")
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return "nil"
	}
	return err.Error()
}
