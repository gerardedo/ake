// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// retireSequenceBackend fails the first Retire, holds the second until
// release is closed, and lets every later one through at once. It counts
// the calls that began while another was running.
type retireSequenceBackend struct {
	*memoryBackend
	calls    atomic.Int32
	running  atomic.Int32
	overlaps atomic.Int32
	entered  chan struct{}
	release  chan struct{}
}

func (b *retireSequenceBackend) Retire(ctx context.Context, id ake.SignedPreKeyID) error {
	if b.running.Add(1) > 1 {
		b.overlaps.Add(1)
	}
	defer b.running.Add(-1)
	switch b.calls.Add(1) {
	case 1:
		return errBackend
	case 2:
		close(b.entered)
		<-b.release
	}
	return b.memoryBackend.Retire(ctx, id)
}

// A RetirePrevious begun while a failed one is returning owns the
// retirement until it returns, as any other does: a third RetirePrevious,
// Close and PrepareReplenishment return ErrBusy, the backend sees one call
// at a time, and the held retirement completes. This is the retry pattern
// the documentation gives, run by a second worker. The hook starts that
// retry after the failed call has released the Manager's lock and before it
// returns, the point at which work left to the failed call's return could
// undo the retry's mark, so every run reaches it.
func TestRetirementRetriedAsAFailedOneReturnsStaysExclusive(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	b := &retireSequenceBackend{
		memoryBackend: backend,
		entered:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	m.backend = newManagerBackend(b)

	type outcome struct {
		err      error
		panicked any
	}
	retry := make(chan outcome, 1)
	m.retireFailed = func() {
		go func() {
			var o outcome
			defer func() {
				o.panicked = recover()
				retry <- o
			}()
			o.err = m.RetirePrevious(context.Background())
		}()
		select {
		case <-b.entered:
		case o := <-retry:
			t.Fatalf("the retry returned before it reached the backend: %v, panic %v", o.err, o.panicked)
		}
	}
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("first RetirePrevious = %v, want the backend's error", err)
	}

	// The retry is held inside Backend.Retire from here on.
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrBusy) {
		t.Errorf("RetirePrevious during the retry = %v, want ErrBusy", err)
	}
	if err := m.Close(); !errors.Is(err, ErrBusy) {
		t.Errorf("Close during the retry = %v, want ErrBusy", err)
	}
	if r, err := m.PrepareReplenishment(1); !errors.Is(err, ErrBusy) {
		if r != nil {
			_ = r.Abort()
		}
		t.Errorf("PrepareReplenishment during the retry = %v, want ErrBusy", err)
	}
	close(b.release)
	o := <-retry
	if o.panicked != nil {
		t.Errorf("the retry panicked: %v", o.panicked)
	}
	if o.err != nil {
		t.Errorf("the retry = %v, want nil", o.err)
	}
	if n := b.overlaps.Load(); n != 0 {
		t.Errorf("%d Backend.Retire calls began while another was running", n)
	}
	if n := b.calls.Load(); n != 2 {
		t.Errorf("Backend.Retire called %d times, want 2", n)
	}
	if t.Failed() {
		return
	}
	if got := m.PreviousID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("PreviousID after the retry = %v, want the zero id", got)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close after the retry = %v", err)
	}
}
