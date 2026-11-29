// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// A RetirePrevious whose Backend.Retire fails leaves the grace epoch closed
// to handshakes without a gap: from the moment the backend was called, no
// WithSignedPreKey that begins is served the epoch, during the call, while
// RetirePrevious returns the error, and afterwards until a retirement
// succeeds. The backend may have retired the epoch and tombstoned its
// one-time prekeys before it failed, so a handshake served in between would
// run against keys the store has given up.
//
// RetirePrevious marks the epoch for the retry in the same critical section
// in which it ends the call in progress. A mark set in a later one, after
// the Manager's lock was released and taken again, leaves an instant in
// which the epoch is neither being retired nor waiting for the retry, and
// calls that run beside the retirement are served in it. The test runs
// such calls from six goroutines through the first failing retirement of
// many Managers: the instant is short, and one Manager seldom shows it.
func TestFailedRetirementServesTheGraceEpochToNoCallBegunAfterTheBackendWasCalled(t *testing.T) {
	const trials = 800
	var served, calls atomic.Int64
	for range trials {
		id, err := ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		backend := new(memoryBackend)
		m, err := NewManager(id, backend, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, grace := stageAndPublish(t, m, testParams(0), 1)
		_, _ = stageAndPublish(t, m, testParams(1), 1)
		var entered, stop atomic.Bool
		var running atomic.Int64
		backend.mu.Lock()
		backend.retireErr = errBackend
		backend.retireHook = func() { entered.Store(true) }
		backend.mu.Unlock()
		var wg sync.WaitGroup
		for range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stop.Load() {
					// Read before the call begins: a call counted here began
					// after the backend was called.
					after := entered.Load()
					running.Add(1)
					err := m.WithSignedPreKey(grace.ID, func(*ake.SignedPreKeyPair) error { return nil })
					if after {
						calls.Add(1)
						if err == nil {
							served.Add(1)
						}
					}
				}
			}()
		}
		for running.Load() < 200 {
			runtime.Gosched()
		}
		if err := m.RetirePrevious(context.Background()); err == nil {
			t.Fatal("RetirePrevious returned nil, and its backend failed")
		}
		for range 50 {
			runtime.Gosched()
		}
		stop.Store(true)
		wg.Wait()
		backend.mu.Lock()
		backend.retireErr = nil
		backend.retireHook = nil
		backend.mu.Unlock()
		if err := m.RetirePrevious(context.Background()); err != nil {
			t.Fatalf("the retry of the retirement: %v", err)
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
		id.Zero()
	}
	t.Logf("%d first failing retirements, %d WithSignedPreKey calls begun after the backend was called, %d served", trials, calls.Load(), served.Load())
	if calls.Load() == 0 {
		t.Error("no WithSignedPreKey began after a backend was called: the test examined nothing")
	}
	if served.Load() != 0 {
		t.Errorf("the grace epoch was served to %d calls that began after its retirement had reached the backend", served.Load())
	}
}
