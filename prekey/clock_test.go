// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"testing"
	"time"

	"edo.dev/ake"
)

// The clock of WithClock is the caller's code, and the Manager does not call
// it with its lock held: a PrepareRotation whose clock panics passes the
// panic on and leaves the Manager as it was, so that its accessors and the
// next PrepareRotation return; and a clock that reads the Manager does not
// block.
func TestClockThatPanicsOrReadsTheManagerLeavesTheManagerUsable(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	var m *Manager
	panics, reads := false, false
	m, err = NewManager(identity, new(memoryBackend), nil, WithClock(func() time.Time {
		if panics {
			panic("clock")
		}
		if reads {
			_ = m.CurrentID()
			_ = m.PendingRotation()
		}
		return time.Now()
	}))
	if err != nil {
		t.Fatal(err)
	}

	panics = true
	recovered := func() (value any) {
		defer func() { value = recover() }()
		_, _ = m.PrepareRotation(testParams(0), 1)
		return nil
	}()
	panics = false
	if recovered != "clock" {
		t.Fatalf("PrepareRotation with a clock that panics recovered %v, want the clock's panic", recovered)
	}

	done := make(chan error, 1)
	go func() {
		_ = m.CurrentID()
		reads = true
		r, err := m.PrepareRotation(testParams(0), 1)
		if err == nil {
			err = r.Abort(t.Context())
		}
		if err == nil {
			err = m.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("after the clock panicked, PrepareRotation, Abort and Close = %v, want nil", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("after the clock panicked, or with a clock that reads the Manager, the Manager's calls do not return: its lock is held")
	}
}
