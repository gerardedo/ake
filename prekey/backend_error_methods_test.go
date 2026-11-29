// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"testing"
)

// methodsError is an error of a Backend's whose Error, Is and Unwrap run
// hook first: the backend's code, which the Manager may run when it
// inspects the error.
type methodsError struct{ hook func() }

func (e *methodsError) Error() string        { e.hook(); return "backend failed" }
func (e *methodsError) Is(target error) bool { e.hook(); return false }
func (e *methodsError) Unwrap() error        { e.hook(); return nil }

// The errors a Backend returns are the backend's code, which the Manager,
// a Rotation and a Replenishment run, if at all, with none of their locks
// held. For each Backend method, an error whose methods read the Manager,
// the Rotation and the Replenishment back does not block the call, which
// returns that error; and an error whose methods panic is returned, or its
// panic passed on, with the Manager left usable: the accessors return, and
// the same call against a backend that succeeds then completes, up to a
// Close that succeeds.
func TestBackendErrorWhoseMethodsReadBackOrPanicLeavesTheManagerUsable(t *testing.T) {
	_, backend, m := newTestManager(t)
	var rotation *Rotation
	var batch *Replenishment
	readBack := func() {
		_ = m.CurrentID()
		_ = m.PreviousID()
		_ = m.PendingRotation()
		_ = m.PendingReplenishment()
		if rotation != nil {
			_ = rotation.Public()
		}
		if batch != nil {
			_ = batch.Public()
			_ = batch.EpochID()
		}
	}
	reading := &methodsError{readBack}
	panicking := &methodsError{func() { panic("backend error method") }}

	// fail makes the backend method that set points at return each error in
	// turn, then nothing, and calls call each time.
	fail := func(what string, set *error, call func() error) {
		t.Helper()
		for _, backendErr := range []*methodsError{reading, panicking} {
			*set = backendErr
			panicked, err := returnsInTime(t, what+" with a backend error whose methods run caller code", call)
			switch {
			case panicked != nil && (panicked != "backend error method" || backendErr != panicking):
				t.Fatalf("%s panicked with %v", what, panicked)
			case panicked == nil && err != error(backendErr):
				t.Fatalf("%s = %v, want the backend's error as it is", what, err)
			}
			_, _ = returnsInTime(t, "the accessors after "+what, func() error { readBack(); return nil })
		}
		*set = nil
		if _, err := returnsInTime(t, what+" against a backend that succeeds", call); err != nil {
			t.Fatalf("%s against a backend that succeeds = %v", what, err)
		}
	}
	ctx := t.Context()

	var err error
	if rotation, err = m.PrepareRotation(testParams(0), 1); err != nil {
		t.Fatal(err)
	}
	fail("Stage", &backend.stageErr, func() error { return rotation.Stage(ctx) })
	fail("Publish", &backend.publishErr, func() error { return rotation.Publish(ctx) })

	if rotation, err = m.PrepareRotation(testParams(1), 1); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	fail("Abort", &backend.discardErr, func() error { return rotation.Abort(ctx) })

	stageAndPublish(t, m, testParams(2), 1)
	rotation = nil
	fail("RetirePrevious", &backend.retireErr, func() error { return m.RetirePrevious(ctx) })

	if batch, err = m.PrepareReplenishment(1); err != nil {
		t.Fatal(err)
	}
	fail("Commit", &backend.replenishErr, func() error { return batch.Commit(ctx) })

	if _, err := returnsInTime(t, "Close", m.Close); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
}
