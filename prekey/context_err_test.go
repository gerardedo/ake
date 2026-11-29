// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"testing"
	"time"
)

// callerContext is a caller's context whose Err runs err first.
type callerContext struct {
	context.Context
	err func()
}

func (c callerContext) Err() error {
	c.err()
	return c.Context.Err()
}

// returnsInTime runs call on another goroutine and returns what it panicked
// with, or nil. It fails the test when call has not returned within a
// deadline, as a call blocked on a lock its caller's code left held does
// not.
func returnsInTime(t *testing.T, what string, call func() error) (panicked any, err error) {
	t.Helper()
	type result struct {
		panicked any
		err      error
	}
	done := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			r.panicked = recover()
			done <- r
		}()
		r.err = call()
	}()
	select {
	case r := <-done:
		return r.panicked, r.err
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not return: a lock is held", what)
		return nil, nil
	}
}

// The Err method of a context is the caller's code, which the Manager, a
// Rotation and a Replenishment call with none of their locks held. On every
// method that takes a context, one whose Err reads the Manager, the
// Rotation and the Replenishment does not block the call, and one whose
// Err panics leaves them as they were: the same call with a context that
// reads them back then succeeds, and the accessors return.
func TestContextErrThatReadsBackOrPanicsLeavesEveryMethodUsable(t *testing.T) {
	_, _, m := newTestManager(t)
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
	reading := callerContext{t.Context(), readBack}
	panicking := callerContext{t.Context(), func() { panic("ctx.Err") }}
	both := func(what string, call func(context.Context) error) {
		t.Helper()
		if panicked, _ := returnsInTime(t, what+" with a context whose Err panics", func() error { return call(panicking) }); panicked != "ctx.Err" {
			t.Fatalf("%s with a context whose Err panics recovered %v, want the context's panic", what, panicked)
		}
		if _, err := returnsInTime(t, what+" with a context whose Err reads the Manager", func() error { return call(reading) }); err != nil {
			t.Fatalf("%s with a context whose Err reads the Manager = %v, want nil", what, err)
		}
		_, _ = returnsInTime(t, "the accessors after "+what, func() error { readBack(); return nil })
	}

	var err error
	if rotation, err = m.PrepareRotation(testParams(0), 1); err != nil {
		t.Fatal(err)
	}
	both("Stage", rotation.Stage)
	both("Publish", rotation.Publish)

	// An Abort that makes no backend call, and one that calls Discard.
	if rotation, err = m.PrepareRotation(testParams(1), 1); err != nil {
		t.Fatal(err)
	}
	both("Abort before a Stage", rotation.Abort)
	if rotation, err = m.PrepareRotation(testParams(1), 1); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Stage(t.Context()); err != nil {
		t.Fatal(err)
	}
	both("Abort after a Stage", rotation.Abort)

	// A grace epoch to retire, and a batch to commit.
	stageAndPublish(t, m, testParams(2), 1)
	rotation = nil
	both("RetirePrevious", m.RetirePrevious)
	if batch, err = m.PrepareReplenishment(1); err != nil {
		t.Fatal(err)
	}
	both("Commit", batch.Commit)
}
