// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// A signed prekey that was constructed and then scrubbed is reported as
// ake.ErrZeroed, and not as inconsistent restored state, wherever it stands:
// as the previous epoch of a restored state and as the initial epoch of
// NewManager, as it is for the current one.
func TestScrubbedPreviousOrInitialKeyIsZeroedNotRestoreState(t *testing.T) {
	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	scrubbed := func(second int) *ake.SignedPreKeyPair {
		t.Helper()
		spk, err := owner.NewSignedPreKey(testParams(second))
		if err != nil {
			t.Fatal(err)
		}
		spk.Zero()
		return spk
	}
	current, err := owner.NewSignedPreKey(testParams(2))
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()

	_, previousErr := RestoreManager(owner, new(memoryBackend), RestoreState{
		Current: current, PublishedID: current.ID(), Previous: scrubbed(1),
	})
	if !errors.Is(previousErr, ake.ErrZeroed) || errors.Is(previousErr, ErrRestoreState) {
		t.Errorf("RestoreManager with a scrubbed Previous = %v, want ake.ErrZeroed and not ErrRestoreState", previousErr)
	}
	_, initialErr := NewManager(owner, new(memoryBackend), scrubbed(1))
	if !errors.Is(initialErr, ake.ErrZeroed) || errors.Is(initialErr, ErrRestoreState) {
		t.Errorf("NewManager with a scrubbed initial pair = %v, want ake.ErrZeroed and not ErrRestoreState", initialErr)
	}
}

// A restored current epoch that is older than the stored floor, as a backup
// from before a later publication gives, is refused by the words the
// documentation quotes, with an error that matches ErrEpochRollback and
// ErrRestoreState, and not ErrEpochFuture, and prints the package prefix
// once. The way on is the floor alone: that restores a Manager with no
// epoch, whose next epoch has to be later than the floor. A floor that went
// back together with the epochs hides the rollback: the same epoch is then
// adopted.
func TestRestoredEpochOlderThanTheFloorIsRefusedAndTheFloorAloneRestores(t *testing.T) {
	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	old, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Zero()
	floor := testParams(5).Timestamp

	_, err = RestoreManager(owner, new(memoryBackend), RestoreState{Current: old, PublishedID: old.ID(), TimestampFloor: floor})
	want := "ake/prekey: inconsistent restored state: signed-prekey epoch would not advance: current epoch predates timestamp floor"
	if !errors.Is(err, ErrEpochRollback) || !errors.Is(err, ErrRestoreState) || errors.Is(err, ErrEpochFuture) || err.Error() != want {
		t.Fatalf("RestoreManager with a current epoch older than the floor = %v, want %q matching ErrEpochRollback and ErrRestoreState and not ErrEpochFuture", err, want)
	}

	m, err := RestoreManager(owner, new(memoryBackend), RestoreState{TimestampFloor: floor})
	if err != nil {
		t.Fatalf("RestoreManager with the floor and no epoch = %v", err)
	}
	if m.CurrentID() != (ake.SignedPreKeyID{}) {
		t.Fatal("a Manager restored with no epoch names a current one")
	}
	for _, second := range []int{1, 5} {
		if r, err := m.PrepareRotation(testParams(second), 1); !errors.Is(err, ErrEpochRollback) || r != nil {
			t.Errorf("PrepareRotation %d s after the base, with the floor at 5 s = %v, want ErrEpochRollback", second, err)
		}
	}
	r, err := m.PrepareRotation(testParams(6), 1)
	if err != nil {
		t.Fatalf("PrepareRotation later than the floor = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}

	rolledBack, err := RestoreManager(owner, new(memoryBackend), RestoreState{Current: old, PublishedID: old.ID(), TimestampFloor: old.Params().Timestamp})
	if err != nil || rolledBack.CurrentID() != old.ID() {
		t.Fatalf("RestoreManager with the floor of the rolled-back epoch itself = %v; want that epoch adopted", err)
	}
}

// PrepareReplenishment refuses a count above ake.MaxOneTimePreKeys as
// misuse, leaves nothing pending and does not call the backend; the largest
// count it takes is exactly that maximum.
func TestPrepareReplenishmentRefusesACountAboveTheMaximum(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := backendEvents(backend)
	replenishment, err := m.PrepareReplenishment(ake.MaxOneTimePreKeys + 1)
	if !errors.Is(err, ake.ErrUsage) || replenishment != nil {
		t.Fatalf("PrepareReplenishment(%d): a batch %v, error %v; want none and ake.ErrUsage", ake.MaxOneTimePreKeys+1, replenishment != nil, err)
	}
	if m.PendingReplenishment() != nil || backendEvents(backend) != before {
		t.Fatal("a refused count left a Replenishment pending or reached the backend")
	}
	replenishment, err = m.PrepareReplenishment(ake.MaxOneTimePreKeys)
	if err != nil {
		t.Fatalf("PrepareReplenishment(%d) = %v", ake.MaxOneTimePreKeys, err)
	}
	if got := len(replenishment.Public()); got != ake.MaxOneTimePreKeys {
		t.Fatalf("the batch holds %d one-time prekeys, want %d", got, ake.MaxOneTimePreKeys)
	}
	if err := replenishment.Abort(); err != nil {
		t.Fatal(err)
	}
}

// A context error from Abort or from Stage does not say whether the backend
// was called. An Abort refused for a context that had ended leaves Publish
// valid; an Abort whose Backend.Discard ran and reported the context returns
// the same error and leaves only Abort: Stage and Publish answer
// ErrInvalidState, which is how a caller tells the two apart. A Stage
// refused for its context and one whose Backend.Stage reported the context
// return the same error too, and after the second an Abort calls
// Backend.Discard, which it does not after the first.
func TestContextErrorFromAbortOrStageDoesNotTellWhetherTheBackendRan(t *testing.T) {
	staged := func() (*memoryBackend, *Rotation) {
		t.Helper()
		_, backend, m := newTestManager(t)
		r, err := m.PrepareRotation(testParams(0), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Stage(context.Background()); err != nil {
			t.Fatal(err)
		}
		return backend, r
	}

	// The context had ended: Discard is not called.
	backend, r := staged()
	before := backendEvents(backend)
	notCalled := r.Abort(cancelledContext())
	if backendEvents(backend) != before {
		t.Fatal("Abort with a done context called the backend")
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Errorf("Publish after an Abort that did not reach the backend = %v, want nil", err)
	}

	// Discard is called and reports the context.
	backend, r = staged()
	backend.discardErr = context.Canceled
	before = backendEvents(backend)
	called := r.Abort(context.Background())
	if backendEvents(backend) != before+1 {
		t.Fatal("Abort did not call Backend.Discard")
	}
	if notCalled != context.Canceled || called != context.Canceled {
		t.Fatalf("Abort = %v without the backend and %v with it; want context.Canceled as it is from both", notCalled, called)
	}
	if err := r.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Errorf("Publish after an Abort whose Discard reported the context = %v, want ErrInvalidState", err)
	}
	if err := r.Stage(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Errorf("Stage after an Abort whose Discard reported the context = %v, want ErrInvalidState", err)
	}
	backend.discardErr = nil
	if err := r.Abort(context.Background()); err != nil {
		t.Errorf("Abort again = %v, want nil", err)
	}

	// Stage: the same error whether or not Backend.Stage ran, and an Abort
	// afterwards that asks the backend to discard only when it did.
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	notCalled = r.Stage(cancelledContext())
	before = backendEvents(backend)
	if err := r.Abort(context.Background()); err != nil || backendEvents(backend) != before {
		t.Errorf("Abort after a Stage that did not reach the backend = %v with %d backend call(s); want nil and none", err, backendEvents(backend)-before)
	}
	r, err = m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	backend.stageErr = context.Canceled
	called = r.Stage(context.Background())
	if notCalled != context.Canceled || called != context.Canceled {
		t.Fatalf("Stage = %v without the backend and %v with it; want context.Canceled as it is from both", notCalled, called)
	}
	before = backendEvents(backend)
	if err := r.Abort(context.Background()); err != nil || backendEvents(backend) != before+1 {
		t.Errorf("Abort after a Stage whose backend reported the context = %v with %d backend call(s); want nil and one, Discard", err, backendEvents(backend)-before)
	}
}
