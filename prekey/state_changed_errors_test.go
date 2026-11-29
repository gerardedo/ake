// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"strings"
	"testing"
)

// The documentation of PrepareRotation and of PrepareReplenishment says
// that an error of the Manager's own, matching none of the errors they
// list, reports a state that changed while the keys were generated. The
// methods that change that state refuse while either runs, so the test
// changes it itself, from the hook each calls once it has released the
// Manager's lock to generate the keys: it marks the Manager closed. Each
// then returns an error that matches none of the errors the documentation
// names, and leaves nothing pending.
func TestPrepareRotationAfterTheManagersStateChangedReturnsAnErrorOfItsOwn(t *testing.T) {
	comments := foldedComments(t, "manager.go")
	for _, method := range []string{"PrepareRotation", "PrepareReplenishment"} {
		sentence := "- an error of the Manager's own, matching none of the errors above, if its state changed while " +
			"the keys were generated: the methods that change that state refuse while a " + method + " runs, so that it does not."
		if !strings.Contains(comments, sentence) {
			t.Errorf("manager.go does not state: %s", sentence)
		}
	}
	listed := map[string]error{
		"ErrRotationPending": ErrRotationPending, "ErrReplenishmentPending": ErrReplenishmentPending,
		"ErrGraceActive": ErrGraceActive, "ErrEpochUnavailable": ErrEpochUnavailable,
		"ErrEpochFuture": ErrEpochFuture, "ErrEpochRollback": ErrEpochRollback,
	}
	for name, err := range documentedErrors {
		listed[name] = err
	}
	// refused reports err unless it is an error and matches none of listed.
	refused := func(t *testing.T, call string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s after the Manager's state changed succeeded", call)
		}
		for name, sentinel := range listed {
			if errors.Is(err, sentinel) {
				t.Errorf("%s after the Manager's state changed = %v, which matches %s", call, err, name)
			}
		}
	}
	// closeFrom marks m closed, as a change of state that the methods of
	// the Manager do not make while a PrepareRotation or a
	// PrepareReplenishment runs.
	closeFrom := func(m *Manager) func() {
		return func() {
			m.mu.Lock()
			m.closed = true
			m.mu.Unlock()
		}
	}

	t.Run("PrepareRotation", func(t *testing.T) {
		_, _, m := newTestManager(t)
		m.prepareStarted = closeFrom(m)
		r, err := m.PrepareRotation(testParams(0), 2)
		refused(t, "PrepareRotation", err)
		if r != nil || m.pending != nil || m.preparing {
			t.Errorf("PrepareRotation after the Manager's state changed: a Rotation %t, one pending %t, preparing %t; want none",
				r != nil, m.pending != nil, m.preparing)
		}
	})
	t.Run("PrepareReplenishment", func(t *testing.T) {
		_, _, m := newTestManager(t)
		_, _ = stageAndPublish(t, m, testParams(0), 1)
		m.replenishmentStarted = closeFrom(m)
		r, err := m.PrepareReplenishment(2)
		refused(t, "PrepareReplenishment", err)
		if r != nil || m.replenishment != nil || m.replenishing {
			t.Errorf("PrepareReplenishment after the Manager's state changed: a Replenishment %t, one pending %t, replenishing %t; want none",
				r != nil, m.replenishment != nil, m.replenishing)
		}
	})
}
