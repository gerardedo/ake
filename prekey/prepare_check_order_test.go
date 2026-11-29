// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
)

// PrepareRotation refuses every SignParams that ake.Identity.NewSignedPreKey
// refuses with ake.ErrUsage, in the words of its error, before it looks at
// the state of the Manager or reads the clock, as its documentation says:
// on a Manager with no epoch, on a copy, while a Rotation and while a
// Replenishment is pending, while a previous epoch is kept and after Close.
// None of those refusals reads the clock, calls the backend or changes the
// Manager: the pending Rotation stays pending and the grace epoch stays
// kept.
func TestPrepareRotationRefusesParamsNewSignedPreKeyRefusesBeforeTheState(t *testing.T) {
	if !strings.Contains(foldedComments(t, "manager.go"), "The count and the params are checked before the clock is read and before the state of the Manager") {
		t.Fatal("the documentation of PrepareRotation does not say that the params are checked before the state of the Manager in the form this test reads")
	}
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := new(memoryBackend)
	var clockMu sync.Mutex
	clockReads := 0
	m, err := NewManager(identity, backend, nil, WithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		clockReads++
		return time.Now()
	}))
	if err != nil {
		t.Fatal(err)
	}
	reads := func() int {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clockReads
	}

	good := testParams(0)
	bad := map[string]ake.SignParams{
		"an empty context":                  {PartyID: good.PartyID, Timestamp: good.Timestamp},
		"an overlong context":               {Context: strings.Repeat("c", ake.MaxContextLen+1), PartyID: good.PartyID, Timestamp: good.Timestamp},
		"a context that is not valid UTF-8": {Context: "prekey-\xff", PartyID: good.PartyID, Timestamp: good.Timestamp},
		"an empty party":                    {Context: good.Context, Timestamp: good.Timestamp},
		"an overlong party":                 {Context: good.Context, PartyID: strings.Repeat("p", ake.MaxPartyIDLen+1), Timestamp: good.Timestamp},
		"a party that is not valid UTF-8":   {Context: good.Context, PartyID: "b\xffb", Timestamp: good.Timestamp},
		"a zero timestamp":                  {Context: good.Context, PartyID: good.PartyID},
		"the first second of the year 1":    {Context: good.Context, PartyID: good.PartyID, Timestamp: time.Date(1, 1, 1, 0, 0, 0, 500, time.UTC)},
		"a timestamp of the year 0":         {Context: good.Context, PartyID: good.PartyID, Timestamp: time.Date(0, 12, 31, 23, 59, 59, 0, time.UTC)},
		"a timestamp of the year 10000":     {Context: good.Context, PartyID: good.PartyID, Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	// What NewSignedPreKey answers each with is what PrepareRotation answers.
	want := map[string]string{}
	for what, params := range bad {
		spk, err := identity.NewSignedPreKey(params)
		if spk != nil || !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("NewSignedPreKey with %s = %v, want ake.ErrUsage: the case is not one it refuses", what, err)
		}
		want[what] = err.Error()
	}
	others := map[string]error{
		"ErrInvalidState": ErrInvalidState, "ErrRotationPending": ErrRotationPending, "ErrReplenishmentPending": ErrReplenishmentPending,
		"ErrGraceActive": ErrGraceActive, "ErrClosed": ErrClosed, "ErrEpochFuture": ErrEpochFuture, "ErrEpochRollback": ErrEpochRollback,
	}
	refused := func(state string, on *Manager) {
		t.Helper()
		calls, clock := backendCalls(backend), reads()
		for what, params := range bad {
			r, err := on.PrepareRotation(params, 1)
			if r != nil || !errors.Is(err, ake.ErrUsage) || err.Error() != want[what] {
				t.Errorf("%s: PrepareRotation with %s = %v, want ake.ErrUsage with the text of NewSignedPreKey, %q", state, what, err, want[what])
			}
			for name, other := range others {
				if errors.Is(err, other) {
					t.Errorf("%s: PrepareRotation with %s = %v, which matches %s", state, what, err, name)
				}
			}
		}
		if backendCalls(backend) != calls || reads() != clock {
			t.Errorf("%s: PrepareRotation with params NewSignedPreKey refuses called the backend or read the clock", state)
		}
	}
	ctx := context.Background()

	refused("with no epoch", m)
	refused("on a copy", copyOf(m))
	r, err := m.PrepareRotation(good, 1)
	if err != nil {
		t.Fatal(err)
	}
	refused("while a Rotation is pending", m)
	if m.PendingRotation() != r {
		t.Fatal("a refused PrepareRotation ended the pending Rotation")
	}
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	batch, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	refused("while a Replenishment is pending", m)
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	stageAndPublish(t, m, testParams(1), 1)
	previous := m.PreviousID()
	if previous == (ake.SignedPreKeyID{}) {
		t.Fatal("no previous epoch is kept after a second rotation")
	}
	refused("while a previous epoch is kept", m)
	if m.PreviousID() != previous {
		t.Fatal("a refused PrepareRotation ended the grace epoch")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	refused("after Close", m)

	// The same params with a fault removed reach the state checks.
	if _, err := m.PrepareRotation(testParams(2), 1); !errors.Is(err, ErrClosed) {
		t.Errorf("PrepareRotation with valid params after Close = %v, want ErrClosed", err)
	}
}
