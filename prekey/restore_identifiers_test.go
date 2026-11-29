// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"strings"
	"testing"

	"edo.dev/ake"
)

// The context and the party stay those of the first epoch across a restart
// that leaves no epoch current. Within one process a Manager refuses a
// rotation to another context or party with ErrEpochRollback. Restored from
// the floor with the Context and PartyID kept beside it, as the recovery
// from a backup older than the floor restores it, the Manager refuses the
// same rotation with the same error and prepares one for the context and
// party it was given. Restored from the floor alone it prepares an epoch
// for any context and party, as the documentation says of that state.
func TestFloorRestoredWithTheContextAndPartyKeepsThem(t *testing.T) {
	ctx := context.Background()
	identity, _, m := newTestManager(t)
	params := testParams(0)
	_, published := stageAndPublish(t, m, params, 1)
	others := map[string]ake.SignParams{
		"another context":           {Context: "prekey-manager-other", PartyID: params.PartyID, Timestamp: testParams(1).Timestamp},
		"another party":             {Context: params.Context, PartyID: "mallory", Timestamp: testParams(1).Timestamp},
		"another context and party": {Context: "prekey-manager-other", PartyID: "mallory", Timestamp: testParams(1).Timestamp},
	}
	for what, other := range others {
		if r, err := m.PrepareRotation(other, 1); r != nil || !errors.Is(err, ErrEpochRollback) {
			t.Errorf("PrepareRotation for %s with an epoch current = %v, want ErrEpochRollback", what, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	floor := published.Bundle.Timestamp
	kept, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: params.PartyID})
	if err != nil {
		t.Fatalf("RestoreManager with the floor, the context and the party = %v", err)
	}
	defer kept.Close()
	for what, other := range others {
		r, err := kept.PrepareRotation(other, 1)
		if r != nil || !errors.Is(err, ErrEpochRollback) || errors.Is(err, ErrRestoreState) {
			t.Errorf("PrepareRotation for %s after a restore with the context and party = %v, want ErrEpochRollback", what, err)
		}
		if err != nil && !strings.Contains(err.Error(), "context and party must not change") {
			t.Errorf("PrepareRotation for %s after a restore with the context and party = %q, want the text of a change of context and party", what, err)
		}
	}
	if r, err := kept.PrepareRotation(params, 1); !errors.Is(err, ErrEpochRollback) || r != nil {
		t.Errorf("PrepareRotation at the floor after a restore with the context and party = %v, want ErrEpochRollback", err)
	}
	r, err := kept.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatalf("PrepareRotation for the kept context and party after the floor = %v", err)
	}
	if err := r.Abort(ctx); err != nil {
		t.Fatal(err)
	}

	floorAlone, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: floor})
	if err != nil {
		t.Fatalf("RestoreManager with the floor alone = %v", err)
	}
	defer floorAlone.Close()
	other := others["another context and party"]
	r, err = floorAlone.PrepareRotation(other, 1)
	if err != nil {
		t.Fatalf("PrepareRotation for another context and party after a restore with the floor alone = %v, want it prepared", err)
	}
	if got := r.Public().Bundle.PartyID; got != other.PartyID {
		t.Errorf("the epoch prepared after a restore with the floor alone is signed for party %q, want %q", got, other.PartyID)
	}
	if err := r.Abort(ctx); err != nil {
		t.Fatal(err)
	}
}

// RestoreManager refuses a Context and a PartyID that no signed prekey can
// carry, one given without the other, and a Current signed for another
// context or party than the ones given, each with an error that matches
// ErrRestoreState and neither ErrEpochRollback nor ake.ErrUsage, and builds
// no Manager. The error names the field it refuses as one of RestoreState,
// the value the caller gave, and never as one of SignParams. A Current
// signed for the context and party given is restored.
func TestRestoreRefusesAContextAndPartyThatDoNotFit(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	params := testParams(0)
	current, err := identity.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()
	floor := testParams(0).Timestamp
	for _, c := range []struct {
		what  string
		state RestoreState
		words string
	}{
		{"a context without a party", RestoreState{TimestampFloor: floor, Context: params.Context}, "RestoreState.PartyID must not be empty"},
		{"a party without a context", RestoreState{TimestampFloor: floor, PartyID: params.PartyID}, "RestoreState.Context must not be empty"},
		{"an overlong context", RestoreState{TimestampFloor: floor, Context: strings.Repeat("c", ake.MaxContextLen+1), PartyID: params.PartyID}, "context is"},
		{"an overlong party", RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: strings.Repeat("p", ake.MaxPartyIDLen+1)}, "party id is"},
		{"a context that is not valid UTF-8", RestoreState{TimestampFloor: floor, Context: "prekey-\xff", PartyID: params.PartyID}, "RestoreState.Context must be valid UTF-8"},
		{"a party that is not valid UTF-8", RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: "b\xffb"}, "RestoreState.PartyID must be valid UTF-8"},
		{"a Current of another context", RestoreState{Current: current, PublishedID: current.ID(), Context: "prekey-manager-other", PartyID: params.PartyID}, "context or party differs"},
		{"a Current of another party", RestoreState{Current: current, PublishedID: current.ID(), Context: params.Context, PartyID: "carol"}, "context or party differs"},
	} {
		m, err := RestoreManager(identity, new(memoryBackend), c.state)
		if m != nil || !errors.Is(err, ErrRestoreState) || errors.Is(err, ErrEpochRollback) || errors.Is(err, ake.ErrUsage) {
			t.Errorf("RestoreManager with %s = %v, want ErrRestoreState and neither ErrEpochRollback nor ake.ErrUsage", c.what, err)
		}
		if err != nil && (!strings.Contains(err.Error(), c.words) || strings.Contains(err.Error(), "SignParams")) {
			t.Errorf("RestoreManager with %s = %q, want the words %q and no field of SignParams", c.what, err, c.words)
		}
	}
	m, err := RestoreManager(identity, new(memoryBackend), RestoreState{
		Current: current, PublishedID: current.ID(), TimestampFloor: floor, Context: params.Context, PartyID: params.PartyID,
	})
	if err != nil {
		t.Fatalf("RestoreManager with a Current of the context and party given = %v", err)
	}
	if m.CurrentID() != current.ID() {
		t.Error("the restored Manager serves another epoch")
	}
	// The Manager owns Current now; Close scrubs it.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}
