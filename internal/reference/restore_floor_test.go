// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// The reference backend keeps the context and party of the epochs it
// published beside its timestamp floor. The state it restores holds them,
// and a restore from the floor alone, as the recovery from a backup older
// than the floor makes it, keeps them: the Manager it builds refuses an
// epoch signed for another context or party with prekey.ErrEpochRollback
// and prepares one for the party's own.
func TestRestoreFromTheFloorAloneKeepsTheContextAndParty(t *testing.T) {
	dir := NewDirectory()
	bob := newTestParty(t, "bob", dir)
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	state, err := bob.backend.restoreState(bob.identity)
	if err != nil {
		t.Fatal(err)
	}
	zeroRestoreState(state)
	if state.Context != SignContext || state.PartyID != bob.ID {
		t.Fatalf("the restored state holds context %q and party %q, want %q and %q", state.Context, state.PartyID, SignContext, bob.ID)
	}
	floorAlone := prekey.RestoreState{TimestampFloor: state.TimestampFloor, Context: state.Context, PartyID: state.PartyID}
	m, err := prekey.RestoreManager(bob.identity, newPartyBackend(bob.ID, NewDirectory(), bob.identity), floorAlone)
	if err != nil {
		t.Fatalf("RestoreManager from the floor alone = %v", err)
	}
	defer m.Close()
	later := time.Unix(state.TimestampFloor.Unix()+1, 0).UTC()
	for what, params := range map[string]ake.SignParams{
		"another context": {Context: "reference-other-v1", PartyID: bob.ID, Timestamp: later},
		"another party":   {Context: SignContext, PartyID: "mallory", Timestamp: later},
	} {
		if r, err := m.PrepareRotation(params, 1); r != nil || !errors.Is(err, prekey.ErrEpochRollback) {
			t.Errorf("PrepareRotation for %s after a restore from the floor alone = %v, want prekey.ErrEpochRollback", what, err)
		}
	}
	r, err := m.PrepareRotation(ake.SignParams{Context: SignContext, PartyID: bob.ID, Timestamp: later}, 1)
	if err != nil {
		t.Fatalf("PrepareRotation for the party's own context and party after a restore from the floor alone = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}
