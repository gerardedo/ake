// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// A PrepareRotation that fails after it generated its one-time prekeys
// scrubs every one of them before it returns: the candidate was handed to
// nobody, and its private halves are in no other place. The identity is
// scrubbed between the generation of the one-time prekeys and the building
// of the bundle, so the bundle is refused and PrepareRotation returns that
// error. Each pair holds its private half when it is generated, which the
// test reads there, and reports ake.ErrZeroed once PrepareRotation has
// returned.
func TestPrepareRotationThatFailsScrubsTheOneTimePreKeysItGenerated(t *testing.T) {
	const count = 3
	id, _, m := newTestManager(t)
	var generated []*ake.OneTimePreKeyPair
	m.prepareGenerated = func(pairs []*ake.OneTimePreKeyPair) {
		generated = append(generated, pairs...)
		for i, pair := range pairs {
			if _, seed, err := pair.Private(); err != nil {
				t.Errorf("one-time prekey %d holds no private half when it is generated: %v", i, err)
			} else {
				clear(seed)
			}
		}
		id.Zero()
	}
	r, err := m.PrepareRotation(testParams(0), count)
	if !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("PrepareRotation with an identity scrubbed before the bundle is built = %v, want %v", err, ake.ErrZeroed)
	}
	if r != nil {
		t.Error("the PrepareRotation that failed returned a Rotation")
	}
	if m.PendingRotation() != nil {
		t.Error("the PrepareRotation that failed left a Rotation pending")
	}
	if len(generated) != count {
		t.Fatalf("PrepareRotation generated %d one-time prekeys before it failed, want %d", len(generated), count)
	}
	for i, pair := range generated {
		if _, seed, err := pair.Private(); !errors.Is(err, ake.ErrZeroed) {
			clear(seed)
			t.Errorf("one-time prekey %d of the PrepareRotation that failed: Private = %v, want %v: its private half was not scrubbed", i, err, ake.ErrZeroed)
		}
	}
}
