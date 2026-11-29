// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"strings"
	"testing"
)

// PendingRotation's recipe ends on a Rotation that another goroutine
// finished after the caller fetched it. Followed from Stage, it reaches the
// Abort that the recipe says to repeat until it returns nil, and that Abort
// returns ErrInvalidState; followed from Abort, it reaches the Publish that
// the recipe says to repeat, and that Publish returns ErrInvalidState. The
// recipe says that ErrInvalidState there means the Rotation is finished,
// and PendingRotation does not return it, for a Rotation published and
// for one aborted elsewhere.
func TestPendingRotationRecipeEndsOnARotationFinishedElsewhere(t *testing.T) {
	text := foldedComments(t, "manager.go")
	for _, sentence := range []string{
		"ErrInvalidState from that Abort means that the Rotation is finished, by a Publish or an Abort that succeeded on another goroutine, and PendingRotation does not return it.",
		"so the Rotation is resolved by Publish alone, repeated until it returns nil; ErrInvalidState from that Publish means, again, that the Rotation is finished.",
	} {
		if !strings.Contains(text, sentence) {
			t.Errorf("PendingRotation's documentation does not say %q", sentence)
		}
	}

	_, _, m := newTestManager(t)
	ctx := t.Context()
	for i, finish := range []struct {
		name string
		do   func(*Rotation) error
	}{
		{"published", func(r *Rotation) error {
			if err := r.Stage(ctx); err != nil {
				return err
			}
			return r.Publish(ctx)
		}},
		{"aborted after a Stage", func(r *Rotation) error {
			if err := r.Stage(ctx); err != nil {
				return err
			}
			return r.Abort(ctx)
		}},
	} {
		if err := m.RetirePrevious(ctx); err != nil && !errors.Is(err, ErrEpochUnavailable) {
			t.Fatal(err)
		}
		r, err := m.PrepareRotation(testParams(i), 1)
		if err != nil {
			t.Fatal(err)
		}
		fetched := m.PendingRotation()
		if fetched != r {
			t.Fatalf("%s: PendingRotation returned another Rotation than PrepareRotation", finish.name)
		}
		if err := finish.do(r); err != nil {
			t.Fatalf("%s: %v", finish.name, err)
		}

		fromStage := []error{fetched.Stage(ctx), fetched.Publish(ctx), fetched.Abort(ctx)}
		fromAbort := []error{fetched.Abort(ctx), fetched.Publish(ctx)}
		for _, steps := range [][]error{fromStage, fromAbort} {
			for j, err := range steps {
				if !errors.Is(err, ErrInvalidState) {
					t.Errorf("%s: step %d of the recipe = %v, want ErrInvalidState", finish.name, j+1, err)
				}
			}
		}
		if pending := m.PendingRotation(); pending == fetched {
			t.Errorf("%s: PendingRotation still returns the finished Rotation", finish.name)
		}
	}
}
