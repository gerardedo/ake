// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"

	"edo.dev/ake"
)

// privateHalves returns copies of the private halves of keys, the X25519
// scalar and the ML-KEM seed of each, for a test to look for in dumps of the
// heap, and clears the values the keys handed out.
func privateHalves(t *testing.T, keys []*ake.OneTimePreKeyPair) [][]byte {
	t.Helper()
	var halves [][]byte
	for _, key := range keys {
		x, seed, err := key.Private()
		if err != nil {
			t.Fatal(err)
		}
		halves = append(halves, append([]byte(nil), x[:]...), append([]byte(nil), seed...))
		clear(x[:])
		clear(seed)
	}
	return halves
}

// copiesLeft runs step with the garbage collector off and returns how many
// more copies of needles a dump of the heap holds after it than before.
func copiesLeft(t *testing.T, dir string, step func(), needles [][]byte) int {
	t.Helper()
	percent := debug.SetGCPercent(-1)
	debug.SetGCPercent(percent)
	runtime.GC()
	debug.SetGCPercent(-1)
	defer debug.SetGCPercent(percent)
	before := heapCopies(t, dir, "before", needles...)
	step()
	return heapCopies(t, dir, "after", needles...) - before
}

// A Stage that cannot read the private half of one of the candidate's
// one-time prekeys returns that error without calling the backend, and the
// private halves it had already copied, of the one-time prekeys before that
// one, are scrubbed: the copy was handed to nobody. The test zeroes the last
// one-time prekey of the candidate, so that the copy fails after the others
// were copied, and counts the copies of their X25519 scalars and ML-KEM
// seeds in dumps of the heap, with the garbage collector off, before and
// after the Stage: the Stage may leave none. A count can be one more than
// the copies a step left, by a copy that is not there at the next
// measurement, so the test measures three times and takes the smallest
// count.
func TestStageThatCannotCopyAOneTimePreKeyScrubsTheOnesItCopied(t *testing.T) {
	const count, measurements = 3, 3
	dir := t.TempDir()
	var left []int
	for range measurements {
		_, backend, m := newTestManager(t)
		r, err := m.PrepareRotation(testParams(0), count)
		if err != nil {
			t.Fatal(err)
		}
		needles := privateHalves(t, r.otks[:count-1])
		r.otks[count-1].Zero()

		calls := backendCalls(backend)
		left = append(left, copiesLeft(t, dir, func() {
			if err := r.Stage(t.Context()); !errors.Is(err, ake.ErrZeroed) {
				t.Fatalf("Stage with the last one-time prekey zeroed = %v, want %v", err, ake.ErrZeroed)
			}
		}, needles))
		if backendCalls(backend) != calls {
			t.Fatal("the Stage that could not copy a one-time prekey called the backend")
		}
		if err := r.Abort(t.Context()); err != nil {
			t.Fatalf("Abort after the Stage that could not copy a one-time prekey = %v", err)
		}
	}
	t.Logf("the Stage that could not copy a one-time prekey leaves %v new copies of the private halves it copied before it", left)
	if fewest := slices.Min(left); fewest > 0 {
		t.Errorf("the Stage that could not copy a one-time prekey leaves at least %d new copies of the private halves it copied before it on the heap in each of %d measurements: it did not scrub them", fewest, measurements)
	}
}

// A Commit that cannot read the private half of one of the batch's one-time
// prekeys returns that error without calling the backend, and the private
// halves it had already copied, of the one-time prekeys before that one,
// are scrubbed: the copy was handed to nobody. The test zeroes the last
// one-time prekey of the batch and counts the copies of the others' X25519
// scalars and ML-KEM seeds in dumps of the heap as the test of Stage does.
func TestCommitThatCannotCopyAOneTimePreKeyScrubsTheOnesItCopied(t *testing.T) {
	const count, measurements = 3, 3
	dir := t.TempDir()
	var left []int
	for range measurements {
		_, backend, m := newTestManager(t)
		_, _ = stageAndPublish(t, m, testParams(0), 1)
		batch, err := m.PrepareReplenishment(count)
		if err != nil {
			t.Fatal(err)
		}
		needles := privateHalves(t, batch.keys[:count-1])
		batch.keys[count-1].Zero()

		calls := backendCalls(backend)
		left = append(left, copiesLeft(t, dir, func() {
			if err := batch.Commit(t.Context()); !errors.Is(err, ake.ErrZeroed) {
				t.Fatalf("Commit with the last one-time prekey zeroed = %v, want %v", err, ake.ErrZeroed)
			}
		}, needles))
		if backendCalls(backend) != calls {
			t.Fatal("the Commit that could not copy a one-time prekey called the backend")
		}
		if err := batch.Abort(); err != nil {
			t.Fatalf("Abort after the Commit that could not copy a one-time prekey = %v", err)
		}
	}
	t.Logf("the Commit that could not copy a one-time prekey leaves %v new copies of the private halves it copied before it", left)
	if fewest := slices.Min(left); fewest > 0 {
		t.Errorf("the Commit that could not copy a one-time prekey leaves at least %d new copies of the private halves it copied before it on the heap in each of %d measurements: it did not scrub them", fewest, measurements)
	}
}
