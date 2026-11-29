// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"runtime"
	"runtime/debug"
	"slices"
	"testing"
	"testing/cryptotest"

	"edo.dev/ake"
)

// A PrepareRotation that refuses its candidate after it generated the
// candidate's signed prekey scrubs that signed prekey before it returns: the
// candidate was handed to nobody, and its private scalar is in no other
// place the Manager keeps. The refusals are those of a timestamp that does
// not follow the current epoch, a context that differs from the current
// epoch's, a timestamp that does not follow the durable floor, and an
// identity scrubbed between the generation of the one-time prekeys and the
// building of the bundle.
//
// The signed prekey never leaves PrepareRotation, so the test learns its
// scalar by drawing the same randomness: testing/cryptotest seeds every
// source of randomness the packages draw from, and the scalar is the first
// draw after the seed is set. It counts the copies of that scalar in dumps
// of the heap, with the garbage collector off so that nothing is collected
// between them. Generating a signed prekey leaves copies of the scalar that
// its own Zero does not reach, such as the one crypto/ecdh keeps of the key
// it is given; the test counts those for a signed prekey generated from the
// same seed and scrubbed with Zero, and a refused PrepareRotation may leave
// as many and no more.
//
// A dump holds more than the objects a step keeps, the stacks of the
// goroutines among them, and a count can be one more than the copies the
// step left, by a copy that is not there at the next measurement. The test
// therefore measures both three times, each time with a new identity and
// Manager, and compares the smallest counts: a PrepareRotation that does
// not scrub its signed prekey leaves its scalar on the heap every time.
func TestPrepareRotationThatRefusesScrubsTheSignedPreKeyItGenerated(t *testing.T) {
	skipInShortMode(t, "writes dumps of the heap")
	const seed = 0x5ced
	cases := []struct {
		name string
		want error
		// setup returns a Manager of id in the state the refusal needs and
		// the params PrepareRotation is then given.
		setup func(t *testing.T, id *ake.Identity) (*Manager, ake.SignParams)
	}{
		{"a timestamp that does not follow the current epoch", ErrEpochRollback, func(t *testing.T, id *ake.Identity) (*Manager, ake.SignParams) {
			return withCurrentEpoch(t, id, testParams(2)), testParams(1)
		}},
		{"a context that differs from the current epoch's", ErrEpochRollback, func(t *testing.T, id *ake.Identity) (*Manager, ake.SignParams) {
			params := testParams(3)
			params.Context += "-other"
			return withCurrentEpoch(t, id, testParams(2)), params
		}},
		{"a timestamp that does not follow the durable floor", ErrEpochRollback, func(t *testing.T, id *ake.Identity) (*Manager, ake.SignParams) {
			m, err := RestoreManager(id, new(memoryBackend), RestoreState{TimestampFloor: testParams(5).Timestamp})
			if err != nil {
				t.Fatal(err)
			}
			return m, testParams(5)
		}},
		{"an identity scrubbed before the bundle is built", ake.ErrZeroed, func(t *testing.T, id *ake.Identity) (*Manager, ake.SignParams) {
			m, err := NewManager(id, new(memoryBackend), nil)
			if err != nil {
				t.Fatal(err)
			}
			m.prepareGenerated = func([]*ake.OneTimePreKeyPair) { id.Zero() }
			return m, testParams(0)
		}},
	}
	const measurements = 3
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			percent := debug.SetGCPercent(-1)
			debug.SetGCPercent(percent)
			t.Cleanup(func() { debug.SetGCPercent(percent) })
			var kept, left []int
			for range measurements {
				id, err := ake.NewIdentity()
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(id.Zero)
				m, params := c.setup(t, id)

				// The scalar of the signed prekey generated first after the
				// seed. Each measurement generates it again, so that each
				// starts from the same steps.
				cryptotest.SetGlobalRandom(t, seed)
				first, err := id.NewSignedPreKey(params)
				if err != nil {
					t.Fatal(err)
				}
				scalar, err := first.Private()
				if err != nil {
					t.Fatal(err)
				}
				first.Zero()
				needle := append([]byte(nil), scalar[:]...)
				clear(scalar[:])

				// Each measurement writes its dumps over those of the one
				// before.
				runtime.GC()
				debug.SetGCPercent(-1)
				start := heapCopies(t, dir, "start", needle)

				cryptotest.SetGlobalRandom(t, seed)
				again, err := id.NewSignedPreKey(params)
				if err != nil {
					t.Fatal(err)
				}
				againScalar, err := again.Private()
				if err != nil {
					t.Fatal(err)
				}
				same := string(againScalar[:]) == string(needle)
				clear(againScalar[:])
				again.Zero()
				if !same {
					t.Fatal("the seeded randomness gave another scalar to a second signed prekey, so it would not tell which scalar PrepareRotation generates")
				}
				scrubbed := heapCopies(t, dir, "scrubbed", needle)
				kept = append(kept, scrubbed-start)

				cryptotest.SetGlobalRandom(t, seed)
				r, err := m.PrepareRotation(params, 2)
				if !errors.Is(err, c.want) || r != nil {
					t.Fatalf("PrepareRotation = %v, %v; want no Rotation and %v", r, err, c.want)
				}
				if m.PendingRotation() != nil {
					t.Fatal("the PrepareRotation that refused left a Rotation pending")
				}
				left = append(left, heapCopies(t, dir, "refused", needle)-scrubbed)
				debug.SetGCPercent(percent)
			}
			fewestKept, fewestLeft := slices.Min(kept), slices.Min(left)
			t.Logf("a signed prekey generated and scrubbed leaves %v copies of its scalar on the heap; the refused PrepareRotation leaves %v", kept, left)
			if fewestLeft > fewestKept {
				t.Errorf("the refused PrepareRotation leaves at least %d copies of its signed prekey's scalar on the heap in each of %d measurements, more than the %d a signed prekey scrubbed with Zero leaves: it did not scrub the signed prekey it generated", fewestLeft, measurements, fewestKept)
			}
		})
	}
}

// withCurrentEpoch returns a Manager of id whose current epoch was signed
// with params and that keeps no grace epoch, so that its next
// PrepareRotation reaches the generation of a candidate.
func withCurrentEpoch(t *testing.T, id *ake.Identity, params ake.SignParams) *Manager {
	t.Helper()
	m, err := NewManager(id, new(memoryBackend), nil)
	if err != nil {
		t.Fatal(err)
	}
	stageAndPublish(t, m, params, 1)
	if m.PreviousID() != (ake.SignedPreKeyID{}) {
		t.Fatal("a first publication left a grace epoch")
	}
	return m
}
