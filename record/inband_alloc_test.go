// SPDX-License-Identifier: Apache-2.0

// The race detector adds allocations of its own, so the counts below hold
// only without it.

//go:build !race

package record

import "testing"

// The rekey input of an in-band exchange is derived in arrays on the stack
// that the package clears: deriveInbandInput allocates nothing, and nor does
// the admission tag.
func TestInbandDerivationsAllocateNothing(t *testing.T) {
	skipUnlessOptimized(t)
	ssK, ssX := make([]byte, 32), make([]byte, 32)
	ssK[0], ssX[0] = 1, 2
	transcript := [48]byte{3}
	var out, key [32]byte
	key[0] = 4
	body := make([]byte, inbandSignedBodySize)
	if n := testing.AllocsPerRun(100, func() {
		if err := deriveInbandInput(ssK, ssX, &transcript, &out); err != nil {
			panic(err)
		}
	}); n != 0 {
		t.Errorf("deriveInbandInput makes %v allocations; want none", n)
	}
	if n := testing.AllocsPerRun(100, func() { _ = inbandTag(&key, inbandOfferLabel, body) }); n != 0 {
		t.Errorf("inbandTag makes %v allocations; want none", n)
	}
}
