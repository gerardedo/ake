// SPDX-License-Identifier: Apache-2.0

// The race detector adds allocations of its own, so the counts below hold
// only without it.

//go:build !race

package record

import (
	"encoding/binary"
	"testing"

	"edo.dev/ake"
)

// The rekey combiner allocates nothing beyond the framed context it hashes:
// as many allocations as ake.BuildAAD makes for the same fields, measured
// here, and none of its own. Every secret it computes, the shares, the
// combined key and the arrays its HMACs pad the keys in, stays on the stack
// it clears; a value that moved to the heap would add an allocation here.
// The HMAC of a label and a field allocates nothing.
func TestRekeyCombinerAllocations(t *testing.T) {
	skipUnlessOptimized(t)
	var q, h, root, next, key [32]byte
	var field, out [48]byte
	q[0], h[0], key[0], field[0] = 1, 2, 3, 4
	binding := [48]byte{5}
	var epoch [4]byte
	binary.BigEndian.PutUint32(epoch[:], 1)
	want := testing.AllocsPerRun(100, func() {
		if _, err := ake.BuildAAD([]byte(rekeyContextLabel), binding[:], epoch[:]); err != nil {
			panic(err)
		}
	})
	got := testing.AllocsPerRun(100, func() {
		if err := deriveRekeyMaterial(&q, &h, binding, 1, &root, &next); err != nil {
			panic(err)
		}
	})
	if got != want {
		t.Errorf("deriveRekeyMaterial makes %v allocations, and the framed context it hashes %v", got, want)
	}
	if n := testing.AllocsPerRun(100, func() { hmacSHA384Field(key[:], rekeyCQLabel, &field, &out) }); n != 0 {
		t.Errorf("hmacSHA384Field makes %v allocations; want none", n)
	}
	t.Logf("deriveRekeyMaterial makes %v allocations, as many as ake.BuildAAD of its context", got)
}
