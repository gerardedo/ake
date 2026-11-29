// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"testing"
	"testing/synctest"
	"time"
)

// TestAsyncRotateStress maximizes concurrency to shake out races, goroutine
// leaks, and deadlocks: a large cluster with several slow members whose
// goroutines overlap the coordinator's commit phase. It does not assert a
// commit. It asserts the invariant that must hold whichever way the decision
// goes: Rotate always returns, and the cluster is never left in a half-applied
// state — every member is on either the committed epoch or its prior one,
// never a third. It runs on synctest's clock, so the short deadlines measure
// modeled delays and not machine load; a goroutine left behind fails the test.
func TestAsyncRotateStress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newTestCluster(t)
		ids := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
		for _, id := range ids {
			if _, err := c.Join(id); err != nil {
				t.Fatal(err)
			}
		}
		priorCoord, _ := c.Member("a")
		prior := priorCoord.GroupKeyID()

		r := c.NewAsyncRotator()
		r.AckWait = 30 * time.Millisecond
		r.SlowWait = 120 * time.Millisecond
		for _, id := range []string{"f", "g", "h", "i"} {
			r.setFault(id, linkSlow)
		}
		committed, _, err := r.Rotate()
		if err != nil {
			t.Fatal(err)
		}

		coord, _ := c.Member("a")
		newEpoch := coord.GroupKeyID()
		if committed && newEpoch == prior {
			t.Fatal("committed but coordinator epoch did not advance")
		}
		if !committed && newEpoch != prior {
			t.Fatal("aborted but coordinator epoch changed")
		}
		// No half-apply: every member holds either the (possibly new) coordinator
		// epoch or the prior one — never a distinct third epoch.
		for _, id := range ids {
			m, _ := c.Member(id)
			if e := m.GroupKeyID(); e != newEpoch && e != prior {
				t.Fatalf("member %q on a third epoch %q (coord=%q prior=%q): half-applied", id, e, newEpoch, prior)
			}
		}
	})
}
