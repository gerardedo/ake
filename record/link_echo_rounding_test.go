// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// The three shares of MaxSkip that a Link spends on unanswered echoes are
// each rounded down, and the three eighths are three times an eighth
// rounded down, not three eighths of MaxSkip rounded down (SPEC.md section
// 13, rule 12). With a MaxSkip that is a multiple of eight every reading
// gives the same three numbers, so the shares are held here for values that
// are not: NewLink accepts every MaxSkip from four times the resend
// intervals of half a rekey timeout, which is 32 for a rekey timeout of
// sixteen resend intervals, whatever it leaves when divided by eight.
//
// The numbers of each case are written out, not computed by the expressions
// under test. With a rekey timeout of sixteen resend intervals a probe that
// is not answered seals its echo eight times where the shares leave room.
// Toward a peer that is not heard, a Link resends while fewer than the
// quarter were sealed, then seals one echo for each probe up to the three
// eighths, and then refuses the application's probe. Once the peer is heard
// it seals one echo for each time, up to the half, and then none.
func TestLinkEchoSharesAreRoundedDownForAMaxSkipThatIsNoMultipleOfEight(t *testing.T) {
	const tries = 8 // echoes of one unanswered probe: half of 16 resend intervals
	for _, c := range []struct {
		maxSkip                uint
		quarter, eighths, half uint64
	}{
		{maxSkip: 37, quarter: 9, eighths: 12, half: 18},
		{maxSkip: 39, quarter: 9, eighths: 12, half: 19},
		{maxSkip: 40, quarter: 10, eighths: 15, half: 20},
		{maxSkip: 43, quarter: 10, eighths: 15, half: 21},
		{maxSkip: 46, quarter: 11, eighths: 15, half: 23},
		{maxSkip: 47, quarter: 11, eighths: 15, half: 23},
	} {
		t.Run(fmt.Sprintf("MaxSkip %d", c.maxSkip), func(t *testing.T) {
			n := newLinkSim(t)
			options := func(o LinkOptions) LinkOptions {
				o.Driver.RekeyTimeout = 2 * tries * linkResend
				o.Channel.MaxSkip = c.maxSkip
				return o
			}
			n.a.options, n.b.options = options, options
			n.start()
			n.settleWithin("first channel", linkTimeout)
			n.run(linkTimeout)
			a, b := n.a, n.b
			if got := a.l.Status().MaxSkip; got != c.maxSkip {
				t.Fatalf("the Link reports a MaxSkip of %d, want %d", got, c.maxSkip)
			}
			a.canInitiate = false
			n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
			start := a.l.Status().NextSequence

			// What a peer that is not heard is sent: resends while fewer
			// than the quarter were sealed, and one echo for each probe up
			// to the three eighths.
			var want []uint64
			for count := uint64(0); count < c.eighths; {
				sealed := uint64(1)
				for count+sealed < c.quarter && sealed < tries {
					sealed++
				}
				want = append(want, sealed)
				count += sealed
			}
			each := spendEchoes(t, n, a)
			if fmt.Sprint(each) != fmt.Sprint(want) {
				t.Fatalf("echoes sealed by each probe of a peer that is not heard: %v; with a quarter of %d and three eighths of %d it is %v", each, c.quarter, c.eighths, want)
			}
			if got := a.l.Status().NextSequence - start; got != c.eighths {
				t.Fatalf("%d echoes sealed before Probe was refused, want %d, three times an eighth of MaxSkip rounded down", got, c.eighths)
			}

			// Each time the peer is heard, one more probe seals one echo,
			// up to the half and not past it.
			heard := func() {
				t.Helper()
				frame, err := b.l.Seal([]byte("heard"))
				if err != nil {
					t.Fatal(err)
				}
				if out := n.receiveOn(a, frame); !out.Delivered {
					t.Fatalf("the peer's record: dropped %v", out.Dropped)
				}
			}
			for total := c.eighths; total < c.half; total++ {
				heard()
				if sealed, err := n.probeSealing(a); err != nil || sealed != 1 {
					t.Fatalf("with %d echoes unanswered of a half of %d, the probe after the peer was heard: %d echoes, %v", total, c.half, sealed, err)
				}
				if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
					t.Fatalf("with %d echoes unanswered, a second probe after the peer was heard once: %v", total+1, err)
				}
			}
			heard()
			if sealed, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
				t.Fatalf("with %d echoes unanswered, half of MaxSkip rounded down, the probe after the peer was heard sealed %d echoes: %v", c.half, sealed, err)
			}
			if got := a.l.Status().NextSequence - start; got != c.half {
				t.Fatalf("%d echoes sealed in all, want %d, half of MaxSkip rounded down", got, c.half)
			}
		})
	}
}
