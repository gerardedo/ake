// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"fmt"
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// With LinkPairOptions.Inband the pair's Links rekey their channel in-band
// by themselves while it carries records, with nothing more of the pair's
// loop: over five minutes with a record each way every second, at the
// default RekeyInterval of two minutes, both ends report each rekey
// completed and nothing else, every record arrives, the channel is kept,
// and no one-time prekey is spent after the handshake that made it.
func TestLinkPairInbandRekeys(t *testing.T) {
	pair, dir := inbandLinkPair(t)
	settle(t, pair, 60, "start")
	stock := func() int {
		t.Helper()
		total := 0
		for _, name := range []string{"alice", "bob"} {
			n, err := dir.OneTimeKeyCount(name)
			if err != nil {
				t.Fatal(err)
			}
			total += n
		}
		return total
	}
	before := stock()
	first, _ := pair.Status()
	tag := first.Tag

	var completed [2]int
	for second := range 5 * 60 {
		for i, fromFirst := range []bool{true, false} {
			if err := pair.Send(fromFirst, fmt.Appendf(nil, "%d from %d", second, i)); err != nil {
				t.Fatalf("second %d: send from end %d: %v", second, i, err)
			}
		}
		report := pair.Advance(time.Second)
		for i := range 2 {
			if want := fmt.Sprintf("%d from %d", second, 1-i); len(report.Delivered[i]) != 1 || string(report.Delivered[i][0]) != want {
				t.Fatalf("second %d: end %d received %q, want %q", second, i, report.Delivered[i], want)
			}
			for _, event := range report.Events[i] {
				if event != record.LinkInbandRekeyCompleted {
					t.Fatalf("second %d: end %d reported %v", second, i, event)
				}
				completed[i]++
			}
		}
	}
	if completed[0] < 2 || completed[1] != completed[0] {
		t.Fatalf("in-band rekeys completed: %d and %d, want two or more at each end", completed[0], completed[1])
	}
	a, b := pair.Status()
	if a.Tag != tag || b.Tag != tag || a.Epoch != uint32(completed[0]) || b.Epoch != uint32(completed[0]) {
		t.Fatalf("ends on tags %x and %x at epochs %d and %d, want tag %x and epoch %d", a.Tag, b.Tag, a.Epoch, b.Epoch, tag, completed[0])
	}
	if after := stock(); after != before {
		t.Fatalf("one-time prekeys published: %d before the traffic, %d after", before, after)
	}
}

// inbandLinkPair returns a pair built with LinkPairOptions.Inband between
// two parties that publish four one-time prekeys each, and their directory.
func inbandLinkPair(t *testing.T) (*reference.LinkPair, *reference.Directory) {
	t.Helper()
	dir := reference.NewDirectory()
	var parties [2]*reference.Party
	for i, name := range []string{"alice", "bob"} {
		party, err := reference.NewParty(name, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = party.Close() })
		if err := party.Publish(4); err != nil {
			t.Fatal(err)
		}
		parties[i] = party
	}
	if err := parties[0].Trust("bob", parties[1].PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := parties[1].Trust("alice", parties[0].PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	pair, err := reference.NewLinkPairWithOptions(parties[0], parties[1], "in-band", reference.LinkPairOptions{Inband: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pair.Close)
	return pair, dir
}

// A pair is not settled while its initiator reports a rekey: over three
// minutes with a record each way every second, at the default RekeyInterval
// of two minutes, the initiator runs an in-band rekey, and after no step
// that leaves it running, an offer that waits for its answer among them, is
// the pair settled. Once the rekey has completed the pair settles again.
func TestLinkPairIsNotSettledDuringARekey(t *testing.T) {
	pair, _ := inbandLinkPair(t)
	settle(t, pair, 60, "start")
	rekeying, completed := 0, 0
	for step := range 3 * 60 {
		for _, fromFirst := range []bool{true, false} {
			if err := pair.Send(fromFirst, fmt.Appendf(nil, "%d", step)); err != nil {
				t.Fatalf("second %d: %v", step, err)
			}
		}
		report := pair.Advance(time.Second)
		for _, event := range report.Events[0] {
			if event == record.LinkInbandRekeyCompleted {
				completed++
			}
		}
		a, b := pair.Status()
		initiator := a
		if b.Initiator {
			initiator = b
		}
		if initiator.Rekeying {
			rekeying++
			if pair.Settled() {
				t.Fatalf("second %d: settled while the initiator rekeys: %+v and %+v", step, a, b)
			}
		}
	}
	if rekeying == 0 || completed == 0 {
		t.Fatalf("steps with a rekey running: %d, rekeys completed: %d; want one or more of each", rekeying, completed)
	}
	settle(t, pair, 60, "after the rekeys")
}
