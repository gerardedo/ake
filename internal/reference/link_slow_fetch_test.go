// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// An end whose fetch takes time prepares one handshake at a time, reserves
// no one-time prekey for a handshake its Link has stopped wanting, and
// prepares again when it is next asked.
//
// Alice's fetch takes eight seconds and bob's three. Both are asked at the
// start. Alice's Link asks again while she fetches, which begins nothing;
// bob's handshake gives the pair its channel before her fetch returns, so
// her status read ends the preparation and no prekey of bob's is reserved.
// Then bob restarts and can start no handshake, alice having published one
// prekey only: his hint has alice probe the channel, the probe fails, her
// Link asks, and the request finds no preparation running. She prepares one
// handshake, which reserves the one prekey of bob's that the whole run
// spends, and the pair settles.
func TestLinkPairSlowFetchPreparesOneHandshakeAndStopsALateOne(t *testing.T) {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = alice.Close() })
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bob.Close() })
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	const stock = 16
	if err := alice.Publish(1); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(stock); err != nil {
		t.Fatal(err)
	}
	left := func(id string) int {
		t.Helper()
		n, err := dir.OneTimeKeyCount(id)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	pair, err := reference.NewLinkPair(alice, bob, "slow fetch")
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	const slow, quick = 8 * time.Second, 3 * time.Second
	pair.FetchDelay = [2]time.Duration{slow, quick}

	var repeats, stopped, hints [2]int
	var events [2][]record.LinkEvent
	advance := func(seconds int, until func() bool) bool {
		for range seconds {
			report := pair.Advance(time.Second)
			for i := range 2 {
				repeats[i] += report.Repeats[i]
				stopped[i] += report.Stopped[i]
				hints[i] += report.Hints[i]
				events[i] = append(events[i], report.Events[i]...)
			}
			if until != nil && until() {
				return true
			}
		}
		return until == nil
	}

	if !advance(int(slow/time.Second)+4, pair.Settled) {
		first, second := pair.Status()
		t.Fatalf("the pair did not settle on bob's channel: %+v and %+v", first, second)
	}
	if first, second := pair.Status(); first.Initiator || !second.Initiator {
		t.Fatalf("the first channel is not the one bob started: %+v and %+v", first, second)
	}
	// Alice's fetch returns.
	advance(int(slow/time.Second), nil)
	if repeats[0] == 0 {
		t.Error("alice's Link did not ask again while she was fetching: the test shows nothing of a request that arrives during a preparation")
	}
	if stopped != [2]int{1, 0} {
		t.Errorf("the status read ended %d preparations of alice's and %d of bob's; want alice's one, which returned after the pair had its channel", stopped[0], stopped[1])
	}
	if got := left("bob"); got != stock {
		t.Errorf("%d of bob's %d one-time prekeys are left with no handshake of alice's started: a prekey was reserved for a handshake the Link did not want", got, stock)
	}
	if got := left("alice"); got != 0 {
		t.Errorf("%d of alice's one-time prekeys are left; bob's handshake reserved the one she published", got)
	}
	if !pair.Settled() {
		t.Fatal("the pair does not hold its channel after alice's fetch returned")
	}

	// Bob restarts and finds no prekey of alice's. Only alice can bring the
	// pair back: half a rekey timeout for her probe, her fetch, and the
	// exchange after it.
	if err := pair.Restart(false); err != nil {
		t.Fatal(err)
	}
	events = [2][]record.LinkEvent{}
	limit := int((reference.DriverRekeyTimeout/2+slow)/time.Second) + 20
	if !advance(limit, pair.Settled) {
		first, second := pair.Status()
		t.Fatalf("the pair did not settle within %d seconds of bob's restart: %+v and %+v; alice's Link asked %d times during a preparation and her status read ended %d",
			limit, first, second, repeats[0], stopped[0])
	}
	if hints[1] == 0 {
		t.Error("the restarted party sent no hint")
	}
	if !hasLinkEvent(events[0], record.LinkReplaced) || !hasLinkEvent(events[1], record.LinkUp) {
		t.Errorf("events after the restart: %v and %v", events[0], events[1])
	}
	if first, second := pair.Status(); !first.Initiator || second.Initiator {
		t.Errorf("the party that could start a handshake is not the initiator: %+v and %+v", first, second)
	}
	if got := left("bob"); got != stock-1 {
		t.Errorf("%d of bob's %d one-time prekeys are left after one handshake of alice's; want %d: every prekey reserved was for a handshake the Link took", got, stock, stock-1)
	}
	// Bob's Link asks after his restart too, and he prepares although alice
	// has no prekey left to fetch. Whether alice's handshake arrives before
	// his fetch returns depends on the delays their Links drew: when it
	// does, his status read ends that preparation.
	if stopped[0] != 1 || stopped[1] > 1 {
		t.Errorf("the status read ended %d preparations of alice's and %d of bob's over the whole run; want alice's one, and of bob's at most the one his restart began", stopped[0], stopped[1])
	}
	requirePairCarriesData(t, pair, "after the slow fetch")
}
