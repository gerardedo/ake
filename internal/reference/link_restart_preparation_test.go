// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
)

// A restart ends the preparation that was running at that end: the request
// of the restarted end's new Link begins a preparation of its own, and the
// fetch of the one before reserves nothing when it returns.
//
// Alice's fetch takes twenty seconds, and bob's ten minutes, so that only
// alice's preparations reserve a prekey of bob's while the test runs. Both
// are asked at the start. Alice restarts two seconds later, in the middle of
// her fetch, and her new Link asks at once. Her first preparation's fetch
// would have returned at twenty-one seconds: nothing is reserved then, and
// the one prekey her new Link's preparation reserves is reserved twenty
// seconds after that Link asked, which settles the pair.
func TestLinkPairRestartEndsThePreparationThatWasRunning(t *testing.T) {
	dir := reference.NewDirectory()
	parties := [2]*reference.Party{}
	for i, id := range []string{"alice", "bob"} {
		party, err := reference.NewParty(id, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = party.Close() })
		parties[i] = party
	}
	alice, bob := parties[0], parties[1]
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	const stock = 4
	for _, party := range parties {
		if err := party.Publish(stock); err != nil {
			t.Fatal(err)
		}
	}
	left := func() int {
		t.Helper()
		n, err := dir.OneTimeKeyCount("bob")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	pair, err := reference.NewLinkPair(alice, bob, "restart during a preparation")
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	const fetch = 20 * time.Second
	pair.FetchDelay = [2]time.Duration{fetch, 10 * time.Minute}

	pair.Advance(time.Second)
	pair.Advance(time.Second)
	if err := pair.Restart(true); err != nil {
		t.Fatal(err)
	}
	if report := pair.Advance(time.Second); report.Repeats[0] != 0 {
		t.Fatalf("the request of alice's new Link counted as %d repeats of a preparation: the one her old Link began was still running", report.Repeats[0])
	}
	// Twenty-two seconds from the start: the old fetch returned a second ago.
	for range 19 {
		pair.Advance(time.Second)
	}
	if got := left(); got != stock {
		t.Fatalf("%d of bob's %d one-time prekeys are left when the fetch begun before the restart returned: that preparation reserved one", got, stock)
	}
	// The new Link asked at three seconds, so its fetch returns at
	// twenty-three, and the pair settles on alice's channel.
	settled := false
	for range 10 {
		pair.Advance(time.Second)
		if settled = pair.Settled(); settled {
			break
		}
	}
	if !settled {
		first, second := pair.Status()
		t.Fatalf("the pair did not settle after the new Link's fetch returned: %+v and %+v", first, second)
	}
	if got := left(); got != stock-1 {
		t.Errorf("%d of bob's %d one-time prekeys are left after alice's handshake; want %d", got, stock, stock-1)
	}
	if first, second := pair.Status(); !first.Initiator || second.Initiator {
		t.Errorf("the channel is not the one alice started: %+v and %+v", first, second)
	}
	requirePairCarriesData(t, pair, "after a restart during a preparation")
}
