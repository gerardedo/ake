// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// linkPairParties returns two parties that trust each other and have each
// published the given number of one-time prekeys.
func linkPairParties(t *testing.T, aliceOTKs, bobOTKs int) (*reference.Party, *reference.Party) {
	t.Helper()
	alice, bob := driverLinkParties(t, bobOTKs)
	if err := alice.Publish(aliceOTKs); err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

// settle advances the pair one second at a time until it is settled, and
// fails after limit steps. It returns everything the two ends reported.
func settle(t *testing.T, pair *reference.LinkPair, limit int, what string) reference.LinkPairReport {
	t.Helper()
	var all reference.LinkPairReport
	for range limit {
		report := pair.Advance(time.Second)
		for i := range 2 {
			all.Delivered[i] = append(all.Delivered[i], report.Delivered[i]...)
			all.Events[i] = append(all.Events[i], report.Events[i]...)
			all.Hints[i] += report.Hints[i]
		}
		if pair.Settled() {
			return all
		}
	}
	first, second := pair.Status()
	t.Fatalf("%s: not settled after %d steps: %+v and %+v", what, limit, first, second)
	return all
}

// requirePairCarriesData sends one message each way and requires both to
// arrive.
func requirePairCarriesData(t *testing.T, pair *reference.LinkPair, label string) {
	t.Helper()
	if err := pair.Send(true, []byte(label+" to second")); err != nil {
		t.Fatal(err)
	}
	if err := pair.Send(false, []byte(label+" to first")); err != nil {
		t.Fatal(err)
	}
	report := pair.Advance(time.Second)
	if len(report.Delivered[1]) != 1 || string(report.Delivered[1][0]) != label+" to second" ||
		len(report.Delivered[0]) != 1 || string(report.Delivered[0][0]) != label+" to first" {
		t.Fatalf("%s: second received %q, first received %q", label, report.Delivered[1], report.Delivered[0])
	}
}

func hasLinkEvent(events []record.LinkEvent, want record.LinkEvent) bool {
	for _, event := range events {
		if event == want {
			return true
		}
	}
	return false
}

// Two parties that start together both ask for a handshake at once and end
// on one channel. Then either of them restarts, or both: the one that lost
// its channel starts a new one, the other learns of it from the handshake
// alone, and nothing is decided by anyone who can see both ends.
func TestLinkPairComesBackAfterARestart(t *testing.T) {
	for name, restart := range map[string][]bool{
		"the first party":  {true},
		"the second party": {false},
		"both parties":     {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			alice, bob := linkPairParties(t, 16, 16)
			pair, err := reference.NewLinkPair(alice, bob, "restart")
			if err != nil {
				t.Fatal(err)
			}
			defer pair.Close()
			settle(t, pair, 10, "first channel")
			requirePairCarriesData(t, pair, "before the restart")

			for _, first := range restart {
				if err := pair.Restart(first); err != nil {
					t.Fatal(err)
				}
			}
			if err := pair.Send(restart[0], []byte("too early")); !errors.Is(err, record.ErrNoChannel) {
				t.Fatalf("Seal at a restarted end: %v, want ErrNoChannel", err)
			}
			report := settle(t, pair, 10, "after the restart")
			for i, first := range []bool{true, false} {
				restarted := len(restart) == 2 || restart[0] == first
				want := record.LinkReplaced
				if restarted {
					want = record.LinkUp
				}
				if !hasLinkEvent(report.Events[i], want) {
					t.Fatalf("end %d (restarted=%v) reported %v, want %v", i, restarted, report.Events[i], want)
				}
			}
			requirePairCarriesData(t, pair, "after the restart")
			if err := pair.StartRekey(); err != nil {
				t.Fatal(err)
			}
			var completed [2]bool
			for step := 0; !completed[0] || !completed[1]; step++ {
				if step == 10 {
					t.Fatalf("the rekey did not complete at both ends: %v", completed)
				}
				report := pair.Advance(time.Second)
				for i := range 2 {
					completed[i] = completed[i] || hasLinkEvent(report.Events[i], record.LinkRekeyCompleted)
				}
			}
			requirePairCarriesData(t, pair, "after the rekey")
		})
	}
}

// A party that restarted and finds no prekeys published for its peer cannot
// start a handshake. It sends a hint. The peer, which still holds the old
// channel, does not believe the hint: it probes that channel, gets no
// answer, and only then starts a new one from its side.
func TestLinkPairHintWhenThePeerPublishesNoPrekeys(t *testing.T) {
	alice, bob := linkPairParties(t, 1, 16)
	pair, err := reference.NewLinkPair(alice, bob, "hint")
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	// Bob's first handshake uses the one prekey Alice published.
	settle(t, pair, 10, "first channel")
	requirePairCarriesData(t, pair, "before the restart")

	if err := pair.Restart(false); err != nil {
		t.Fatal(err)
	}
	// Half a rekey timeout for the probe, and the exchange after it.
	limit := int(reference.DriverRekeyTimeout/time.Second)/2 + 10
	report := settle(t, pair, limit, "after a restart without prekeys")
	if report.Hints[1] == 0 {
		t.Fatal("the restarted party sent no hint")
	}
	if !hasLinkEvent(report.Events[0], record.LinkReplaced) || !hasLinkEvent(report.Events[1], record.LinkUp) {
		t.Fatalf("events: %v and %v", report.Events[0], report.Events[1])
	}
	first, second := pair.Status()
	if !first.Initiator || second.Initiator {
		t.Fatalf("the party that could start a handshake is not the initiator: %+v, %+v", first, second)
	}
	requirePairCarriesData(t, pair, "after the hint")
}

// Over paths that lose a fifth of everything, a pair still settles, comes
// back after each restart, and delivers nothing twice.
func TestLinkPairOverLossyPaths(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 2
	}
	for seed := range seeds {
		alice, bob := linkPairParties(t, 64, 64)
		pair, err := reference.NewLinkPair(alice, bob, "lossy")
		if err != nil {
			t.Fatal(err)
		}
		rng := rand.New(rand.NewPCG(uint64(seed), 7))
		pair.Lose = func(bool) bool { return rng.IntN(5) == 0 }
		seen := [2]map[string]bool{{}, {}}
		sent := 0
		for round := range 4 {
			if round > 0 {
				if err := pair.Restart(rng.IntN(2) == 0); err != nil {
					t.Fatal(err)
				}
			}
			for step := 0; ; step++ {
				if step > 600 {
					first, second := pair.Status()
					t.Fatalf("seed %d round %d: not settled: %+v and %+v", seed, round, first, second)
				}
				if err := pair.Send(step%2 == 0, []byte(fmt.Sprintf("message %d", sent))); err == nil {
					sent++
				}
				report := pair.Advance(time.Second)
				for i := range 2 {
					for _, message := range report.Delivered[i] {
						if seen[i][string(message)] {
							t.Fatalf("seed %d: %q was delivered twice", seed, message)
						}
						seen[i][string(message)] = true
					}
				}
				if step >= 20 && pair.Settled() {
					break
				}
			}
		}
		pair.Lose = nil
		settle(t, pair, 600, "once the paths are clean")
		requirePairCarriesData(t, pair, "at the end")
		pair.Close()
	}
}

// Example_linkPair runs two parties with a record.Link each: they settle on
// a channel, exchange data, one of them restarts, and the pair comes back
// without either being told what the other holds. The application's part is
// in LinkPair: the two paths, the handshakes the Link asks for, and the
// timer.
func Example_linkPair() {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = alice.Close() }()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = bob.Close() }()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		panic(err)
	}
	// Either party may have to start a handshake, so both publish prekeys.
	if err := alice.Publish(8); err != nil {
		panic(err)
	}
	if err := bob.Publish(8); err != nil {
		panic(err)
	}

	pair, err := reference.NewLinkPair(alice, bob, "example-link")
	if err != nil {
		panic(err)
	}
	defer pair.Close()
	// advance runs the pair until it is settled and returns what happened.
	advance := func() (events [2][]record.LinkEvent, delivered [2][][]byte) {
		for range 20 {
			report := pair.Advance(time.Second)
			for i := range 2 {
				events[i] = append(events[i], report.Events[i]...)
				delivered[i] = append(delivered[i], report.Delivered[i]...)
			}
			if pair.Settled() {
				return events, delivered
			}
		}
		panic("the pair did not settle")
	}

	events, _ := advance()
	fmt.Println("alice:", events[0], "bob:", events[1])

	if err := pair.Send(true, []byte("hello bob")); err != nil {
		panic(err)
	}
	report := pair.Advance(time.Second)
	fmt.Printf("bob received %q\n", report.Delivered[1])

	// Bob restarts. He has no channel, and Alice is told nothing.
	if err := pair.Restart(false); err != nil {
		panic(err)
	}
	// Without a channel his Seal refuses with record.ErrNoChannel, which is
	// no failure: he keeps the plaintext and sends it once a channel is up.
	kept := []byte("back again")
	err = pair.Send(false, kept)
	fmt.Println("bob has no channel:", errors.Is(err, record.ErrNoChannel))
	events, _ = advance()
	fmt.Println("alice:", events[0], "bob:", events[1])

	if err := pair.Send(false, kept); err != nil {
		panic(err)
	}
	report = pair.Advance(time.Second)
	fmt.Printf("alice received %q\n", report.Delivered[0])

	// Output:
	// alice: [up] bob: [up]
	// bob received ["hello bob"]
	// bob has no channel: true
	// alice: [replaced] bob: [up]
	// alice received ["back again"]
}
