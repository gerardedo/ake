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

// driverLinkParties returns two parties that trust each other, the second of
// which has published otks one-time prekeys.
func driverLinkParties(t *testing.T, otks int) (*reference.Party, *reference.Party) {
	t.Helper()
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
	if err := bob.Publish(otks); err != nil {
		t.Fatal(err)
	}
	return alice, bob
}

// advanceUntil advances the link one second at a time until done reports
// true, and fails after limit steps.
func advanceUntil(t *testing.T, link *reference.DriverLink, limit int, what string, done func(reference.LinkReport) bool) {
	t.Helper()
	for range limit {
		report, err := link.Advance(time.Second)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if done(report) {
			return
		}
	}
	t.Fatalf("%s: not reached in %d steps", what, limit)
}

func requireLinkEpoch(t *testing.T, link *reference.DriverLink, want uint32) {
	t.Helper()
	initiatorSend, initiatorReceive, responderSend, responderReceive, err := link.Epochs()
	if err != nil {
		t.Fatal(err)
	}
	if initiatorSend != want || initiatorReceive != want || responderSend != want || responderReceive != want {
		t.Fatalf("epochs: initiator %d/%d, responder %d/%d; want all %d", initiatorSend, initiatorReceive, responderSend, responderReceive, want)
	}
}

func hasEvent(events []record.DriverEvent, want record.DriverEvent) bool {
	for _, event := range events {
		if event == want {
			return true
		}
	}
	return false
}

// Real parties, with their prekey stores and handshakes, rekey a Driver pair
// again and again over a link that loses a quarter of the records in each
// direction, while data flows both ways. No rekey may leave the pair needing
// a rebuild, no record may be delivered twice, and once the link is quiet
// both endpoints are on the same epoch.
func TestDriverLinkRekeysOverLossyLink(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 2
	}
	for seed := range seeds {
		for _, quietResponder := range []bool{false, true} {
			name := fmt.Sprintf("seed=%d", seed)
			if quietResponder {
				name += "/quiet responder"
			}
			t.Run(name, func(t *testing.T) {
				alice, bob := driverLinkParties(t, 64)
				link, err := reference.EstablishDriverLink(alice, bob, "lossy")
				if err != nil {
					t.Fatal(err)
				}
				defer link.Close()
				rng := rand.New(rand.NewPCG(uint64(seed), 0x6c696e6b))
				link.Lose = func(bool) bool { return rng.Float64() < 0.25 }

				seen := map[string]bool{}
				completed, aborted, started, sent := 0, 0, 0, 0
				account := func(report reference.LinkReport) {
					t.Helper()
					for _, payload := range append(report.ToInitiator, report.ToResponder...) {
						if seen[string(payload)] {
							t.Fatalf("%q was delivered twice", payload)
						}
						seen[string(payload)] = true
					}
					for _, event := range report.InitiatorEvents {
						switch event {
						case record.DriverRekeyCompleted:
							completed++
						case record.DriverRekeyAborted:
							aborted++
						}
					}
				}
				for step := range 1200 {
					if rng.IntN(2) == 0 {
						sent++
						if err := link.Send(true, fmt.Appendf(nil, "to-bob-%d", sent)); err != nil {
							t.Fatalf("step %d: %v", step, err)
						}
					}
					if !quietResponder && rng.IntN(2) == 0 {
						sent++
						if err := link.Send(false, fmt.Appendf(nil, "to-alice-%d", sent)); err != nil {
							t.Fatalf("step %d: %v", step, err)
						}
					}
					if started < 40 && !link.Rekeying() && rng.IntN(25) == 0 {
						if rng.IntN(8) == 0 {
							link.DropNextHandshake()
						}
						switch err := link.StartRekey(); {
						case err == nil:
							started++
						case errors.Is(err, record.ErrRekeyState):
							// The previous rekey has not completed in both
							// directions yet.
						default:
							t.Fatalf("step %d: StartRekey = %v", step, err)
						}
					}
					report, err := link.Advance(time.Second)
					if err != nil {
						t.Fatalf("step %d: %v", step, err)
					}
					account(report)
				}

				link.Lose = nil
				advanceUntil(t, link, 200, "the link going quiet", func(report reference.LinkReport) bool {
					account(report)
					return !link.Rekeying() && link.InFlight() == 0
				})
				requireLinkEpoch(t, link, uint32(completed))
				if completed == 0 || completed+aborted != started {
					t.Fatalf("%d rekeys started, %d completed, %d aborted", started, completed, aborted)
				}
				t.Logf("%d rekeys completed and %d aborted; %d of %d data records delivered", completed, aborted, len(seen), sent)
			})
		}
	}
}

// A handshake that never reaches the responder costs one attempt: the
// initiator withdraws it at its timeout, and the next rekey completes.
func TestDriverLinkLostHandshakeIsAbortedAndRetried(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "lost-handshake")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.DropNextHandshake()
	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	if err := link.StartRekey(); !errors.Is(err, record.ErrRekeyState) {
		t.Fatalf("StartRekey during an attempt = %v, want record.ErrRekeyState", err)
	}
	advanceUntil(t, link, 40, "the initiator's timeout", func(report reference.LinkReport) bool {
		return hasEvent(report.InitiatorEvents, record.DriverRekeyAborted)
	})
	requireLinkEpoch(t, link, 0)

	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	advanceUntil(t, link, 10, "the second rekey", func(report reference.LinkReport) bool {
		return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
	})
	requireLinkEpoch(t, link, 1)
}

// The responder sends nothing of its own and the one record it sends on the
// new epoch is lost. The initiator's retransmission draws it again.
func TestDriverLinkQuietResponderRecoversLostEpochOpener(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "quiet")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	// The responder sends two records to the initiator during a rekey: the
	// reply, then its first record of the new epoch. Lose the second.
	toInitiator := 0
	link.Lose = func(toResponder bool) bool {
		if toResponder {
			return false
		}
		toInitiator++
		return toInitiator == 2
	}
	followed := false
	advanceUntil(t, link, 20, "the rekey", func(report reference.LinkReport) bool {
		followed = followed || hasEvent(report.ResponderEvents, record.DriverRekeyCompleted)
		return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
	})
	if !followed || toInitiator < 3 {
		t.Fatalf("responder followed=%v after %d records to the initiator; the lost record was not sent again", followed, toInitiator)
	}
	requireLinkEpoch(t, link, 1)
}

// After the responder restarts it has no Channel. A handshake marked as a
// new channel gives both parties a fresh pair on epoch 0, and a handshake
// marked as a rekey then rekeys that pair: the responder acts on the mark it
// reads in the handshake's first record.
func TestDriverLinkRebuildsAfterRestartAndThenRekeys(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "restart")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	advanceUntil(t, link, 10, "the first rekey", func(report reference.LinkReport) bool {
		return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
	})
	requireLinkEpoch(t, link, 1)

	if err := bob.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := link.Rebuild(); err != nil {
		t.Fatal(err)
	}
	requireLinkEpoch(t, link, 0)
	if err := link.Send(true, []byte("after the rebuild")); err != nil {
		t.Fatal(err)
	}
	advanceUntil(t, link, 3, "data on the rebuilt pair", func(report reference.LinkReport) bool {
		return len(report.ToResponder) == 1 && string(report.ToResponder[0]) == "after the rebuild"
	})

	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	advanceUntil(t, link, 10, "a rekey of the rebuilt pair", func(report reference.LinkReport) bool {
		return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
	})
	requireLinkEpoch(t, link, 1)
}

// Example_driverLink runs two parties' record Drivers over an in-process
// link: data, a rekey started from a handshake marked as a rekey, and, after
// the responder restarts, a new pair from a handshake marked as a new
// channel. The application's part is the loop inside DriverLink.Advance:
// pass each record to Driver.Receive, send what it returns, call Driver.Tick.
func Example_driverLink() {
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
	if err := bob.Publish(4); err != nil {
		panic(err)
	}

	link, err := reference.EstablishDriverLink(alice, bob, "channel-7")
	if err != nil {
		panic(err)
	}
	defer link.Close()
	step := func() reference.LinkReport {
		report, err := link.Advance(time.Second)
		if err != nil {
			panic(err)
		}
		for _, payload := range report.ToResponder {
			fmt.Printf("bob received %q\n", payload)
		}
		for _, event := range report.InitiatorEvents {
			fmt.Println("alice:", event)
		}
		for _, event := range report.ResponderEvents {
			fmt.Println("bob:", event)
		}
		return report
	}

	if err := link.Send(true, []byte("hello")); err != nil {
		panic(err)
	}
	step()

	if err := link.StartRekey(); err != nil {
		panic(err)
	}
	for link.Rekeying() || link.InFlight() > 0 {
		step()
	}
	epoch, _, _, _, err := link.Epochs()
	if err != nil {
		panic(err)
	}
	fmt.Println("epoch:", epoch)

	if err := bob.Restart(); err != nil {
		panic(err)
	}
	if err := link.Rebuild(); err != nil {
		panic(err)
	}
	epoch, _, _, _, err = link.Epochs()
	if err != nil {
		panic(err)
	}
	fmt.Println("epoch after the rebuild:", epoch)
	if err := link.Send(true, []byte("hello again")); err != nil {
		panic(err)
	}
	step()

	// Output:
	// bob received "hello"
	// bob: rekey completed
	// alice: rekey completed
	// epoch: 1
	// epoch after the rebuild: 0
	// bob received "hello again"
}
