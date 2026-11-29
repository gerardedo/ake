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

// An attacker on the path sees every record and may send any bytes to either
// endpoint: old records again, records turned back on their sender, altered
// records, cut-off records and noise. It holds no key. Besides that the link
// loses a tenth of the genuine records. Nothing the attacker sends may be
// delivered as data, no genuine record may be delivered twice, and rekeys
// must still complete: adding traffic is not enough to stop one.
func TestDriverLinkPathAttacker(t *testing.T) {
	seeds := 6
	if testing.Short() {
		seeds = 2
	}
	for seed := range seeds {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			alice, bob := driverLinkParties(t, 64)
			link, err := reference.EstablishDriverLink(alice, bob, "attacked")
			if err != nil {
				t.Fatal(err)
			}
			defer link.Close()
			rng := rand.New(rand.NewPCG(uint64(seed), 0x61747461636b))

			// history[1] holds the records sent toward the responder,
			// history[0] those sent toward the initiator.
			var history [2][][]byte
			index := func(toResponder bool) int {
				if toResponder {
					return 1
				}
				return 0
			}
			link.Tap = func(toResponder bool, wire []byte) {
				history[index(toResponder)] = append(history[index(toResponder)], append([]byte(nil), wire...))
			}
			link.Lose = func(bool) bool { return rng.Float64() < 0.10 }

			attacks := 0
			attack := func() {
				toResponder := rng.IntN(2) == 0
				seen := history[index(toResponder)]
				if len(seen) == 0 {
					return
				}
				victim := seen[rng.IntN(len(seen))]
				attacks++
				switch rng.IntN(6) {
				case 0: // replay, possibly from before a rekey
					link.Inject(toResponder, victim)
				case 1: // reflect onto its sender
					link.Inject(!toResponder, victim)
				case 2: // one bit altered, in the header or the body
					altered := append([]byte(nil), victim...)
					altered[rng.IntN(len(altered))] ^= 1 << rng.IntN(8)
					link.Inject(toResponder, altered)
				case 3: // cut off
					link.Inject(toResponder, victim[:rng.IntN(len(victim))])
				case 4: // noise
					noise := make([]byte, rng.IntN(200))
					for i := range noise {
						noise[i] = byte(rng.Uint32())
					}
					link.Inject(toResponder, noise)
				case 5: // a burst of one record
					for range 20 {
						link.Inject(toResponder, victim)
					}
				}
			}

			sent := map[string]bool{}
			delivered := map[string]bool{}
			completed, started := 0, 0
			account := func(report reference.LinkReport) {
				t.Helper()
				for direction, payloads := range map[string][][]byte{"alice": report.ToInitiator, "bob": report.ToResponder} {
					for _, payload := range payloads {
						key := direction + ":" + string(payload)
						if !sent[key] {
							t.Fatalf("%s received %q, which nobody sent to it", direction, payload)
						}
						if delivered[key] {
							t.Fatalf("%s received %q twice", direction, payload)
						}
						delivered[key] = true
					}
				}
				for _, event := range report.InitiatorEvents {
					if event == record.DriverRekeyCompleted {
						completed++
					}
				}
			}
			attacking := true
			for step := range 1000 {
				for _, fromInitiator := range []bool{true, false} {
					if rng.IntN(2) != 0 {
						continue
					}
					to := "alice"
					if fromInitiator {
						to = "bob"
					}
					payload := fmt.Sprintf("data-%d", len(sent))
					sent[to+":"+payload] = true
					if err := link.Send(fromInitiator, []byte(payload)); err != nil {
						t.Fatalf("step %d: %v", step, err)
					}
				}
				if started < 30 && !link.Rekeying() && rng.IntN(25) == 0 {
					switch err := link.StartRekey(); {
					case err == nil:
						started++
					case errors.Is(err, record.ErrRekeyState):
					default:
						t.Fatalf("step %d: StartRekey = %v", step, err)
					}
				}
				if attacking {
					for range rng.IntN(4) {
						attack()
					}
				}
				report, err := link.Advance(time.Second)
				if err != nil {
					t.Fatalf("step %d: %v", step, err)
				}
				account(report)
			}

			attacking = false
			link.Lose = nil
			advanceUntil(t, link, 200, "the link going quiet", func(report reference.LinkReport) bool {
				account(report)
				return !link.Rekeying() && link.InFlight() == 0
			})
			requireLinkEpoch(t, link, uint32(completed))
			if completed == 0 || completed != started {
				t.Fatalf("%d rekeys started and %d completed under %d attacks", started, completed, attacks)
			}
			t.Logf("%d rekeys completed under %d attacks; %d of %d data records delivered", completed, attacks, len(delivered), len(sent))
		})
	}
}

// Replaying a record to a responder that has just followed makes it send its
// first record of the new epoch again, which is how it answers an initiator
// that is still waiting. However many copies arrive, it does so at most once
// per resend interval, so an attacker gains no amplification.
func TestDriverLinkReplayDrawsAtMostOneRetransmissionPerInterval(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "amplification")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	var toResponder [][]byte
	link.Tap = func(direction bool, wire []byte) {
		if direction {
			toResponder = append(toResponder, append([]byte(nil), wire...))
		}
	}
	if err := link.StartRekey(); err != nil {
		t.Fatal(err)
	}
	advanceUntil(t, link, 10, "the rekey", func(report reference.LinkReport) bool {
		return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
	})
	// The initiator's last retransmission and the responder's answer to it
	// may still be in flight; let them land.
	advanceUntil(t, link, 5, "the link going quiet", func(reference.LinkReport) bool {
		return link.InFlight() == 0
	})
	if len(toResponder) == 0 {
		t.Fatal("no record toward the responder was recorded")
	}

	// Five bursts within half an interval, each replaying every record the
	// initiator ever sent, fifty times over.
	retransmissions := 0
	for range 5 {
		for range 50 {
			for _, wire := range toResponder {
				link.Inject(true, wire)
			}
		}
		report, err := link.Advance(reference.DriverResendInterval / 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(report.ToResponder) != 0 {
			t.Fatalf("a replayed record was delivered: %q", report.ToResponder)
		}
		retransmissions += link.InFlight()
	}
	if retransmissions != 1 {
		t.Fatalf("%d records sent in answer to %d replayed ones, want 1", retransmissions, 5*50*len(toResponder))
	}
}

// A process can die at any point of a rekey. This crashes one endpoint after
// each step, restarts its party, and records what the survivor can tell.
//
// A crashed initiator is always recovered by its own next handshake, because
// it is the one that starts handshakes: it marks the handshake as a new
// channel and the responder replaces its Driver.
//
// A crashed responder is different. The initiator is told only when the
// crash interrupts a rekey it is waiting on, and then only by its timeout:
// an abort before it activated, a rebuild after. If the responder dies when
// no rekey is in progress, or after it has sent its last record of one, the
// initiator sees nothing at all: its records open nowhere, and the only
// endpoint that knows is the restarted responder, which receives records for
// a channel it no longer has. Telling the initiator is the application's
// job.
func TestDriverLinkCrashAtEachRekeyStep(t *testing.T) {
	// The steps of a rekey on a lossless link, one Advance each: the
	// responder commits, the initiator activates, the responder follows,
	// the initiator completes.
	type outcome struct {
		initiatorEvent record.DriverEvent // what the initiator's Driver reports, if anything
		rebuildError   bool               // Advance returns record.ErrRebuildRequired
	}
	for _, tc := range []struct {
		name           string
		advances       int // steps completed before the crash; -1 means no rekey was started
		crashInitiator bool
		want           outcome
	}{
		{"responder dies holding an unnamed candidate", 0, false, outcome{initiatorEvent: record.DriverRekeyAborted}},
		{"responder dies committed", 1, false, outcome{initiatorEvent: record.DriverRebuildRequired, rebuildError: true}},
		{"responder dies before following", 2, false, outcome{initiatorEvent: record.DriverRebuildRequired, rebuildError: true}},
		{"responder dies after following", 3, false, outcome{initiatorEvent: record.DriverRekeyCompleted}},
		{"responder dies with no rekey in progress", -1, false, outcome{}},
		{"initiator dies after staging", 0, true, outcome{}},
		{"initiator dies before the reply arrives", 1, true, outcome{}},
		{"initiator dies after activating", 2, true, outcome{}},
		{"initiator dies before the responder's record arrives", 3, true, outcome{}},
		{"initiator dies with no rekey in progress", -1, true, outcome{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice, bob := driverLinkParties(t, 8)
			link, err := reference.EstablishDriverLink(alice, bob, "crash")
			if err != nil {
				t.Fatal(err)
			}
			defer link.Close()
			var old [2][][]byte
			link.Tap = func(toResponder bool, wire []byte) {
				i := 0
				if toResponder {
					i = 1
				}
				old[i] = append(old[i], append([]byte(nil), wire...))
			}
			if tc.advances >= 0 {
				if err := link.StartRekey(); err != nil {
					t.Fatal(err)
				}
				for range tc.advances {
					if _, err := link.Advance(time.Second); err != nil {
						t.Fatal(err)
					}
				}
			}

			link.Crash(tc.crashInitiator)
			crashed, survivor := bob, "initiator"
			if tc.crashInitiator {
				crashed, survivor = alice, "responder"
			}
			if err := crashed.Restart(); err != nil {
				t.Fatal(err)
			}

			// The survivor carries on: it sends data, and its timers run for
			// longer than the rekey timeout.
			var got outcome
			noChannel := 0
			for step := 0; step < 40 && !got.rebuildError; step++ {
				if step%5 == 0 {
					if err := link.Send(!tc.crashInitiator, []byte("is anybody there")); err != nil {
						t.Fatalf("the %s cannot send: %v", survivor, err)
					}
				}
				report, err := link.Advance(time.Second)
				switch {
				case errors.Is(err, record.ErrRebuildRequired):
					got.rebuildError = true
				case err != nil:
					t.Fatalf("step %d: %v", step, err)
				}
				noChannel += report.NoChannel
				for _, event := range report.InitiatorEvents {
					got.initiatorEvent = event
				}
				if len(report.ToInitiator)+len(report.ToResponder) != 0 {
					t.Fatal("a record was delivered although one endpoint has no channel")
				}
			}
			if got != tc.want {
				t.Fatalf("the survivor saw %+v, want %+v", got, tc.want)
			}
			if noChannel == 0 {
				t.Fatal("no record reached the restarted endpoint, so it had no sign of the old channel either")
			}

			// Whatever happened, a handshake marked as a new channel gives
			// both parties a working pair again.
			if err := link.Rebuild(); err != nil {
				t.Fatalf("Rebuild: %v", err)
			}
			requireLinkEpoch(t, link, 0)
			// Records of the old channel that arrive late open nowhere.
			for i, records := range old {
				for _, wire := range records {
					link.Inject(i == 1, wire)
				}
			}
			if err := link.Send(true, []byte("to bob")); err != nil {
				t.Fatal(err)
			}
			if err := link.Send(false, []byte("to alice")); err != nil {
				t.Fatal(err)
			}
			report, err := link.Advance(time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.ToResponder) != 1 || string(report.ToResponder[0]) != "to bob" ||
				len(report.ToInitiator) != 1 || string(report.ToInitiator[0]) != "to alice" {
				t.Fatalf("after the rebuild bob received %q and alice %q", report.ToResponder, report.ToInitiator)
			}
			if err := link.StartRekey(); err != nil {
				t.Fatal(err)
			}
			advanceUntil(t, link, 10, "a rekey of the rebuilt pair", func(report reference.LinkReport) bool {
				return hasEvent(report.InitiatorEvents, record.DriverRekeyCompleted)
			})
			requireLinkEpoch(t, link, 1)
		})
	}
}
