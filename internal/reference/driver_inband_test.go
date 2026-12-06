// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

// Two Drivers with their parties' identities as in-band signers rekey by
// themselves while data flows both ways over a path that loses nothing: the
// initiator's Driver makes an in-band rekey due every RekeyInterval, both
// Drivers report each one completed and none aborted, both ends follow it,
// and every record is delivered once and in order.
func TestDriverLinkInbandRekeys(t *testing.T) {
	alice, bob := driverLinkParties(t, 1)
	link, err := reference.EstablishDriverLinkWithOptions(alice, bob, "in-band", reference.DriverLinkOptions{
		Inband:        true,
		RekeyInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()

	var sent, got [2][]string
	var completed [2]int
	account := func(report reference.LinkReport) {
		t.Helper()
		got[0] = append(got[0], payloadTexts(report.ToResponder)...)
		got[1] = append(got[1], payloadTexts(report.ToInitiator)...)
		for i, events := range [][]record.DriverEvent{report.InitiatorEvents, report.ResponderEvents} {
			for _, event := range events {
				if event != record.DriverInbandRekeyCompleted {
					t.Fatalf("end %d reported %v", i, event)
				}
				completed[i]++
			}
		}
		if report.NoChannel != 0 {
			t.Fatalf("%d records reached an end without a channel", report.NoChannel)
		}
	}
	for step := range 100 {
		for i, fromInitiator := range []bool{true, false} {
			message := fmt.Sprintf("end %d, step %d", i, step)
			if err := link.Send(fromInitiator, []byte(message)); err != nil {
				t.Fatalf("step %d: %v", step, err)
			}
			sent[i] = append(sent[i], message)
		}
		report, err := link.Advance(time.Second)
		if err != nil {
			t.Fatalf("step %d: %v", step, err)
		}
		account(report)
	}
	advanceUntil(t, link, 30, "the link going quiet", func(report reference.LinkReport) bool {
		account(report)
		return !link.Rekeying() && link.InFlight() == 0
	})
	if completed[0] < 5 || completed[0] != completed[1] {
		t.Fatalf("in-band rekeys completed: %d at the initiator and %d at the responder, want the same, at least 5", completed[0], completed[1])
	}
	requireLinkEpoch(t, link, uint32(completed[0]))
	for i := range sent {
		if !slices.Equal(got[i], sent[i]) {
			t.Fatalf("end %d sent %d records and the other end was handed %d, not the same ones in the same order", i, len(sent[i]), len(got[i]))
		}
	}
	t.Logf("%d in-band rekeys completed at each end; %d records delivered each way", completed[0], len(sent[0]))
}

// An in-band attempt whose frames are all lost aborts at its timeout, and
// the initiator's Driver reports DriverInbandRekeyAborted in the DriverLink's
// report; the responder, which saw none of it, reports nothing. Once the
// frames get through again, the next attempt, one RekeyInterval after the
// abort, completes at both ends, and every record is delivered once and in
// order.
func TestDriverLinkInbandRekeyAborts(t *testing.T) {
	alice, bob := driverLinkParties(t, 1)
	link, err := reference.EstablishDriverLinkWithOptions(alice, bob, "in-band abort", reference.DriverLinkOptions{
		Inband:        true,
		RekeyInterval: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	// Tap sees each record before Lose is asked about it: the frames of an
	// in-band rekey, a kind byte and an offer or an answer, are lost until
	// the first abort.
	dropping, inband := true, false
	link.Tap = func(_ bool, wire []byte) { inband = len(wire) == 1+record.InbandOfferSize }
	link.Lose = func(bool) bool { return dropping && inband }

	var sent, got [2][]string
	var completed, aborted [2]int
	for step := range 120 {
		for i, fromInitiator := range []bool{true, false} {
			message := fmt.Sprintf("end %d, step %d", i, step)
			if err := link.Send(fromInitiator, []byte(message)); err != nil {
				t.Fatalf("step %d: %v", step, err)
			}
			sent[i] = append(sent[i], message)
		}
		report, err := link.Advance(time.Second)
		if err != nil {
			t.Fatalf("step %d: %v", step, err)
		}
		got[0] = append(got[0], payloadTexts(report.ToResponder)...)
		got[1] = append(got[1], payloadTexts(report.ToInitiator)...)
		for i, events := range [][]record.DriverEvent{report.InitiatorEvents, report.ResponderEvents} {
			for _, event := range events {
				switch event {
				case record.DriverInbandRekeyCompleted:
					completed[i]++
				case record.DriverInbandRekeyAborted:
					aborted[i]++
					dropping = false
				default:
					t.Fatalf("step %d: end %d reported %v", step, i, event)
				}
			}
		}
	}
	advanceUntil(t, link, 30, "the link going quiet", func(report reference.LinkReport) bool {
		got[0] = append(got[0], payloadTexts(report.ToResponder)...)
		got[1] = append(got[1], payloadTexts(report.ToInitiator)...)
		for _, event := range append(report.InitiatorEvents, report.ResponderEvents...) {
			if event != record.DriverInbandRekeyCompleted {
				t.Fatalf("reported %v while going quiet", event)
			}
		}
		completed[0] += len(report.InitiatorEvents)
		completed[1] += len(report.ResponderEvents)
		return !link.Rekeying() && link.InFlight() == 0
	})
	if aborted != [2]int{1, 0} {
		t.Fatalf("in-band rekeys aborted: %d at the initiator and %d at the responder, want 1 and 0", aborted[0], aborted[1])
	}
	if completed[0] == 0 || completed[0] != completed[1] {
		t.Fatalf("in-band rekeys completed: %d at the initiator and %d at the responder, want the same, at least 1", completed[0], completed[1])
	}
	requireLinkEpoch(t, link, uint32(completed[0]))
	for i := range sent {
		if !slices.Equal(got[i], sent[i]) {
			t.Fatalf("end %d sent %d records and the other end was handed %d, not the same ones in the same order", i, len(sent[i]), len(got[i]))
		}
	}
	t.Logf("one in-band rekey aborted, %d completed at each end", completed[0])
}

// EstablishDriverLinkWithOptions refuses options the Driver refuses before
// it makes the handshake, so a refused call spends none of the responder's
// one-time prekeys.
func TestEstablishDriverLinkWithOptionsRefusesBeforeTheHandshake(t *testing.T) {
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
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	_, err = reference.EstablishDriverLinkWithOptions(alice, bob, "refused", reference.DriverLinkOptions{
		Inband:        true,
		RekeyInterval: -time.Second,
	})
	if !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a negative RekeyInterval = %v, want ake.ErrUsage", err)
	}
	if left, err := dir.OneTimeKeyCount("bob"); err != nil || left != 1 {
		t.Fatalf("bob's one-time prekeys after the refusal: %d, %v; want 1", left, err)
	}
	link, err := reference.EstablishDriverLinkWithOptions(alice, bob, "refused", reference.DriverLinkOptions{Inband: true})
	if err != nil {
		t.Fatalf("the same parties with valid options: %v", err)
	}
	link.Close()
}

func payloadTexts(payloads [][]byte) []string {
	out := make([]string, len(payloads))
	for i, payload := range payloads {
		out[i] = string(payload)
	}
	return out
}
