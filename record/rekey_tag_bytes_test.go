// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
)

// alteredTags returns value once for every bit of its tag, with that one bit
// changed.
func alteredTags(value RekeyConfirmation) []RekeyConfirmation {
	out := make([]RekeyConfirmation, 0, 8*len(value.Tag))
	for i := range value.Tag {
		for bit := range 8 {
			altered := value
			altered.Tag[i] ^= 1 << bit
			out = append(out, altered)
		}
	}
	return out
}

// The responder checks the whole tag of a confirmation. A confirmation that
// differs from the genuine one in any single bit of its tag matches no
// candidate: before the commitment it is ErrRekeyUnmatched and commits to
// nothing, and after it, with the committed attempt number, it is
// ErrRekeyConfirmation and does not draw the reply again.
func TestAcceptRekeyConfirmationChecksEveryTagBit(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	for i, altered := range alteredTags(confirmation) {
		reply, err := b.AcceptRekeyConfirmation(altered)
		if !errors.Is(err, ErrRekeyUnmatched) || reply != (RekeyConfirmation{}) {
			t.Fatalf("tag bit %d changed: AcceptRekeyConfirmation = %v, %v; want the zero value and ErrRekeyUnmatched", i, reply, err)
		}
		if b.peerConfirmationLive || b.peerConfirmationVerified || len(b.candidates) != 1 {
			t.Fatalf("tag bit %d changed: the responder committed", i)
		}
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatalf("the genuine confirmation = %v", err)
	}
	for i, altered := range alteredTags(confirmation) {
		again, err := b.AcceptRekeyConfirmation(altered)
		if !errors.Is(err, ErrRekeyConfirmation) || again != (RekeyConfirmation{}) {
			t.Fatalf("tag bit %d changed after the commitment: AcceptRekeyConfirmation = %v, %v; want the zero value and ErrRekeyConfirmation", i, again, err)
		}
	}
	if again, err := b.AcceptRekeyConfirmation(confirmation); err != nil || again != reply {
		t.Fatalf("the genuine confirmation again = %v, %v; want the same reply", again, err)
	}
}

// The initiator checks the whole tag of the reply. A reply that differs from
// the genuine one in any single bit of its tag is ErrRekeyConfirmation and
// does not authorize ActivateRekey.
func TestVerifyRekeyConfirmationChecksEveryTagBit(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	for i, altered := range alteredTags(reply) {
		if err := a.VerifyRekeyConfirmation(altered); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("tag bit %d changed: VerifyRekeyConfirmation = %v, want ErrRekeyConfirmation", i, err)
		}
		if a.peerConfirmationVerified {
			t.Fatalf("tag bit %d changed: the reply authorized the activation", i)
		}
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after altered replies only = %v, want ErrRekeyState", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatalf("the genuine reply = %v", err)
	}
}

// The same through a Driver, where the two values arrive as control frames.
// An altered confirmation draws no reply and leaves the responder
// uncommitted; an altered reply is dropped with ErrRekeyConfirmation and the
// initiator keeps waiting. The genuine frames then complete the exchange.
func TestDriverRefusesControlFramesWithAnAlteredTag(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	confirmationFrame := one(t, "StartRekey", started)
	confirmation, err := UnmarshalRekeyConfirmation(confirmationFrame[2:])
	if err != nil {
		t.Fatal(err)
	}
	for i, altered := range alteredTags(confirmation) {
		out, err := b.Receive(now, controlFrame(controlConfirmation, altered))
		if err != nil {
			t.Fatalf("tag bit %d changed: Receive = %v", i, err)
		}
		// A confirmation that no candidate matches may have come before its
		// handshake, so it is kept and not reported; what matters is that it
		// is not answered.
		if len(out.Send) != 0 || out.Event != DriverNoEvent || out.Opened || b.committed || b.Rekeying() {
			t.Fatalf("tag bit %d changed: the responder answered: %+v", i, out)
		}
	}
	replyFrame := one(t, "confirmation", receive(t, "confirmation", b, now, confirmationFrame))
	reply, err := UnmarshalRekeyConfirmation(replyFrame[2:])
	if err != nil {
		t.Fatal(err)
	}
	for i, altered := range alteredTags(reply) {
		out := dropped(t, "altered reply", a, now, controlFrame(controlReply, altered), ErrRekeyConfirmation)
		if len(out.Send) != 0 || out.Event != DriverNoEvent || a.phase != driverAwaitingReply {
			t.Fatalf("tag bit %d changed: the initiator went on: %+v", i, out)
		}
	}
	if send, err := a.Epoch(); err != nil || send != 0 {
		t.Fatalf("sending epoch after altered replies only = %d, %v; want 0", send, err)
	}
	activated := receive(t, "reply", a, now, replyFrame)
	if len(activated.Send) != 1 || a.phase != driverAwaitingFollow {
		t.Fatalf("the genuine reply did not activate: %+v", activated)
	}
}
