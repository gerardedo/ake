// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
)

// A rebuild replaces the initiator's Driver before the responder receives
// the handshake. When the handshake is lost, the responder installs nothing
// and the pair is split: Rebuild reports that, and a second Rebuild puts the
// pair back in working order.
func TestDriverLinkRebuildReportsAHandshakeTheResponderDidNotInstall(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "rebuild-lost")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()

	link.DropNextHandshake()
	if err := link.Rebuild(); !errors.Is(err, reference.ErrRebuildIncomplete) {
		t.Fatalf("Rebuild whose handshake was lost = %v, want reference.ErrRebuildIncomplete", err)
	}
	if err := link.Send(true, []byte("split")); err != nil {
		t.Fatal(err)
	}
	report, err := link.Advance(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ToResponder) != 0 {
		t.Fatalf("the responder opened %q from a Driver it does not have", report.ToResponder)
	}

	if err := link.Rebuild(); err != nil {
		t.Fatalf("Rebuild that reaches the responder = %v", err)
	}
	if err := link.Send(true, []byte("whole again")); err != nil {
		t.Fatal(err)
	}
	report, err = link.Advance(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ToResponder) != 1 || string(report.ToResponder[0]) != "whole again" {
		t.Fatalf("after a complete Rebuild the responder received %q, want [whole again]", report.ToResponder)
	}
}

// A rekey handshake that is lost is no split: the initiator's attempt ends
// at its timeout, as TestDriverLinkLostHandshakeIsAbortedAndRetried shows,
// and StartRekey reports nothing.
func TestDriverLinkLostRekeyHandshakeIsNoIncompleteRebuild(t *testing.T) {
	alice, bob := driverLinkParties(t, 8)
	link, err := reference.EstablishDriverLink(alice, bob, "rekey-lost")
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	link.DropNextHandshake()
	if err := link.StartRekey(); err != nil {
		t.Fatalf("StartRekey whose handshake was lost = %v, want nil", err)
	}
}
