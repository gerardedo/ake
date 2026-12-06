// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"math"
	"testing"

	"edo.dev/ake"
)

// The bound on the Drivers' AAD is the one record.DriverOptions.AAD states
// for each platform.
func TestDriverAADBoundIsTheDriversOwn(t *testing.T) {
	if got := driverAADBound(math.MaxInt64); got != 1<<32-29 {
		t.Errorf("64-bit bound = %d, want 2^32 - 29", got)
	}
	if got := driverAADBound(math.MaxInt32); got != 1<<31-72 {
		t.Errorf("32-bit bound = %d, want 2^31 - 72", got)
	}
}

// An AAD longer than the Driver takes is refused before the handshake, so a
// refused call spends none of the responder's one-time prekeys. The bound is
// lowered to just below this link's AAD, which reaches the refusal without
// a channel identifier of gigabytes; at the AAD's own length the same call
// succeeds.
func TestEstablishDriverLinkWithOptionsRefusesALongAADBeforeTheHandshake(t *testing.T) {
	dir := NewDirectory()
	alice, bob := newTestParty(t, "alice", dir), newTestParty(t, "bob", dir)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	_, aad, err := channelContext("alice", "bob", "long")
	if err != nil {
		t.Fatal(err)
	}
	limit := driverAADLimit
	t.Cleanup(func() { driverAADLimit = limit })
	driverAADLimit = uint64(len(aad)) - 1
	if _, err := EstablishDriverLinkWithOptions(alice, bob, "long", DriverLinkOptions{Inband: true}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("an AAD one byte too long = %v, want ake.ErrUsage", err)
	}
	if left, err := dir.OneTimeKeyCount("bob"); err != nil || left != 1 {
		t.Fatalf("bob's one-time prekeys after the refusal: %d, %v; want 1", left, err)
	}
	driverAADLimit = uint64(len(aad))
	link, err := EstablishDriverLinkWithOptions(alice, bob, "long", DriverLinkOptions{Inband: true})
	if err != nil {
		t.Fatalf("an AAD of the bound's length: %v", err)
	}
	link.Close()
}
