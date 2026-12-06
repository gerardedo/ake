// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// The output of the Receive that completes a rekey reports that completion
// and nothing else of a rekey, whatever comes due meanwhile. Here the record
// that shows the initiator its peer has followed is application data, and a
// Seal on another goroutine, which the hook stands in for, brings the
// application records to RekeyAfterRecords between the completion and the
// Driver's look at its schedule. The rekey that is then due is not started
// by this Receive: its offer fails, at the key draw in one case and at the
// signer in the other, and the abort would have taken the completion's
// place in the one event an output has. Wake says the rekey is due at once,
// and the Tick that starts it reports the abort.
func TestDriverReceiveKeepsTheCompletionWhenARekeyComesDue(t *testing.T) {
	for _, failing := range []string{"key draw", "signer"} {
		t.Run("the "+failing+" fails", func(t *testing.T) {
			fail := false
			signer := &failingOfferSigner{Identity: testIdentity(t, initiatorIdentityByte), fail: &fail}
			chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
			opts := inbandDriverOptions()
			opts.RekeyAfterRecords = 1
			a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
			now := driverEpochStart
			out, err := a.Tick(now)
			requireNoOutput(t, "the first Tick", out, err)
			if _, err := a.Seal([]byte("makes the first rekey due")); err != nil {
				t.Fatal(err)
			}
			out, err = a.Tick(now)
			if err != nil {
				t.Fatal(err)
			}
			offer := one(t, "the due Tick", out)
			requireInbandFrame(t, "the due Tick", offer, frameInbandOffer)
			answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
			confirmation := one(t, "the answer", receive(t, "the answer", a, now, answer))
			reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
			first := one(t, "the reply", receive(t, "the reply", a, now, reply))
			if followed := receive(t, "the initiator's first record", b, now, first); followed.Event != DriverInbandRekeyCompleted {
				t.Fatalf("the responder followed with event %v", followed.Event)
			}
			// The responder's first record of the epoch is lost, and its next
			// one, application data, shows the initiator that it has followed.
			data, err := b.Seal([]byte("of the new epoch"))
			if err != nil {
				t.Fatal(err)
			}
			if failing == "signer" {
				fail = true
			} else {
				generate := linkseam.KEMGenerate
				t.Cleanup(func() { linkseam.KEMGenerate = generate })
				linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
					return nil, errors.New("no key could be drawn")
				}
			}
			sealed := 0
			driverAfterOpen = func(d *Driver) {
				if d.driverState != a.driverState {
					return
				}
				if _, err := a.Seal([]byte("sealed meanwhile")); err != nil {
					t.Errorf("the Seal between the completion and the schedule: %v", err)
				}
				sealed++
			}
			t.Cleanup(func() { driverAfterOpen = nil })
			later := now.Add(time.Second)
			done, err := a.Receive(later, data)
			driverAfterOpen = nil
			if err != nil || sealed != 1 {
				t.Fatalf("the Receive that completes the rekey: %v, %d Seals meanwhile", err, sealed)
			}
			if done.Event != DriverInbandRekeyCompleted || done.inband != driverInbandCompleted {
				t.Fatalf("the Receive that completes the rekey reports event %v and signal %d, want the completion", done.Event, done.inband)
			}
			if !done.Delivered || string(done.Plaintext) != "of the new epoch" || len(done.Send) != 0 || done.Dropped != nil {
				t.Fatalf("the Receive that completes the rekey: delivered %v %q, %d frames, dropped %v", done.Delivered, done.Plaintext, len(done.Send), done.Dropped)
			}
			if a.Rekeying() {
				t.Fatal("the Receive that completed a rekey started the next")
			}
			if wake := a.Wake(); !wake.Equal(later) {
				t.Fatalf("with a rekey due the initiator wakes at %v, want at once, %v", wake, later)
			}
			aborted, err := a.Tick(later)
			if err != nil || aborted.Event != DriverInbandRekeyAborted || aborted.inband != driverInbandAborted || len(aborted.Send) != 0 {
				t.Fatalf("the Tick that starts the due rekey = event %v, signal %d, %d frames, %v; want the abort", aborted.Event, aborted.inband, len(aborted.Send), err)
			}
			requireDriverEpochs(t, a, 1)
		})
	}
}

// failingOfferSigner is an in-band signer whose offers fail while *fail is
// set.
type failingOfferSigner struct {
	*ake.Identity
	fail *bool
}

func (s *failingOfferSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if *s.fail {
		return nil, errors.New("the signer is not available")
	}
	return s.Identity.SignInbandOffer(ctx, binding, instance, offer)
}

// The count of application records for the in-band schedule stops at
// RekeyAfterRecords, at which a rekey is due whatever passes after it: the
// sends and the deliveries of a Driver that completes no rekey, as a
// responder's whose peer starts none, do not carry it past that number.
func TestDriverTrafficCountStopsAtRekeyAfterRecords(t *testing.T) {
	chA, chB := signedChannels(t)
	opts := inbandDriverOptions()
	opts.RekeyAfterRecords = 3
	b := newInbandDriver(t, chB, opts)
	plain := inbandDriverOptions()
	plain.RekeyInterval = time.Hour
	a := newInbandDriver(t, chA, plain)
	for i := range 5 {
		requireData(t, b, a, driverEpochStart, "sealed")
		if got, want := b.traffic.Load(), uint64(min(i+1, 3)); got != want {
			t.Fatalf("after %d records sealed the count is %d, want %d", i+1, got, want)
		}
	}
	b.traffic.Store(0)
	for i := range 5 {
		requireData(t, a, b, driverEpochStart, "opened")
		if got, want := b.traffic.Load(), uint64(min(i+1, 3)); got != want {
			t.Fatalf("after %d records opened the count is %d, want %d", i+1, got, want)
		}
	}
}
