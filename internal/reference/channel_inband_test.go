// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
	"edo.dev/ake/record"
)

// faultySigner is the party's identity, with the fault of signing wrongly
// while bad is set: the signature it returns has one bit changed. Its Public
// is the identity's, so a Channel takes it as its signer, and the Channel
// tags the wrong signature as it tags a good one: only the peer's check of
// the signature finds it. While fault is set it is called once the signer
// has signed, in place of returning: a test sets it to panic or to end the
// goroutine.
type faultySigner struct {
	*ake.Identity
	bad   bool
	fault func()
}

func (s *faultySigner) flip(signature []byte, err error) ([]byte, error) {
	if s.fault != nil {
		s.fault()
	}
	if err == nil && s.bad {
		signature[len(signature)/2] ^= 1
	}
	return signature, err
}

func (s *faultySigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	return s.flip(s.Identity.SignInbandOffer(ctx, binding, instance, offer))
}

func (s *faultySigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	return s.flip(s.Identity.SignInbandAnswer(ctx, binding, instance, offer, answer))
}

// inbandTestChannels returns two record channels with in-band signers, each
// the party's identity behind a faultySigner, after one record each way.
func inbandTestChannels(t *testing.T) (initiatorRecords, responderRecords *record.Channel, initiatorSigner, responderSigner *faultySigner, aad []byte) {
	t.Helper()
	initiator, responder, _, _ := testRekeyChannels(t)
	initiatorSigner = &faultySigner{Identity: initiator.identity}
	responderSigner = &faultySigner{Identity: responder.identity}
	initiatorRecords, responderRecords, aad, err := establishRecordChannels(initiator, responder, "in-band", initiatorSigner, responderSigner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiatorRecords.Zero)
	t.Cleanup(responderRecords.Zero)
	exchangeRecords(t, initiatorRecords, responderRecords, aad, "before")
	return initiatorRecords, responderRecords, initiatorSigner, responderSigner, aad
}

// exchangeRecords seals one record at each end and requires the other to
// open it.
func exchangeRecords(t *testing.T, initiatorRecords, responderRecords *record.Channel, aad []byte, what string) {
	t.Helper()
	for i, pair := range [][2]*record.Channel{{initiatorRecords, responderRecords}, {responderRecords, initiatorRecords}} {
		message := fmt.Appendf(nil, "%s %d", what, i)
		sealed, err := pair[0].Seal(message, aad)
		if err != nil {
			t.Fatalf("%s: seal %d: %v", what, i, err)
		}
		opened, err := pair[1].Open(sealed, aad)
		if err != nil {
			t.Fatalf("%s: open %d: %v", what, i, err)
		}
		if !bytes.Equal(opened, message) {
			t.Fatalf("%s: opened %q, want %q", what, opened, message)
		}
	}
}

// requireEpochs requires both directions of both channels to be on epoch.
func requireEpochs(t *testing.T, epoch uint32, channels ...*record.Channel) {
	t.Helper()
	for i, channel := range channels {
		send, err := channel.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		receive, err := channel.ReceiveEpoch()
		if err != nil {
			t.Fatal(err)
		}
		if send != epoch || receive != epoch {
			t.Fatalf("channel %d on epochs %d/%d, want %d", i, send, receive, epoch)
		}
	}
}

// An in-band rekey between two channels with signers moves both directions of
// both to the next epoch, and the next one follows at once. An offer or an
// answer that is altered on the way is refused for its tag; one whose
// signature is not the peer's, for its signature. Each refusal leaves both
// channels on their epoch and usable, and the next rekey completes.
func TestRekeyRecordChannelsInband(t *testing.T) {
	initiatorRecords, responderRecords, initiatorSigner, responderSigner, aad := inbandTestChannels(t)
	for want := uint32(1); want <= 2; want++ {
		epoch, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords)
		if err != nil || epoch != want {
			t.Fatalf("in-band rekey = %d, %v; want %d", epoch, err, want)
		}
		requireEpochs(t, want, initiatorRecords, responderRecords)
		exchangeRecords(t, initiatorRecords, responderRecords, aad, fmt.Sprintf("epoch %d", want))
	}

	alter := func(wire []byte) []byte {
		altered := bytes.Clone(wire)
		altered[len(altered)/3] ^= 1
		return altered
	}
	epoch := uint32(2)
	for _, c := range []struct {
		name   string
		hooks  rekeyRecordChannelsInbandHooks
		signer *faultySigner
		want   error
	}{
		{name: "altered offer", hooks: rekeyRecordChannelsInbandHooks{rewriteOffer: alter}, want: record.ErrAuthentication},
		{name: "altered answer", hooks: rekeyRecordChannelsInbandHooks{rewriteAnswer: alter}, want: record.ErrAuthentication},
		{name: "offer signed wrongly", signer: initiatorSigner, want: record.ErrInbandSignature},
		{name: "answer signed wrongly", signer: responderSigner, want: record.ErrInbandSignature},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.signer != nil {
				c.signer.bad = true
			}
			_, err := rekeyRecordChannelsInband(initiatorRecords, responderRecords, c.hooks)
			if c.signer != nil {
				c.signer.bad = false
			}
			if !errors.Is(err, c.want) || !errors.Is(err, record.ErrAuthentication) {
				t.Fatalf("in-band rekey = %v, want %v, which matches record.ErrAuthentication", err, c.want)
			}
			// A tag that fails is not a signature that fails.
			if c.want != record.ErrInbandSignature && errors.Is(err, record.ErrInbandSignature) {
				t.Fatalf("in-band rekey = %v, which matches ErrInbandSignature", err)
			}
			requireEpochs(t, epoch, initiatorRecords, responderRecords)
			exchangeRecords(t, initiatorRecords, responderRecords, aad, c.name)
			epoch++
			if got, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords); err != nil || got != epoch {
				t.Fatalf("in-band rekey after the refusal = %d, %v; want %d", got, err, epoch)
			}
			requireEpochs(t, epoch, initiatorRecords, responderRecords)
			exchangeRecords(t, initiatorRecords, responderRecords, aad, c.name+", next epoch")
		})
	}
}

// Channels without a signer run no in-band rekey: the helper returns the
// initiator's refusal, and the pair goes on with handshake rekeys.
func TestRekeyRecordChannelsInbandNeedsSigners(t *testing.T) {
	initiator, responder, initiatorRecords, responderRecords := testRekeyChannels(t)
	_, aad, err := channelContext(initiator.ID, responder.ID, "failure-path")
	if err != nil {
		t.Fatal(err)
	}
	exchangeRecords(t, initiatorRecords, responderRecords, aad, "before")
	if _, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("in-band rekey without signers = %v, want ake.ErrUsage", err)
	}
	requireEpochs(t, 0, initiatorRecords, responderRecords)
	if epoch, err := RekeyRecordChannels(initiator, responder, initiatorRecords, responderRecords, "failure-path"); err != nil || epoch != 1 {
		t.Fatalf("rekey from a handshake = %d, %v; want 1", epoch, err)
	}
}

// The exported helper gives each channel its party's identity as its signer.
func TestEstablishInbandRecordChannels(t *testing.T) {
	initiator, responder, _, _ := testRekeyChannels(t)
	initiatorRecords, responderRecords, aad, err := EstablishInbandRecordChannels(initiator, responder, "in-band")
	if err != nil {
		t.Fatal(err)
	}
	defer initiatorRecords.Zero()
	defer responderRecords.Zero()
	exchangeRecords(t, initiatorRecords, responderRecords, aad, "before")
	if epoch, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords); err != nil || epoch != 1 {
		t.Fatalf("in-band rekey = %d, %v; want 1", epoch, err)
	}
	exchangeRecords(t, initiatorRecords, responderRecords, aad, "after")
}

// A CompleteInbandRekey that fails once it has released the offer leaves the
// initiator with nothing to withdraw: AbortRekey then reports ErrRekeyState.
// The helper returns the failure and keeps both channels, which stay on their
// epoch, and the next rekey completes. The fault is the one the record
// package's own test makes: once the responder has answered, the initiator's
// X25519 step hands back a 31-byte secret and no error, which the derivation
// of the rekey input refuses after the release.
func TestRekeyRecordChannelsInbandKeepsTheChannelsWhenNothingIsOutstanding(t *testing.T) {
	initiatorRecords, responderRecords, _, _, aad := inbandTestChannels(t)
	x25519 := linkseam.X25519
	t.Cleanup(func() { linkseam.X25519 = x25519 })
	_, err := rekeyRecordChannelsInband(initiatorRecords, responderRecords, rekeyRecordChannelsInbandHooks{
		rewriteAnswer: func(wire []byte) []byte {
			linkseam.X25519 = func(scalar, point []byte) ([]byte, error) {
				out, err := x25519(scalar, point)
				return out[:31], err
			}
			return wire
		},
	})
	linkseam.X25519 = x25519
	if !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("in-band rekey with a 31-byte X25519 secret = %v, want an error matching ake.ErrUsage", err)
	}
	requireEpochs(t, 0, initiatorRecords, responderRecords)
	exchangeRecords(t, initiatorRecords, responderRecords, aad, "after the fault")
	if epoch, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords); err != nil || epoch != 1 {
		t.Fatalf("in-band rekey after the fault = %d, %v; want 1", epoch, err)
	}
}

// A responder signer that panics, with a value or with nil, ends the helper
// with that panic, and one that calls runtime.Goexit ends its goroutine; in
// each case the initiator's offer is withdrawn on the way out, so both
// channels stay on their epoch and the next rekey completes. The helper
// withdraws on any end other than its return, so it does not depend on the
// value recover would see, which is nil after a Goexit and, under
// GODEBUG=panicnil=1, after a panic(nil) as well. Neither does the test: a
// panic, recovered whatever its value, lets the goroutine go on after the
// call that panicked, and a Goexit does not. The last case sets
// GODEBUG=panicnil=1, which the runtime reads again when the environment
// changes, and is skipped where it does not.
func TestRekeyRecordChannelsInbandWithdrawsTheOfferOnAPanic(t *testing.T) {
	initiatorRecords, responderRecords, _, responderSigner, aad := inbandTestChannels(t)
	epoch := uint32(0)
	for _, c := range []struct {
		name     string
		fault    func()
		panics   bool
		panicnil bool
	}{
		{"panic", func() { panic("faultySigner: injected panic") }, true, false},
		{"panic(nil)", func() { panic(nil) }, true, false},
		{"Goexit", runtime.Goexit, false, false},
		{"panic(nil) with panicnil=1", func() { panic(nil) }, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.panicnil {
				t.Setenv("GODEBUG", "panicnil=1")
				if seen := func() (p any) {
					defer func() { p = recover() }()
					panic(nil)
				}(); seen != nil {
					t.Skipf("the runtime did not read GODEBUG=panicnil=1 again: recover saw %v", seen)
				}
			}
			// returned: the helper returned. resumed: the goroutine went on
			// after the call, as it does after a panic that the deferred
			// function recovered, whatever recover saw, and not after a
			// Goexit.
			returned, resumed := false, false
			done := make(chan struct{})
			responderSigner.fault = c.fault
			go func() {
				defer close(done)
				func() {
					defer func() { _ = recover() }()
					_, _ = RekeyRecordChannelsInband(initiatorRecords, responderRecords)
					returned = true
				}()
				resumed = true
			}()
			<-done
			responderSigner.fault = nil
			if returned || resumed != c.panics {
				t.Fatalf("the helper returned: %v; the goroutine went on: %v; want no return, and going on only after a panic: %v", returned, resumed, c.panics)
			}
			requireEpochs(t, epoch, initiatorRecords, responderRecords)
			exchangeRecords(t, initiatorRecords, responderRecords, aad, "after "+c.name)
			epoch++
			if got, err := RekeyRecordChannelsInband(initiatorRecords, responderRecords); err != nil || got != epoch {
				t.Fatalf("in-band rekey after %s = %d, %v; want %d", c.name, got, err, epoch)
			}
		})
	}
}
