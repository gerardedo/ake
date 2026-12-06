// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// hookSigner is an in-band signer whose two signing calls a test replaces:
// each hook is given the call of the signer it wraps, and nil leaves that
// call as it is.
type hookSigner struct {
	ake.InbandSigner
	offer, answer func(sign func() ([]byte, error)) ([]byte, error)
}

func (s *hookSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	sign := func() ([]byte, error) { return s.InbandSigner.SignInbandOffer(ctx, binding, instance, offer) }
	if s.offer == nil {
		return sign()
	}
	return s.offer(sign)
}

func (s *hookSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	sign := func() ([]byte, error) { return s.InbandSigner.SignInbandAnswer(ctx, binding, instance, offer, answer) }
	if s.answer == nil {
		return sign()
	}
	return s.answer(sign)
}

// hookedChannels returns a signed Channel pair whose signers are hookSigners
// around the two test identities, and the pair's first offer.
func hookedChannels(t *testing.T) (a, b *Channel, initiator, responder *hookSigner, offer InbandOffer) {
	t.Helper()
	initiator = &hookSigner{InbandSigner: testIdentity(t, initiatorIdentityByte)}
	responder = &hookSigner{InbandSigner: testIdentity(t, responderIdentityByte)}
	a, b = signedChannelsWith(t, initiator, responder)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatalf("OfferInbandRekey: %v", err)
	}
	return a, b, initiator, responder, offer
}

// Every error AnswerInbandRekey returns once it has encapsulated matches
// ErrInbandEncapsulated, whichever step refused the call afterwards and
// whatever the error wraps: the responder's X25519 key draw, its X25519
// operation, the check of the reservation before the next epoch is derived,
// that derivation, the signer, a signature of the wrong length, and the
// check before the candidate is kept. Each call made one encapsulation and
// kept no candidate.
func TestAnswerErrorsAfterTheEncapsulationMatchTheSentinel(t *testing.T) {
	failing := errors.New("the seam fails")
	for name, c := range map[string]struct {
		arrange func(t *testing.T, b *Channel, responder *hookSigner)
		also    error
	}{
		"the X25519 key draw fails": {func(t *testing.T, _ *Channel, _ *hookSigner) {
			linkseam.X25519Generate = func() ([32]byte, []byte, error) {
				return [32]byte{}, nil, fmt.Errorf("%w: %w", ake.ErrInvalidKey, failing)
			}
		}, ake.ErrInvalidKey},
		"the X25519 operation fails": {func(t *testing.T, _ *Channel, _ *hookSigner) {
			linkseam.X25519 = func(_, _ []byte) ([]byte, error) {
				return nil, fmt.Errorf("%w: %w", ake.ErrSmallOrderKey, failing)
			}
		}, ake.ErrSmallOrderKey},
		"the derivation refuses a shared secret": {func(t *testing.T, _ *Channel, _ *hookSigner) {
			linkseam.X25519 = func(_, _ []byte) ([]byte, error) { return make([]byte, 31), nil }
		}, ake.ErrUsage},
		"the reservation ends before the next epoch is derived": {func(t *testing.T, b *Channel, _ *hookSigner) {
			draw := linkseam.X25519Generate
			linkseam.X25519Generate = func() ([32]byte, []byte, error) {
				if err := b.AbortRekey(); err != nil {
					t.Errorf("AbortRekey during the exchange: %v", err)
				}
				return draw()
			}
		}, ErrRekeyState},
		"the signer fails": {func(_ *testing.T, _ *Channel, responder *hookSigner) {
			responder.answer = func(func() ([]byte, error)) ([]byte, error) { return nil, failing }
		}, failing},
		"the signer's error wraps a key error": {func(_ *testing.T, _ *Channel, responder *hookSigner) {
			responder.answer = func(func() ([]byte, error)) ([]byte, error) {
				return nil, fmt.Errorf("key service: %w", ake.ErrInvalidKey)
			}
		}, ake.ErrInvalidKey},
		"the signer's error wraps a state refusal": {func(_ *testing.T, _ *Channel, responder *hookSigner) {
			responder.answer = func(func() ([]byte, error)) ([]byte, error) {
				return nil, fmt.Errorf("key service: %w", ErrRekeyState)
			}
		}, ErrRekeyState},
		"the signer's error wraps the tag's refusal": {func(_ *testing.T, _ *Channel, responder *hookSigner) {
			responder.answer = func(func() ([]byte, error)) ([]byte, error) {
				return nil, fmt.Errorf("key service: %w", ErrAuthentication)
			}
		}, ErrAuthentication},
		"the signature has another length": {func(_ *testing.T, _ *Channel, responder *hookSigner) {
			responder.answer = func(sign func() ([]byte, error)) ([]byte, error) {
				signature, err := sign()
				return signature[:len(signature)-1], err
			}
		}, ake.ErrUsage},
		"the reservation ends while the signer runs": {func(t *testing.T, b *Channel, responder *hookSigner) {
			responder.answer = func(sign func() ([]byte, error)) ([]byte, error) {
				if err := b.AbortRekey(); err != nil {
					t.Errorf("AbortRekey during the signer: %v", err)
				}
				return sign()
			}
		}, ErrRekeyState},
	} {
		t.Run(name, func(t *testing.T) {
			_, b, _, responder, offer := hookedChannels(t)
			seams := watchInbandSeams(t)
			c.arrange(t, b, responder)
			_, err := b.AnswerInbandRekey(testCtx, offer)
			if err == nil || !errors.Is(err, ErrInbandEncapsulated) {
				t.Fatalf("AnswerInbandRekey = %v, want an error matching ErrInbandEncapsulated", err)
			}
			if !errors.Is(err, c.also) {
				t.Errorf("AnswerInbandRekey = %v, want it to match %v as well", err, c.also)
			}
			if errors.Is(err, ErrInbandSignature) {
				t.Errorf("AnswerInbandRekey = %v matches ErrInbandSignature", err)
			}
			if seams.encapsulate != 1 || b.inband != nil || b.answering != nil {
				t.Errorf("%d encapsulations, candidate %v, reservation %v; want 1 and neither", seams.encapsulate, b.inband, b.answering)
			}
		})
	}
}

// No error AnswerInbandRekey returns before it encapsulates matches
// ErrInbandEncapsulated: the caller's mistakes, the responder's state (a
// direction ahead, a used-up epoch counter, another answer being made, a
// closed Channel), the admission tag, the epoch and the attempt number,
// the signature, and the offer's two public values. Neither does an
// answer, made anew or from the cache, nor an error of OfferInbandRekey,
// whose signer encapsulates nothing, also where that signer's error wraps
// the value.
func TestAnswerRefusalsBeforeTheEncapsulationDoNotMatchTheSentinel(t *testing.T) {
	a, b, initiator, _, offer := hookedChannels(t)
	initiatorID := testIdentity(t, initiatorIdentityByte)
	seams := watchInbandSeams(t)
	refused := func(name string, on *Channel, ctx context.Context, o InbandOffer, want error) {
		t.Helper()
		_, err := on.AnswerInbandRekey(ctx, o)
		if err == nil || !errors.Is(err, want) || errors.Is(err, ErrInbandEncapsulated) {
			t.Errorf("%s: AnswerInbandRekey = %v, want %v and no match of ErrInbandEncapsulated", name, err, want)
		}
	}
	ended, end := context.WithCancel(context.Background())
	end()
	refused("on the initiator", a, testCtx, offer, ake.ErrUsage)
	refused("with a context that has ended", b, ended, offer, context.Canceled)

	// The responder's state, set as its own calls would leave it: a
	// receiving direction that has entered the next epoch, an epoch counter
	// that is used up, and an answer being made.
	b.recv.epoch++
	refused("with the receiving direction ahead", b, testCtx, offer, ErrRekeyState)
	b.recv.epoch--
	epoch := b.sendEpoch
	b.sendEpoch, b.recv.epoch = maxEpoch, maxEpoch
	refused("with the epoch counter used up", b, testCtx, offer, ErrExhausted)
	b.sendEpoch, b.recv.epoch = epoch, epoch
	b.answering = &inbandCandidate{}
	refused("while another answer is being made", b, testCtx, offer, errInbandAnswering)
	b.answering = nil

	forged := offer
	forged.frame[InbandOfferSize-1] ^= 1
	refused("a flipped tag byte", b, testCtx, forged, ErrAuthentication)

	forged = offer
	forged.frame[3] ^= 2
	resignOffer(t, initiatorID, b, &forged.frame)
	refused("another epoch", b, testCtx, forged, ErrRekeyConfirmation)

	forged = offer
	forged.frame[inbandKeyAt+5] ^= 1
	retag(&b.admitKey, inbandOfferLabel, &forged.frame)
	refused("a signature over another core", b, testCtx, forged, ErrInbandSignature)

	forged = offer
	clear(forged.frame[inbandXPubAt:inbandKeyAt])
	resignOffer(t, initiatorID, b, &forged.frame)
	refused("a small-order X25519 key", b, testCtx, forged, ake.ErrSmallOrderKey)

	forged = offer
	for i := inbandKeyAt; i < inbandCoreSize-32; i++ {
		forged.frame[i] = 0xff
	}
	resignOffer(t, initiatorID, b, &forged.frame)
	refused("an encapsulation key that does not parse", b, testCtx, forged, ake.ErrInvalidKey)

	// The one call of the encapsulation so far is that of the key that does
	// not parse, which the primitive refused before it encapsulated.
	if seams.encapsulate != 1 || seams.generateX != 0 || b.inband != nil {
		t.Fatalf("the refusals made %d calls of the encapsulation and %d key draws and left candidate %v", seams.encapsulate, seams.generateX, b.inband)
	}

	first, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatalf("AnswerInbandRekey: %v", err)
	}
	again, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil || again != first || seams.encapsulate != 2 {
		t.Fatalf("the repeated offer: %v, the same answer %t, %d calls of the encapsulation; want the cached answer and 2", err, again == first, seams.encapsulate)
	}

	// The initiator's signer makes no encapsulation: its error, although it
	// wraps the value, does not match it.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	initiator.offer = func(func() ([]byte, error)) ([]byte, error) {
		return nil, fmt.Errorf("key service: %w", ErrInbandEncapsulated)
	}
	if _, err := a.OfferInbandRekey(testCtx); err == nil || errors.Is(err, ErrInbandEncapsulated) || !errors.Is(err, errInbandSigner) {
		t.Fatalf("OfferInbandRekey = %v, want the signer's error and no match of ErrInbandEncapsulated", err)
	}

	b.Zero()
	refused("after Zero", b, testCtx, offer, ErrClosed)
}
