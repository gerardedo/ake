// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// reentrantContext is a context whose Err calls the Channel it is given to,
// as caller code that reads the Channel's state does, and counts its calls.
type reentrantContext struct {
	context.Context
	channel *Channel
	calls   atomic.Int32
}

func (r *reentrantContext) Err() error {
	r.calls.Add(1)
	_, _ = r.channel.Epoch()
	_, _ = r.channel.ReceiveEpoch()
	return r.Context.Err()
}

// The two in-band calls that take a context call none of its methods while
// they hold the Channel's locks: a context whose Err calls the Channel holds
// neither call up, and the exchange it is passed to completes. The calls are
// made through callWithin, so that a call left waiting for a lock it holds
// itself fails here in bounded time.
func TestChannelInbandContextMayCallTheChannel(t *testing.T) {
	type offered struct {
		offer InbandOffer
		err   error
	}
	type answered struct {
		answer InbandAnswer
		err    error
	}
	a, b := signedChannels(t)
	ctxA := &reentrantContext{Context: context.Background(), channel: a}
	made := callWithin(t, "OfferInbandRekey with a context that calls the Channel", func() offered {
		offer, err := a.OfferInbandRekey(ctxA)
		return offered{offer, err}
	})
	if made.err != nil {
		t.Fatalf("OfferInbandRekey: %v", made.err)
	}
	if ctxA.calls.Load() == 0 {
		t.Fatal("OfferInbandRekey did not read its context")
	}
	ctxB := &reentrantContext{Context: context.Background(), channel: b}
	got := callWithin(t, "AnswerInbandRekey with a context that calls the Channel", func() answered {
		answer, err := b.AnswerInbandRekey(ctxB, made.offer)
		return answered{answer, err}
	})
	if got.err != nil {
		t.Fatalf("AnswerInbandRekey: %v", got.err)
	}
	if ctxB.calls.Load() == 0 {
		t.Fatal("AnswerInbandRekey did not read its context")
	}
	// A repeat of the answered offer reads the context as well, and gets the
	// cached answer.
	again := callWithin(t, "a repeat with a context that calls the Channel", func() answered {
		answer, err := b.AnswerInbandRekey(ctxB, made.offer)
		return answered{answer, err}
	})
	if again.err != nil || again.answer != got.answer {
		t.Fatalf("the repeated offer: %v, the same answer %v", again.err, again.answer == got.answer)
	}
	confirmation, err := a.CompleteInbandRekey(got.answer)
	if err != nil {
		t.Fatalf("CompleteInbandRekey: %v", err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	if epoch := activateRekeyPair(t, a, b); epoch != 1 {
		t.Fatalf("the exchange reached epoch %d", epoch)
	}
}

// A context that is done, or nil, is refused where it was before: after the
// Channel's life, its role and its signer, and before its rekey state. The
// context's state is the one it had when the call began.
func TestChannelInbandContextIsCheckedInItsPlace(t *testing.T) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	var noContext context.Context
	a, b := signedChannels(t)
	plainA, plainB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	// The role comes before the context.
	if _, err := b.OfferInbandRekey(done); !errors.Is(err, ake.ErrUsage) || errors.Is(err, context.Canceled) {
		t.Fatalf("OfferInbandRekey on the responder with a done context = %v, want the role's refusal", err)
	}
	if _, err := a.AnswerInbandRekey(done, offer); !errors.Is(err, ake.ErrUsage) || errors.Is(err, context.Canceled) {
		t.Fatalf("AnswerInbandRekey on the initiator with a done context = %v, want the role's refusal", err)
	}
	// The signer comes before the context.
	if _, err := plainA.OfferInbandRekey(done); !errors.Is(err, errNoSigner) {
		t.Fatalf("OfferInbandRekey without a signer and with a done context = %v, want the signer's refusal", err)
	}
	if _, err := plainB.AnswerInbandRekey(noContext, offer); !errors.Is(err, errNoSigner) {
		t.Fatalf("AnswerInbandRekey without a signer and with a nil context = %v, want the signer's refusal", err)
	}
	// The context comes before the rekey state: an offer is outstanding on a,
	// and the offer's tag is not checked on b.
	if _, err := a.OfferInbandRekey(done); !errors.Is(err, context.Canceled) {
		t.Fatalf("OfferInbandRekey with a done context = %v, want context.Canceled", err)
	}
	if _, err := a.OfferInbandRekey(noContext); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRekeyState) {
		t.Fatalf("OfferInbandRekey with a nil context = %v, want ake.ErrUsage", err)
	}
	var forged InbandOffer
	if _, err := b.AnswerInbandRekey(done, forged); !errors.Is(err, context.Canceled) {
		t.Fatalf("AnswerInbandRekey with a done context = %v, want context.Canceled", err)
	}
	if _, err := b.AnswerInbandRekey(noContext, forged); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrAuthentication) {
		t.Fatalf("AnswerInbandRekey with a nil context = %v, want ake.ErrUsage", err)
	}
	// A closed Channel comes before everything.
	b.Zero()
	if _, err := b.AnswerInbandRekey(done, offer); !errors.Is(err, ErrClosed) {
		t.Fatalf("AnswerInbandRekey on a closed Channel with a done context = %v, want ErrClosed", err)
	}
}
