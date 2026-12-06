// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// testSigner is an in-band signer that signs with an identity, as the
// identity itself does, and lets a test count its calls, hold them, and
// change the length of what they return.
type testSigner struct {
	id    *ake.Identity
	calls atomic.Int32
	// entered, when set, receives a value as each call begins.
	entered chan struct{}
	// release, when set, holds each call until it is closed or the call's
	// context ends; with hold set, only the first hold calls.
	release chan struct{}
	hold    int32
	// length, when set, is the length the returned signature is cut or
	// extended to.
	length int
}

func (s *testSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s *testSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	return s.sign(ctx, func() ([]byte, error) { return s.id.SignInbandOffer(ctx, binding, instance, offer) })
}

func (s *testSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	return s.sign(ctx, func() ([]byte, error) { return s.id.SignInbandAnswer(ctx, binding, instance, offer, answer) })
}

func (s *testSigner) sign(ctx context.Context, sign func() ([]byte, error)) ([]byte, error) {
	n := s.calls.Add(1)
	if s.entered != nil {
		s.entered <- struct{}{}
	}
	if s.release != nil && (s.hold == 0 || n <= s.hold) {
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	signature, err := sign()
	if err == nil && s.length != 0 {
		signature = append(signature, make([]byte, max(0, s.length-len(signature)))...)[:s.length]
	}
	return signature, err
}

// holdingSigner returns a testSigner for the identity of value whose calls
// wait for release, which the test's cleanup closes if the test has not.
func holdingSigner(t *testing.T, value byte) (*testSigner, func()) {
	t.Helper()
	held := make(chan struct{})
	s := &testSigner{id: testIdentity(t, value), entered: make(chan struct{}, 2), release: held}
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	return s, release
}

// requireTrafficFlows seals a record each way between a and b and opens it,
// and fails the test unless that is done within a deadline: a Seal or an
// Open that waits for an in-band signer or a verification does not finish.
func requireTrafficFlows(t *testing.T, a, b *Channel, release func()) {
	t.Helper()
	finished := make(chan error, 1)
	go func() {
		for _, pair := range [][2]*Channel{{a, b}, {b, a}} {
			record, err := pair[0].Seal([]byte("while an in-band step signs or verifies"), nil)
			if err != nil {
				finished <- err
				return
			}
			if _, err := pair[1].Open(record, nil); err != nil {
				finished <- err
				return
			}
		}
		finished <- nil
	}()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("Seal and Open waited for an in-band signature or verification")
	}
}

// holdVerification replaces, for the rest of the test, the verification of
// an offer's signature (offer true) or an answer's by one that signals
// entered as it begins and waits for release, which the cleanup closes if
// the test has not.
func holdVerification(t *testing.T, offer bool) (entered chan struct{}, release func()) {
	t.Helper()
	entered, held := make(chan struct{}, 2), make(chan struct{})
	release = sync.OnceFunc(func() { close(held) })
	verifyOffer, verifyAnswer := linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer
	t.Cleanup(func() { linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer = verifyOffer, verifyAnswer })
	t.Cleanup(release)
	if offer {
		linkseam.VerifyInbandOffer = func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
			entered <- struct{}{}
			<-held
			return verifyOffer(peer, binding, instance, offer, signature)
		}
	} else {
		linkseam.VerifyInbandAnswer = func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
			entered <- struct{}{}
			<-held
			return verifyAnswer(peer, binding, instance, offer, answer, signature)
		}
	}
	return entered, release
}

// A Channel takes as its in-band signer only the identity its Session
// authenticated for its own end. Any other, the peer's, another, a nil
// Identity or one zeroed, is refused with an error wrapping ake.ErrUsage,
// and the Session is not consumed. A Channel with the right signer verifies
// against the identity the Session authenticated for the peer.
func TestChannelSignerMustBeTheLocalIdentity(t *testing.T) {
	initiator, responder := testIdentity(t, initiatorIdentityByte), testIdentity(t, responderIdentityByte)
	zeroed := testIdentityFromByte(t, initiatorIdentityByte)
	zeroed.Zero()
	for name, c := range map[string]struct {
		role   int
		signer ake.InbandSigner
	}{
		"the initiator with the responder's identity": {0, responder},
		"the responder with the initiator's identity": {1, initiator},
		"the initiator with another identity":         {0, testIdentity(t, holderIdentityByte)},
		"the initiator with a nil Identity":           {0, (*ake.Identity)(nil)},
		"the initiator with its identity zeroed":      {0, zeroed},
	} {
		sessions := make([]*ake.Session, 2)
		sessions[0], sessions[1] = testSessions(t)
		session := sessions[c.role]
		if _, err := NewChannel(session, ChannelOptions{Signer: c.signer}); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s: NewChannel = %v, want ake.ErrUsage", name, err)
		}
		if _, err := session.Binding(); err != nil {
			t.Errorf("%s: the refused NewChannel consumed the Session: %v", name, err)
		}
	}
	a, b := signedChannels(t)
	if a.signing.peer != responder.Public() || b.signing.peer != initiator.Public() {
		t.Fatal("a Channel does not verify against the identity its Session authenticated for the peer")
	}
}

// Without a signer the Channel is the Channel of a release without in-band
// rekeys: each in-band step returns an error wrapping ake.ErrUsage, with no
// public-key work, no verification and nothing changed, and a rekey by
// handshake completes.
func TestChannelWithoutSignerRefusesInband(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	signedA, _ := signedChannels(t)
	offer, err := signedA.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams := watchInbandSeams(t)
	if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ake.ErrUsage) || !errors.Is(err, errNoSigner) {
		t.Fatalf("OfferInbandRekey without a signer = %v, want ake.ErrUsage", err)
	}
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, errNoSigner) {
		t.Fatalf("AnswerInbandRekey without a signer = %v, want ake.ErrUsage", err)
	}
	if _, err := a.CompleteInbandRekey(InbandAnswer{}); !errors.Is(err, errNoSigner) {
		t.Fatalf("CompleteInbandRekey without a signer = %v, want ake.ErrUsage", err)
	}
	if seams.publicKeyWork() != 0 || seams.verifications() != 0 || a.attempt != 0 || a.offer != nil || b.inband != nil || !rekeyIdle(a) || !rekeyIdle(b) {
		t.Fatal("an in-band step without a signer did work or changed a Channel")
	}
	if epoch := completeRekey(t, a, b); epoch != 1 {
		t.Fatalf("a rekey by handshake reached epoch %d", epoch)
	}
}

// A closed Channel reports ErrClosed on every method, and an in-band step
// on it neither signs nor verifies: the frames a step was given before
// Zero are refused with ErrClosed and no signature work.
func TestChannelInbandClosedBeforeSignatureWork(t *testing.T) {
	sa := &testSigner{id: testIdentity(t, initiatorIdentityByte)}
	sb := &testSigner{id: testIdentity(t, responderIdentityByte)}
	a, b := signedChannelsWith(t, sa, sb)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	seams := watchInbandSeams(t)
	sa.calls.Store(0)
	sb.calls.Store(0)
	a.Zero()
	b.Zero()
	requireClosedOnEveryMethod(t, "the zeroed initiator with a signer", a)
	requireClosedOnEveryMethod(t, "the zeroed responder with a signer", b)
	if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrClosed) {
		t.Fatalf("OfferInbandRekey after Zero = %v, want ErrClosed", err)
	}
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrClosed) {
		t.Fatalf("AnswerInbandRekey after Zero = %v, want ErrClosed", err)
	}
	if _, err := a.CompleteInbandRekey(answer); !errors.Is(err, ErrClosed) {
		t.Fatalf("CompleteInbandRekey after Zero = %v, want ErrClosed", err)
	}
	if seams.verifications() != 0 || seams.publicKeyWork() != 0 || sa.calls.Load() != 0 || sb.calls.Load() != 0 {
		t.Fatalf("the zeroed Channels made %d verifications, %d public-key operations and %d signatures",
			seams.verifications(), seams.publicKeyWork(), sa.calls.Load()+sb.calls.Load())
	}
}

// A signature of another length than ake.SignatureSize is refused before it
// is framed, with an error wrapping ake.ErrUsage: the initiator's offer is
// withdrawn with its keys released and its attempt number taken, and the
// responder keeps no candidate and clears the exchange's secrets.
func TestChannelInbandSignerOutputLength(t *testing.T) {
	sa := &testSigner{id: testIdentity(t, initiatorIdentityByte)}
	sb := &testSigner{id: testIdentity(t, responderIdentityByte)}
	a, b := signedChannelsWith(t, sa, sb)
	seams := watchInbandSeams(t)
	for i, length := range []int{ake.SignatureSize - 1, ake.SignatureSize + 1, 1} {
		sa.length = length
		if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("an offer signed in %d bytes = %v, want ake.ErrUsage", length, err)
		}
		if a.offer != nil || a.attempt != uint32(i+1) || seams.zero != i+1 {
			t.Fatalf("an offer signed in %d bytes left an offer, attempt %d or %d KEM keys zeroed", length, a.attempt, seams.zero)
		}
		seams.requireReleased(t)
	}
	sa.length = 0
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	sb.length = ake.SignatureSize - 1
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("an answer signed in %d bytes = %v, want ake.ErrUsage", sb.length, err)
	}
	if b.inband != nil || !rekeyIdle(b) || seams.encapsulate != 1 {
		t.Fatal("an answer with a signature of the wrong length was kept")
	}
	seams.requireReleased(t)
	sb.length = 0
	verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, offer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// inbandExchangeOf completes the exchange of the initiator a's outstanding
// offer with the responder b and returns the confirmation.
func inbandExchangeOf(t *testing.T, a, b *Channel, offer InbandOffer) RekeyConfirmation {
	t.Helper()
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatalf("AnswerInbandRekey: %v", err)
	}
	return mustComplete(t, a, answer)
}

// Seal and Open never wait for an in-band signer: while the initiator's
// signer holds its offer and the responder's holds its answer, records pass
// both ways. Each step completes once its signer returns.
func TestChannelInbandSigningDoesNotBlockSealOpen(t *testing.T) {
	sa, releaseA := holdingSigner(t, initiatorIdentityByte)
	sb, releaseB := holdingSigner(t, responderIdentityByte)
	a, b := signedChannelsWith(t, sa, sb)
	type offered struct {
		offer InbandOffer
		err   error
	}
	offers := make(chan offered, 1)
	go func() {
		offer, err := a.OfferInbandRekey(testCtx)
		offers <- offered{offer, err}
	}()
	<-sa.entered
	requireTrafficFlows(t, a, b, releaseA)
	releaseA()
	o := <-offers
	if o.err != nil {
		t.Fatal(o.err)
	}
	type answered struct {
		answer InbandAnswer
		err    error
	}
	answers := make(chan answered, 1)
	go func() {
		answer, err := b.AnswerInbandRekey(testCtx, o.offer)
		answers <- answered{answer, err}
	}()
	<-sb.entered
	requireTrafficFlows(t, a, b, releaseB)
	releaseB()
	r := <-answers
	if r.err != nil {
		t.Fatal(r.err)
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, r.answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Seal and Open never wait for the verification of the peer's signature:
// while the responder verifies an offer and the initiator an answer,
// records pass both ways.
func TestChannelInbandVerifyingDoesNotBlockSealOpen(t *testing.T) {
	a, b := signedChannels(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := holdVerification(t, true)
	answers := make(chan error, 1)
	var answer InbandAnswer
	go func() {
		var err error
		answer, err = b.AnswerInbandRekey(testCtx, offer)
		answers <- err
	}()
	<-entered
	requireTrafficFlows(t, a, b, release)
	release()
	if err := <-answers; err != nil {
		t.Fatal(err)
	}
	entered, release = holdVerification(t, false)
	completions := make(chan error, 1)
	var confirmation RekeyConfirmation
	go func() {
		var err error
		confirmation, err = a.CompleteInbandRekey(answer)
		completions <- err
	}()
	<-entered
	requireTrafficFlows(t, a, b, release)
	release()
	if err := <-completions; err != nil {
		t.Fatal(err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// The context of an in-band step reaches its signer: a context that ends
// while the signer holds the step ends it with the context's error, the
// initiator's offer withdrawn with its keys released and its attempt number
// taken, and the responder keeping no candidate. A context already done,
// or nil, is refused before anything is drawn or reserved.
func TestChannelInbandSignerContext(t *testing.T) {
	sa, _ := holdingSigner(t, initiatorIdentityByte)
	sb, _ := holdingSigner(t, responderIdentityByte)
	a, b := signedChannelsWith(t, sa, sb)
	seams := watchInbandSeams(t)

	ctx, cancel := context.WithCancel(testCtx)
	offers := make(chan error, 1)
	go func() {
		_, err := a.OfferInbandRekey(ctx)
		offers <- err
	}()
	<-sa.entered
	cancel()
	if err := <-offers; !errors.Is(err, context.Canceled) {
		t.Fatalf("OfferInbandRekey whose context ended while it signed = %v, want context.Canceled", err)
	}
	if a.offer != nil || a.attempt != 1 || seams.zero != 1 {
		t.Fatal("the cancelled offer was kept or its KEM key not released")
	}
	seams.requireReleased(t)

	done, stop := context.WithCancel(testCtx)
	stop()
	work := seams.publicKeyWork()
	if _, err := a.OfferInbandRekey(done); !errors.Is(err, context.Canceled) || a.attempt != 1 || a.offer != nil || seams.publicKeyWork() != work {
		t.Fatalf("OfferInbandRekey with a context already done = %v, attempt %d; want context.Canceled and nothing drawn", err, a.attempt)
	}
	var noContext context.Context
	if _, err := a.OfferInbandRekey(noContext); !errors.Is(err, ake.ErrUsage) || a.attempt != 1 || a.offer != nil {
		t.Fatalf("OfferInbandRekey with a nil context = %v, want ake.ErrUsage", err)
	}
	if _, err := b.AnswerInbandRekey(noContext, InbandOffer{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("AnswerInbandRekey with a nil context = %v, want ake.ErrUsage", err)
	}

	sa.entered, sa.release = nil, nil
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	ctx, cancel = context.WithCancel(testCtx)
	answers := make(chan error, 1)
	go func() {
		_, err := b.AnswerInbandRekey(ctx, offer)
		answers <- err
	}()
	<-sb.entered
	cancel()
	if err := <-answers; !errors.Is(err, context.Canceled) {
		t.Fatalf("AnswerInbandRekey whose context ended while it signed = %v, want context.Canceled", err)
	}
	if b.inband != nil || !rekeyIdle(b) {
		t.Fatal("the cancelled answer was kept")
	}
	seams.requireReleased(t)
	if _, err := b.AnswerInbandRekey(done, offer); !errors.Is(err, context.Canceled) {
		t.Fatalf("AnswerInbandRekey with a context already done = %v, want context.Canceled", err)
	}

	sb.entered, sb.release = nil, nil
	verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, offer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// An attempt that is withdrawn while its offer is being signed, by
// AbortRekey, a StageRekey that succeeds, or Zero, is not installed: the
// keys it drew are erased by the withdrawal itself, before the signer
// returns, and the offer step then returns ErrRekeyState, or ErrClosed
// after Zero. While the offer is being signed it counts as outstanding: a
// second offer is refused, and no answer completes it.
func TestChannelInbandWithdrawnWhileSigning(t *testing.T) {
	for name, c := range map[string]struct {
		withdraw func(t *testing.T, a *Channel)
		want     error
	}{
		"AbortRekey": {func(t *testing.T, a *Channel) {
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
		}, ErrRekeyState},
		"StageRekey": {func(t *testing.T, a *Channel) {
			fa, _ := testSessions(t)
			if confirmation, err := a.StageRekey(fa); err != nil || confirmation.Attempt != 2 {
				t.Fatalf("StageRekey while the offer is signed = attempt %d, %v; want attempt 2", confirmation.Attempt, err)
			}
		}, ErrRekeyState},
		"Zero": {func(t *testing.T, a *Channel) { a.Zero() }, ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			sa, release := holdingSigner(t, initiatorIdentityByte)
			a, _ := signedChannelsWith(t, sa, testIdentity(t, responderIdentityByte))
			seams := watchInbandSeams(t)
			offers := make(chan error, 1)
			go func() {
				_, err := a.OfferInbandRekey(testCtx)
				offers <- err
			}()
			<-sa.entered
			if name == "AbortRekey" {
				if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrRekeyState) {
					t.Fatalf("a second offer while the first is signed = %v, want ErrRekeyState", err)
				}
				if _, err := a.CompleteInbandRekey(InbandAnswer{}); !errors.Is(err, ErrRekeyState) {
					t.Fatalf("CompleteInbandRekey while the offer is signed = %v, want ErrRekeyState", err)
				}
				if err := a.untouchedByRekey(); !errors.Is(err, ake.ErrUsage) {
					t.Fatalf("untouchedByRekey while the offer is signed = %v", err)
				}
			}
			c.withdraw(t, a)
			// The signer still holds the call.
			if a.offer != nil || seams.zero != 1 || len(seams.scalars) != 1 {
				t.Fatalf("withdrawing the offer while it was signed zeroed %d KEM keys of %d drawn", seams.zero, seams.generateKEM)
			}
			seams.requireReleased(t)
			release()
			if err := <-offers; !errors.Is(err, c.want) {
				t.Fatalf("the offer withdrawn while it was signed = %v, want %v", err, c.want)
			}
			if a.offer != nil || seams.zero != 1 {
				t.Fatalf("the withdrawn offer was installed, or its KEM key zeroed %d times", seams.zero)
			}
		})
	}
}

// An answer being signed holds its next epoch in a reservation, and the
// exchange's shared secrets are already erased. AbortRekey,
// DiscardRekeyCandidates and Zero destroy the reservation at once, before
// the signer returns; the answer step then returns ErrRekeyState, or
// ErrClosed after Zero, and keeps nothing. The initiator's offer is then
// answered afresh and the rekey completes.
func TestChannelInbandWithdrawnWhileAnswering(t *testing.T) {
	for name, c := range map[string]struct {
		withdraw func(t *testing.T, b *Channel)
		want     error
	}{
		"AbortRekey": {func(t *testing.T, b *Channel) {
			if err := b.AbortRekey(); err != nil {
				t.Fatal(err)
			}
		}, ErrRekeyState},
		"DiscardRekeyCandidates": {func(t *testing.T, b *Channel) {
			if err := b.DiscardRekeyCandidates(); err != nil {
				t.Fatal(err)
			}
		}, ErrRekeyState},
		"Zero": {func(t *testing.T, b *Channel) { b.Zero() }, ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			sb, release := holdingSigner(t, responderIdentityByte)
			a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
			offer, err := a.OfferInbandRekey(testCtx)
			if err != nil {
				t.Fatal(err)
			}
			seams := watchInbandSeams(t)
			answers := make(chan error, 1)
			go func() {
				_, err := b.AnswerInbandRekey(testCtx, offer)
				answers <- err
			}()
			<-sb.entered
			res := b.answering
			if res == nil || res.root == ([32]byte{}) || len(seams.secrets) != 2 {
				t.Fatal("the answer being signed holds no next epoch in its reservation")
			}
			seams.requireReleased(t)
			if err := b.untouchedByRekey(); !errors.Is(err, ake.ErrUsage) {
				t.Fatalf("untouchedByRekey while an answer is signed = %v", err)
			}
			c.withdraw(t, b)
			// The signer still holds the call.
			if b.answering != nil || res.rekeyCandidate != (rekeyCandidate{}) {
				t.Fatal("the withdrawal did not erase the reservation before the signer returned")
			}
			release()
			if err := <-answers; !errors.Is(err, c.want) {
				t.Fatalf("the answer withdrawn while it was signed = %v, want %v", err, c.want)
			}
			if b.inband != nil || b.answering != nil {
				t.Fatal("the withdrawn answer was kept")
			}
			if name == "Zero" {
				return
			}
			verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, offer))
			activateRekeyPair(t, a, b)
			exchangeCurrentEpochRecords(t, a, b)
			requireConverged(t, a, b, 1)
		})
	}
}

// While the responder makes an answer, it makes no other: every other offer,
// of a lower or a higher attempt, and the same offer again, gets
// ErrRekeyState, to be offered again, before any verification or
// public-key work. Once the answer is kept, the higher offer replaces it.
func TestChannelInbandOneAnswerAtATime(t *testing.T) {
	sb, release := holdingSigner(t, responderIdentityByte)
	a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
	var offers []InbandOffer
	for i := range 3 {
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		offers = append(offers, offer)
		if i < 2 {
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
		}
	}
	seams := watchInbandSeams(t)
	answers := make(chan error, 1)
	go func() {
		_, err := b.AnswerInbandRekey(testCtx, offers[1])
		answers <- err
	}()
	<-sb.entered
	seams.reset()
	for i := range offers {
		if _, err := b.AnswerInbandRekey(testCtx, offers[i]); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("offer of attempt %d while attempt 2 is answered = %v, want ErrRekeyState", i+1, err)
		}
	}
	if seams.verifications() != 0 || seams.publicKeyWork() != 0 || sb.calls.Load() != 1 {
		t.Fatal("an offer refused while another was answered cost work")
	}
	release()
	if err := <-answers; err != nil {
		t.Fatal(err)
	}
	if b.inband == nil || b.inband.attempt != 2 {
		t.Fatal("the answer to attempt 2 was not kept")
	}
	verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, offers[2]))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A forged offer of a high attempt with a valid admission tag holds the
// reservation while its signature is verified. The initiator's genuine
// offer of a lower attempt meanwhile gets ErrRekeyState, not
// ErrRekeyConfirmation: it is not stale, and once the forged offer has
// failed its signature the genuine one is answered and the rekey completes.
func TestChannelInbandForgedOfferDoesNotMakeAGenuineOneStale(t *testing.T) {
	a, b := signedChannels(t)
	genuine, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	forged := genuine
	binary.BigEndian.PutUint32(forged.frame[4:8], math.MaxUint32)
	retag(&b.admitKey, inbandOfferLabel, &forged.frame)
	entered, release := holdVerification(t, true)
	forgedAnswer := make(chan error, 1)
	go func() {
		_, err := b.AnswerInbandRekey(testCtx, forged)
		forgedAnswer <- err
	}()
	<-entered
	if _, err := b.AnswerInbandRekey(testCtx, genuine); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("the genuine offer while a forged one is verified = %v, want ErrRekeyState", err)
	}
	release()
	if err := <-forgedAnswer; !errors.Is(err, ErrInbandSignature) {
		t.Fatalf("the forged offer = %v, want the signature refused", err)
	}
	if b.answering != nil || b.inband != nil {
		t.Fatal("the forged offer left a reservation or a candidate")
	}
	verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, genuine))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// An answer whose reservation was withdrawn while its signer was held does
// not touch the answer that took its place: DiscardRekeyCandidates destroys
// the reservation of attempt 1, the initiator's attempt 2 is answered and
// kept, and when attempt 1's signer returns its call ends in ErrRekeyState
// and attempt 2's candidate is intact; the rekey completes with it.
func TestChannelInbandWithdrawnAnswerLeavesItsSuccessor(t *testing.T) {
	held := make(chan struct{})
	sb := &testSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 2), release: held, hold: 1}
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
	first, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answers := make(chan error, 1)
	go func() {
		_, err := b.AnswerInbandRekey(testCtx, first)
		answers <- err
	}()
	<-sb.entered
	if err := b.DiscardRekeyCandidates(); err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	second, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, second)
	if err != nil {
		t.Fatal(err)
	}
	kept := b.inband
	if kept == nil || kept.attempt != 2 {
		t.Fatal("the answer to attempt 2 was not kept")
	}
	keys := kept.rekeyCandidate
	release()
	if err := <-answers; !errors.Is(err, ErrRekeyState) {
		t.Fatalf("the withdrawn answer to attempt 1 = %v, want ErrRekeyState", err)
	}
	if b.inband != kept || kept.rekeyCandidate != keys || kept.answer != answer.frame || b.answering != nil {
		t.Fatal("the withdrawn answer changed the candidate that took its place")
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// The responder checks its state again before it keeps the candidate of an
// answer it signed: a commitment meanwhile to a higher attempt, and an entry
// into the next epoch meanwhile, destroy the reservation at once; either way
// nothing is kept and the exchange's secrets are cleared.
func TestChannelInbandAnswerRechecksAfterSigning(t *testing.T) {
	t.Run("a later epoch", func(t *testing.T) {
		sb, release := holdingSigner(t, responderIdentityByte)
		a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		seams := watchInbandSeams(t)
		answers := make(chan error, 1)
		go func() {
			_, err := b.AnswerInbandRekey(testCtx, offer)
			answers <- err
		}()
		<-sb.entered
		// A handshake of attempt 2 completes while the answer to attempt 1
		// is signed: the responder enters epoch 1.
		fa, fb := testSessions(t)
		stageRekeyPair(t, a, b, fa, fb)
		activateRekeyPair(t, a, b)
		release()
		if err := <-answers; !errors.Is(err, ErrRekeyState) {
			t.Fatalf("AnswerInbandRekey across an entry into the next epoch = %v, want ErrRekeyState", err)
		}
		if b.inband != nil || b.answering != nil {
			t.Fatal("the answer of the old epoch was kept")
		}
		seams.requireReleased(t)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})
	t.Run("a later commitment", func(t *testing.T) {
		sb, release := holdingSigner(t, responderIdentityByte)
		a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		seams := watchInbandSeams(t)
		answers := make(chan error, 1)
		go func() {
			_, err := b.AnswerInbandRekey(testCtx, offer)
			answers <- err
		}()
		<-sb.entered
		res := b.answering
		if res == nil || res.root == ([32]byte{}) {
			t.Fatal("the answer being signed holds no next epoch")
		}
		// The initiator withdraws the offer by a handshake of attempt 2,
		// which commits the responder while it signs its answer to attempt 1:
		// the commitment destroys the reservation at once.
		fa, fb := testSessions(t)
		stageRekeyPair(t, a, b, fa, fb)
		if b.answering != nil || res.rekeyCandidate != (rekeyCandidate{}) {
			t.Fatal("the commitment to attempt 2 kept the reservation of attempt 1 until the signer returned")
		}
		release()
		if err := <-answers; !errors.Is(err, ErrRekeyState) {
			t.Fatalf("AnswerInbandRekey of an offer made stale while it signed = %v, want ErrRekeyState", err)
		}
		if b.inband != nil || b.answering != nil || b.peerConfirmation.Attempt != 2 {
			t.Fatal("the stale answer was kept or changed the commitment")
		}
		seams.requireReleased(t)
		// The initiator withdraws attempt 2 in turn; its in-band attempt 3 is
		// answered beside the commitment and supersedes it.
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
		if b.peerConfirmation.Attempt != 3 {
			t.Fatalf("the responder is committed to attempt %d, want 3", b.peerConfirmation.Attempt)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})
}

// Copies of one offer that arrive while it is being answered, as a party on
// the path can replay it, get ErrRekeyState with no work: the offer costs
// one verification, one encapsulation and one signature however many
// copies arrive. Once the answer is kept, a copy gets the same answer, byte
// for byte.
func TestChannelInbandConcurrentAnswersOfOneOffer(t *testing.T) {
	sb := &testSigner{id: testIdentity(t, responderIdentityByte)}
	a, b := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), sb)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams := watchInbandSeams(t)
	// The first call is held as its verification begins, before any
	// public-key work or signature, while the copies arrive.
	entered, release := holdVerification(t, true)
	type answered struct {
		answer InbandAnswer
		err    error
	}
	answers := make(chan answered, 1)
	go func() {
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		answers <- answered{answer, err}
	}()
	<-entered
	const copies = 6
	replies := make(chan error, copies)
	for range copies {
		go func() {
			_, err := b.AnswerInbandRekey(testCtx, offer)
			replies <- err
		}()
	}
	for range copies {
		if err := <-replies; !errors.Is(err, ErrRekeyState) {
			t.Fatalf("a copy of the offer being answered = %v, want ErrRekeyState", err)
		}
	}
	release()
	first := <-answers
	if first.err != nil {
		t.Fatal(first.err)
	}
	again, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil || again != first.answer || b.inband == nil || b.inband.answer != first.answer.frame {
		t.Fatalf("a copy of the answered offer = %v, or another answer than the candidate's", err)
	}
	if seams.verifyOffer.Load() != 1 || seams.encapsulate != 1 || sb.calls.Load() != 1 {
		t.Fatalf("%d copies of one offer: %d verifications, %d encapsulations, %d signatures; want 1, 1 and 1",
			copies+2, seams.verifyOffer.Load(), seams.encapsulate, sb.calls.Load())
	}
	seams.requireReleased(t)
	verifyRekeyPair(t, a, b, mustComplete(t, a, first.answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Two channels of one pair of identities share a binding and differ in
// their instance identifier. A genuine signed offer of one, given the other
// channel's admission tag, is refused at the signature with no public-key
// work, and so is a genuine signed answer of one given to the other's
// initiator, which keeps its offer and completes with its own answer.
func TestChannelInbandCrossChannelReplay(t *testing.T) {
	a1, b1 := signedChannels(t)
	a2, b2 := signedChannels(t)
	if a1.binding != a2.binding || a1.instanceID == a2.instanceID {
		t.Fatal("the two channels do not share a binding, or share an instance identifier")
	}
	// Watched from before the offers, so that the initiators' KEM keys count
	// their decapsulations.
	seams := watchInbandSeams(t)
	offer1, err := a1.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	offer2, err := a2.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	replayed := offer2
	retag(&b1.admitKey, inbandOfferLabel, &replayed.frame)
	requireOfferRefusedAtSignature(t, "the other channel's offer", b1, replayed)

	answer2, err := b2.AnswerInbandRekey(testCtx, offer2)
	if err != nil {
		t.Fatal(err)
	}
	replayedAnswer := answer2
	retag(&a1.admitKey, inbandAnswerLabel, &replayedAnswer.frame)
	seams.reset()
	before := rekeyStateOf(a1)
	if _, err := a1.CompleteInbandRekey(replayedAnswer); !errors.Is(err, ErrInbandSignature) {
		t.Fatalf("the other channel's answer = %v, want the signature refused", err)
	}
	if seams.verifyAnswer.Load() != 1 || seams.publicKeyWork() != 0 || rekeyStateOf(a1) != before {
		t.Fatal("the other channel's answer cost public-key work or changed the initiator")
	}
	verifyRekeyPair(t, a1, b1, inbandExchangeOf(t, a1, b1, offer1))
	verifyRekeyPair(t, a2, b2, mustComplete(t, a2, answer2))
	for _, pair := range [][2]*Channel{{a1, b1}, {a2, b2}} {
		activateRekeyPair(t, pair[0], pair[1])
		exchangeCurrentEpochRecords(t, pair[0], pair[1])
		requireConverged(t, pair[0], pair[1], 1)
	}
}

// A frame whose signature is not its sender's, though its tag verifies, is
// refused at the signature after one verification and before any
// public-key work: a byte of the ML-DSA-87 or of the Ed25519 component
// changed, or the core signed by the identity of the other end, which the
// Channel never takes for its peer's. The genuine frames then complete.
func TestChannelInbandForgedSignature(t *testing.T) {
	initiator, responder := testIdentity(t, initiatorIdentityByte), testIdentity(t, responderIdentityByte)
	a, b := signedChannels(t)
	// Watched from before the offer, so that the initiator's KEM key counts
	// its decapsulations.
	seams := watchInbandSeams(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	edAt := inbandTagAt - 64
	flipped := func(frame [InbandOfferSize]byte, at int, label string) [InbandOfferSize]byte {
		frame[at] ^= 1
		retag(&b.admitKey, label, &frame)
		return frame
	}
	byResponder := offer.frame
	resignOffer(t, responder, b, &byResponder)
	for name, frame := range map[string][InbandOfferSize]byte{
		"with an ML-DSA-87 byte changed":              flipped(offer.frame, inbandSignatureAt+100, inbandOfferLabel),
		"with an Ed25519 byte changed":                flipped(offer.frame, edAt+5, inbandOfferLabel),
		"signed by the responder":                     byResponder,
		"with the last byte of its signature changed": flipped(offer.frame, inbandTagAt-1, inbandOfferLabel),
	} {
		requireOfferRefusedAtSignature(t, "an offer "+name, b, InbandOffer{frame: frame})
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	byInitiator := answer.frame
	resignAnswer(t, initiator, a, offer.frame[:inbandCoreSize], &byInitiator)
	for name, frame := range map[string][InbandOfferSize]byte{
		"with an ML-DSA-87 byte changed": flipped(answer.frame, inbandSignatureAt+100, inbandAnswerLabel),
		"with an Ed25519 byte changed":   flipped(answer.frame, edAt+5, inbandAnswerLabel),
		"signed by the initiator":        byInitiator,
	} {
		seams.reset()
		before := rekeyStateOf(a)
		if _, err := a.CompleteInbandRekey(InbandAnswer{frame: frame}); !errors.Is(err, ErrInbandSignature) {
			t.Fatalf("an answer %s = %v, want the signature refused", name, err)
		}
		if seams.verifyAnswer.Load() != 1 || seams.publicKeyWork() != 0 || rekeyStateOf(a) != before {
			t.Fatalf("an answer %s cost public-key work or changed the initiator", name)
		}
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// roomBeyond records every slice given to a signer or a verifier that has
// room beyond its length, by name.
type roomBeyond struct {
	mu    sync.Mutex
	found []string
}

func (r *roomBeyond) check(name string, slices ...[]byte) {
	for i, s := range slices {
		if cap(s) != len(s) {
			r.mu.Lock()
			r.found = append(r.found, fmt.Sprintf("%s argument %d (len %d, cap %d)", name, i+1, len(s), cap(s)))
			r.mu.Unlock()
		}
	}
}

// appendingSigner signs with an identity, after recording any slice it is
// given that has room beyond its length and appending a byte to each, as a
// signer that breaks the rule not to modify them might: where a slice had
// such room, the byte would land in the caller's memory.
type appendingSigner struct {
	id   *ake.Identity
	room *roomBeyond
}

func (s appendingSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s appendingSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	s.room.check("SignInbandOffer", instance, offer)
	_ = append(instance, 0xa5)
	_ = append(offer, 0xa5)
	return s.id.SignInbandOffer(ctx, binding, instance, offer)
}

func (s appendingSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	s.room.check("SignInbandAnswer", instance, offer, answer)
	_ = append(instance, 0xa5)
	_ = append(offer, 0xa5)
	_ = append(answer, 0xa5)
	return s.id.SignInbandAnswer(ctx, binding, instance, offer, answer)
}

// The signer and the verifier are given the cores and the signatures with
// no room beyond them, at both ends, so a signer that appends to what it is
// given changes nothing of the Channel's: the initiator's offer and the
// responder's cached offer keep their signatures and tags, a resent offer
// gets the cached answer, and the rekey completes.
func TestChannelInbandSignerGetsNoRoomBeyondTheCores(t *testing.T) {
	room := &roomBeyond{}
	verifyOffer, verifyAnswer := linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer
	t.Cleanup(func() { linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer = verifyOffer, verifyAnswer })
	linkseam.VerifyInbandOffer = func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
		room.check("VerifyInbandOffer", offer, signature)
		return verifyOffer(peer, binding, instance, offer, signature)
	}
	linkseam.VerifyInbandAnswer = func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
		room.check("VerifyInbandAnswer", offer, answer, signature)
		return verifyAnswer(peer, binding, instance, offer, answer, signature)
	}
	a, b := signedChannelsWith(t, appendingSigner{testIdentity(t, initiatorIdentityByte), room}, appendingSigner{testIdentity(t, responderIdentityByte), room})
	defer func() {
		if len(room.found) != 0 {
			t.Errorf("slices with room beyond their length: %v", room.found)
		}
	}()
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	if b.inband.offer != offer.frame || a.offer.frame != offer.frame {
		t.Fatal("a signer appending to its arguments changed an offer the Channel keeps")
	}
	again, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil || again != answer {
		t.Fatalf("the resent offer = %v, or another answer than the cached one", err)
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// The initiator checks again, after it verified the answer's signature
// without its locks, that the offer is still outstanding: an offer withdrawn
// meanwhile by AbortRekey, also one followed by a new offer, which is kept,
// ends the step with ErrRekeyState, and Zero with ErrClosed, each with no
// decapsulation and nothing staged. Of two calls that complete the same
// answer at once one stages the transition and the other gets
// ErrRekeyState. A rekey then completes.
func TestChannelInbandCompleteRechecksAfterVerifying(t *testing.T) {
	for name, c := range map[string]struct {
		withdraw func(t *testing.T, a *Channel) *outstandingOffer
		want     error
	}{
		"AbortRekey": {func(t *testing.T, a *Channel) *outstandingOffer {
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
			return nil
		}, ErrRekeyState},
		"AbortRekey and a new offer": {func(t *testing.T, a *Channel) *outstandingOffer {
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
			if _, err := a.OfferInbandRekey(testCtx); err != nil {
				t.Fatal(err)
			}
			return a.offer
		}, ErrRekeyState},
		"Zero": {func(t *testing.T, a *Channel) *outstandingOffer { a.Zero(); return nil }, ErrClosed},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := signedChannels(t)
			seams := watchInbandSeams(t)
			offer, err := a.OfferInbandRekey(testCtx)
			if err != nil {
				t.Fatal(err)
			}
			answer, err := b.AnswerInbandRekey(testCtx, offer)
			if err != nil {
				t.Fatal(err)
			}
			entered, release := holdVerification(t, false)
			completions := make(chan error, 1)
			go func() {
				_, err := a.CompleteInbandRekey(answer)
				completions <- err
			}()
			<-entered
			seams.reset()
			next := c.withdraw(t, a)
			release()
			if err := <-completions; !errors.Is(err, c.want) {
				t.Fatalf("CompleteInbandRekey of an offer withdrawn while it verified = %v, want %v", err, c.want)
			}
			if seams.decapsulate != 0 || a.pendingSendLive || a.pendingRekeyLive || a.offer != next {
				t.Fatal("the withdrawn offer's answer was decapsulated, staged something, or took the offer that followed")
			}
			if name == "Zero" {
				// The zeroed Channel is done; a new pair rekeys as usual.
				c, d := signedChannels(t)
				if epoch := completeInbandRekey(t, c, d); epoch != 1 {
					t.Fatalf("a new pair's rekey reached epoch %d", epoch)
				}
				return
			}
			if next == nil {
				if next, err := a.OfferInbandRekey(testCtx); err != nil {
					t.Fatal(err)
				} else {
					offer = next
				}
			} else {
				if next.kem == nil || !next.signed {
					t.Fatal("the new offer lost its keys")
				}
				offer = InbandOffer{frame: next.frame}
			}
			verifyRekeyPair(t, a, b, inbandExchangeOf(t, a, b, offer))
			activateRekeyPair(t, a, b)
			exchangeCurrentEpochRecords(t, a, b)
			requireConverged(t, a, b, 1)
		})
	}
	t.Run("two calls at once", func(t *testing.T) {
		a, b := signedChannels(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			t.Fatal(err)
		}
		entered, release := holdVerification(t, false)
		type completed struct {
			confirmation RekeyConfirmation
			err          error
		}
		completions := make(chan completed, 2)
		for range 2 {
			go func() {
				confirmation, err := a.CompleteInbandRekey(answer)
				completions <- completed{confirmation, err}
			}()
		}
		<-entered
		<-entered
		release()
		first, second := <-completions, <-completions
		if first.err != nil {
			first, second = second, first
		}
		if first.err != nil || !errors.Is(second.err, ErrRekeyState) || !a.pendingSendLive {
			t.Fatalf("two completions of one answer = %v and %v, want one transition staged and ErrRekeyState", first.err, second.err)
		}
		verifyRekeyPair(t, a, b, first.confirmation)
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
		// The refused call left nothing behind: the next rekey runs.
		if epoch := completeInbandRekey(t, a, b); epoch != 2 {
			t.Fatalf("the next rekey reached epoch %d, want 2", epoch)
		}
		requireConverged(t, a, b, 2)
	})
}
