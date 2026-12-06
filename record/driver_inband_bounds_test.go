// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// stubbornSigner is an in-band signer that ignores its context: each call
// signals entered and waits for release, however long that takes.
type stubbornSigner struct {
	id      *ake.Identity
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (s *stubbornSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s *stubbornSigner) SignInbandOffer(_ context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	s.wait()
	return s.id.SignInbandOffer(context.Background(), binding, instance, offer)
}

func (s *stubbornSigner) SignInbandAnswer(_ context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	s.wait()
	return s.id.SignInbandAnswer(context.Background(), binding, instance, offer, answer)
}

func (s *stubbornSigner) wait() {
	s.calls.Add(1)
	s.entered <- struct{}{}
	<-s.release
}

// failingSigner is an in-band signer that returns err for every message.
type failingSigner struct {
	id  *ake.Identity
	err error
}

func (s *failingSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s *failingSigner) SignInbandOffer(context.Context, ake.SessionBinding, []byte, []byte) ([]byte, error) {
	return nil, s.err
}

func (s *failingSigner) SignInbandAnswer(context.Context, ake.SessionBinding, []byte, []byte, []byte) ([]byte, error) {
	return nil, s.err
}

// startedSchedule starts the schedule of the initiator a at
// driverEpochStart, has one application record pass, and returns the time
// at which a rekey is due.
func startedSchedule(t *testing.T, a, b *Driver) time.Time {
	t.Helper()
	if _, err := a.Tick(driverEpochStart); err != nil {
		t.Fatal(err)
	}
	requireData(t, a, b, driverEpochStart, "traffic")
	return driverEpochStart.Add(a.interval)
}

// A signer that waits on its context returns RekeyTimeout of real time after
// the call began, even when the application runs its timers on the one
// goroutine the signer holds up, so that no Tick can end it: the attempt is
// then aborted.
func TestDriverInbandSignerCallEndsAfterRekeyTimeoutOfRealTime(t *testing.T) {
	signer, release := holdingSigner(t, initiatorIdentityByte)
	chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
	opts := DriverOptions{ResendInterval: 10 * time.Millisecond, RekeyTimeout: 300 * time.Millisecond, RekeyInterval: time.Minute}
	a, b := newInbandDriver(t, chA, opts), newInbandDriver(t, chB, opts)
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	due := startedSchedule(t, a, b)
	type ticked struct {
		out  DriverOutput
		err  error
		took time.Duration
	}
	// The Tick runs on a goroutine of its own only so that a regression
	// fails here in bounded time instead of holding the package up.
	result := make(chan ticked, 1)
	go func() {
		began := time.Now()
		out, err := a.Tick(due)
		result <- ticked{out, err, time.Since(began)}
	}()
	var r ticked
	select {
	case r = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("the Tick whose signer waits on its context did not return within 10 s")
	}
	out, err, took := r.out, r.err, r.took
	if err != nil || out.Event != DriverInbandRekeyAborted || len(out.Send) != 0 {
		t.Fatalf("the Tick whose signer waits = event %v, %d frames, %v; want the abort", out.Event, len(out.Send), err)
	}
	if took < opts.RekeyTimeout/2 || took > 10*time.Second {
		t.Fatalf("the signer's call took %v, want about %v", took, opts.RekeyTimeout)
	}
	if signer.calls.Load() != 1 || a.ch.offer != nil {
		t.Fatalf("%d signer calls, offer left %v", signer.calls.Load(), a.ch.offer != nil)
	}
	if wake := a.Wake(); !wake.Equal(due.Add(time.Minute)) {
		t.Fatalf("after the abort the initiator wakes at %v, want %v", wake, due.Add(time.Minute))
	}
}

// A step whose attempt a Tick has aborted, and whose signer ignores its
// context, leaves no timer in the past behind it, and no second signer call
// starts until it has returned; the next attempt starts after that.
func TestDriverInbandAbortedStepDoesNotOverlapTheNext(t *testing.T) {
	signer := &stubbornSigner{id: testIdentity(t, initiatorIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(signer.release) })
	chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	due := startedSchedule(t, a, b)
	type ticked struct {
		out DriverOutput
		err error
	}
	first := make(chan ticked, 1)
	go func() {
		out, err := a.Tick(due)
		first <- ticked{out, err}
	}()
	receiveWithin(t, signer.entered, "the stuck signer")
	aborted := due.Add(testTimeout)
	if out, err := tickWithin(t, a, aborted); err != nil || out.Event != DriverInbandRekeyAborted {
		t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
	}
	next := aborted.Add(testRekeyInterval)
	requireQuietUntil(t, a, aborted, next)
	if signer.calls.Load() != 1 {
		t.Fatalf("%d signer calls while the first runs", signer.calls.Load())
	}
	release()
	if r := receiveWithin(t, first, "the aborted step's Tick"); r.err != nil || len(r.out.Send) != 0 || r.out.Event != DriverNoEvent {
		t.Fatalf("the aborted step's Tick = %d frames, event %v, %v", len(r.out.Send), r.out.Event, r.err)
	}
	out, err := tickWithin(t, a, next)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the next attempt", one(t, "the next attempt", out), frameInbandOffer)
	if signer.calls.Load() != 2 {
		t.Fatalf("%d signer calls, want 2", signer.calls.Load())
	}
}

// requireQuietUntil requires the initiator a, whose aborted step still runs,
// to ask to be woken exactly at next, the next due time, and its Ticks from
// aborted to just before next to do nothing.
func requireQuietUntil(t *testing.T, a *Driver, aborted, next time.Time) {
	t.Helper()
	for _, now := range []time.Time{aborted, next.Add(-time.Nanosecond)} {
		if wake := callWithin(t, "Wake", a.Wake); !wake.Equal(next) {
			t.Fatalf("while the aborted step runs the initiator wakes at %v, want the next due time %v", wake, next)
		}
		out, err := tickWithin(t, a, now)
		requireNoOutput(t, "a Tick while the aborted step runs", out, err)
	}
}

// addHandshakeWithin passes session to d.AddHandshake at now through
// callWithin and returns its error.
func addHandshakeWithin(t *testing.T, d *Driver, now time.Time, session *ake.Session) error {
	t.Helper()
	return callWithin(t, "AddHandshake", func() error {
		_, err := d.AddHandshake(now, session)
		return err
	})
}

// candidatesOf returns the number of handshake candidates c holds, read
// under its lock.
func candidatesOf(c *Channel) int {
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return len(c.candidates)
}

// lockWithin takes m, and fails the test unless it gets it within 10 s of
// real time.
func lockWithin(t *testing.T, m *sync.Mutex, what string) {
	t.Helper()
	for give := time.Now().Add(10 * time.Second); !m.TryLock(); {
		if time.Now().After(give) {
			t.Fatalf("%s: not taken within 10 s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// callWithin runs f on a goroutine of its own and returns what it returns,
// and fails the test unless it returns within 10 s of real time: a call made
// while a signer or a key draw is held cannot hold the package up.
func callWithin[T any](t *testing.T, what string, f func() T) T {
	t.Helper()
	result := make(chan T, 1)
	go func() { result <- f() }()
	return receiveWithin(t, result, what)
}

// The same holds for a step that is stuck before its signer, in the draw of
// the offer's keys, which OfferInbandRekey makes without the Channel's locks
// and without a context: the attempt aborts at its timeout, no timer is left
// in the past, and no second draw starts until the first has returned.
func TestDriverInbandAbortedDrawDoesNotOverlapTheNext(t *testing.T) {
	a, b := inbandDrivers(t)
	due := startedSchedule(t, a, b)
	generate := linkseam.KEMGenerate
	var draws atomic.Int32
	entered, held := make(chan struct{}, 4), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(func() {
		release()
		linkseam.KEMGenerate = generate
	})
	linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
		draws.Add(1)
		entered <- struct{}{}
		<-held
		return generate()
	}
	type ticked struct {
		out DriverOutput
		err error
	}
	first := make(chan ticked, 1)
	go func() {
		out, err := a.Tick(due)
		first <- ticked{out, err}
	}()
	receiveWithin(t, entered, "the stuck draw")
	aborted := due.Add(testTimeout)
	if out, err := tickWithin(t, a, aborted); err != nil || out.Event != DriverInbandRekeyAborted {
		t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
	}
	next := aborted.Add(testRekeyInterval)
	requireQuietUntil(t, a, aborted, next)
	if draws.Load() != 1 {
		t.Fatalf("%d draws while the first runs", draws.Load())
	}
	release()
	if r := receiveWithin(t, first, "the aborted draw's Tick"); r.err != nil || len(r.out.Send) != 0 || r.out.Event != DriverNoEvent {
		t.Fatalf("the aborted draw's Tick = %d frames, event %v, %v", len(r.out.Send), r.out.Event, r.err)
	}
	if a.ch.offer != nil {
		t.Fatal("the aborted draw left an offer")
	}
	out, err := tickWithin(t, a, next)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the next attempt", one(t, "the next attempt", out), frameInbandOffer)
	if draws.Load() != 2 {
		t.Fatalf("%d draws, want 2", draws.Load())
	}
}

// While the responder makes an answer without the Driver's lock, the
// candidate timer neither fires nor asks to be woken; the answer then keeps
// the later of its own deadline and the one a handshake set meanwhile, and
// another offer, a repeat included, is dropped as busy.
func TestDriverInbandResponderTimerWaitsForTheAnswer(t *testing.T) {
	signer, release := holdingSigner(t, responderIdentityByte)
	chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	offer, now := dueOffer(t, a, b)
	freshA, freshB := testSessions(t)
	freshA.Zero()
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	answering := now.Add(testTimeout - testResend)
	type received struct {
		out DriverOutput
		err error
	}
	result := make(chan received, 1)
	go func() {
		out, err := b.Receive(answering, offer)
		result <- received{out, err}
	}()
	receiveWithin(t, signer.entered, "the answer's signer")
	if _, err := tickWithin(t, b, now.Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if callWithin(t, "the candidates", func() int { return candidatesOf(b.ch) }) != 1 {
		t.Fatal("the handshake candidate was destroyed while the answer was made")
	}
	if wake := callWithin(t, "Wake", b.Wake); !wake.Equal(answering.Add(testTimeout)) {
		t.Fatalf("while the answer is made the responder wakes at %v, want the step's timeout %v", wake, answering.Add(testTimeout))
	}
	// A handshake added while the answer is made sets a later deadline.
	laterA, laterB := testSessions(t)
	laterA.Zero()
	added := answering.Add(5 * time.Second)
	if err := addHandshakeWithin(t, b, added, laterB); err != nil {
		t.Fatal(err)
	}
	// A Receive that takes the Driver's lock after the Channel has kept the
	// answer and before the answer's call has: a repeat of the offer is
	// busy, not answered from the Channel's cache ahead of the call.
	lockWithin(t, &b.mu, "the Driver's lock")
	release()
	for installed, give := false, time.Now().Add(5*time.Second); !installed; {
		if b.ch.rekeyMu.TryLock() {
			installed = b.ch.inband != nil
			b.ch.rekeyMu.Unlock()
		}
		if !installed && time.Now().After(give) {
			b.mu.Unlock()
			t.Fatal("the Channel did not keep the answer within 5 s")
		}
		time.Sleep(time.Millisecond)
	}
	body := inbandBody(offer)
	out, err := b.answerOffer(answering, &body)
	b.mu.Unlock()
	if err != nil || !errors.Is(out.Dropped, errInbandBusy) || len(out.Send) != 0 {
		t.Fatalf("a repeat while the answer's call returns = %v, %d frames, %v; want busy", out.Dropped, len(out.Send), err)
	}
	r := receiveWithin(t, result, "the answer's Receive")
	if r.err != nil || r.out.Dropped != nil {
		t.Fatal(r.err, r.out.Dropped)
	}
	requireInbandFrame(t, "the answer", one(t, "the answer", r.out), frameInbandAnswer)
	if want := added.Add(testTimeout); !b.candidateDeadline.Equal(want) {
		t.Fatalf("the candidate deadline is %v, want the handshake's later %v", b.candidateDeadline, want)
	}
}

// A repeat of the confirmation the responder committed to sends the stored
// reply at most once a resend interval and changes nothing else: the timer of
// an in-band candidate answered beside the commitment still runs out and
// discards it, and the commitment stays one to an in-band candidate.
func TestDriverInbandRepeatedConfirmationChangesNothing(t *testing.T) {
	chA, chB := signedChannels(t)
	b := newInbandDriver(t, chB, inbandDriverOptions())
	now := driverEpochStart
	first, err := chA.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer := one(t, "the first offer", receive(t, "the first offer", b, now, asDriverFrame(frameInbandOffer, &first.frame)))
	answered, err := UnmarshalInbandAnswer(answer[1:])
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := chA.CompleteInbandRekey(answered)
	if err != nil {
		t.Fatal(err)
	}
	one(t, "the confirmation", receive(t, "the confirmation", b, now, controlFrame(controlConfirmation, confirmation)))
	if !b.commitmentInband {
		t.Fatal("the commitment to the in-band candidate is not recorded as one")
	}
	if err := chA.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	second, err := chA.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	beside := now.Add(testResend)
	receive(t, "the second offer", b, beside, asDriverFrame(frameInbandOffer, &second.frame))
	replies := 0
	for _, at := range []time.Duration{0, testResend / 2, testResend, testTimeout - testResend} {
		out := receive(t, "the repeated confirmation", b, beside.Add(at), controlFrame(controlConfirmation, confirmation))
		replies += len(out.Send)
	}
	if replies != 3 {
		t.Fatalf("%d replies to four repeats, of which one came within a resend interval of the last; want 3", replies)
	}
	if !b.commitmentInband || !b.candidateDeadline.Equal(beside.Add(testTimeout)) {
		t.Fatalf("after the repeats: in-band commitment %v, deadline %v", b.commitmentInband, b.candidateDeadline)
	}
	if _, err := b.Tick(beside.Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if b.ch.inband != nil || !b.ch.peerConfirmationLive {
		t.Fatalf("after the timeout: candidate %v, committed %v", b.ch.inband != nil, b.ch.peerConfirmationLive)
	}
}

// With a signer, a handshake added beside a commitment starts the candidate
// timer, and its candidate is discarded when it runs out; the commitment
// stays.
func TestDriverInbandHandshakeBesideACommitmentIsTimed(t *testing.T) {
	chA, chB := signedChannels(t)
	b := newInbandDriver(t, chB, inbandDriverOptions())
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	staged, err := chA.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	one(t, "the confirmation", receive(t, "the confirmation", b, now, controlFrame(controlConfirmation, staged)))
	laterA, laterB := testSessions(t)
	laterA.Zero()
	added := now.Add(testResend)
	if _, err := b.AddHandshake(added, laterB); err != nil {
		t.Fatal(err)
	}
	if wake := b.Wake(); !wake.Equal(added.Add(testTimeout)) {
		t.Fatalf("the responder wakes at %v, want %v", wake, added.Add(testTimeout))
	}
	if _, err := b.Tick(added.Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	if len(b.ch.candidates) != 0 || !b.ch.peerConfirmationLive {
		t.Fatalf("after the timeout: %d candidates, committed %v", len(b.ch.candidates), b.ch.peerConfirmationLive)
	}
}

// tickWithin runs d.Tick(now) and fails the test unless it returns within
// 10 s of real time, so that a Driver left locked fails here in bounded
// time.
func tickWithin(t *testing.T, d *Driver, now time.Time) (DriverOutput, error) {
	t.Helper()
	type ticked struct {
		out DriverOutput
		err error
	}
	result := make(chan ticked, 1)
	go func() {
		out, err := d.Tick(now)
		result <- ticked{out, err}
	}()
	select {
	case r := <-result:
		return r.out, r.err
	case <-time.After(10 * time.Second):
		t.Fatal("Tick did not return within 10 s")
		return DriverOutput{}, nil
	}
}

// receiveWithin receives from c, and fails the test unless a value comes
// within 10 s of real time: a step or a call that does not come back fails
// the test in bounded time instead of holding the package up.
func receiveWithin[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: nothing within 10 s", what)
		var zero T
		return zero
	}
}

// An answer whose step a Tick expired while its signer ran is not sent, and
// a repeat of the offer gets nothing from the cache. Here a handshake added
// while the answer was made has a deadline later than the step's, so the
// expiring Tick keeps the reservation and the Channel then installs the
// answer: its candidate lasts until that later deadline, and the
// initiator's resend after it gets a new answer, with which the exchange
// completes.
func TestDriverInbandExpiredAnswerIsNotSent(t *testing.T) {
	signer := &stubbornSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(signer.release) })
	chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	offer, now := dueOffer(t, a, b)
	type received struct {
		out DriverOutput
		err error
	}
	result := make(chan received, 1)
	go func() {
		out, err := b.Receive(now, offer)
		result <- received{out, err}
	}()
	receiveWithin(t, signer.entered, "the answer's signer")
	freshA, freshB := testSessions(t)
	freshA.Zero()
	added := now.Add(10 * time.Second)
	if err := addHandshakeWithin(t, b, added, freshB); err != nil {
		t.Fatal(err)
	}
	expired := now.Add(testTimeout)
	if _, err := tickWithin(t, b, expired); err != nil {
		t.Fatal(err)
	}
	erase := added.Add(testTimeout)
	release()
	r := receiveWithin(t, result, "the expired answer's Receive")
	if r.err != nil || len(r.out.Send) != 0 || !errors.Is(r.out.Dropped, errInbandWithheld) {
		t.Fatalf("the expired answer = %d frames, dropped for %v, %v; want it withheld", len(r.out.Send), r.out.Dropped, r.err)
	}
	if b.ch.inband == nil || !b.candidateDeadline.Equal(erase) || !b.Wake().Equal(erase) {
		t.Fatalf("after the expired answer: candidate %v, deadline %v, wake %v; want the candidate kept until %v", b.ch.inband != nil, b.candidateDeadline, b.Wake(), erase)
	}
	// A repeat of the offer before the timer runs out gets nothing from the
	// cache, and costs nothing.
	repeated, err := b.Receive(expired.Add(testResend), offer)
	if err != nil || len(repeated.Send) != 0 || !errors.Is(repeated.Dropped, errInbandWithheld) {
		t.Fatalf("a repeat of the offer while the answer is withheld = %d frames, dropped for %v, %v", len(repeated.Send), repeated.Dropped, err)
	}
	if _, err := b.Tick(erase); err != nil {
		t.Fatal(err)
	}
	if b.ch.inband != nil || b.answerWithheld || len(b.ch.candidates) != 0 {
		t.Fatalf("after the timer: candidate %v, withheld %v, %d handshake candidates", b.ch.inband != nil, b.answerWithheld, len(b.ch.candidates))
	}
	resent := erase.Add(testResend)
	answer := one(t, "the resent offer", receive(t, "the resent offer", b, resent, offer))
	confirmation := one(t, "the answer", receive(t, "the answer", a, now.Add(2*testResend), answer))
	reply := one(t, "the confirmation", receive(t, "the confirmation", b, resent, confirmation))
	first := one(t, "the reply", receive(t, "the reply", a, now.Add(2*testResend), reply))
	followed := receive(t, "the first record", b, resent, first)
	done := receive(t, "the responder's first record", a, now.Add(2*testResend), one(t, "the responder's first record", followed))
	if followed.Event != DriverInbandRekeyCompleted || done.Event != DriverInbandRekeyCompleted {
		t.Fatalf("the exchange ended with %v and %v", followed.Event, done.Event)
	}
}

// A step that never returns, at its signer or in its key draw, does not stop
// the schedule: each due time that passes while it is outstanding counts as
// an aborted attempt, without a second signer call or draw, and the third
// abort in a row reports DriverRebuildRequired. Wake reports each due time.
func TestDriverInbandStuckStepLeadsToARebuild(t *testing.T) {
	for _, stuck := range []string{"signer", "key draw"} {
		t.Run(stuck, func(t *testing.T) {
			var a, b *Driver
			var calls *atomic.Int32
			entered, held := make(chan struct{}, 4), make(chan struct{})
			release := sync.OnceFunc(func() { close(held) })
			if stuck == "signer" {
				signer := &stubbornSigner{id: testIdentity(t, initiatorIdentityByte), entered: entered, release: held}
				calls = &signer.calls
				chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
				a, b = newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
				// Registered last, so that it runs before the Zero cleanups.
				t.Cleanup(release)
			} else {
				a, b = inbandDrivers(t)
				calls = new(atomic.Int32)
				generate := linkseam.KEMGenerate
				// The draw is released before the seam is put back, so that
				// no later test can find it blocking.
				t.Cleanup(func() {
					release()
					linkseam.KEMGenerate = generate
				})
				linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
					calls.Add(1)
					entered <- struct{}{}
					<-held
					return generate()
				}
			}
			due := startedSchedule(t, a, b)
			first := make(chan error, 1)
			go func() {
				_, err := a.Tick(due)
				first <- err
			}()
			receiveWithin(t, entered, "the stuck "+stuck)
			at := due.Add(testTimeout)
			if out, err := tickWithin(t, a, at); err != nil || out.Event != DriverInbandRekeyAborted {
				t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
			}
			for i, want := range []DriverEvent{DriverInbandRekeyAborted, DriverRebuildRequired} {
				at = at.Add(testRekeyInterval)
				if wake := callWithin(t, "Wake", a.Wake); !wake.Equal(at) {
					t.Fatalf("abort %d: the initiator wakes at %v, want the due time %v", i+2, wake, at)
				}
				out, err := tickWithin(t, a, at)
				if err != nil || out.Event != want || out.inband != driverInbandAborted || len(out.Send) != 0 {
					t.Fatalf("abort %d: event %v, signal %d, %d frames, %v; want %v", i+2, out.Event, out.inband, len(out.Send), err, want)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("%d calls of the stuck %s, want 1", calls.Load(), stuck)
			}
			sealed := callWithin(t, "Seal", func() error {
				_, err := a.Seal([]byte("x"))
				return err
			})
			if !errors.Is(sealed, ErrRebuildRequired) {
				t.Fatalf("Seal after the rebuild = %v", sealed)
			}
			release()
			receiveWithin(t, first, "the stuck step's Tick")
		})
	}
}

// panickingSigner panics at its first offer, or at its first answer when
// answers is set, and signs with id from then on.
type panickingSigner struct {
	id       *ake.Identity
	answers  bool
	panicked atomic.Bool
}

func (s *panickingSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s *panickingSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if !s.answers && !s.panicked.Swap(true) {
		panic("the signer failed")
	}
	return s.id.SignInbandOffer(ctx, binding, instance, offer)
}

func (s *panickingSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	if s.answers && !s.panicked.Swap(true) {
		panic("the signer failed")
	}
	return s.id.SignInbandAnswer(ctx, binding, instance, offer, answer)
}

// A signer's panic that the application recovers leaves the Driver unlocked
// and with no step outstanding: the attempt aborts at its timeout and the
// next one runs.
func TestDriverInbandRecoveredSignerPanic(t *testing.T) {
	signer := &panickingSigner{id: testIdentity(t, initiatorIdentityByte)}
	chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	due := startedSchedule(t, a, b)
	recovered := func() (r any) {
		defer func() { r = recover() }()
		_, _ = a.Tick(due)
		return nil
	}()
	if recovered == nil {
		t.Fatal("the signer's panic did not reach the caller")
	}
	if a.op != nil || a.ch.offer != nil {
		t.Fatalf("after the panic: step outstanding %v, offer %v", a.op != nil, a.ch.offer != nil)
	}
	aborted := due.Add(testTimeout)
	if out, err := tickWithin(t, a, aborted); err != nil || out.Event != DriverInbandRekeyAborted {
		t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
	}
	out, err := tickWithin(t, a, aborted.Add(testRekeyInterval))
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the next attempt", one(t, "the next attempt", out), frameInbandOffer)
}

// A responder whose answer's step is stuck past its expiry does not keep
// next-epoch keys for good: the Tick that finds the step's deadline passed
// sets the candidate timer at that deadline, unless it holds a later one,
// so that this same Tick has DiscardRekeyCandidates destroy the candidates
// and the stuck step's reservation, whose keys are then zero while the
// signer is still blocked. Later Ticks set nothing again. A responder that
// held no candidate before the step is covered, and one beside a handshake
// candidate whose deadline is earlier than the step's.
func TestDriverInbandStuckAnswerDoesNotKeepCandidates(t *testing.T) {
	for _, beside := range []bool{false, true} {
		t.Run(map[bool]string{false: "no other candidate", true: "beside an earlier handshake candidate"}[beside], func(t *testing.T) {
			signer := &stubbornSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(signer.release) })
			chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
			a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
			// Registered last, so that it runs before the Zero cleanups.
			t.Cleanup(release)
			offer, now := dueOffer(t, a, b)
			handshakes := 0
			if beside {
				freshA, freshB := testSessions(t)
				freshA.Zero()
				if _, err := b.AddHandshake(now.Add(-5*time.Second), freshB); err != nil {
					t.Fatal(err)
				}
				handshakes = 1
			}
			result := make(chan DriverOutput, 1)
			go func() {
				out, _ := b.Receive(now, offer)
				result <- out
			}()
			receiveWithin(t, signer.entered, "the answer's signer")
			type held struct {
				candidates int
				reserved   *inbandCandidate
				erased     bool
			}
			state := func(res *inbandCandidate) held {
				return callWithin(t, "the Channel's state", func() held {
					b.ch.rekeyMu.Lock()
					defer b.ch.rekeyMu.Unlock()
					h := held{candidates: len(b.ch.candidates), reserved: b.ch.answering}
					if res != nil {
						h.erased = res.root == [32]byte{} && res.send == [32]byte{} && res.receive == [32]byte{} && res.rekeySecret == [32]byte{} && res.admitKey == [32]byte{}
					}
					return h
				})
			}
			res := state(nil).reserved
			if res == nil || state(res).erased {
				t.Fatal("the stuck step holds no reservation with next-epoch keys")
			}
			expiry := now.Add(testTimeout)
			if _, err := tickWithin(t, b, expiry.Add(-time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
			if h := state(res); h.candidates != handshakes || h.reserved != res {
				t.Fatalf("before the step's deadline: %d candidates, reservation kept %v; want both kept", h.candidates, h.reserved == res)
			}
			if _, err := tickWithin(t, b, expiry); err != nil {
				t.Fatal(err)
			}
			if h := state(res); h.candidates != 0 || h.reserved != nil || !h.erased {
				t.Fatalf("after the expiring Tick: %d candidates, reservation %v, its keys erased %v", h.candidates, h.reserved != nil, h.erased)
			}
			select {
			case <-result:
				t.Fatal("the stuck step returned before it was released")
			default:
			}
			for _, at := range []time.Time{expiry, expiry.Add(testTimeout)} {
				if _, err := tickWithin(t, b, at); err != nil {
					t.Fatal(err)
				}
				if wake := callWithin(t, "Wake", b.Wake); !wake.IsZero() || !b.candidateDeadline.IsZero() {
					t.Fatalf("a later Tick: wake %v, deadline %v; want nothing set again", wake, b.candidateDeadline)
				}
			}
			release()
			if out := receiveWithin(t, result, "the stuck answer's Receive"); len(out.Send) != 0 || !errors.Is(out.Dropped, ErrRekeyState) {
				t.Fatalf("the stuck answer = %d frames, dropped for %v", len(out.Send), out.Dropped)
			}
		})
	}
}

// A handshake candidate whose deadline is later than the deadline of a stuck
// answer's step survives the Tick that expires the step: the timer keeps
// the later deadline, the reservation stays with it, the answer that
// succeeds afterwards does not bring the timer forward either, and the
// handshake's confirmation commits.
func TestDriverInbandExpiredAnswerKeepsALaterDeadline(t *testing.T) {
	signer := &stubbornSigner{id: testIdentity(t, responderIdentityByte), entered: make(chan struct{}, 4), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(signer.release) })
	chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	offer, now := dueOffer(t, a, b)
	result := make(chan DriverOutput, 1)
	go func() {
		out, _ := b.Receive(now, offer)
		result <- out
	}()
	receiveWithin(t, signer.entered, "the answer's signer")
	freshA, freshB := testSessions(t)
	added := now.Add(10 * time.Second)
	if err := addHandshakeWithin(t, b, added, freshB); err != nil {
		t.Fatal(err)
	}
	if _, err := tickWithin(t, b, now.Add(testTimeout)); err != nil {
		t.Fatal(err)
	}
	kept := callWithin(t, "the Channel's state", func() bool {
		b.ch.rekeyMu.Lock()
		defer b.ch.rekeyMu.Unlock()
		return len(b.ch.candidates) == 1 && b.ch.answering != nil
	})
	if !kept || !b.candidateDeadline.Equal(added.Add(testTimeout)) {
		t.Fatalf("after the expiring Tick: candidate and reservation kept %v, deadline %v; want both kept until %v", kept, b.candidateDeadline, added.Add(testTimeout))
	}
	release()
	if out := receiveWithin(t, result, "the expired answer's Receive"); len(out.Send) != 0 || !errors.Is(out.Dropped, errInbandWithheld) {
		t.Fatalf("the expired answer = %d frames, dropped for %v; want it withheld", len(out.Send), out.Dropped)
	}
	past := now.Add(testTimeout + 5*time.Second)
	if _, err := tickWithin(t, b, past); err != nil {
		t.Fatal(err)
	}
	if len(b.ch.candidates) != 1 {
		t.Fatal("the handshake's candidate went at the expired step's deadline")
	}
	started, err := a.StartRekey(now.Add(5*time.Second), freshA)
	if err != nil {
		t.Fatal(err)
	}
	reply := one(t, "the confirmation", receive(t, "the confirmation", b, past, one(t, "StartRekey", started)))
	first := one(t, "the reply", receive(t, "the reply", a, now.Add(5*time.Second), reply))
	followed := receive(t, "the first record", b, past, first)
	done := receive(t, "the responder's first record", a, now.Add(5*time.Second), one(t, "the responder's first record", followed))
	if followed.Event != DriverRekeyCompleted || done.Event != DriverRekeyCompleted {
		t.Fatalf("the handshake's rekey ended with %v and %v", followed.Event, done.Event)
	}
}

// A signer's panic in an answer, which the application recovers, comes after
// the encapsulation and is charged: the next offer within the resend
// interval is held back without a second encapsulation.
func TestDriverInbandRecoveredAnswerSignerPanicIsCharged(t *testing.T) {
	signer := &panickingSigner{id: testIdentity(t, responderIdentityByte), answers: true}
	chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	offer, now := dueOffer(t, a, b)
	seams := watchInbandSeams(t)
	recovered := func() (r any) {
		defer func() { r = recover() }()
		_, _ = b.Receive(now, offer)
		return nil
	}()
	if recovered == nil {
		t.Fatal("the signer's panic did not reach the caller")
	}
	if b.op != nil || !b.encapsulatedLive || seams.encapsulate != 1 {
		t.Fatalf("after the panic: step outstanding %v, charged %v, %d encapsulations", b.op != nil, b.encapsulatedLive, seams.encapsulate)
	}
	done := make(chan DriverOutput, 1)
	go func() {
		out, _ := b.Receive(now.Add(testResend-time.Nanosecond), offer)
		done <- out
	}()
	if out := receiveWithin(t, done, "the next offer"); !errors.Is(out.Dropped, errInbandLimited) || seams.encapsulate != 1 {
		t.Fatalf("the next offer in the interval = dropped for %v after %d encapsulations; want the limit and 1", out.Dropped, seams.encapsulate)
	}
}

// A signer's error that wraps ErrExhausted is the signer's failure, an
// abort, and not the Channel's exhaustion: the schedule goes on.
func TestDriverInbandSignerErrorIsNotExhaustion(t *testing.T) {
	signer := &failingSigner{id: testIdentity(t, initiatorIdentityByte), err: fmt.Errorf("key service: %w", ErrExhausted)}
	chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	due := startedSchedule(t, a, b)
	out, err := a.Tick(due)
	if err != nil || out.Event != DriverInbandRekeyAborted || out.inband != driverInbandAborted {
		t.Fatalf("the due Tick = event %v, signal %d, %v; want the abort", out.Event, out.inband, err)
	}
	if a.exhausted || !a.Wake().Equal(due.Add(testRekeyInterval)) {
		t.Fatalf("after the signer's error: exhausted %v, wake %v", a.exhausted, a.Wake())
	}
}

// blockingAnswerVerification replaces the verification of in-band answers,
// for the rest of the test, by one that signals entered and waits for
// release.
func blockingAnswerVerification(t *testing.T) (entered chan struct{}, release func()) {
	t.Helper()
	verify := linkseam.VerifyInbandAnswer
	held := make(chan struct{})
	entered = make(chan struct{}, 4)
	t.Cleanup(func() { linkseam.VerifyInbandAnswer = verify })
	linkseam.VerifyInbandAnswer = func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
		entered <- struct{}{}
		<-held
		return verify(peer, binding, instance, offer, answer, signature)
	}
	release = sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	return entered, release
}

// A failed verification counts against the limit even when the attempt it
// was made for ended while it ran. The limit on encapsulations follows the
// work: an offer refused before the encapsulation, here for a public key of
// small order, does not hold the next offer back, and an answer refused
// after it, here by a commitment that ended the reservation while the answer
// was signed, does for the rest of the resend interval.
func TestDriverInbandLimitsCountWhatTheWorkCost(t *testing.T) {
	t.Run("a failed verification of an aborted attempt", func(t *testing.T) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
		body := inbandBody(answer)
		resignAnswer(t, testIdentity(t, holderIdentityByte), a.ch, a.ch.offer.frame[:inbandCoreSize], &body)
		entered, release := blockingAnswerVerification(t)
		result := make(chan DriverOutput, 1)
		go func() {
			out, _ := a.Receive(now, asDriverFrame(frameInbandAnswer, &body))
			result <- out
		}()
		receiveWithin(t, entered, "the answer's verification")
		if out, err := tickWithin(t, a, now.Add(testTimeout)); err != nil || out.Event != DriverInbandRekeyAborted {
			t.Fatalf("the Tick at the timeout = %v, %v", out.Event, err)
		}
		release()
		if out := receiveWithin(t, result, "the forged answer's Receive"); !errors.Is(out.Dropped, ErrInbandSignature) {
			t.Fatalf("the forged answer was dropped for %v", out.Dropped)
		}
		if len(a.failures) != 1 {
			t.Fatalf("%d failures counted, want 1", len(a.failures))
		}
	})
	t.Run("a refusal before the work", func(t *testing.T) {
		chA, chB := signedChannels(t)
		b := newInbandDriver(t, chB, inbandDriverOptions())
		now := driverEpochStart
		first, err := chA.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		// The initiator's own signature over an X25519 key of small order:
		// refused after the signature, before any encapsulation.
		bad := first.frame
		clear(bad[inbandXPubAt:inbandKeyAt])
		resignOffer(t, testIdentity(t, initiatorIdentityByte), chB, &bad)
		seams := watchInbandSeams(t)
		out := dropped(t, "the offer with a small-order key", b, now, asDriverFrame(frameInbandOffer, &bad), ake.ErrSmallOrderKey)
		if errors.Is(out.Dropped, ErrInbandEncapsulated) || b.encapsulatedLive || seams.encapsulate != 0 {
			t.Fatalf("a refusal before the encapsulation was counted as one: %v, %d encapsulations", out.Dropped, seams.encapsulate)
		}
		if err := chA.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		next, err := chA.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		requireInbandFrame(t, "the next answer", one(t, "the next offer", receive(t, "the next offer", b, now, asDriverFrame(frameInbandOffer, &next.frame))), frameInbandAnswer)
	})
	t.Run("a refusal after the work", func(t *testing.T) {
		signer, release := holdingSigner(t, responderIdentityByte)
		chA, chB := signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), signer)
		b := newInbandDriver(t, chB, inbandDriverOptions())
		// Registered last, so that it runs before the Zero cleanups.
		t.Cleanup(release)
		now := driverEpochStart
		first, err := chA.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan DriverOutput, 1)
		go func() {
			out, _ := b.Receive(now, asDriverFrame(frameInbandOffer, &first.frame))
			result <- out
		}()
		receiveWithin(t, signer.entered, "the answer's signer")
		if err := chA.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		freshA, freshB := testSessions(t)
		staged, err := chA.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := addHandshakeWithin(t, b, now, freshB); err != nil {
			t.Fatal(err)
		}
		replied := callWithin(t, "the confirmation's Receive", func() DriverOutput {
			out, _ := b.Receive(now, controlFrame(controlConfirmation, staged))
			return out
		})
		if replied.Dropped != nil || len(replied.Send) != 1 {
			t.Fatalf("the confirmation = %d frames, dropped for %v; want the reply", len(replied.Send), replied.Dropped)
		}
		release()
		if out := receiveWithin(t, result, "the answer's Receive"); !errors.Is(out.Dropped, ErrRekeyState) || !errors.Is(out.Dropped, ErrInbandEncapsulated) || len(out.Send) != 0 {
			t.Fatalf("the answer whose reservation ended = %v, %d frames; want ErrRekeyState after the encapsulation", out.Dropped, len(out.Send))
		}
		if !b.encapsulatedLive {
			t.Fatal("the answer refused after its encapsulation was not counted as one")
		}
		if err := chA.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		next, err := chA.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		dropped(t, "the next offer in the interval", b, now.Add(testResend-time.Nanosecond), asDriverFrame(frameInbandOffer, &next.frame), errInbandLimited)
		requireInbandFrame(t, "the next answer", one(t, "the next offer", receive(t, "the next offer", b, now.Add(testResend), asDriverFrame(frameInbandOffer, &next.frame))), frameInbandAnswer)
	})
}

// A simulated clock that starts at the zero time still gets a timer for a
// rekey due by the record count: Wake does not report the zero time, which
// means no timer.
func TestDriverInbandScheduleFromTheZeroTime(t *testing.T) {
	chA, chB := signedChannels(t)
	opts := inbandDriverOptions()
	opts.RekeyAfterRecords = 1
	a := newInbandDriver(t, chA, opts)
	newInbandDriver(t, chB, opts)
	var zero time.Time
	if _, err := a.Tick(zero); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Seal([]byte("one")); err != nil {
		t.Fatal(err)
	}
	if wake := a.Wake(); !wake.Equal(driverDueAtOnce) {
		t.Fatalf("a rekey is due at once and Wake reports %v, want %v", wake, driverDueAtOnce)
	}
	out, err := a.Tick(zero)
	if err != nil {
		t.Fatal(err)
	}
	requireInbandFrame(t, "the Tick", one(t, "the Tick", out), frameInbandOffer)
}

// The limit on failed verifications is a sliding window: four within any
// resend interval, however the interval is placed.
func TestDriverInbandFailureLimitSlides(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	forged := forgedOffer(t, b.ch, offer)
	seams := watchInbandSeams(t)
	half := testResend / 2
	for _, c := range []struct {
		at      time.Duration
		limited bool
	}{
		{0, false}, {half, false}, {half, false}, {half, false},
		{testResend, false},
		{testResend + testResend/5, true},
		{testResend + half, false},
	} {
		out, err := b.Receive(now.Add(c.at), forged)
		if err != nil {
			t.Fatal(err)
		}
		if limited := errors.Is(out.Dropped, errInbandLimited); limited != c.limited || (!limited && !errors.Is(out.Dropped, ErrInbandSignature)) {
			t.Fatalf("a forged offer at +%v: dropped for %v, want limited %v", c.at, out.Dropped, c.limited)
		}
	}
	if seams.verifications() != 6 {
		t.Fatalf("%d verifications, want 6", seams.verifications())
	}
}

// StartRekey that finds the answer's step, running without the Driver's
// lock, staging its transition meanwhile withdraws that transition and
// stages the handshake's; the answer's step then reports its attempt gone.
func TestDriverStartRekeyWhileTheAnswerStages(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	answer := one(t, "the offer", receive(t, "the offer", b, now, offer))
	entered, held := make(chan struct{}, 1), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	inbandDerivationStarts = func() {
		entered <- struct{}{}
		<-held
	}
	t.Cleanup(func() {
		release()
		inbandDerivationStarts = nil
	})
	type result struct {
		out DriverOutput
		err error
	}
	completed := make(chan result, 1)
	go func() {
		out, err := a.Receive(now, answer)
		completed <- result{out, err}
	}()
	receiveWithin(t, entered, "the answer's derivation")
	freshA, freshB := testSessions(t)
	if err := addHandshakeWithin(t, b, now, freshB); err != nil {
		t.Fatal(err)
	}
	started := make(chan result, 1)
	go func() {
		out, err := a.StartRekey(now, freshA)
		started <- result{out, err}
	}()
	// Released once StartRekey holds the Driver's lock: the answer's step
	// then stages before StartRekey can, and cannot return before it.
	for give := time.Now().Add(10 * time.Second); a.mu.TryLock(); {
		a.mu.Unlock()
		if time.Now().After(give) {
			t.Fatal("StartRekey did not take the Driver's lock within 10 s")
		}
		time.Sleep(time.Millisecond)
	}
	release()
	s := receiveWithin(t, started, "StartRekey")
	if s.err != nil {
		t.Fatalf("StartRekey = %v", s.err)
	}
	confirmation := one(t, "StartRekey", s.out)
	c := receiveWithin(t, completed, "the answer's Receive")
	if c.err != nil || !errors.Is(c.out.Dropped, ErrRekeyState) || len(c.out.Send) != 0 {
		t.Fatalf("the answer's step = %v, %d frames, %v; want its attempt gone", c.out.Dropped, len(c.out.Send), c.err)
	}
	if a.attemptInband || a.confirmation.Attempt != 2 || a.phase != driverAwaitingReply {
		t.Fatalf("after StartRekey: in-band %v, attempt %d, phase %d", a.attemptInband, a.confirmation.Attempt, a.phase)
	}
	inbandDerivationStarts = nil
	reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmation))
	first := one(t, "the reply", receive(t, "the reply", a, now, reply))
	followed := receive(t, "the first record", b, now, first)
	done := receive(t, "the responder's first record", a, now, one(t, "the responder's first record", followed))
	if followed.Event != DriverRekeyCompleted || done.Event != DriverRekeyCompleted {
		t.Fatalf("the handshake's rekey ended with %v and %v", followed.Event, done.Event)
	}
}

// A Driver zeroed while a Receive had an offer signed, after the record it
// was given opened, returns ErrClosed and still delivers that record.
func TestDriverInbandReceiveDeliversWhenZeroedWhileSigning(t *testing.T) {
	signer, release := holdingSigner(t, initiatorIdentityByte)
	chA, chB := signedChannelsWith(t, signer, testIdentity(t, responderIdentityByte))
	a, b := newInbandDriver(t, chA, inbandDriverOptions()), newInbandDriver(t, chB, inbandDriverOptions())
	// Registered last, so that it runs before the Zero cleanups.
	t.Cleanup(release)
	due := startedSchedule(t, a, b)
	sealed, err := b.Seal([]byte("delivered"))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		out DriverOutput
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := a.Receive(due, sealed)
		done <- result{out, err}
	}()
	receiveWithin(t, signer.entered, "the offer's signer")
	callWithin(t, "Zero", func() bool {
		a.Zero()
		return true
	})
	r := receiveWithin(t, done, "the Receive")
	if !errors.Is(r.err, ErrClosed) || !r.out.Delivered || string(r.out.Plaintext) != "delivered" || len(r.out.Send) != 0 {
		t.Fatalf("Receive = delivered %v %q, %d frames, %v; want the record and ErrClosed", r.out.Delivered, r.out.Plaintext, len(r.out.Send), r.err)
	}
}
