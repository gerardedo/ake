// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file each hold one sentence of SPEC.md section 13 that
// says what a Link does at an edge of a rule: which of two things decides
// where two rules meet, or what happens at the exact end of a time.

// A handshake whose options differ is reported as a mismatch whatever its
// channel tag is, and one whose tag is in use draws no refusal frame: the
// options are compared first, and a refusal travels under the handshake's
// tag, which names something else this endpoint holds (rule 5). The same
// handshake draws its one refusal once the tag is free.
//
// No two handshakes share a tag, so the test gives the channel in use the
// tag the handshake will have, and puts the channel's own back.
func TestLinkMismatchedHandshakeWhoseTagIsInUseIsReportedAndDrawsNoRefusal(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / linkEvictDivisor)
	a, b := n.a, n.b
	differing := a.l.optDigest
	differing[0] ^= 1
	initiators, h := newLinkHandshake(t, b.party, a.party, PurposeNewChannel, ChannelTag{}, differing)
	initiators.Zero()
	// The tag the handshake gives its channel at this end, read from a
	// first acceptance that the Link does not see.
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	session, _, _, _, err := openLinkPurpose(pending, h.nonce, h.ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	tag := tagOf(t, session)
	session.Zero()

	accept := func(digest ake.InitialMessageDigest) LinkOutput {
		t.Helper()
		h.restore()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := a.l.AcceptHandshake(n.now, pending, digest, h.nonce, h.ciphertext)
		if !consumed || err != nil {
			t.Fatalf("AcceptHandshake of a handshake whose options differ: consumed=%v, %v", consumed, err)
		}
		if !errors.Is(out.Dropped, ErrOptionsMismatch) || !slices.Contains(out.Events, LinkOptionsMismatch) {
			t.Fatalf("a handshake whose options differ: dropped=%v events=%v; want the mismatch reported", out.Dropped, out.Events)
		}
		if s := a.l.Status(); s.Candidates != 0 || !s.Up {
			t.Fatalf("after a handshake whose options differ: %s", statusString(s))
		}
		return out
	}

	// refusals returns the refusal frames among those a call returned. The
	// refused handshake also has the channel in use probed (rule 5), whose
	// echo is a record frame.
	refusals := func(out LinkOutput) (frames [][]byte) {
		for _, f := range out.Send {
			if len(f) > ChannelTagSize && f[ChannelTagSize] == frameRefusal {
				frames = append(frames, f)
			}
		}
		return frames
	}
	var own ChannelTag
	withLock(a.l, func() { own, a.l.current.tag = a.l.current.tag, tag })
	out := accept(h.digest)
	withLock(a.l, func() { a.l.current.tag = own })
	if got := refusals(out); len(got) != 0 {
		t.Fatalf("a handshake whose options differ and whose tag is in use drew %d refusal frames, the first %x; rule 5 has it draw no refusal", len(got), got[0])
	}

	// The same handshake under a digest the Link has not seen, with the
	// tag free: one refusal frame, under that tag.
	unseen := h.digest
	unseen[0] ^= 1
	out = accept(unseen)
	if got := refusals(out); len(got) != 1 || len(got[0]) != ChannelTagSize+1+linkRefusalMACSize || ChannelTag(got[0][:ChannelTagSize]) != tag {
		t.Fatalf("the same handshake once its tag is free drew the frames %x; want one refusal frame under the tag %s", out.Send, tag)
	}
	n.exchange("after the refused handshakes")
}

// A confirmation that fails sets the time of the next request in place of
// whatever stood, also the wait after a refusal: where the application asked
// for another channel while a confirmation ran, the attempt was refused for
// its options, and the confirmation then failed, the endpoint asks one
// delay of the confirmation step after the failure, and not eight rekey
// timeouts after the refusal (rule 9).
func TestLinkFailedConfirmationSetsTheNextRequestInPlaceOfTheWaitAfterARefusal(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	// The handshake of b reaches a, a's answer reaches b, and b's echo
	// reaches a, which adopts the channel and confirms it. Nothing else
	// arrives anywhere.
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	n.arrive(take(t, held, "answer", answerFrom(a)))
	n.arrive(take(t, held, "echo", recordFrom(b)))
	adopted := n.now
	if s := a.l.Status(); !s.Up || !s.Confirming || s.Seeking || s.Attempt {
		t.Fatalf("after the echo on its candidate: %s", statusString(s))
	}

	// The application asks for another channel while the confirmation
	// runs, and starts the handshake it is asked for.
	n.now = n.now.Add(2 * linkResend)
	n.rebuild(a)
	n.tick(a)
	if s := a.l.Status(); !s.Attempt || !s.Confirming || !s.Up {
		t.Fatalf("after the rebuild: %s", statusString(s))
	}

	// The peer's refusal of that attempt: the next request stands eight
	// rekey timeouts after it.
	n.now = n.now.Add(linkResend)
	refused := n.now
	l := a.l
	var refusal []byte
	withLock(l, func() {
		refusal = append(append([]byte(nil), l.attempt.tag[:]...), frameRefusal)
		refusal = append(refusal, refusalMAC(l.attempt.refusalKey)...)
	})
	if out := n.receiveOn(a, refusal); !errors.Is(out.Dropped, ErrOptionsMismatch) || !slices.Contains(out.Events, LinkOptionsMismatch) {
		t.Fatalf("the refusal: dropped=%v events=%v", out.Dropped, out.Events)
	}
	ceiling := linkBackoffCap * linkTimeout
	if s := l.Status(); s.Attempt || !s.Confirming || !s.Seeking || !a.nextRequest().Equal(refused.Add(ceiling)) {
		t.Fatalf("after the refusal the next request is due in %v, want %v; %s", a.nextRequest().Sub(n.now), ceiling, statusString(s))
	}

	// The confirmation fails half a rekey timeout after the adoption.
	n.now = adopted.Add(linkTimeout / 2)
	started := a.handshakes
	n.tick(a)
	if a.count(LinkDown) != 1 || l.Status().Up || !l.Status().Seeking {
		t.Fatalf("after the confirmation's deadline: events %v, %s", a.events, statusString(l.Status()))
	}
	next := a.nextRequest()
	if wait := next.Sub(n.now); !within(wait, linkResend) {
		t.Fatalf("the next request is due %v after the confirmation failed, which is %v before the end of the wait after the refusal; rule 9 sets it one delay of the confirmation step of %v after the failure, whatever stood",
			wait, refused.Add(ceiling).Sub(next), linkResend)
	}
	l.mu.Lock()
	floor := l.heldUntil
	l.mu.Unlock()
	if !floor.Equal(next) {
		t.Fatalf("the delay of the channel given up ends %v from now, and the next request is due in %v", floor.Sub(n.now), next.Sub(n.now))
	}
	// The endpoint asks at that time, and the application starts a
	// handshake then.
	if a.handshakes != started {
		t.Fatalf("%d handshakes started at the failure itself", a.handshakes-started)
	}
	n.now = next
	n.tick(a)
	if a.handshakes != started+1 || !l.Status().Attempt {
		t.Fatalf("at the end of the delay of the confirmation step: %d handshakes started, want one; %s", a.handshakes-started, statusString(l.Status()))
	}
}

// A confirmation that fails on a channel that can seal no further record
// sends no abandoned record, and still destroys the channel and seeks, asks
// for the next handshake one delay of the confirmation step after the
// failure, and doubles the step: the endpoint sends the abandoned record
// when the channel can still seal one, and gives the channel up either way
// (rule 9). No run reaches the last sequence number, so the test sets it on
// the responder's confirming channel.
func TestLinkFailedConfirmationOnAChannelThatCanSealNoRecordStillGivesItUp(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	n.arrive(take(t, held, "answer", answerFrom(a)))
	n.arrive(take(t, held, "echo", recordFrom(b)))
	adopted := n.now
	l := a.l
	if s := l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("after the echo on its candidate: %s", statusString(s))
	}
	var tag ChannelTag
	var step time.Duration
	withLock(l, func() {
		tag, step = l.current.tag, l.confStep
		l.current.drv.ch.sendSeq = math.MaxUint64
	})

	n.now = adopted.Add(linkTimeout / 2)
	out, err := l.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out.Send {
		if bytes.HasPrefix(f, tag[:]) {
			t.Errorf("a frame on the channel given up, which can seal no record: %x", f)
		}
	}
	var doubled time.Duration
	withLock(l, func() { doubled = l.confStep })
	if s := l.Status(); !slices.Contains(out.Events, LinkDown) || s.Up || s.Confirming || !s.Seeking || doubled != 2*step {
		t.Fatalf("after the confirmation's deadline: events %v, %s, confirmation step %v, want %v", out.Events, statusString(s), doubled, 2*step)
	}
	if wait := a.nextRequest().Sub(n.now); !within(wait, step) {
		t.Fatalf("the next request is due %v after the confirmation failed, want one delay of the confirmation step of %v", wait, step)
	}
}

// The count of records refused as too far ahead begins again when it has
// run for one rekey timeout, also where the probe it asks for at that
// moment is refused, here because a probe of the application's is running
// (rule 12). The next probe on that count therefore starts one rekey
// timeout after that moment, with no further record refused, and not as
// soon as the limit on probes ends.
func TestLinkTooFarAheadCountBeginsAgainWhereItsProbeIsRefused(t *testing.T) {
	n := upLinkSim(t)
	n.run(2 * linkTimeout)
	a := n.a
	a.canInitiate = false
	rng := rand.New(rand.NewPCG(3, 4))
	first := n.now
	if out := n.receive(a, forgedAhead(a, rng)); !errors.Is(out.Dropped, ErrTooFarAhead) {
		t.Fatalf("the forged record was dropped as %v", out.Dropped)
	}
	// Three quarters of a rekey timeout later the application probes, and
	// nothing either end sends arrives from then on: the probe is running
	// when the count has run for a rekey timeout.
	n.fate = loseEverything
	n.run(3 * linkTimeout / 4)
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	probed := n.now
	n.run(first.Add(linkTimeout).Sub(n.now) + linkResend)
	if !a.lastProbe.Equal(probed) || !a.l.Status().Probing {
		t.Fatalf("one rekey timeout after the first refusal: the last probe started %v after it; %s", a.lastProbe.Sub(first), statusString(a.l.Status()))
	}
	// The application's probe fails, and the limit on probes ends one rekey
	// timeout after it started. Timers that run after that start no probe:
	// the count began again when it had run for a rekey timeout.
	limit := probed.Add(linkTimeout)
	n.run(limit.Add(linkTimeout / 8).Sub(n.now))
	n.tick(a)
	if s := a.l.Status(); !a.lastProbe.Equal(probed) || s.Probing || s.ProbeAfter.After(n.now) || a.count(LinkStalled) != 1 {
		t.Fatalf("%v after the limit on probes ended, with timers run: the last probe started %v after the first refusal, the limit ends in %v, events %v; %s",
			n.now.Sub(limit), a.lastProbe.Sub(first), s.ProbeAfter.Sub(n.now), a.events, statusString(s))
	}
	n.run(first.Add(2*linkTimeout).Sub(n.now) + linkResend/2)
	if want := first.Add(2 * linkTimeout); !a.lastProbe.Equal(want) {
		t.Fatalf("the probe after the refused one started %v after the first record refused as too far ahead; rule 12 begins the count again when it has run for %v, so it starts after %v",
			a.lastProbe.Sub(first), linkTimeout, 2*linkTimeout)
	}
}

// A probe that passes ends the seek that a failed probe began, unless it
// started less than one rekey timeout after an attempt of the endpoint was
// destroyed unadopted. The bound is exact: a probe that started exactly one
// rekey timeout after the destruction ends the seek, and one that started a
// nanosecond earlier does not (rule 12).
func TestLinkProbeStartedExactlyARekeyTimeoutAfterAnAttemptWasDestroyedEndsTheSeek(t *testing.T) {
	for _, c := range []struct {
		name  string
		early time.Duration
		ends  bool
	}{
		{"exactly one rekey timeout after the destruction", 0, true},
		{"one nanosecond less than a rekey timeout after the destruction", time.Nanosecond, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := upLinkSim(t)
			n.run(linkTimeout)
			a, b := n.a, n.b
			held := n.capture()
			// A probe that nothing answers: the seek begins, and the
			// application starts the handshake it is asked for.
			out, err := a.l.Probe(n.now)
			if err != nil {
				t.Fatal(err)
			}
			n.handle(a, out)
			n.now = n.now.Add(linkTimeout / 2)
			n.tick(a)
			if s := a.l.Status(); a.count(LinkStalled) != 1 || !s.Seeking || !s.Attempt {
				t.Fatalf("after the probe's deadline: events %v, %s", a.events, statusString(s))
			}
			a.canInitiate = false
			// The attempt is destroyed unadopted at its deadline.
			died := n.now.Add(linkTimeout)
			n.now = died
			n.tick(a)
			if s := a.l.Status(); s.Attempt || !s.Seeking || !s.Up {
				t.Fatalf("after the attempt's deadline: %s", statusString(s))
			}
			// A probe at the time under test, which the peer answers.
			n.now = died.Add(linkTimeout - c.early)
			*held = nil
			if out, err = a.l.Probe(n.now); err != nil {
				t.Fatal(err)
			}
			n.handle(a, out)
			n.arrive(take(t, held, "the probe's echo", recordFrom(a)))
			n.arrive(take(t, held, "the ready that answers it", recordFrom(b)))
			s := a.l.Status()
			if s.Probing {
				t.Fatalf("the probe was not answered: %s", statusString(s))
			}
			if recovered := a.count(LinkRecovered) == 1; recovered != c.ends || s.Seeking == c.ends {
				t.Fatalf("a probe that started %v after an attempt was destroyed unadopted passed: the seek ended: %v, events %v; rule 12 has it end the seek: %v",
					n.now.Sub(died), !s.Seeking, a.events, c.ends)
			}
		})
	}
}

// A hint to an endpoint that holds a channel and does not seek starts a
// probe, and the probe that passes leaves the endpoint as it was: no
// request, and none of the allowance by which a request is brought forward
// once in eight rekey timeouts used (rule 13).
func TestLinkHintToAnEndThatHoldsAChannelAndDoesNotSeekUsesNoneOfTheAllowance(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	started, tag := a.handshakes, a.l.Status().Tag
	n.arrive(&simFrame{at: n.now, from: n.b, to: a, kind: pathHint})
	if s := a.l.Status(); !s.Probing || s.Seeking || a.handshakes != started {
		t.Fatalf("a hint to an end that holds a channel and does not seek: %s, %d handshakes started; want a probe and nothing else", statusString(s), a.handshakes-started)
	}
	n.run(linkTimeout)
	var forward time.Time
	withLock(a.l, func() { forward = a.l.broughtForward })
	if s := a.l.Status(); s.Probing || s.Seeking || s.Tag != tag || a.handshakes != started || !forward.IsZero() {
		t.Fatalf("after the probe the hint started: %s, %d handshakes started, a request last brought forward at %v; want the probe passed on the channel, no request and the allowance unused",
			statusString(s), a.handshakes-started, forward)
	}
}

// A hint to an endpoint that seeks beside its channel brings no request
// forward in a seek younger than eight rekey timeouts, and uses none of
// the allowance: a record refused as too far ahead that arrives once the
// seek is that old brings the request forward all the same, although fewer
// than eight rekey timeouts have passed since the hint.
func TestLinkHintInAYoungSeekBesideAChannelUsesNoneOfTheAllowance(t *testing.T) {
	n := seekingBeside(t, 3*linkTimeout)
	a := n.a
	rng := rand.New(rand.NewPCG(7, 5))
	began := a.seekAt
	ceiling := linkBackoffCap * linkTimeout
	for a.l.Status().Attempt {
		n.run(linkResend / 2)
	}
	young, due, started := n.now, a.l.Status().StartAfter, a.handshakes
	n.arrive(&simFrame{at: n.now, from: n.b, to: a, kind: pathHint})
	if got := a.l.Status().StartAfter; a.handshakes != started || !got.Equal(due) {
		t.Fatalf("a hint in a seek %v old: %d handshakes started, next request moved from %v away to %v away", young.Sub(began), a.handshakes-started, due.Sub(n.now), got.Sub(n.now))
	}
	n.waitsLong(a, began.Add(ceiling))
	if !n.now.Before(young.Add(ceiling)) {
		t.Fatalf("the seek waited for a request only %v after the hint, and the allowance is whole again by then whatever the hint did", n.now.Sub(young))
	}
	started = a.handshakes
	n.forgedAheadArrives(a, rng)
	if a.handshakes != started+1 || !a.l.Status().Attempt {
		t.Fatalf("a record refused as too far ahead %v after a hint that came while the seek was young: %d handshakes started, want one: the hint uses none of the allowance; %s",
			n.now.Sub(young), a.handshakes-started, statusString(a.l.Status()))
	}
}

// A record refused as too far ahead that comes in a seek younger than
// eight rekey timeouts moves nothing and uses none of the allowance (rule
// 13): once the seek is that old, the next such record brings the request
// forward, although fewer than eight rekey timeouts have passed since the
// first.
func TestLinkRecordRefusedAsTooFarAheadInAYoungSeekUsesNoneOfTheAllowance(t *testing.T) {
	n := seekingBeside(t, 3*linkTimeout)
	a := n.a
	rng := rand.New(rand.NewPCG(7, 6))
	began := a.seekAt
	if began.IsZero() || n.now.Sub(began) >= linkBackoffCap*linkTimeout {
		t.Fatalf("the seek began %v ago", n.now.Sub(began))
	}
	for a.l.Status().Attempt {
		n.run(linkResend / 2)
	}
	young := n.now
	started := a.handshakes
	n.forgedAheadArrives(a, rng)
	if a.handshakes != started {
		t.Fatalf("a record refused as too far ahead in a seek %v old started %d handshakes", young.Sub(began), a.handshakes-started)
	}
	ceiling := linkBackoffCap * linkTimeout
	n.waitsLong(a, began.Add(ceiling))
	if !n.now.Before(young.Add(ceiling)) {
		t.Fatalf("the seek waited for a request only %v after the record that came while it was young, and the allowance is whole again by then whatever that record did", n.now.Sub(young))
	}
	started = a.handshakes
	n.forgedAheadArrives(a, rng)
	if a.handshakes != started+1 || !a.l.Status().Attempt {
		t.Fatalf("a record refused as too far ahead in a seek %v old, %v after one that came while the seek was young: %d handshakes started, want one: the earlier record uses none of the allowance; %s",
			n.now.Sub(began), n.now.Sub(young), a.handshakes-started, statusString(a.l.Status()))
	}
}
