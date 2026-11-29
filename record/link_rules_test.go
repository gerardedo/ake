// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// The tests in this file each hold one rule of the new-channel procedure
// that the scenario tests pass with or without: the rule is stated above
// the test, and the test drives two Links to the one situation in which it
// decides something.

// crossedAndAnswered returns a simulation in which both ends started a
// channel at once, each has answered the other's handshake, and each has
// opened the answer to its own: both hold an answered attempt and one
// candidate. Every frame sent from then on is held.
func crossedAndAnswered(t *testing.T) (n *linkSim, held *[]*simFrame, low, high *simEnd) {
	t.Helper()
	n = newLinkSim(t)
	held = n.capture()
	n.start()
	low, high = n.lower()
	// The handshakes take a while, so that the candidates they make outlive
	// the attempts.
	n.now = n.now.Add(5 * linkResend)
	n.arrive(take(t, held, "handshake from the higher end", handshakeFrom(high)))
	n.arrive(take(t, held, "handshake from the lower end", handshakeFrom(low)))
	n.arrive(take(t, held, "answer from the higher end", answerFrom(high)))
	n.arrive(take(t, held, "answer from the lower end", answerFrom(low)))
	for _, e := range []*simEnd{low, high} {
		if s := e.l.Status(); !s.Answered || s.Candidates != 1 || s.Up {
			t.Fatalf("%s before its attempt ends: %s", e.name, statusString(s))
		}
	}
	return n, held, low, high
}

// When an answered attempt is destroyed unadopted, the lower-key end
// destroys its candidates with it and the higher-key end keeps its own: if
// both did, two ends whose attempts die in turn would each destroy the
// candidate the other's next attempt needs.
func TestLinkOnlyTheLowerKeyEndDropsItsCandidatesWithAnAnsweredAttempt(t *testing.T) {
	n, _, low, high := crossedAndAnswered(t)
	n.now = linkStart.Add(linkTimeout)
	n.tick(high)
	if s := high.l.Status(); s.Attempt || !s.Seeking || s.Candidates != 1 {
		t.Fatalf("higher end after its answered attempt ended: %s, %d candidates; want its candidate kept", statusString(s), s.Candidates)
	}
	n.tick(low)
	if s := low.l.Status(); s.Attempt || !s.Seeking || s.Candidates != 0 {
		t.Fatalf("lower end after its answered attempt ended: %s, %d candidates; want none", statusString(s), s.Candidates)
	}
}

// An initiator that adopted its channel on application data confirms it for
// itself, and only the ready that answers its confirmation's echo confirms
// it. Further data does not: a responder that seals data on a channel it
// has not adopted is the case the confirmation exists for.
func TestLinkInitiatorsConfirmationIsNotAnsweredByData(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	ready := take(t, held, "ready", recordFrom(n.b))
	take(t, held, "the responder's confirmation echo", recordFrom(n.b))

	data := func(text string) {
		t.Helper()
		frame, err := n.b.l.Seal([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(n.a, frame); !out.Delivered || string(out.Plaintext) != text {
			t.Fatalf("%s: delivered=%v dropped=%v", text, out.Delivered, out.Dropped)
		}
		if s := n.a.l.Status(); !s.Up || !s.Initiator || !s.Confirming {
			t.Fatalf("initiator after %q: %s; want it still confirming", text, statusString(s))
		}
	}
	data("the record that adopts")
	data("a record on the adopted channel")
	data("another")
	// The ready for the attempt's echo carries another nonce than the
	// confirmation's.
	if out := n.receiveOn(n.a, ready.data); !out.Opened || !n.a.l.Status().Confirming {
		t.Fatalf("the attempt's ready: opened=%v, status %s", out.Opened, statusString(n.a.l.Status()))
	}
	n.arrive(take(t, held, "the initiator's confirmation echo", recordFrom(n.a)))
	n.arrive(take(t, held, "the ready for it", recordFrom(n.b)))
	if n.a.l.Status().Confirming {
		t.Fatal("the ready for the confirmation's echo did not confirm the initiator")
	}
}

// The peer's genuine refusal says its options differ, which no further
// handshake changes: the request step goes to its ceiling, and the next
// request comes eight rekey timeouts later and not before.
func TestLinkRefusalSendsTheNextRequestToTheCeiling(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	n.b.options = func(o LinkOptions) LinkOptions {
		o.Driver.RekeyTimeout = 20 * linkResend
		return o
	}
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	refusal := take(t, held, "refusal", func(f *simFrame) bool {
		return f.from == n.b && f.kind == pathRecord && len(f.data) > ChannelTagSize && f.data[ChannelTagSize] == frameRefusal
	})
	l := n.a.l
	ceiling := linkBackoffCap * linkTimeout
	if l.step >= ceiling {
		t.Fatalf("the request step is %v before the refusal", l.step)
	}
	out := n.receiveOn(n.a, refusal.data)
	if !errors.Is(out.Dropped, ErrOptionsMismatch) || !slices.Contains(out.Events, LinkOptionsMismatch) || l.Status().Attempt {
		t.Fatalf("refusal: dropped=%v events=%v, status %s", out.Dropped, out.Events, statusString(l.Status()))
	}
	if l.step != ceiling {
		t.Fatalf("request step %v after a refusal, want the ceiling %v", l.step, ceiling)
	}
	if wake := l.Wake(); !wake.Equal(n.now.Add(ceiling)) {
		t.Fatalf("the next request is due %v after the refusal, want %v", wake.Sub(n.now), ceiling)
	}
	// Nothing arrives from here on. The next handshake starts at the
	// ceiling, and the wait after it is no shorter.
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	started := n.a.handshakes
	n.run(ceiling - linkResend)
	if n.a.handshakes != started {
		t.Fatalf("%d handshakes started within %v of a refusal", n.a.handshakes-started, ceiling-linkResend)
	}
	n.run(2 * linkResend)
	if n.a.handshakes != started+1 {
		t.Fatalf("%d handshakes started at the ceiling, want one", n.a.handshakes-started)
	}
	if l.curDelay < ceiling {
		t.Fatalf("the wait after the request at the ceiling is %v", l.curDelay)
	}
}

// An abandoned record on the channel of an attempt says the responder
// adopted the channel and gave it up on a confirmation that failed. That
// failure is charged to the confirmation step like one of this end's own:
// the next request waits the step out, and the step doubles.
func TestLinkAbandonedAttemptWaitsOutTheConfirmationStep(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	if s := n.b.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	// Nothing the responder sends arrives, and its confirmation fails.
	n.now = linkStart.Add(linkTimeout / 2)
	n.tick(n.b)
	if n.b.count(LinkDown) != 1 {
		t.Fatalf("responder's events: %v", n.b.events)
	}
	var abandoned *simFrame
	for _, f := range *held {
		if recordFrom(n.b)(f) {
			abandoned = f
		}
	}
	if abandoned == nil {
		t.Fatal("the responder sent nothing when it gave the channel up")
	}

	l := n.a.l
	// A step well above the delay the request ladder holds, so that the two
	// waits can be told apart.
	const step = 8 * linkResend
	l.mu.Lock()
	l.confStep = step
	ladder := l.curDelay
	l.mu.Unlock()
	if ladder >= step {
		t.Fatalf("the request ladder's delay is %v", ladder)
	}
	out := n.receiveOn(n.a, abandoned.data)
	if out.Dropped != nil || len(out.Events) != 0 {
		t.Fatalf("abandoned record on an attempt: dropped=%v events=%v", out.Dropped, out.Events)
	}
	if s := l.Status(); s.Attempt || s.Up || !s.Seeking {
		t.Fatalf("initiator after the abandoned record: %s", statusString(s))
	}
	if wait := l.Wake().Sub(n.now); wait < step || wait > step+step/2 {
		t.Fatalf("the next request is due %v after the abandoned record, want the confirmation step of %v", wait, step)
	}
	if l.confStep != 2*step {
		t.Fatalf("confirmation step %v after the failure, want %v", l.confStep, 2*step)
	}
}

// One channel attempt and one rekey do not run side by side at an endpoint:
// while its attempt is pending it starts no rekey and takes no rekey
// handshake, and both refusals leave the handshake's Session unused.
func TestLinkRekeyWaitsForAPendingAttempt(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	tag := initiator.l.Status().Tag
	n.capture()
	attempt := func(e *simEnd) {
		t.Helper()
		if _, err := e.l.Rebuild(n.now); err != nil {
			t.Fatal(err)
		}
		n.tick(e)
		if !e.l.Status().Attempt {
			t.Fatalf("%s started no attempt", e.name)
		}
	}

	// The responder of the channel has an attempt in flight: the rekey
	// handshake of the channel's initiator is refused.
	attempt(responder)
	session, h := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	session.Zero()
	if _, offerErr, acceptErr := offer(t, n, responder, h); offerErr != nil || !errors.Is(acceptErr, ErrAttemptPending) {
		t.Fatalf("rekey handshake during an attempt: offer %v, accept %v; want ErrAttemptPending", offerErr, acceptErr)
	}
	if responder.l.Status().Rekeying {
		t.Fatal("the refused rekey handshake was staged")
	}

	// The initiator of the channel has an attempt in flight: it starts no
	// rekey.
	attempt(initiator)
	session, _ = newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	out, err := initiator.l.StartRekey(n.now, session, tag, []byte("rekey"))
	if !errors.Is(err, ErrAttemptPending) || len(out.Send) != 0 || len(out.SendHandshake) != 0 {
		t.Fatalf("StartRekey during an attempt: %v, %d frames", err, len(out.Send)+len(out.SendHandshake))
	}
	if _, err := session.Export("still-live"); err != nil {
		t.Fatalf("the refused rekey consumed the Session: %v", err)
	}
	session.Zero()
	if initiator.l.Status().Rekeying {
		t.Fatal("the refused rekey was started")
	}
}

// A hint to an end without a channel brings one request forward, and the
// next hint that does so comes eight rekey timeouts after it, not one: a
// hint is not authenticated, and each request it brings forward may cost a
// one-time prekey.
func TestLinkHintWithoutAChannelAsksOncePerEightTimeouts(t *testing.T) {
	n := newLinkSim(t)
	n.a.canInitiate, n.b.canInitiate = false, false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	n.start()
	// An hour without a path leaves the request step at its ceiling, so
	// that the wait after a request is at least eight rekey timeouts.
	n.run(time.Hour)
	l := n.a.l
	hint := func() {
		t.Helper()
		n.hint(n.a)
	}
	asked := n.a.hints
	hint()
	n.tick(n.a)
	if n.a.hints != asked+1 {
		t.Fatalf("the first hint brought %d requests forward, want one", n.a.hints-asked)
	}
	first := n.now
	for _, after := range []time.Duration{linkResend, linkTimeout, linkTimeout + linkResend, 4 * linkTimeout, linkBackoffCap*linkTimeout - linkResend} {
		n.now = first.Add(after)
		due := l.nextNeed
		hint()
		if !l.nextNeed.Equal(due) || !due.After(n.now) {
			t.Fatalf("a hint %v after the last brought the request forward from %v to %v", after, due.Sub(first), l.nextNeed.Sub(first))
		}
		n.tick(n.a)
		if n.a.hints != asked+1 {
			t.Fatalf("a hint %v after the last made a request", after)
		}
	}
	n.now = first.Add(linkBackoffCap * linkTimeout)
	hint()
	n.tick(n.a)
	if n.a.hints != asked+2 {
		t.Fatalf("a hint eight rekey timeouts after the last brought %d requests forward, want one", n.a.hints-asked-1)
	}
}

// The hint of TestLinkHintWithoutAChannelAsksOncePerEightTimeouts cuts
// short the delay of a request the application answered with
// CannotInitiate, as rule 13 and ReceiveHint's comment say every wait but
// the delay of a channel given up is cut short
// (TestLinkHintDoesNotCutShortTheDelayOfAChannelGivenUp holds that one).
func TestSpecificationSaysWhichWaitsAHintCutsShort(t *testing.T) {
	const sentence = "The two waits named first are not the only ones a hint cuts short: it cuts short every wait that the time of the next request stands at, whatever set it, the delay of a request the application answered by saying that it cannot among them, and only the end of a delay that a channel given up put on the request holds."
	if !strings.Contains(foldDocument(t, "../SPEC.md"), sentence) {
		t.Errorf("SPEC.md does not say: %s", sentence)
	}
	const comment = "A hint cuts short every wait the time of the next request stands at, whatever set it: the one after an attempt that was destroyed unadopted or after a refusal, the case of a peer that restarted and could not be reached, and the delay of a request the application answered with CannotInitiate among them. Only the delay after a channel given up is not cut short."
	if !strings.Contains(foldDocument(t, "link.go"), comment) {
		t.Errorf("ReceiveHint does not say: %s", comment)
	}
}

// A hint that arrives once both limits on probes allow, while an earlier
// request for a probe is remembered, and whose probe the limit on echoes
// refuses, leaves the earlier request remembered, as rule 12 says: the
// probe refused is not the one that request asked for.
func TestLinkHintWhoseProbeTheEchoLimitRefusesKeepsTheRememberedRequest(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	withLock(l, func() {
		l.hintPending = true
		l.probeAllowed = time.Time{}
		l.echoCredit = false
		l.echoes = l.maxSkip
	})
	out, err := l.ReceiveHint(n.now)
	if err != nil {
		t.Fatal(err)
	}
	withLock(l, func() {
		if len(out.Send) != 0 || l.probing {
			t.Fatalf("the hint's probe started with %d frames to send, probing %v, past the limit on echoes", len(out.Send), l.probing)
		}
		if !l.hintPending {
			t.Fatal("the hint whose probe the limit on echoes refused forgot the request remembered before it")
		}
	})
	const sentence = "A hint that arrives once both limits allow, while an earlier request is remembered, and whose probe the limit on echoes refuses, leaves the earlier request remembered: the probe refused is not the one that request asked for."
	if !strings.Contains(foldDocument(t, "../SPEC.md"), sentence) {
		t.Errorf("SPEC.md does not say: %s", sentence)
	}
}

// A hint that arrives while the limit on probes holds the probe back is
// remembered: the probe starts when the limit ends, with no further hint.
func TestLinkHintInsideTheProbeLimitStartsItsProbeWhenTheLimitEnds(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	out, err := l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.run(4 * linkResend)
	limit := l.Status().ProbeAfter
	if l.Status().Probing || !limit.After(n.now) {
		t.Fatalf("after a probe that passed: %s, limit ends %v from now", statusString(l.Status()), limit.Sub(n.now))
	}
	if !l.Wake().IsZero() {
		t.Fatalf("a settled Link asks to be woken %v from now", l.Wake().Sub(n.now))
	}

	out = n.hint(n.a)
	if len(out.Send) != 0 || l.Status().Probing {
		t.Fatalf("hint inside the limit: %d frames, probing=%v", len(out.Send), l.Status().Probing)
	}
	if wake := l.Wake(); !wake.Equal(limit) {
		t.Fatalf("after the hint the Link asks to be woken %v from now, want the end of the limit, %v from now", wake.Sub(n.now), limit.Sub(n.now))
	}
	echoes := 0
	n.sent = func(f *simFrame) {
		if f.from == n.a && f.kind == pathRecord {
			echoes++
		}
	}
	n.run(limit.Sub(n.now) - time.Nanosecond)
	if echoes != 0 || l.Status().Probing {
		t.Fatal("the probe started before the limit ended")
	}
	// The probe starts at the limit, and the peer answers it at once.
	n.run(time.Nanosecond)
	if echoes != 1 || !l.Status().ProbeAfter.Equal(limit.Add(linkTimeout)) {
		t.Fatalf("at the end of the limit the Link sent %d echoes, want the one of the remembered hint's probe", echoes)
	}
	n.run(linkResend)
	if s := l.Status(); s.Probing || s.Seeking || echoes != 1 {
		t.Fatalf("after the remembered hint's probe: %s, %d echoes", statusString(s), echoes)
	}
	n.requireSettled("after the remembered hint's probe")
}

// A Tick that finds the deadline of a confirmation more than a rekey
// timeout overdue allows one further resend interval, because frames may be
// waiting to be passed in. It does so once for that deadline: a second
// long pause ends the confirmation.
func TestLinkOverdueDeadlineIsExtendedOnce(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	l := n.b.l
	if s := l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	deadline := linkStart.Add(linkTimeout / 2)

	n.now = deadline.Add(linkTimeout + linkResend)
	n.tick(n.b)
	if s := l.Status(); !s.Up || !s.Confirming || n.b.count(LinkDown) != 0 {
		t.Fatalf("first Tick after a long pause: %s, events %v; want the confirmation still running", statusString(s), n.b.events)
	}
	if wake := l.Wake(); wake.After(n.now.Add(linkResend)) {
		t.Fatalf("the extended deadline is %v away, want one resend interval", wake.Sub(n.now))
	}

	n.now = n.now.Add(linkTimeout + 2*linkResend)
	n.tick(n.b)
	if s := l.Status(); s.Up || s.Confirming || n.b.count(LinkDown) != 1 {
		t.Fatalf("Tick after a second long pause: %s, events %v; want the channel given up", statusString(s), n.b.events)
	}
}

// The further resend interval is for a deadline found more than one rekey
// timeout in the past. One found exactly a rekey timeout in the past gets
// none and the confirmation fails at that Tick; one nanosecond more and it
// is extended.
func TestLinkDeadlineExactlyARekeyTimeoutOverdueIsNotExtended(t *testing.T) {
	for name, c := range map[string]struct {
		late     time.Duration
		extended bool
	}{
		"exactly a rekey timeout":            {linkTimeout, false},
		"a rekey timeout and one nanosecond": {linkTimeout + time.Nanosecond, true},
	} {
		t.Run(name, func(t *testing.T) {
			n := newLinkSim(t)
			n.b.canInitiate = false
			held := n.capture()
			n.start()
			n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
			n.arrive(take(t, held, "answer", answerFrom(n.b)))
			n.arrive(take(t, held, "echo", recordFrom(n.a)))
			if s := n.b.l.Status(); !s.Up || !s.Confirming {
				t.Fatalf("responder after the echo: %s", statusString(s))
			}
			n.now = linkStart.Add(linkTimeout/2 + c.late)
			n.tick(n.b)
			if s := n.b.l.Status(); s.Confirming != c.extended || s.Up != c.extended || n.b.count(LinkDown) == 1 == c.extended {
				t.Fatalf("a Tick %v after the deadline of the confirmation: %s, events %v", c.late, statusString(s), n.b.events)
			}
		})
	}
}

// The confirmation step doubles with each channel given up on a failed
// confirmation, and only time brings it back: it is halved once for every
// eight rekey timeouts since the channel given up before, down to one
// resend interval. How long the channel was held does not matter, and a
// confirmation that succeeds leaves the step as it is.
func TestLinkConfirmationStepIsHalvedByTimeAlone(t *testing.T) {
	const raised = 8 * linkResend
	const eight = 8 * linkTimeout
	for name, tc := range map[string]struct {
		since    time.Duration // since the channel given up before
		wantStep time.Duration // after the failure
		wantWait time.Duration // lowest delay before the next request
	}{
		"a little under eight timeouts": {eight - time.Nanosecond, 2 * raised, raised},
		"eight timeouts":                {eight, raised, raised / 2},
		"sixteen timeouts":              {2 * eight, raised / 2, raised / 4},
		"a day":                         {24 * time.Hour, 2 * linkResend, linkResend},
	} {
		t.Run(name, func(t *testing.T) {
			n := upLinkSim(t)
			initiator, responder := n.a, n.b
			if !initiator.l.Status().Initiator {
				initiator, responder = n.b, n.a
			}
			l := initiator.l
			before := n.now
			var kept time.Duration
			withLock(l, func() {
				l.confStep = raised
				l.lastGivenUp = before
				// A confirmation that succeeds does not bring the step back.
				l.confirmedNow()
				kept = l.confStep
			})
			if kept != raised {
				t.Fatalf("confirmation step %v after a confirmation that succeeded, want %v", kept, raised)
			}
			n.now = before.Add(tc.since)
			// The responder says it has given the channel up.
			wire, err := responder.l.current.drv.sealInner(driverAbandoned, nil)
			if err != nil {
				t.Fatal(err)
			}
			out := n.receiveOn(initiator, frameFor(responder.l.current.tag, wire))
			if !slices.Contains(out.Events, LinkDown) || l.Status().Up || !l.Status().Seeking {
				t.Fatalf("abandoned record: events %v, status %s", out.Events, statusString(l.Status()))
			}
			if l.confStep != tc.wantStep {
				t.Fatalf("confirmation step %v after the failure, want %v", l.confStep, tc.wantStep)
			}
			if wait := l.Wake().Sub(n.now); wait < tc.wantWait || wait > tc.wantWait+tc.wantWait/2 {
				t.Fatalf("the next request is due %v after the failure, want %v to %v", wait, tc.wantWait, tc.wantWait+tc.wantWait/2)
			}
		})
	}
}
