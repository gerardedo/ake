// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file each hold one particular that SPEC.md sections 11
// to 13 state about a rule: what counts as equal, from when an interval is
// counted, which refusal a call returns, what is reported.

// A confirmation equals the one a responder is committed to only when the
// epoch, the attempt number and the tag are all the same (section 11,
// "Accepting a confirmation", rule 1): that one draws the stored reply
// again. A value with the committed epoch and attempt number and another
// tag is not that confirmation. It can never apply, by rule 2, and is
// refused with ErrRekeyConfirmation, and the commitment stands.
func TestRekeyConfirmationWithTheCommittedNumbersAndAnotherTagIsRefused(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	confirmation := stageRekeyPair(t, a, b, freshA, freshB)
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatalf("the committed confirmation again: %v", err)
	}
	for _, place := range []int{0, len(confirmation.Tag) / 2, len(confirmation.Tag) - 1} {
		other := confirmation
		other.Tag[place] ^= 1
		if other.Epoch != confirmation.Epoch || other.Attempt != confirmation.Attempt {
			t.Fatal("the altered value has other numbers")
		}
		if got, err := b.AcceptRekeyConfirmation(other); !errors.Is(err, ErrRekeyConfirmation) || got != (RekeyConfirmation{}) {
			t.Fatalf("a confirmation with the committed epoch and attempt and byte %d of the tag altered: %v, want ErrRekeyConfirmation and no reply", place, err)
		}
		again, err := b.AcceptRekeyConfirmation(confirmation)
		if err != nil || again != reply {
			t.Fatalf("the committed confirmation after the altered one: %v; the reply is the stored one: %v", err, again == reply)
		}
	}
	// The commitment stands: the pair completes the transition.
	activateRekeyPair(t, a, b)
}

// What a Driver sends again every resend interval it sends when the timers
// run one interval or more after it was last sent, once however late they
// run, and the next interval is counted from those timers (SPEC.md section
// 12). Timers that run a nanosecond short of the interval send nothing.
func TestDriverResendIntervalIsCountedFromTheLastTransmissionAndJudgedByTheTimers(t *testing.T) {
	a, _ := testDrivers(t)
	freshA, freshB := testSessions(t)
	freshB.Zero()
	start := driverEpochStart
	out, err := a.StartRekey(start, freshA)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := one(t, "the confirmation", out)
	for _, c := range []struct {
		at   time.Duration
		sent int
		why  string
	}{
		{testResend - time.Nanosecond, 0, "a nanosecond short of one interval after the start"},
		{testResend, 1, "exactly one interval after the start"},
		{2*testResend - time.Nanosecond, 0, "a nanosecond short of one interval after the first retransmission"},
		{2*testResend + testResend/2, 1, "one and a half intervals after the first retransmission: once"},
		{3 * testResend, 0, "half an interval after the timers that sent it late"},
		{3*testResend + testResend/2 - time.Nanosecond, 0, "a nanosecond short of one interval after the timers that sent it late"},
		{3*testResend + testResend/2, 1, "exactly one interval after the timers that sent it late"},
		{7 * testResend, 1, "three and a half intervals after the last one: once, not once for each interval missed"},
		{7 * testResend, 0, "at the same moment again"},
	} {
		out, err := a.Tick(start.Add(c.at))
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Send) != c.sent {
			t.Fatalf("timers run %v after the rekey started, %s: %d frames sent, want %d", c.at, c.why, len(out.Send), c.sent)
		}
		if c.sent == 1 && !bytes.Equal(out.Send[0], confirmation) {
			t.Fatalf("timers run %v after the rekey started sent another frame than the confirmation", c.at)
		}
		if c.sent == 1 && !a.Wake().Equal(start.Add(c.at+testResend)) {
			t.Fatalf("after timers run %v after the rekey started sent the confirmation, the Driver is next due %v after the start; one interval after those timers is %v", c.at, a.Wake().Sub(start), c.at+testResend)
		}
	}
}

// particularPair returns two Links between two parties, each ticked once,
// for a test that passes every frame by hand.
func particularPair(t *testing.T) (alice, bob *linkParty, la, lb *Link) {
	t.Helper()
	alice, bob = newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	link := func(local, peer *linkParty) *Link {
		opts := linkTestOptions(local, peer)
		opts.Rand = newStreamReader("particular " + local.name)
		l, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Zero)
		if out, err := l.Tick(linkStart); err != nil || !out.NeedHandshake {
			t.Fatalf("the first Tick of %s: asks for a handshake: %v, %v", local.name, out.NeedHandshake, err)
		}
		return l
	}
	return alice, bob, link(alice, bob), link(bob, alice)
}

// A Link keeps the bytes the application gave it for the handshake path
// when an attempt started and hands those same bytes back, at the start
// and every resend interval, counted from the timers that last sent them,
// until the answer opens, and never after (SPEC.md section 13, rule 3). It
// does not ask the application for the handshake again while the attempt
// lasts.
func TestLinkRetransmitsTheHandshakeBytesItWasGivenUntilTheAnswerOpens(t *testing.T) {
	alice, bob, la, lb := particularPair(t)
	session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, la.optDigest)
	given := []byte("whatever the application sends for this handshake")
	passed := append([]byte(nil), given...)
	out, err := la.StartChannel(linkStart, session, passed)
	if err != nil {
		t.Fatal(err)
	}
	// The application's slice is its own again after the call.
	clear(passed)
	if len(out.SendHandshake) != 1 || !bytes.Equal(out.SendHandshake[0], given) {
		t.Fatalf("StartChannel has %d handshakes sent, want the bytes it was given", len(out.SendHandshake))
	}
	at := func(d time.Duration) time.Time { return linkStart.Add(d) }
	for _, c := range []struct {
		at   time.Duration
		sent int
	}{
		{linkResend - time.Nanosecond, 0},
		{linkResend, 1},
		{2*linkResend + linkResend/2, 1},
		{3 * linkResend, 0},
		{3*linkResend + linkResend/2, 1},
	} {
		out, err := la.Tick(at(c.at))
		if err != nil {
			t.Fatal(err)
		}
		if len(out.SendHandshake) != c.sent || out.NeedHandshake {
			t.Fatalf("timers run %v after the attempt started: %d handshakes sent, want %d; asks for a handshake: %v", c.at, len(out.SendHandshake), c.sent, out.NeedHandshake)
		}
		if c.sent == 1 && !bytes.Equal(out.SendHandshake[0], given) {
			t.Fatalf("timers run %v after the attempt started sent %q, not the bytes the attempt was started with", c.at, out.SendHandshake[0])
		}
	}
	// The answer opens: no retransmission from then on.
	now := at(4 * linkResend)
	if _, err := lb.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
		t.Fatal(err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	answered, consumed, err := lb.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
	if err != nil || !consumed || len(answered.Send) != 1 {
		t.Fatalf("the responder's answer: %d frames, %v", len(answered.Send), err)
	}
	if out, err := la.Receive(now, answered.Send[0]); err != nil || out.Dropped != nil || !la.Status().Answered {
		t.Fatalf("the answer at the initiator: dropped %v, %v", out.Dropped, err)
	}
	for d := 5 * linkResend; d < linkTimeout; d += linkResend {
		out, err := la.Tick(at(d))
		if err != nil {
			t.Fatal(err)
		}
		if len(out.SendHandshake) != 0 {
			t.Fatalf("timers run %v after the attempt started, with its answer open, sent the handshake again", d)
		}
	}
}

// A start is refused for one of three reasons, each with an error of its
// own that matches ErrLinkState and neither of the other two, decided in
// this order: an attempt is pending, the endpoint does not seek, and it
// seeks with no request standing before the time of the next one (SPEC.md
// section 13, rule 3). Each refusal leaves the Session with the caller.
func TestLinkStartIsRefusedForOneOfThreeReasonsEachWithItsOwnError(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	start := func() error {
		t.Helper()
		session, _ := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
		_, err := a.l.StartChannel(n.now, session, []byte("handshake"))
		if _, live := session.Export("still-live"); (live == nil) != (err != nil) {
			t.Fatalf("StartChannel returned %v, and the Session is still the caller's: %v", err, live == nil)
		}
		session.Zero()
		return err
	}
	refusals := []error{ErrAttemptPending, ErrNotSeeking, ErrStartEarly}
	require := func(what string, got, want error) {
		t.Helper()
		if !errors.Is(got, want) || !errors.Is(got, ErrLinkState) {
			t.Fatalf("%s: %v, want %v, which matches ErrLinkState", what, got, want)
		}
		for _, other := range refusals {
			if other != want && errors.Is(got, other) {
				t.Fatalf("%s: %v also matches %v", what, got, other)
			}
		}
	}
	// It does not seek.
	require("a start at an endpoint that holds a channel and does not seek", start(), ErrNotSeeking)

	// It seeks and holds an attempt: that decides, whatever the time.
	n.fate = loseEverything
	n.rebuild(a)
	n.tick(a)
	if s := a.l.Status(); !s.Attempt || !s.Seeking {
		t.Fatalf("after the rebuild: %s", statusString(s))
	}
	require("a start while an attempt is pending", start(), ErrAttemptPending)
	n.now = n.now.Add(linkTimeout - time.Nanosecond)
	require("a start a nanosecond before the attempt's deadline", start(), ErrAttemptPending)

	// The attempt is gone at its deadline, no request stands, and the next
	// one is the delay last drawn away.
	n.now = n.now.Add(time.Nanosecond)
	require("a start at the deadline of the attempt, before the time of the next request", start(), ErrStartEarly)
	next := a.nextRequest()
	if !next.After(n.now) {
		t.Fatalf("the next request is due %v from the attempt's deadline", next.Sub(n.now))
	}
	n.now = next.Add(-time.Nanosecond)
	require("a start a nanosecond before the time of the next request", start(), ErrStartEarly)
	n.now = next
	if err := start(); err != nil {
		t.Fatalf("a start at the time of the next request: %v", err)
	}
	require("a start right after the one that was accepted", start(), ErrAttemptPending)
}

// The delay that a channel given up puts on the next request is set as the
// seek begins that giving it up begins, and holds through that seek: a hint
// at once does not bring the request to before its end, and a start before
// its end is refused (SPEC.md section 13, rules 9 and 13). The endpoint
// asks when the delay has passed.
func TestLinkDelayOfAChannelGivenUpHoldsThroughTheSeekThatBeginsWithIt(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	n.arrive(take(t, held, "answer", answerFrom(a)))
	n.arrive(take(t, held, "echo", recordFrom(b)))
	if s := a.l.Status(); !s.Up || !s.Confirming || s.Seeking || s.Attempt {
		t.Fatalf("after the echo on its candidate: %s", statusString(s))
	}
	l := a.l
	// A confirmation step long enough to tell its delay from the first
	// delays of the request step.
	const step = 8 * linkResend
	l.mu.Lock()
	l.confStep = step
	l.mu.Unlock()
	n.now = n.now.Add(linkTimeout / 2)
	started := a.handshakes
	n.tick(a)
	l.mu.Lock()
	began, floor := l.seekSince, l.heldUntil
	l.mu.Unlock()
	next := a.nextRequest()
	if a.count(LinkDown) != 1 || !l.Status().Seeking || !began.Equal(n.now) {
		t.Fatalf("after the confirmation's deadline: events %v, %s, and the seek began %v ago", a.events, statusString(l.Status()), n.now.Sub(began))
	}
	if !within(next.Sub(n.now), step) || !floor.Equal(next) {
		t.Fatalf("the next request is due in %v and the delay of the channel given up ends in %v; both are one delay of the confirmation step of %v from now", next.Sub(n.now), floor.Sub(n.now), step)
	}
	// A hint at once, and one a resend interval later: the request stays.
	for range 2 {
		n.arrive(&simFrame{at: n.now, from: b, to: a, kind: pathHint})
		if got := a.nextRequest(); !got.Equal(next) {
			t.Fatalf("a hint %v after the channel was given up moved the next request from %v away to %v away", n.now.Sub(began), next.Sub(n.now), got.Sub(n.now))
		}
		n.now = n.now.Add(linkResend)
	}
	session, _ := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, l.optDigest)
	if _, err := l.StartChannel(n.now, session, nil); !errors.Is(err, ErrStartEarly) {
		t.Fatalf("a start before the end of the delay of the channel given up: %v, want ErrStartEarly", err)
	}
	session.Zero()
	if a.handshakes != started {
		t.Fatalf("%d handshakes started before the end of the delay", a.handshakes-started)
	}
	n.now = next
	n.tick(a)
	if a.handshakes != started+1 {
		t.Fatalf("at the end of the delay: %d handshakes started, want one", a.handshakes-started)
	}
}

// An endpoint reports every adoption when it adopts, before the channel is
// confirmed: LinkUp where it had no channel and LinkReplaced where the
// channel took the place of another. It reports LinkDown when it destroys
// its channel and adopts none. An attempt or a candidate that is destroyed
// is not reported (SPEC.md section 13, rule 9).
func TestLinkReportsAdoptionsAndTheLossOfItsChannelAndNoAttemptOrCandidate(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	if len(a.events) != 0 || a.l.Status().Candidates != 1 {
		t.Fatalf("a handshake that made a candidate: events %v, %s", a.events, statusString(a.l.Status()))
	}
	n.arrive(take(t, held, "answer", answerFrom(a)))
	n.arrive(take(t, held, "echo", recordFrom(b)))
	// The adoption is reported at once, while the confirmation runs.
	if !slices.Equal(a.events, []LinkEvent{LinkUp}) || !a.l.Status().Confirming {
		t.Fatalf("after the echo on its candidate: events %v, %s; want the adoption reported while the confirmation runs", a.events, statusString(a.l.Status()))
	}
	if len(b.events) != 0 {
		t.Fatalf("the initiator, whose attempt nothing has adopted: events %v", b.events)
	}
	// The confirmation fails: the channel is destroyed and none adopted.
	n.now = n.now.Add(linkTimeout / 2)
	n.tick(a)
	if !slices.Equal(a.events, []LinkEvent{LinkUp, LinkDown}) || a.l.Status().Up {
		t.Fatalf("after the confirmation's deadline: events %v, %s", a.events, statusString(a.l.Status()))
	}
	// The abandoned record reaches the initiator's attempt, which is
	// destroyed unadopted: nothing is reported for it.
	var abandoned *simFrame
	for _, f := range *held {
		if recordFrom(a)(f) {
			abandoned = f
		}
	}
	if abandoned == nil {
		t.Fatal("no abandoned record was sent")
	}
	if !b.l.Status().Attempt {
		t.Fatalf("the initiator before the abandoned record: %s", statusString(b.l.Status()))
	}
	n.arrive(abandoned)
	if len(b.events) != 0 || b.l.Status().Attempt {
		t.Fatalf("after the abandoned record on its attempt: events %v, %s; an attempt destroyed is not reported", b.events, statusString(b.l.Status()))
	}

	// A pair on a channel, one end of which is asked for another: each end
	// reports the replacement, once, and no loss of a channel.
	up := upLinkSim(t)
	up.run(linkTimeout)
	for _, e := range []*simEnd{up.a, up.b} {
		if !slices.Equal(e.events, []LinkEvent{LinkUp}) {
			t.Fatalf("%s after the pair settled from a start: events %v, want one adoption where there was no channel", e.name, e.events)
		}
	}
	up.rebuild(up.a)
	up.run(linkTimeout)
	for _, e := range []*simEnd{up.a, up.b} {
		if !slices.Equal(e.events, []LinkEvent{LinkUp, LinkReplaced}) {
			t.Fatalf("%s after the channel was replaced: events %v, want one adoption in place of another channel", e.name, e.events)
		}
	}
	up.requireSettled("after the replacement")
}

// rekeyBesideAnAttempt returns a settled pair, every frame of which is held
// from now on, in which the end that started the channel has started a
// rekey and then, asked for another channel, a channel attempt beside it.
func rekeyBesideAnAttempt(t *testing.T) (n *linkSim, held *[]*simFrame, initiator, responder *simEnd) {
	t.Helper()
	n = upLinkSim(t)
	n.run(linkTimeout)
	initiator, responder = n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	held = n.capture()
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.rebuild(initiator)
	n.tick(initiator)
	if s := initiator.l.Status(); !s.Rekeying || !s.Attempt || !s.Up {
		t.Fatalf("a channel attempt started while a rekey is in flight: %s, rekeying %v", statusString(s), s.Rekeying)
	}
	return n, held, initiator, responder
}

// A rekey in flight does not hold up a channel attempt, and goes on beside
// it: its handshake is retransmitted with the attempt's, and it completes
// while the attempt is pending (SPEC.md section 13, rule 14).
func TestLinkRekeyInFlightGoesOnBesideAChannelAttempt(t *testing.T) {
	n, held, initiator, responder := rekeyBesideAnAttempt(t)
	// The first handshake held is the rekey's and the second the attempt's.
	rekeyHandshake := take(t, held, "the rekey's handshake", handshakeFrom(initiator))
	attemptHandshake := take(t, held, "the attempt's handshake", handshakeFrom(initiator))
	n.now = n.now.Add(linkResend)
	n.tick(initiator)
	again := 0
	for _, f := range *held {
		if handshakeFrom(initiator)(f) && (bytes.Equal(f.data, rekeyHandshake.data) || bytes.Equal(f.data, attemptHandshake.data)) {
			again++
		}
	}
	if again != 2 {
		t.Fatalf("one resend interval on, %d of the two handshakes were retransmitted", again)
	}
	// The rekey's frames arrive one by one, and nothing of the attempt.
	n.arrive(rekeyHandshake)
	n.arrive(take(t, held, "the confirmation", recordFrom(initiator)))
	n.arrive(take(t, held, "the reply", recordFrom(responder)))
	var first *simFrame
	for _, f := range *held {
		if _, _, _, _, record := recordHeader(f.data); record && f.from == initiator {
			first = f
		}
	}
	if first == nil {
		t.Fatal("the initiator sealed no record of the new epoch")
	}
	n.arrive(first)
	var follow *simFrame
	for _, f := range *held {
		if _, _, _, _, record := recordHeader(f.data); record && f.from == responder {
			follow = f
		}
	}
	if follow == nil {
		t.Fatal("the responder sealed no record of the new epoch")
	}
	n.arrive(follow)
	for _, e := range []*simEnd{initiator, responder} {
		if s := e.l.Status(); e.count(LinkRekeyCompleted) != 1 || s.Rekeying || s.Epoch != 1 || s.ReceiveEpoch != 1 {
			t.Fatalf("%s after the rekey's frames: events %v, epochs %d and %d, rekeying %v", e.name, e.events, s.Epoch, s.ReceiveEpoch, s.Rekeying)
		}
	}
	if s := initiator.l.Status(); !s.Attempt || !s.Seeking {
		t.Fatalf("the initiator after its rekey completed: %s; want its attempt still pending", statusString(s))
	}
}

// A rekey in flight ends, unreported, with its channel when the attempt
// started beside it is adopted first: the adoption is the one event, the
// Link reports no rekey after it and retransmits the rekey's handshake no
// more (SPEC.md section 13, rules 9 and 14).
func TestLinkRekeyInFlightEndsUnreportedWhenAnotherChannelIsAdopted(t *testing.T) {
	n, held, initiator, responder := rekeyBesideAnAttempt(t)
	rekeyHandshake := take(t, held, "the rekey's handshake", handshakeFrom(initiator))
	events := len(initiator.events)
	n.arrive(take(t, held, "the attempt's handshake", handshakeFrom(initiator)))
	n.arrive(take(t, held, "the answer", answerFrom(responder)))
	var echo *simFrame
	for _, f := range *held {
		if _, _, _, _, record := recordHeader(f.data); record && f.from == initiator {
			echo = f
		}
	}
	if echo == nil {
		t.Fatal("the initiator sealed no echo on its attempt")
	}
	n.arrive(echo)
	var ready *simFrame
	for _, f := range *held {
		if _, _, _, _, record := recordHeader(f.data); record && f.from == responder && ready == nil {
			ready = f
		}
	}
	if ready == nil {
		t.Fatal("the responder sealed no ready")
	}
	n.arrive(ready)
	if got := initiator.events[events:]; !slices.Equal(got, []LinkEvent{LinkReplaced}) {
		t.Fatalf("the initiator's events since its attempt started: %v, want the adoption and nothing of the rekey", got)
	}
	if s := initiator.l.Status(); s.Rekeying || s.Attempt || s.Epoch != 0 {
		t.Fatalf("the initiator after the adoption: %s, rekeying %v, epoch %d", statusString(s), s.Rekeying, s.Epoch)
	}
	*held = nil
	for range 3 {
		n.now = n.now.Add(linkResend)
		n.tick(initiator)
	}
	for _, f := range *held {
		if handshakeFrom(initiator)(f) && bytes.Equal(f.data, rekeyHandshake.data) {
			t.Fatal("the rekey's handshake was retransmitted after the channel it was for was replaced")
		}
	}
	if initiator.count(LinkRekeyAborted) != 0 || initiator.count(LinkRekeyCompleted) != 0 {
		t.Fatalf("the initiator's events: %v", initiator.events)
	}
}

// NewLink refuses a resend interval that is not greater than zero, as
// "Options" in SPEC.md section 13 requires, whatever the rekey timeout is.
func TestNewLinkRefusesAResendIntervalThatIsNotPositive(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	for _, r := range []time.Duration{0, -time.Nanosecond, -linkResend} {
		for _, timeout := range []time.Duration{linkTimeout, 16 * r, 0, -linkTimeout} {
			opts := linkTestOptions(alice, bob)
			opts.Driver.ResendInterval, opts.Driver.RekeyTimeout = r, timeout
			l, err := NewLink(opts)
			if !errors.Is(err, ake.ErrUsage) || l != nil {
				t.Errorf("a resend interval of %v with a rekey timeout of %v: %v, want an error matching ake.ErrUsage", r, timeout, err)
				l.Zero()
			}
		}
	}
}

// An echo or a ready whose payload is not exactly sixteen bytes opens and is
// neither (SPEC.md section 13, "Frames"). On the current channel it draws
// no ready and passes no probe, and is a record of the peer's that opened
// there. On an attempt and on a candidate it is dropped and adopts nothing.
func TestLinkEchoOrReadyOfAnotherLengthIsNeitherAnEchoNorAReady(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	// sealed returns a frame that from seals on the channel c of its Link.
	sealed := func(from *simEnd, c *linkChannel, kind byte, payload []byte) []byte {
		t.Helper()
		from.l.mu.Lock()
		defer from.l.mu.Unlock()
		wire, err := c.drv.sealInner(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		return frameFor(c.tag, wire)
	}
	lengths := []int{0, 1, linkNonceSize - 1, linkNonceSize + 1, 2 * linkNonceSize}
	nonce := bytes.Repeat([]byte{0x5a}, 2*linkNonceSize)

	// On the current channel: no ready for an echo of another length, and
	// one for an echo of sixteen bytes.
	for _, size := range lengths {
		out := n.receiveOn(a, sealed(b, b.l.current, driverEcho, nonce[:size]))
		if !out.Opened || len(out.Send) != 0 || out.Delivered {
			t.Fatalf("an echo of %d bytes on the current channel: opened %v, %d frames sent, dropped %v; want it opened and no ready", size, out.Opened, len(out.Send), out.Dropped)
		}
	}
	if out := n.receiveOn(a, sealed(b, b.l.current, driverEcho, nonce[:linkNonceSize])); !out.Opened || len(out.Send) != 1 {
		t.Fatalf("an echo of sixteen bytes on the current channel: opened %v, %d frames sent, want its ready", out.Opened, len(out.Send))
	}
	// A ready of another length that begins with, or is the beginning of,
	// the nonce of the running probe does not pass it.
	n.fate = loseEverything
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	a.l.mu.Lock()
	probe := append([]byte(nil), a.l.probeNonce[:]...)
	a.l.mu.Unlock()
	for _, payload := range [][]byte{nil, probe[:linkNonceSize-1], append(append([]byte(nil), probe...), 0)} {
		out := n.receiveOn(a, sealed(b, b.l.current, driverReady, payload))
		if !out.Opened || !a.l.Status().Probing {
			t.Fatalf("a ready of %d bytes: opened %v, the probe still runs: %v; want it opened and the probe not passed", len(payload), out.Opened, a.l.Status().Probing)
		}
	}
	if out := n.receiveOn(a, sealed(b, b.l.current, driverReady, probe)); !out.Opened || a.l.Status().Probing {
		t.Fatalf("the ready of sixteen bytes that carries the probe's nonce: opened %v, the probe still runs: %v", out.Opened, a.l.Status().Probing)
	}

	// On a candidate and on an attempt. b starts an attempt, a answers it,
	// and the answer opens at b; the echo b then seals is held.
	held := n.capture()
	n.rebuild(b)
	n.tick(b)
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	n.arrive(take(t, held, "answer", answerFrom(a)))
	if sa, sb := a.l.Status(), b.l.Status(); sa.Candidates != 1 || !sb.Answered {
		t.Fatalf("before the echoes: %s; %s", statusString(sa), statusString(sb))
	}
	current := a.l.Status().Tag
	for _, size := range lengths {
		out := n.receiveOn(a, sealed(b, b.l.attempt.ch, driverEcho, nonce[:size]))
		if s := a.l.Status(); !errors.Is(out.Dropped, ErrDriverRecord) || out.Opened || len(out.Send) != 0 || len(out.Events) != 0 || s.Tag != current || s.Candidates != 1 {
			t.Fatalf("an echo of %d bytes on a candidate: dropped %v, opened %v, %d frames, events %v; %s; want it dropped and nothing adopted", size, out.Dropped, out.Opened, len(out.Send), out.Events, statusString(s))
		}
	}
	attempt := b.l.Status().Tag
	for _, kind := range []byte{driverEcho, driverReady} {
		for _, size := range lengths {
			out := n.receiveOn(b, sealed(a, a.l.candidates[0], kind, nonce[:size]))
			if s := b.l.Status(); !errors.Is(out.Dropped, ErrDriverRecord) || len(out.Events) != 0 || s.Tag != attempt || !s.Attempt {
				t.Fatalf("a record of type %#x and %d bytes on an attempt: dropped %v, events %v; %s; want it dropped and nothing adopted", kind, size, out.Dropped, out.Events, statusString(s))
			}
		}
	}
	// The echo of sixteen bytes that b sealed adopts the candidate.
	n.arrive(take(t, held, "the attempt's echo", func(f *simFrame) bool {
		_, tag, _, _, record := recordHeader(f.data)
		return record && f.from == b && tag != current
	}))
	if s := a.l.Status(); s.Tag == current || a.count(LinkReplaced) != 1 {
		t.Fatalf("after the echo of sixteen bytes on the candidate: %s, events %v", statusString(s), a.events)
	}
}
