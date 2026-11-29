// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
)

// startLink is a Link of the first party of a simulation toward the second,
// with no peer: every handshake it starts is lost. Its jitter draws nothing,
// so each delay is the step it is drawn from.
type startLink struct {
	t   *testing.T
	n   *linkSim
	l   *Link
	now time.Time
}

func newStartLink(t *testing.T) *startLink {
	t.Helper()
	n := newLinkSim(t)
	opts := linkTestOptions(n.a.party, n.b.party)
	opts.Rand = fixedDraw(0)
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	return &startLink{t: t, n: n, l: l, now: linkStart}
}

// start has the application start a handshake and returns what StartChannel
// said. A Session the Link refused is checked to be usable still.
func (s *startLink) start() error {
	s.t.Helper()
	session, _ := newLinkHandshake(s.t, s.n.a.party, s.n.b.party, PurposeNewChannel, ChannelTag{}, s.l.optDigest)
	_, err := s.l.StartChannel(s.now, session, []byte("handshake"))
	if err != nil {
		if _, live := session.Export("still-live"); live != nil {
			s.t.Fatalf("a refused StartChannel (%v) consumed the Session: %v", err, live)
		}
		session.Zero()
	}
	return err
}

// tick runs the timers and reports whether the Link asked for a handshake.
func (s *startLink) tick() bool {
	s.t.Helper()
	out, err := s.l.Tick(s.now)
	if err != nil {
		s.t.Fatal(err)
	}
	return out.NeedHandshake
}

// step reads the request step.
func (s *startLink) step() time.Duration {
	s.l.mu.Lock()
	defer s.l.mu.Unlock()
	return s.l.step
}

// An application that starts a handshake whenever the status says the Link
// seeks and holds no attempt, without waiting to be asked, gets exactly the
// attempts the Link asks for: every start before the time of the next
// request is refused with ErrStartEarly, the Session is left usable, and
// LinkStatus.StartAfter says beforehand which starts are accepted. Every
// handshake is lost, for ten rekey timeouts.
func TestLinkRefusesAStartBeforeTheTimeOfItsNextRequest(t *testing.T) {
	s := newStartLink(t)
	// A request at the start, and one after each attempt has run its rekey
	// timeout and the delay drawn at its request, which doubles from the
	// first step: with a first step of two resend intervals, at 0, 32, 66,
	// 104, 150 and 212 seconds.
	want := 0
	for at, delay := time.Duration(0), s.step(); at < 10*linkTimeout; at, delay = at+linkTimeout+delay, 2*delay {
		want++
	}
	asked, started, early := 0, 0, 0
	for ; s.now.Before(linkStart.Add(10 * linkTimeout)); s.now = s.now.Add(linkResend) {
		if s.tick() {
			asked++
		}
		status := s.l.Status()
		if !status.Seeking || status.Attempt {
			continue
		}
		accepted := !s.now.Before(status.StartAfter)
		switch err := s.start(); {
		case err == nil && accepted:
			started++
		case errors.Is(err, ErrStartEarly) && errors.Is(err, ErrLinkState) && !accepted:
			early++
		default:
			t.Fatalf("%v after the start: StartChannel returned %v, and the status said a start is accepted from %v on", s.now.Sub(linkStart), err, status.StartAfter.Sub(linkStart))
		}
	}
	if asked != want || started != asked || early == 0 || want < 6 || want > 7 {
		t.Fatalf("in %v the Link asked %d times, accepted %d attempts and refused %d as early; want %d requests and as many attempts", 10*linkTimeout, asked, started, early, want)
	}
}

// A request that is answered at once, with a handshake nobody answers, is
// followed by the next one thirteen rekey timeouts later at most: the
// attempt lasts one rekey timeout, and the delay that request drew, up to
// one and a half times the ceiling of the request step, counts from the
// attempt's end. With the step at its ceiling and the longest draw the next
// request comes at exactly that time, and the status says so beforehand.
func TestLinkRequestAfterALostHandshakeComesThirteenRekeyTimeoutsAfterItAtMost(t *testing.T) {
	const ceiling = linkBackoffCap * linkTimeout
	n := newLinkSim(t)
	opts := linkTestOptions(n.a.party, n.b.party)
	opts.Rand = fixedDraw(uint64(ceiling / 2))
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	s := &startLink{t: t, n: n, l: l, now: linkStart}
	// Every handshake is lost, and each request is answered at once, until
	// one is made with the step at its ceiling.
	var asked time.Time
	for calls := 0; asked.IsZero(); calls++ {
		if calls == 10_000 {
			t.Fatalf("the request step is %v after %v of lost handshakes, and never reached %v", s.step(), s.now.Sub(linkStart), ceiling)
		}
		if s.tick() {
			if s.step() == ceiling {
				asked = s.now
			}
			if err := s.start(); err != nil {
				t.Fatalf("a start in answer to a request: %v", err)
			}
		}
		if asked.IsZero() {
			s.now = s.l.Wake()
		}
	}
	// The attempt ends one rekey timeout after it started, with nothing
	// asked, and the next request is thirteen rekey timeouts after the one
	// that started it.
	want := asked.Add(13 * linkTimeout)
	s.now = asked.Add(linkTimeout)
	if s.tick() {
		t.Fatal("the Tick that ended the attempt asked for a handshake")
	}
	if status := s.l.Status(); status.Attempt || !status.StartAfter.Equal(want) {
		t.Fatalf("after the attempt ended: attempt %v, and a start is accepted %v after the request that started it; want no attempt and %v", status.Attempt, status.StartAfter.Sub(asked), want.Sub(asked))
	}
	s.now = want.Add(-time.Nanosecond)
	if s.tick() {
		t.Fatalf("the Link asked again %v after the request, a nanosecond early", s.now.Sub(asked))
	}
	s.now = want
	if !s.tick() {
		t.Fatalf("the Link did not ask again %v after the request", want.Sub(asked))
	}
}

// ResetBackoff is the application's own spending, and the Link does not
// limit it. An application that starts the request step over whenever its
// Link seeks and holds no attempt, and then starts a handshake, has every
// one of those starts accepted: with every handshake lost, one attempt per
// rekey timeout, ten in ten, where the delays alone admit six or seven.
func TestLinkResetBackoffBeforeEachStartAdmitsOneAttemptPerRekeyTimeout(t *testing.T) {
	s := newStartLink(t)
	started := 0
	for ; s.now.Before(linkStart.Add(10 * linkTimeout)); s.now = s.now.Add(linkResend) {
		s.tick()
		if status := s.l.Status(); !status.Seeking || status.Attempt {
			continue
		}
		if _, err := s.l.ResetBackoff(s.now); err != nil {
			t.Fatal(err)
		}
		if err := s.start(); err != nil {
			t.Fatalf("%v after the start: a start right after ResetBackoff was refused: %v", s.now.Sub(linkStart), err)
		}
		started++
	}
	if started != 10 {
		t.Fatalf("in %v the Link accepted %d attempts, want one per rekey timeout", 10*linkTimeout, started)
	}
}

// A request that the application has neither answered with a handshake nor
// said it cannot answer is repeated at the interval it drew, and a repeat
// doubles nothing: after two rekey timeouts of repeats the request step is
// where the request found it, the one start that answers doubles it once,
// and the request after the attempt is drawn from that step, as it is for
// an application that answered at once. The repeats admit one attempt
// between them.
func TestLinkRepeatsAnUnansweredRequestWithoutDoublingTheStep(t *testing.T) {
	s := newStartLink(t)
	if !s.tick() {
		t.Fatal("no request at the first Tick")
	}
	base := s.step()
	repeats, last := 0, s.now
	for end := s.now.Add(2 * linkTimeout); s.now.Before(end); s.now = s.now.Add(linkResend / 4) {
		if s.now.Equal(linkStart) || !s.tick() {
			continue
		}
		if got := s.now.Sub(last); got != base {
			t.Fatalf("the request was repeated %v after it was last made, want the delay of %v it drew", got, base)
		}
		repeats, last = repeats+1, s.now
		if got := s.step(); got != base {
			t.Fatalf("after %d repeats of a request nobody answered the request step is %v, want %v as the request found it", repeats, got, base)
		}
	}
	if want := int(2 * linkTimeout / base); repeats < want-1 {
		t.Fatalf("in %v the request was repeated %d times, want one every %v", 2*linkTimeout, repeats, base)
	}
	if err := s.start(); err != nil {
		t.Fatalf("a start in answer to a request that was repeated %d times: %v", repeats, err)
	}
	if got := s.step(); got != 2*base {
		t.Fatalf("the request step after the start that answered is %v, want %v doubled once", got, base)
	}
	// The attempt runs its rekey timeout and ends unadopted; the next request
	// waits the delay the answered request drew, is another request, and
	// admits the second attempt. Before it, a second start on the repeats is
	// refused.
	died := s.now.Add(linkTimeout)
	for s.now = died; ; s.now = s.now.Add(linkResend / 4) {
		if s.now.After(died.Add(linkTimeout)) {
			t.Fatal("no request within a rekey timeout of the end of the attempt")
		}
		if s.tick() {
			break
		}
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("%v after the attempt ended, a second start on one request: %v", s.now.Sub(died), err)
		}
	}
	if got := s.now.Sub(died); got != base {
		t.Fatalf("the request after the attempt came %v after its end, want the delay of %v", got, base)
	}
	if got := s.step(); got != 2*base {
		t.Fatalf("the request step at the second request is %v, want %v until it is answered", got, 2*base)
	}
	// The application says it cannot: that doubles the step for this
	// request, once, and the request it leaves standing is followed by
	// another when its delay has passed.
	for range 2 {
		if _, err := s.l.CannotInitiate(s.now); err != nil {
			t.Fatal(err)
		}
	}
	if got := s.step(); got != 4*base {
		t.Fatalf("the request step after the application said twice that it cannot answer one request is %v, want %v", got, 4*base)
	}
	asked := s.now
	for s.now = s.now.Add(linkResend / 4); !s.tick(); s.now = s.now.Add(linkResend / 4) {
		if s.now.After(asked.Add(linkTimeout)) {
			t.Fatal("no request within a rekey timeout of the one the application could not answer")
		}
	}
	if got := s.now.Sub(asked); got != 2*base {
		t.Fatalf("the request after one the application could not answer came after %v, want the delay of %v", got, 2*base)
	}
	// It is a request of its own, drawn from the doubled step: it is not
	// repeated before that delay.
	next := s.now
	for s.now = s.now.Add(linkResend / 4); !s.tick(); s.now = s.now.Add(linkResend / 4) {
	}
	if got := s.now.Sub(next); got != 4*base {
		t.Fatalf("the request that followed was repeated after %v, want the delay of %v it drew", got, 4*base)
	}
}

// The starts that the rules allow are accepted, asked for or not: the first
// of a Link that was not ticked, one that answers a request however late,
// and one at the time of the next request, which is then that request and
// is charged like one. Starts after ResetBackoff, after Rebuild on a Link
// that did not seek, and after a hint that brings the request forward are
// accepted at once.
func TestLinkAcceptsEveryStartTheRulesAllow(t *testing.T) {
	t.Run("the first attempt of a Link that was not ticked", func(t *testing.T) {
		s := newStartLink(t)
		base := s.step()
		if after := s.l.Status().StartAfter; !after.IsZero() {
			t.Fatalf("a new Link accepts a start from %v on", after)
		}
		if err := s.start(); err != nil {
			t.Fatal(err)
		}
		// It was the first request: the step doubled, and the next request
		// waits the delay drawn, counted from the end of the attempt.
		if got := s.step(); got != 2*base {
			t.Fatalf("the request step after a start nobody asked for is %v, want %v", got, 2*base)
		}
		s.now = s.now.Add(linkTimeout)
		if s.tick() {
			t.Fatal("the Link asked at the end of the attempt, before the delay drawn at its start")
		}
		if after := s.l.Status().StartAfter; !after.Equal(s.now.Add(base)) {
			t.Fatalf("after the attempt a start is accepted in %v, want the delay of %v", after.Sub(s.now), base)
		}
	})
	t.Run("a request is answered however late, once, and doubles the step when it is answered", func(t *testing.T) {
		s := newStartLink(t)
		if !s.tick() {
			t.Fatal("no request at the first Tick")
		}
		step := s.step()
		// The application answers long after.
		s.now = s.now.Add(20 * linkResend)
		if after := s.l.Status().StartAfter; !after.IsZero() {
			t.Fatalf("a request stands, and the status accepts a start only from %v on", after)
		}
		if err := s.start(); err != nil {
			t.Fatalf("a start in answer to a request made %v before: %v", 20*linkResend, err)
		}
		if got := s.step(); got != 2*step {
			t.Fatalf("the request step after a start that answered a request is %v, want %v doubled", got, step)
		}
		// That request is used up: the attempt ends, and the next start waits
		// for the time of the next request.
		s.now = s.now.Add(linkTimeout)
		if s.tick() {
			t.Fatal("the Link asked at the end of the attempt")
		}
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a second start on one request: %v", err)
		}
	})
	t.Run("a start at the time of the next request is that request", func(t *testing.T) {
		s := newStartLink(t)
		if !s.tick() || s.start() != nil {
			t.Fatal("no attempt at the start")
		}
		s.now = s.now.Add(linkTimeout)
		s.tick()
		after := s.l.Status().StartAfter
		step := s.step()
		s.now = after.Add(-time.Nanosecond)
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a start one nanosecond before the time of the next request: %v", err)
		}
		s.now = after
		if err := s.start(); err != nil {
			t.Fatalf("a start at the time of the next request: %v", err)
		}
		if got := s.step(); got != 2*step {
			t.Fatalf("the request step after it is %v, want %v doubled", got, step)
		}
		// The Tick at the same moment has nothing left to ask for.
		if s.tick() {
			t.Fatal("the Link asked again beside the attempt that was its request")
		}
	})
	t.Run("after ResetBackoff", func(t *testing.T) {
		s := newStartLink(t)
		if !s.tick() || s.start() != nil {
			t.Fatal("no attempt at the start")
		}
		s.now = s.now.Add(linkTimeout)
		s.tick()
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a start right after the attempt ended: %v", err)
		}
		if _, err := s.l.ResetBackoff(s.now); err != nil {
			t.Fatal(err)
		}
		if err := s.start(); err != nil {
			t.Fatalf("a start after ResetBackoff: %v", err)
		}
	})
	t.Run("after a hint that brings the request forward", func(t *testing.T) {
		s := newStartLink(t)
		if !s.tick() || s.start() != nil {
			t.Fatal("no attempt at the start")
		}
		s.now = s.now.Add(linkTimeout)
		s.tick()
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a start right after the attempt ended: %v", err)
		}
		if _, err := s.l.ReceiveHint(s.now); err != nil {
			t.Fatal(err)
		}
		if err := s.start(); err != nil {
			t.Fatalf("a start after a hint: %v", err)
		}
		// The hint brought one request forward. A second one within eight
		// rekey timeouts brings none.
		s.now = s.now.Add(linkTimeout)
		s.tick()
		if _, err := s.l.ReceiveHint(s.now); err != nil {
			t.Fatal(err)
		}
		if err := s.start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a start after a second hint: %v", err)
		}
	})
	t.Run("after Rebuild", func(t *testing.T) {
		n := upLinkSim(t)
		n.fate = loseEverything
		e := n.a
		start := func() error {
			session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			_, err := e.l.StartChannel(n.now, session, nil)
			if err != nil {
				session.Zero()
			}
			return err
		}
		if _, err := e.l.Rebuild(n.now); err != nil {
			t.Fatal(err)
		}
		if err := start(); err != nil {
			t.Fatalf("a start right after Rebuild on a Link that did not seek: %v", err)
		}
		// Rebuild on a Link that seeks leaves the time of its next request
		// where it was, and a start waits for it.
		n.now = n.now.Add(linkTimeout)
		if _, err := e.l.Tick(n.now); err != nil {
			t.Fatal(err)
		}
		if _, err := e.l.Rebuild(n.now); err != nil {
			t.Fatal(err)
		}
		if err := start(); !errors.Is(err, ErrStartEarly) {
			t.Fatalf("a start after Rebuild on a Link that seeks and waits: %v", err)
		}
		n.now = e.l.Status().StartAfter
		if err := start(); err != nil {
			t.Fatalf("a start at the time the status gave: %v", err)
		}
	})
}

// A request that stood unanswered is over when the seek it belonged to ends.
// The peer's channel is adopted while the application still prepares its
// handshake; the channel is then given up, and the start that comes before
// the delay of that has passed is refused: the old request does not admit
// it.
func TestLinkRequestOfASeekThatEndedAdmitsNoStart(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	// The responder asked for a handshake at its first Tick and could not
	// start one. It adopts the initiator's channel.
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	if s := n.b.l.Status(); !s.Up || !s.Confirming || s.Seeking {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	// Nothing confirms the channel: it is given up.
	n.run(linkTimeout/2 + linkResend/2)
	s := n.b.l.Status()
	if s.Up || !s.Seeking || s.Attempt || !s.StartAfter.After(n.now) {
		t.Fatalf("responder after the failed confirmation: %s, a start is accepted in %v", statusString(s), s.StartAfter.Sub(n.now))
	}
	session, _ := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, n.b.l.optDigest)
	defer session.Zero()
	if _, err := n.b.l.StartChannel(n.now, session, nil); !errors.Is(err, ErrStartEarly) || errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a start before the delay of the channel given up has passed: %v", err)
	}
}

// A request that stands unanswered when a channel is adopted is over with
// the seek. The responder asks for a handshake at its first Tick, its
// application answers nothing, and it adopts the initiator's channel. When
// its application then asks for another channel, the seek that begins has no
// request standing: the status shows the time from which a start is
// accepted, and the start that comes then is the first request of that
// seek, which draws a delay and doubles the request step from its
// beginning.
func TestLinkAdoptionEndsTheRequestThatStood(t *testing.T) {
	n := newLinkSim(t)
	n.answers = func(e *simEnd) bool { return e == n.a }
	held := n.capture()
	n.start()
	if len(n.b.asked) != 1 {
		t.Fatalf("the responder asked for a handshake %d times at its first Tick, want once", len(n.b.asked))
	}
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	b := n.b.l
	if s := b.Status(); !s.Up || s.Seeking {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	if _, err := b.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	if s := b.Status(); !s.Seeking || !s.StartAfter.Equal(n.now) {
		t.Fatalf("after Rebuild on the adopted channel: %s, and the status shows a start accepted from %v (the zero time: a request stands); want from this moment, with no request standing", statusString(s), s.StartAfter)
	}
	session, _ := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, b.optDigest)
	if _, err := b.StartChannel(n.now, session, nil); err != nil {
		session.Zero()
		t.Fatalf("a start at the time of the first request of the seek: %v", err)
	}
	b.mu.Lock()
	delay, step := b.curDelay, b.step
	b.mu.Unlock()
	if base := n.b.baseStep(); !within(delay, base) || step != 2*base {
		t.Fatalf("the start drew a delay of %v and left the request step at %v; want a delay of 1 to 1.5 times %v and a step of %v", delay, step, base, 2*base)
	}
}

// A request that stands unanswered when a channel is given up is over as
// well, although the seek goes on. The application asks for another channel
// while the responder confirms the one it adopted, the Link asks for a
// handshake, and the application is slow to prepare it. The confirmation
// fails meanwhile. The delay of the channel given up holds for the start
// that comes then, and the Link asks again when that delay has ended.
func TestLinkChannelGivenUpEndsTheRequestThatStood(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	b := n.b.l
	if s := b.Status(); !s.Up || !s.Confirming || s.Seeking {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	if _, err := b.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	out, err := b.Tick(n.now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the Tick after Rebuild: %+v, %v", out, err)
	}
	if s := b.Status(); !s.Seeking || !s.StartAfter.IsZero() {
		t.Fatalf("with the request standing: %s, a start is accepted in %v", statusString(s), s.StartAfter.Sub(n.now))
	}
	// Nothing confirms the channel: it is given up within the same seek.
	n.now = n.now.Add(linkTimeout / 2)
	out, err = b.Tick(n.now)
	if err != nil || len(out.Events) != 1 || out.Events[0] != LinkDown || out.NeedHandshake {
		t.Fatalf("the Tick that ends the confirmation: %+v, %v", out, err)
	}
	s := b.Status()
	if s.Up || !s.Seeking || !s.StartAfter.After(n.now) {
		t.Fatalf("after the failed confirmation: %s, a start is accepted in %v; want the delay of the channel given up", statusString(s), s.StartAfter.Sub(n.now))
	}
	session, _ := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, b.optDigest)
	defer session.Zero()
	if _, err := b.StartChannel(n.now, session, nil); !errors.Is(err, ErrStartEarly) {
		t.Fatalf("a start in answer to the request that stood, %v before the delay of the channel given up ends: %v, want ErrStartEarly", s.StartAfter.Sub(n.now), err)
	}
	// The request is not lost: the Link makes it again when the delay ends.
	if wake := b.Wake(); !wake.Equal(s.StartAfter) {
		t.Fatalf("the Link is next due in %v, and the delay ends in %v", wake.Sub(n.now), s.StartAfter.Sub(n.now))
	}
	n.now = s.StartAfter
	out, err = b.Tick(n.now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the Tick at the end of the delay: %+v, %v", out, err)
	}
	if _, err := b.StartChannel(n.now, session, nil); err != nil {
		t.Fatalf("a start in answer to the request made at the end of the delay: %v", err)
	}
}
