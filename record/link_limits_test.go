// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// A Link is not made with limits no Channel can have: such a Link would take
// handshakes, spend their one-time prekeys and fail to build a channel every
// time. The bound on the two durations is checked without multiplying them.
func TestNewLinkRefusesLimitsNoChannelCanHave(t *testing.T) {
	n := newLinkSim(t)
	base := linkTestOptions(n.a.party, n.b.party)
	for name, change := range map[string]func(*LinkOptions){
		"replay window above the maximum": func(o *LinkOptions) { o.Channel.ReplayWindow = MaxReplayWindow + 1 },
		"skip above the replay window":    func(o *LinkOptions) { o.Channel.MaxSkip = DefaultReplayWindow + 36 },
		"rekey grace above the maximum":   func(o *LinkOptions) { o.Channel.RekeyGrace = MaxReplayWindow + 1 },
		"durations whose product overflows": func(o *LinkOptions) {
			o.Driver.ResendInterval = 1<<59 + 1<<57
			o.Driver.RekeyTimeout = 1 << 62
		},
		// One resend interval is no rekey timeout: the two must differ by
		// the factor every other bound is stated in.
		"timeout equal to the resend interval": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = o.Driver.ResendInterval
		},
		"timeout a nanosecond under sixteen resend intervals": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 16*linkResend - time.Nanosecond
		},
		"timeout a fraction above the bound": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = maxLinkTimeoutRatio*linkResend + linkResend/2
		},
		// With skips to spare, so that only the bound on the two durations
		// refuses it.
		"timeout a fraction above the bound, whatever the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 32*linkResend + time.Nanosecond
			o.Channel.ReplayWindow, o.Channel.MaxSkip = MaxReplayWindow, 128
		},
		// A whole resend interval above the bound, likewise with skips to
		// spare: half of thirty-three is seventeen resends, within a
		// quarter of 128.
		"timeout a resend interval above the bound, whatever the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = (maxLinkTimeoutRatio + 1) * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = MaxReplayWindow, 128
		},
		// Half of sixteen and a half resend intervals is eight and a part of
		// one: nine resends, one more than a quarter of 32. The seventeen of
		// the whole are one more than its half as well, which follows from
		// the quarter and is not checked apart.
		"half the timeout a part of a resend interval beyond a quarter of a skip limit of 32": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 16*linkResend + linkResend/2
			o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 32
		},
		// Half of seventeen resend intervals is eight and a part of one:
		// nine resends, one more than a quarter of 34, while the seventeen
		// of the whole are within its half.
		"half the timeout a part of a resend interval beyond a quarter of the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 17 * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 34
		},
		"half the timeout a resend interval beyond a quarter of the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 18 * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 35
		},
	} {
		opts := base
		change(&opts)
		if l, err := NewLink(opts); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s: %v, want ErrUsage", name, err)
			if l != nil {
				l.Zero()
			}
		}
	}
	// What a Channel accepts, a Link accepts, when the durations allow it.
	wide := base
	wide.Channel.ReplayWindow, wide.Channel.MaxSkip, wide.Channel.RekeyGrace = MaxReplayWindow, 128, MaxReplayWindow
	l, err := NewLink(wide)
	if err != nil {
		t.Fatalf("limits a Channel can have: %v", err)
	}
	l.Zero()
	// The same durations are accepted where the refusals above end: at the
	// bound exactly, with exactly half of the skip limit in the resends of a
	// whole timeout and a quarter in those of half of it, and with a part of
	// a resend interval that still fits.
	for name, change := range map[string]func(*LinkOptions){
		"timeout at the bound, with skips to spare": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 32 * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = MaxReplayWindow, 128
		},
		"resends that are half and a quarter of the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 16 * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 32
		},
		"a part of a resend interval within a quarter of the skip limit": func(o *LinkOptions) {
			o.Driver.RekeyTimeout = 17 * linkResend
			o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 36
		},
	} {
		opts := base
		change(&opts)
		l, err := NewLink(opts)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		l.Zero()
	}
}

// A Link takes at most eight of the peer's handshakes within a quarter of a
// rekey timeout, whatever they are for. Rekey handshakes and handshakes
// whose options differ make no candidate, so the candidate table alone does
// not bound them; the limit does, before ake.Accept spends a one-time
// prekey.
func TestLinkAdmitsHandshakesAtABoundedRateWhateverTheirPurpose(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / linkEvictDivisor)
	e := n.b
	burst := func() (spent int) {
		for i := range 200 {
			purpose, tag, options := PurposeRekey, ChannelTag{byte(i), 1}, e.l.optDigest
			if i%2 == 1 {
				purpose, tag, options = PurposeNewChannel, ChannelTag{}, LinkOptionsDigest{byte(i)}
			}
			session, h := newLinkHandshake(t, n.a.party, e.party, purpose, tag, options)
			session.Zero()
			_, offerErr, _ := offer(t, n, e, h)
			switch {
			case offerErr == nil && h.spent:
				spent++
			case !errors.Is(offerErr, ErrNotAdmitted) || h.spent:
				t.Fatalf("handshake %d: %v, spent=%v", i, offerErr, h.spent)
			}
		}
		return spent
	}
	if spent := burst(); spent != maxLinkAdmissions {
		t.Fatalf("%d one-time prekeys spent at one instant, want %d", spent, maxLinkAdmissions)
	}
	if s := e.l.Status(); s.Candidates != 0 || !s.Up {
		t.Fatalf("status after the burst: %+v", s)
	}
	// A quarter of a rekey timeout later the same number is taken again.
	n.now = n.now.Add(linkTimeout / linkEvictDivisor)
	if spent := burst(); spent != maxLinkAdmissions {
		t.Fatalf("%d one-time prekeys spent a quarter timeout later, want %d", spent, maxLinkAdmissions)
	}
	// A caller that accepts without asking first is held to the same limit:
	// the prekey is spent by then, and no more state is made.
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext); !consumed || !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("AcceptHandshake past the limit: consumed=%v, %v", consumed, err)
	}
	// The Link took the pending session and destroyed it, and it knows the
	// handshake from then on: its one-time prekey is spent.
	if session, _, err := pending.Open(h.nonce, h.ciphertext, []byte(linkPurposeLabel)); !errors.Is(err, ake.ErrSessionClosed) {
		if session != nil {
			session.Zero()
		}
		t.Fatalf("the pending session of a handshake refused past the limit opening its record: %v, want it closed", err)
	}
	if out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext); err != nil || !out.Known || len(out.Send) != 0 {
		t.Fatalf("the handshake refused past the limit, offered again: known=%v, %d frames, %v", out.Known, len(out.Send), err)
	}
	if s := e.l.Status(); s.Candidates != 0 {
		t.Fatalf("%d candidates past the limit", s.Candidates)
	}
	n.exchange("after the bursts")
}

// A full table gives up its oldest candidate only for a handshake that
// becomes one. A handshake that is refused after the table was looked at
// costs the table nothing.
func TestLinkKeepsItsOldestCandidateWhenTheNewcomerIsRefused(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / linkEvictDivisor)
	e := n.a
	var shakes []*linkHandshake
	for range maxLinkCandidates {
		session, h := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		if _, offerErr, acceptErr := offer(t, n, e, h); offerErr != nil || acceptErr != nil {
			t.Fatalf("filling the table: %v, %v", offerErr, acceptErr)
		}
		shakes = append(shakes, h)
	}
	n.now = n.now.Add(linkTimeout / linkEvictDivisor)
	// The last handshake again, as after a rolled-back prekey store, under a
	// digest the Link has not seen: its channel tag is the one the candidate
	// made from it holds, so it is refused once the tag is derived.
	last := shakes[len(shakes)-1]
	last.restore()
	pending, err := last.accept()
	if err != nil {
		t.Fatal(err)
	}
	other := last.digest
	other[0] ^= 1
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, other, last.nonce, last.ciphertext); !consumed || !errors.Is(err, ErrTagInUse) {
		t.Fatalf("a handshake whose tag is in use: consumed=%v, %v", consumed, err)
	}
	if s := e.l.Status(); s.Candidates != maxLinkCandidates {
		t.Fatalf("%d candidates after a refused handshake, want %d", s.Candidates, maxLinkCandidates)
	}
	// The oldest candidate is still held: its answer is retransmitted.
	out, err := e.l.OfferHandshake(n.now, shakes[0].digest, shakes[0].nonce, shakes[0].ciphertext)
	if err != nil || !out.Known || len(out.Send) != 1 {
		t.Fatalf("the oldest candidate's handshake: %d frames, %v", len(out.Send), err)
	}
}

// tagOf returns the channel tag a Link derives from a handshake's Session.
func tagOf(t *testing.T, session *ake.Session) ChannelTag {
	t.Helper()
	key, _, err := linkseam.Tag(session)
	if err != nil {
		t.Fatal(err)
	}
	var tag ChannelTag
	copy(tag[:], key[:])
	clear(key[:])
	return tag
}

// StartChannel refuses a Session whose channel tag names something the Link
// holds, with ErrTagInUse, which matches ErrLinkState and none of the other
// refusals, and leaves the Session with the caller.
//
// A tag is eight bytes of a handshake's own key material, so no path a test
// can take makes two handshakes share one. The test gives what the Link
// holds the tag of the Session it is about to pass, and puts the tag back.
func TestLinkStartChannelRefusesATagItHolds(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / linkEvictDivisor)
	a, b := n.a, n.b
	other, h := newLinkHandshake(t, b.party, a.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
	other.Zero()
	if _, offerErr, acceptErr := offer(t, n, a, h); offerErr != nil || acceptErr != nil {
		t.Fatalf("the peer's handshake: %v, %v", offerErr, acceptErr)
	}
	if _, err := a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	if s := a.l.Status(); !s.Up || s.Candidates != 1 || !s.Seeking || s.Attempt {
		t.Fatalf("before the attempt: %s", statusString(s))
	}
	session, _ := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
	defer session.Zero()
	tag := tagOf(t, session)
	for name, holder := range map[string]*linkChannel{
		"the channel in use": a.l.current,
		"a candidate":        a.l.candidates[0],
	} {
		var own ChannelTag
		withLock(a.l, func() { own, holder.tag = holder.tag, tag })
		out, err := a.l.StartChannel(n.now, session, []byte("handshake bytes"))
		withLock(a.l, func() { holder.tag = own })
		if !errors.Is(err, ErrTagInUse) || !errors.Is(err, ErrLinkState) || errors.Is(err, ErrAttemptPending) || errors.Is(err, ErrNotSeeking) {
			t.Fatalf("a Session whose tag is that of %s: %v, want ErrTagInUse", name, err)
		}
		if len(out.SendHandshake) != 0 || len(out.Send) != 0 || a.l.Status().Attempt {
			t.Fatalf("a Session whose tag is that of %s: %d handshakes to send, %s", name, len(out.SendHandshake), statusString(a.l.Status()))
		}
		if _, err := session.Export("still-live"); err != nil {
			t.Fatalf("a Session whose tag is that of %s was consumed: %v", name, err)
		}
	}
	// With the tags as they were the same Session starts the attempt, and
	// only then is it the Link's.
	out, err := a.l.StartChannel(n.now, session, []byte("handshake bytes"))
	if err != nil || len(out.SendHandshake) != 1 || !a.l.Status().Attempt {
		t.Fatalf("the same Session once no tag stands in the way: %d handshakes to send, %v", len(out.SendHandshake), err)
	}
	if _, err := session.Export("still-live"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the Session after a successful StartChannel: %v", err)
	}
	if got := a.l.Status().Tag; got == tag || a.l.attempt.tag != tag {
		t.Fatalf("the attempt has the tag %s, the Session's is %s", a.l.attempt.tag, tag)
	}
}

// The tag of this endpoint's own attempt is held like that of a channel or a
// candidate: a handshake of the peer's whose channel would have the same
// tag is refused with ErrTagInUse and makes no candidate. A frame carries
// one tag, and two channels under one tag could not be told apart.
//
// As above, the test gives the attempt the tag the peer's handshake will
// have, since no two handshakes share one otherwise.
func TestLinkRefusesAHandshakeWhoseTagIsItsAttempts(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / linkEvictDivisor)
	a, b := n.a, n.b
	a.canInitiate = true
	n.fate = loseEverything
	n.rebuild(a)
	n.tick(a)
	if s := a.l.Status(); !s.Attempt || s.Candidates != 0 {
		t.Fatalf("before the peer's handshake: %s", statusString(s))
	}
	// The tag the peer's handshake gives its channel at this end, read from
	// a first acceptance that the Link does not see.
	other, h := newLinkHandshake(t, b.party, a.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
	other.Zero()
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

	h.restore()
	var own ChannelTag
	withLock(a.l, func() { own, a.l.attempt.tag = a.l.attempt.tag, tag })
	sent, offerErr, acceptErr := offer(t, n, a, h)
	withLock(a.l, func() { a.l.attempt.tag = own })
	if offerErr != nil || !errors.Is(acceptErr, ErrTagInUse) || len(sent) != 0 {
		t.Fatalf("a handshake whose tag is the attempt's: %d frames, %v, %v", len(sent), offerErr, acceptErr)
	}
	if s := a.l.Status(); s.Candidates != 0 || !s.Attempt {
		t.Fatalf("after the refusal: %s", statusString(s))
	}
	// The same handshake, as after a rolled-back prekey store and under a
	// digest the Link has not seen, makes a candidate once the attempt has
	// its own tag again: the tag is what refused it.
	h.restore()
	pending, err = h.accept()
	if err != nil {
		t.Fatal(err)
	}
	unseen := h.digest
	unseen[0] ^= 1
	out, consumed, err := a.l.AcceptHandshake(n.now, pending, unseen, h.nonce, h.ciphertext)
	if !consumed || err != nil || len(out.Send) != 1 || a.l.Status().Candidates != 1 {
		t.Fatalf("the same handshake beside an attempt with another tag: consumed=%v, %d frames, %d candidates, %v", consumed, len(out.Send), a.l.Status().Candidates, err)
	}
}

// An attempt holds what its channel is derived from, and the key that
// authenticates a refusal, only while it waits for the answer. Both are
// erased when the answer has opened, when the attempt ends without one, and
// when the Link is zeroed.
func TestLinkAttemptErasesItsKeysWhenTheyAreNotNeeded(t *testing.T) {
	var zero [32]byte
	waiting := func(t *testing.T, n *linkSim) *linkAttempt {
		t.Helper()
		attempt := n.a.l.attempt
		if attempt == nil || attempt.gotAnswer || attempt.base.key == zero || *attempt.refusalKey == zero {
			t.Fatalf("an attempt that waits for its answer holds no keys: %s", statusString(n.a.l.Status()))
		}
		return attempt
	}
	erased := func(t *testing.T, what string, attempt *linkAttempt) {
		t.Helper()
		if attempt.base.key != zero {
			t.Fatalf("%s: the attempt still holds what its channel is derived from", what)
		}
		if *attempt.refusalKey != zero {
			t.Fatalf("%s: the attempt still holds its refusal key", what)
		}
	}
	t.Run("the answer opened", func(t *testing.T) {
		n := newLinkSim(t)
		n.b.canInitiate = false
		held := n.capture()
		n.start()
		attempt := waiting(t, n)
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
		n.arrive(take(t, held, "answer", answerFrom(n.b)))
		if s := n.a.l.Status(); !s.Attempt || !s.Answered || n.a.l.attempt != attempt {
			t.Fatalf("after the answer: %s", statusString(s))
		}
		erased(t, "after the answer opened", attempt)
	})
	t.Run("the attempt ended unanswered", func(t *testing.T) {
		n := newLinkSim(t)
		n.b.canInitiate = false
		n.fate = loseEverything
		n.start()
		attempt := waiting(t, n)
		n.now = n.now.Add(linkTimeout)
		n.tick(n.a)
		if n.a.l.Status().Attempt {
			t.Fatal("the attempt did not end")
		}
		erased(t, "after the attempt ended", attempt)
	})
	t.Run("the Link was zeroed", func(t *testing.T) {
		n := newLinkSim(t)
		n.b.canInitiate = false
		n.fate = loseEverything
		n.start()
		attempt := waiting(t, n)
		n.a.l.Zero()
		erased(t, "after Zero", attempt)
	})
}

// The digests of handshakes taken and no longer held are bounded in number.
// The oldest are forgotten first; a forgotten one is offered to ake.Accept
// again, which refuses its spent one-time prekey.
func TestLinkForgetsTheOldestDigestsBeyondItsBound(t *testing.T) {
	n := newLinkSim(t)
	l, err := NewLink(linkTestOptions(n.a.party, n.b.party))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Zero()
	digest := func(i int) (d ake.InitialMessageDigest) {
		d[0], d[1] = byte(i), byte(i>>8)
		return d
	}
	var held int
	withLock(l, func() {
		for i := range maxLinkDigests + 3 {
			l.remember(digest(i), linkStart)
		}
		held = len(l.dead)
	})
	if held != maxLinkDigests {
		t.Fatalf("%d digests remembered, want %d", held, maxLinkDigests)
	}
	for i := range maxLinkDigests + 3 {
		out, err := l.OfferHandshake(linkStart, digest(i), nil, nil)
		if forgotten := i < 3; err != nil || forgotten == out.Known {
			t.Fatalf("digest %d: known=%v, %v", i, out.Known, err)
		}
	}
	// Each is kept for one rekey timeout.
	if out, err := l.OfferHandshake(linkStart.Add(linkTimeout), digest(maxLinkDigests), nil, nil); err != nil || out.Known {
		t.Fatalf("a digest one rekey timeout old: %v", err)
	}
}

// An attempt that is destroyed unadopted is followed by its wait, also when
// a confirmation succeeded while it was pending: the application asked for a
// rebuild during the confirmation, the Link started an attempt, the
// confirmation then succeeded, and the attempt found no peer.
func TestLinkKeepsAnAttemptsWaitWhenAConfirmationSucceedsBesideIt(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	low, high := n.lower()
	n.arrive(take(t, held, "the lower end's handshake", handshakeFrom(low)))
	n.arrive(take(t, held, "its answer", answerFrom(high)))
	n.arrive(take(t, held, "the echo", recordFrom(low)))
	if s := high.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("the responder after the echo: %s", statusString(s))
	}
	// The application's request for a rebuild starts the request step over,
	// also while the adoption is unconfirmed; the request that follows is
	// charged to it.
	if high.l.step == high.l.baseStep() {
		t.Fatalf("the request step is at its start before the rebuild: %v", high.l.step)
	}
	out, err := high.l.Rebuild(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(high, out)
	if high.l.step != high.l.baseStep() {
		t.Fatalf("request step %v after Rebuild, want %v", high.l.step, high.l.baseStep())
	}
	n.tick(high)
	if !high.l.Status().Attempt || high.l.step != 2*high.l.baseStep() {
		t.Fatalf("after the request: %s, step %v", statusString(high.l.Status()), high.l.step)
	}
	wait := high.l.curDelay
	// The ready reaches the lower end, which adopts and seals data; the data
	// confirms the responder.
	for _, f := range *held {
		if f.from == high && f.kind == pathRecord && !f.isAnswer() {
			n.arrive(f)
		}
	}
	frame, err := low.l.Seal([]byte("confirms"))
	if err != nil {
		t.Fatal(err)
	}
	out, err = high.l.Receive(n.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(high, out)
	if high.l.Status().Confirming {
		t.Fatal("the responder is still confirming")
	}
	before := high.handshakes
	n.run(linkTimeout + wait - time.Millisecond)
	if high.handshakes != before {
		t.Fatalf("a request came %v after the attempt started; its wait was %v", n.now.Sub(linkStart), wait)
	}
	n.run(linkResend)
	if high.handshakes != before+1 {
		t.Fatalf("%d requests after the wait, want one", high.handshakes-before)
	}
}

// A hint to an end that holds no channel brings one request forward, at most
// once per eight rekey timeouts. That request is charged like any other: it
// doubles the request step, and no hint brings the step back.
func TestLinkHintsRequestIsChargedLikeAnyOther(t *testing.T) {
	n := newLinkSim(t)
	n.a.canInitiate, n.b.canInitiate = false, false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	n.start()
	l := n.a.l
	hint := func() {
		t.Helper()
		n.hint(n.a)
	}
	n.run(linkResend / 4)
	step, asked := l.step, n.a.hints
	hint()
	n.tick(n.a)
	if n.a.hints != asked+1 || l.step != 2*step {
		t.Fatalf("the hint's request: %d requests, step %v after %v", n.a.hints-asked, l.step, step)
	}
	// More hints inside eight rekey timeouts bring nothing forward.
	step, asked = l.step, n.a.hints
	for range 20 {
		hint()
	}
	n.tick(n.a)
	if n.a.hints != asked || l.step != step {
		t.Fatalf("hints inside the limit: %d requests, step %v after %v", n.a.hints-asked, l.step, step)
	}
	// With the step at its ceiling, a hint's request leaves it there.
	n.run(time.Hour)
	if l.step != l.ceiling() {
		t.Fatalf("step %v after an hour, want the ceiling %v", l.step, l.ceiling())
	}
	asked = n.a.hints
	hint()
	n.tick(n.a)
	if n.a.hints != asked+1 || l.step != l.ceiling() {
		t.Fatalf("a hint at the ceiling: %d requests, step %v", n.a.hints-asked, l.step)
	}
}

// The probe step, which a failed probe doubles, comes down with time only. A
// probe that passes takes nothing off it, and neither does a hint, soon
// after the hint before it or eight rekey timeouts after. The next probe to
// fail finds it halved once for every eight rekey timeouts since the probe
// that failed before, whatever passed and arrived in between.
func TestLinkProbeStepComesDownWithTimeOnly(t *testing.T) {
	const eight = linkBackoffCap * linkTimeout
	n := upLinkSim(t)
	l := n.a.l
	base := l.probeStep
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := l.Receive(n.now, make([]byte, 30))
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	if !l.Status().Probing {
		t.Fatal("a frame with an unknown tag started no probe")
	}
	n.run(linkTimeout)
	raised := l.probeStep
	if raised != 2*base {
		t.Fatalf("probe step %v after one failed probe, want %v", raised, 2*base)
	}
	failed := l.probeFailed
	n.fate = nil
	n.settleWithin("after the failed probe", 20*linkTimeout)
	// The step as an outage leaves it: long enough that the delay it puts on
	// the next probe is the step and not the limit of one probe per rekey
	// timeout.
	const left = 4 * linkTimeout
	l.mu.Lock()
	l.probeStep = left
	l.mu.Unlock()
	// hint passes a hint in, whose probe passes, and requires the step to be
	// what it was.
	hint := func(what string) {
		t.Helper()
		passed := n.a.opened
		n.hint(n.a)
		if !l.Status().Probing {
			t.Fatalf("%s started no probe: %s", what, statusString(l.Status()))
		}
		n.run(linkTimeout)
		if s := l.Status(); s.Probing || s.Seeking || n.a.opened == passed || n.a.count(LinkStalled) != 1 {
			t.Fatalf("the probe of %s did not pass: %s; events %v", what, statusString(s), n.a.events)
		}
		if l.probeStep != left {
			t.Fatalf("probe step %v after %s and the probe it started, which passed; want %v still", l.probeStep, what, left)
		}
	}
	hint("the first hint")
	hint("a hint soon after the one before it")
	if since := n.now.Sub(failed); since >= eight || l.probeStepAt(n.now) != left {
		t.Fatalf("%v after the probe failed, a probe that failed now would find the step at %v, want %v", since, l.probeStepAt(n.now), left)
	}
	n.run(eight)
	hint("a hint eight rekey timeouts after the one before it")
	n.requireSettled("after the hints")
	// The probe that fails next does so between eight and sixteen rekey
	// timeouts after the one that failed before it: it finds half the step,
	// holds the next probe back for that long, and leaves the step doubled.
	n.fate = loseEverything
	out, err = l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.run(linkTimeout)
	if n.a.count(LinkStalled) != 2 {
		t.Fatalf("the probe did not fail: %s; events %v", statusString(l.Status()), n.a.events)
	}
	if since := l.probeFailed.Sub(failed); since < eight || since >= 2*eight {
		t.Fatalf("the second probe failed %v after the first: the schedule did not run", since)
	}
	if delay := l.probeAllowed.Sub(l.probeFailed); delay != left/2 || l.probeStep != left {
		t.Fatalf("a probe that failed %v after the one before it holds the next back for %v and leaves the step at %v; want %v and %v",
			l.probeFailed.Sub(failed), delay, l.probeStep, left/2, left)
	}
}

// Every probe that fails is reported, whatever started it: the application
// holds a channel that Seal still accepts and that the peer did not answer
// on.
func TestLinkReportsEveryFailedProbe(t *testing.T) {
	// Each starts the probe at alice and has the simulation act on what the
	// call returned.
	for name, start := range map[string]func(*linkSim){
		"a hint": func(n *linkSim) { n.hint(n.a) },
		"a frame with an unknown tag": func(n *linkSim) {
			out, err := n.a.l.Receive(n.now, make([]byte, 30))
			if err != nil {
				n.t.Fatal(err)
			}
			n.handle(n.a, out)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := upLinkSim(t)
			n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
			start(n)
			if !n.a.l.Status().Probing {
				t.Fatal("no probe started")
			}
			n.run(linkTimeout/2 + linkResend)
			if s := n.a.l.Status(); !s.Up || !s.Seeking || n.a.count(LinkStalled) != 1 {
				t.Fatalf("after the probe failed: %s; events %v", statusString(s), n.a.events)
			}
			if _, err := n.a.l.Seal([]byte("still sealing")); err != nil {
				t.Fatalf("Seal on a stalled channel: %v", err)
			}
		})
	}
}

// A direction that stopped on a gap is noticed by the end that cannot open:
// after a rekey timeout of records refused as too far ahead it probes, the
// answer to the probe is too far ahead as well, and the end reports the
// stall and gets a new channel.
func TestLinkReportsAStalledDirectionAndReplacesTheChannel(t *testing.T) {
	n := upLinkSim(t)
	// More records than the receiver skips are sealed and never sent.
	for range DefaultReplayWindow + 6 {
		if _, err := n.a.l.Seal([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	frame, err := n.a.l.Seal([]byte("past the gap"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(n.a, pathRecord, frame)
	n.run(linkResend)
	if !errors.Is(lastDropped(n.b), ErrTooFarAhead) {
		t.Fatalf("the record past the gap: %v", lastDropped(n.b))
	}
	n.run(linkTimeout + linkTimeout/2 + linkResend)
	if n.b.count(LinkStalled) != 1 {
		t.Fatalf("the end that cannot open: events %v, %s", n.b.events, statusString(n.b.l.Status()))
	}
	n.settleWithin("after the stall", 2*linkTimeout)
	if n.b.count(LinkReplaced) != 1 {
		t.Fatalf("events after the stall: %v", n.b.events)
	}
	n.exchange("after the stall")
}

// A Link passes on what its channel's Driver says about loss at a rekey: the
// count as Lost, and the two cases without a count as events.
func TestLinkPassesOnTheLossReportsOfItsChannel(t *testing.T) {
	t.Run("the count is not known yet", func(t *testing.T) {
		n := upLinkSim(t)
		initiator := n.a
		if !initiator.l.Status().Initiator {
			initiator = n.b
		}
		// Every copy of the record that opens the new epoch is lost. It is
		// the first record the initiator sends after the rekey starts, and
		// it is retransmitted as the same bytes.
		var opener []byte
		n.fate = func(f *simFrame) (bool, time.Duration) {
			if f.from != initiator || f.kind != pathRecord || f.data[ChannelTagSize] != frameRecord {
				return false, 0
			}
			if opener == nil {
				opener = f.data
			}
			return bytes.Equal(f.data, opener), 0
		}
		if err := n.rekey(); err != nil {
			t.Fatal(err)
		}
		n.run(3 * linkResend)
		if opener == nil {
			t.Fatal("the initiator sent no record after the rekey started")
		}
		// A data record of the new epoch reaches the responder, which
		// follows on it without having seen the count.
		frame, err := initiator.l.Seal([]byte("new epoch"))
		if err != nil {
			t.Fatal(err)
		}
		n.send(initiator, pathRecord, frame)
		n.run(linkTimeout + 2*linkResend)
		if got := initiator.peer.count(LinkLossUnknown); got != 1 {
			t.Fatalf("%d loss-unknown events at the responder, want one; events %v", got, initiator.peer.events)
		}
		if initiator.peer.lost != 0 || initiator.peer.count(LinkLossAnomaly) != 0 {
			t.Fatalf("lost %d, events %v", initiator.peer.lost, initiator.peer.events)
		}
		n.requireSettled("after the rekey")
	})
	t.Run("the peer states fewer than were opened", func(t *testing.T) {
		n := upLinkSim(t)
		initiator := n.a
		if !initiator.l.Status().Initiator {
			initiator = n.b
		}
		responder := initiator.peer
		// The responder's count is put ahead of anything the initiator
		// sealed, as it would be for a peer that understates its own.
		drv := responder.l.current.drv
		drv.mu.Lock()
		drv.appOpened += 5
		drv.mu.Unlock()
		if err := n.rekey(); err != nil {
			t.Fatal(err)
		}
		n.run(5 * linkResend)
		if got := responder.count(LinkLossAnomaly); got != 1 {
			t.Fatalf("%d loss-anomaly events, want one; events %v", got, responder.events)
		}
		if responder.lost != 0 || responder.count(LinkLossUnknown) != 0 {
			t.Fatalf("lost %d, events %v", responder.lost, responder.events)
		}
	})
}

// SPEC.md section 13, "Limits": with a MaxSkip of 60, whose quarter the 15
// echoes of a probe reach, on the schedule that holds every frame back 7.2
// seconds and sends such a frame every second at both ends, every other
// probe makes the resend that a record of the peer's draws: the remainder
// one leaves puts the next probe's unanswered echoes at the half. Over an
// hour no two probes in a row make it, and no two in a row do not, and
// SPEC.md says so in those words.
func TestEveryOtherProbeMakesTheResendWhereItsEchoesReachAQuarterOfMaxSkip(t *testing.T) {
	n := newLinkSim(t)
	for _, e := range []*simEnd{n.a, n.b} {
		e.options = func(o LinkOptions) LinkOptions { o.Channel.MaxSkip = 60; return o }
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	a := n.a
	n.fate = func(*simFrame) (bool, time.Duration) { return false, 7200 * time.Millisecond }
	junk := make([]byte, 40)
	junk[0] = 0xee
	var lastStart time.Time
	var made bool
	var pattern []byte
	for end := n.now.Add(time.Hour); n.now.Before(end); n.run(linkResend) {
		n.receive(a, junk)
		n.receive(n.b, junk)
		var start time.Time
		var beyond bool
		withLock(a.l, func() { start, beyond = a.l.probeStart, a.l.probeBeyond })
		if !start.Equal(lastStart) {
			if !lastStart.IsZero() {
				if made {
					pattern = append(pattern, 'B')
				} else {
					pattern = append(pattern, '.')
				}
			}
			lastStart, made = start, false
		}
		made = made || beyond
	}
	if len(pattern) < 100 {
		t.Fatalf("%d probes in the hour; the schedule probes about every T", len(pattern))
	}
	var words string
	switch {
	case !bytes.Contains(pattern, []byte("BB")) && !bytes.Contains(pattern, []byte("..")):
		words = "every other probe"
	case !bytes.Contains(pattern, []byte(".")):
		words = "every probe"
	case !bytes.Contains(pattern, []byte("B")):
		words = "no probe"
	default:
		t.Fatalf("the probes that made the resend (B) and those that did not (.) do not alternate: %s", pattern)
	}
	// SPEC.md says which of the probes make the resend in the words the
	// pattern gives.
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), []statedNumber{{
		"With a `MaxSkip` of 60, whose quarter the 15 echoes of a probe reach, the same schedule seals \\d+ records an hour at each end, at most \\d+ within one `T`, of the \\d+ the bound allows: there ([a-z ]+?) makes that resend,",
		[]string{words},
	}})
}
