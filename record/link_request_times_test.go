// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"io"
	"testing"
	"time"
)

// countedReader counts the reads of the reader it wraps: a Link reads its
// jitter source once for every delay it draws.
type countedReader struct {
	source io.Reader
	reads  int
}

func (c *countedReader) Read(p []byte) (int, error) {
	c.reads++
	return c.source.Read(p)
}

// newCountedLink returns alice's Link toward bob with a jitter source that
// counts its reads, and the two parties.
func newCountedLink(t *testing.T, stream string) (*Link, *countedReader, *linkParty, *linkParty) {
	t.Helper()
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	source := &countedReader{source: newStreamReader(stream)}
	opts := linkTestOptions(alice, bob)
	opts.Rand = source
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	return l, source, alice, bob
}

// A start that the application makes at the end of a pause of its process,
// more than a rekey timeout after the attempt it holds began and before the
// timers have run, destroys that attempt and begins another at that moment.
// The second lasts one rekey timeout from the start that made it: it is in
// flight one nanosecond before that and gone at it. The simulation is
// strict, and holds the Link to the time of the second attempt and not of
// the first.
func TestLinkStartAtTheEndOfAPauseBeginsAnAttemptThatLastsFromThatStart(t *testing.T) {
	n := newLinkSim(t)
	n.strict = true
	n.lateUnasked = true
	n.fate = loseEverything
	n.start()
	e := n.b
	if s := e.l.Status(); !s.Attempt {
		t.Fatalf("after the first Tick: %s", statusString(s))
	}
	// The application starts the request step over while the attempt is in
	// flight: the next request is due when that attempt has ended.
	n.run(5 * linkResend)
	n.resetBackoff(e)
	// The process stops until after the attempt's rekey timeout, and its
	// application has a start in mind for the moment it runs again.
	resume := linkStart.Add(linkTimeout + 11*linkResend)
	e.pausedUntil, e.answerAt = resume, resume
	started, charged := e.handshakes, n.unasked.charged
	n.run(resume.Sub(n.now))
	if s := e.l.Status(); e.handshakes != started+1 || n.unasked.charged != charged+1 || !s.Attempt {
		t.Fatalf("at the end of the pause: %d handshakes started, %d of them as the request whose time had come; %s",
			e.handshakes-started, n.unasked.charged-charged, statusString(s))
	}
	if began, deadline := e.attemptTimes(); !began.Equal(resume) || !deadline.Equal(resume.Add(linkTimeout)) {
		t.Fatalf("the attempt begun at the end of the pause started %v before it and ends %v after it, want %v after it",
			resume.Sub(began), deadline.Sub(resume), linkTimeout)
	}
	// The simulation ticks the end at every resend of the handshake, and
	// holds each Tick to an attempt that is one rekey timeout old at most.
	n.run(linkTimeout - time.Nanosecond)
	n.tick(e)
	if s := e.l.Status(); !s.Attempt {
		t.Fatalf("one nanosecond before the attempt is a rekey timeout old: %s", statusString(s))
	}
	n.now = resume.Add(linkTimeout)
	n.tick(e)
	if s := e.l.Status(); s.Attempt || e.handshakes != started+1 {
		t.Fatalf("a rekey timeout after the start: %s; %d handshakes started since the pause, want the one", statusString(s), e.handshakes-started)
	}
}

// A request that stands is repeated at the delay it drew, to the
// nanosecond, and no repeat reads the jitter source: the Link asks again
// when that delay has passed since it last asked, not one nanosecond
// earlier, for as long as the application neither starts a handshake nor
// says that it cannot. Once the application says so, the next request draws
// a delay of its own, from the step that word doubled.
func TestLinkRepeatsAStandingRequestAtTheDelayItDrewWithoutANewDraw(t *testing.T) {
	l, source, _, _ := newCountedLink(t, "a request that stands")
	now := linkStart
	out, err := l.Tick(now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("first Tick: request %v, %v", out.NeedHandshake, err)
	}
	step := l.baseStep()
	delay := l.Wake().Sub(now)
	if source.reads != 1 || !within(delay, step) {
		t.Fatalf("the first request read the jitter source %d times and is repeated after %v; want one read and a delay of 1 to 1.5 times %v", source.reads, delay, step)
	}
	for repeat := 1; repeat <= 40; repeat++ {
		if early, err := l.Tick(now.Add(delay - time.Nanosecond)); err != nil || early.NeedHandshake {
			t.Fatalf("repeat %d: a Tick one nanosecond before the delay of %v has passed: request %v, %v", repeat, delay, early.NeedHandshake, err)
		}
		now = now.Add(delay)
		out, err := l.Tick(now)
		if err != nil || !out.NeedHandshake {
			t.Fatalf("repeat %d, %v after the request before it: request %v, %v", repeat, delay, out.NeedHandshake, err)
		}
		if next := l.Wake().Sub(now); next != delay || source.reads != 1 {
			t.Fatalf("repeat %d: the next repeat is due in %v and the jitter source was read %d times; want %v, the delay the request drew, and the one read of that draw", repeat, next, source.reads, delay)
		}
	}
	if got := l.step; got != step {
		t.Fatalf("after forty repeats the request step is %v, want %v as the request found it", got, step)
	}
	// The application's word charges the request, and the request after it
	// is another one.
	if _, err := l.CannotInitiate(now); err != nil {
		t.Fatal(err)
	}
	now = now.Add(delay)
	out, err = l.Tick(now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the request after the application's word: request %v, %v", out.NeedHandshake, err)
	}
	if next := l.Wake().Sub(now); source.reads != 2 || !within(next, 2*step) {
		t.Fatalf("the request after the application's word read the jitter source %d times in all and is repeated after %v; want a second read and a delay of 1 to 1.5 times %v", source.reads, next, 2*step)
	}
}

// A handshake that nobody answers is sent again every resend interval for as
// long as its attempt lives: at each interval after the start the Link is
// due, a Tick one nanosecond earlier sends nothing, and the Tick at it
// returns the handshake once, as the bytes StartChannel was given. The Tick
// that ends the attempt, one rekey timeout after the start, sends none.
func TestLinkSendsAnUnansweredHandshakeAgainEveryResendInterval(t *testing.T) {
	l, _, alice, bob := newCountedLink(t, "a handshake nobody answers")
	start := linkStart
	if out, err := l.Tick(start); err != nil || !out.NeedHandshake {
		t.Fatalf("first Tick: request %v, %v", out.NeedHandshake, err)
	}
	session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, l.optDigest)
	handshake := []byte("the handshake as the application encoded it")
	out, err := l.StartChannel(start, session, handshake)
	if err != nil {
		session.Zero()
		t.Fatal(err)
	}
	if len(out.SendHandshake) != 1 || !bytes.Equal(out.SendHandshake[0], handshake) {
		t.Fatalf("StartChannel returned %d handshakes to send, want the one it was given", len(out.SendHandshake))
	}
	intervals := int(linkTimeout / linkResend)
	for k := 1; k < intervals; k++ {
		at := start.Add(time.Duration(k) * linkResend)
		early, err := l.Tick(at.Add(-time.Nanosecond))
		if err != nil || len(early.SendHandshake) != 0 {
			t.Fatalf("one nanosecond before %d resend intervals: %d handshakes to send, %v", k, len(early.SendHandshake), err)
		}
		if wake := l.Wake(); !wake.Equal(at) {
			t.Fatalf("after %d resends the Link is next due %v after the start, want %v", k-1, wake.Sub(start), at.Sub(start))
		}
		out, err := l.Tick(at)
		if err != nil || len(out.SendHandshake) != 1 || !bytes.Equal(out.SendHandshake[0], handshake) {
			t.Fatalf("%d resend intervals after the start: %d handshakes to send, %v; want the one, unchanged", k, len(out.SendHandshake), err)
		}
	}
	out, err = l.Tick(start.Add(linkTimeout))
	if s := l.Status(); err != nil || len(out.SendHandshake) != 0 || s.Attempt {
		t.Fatalf("a rekey timeout after the start: %d handshakes to send, %v; %s", len(out.SendHandshake), err, statusString(s))
	}
}

// A seek that a passing probe ends leaves no request standing. The
// application of one end answers no request. A probe fails, the seek asks,
// and the request stands, repeated, until a later probe passes and ends the
// seek. Eight rekey timeouts later a probe fails again: the seek that begins
// makes a request of its own, with a delay drawn at that moment from the
// request step as the idle time left it, halved to its start. It does not
// repeat the request of the seek before, at the delay that one drew from
// the step before the halving.
func TestLinkSeekThatAPassingProbeEndedLeavesNoRequestToRepeat(t *testing.T) {
	n := newLinkSim(t)
	n.strict = true
	e := n.a
	source := &countedReader{source: newStreamReader("a seek that a probe ended")}
	e.options = func(o LinkOptions) LinkOptions {
		o.Rand = source
		return o
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	base := e.baseStep()
	if step, _ := e.steps(); step != 2*base {
		t.Fatalf("after the first channel the request step is %v, want %v: the one attempt doubled it", step, 2*base)
	}
	n.answers = func(end *simEnd) bool { return end != e }
	// failProbe has a probe of e's go unanswered, and returns the delay that
	// the request of the seek it begins drew.
	failProbe := func(what string) time.Duration {
		t.Helper()
		n.fate = loseEverything
		out, err := e.l.Probe(n.now)
		if err != nil || len(out.Send) == 0 {
			t.Fatalf("%s: Probe: %d frames, %v; %s", what, len(out.Send), err, statusString(e.l.Status()))
		}
		n.handle(e, out)
		n.run(linkTimeout / 2)
		n.fate = nil
		if s := e.l.Status(); !s.Up || !s.Seeking || s.Attempt || len(e.asked) == 0 || !e.asked[len(e.asked)-1].Equal(n.now) {
			t.Fatalf("%s: after the probe nobody answered: %s; asked at %v", what, statusString(s), e.asked)
		}
		return e.nextRequest().Sub(n.now)
	}
	reads, asked := source.reads, len(e.asked)
	first := failProbe("the first probe")
	if source.reads != reads+1 || !within(first, 2*base) {
		t.Fatalf("the request of the first seek read the jitter source %d times and drew %v; want one read and 1 to 1.5 times %v", source.reads-reads, first, 2*base)
	}
	// The path works again. The request stands, and is repeated, until the
	// limit on probes lets the application's probe start; that one passes.
	n.run(e.l.Status().ProbeAfter.Sub(n.now))
	if made := len(e.asked) - asked; made < 2 || n.repeats != made-1 {
		t.Fatalf("while the request stood the Link asked %d times, %d of them repeats; want the request and its repeats", made, n.repeats)
	}
	out, err := e.l.Probe(n.now)
	if err != nil || len(out.Send) == 0 {
		t.Fatalf("the second probe: %d frames, %v; %s", len(out.Send), err, statusString(e.l.Status()))
	}
	n.handle(e, out)
	n.run(linkResend)
	if s := e.l.Status(); !s.Up || s.Seeking || s.Probing || e.count(LinkRecovered) != 1 {
		t.Fatalf("after the probe that passed: %s; events %v", statusString(s), e.events)
	}
	if step, _ := e.steps(); step != 2*base || source.reads != reads+1 {
		t.Fatalf("after the seek the request step is %v and the jitter source was read %d times; want %v and the one read", step, source.reads-reads, 2*base)
	}
	// Eight rekey timeouts with nothing to ask for, and a probe that fails.
	n.run(linkBackoffCap * linkTimeout)
	second := failProbe("the third probe")
	step, _ := e.steps()
	if source.reads != reads+2 || step != base || !within(second, base) {
		t.Fatalf("the request of the second seek: the jitter source was read %d times for it, the request step is %v and the next request is due in %v; want one read, a step of %v after its halving, and a delay of 1 to 1.5 times that step, where the request of the seek before drew %v",
			source.reads-reads-1, step, second, base, first)
	}
}
