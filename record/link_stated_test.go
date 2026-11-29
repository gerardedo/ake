// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file each hold one sentence of SPEC.md section 13, or of
// the Link's documentation, that says what a Link does where two readings
// were possible: which step does a thing, in what order, and from which
// moment a time is counted.

// lostEcho brings a settled pair to the state in which a copy of a genuine
// echo can be sent although its attempt has ended. The first end asks for
// another channel. The path loses the copies of its handshake for twenty
// resend intervals and every record it sends, so the second end makes its
// candidate twenty resend intervals into the attempt, and the echo that
// would have had it adopt never arrives. The first end's application starts
// no second handshake. The simulation then runs until wait has passed since
// the attempt began. It returns the simulation, the lost echo, the tag of
// the channel both ends hold, and when the attempt began.
func lostEcho(t *testing.T, wait time.Duration) (n *linkSim, echo []byte, old ChannelTag, started time.Time) {
	t.Helper()
	n = upLinkSim(t)
	n.b.canInitiate = false
	n.exchange("before")
	old = n.a.l.Status().Tag
	started = n.now
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.from == n.a && f.kind == pathHandshake && n.now.Before(started.Add(20*linkResend)):
			return true, 0
		case f.from == n.a && f.kind == pathRecord:
			if echo == nil && ChannelTag(f.data[:ChannelTagSize]) != old {
				echo = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	base := n.a.handshakes
	n.answers = func(e *simEnd) bool { return e != n.a || e.handshakes == base }
	n.rebuild(n.a)
	n.run(10 * time.Millisecond)
	if n.a.handshakes != base+1 {
		t.Fatalf("the first end started %d handshakes after Rebuild, want 1", n.a.handshakes-base)
	}
	n.run(started.Add(wait).Sub(n.now))
	if echo == nil {
		t.Fatalf("the first end sealed no echo on its attempt: %s", n.describe())
	}
	if sa, sb := n.a.l.Status(), n.b.l.Status(); sa.Attempt || !sa.Up || sa.Tag != old || !sb.Up || sb.Tag != old {
		t.Fatalf("%v after the attempt began the pair is not on the channel it had, with the attempt over: %s", wait, n.describe())
	}
	return n, echo, old, started
}

// A copy of a genuine echo that the path lost is taken as that echo for as
// long as its candidate lives, which is one rekey timeout from the copy of
// the handshake that the responder accepted and not from the start of the
// attempt. Sent after the attempt has ended and before the candidate has,
// by a party that only sends, it has the responder adopt a channel whose
// initiator has given it up and destroy the channel both ends held. The
// cost is that channel and one more handshake: the initiator seeks since
// its attempt ended, and the next handshake it starts gives the pair one
// channel again. How soon depends on the initiator's application and on its
// request step: one that left the request after the attempt unanswered and
// answers when the copy has been taken, one that answers every request at
// once with the request step at its start, and one that answers at once
// with the step at its ceiling, where the request after the attempt waits
// eight to twelve rekey timeouts, unless a hint brings it forward once the
// initiator has sought for eight, and the responder cannot start a
// handshake.
func TestLinkTakesACopyOfALostEchoWhileItsCandidateLives(t *testing.T) {
	t.Run("an application that left the request unanswered", copyOfALostEchoWithARequestLeftUnanswered)
	t.Run("a prompt application, the request step at its start", func(t *testing.T) {
		c := newLostCopy(t, true, false, 20*linkResend, 0)
		drawn := c.drawn()
		marks, base := len(c.res.events), c.ini.handshakes
		if out, adopted := c.copyAt(t, linkTimeout+drawn/2); !adopted || !out.Opened {
			t.Fatalf("a copy of the lost echo %v after its attempt ended: opened=%v dropped=%v; %s", drawn/2, out.Opened, out.Dropped, c.n.describe())
		}
		copied := c.n.now
		took, ok := settlesAfter(c.n, linkTimeout)
		if since := c.n.now.Sub(c.started); !ok || since < linkTimeout+drawn || since > linkTimeout+drawn+100*time.Millisecond {
			t.Fatalf("the pair was on one channel again %v after the copy (settled: %v), %v after the attempt began; want the attempt and the delay of %v that its request drew", took, ok, since, drawn)
		}
		if got := c.res.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkReplaced}) || c.ini.handshakes != base+1 {
			t.Fatalf("the responder's events after the copy: %v, and %d handshakes of the initiator; want the candidate adopted, then the channel of one more handshake", got, c.ini.handshakes-base)
		}
		t.Logf("the copy was sent %v after the attempt began; the pair was on one channel again %v after it", copied.Sub(c.started), took)
		c.n.exchange("after the copy")
	})
	t.Run("a prompt application, the request step at its ceiling", func(t *testing.T) {
		c := newLostCopy(t, true, false, 20*linkResend, linkBackoffCap*linkTimeout)
		drawn := c.drawn()
		hinted := c.hintsBeside()
		marks, base := len(c.res.events), c.ini.handshakes
		if out, adopted := c.copyAt(t, linkTimeout+15*linkResend); !adopted || !out.Opened {
			t.Fatalf("a copy of the lost echo %v after its attempt ended: opened=%v dropped=%v; %s", 15*linkResend, out.Opened, out.Dropped, c.n.describe())
		}
		took, ok := settlesAfter(c.n, 13*linkTimeout)
		// The request comes the delay it drew after the attempt, or sooner
		// where a hint of the responder's brings it forward.
		want := linkTimeout + drawn
		if at, ok := hinted(); ok && at < want {
			want = at
		}
		if since := c.n.now.Sub(c.started); !ok || since < want || since > want+100*time.Millisecond || since > 13*linkTimeout+100*time.Millisecond {
			t.Fatalf("the pair was on one channel again %v after the copy (settled: %v), %v after the attempt began; want %v: the attempt and the delay of %v that its request drew, or the first hint to reach the initiator once its seek was eight rekey timeouts old, and at most thirteen rekey timeouts", took, ok, since, want, drawn)
		}
		if got := c.res.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkDown, LinkUp}) || c.ini.handshakes != base+1 {
			t.Fatalf("the responder's events after the copy: %v, and %d handshakes of the initiator; want the candidate adopted, that channel given up, and the channel of one more handshake", got, c.ini.handshakes-base)
		}
		t.Logf("the request of the attempt drew %v; the pair was on one channel again %v after the copy, %v after the attempt began", drawn, took, c.n.now.Sub(c.started))
		c.n.exchange("after the copy")
	})
}

// copyOfALostEchoWithARequestLeftUnanswered is the case in which the
// initiator's application starts no second handshake until the copy has
// been taken, and then answers the request that stood: the pair is on one
// channel again within a rekey timeout of the copy.
func copyOfALostEchoWithARequestLeftUnanswered(t *testing.T) {
	n, echo, old, started := lostEcho(t, linkTimeout+15*linkResend)
	if got := n.b.l.Status().Candidates; got != 1 {
		t.Fatalf("the second end holds %d candidates %v after the attempt began, want the one it made twenty resend intervals in: %s", got, n.now.Sub(started), n.describe())
	}
	marks, base := len(n.b.events), n.a.handshakes
	n.fate, n.answers = nil, nil
	out := n.receive(n.b, echo)
	sb := n.b.l.Status()
	if !out.Opened || !slices.Contains(n.b.events[marks:], LinkReplaced) || sb.Tag == old || !sb.Confirming {
		t.Fatalf("a copy of the lost echo, %v after its attempt ended: opened=%v events=%v; want the candidate adopted in the place of the channel both ends held; %s",
			n.now.Sub(started.Add(linkTimeout)), out.Opened, n.b.events[marks:], n.describe())
	}
	// The channel both ends held is destroyed at the second end.
	frame, err := n.a.l.Seal([]byte("on the channel both held"))
	if err != nil {
		t.Fatal(err)
	}
	if got := n.receive(n.b, frame); got.Delivered || !errors.Is(got.Dropped, ErrNoChannel) {
		t.Fatalf("a record of the channel both held, at the second end after the copy: delivered=%v dropped=%v, want ErrNoChannel", got.Delivered, got.Dropped)
	}
	// The first end has been seeking since its attempt ended, and its next
	// handshake gives the pair one channel again.
	took := n.settleWithin("after the copy", linkTimeout)
	if got := n.a.handshakes - base; got != 1 {
		t.Errorf("the first end started %d handshakes after the copy, want one", got)
	}
	if got := n.b.events[marks:]; !slices.Equal(got, []LinkEvent{LinkReplaced, LinkReplaced}) {
		t.Errorf("the second end's events after the copy: %v; want the candidate adopted and then the channel of the next handshake", got)
	}
	t.Logf("the copy was sent %v after the attempt began; the pair was on one channel again %v after it", linkTimeout+15*linkResend, took)
	n.exchange("after the copy")
}

// The same copy once the candidate is gone, one rekey timeout after the
// handshake copy that made it, names nothing the second end holds: it is
// dropped, nothing is adopted and the pair keeps its channel.
func TestLinkDropsACopyOfALostEchoOnceItsCandidateIsGone(t *testing.T) {
	n, echo, old, _ := lostEcho(t, linkTimeout+21*linkResend)
	marks := len(n.b.events)
	n.fate = nil
	out := n.receive(n.b, echo)
	if out.Opened || !errors.Is(out.Dropped, ErrNoChannel) || len(n.b.events) != marks {
		t.Fatalf("a copy of the lost echo after its candidate's time: opened=%v dropped=%v events=%v; want it dropped with ErrNoChannel", out.Opened, out.Dropped, n.b.events[marks:])
	}
	n.run(linkTimeout)
	if sa, sb := n.a.l.Status(), n.b.l.Status(); sa.Tag != old || sb.Tag != old || len(n.b.events) != marks {
		t.Fatalf("the pair after the copy: events %v; %s", n.b.events[marks:], n.describe())
	}
	n.exchange("after the copy")
}

// The application's request for a probe has a result of its own in each
// state, decided in the order of rule 12: no channel; an attempt pending;
// a confirmation or a probe running, which is no refusal; and the limit on
// probes. A request made while a test runs succeeds and starts nothing,
// although the limit of one probe per rekey timeout stands in the way as
// well, and one made while an attempt is pending is refused for the attempt
// although a test runs.
func TestLinkProbeAnswersARequestByTheFirstStateThatApplies(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	fresh, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Zero)
	if _, err := fresh.Probe(linkStart); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("Probe without a channel = %v, want ErrNoChannel", err)
	}

	n := upLinkSim(t)
	n.capture()
	a := n.a
	first, err := n.probes(a)
	if err != nil || len(first.Send) != 1 || !a.l.Status().Probing {
		t.Fatalf("the first Probe: %d frames, %v; %s", len(first.Send), err, statusString(a.l.Status()))
	}
	n.handle(a, first)
	if limit := a.l.Status().ProbeAfter; !limit.After(n.now) {
		t.Fatalf("the limit on probes ends %v from now with a probe running", limit.Sub(n.now))
	}
	// A probe runs, and the limit stands in the way: no refusal.
	if out, err := a.l.Probe(n.now); err != nil || len(out.Send) != 0 || len(out.Events) != 0 {
		t.Fatalf("Probe while a probe runs = %d frames, events %v, %v; want nothing started and no error", len(out.Send), out.Events, err)
	}
	// An attempt is pending, and the probe runs: refused for the attempt.
	n.rebuild(a)
	n.tick(a)
	if s := a.l.Status(); !s.Attempt || !s.Probing {
		t.Fatalf("after Rebuild and its Tick: %s", statusString(s))
	}
	if _, err := a.l.Probe(n.now); !errors.Is(err, ErrAttemptPending) || errors.Is(err, ErrProbeLimited) {
		t.Fatalf("Probe while an attempt is pending and a probe runs = %v, want ErrAttemptPending", err)
	}

	// The probe has passed and no attempt is pending: the limit refuses.
	m := upLinkSim(t)
	out, err := m.probes(m.a)
	if err != nil {
		t.Fatal(err)
	}
	m.handle(m.a, out)
	m.run(3 * linkResend)
	if s := m.a.l.Status(); s.Probing || s.Seeking {
		t.Fatalf("after a probe on a channel both ends hold: %s", statusString(s))
	}
	if _, err := m.a.l.Probe(m.now); !errors.Is(err, ErrProbeLimited) || errors.Is(err, ErrAttemptPending) || errors.Is(err, ErrProbeSpent) {
		t.Fatalf("Probe within a rekey timeout of the last = %v, want ErrProbeLimited", err)
	}
}

// One run of the timers hands the application its frames in the order of
// the parts of the run (SPEC.md section 13, "One run of the timers"): the
// Driver's control frame, then the echo of the attempt, then the echo of
// the probe; and on the handshake path the attempt's handshake before the
// rekey's.
func TestLinkTickSendsInTheOrderOfItsParts(t *testing.T) {
	n := upLinkSim(t)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	n.run(linkTimeout)
	held := n.capture()
	current := e.l.Status().Tag
	start := n.now
	// A rekey, a probe and an attempt, all begun at one moment, so that
	// what each sends again is due at the same later moments.
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	rekey := handshakeName(len(n.shakes) - 1)
	out, err := n.probes(e)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(e, out)
	n.rebuild(e)
	n.tick(e)
	attempt := handshakeName(len(n.shakes) - 1)
	if s := e.l.Status(); !s.Attempt || !s.Probing || !s.Rekeying || bytes.Equal(attempt, rekey) {
		t.Fatalf("after the rekey, the probe and the attempt were begun: %s, rekeying %v", statusString(s), s.Rekeying)
	}
	kind := func(frame []byte) (ChannelTag, byte) {
		return ChannelTag(frame[:ChannelTagSize]), frame[ChannelTagSize]
	}

	n.now = start.Add(linkResend)
	out, err = e.l.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.SendHandshake) != 2 || !bytes.Equal(out.SendHandshake[0], attempt) || !bytes.Equal(out.SendHandshake[1], rekey) {
		t.Fatalf("a Tick with the attempt's handshake and the rekey's both due returned the handshakes %x; want the attempt's %x and then the rekey's %x", out.SendHandshake, attempt, rekey)
	}
	if len(out.Send) != 2 {
		t.Fatalf("a Tick with the rekey confirmation and the probe's echo due returned %d frames", len(out.Send))
	}
	if tag, k := kind(out.Send[0]); tag != current || k != frameControl {
		t.Fatalf("the first frame is of kind %#x under %s; want the Driver's control frame under %s", k, tag, current)
	}
	if tag, k := kind(out.Send[1]); tag != current || k != frameRecord {
		t.Fatalf("the second frame is of kind %#x under %s; want the probe's echo under %s", k, tag, current)
	}
	n.handle(e, out)

	// The attempt's handshake arrives and its answer comes back: from here
	// the attempt has an echo of its own to resend.
	n.arrive(take(t, held, "the attempt's handshake", func(f *simFrame) bool {
		return f.from == e && f.kind == pathHandshake && bytes.Equal(f.data, attempt)
	}))
	n.arrive(take(t, held, "the answer", answerFrom(e.peer)))
	if s := e.l.Status(); !s.Answered || !s.Probing || !s.Rekeying {
		t.Fatalf("after the answer: %s, rekeying %v", statusString(s), s.Rekeying)
	}
	n.now = start.Add(2 * linkResend)
	out, err = e.l.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.SendHandshake) != 1 || !bytes.Equal(out.SendHandshake[0], rekey) {
		t.Fatalf("a Tick after the answer returned the handshakes %x; want the rekey's %x alone", out.SendHandshake, rekey)
	}
	if len(out.Send) != 3 {
		t.Fatalf("a Tick with the rekey confirmation, the attempt's echo and the probe's echo due returned %d frames", len(out.Send))
	}
	// Each of the three frames belongs to one part of the run, and the
	// frames come in the order in which linkTickParts lists those parts,
	// which is the table that the specification's numbered list is held to.
	var parts []int
	for _, frame := range out.Send {
		switch tag, k := kind(frame); {
		case tag == current && k == frameControl:
			parts = append(parts, linkTickPart(t, "driver"))
		case tag != current && k == frameRecord:
			parts = append(parts, linkTickPart(t, "attempt"))
		case tag == current && k == frameRecord:
			parts = append(parts, linkTickPart(t, "probe"))
		}
	}
	if len(parts) != 3 || !slices.IsSorted(parts) || parts[0] == parts[1] || parts[1] == parts[2] {
		t.Fatalf("the frames of the Tick belong to the parts %v of linkTickParts; want the Driver's, the attempt's and the probe's, in the order of the table", parts)
	}
	if linkTickPart(t, "attempt") > linkTickPart(t, "rekey") {
		t.Fatal("linkTickParts lists the rekey's handshake before the attempt's, and a Tick returns the attempt's first")
	}
	if tag, k := kind(out.Send[0]); tag != current || k != frameControl {
		t.Fatalf("the first frame is of kind %#x under %s; want the Driver's control frame under %s", k, tag, current)
	}
	if tag, k := kind(out.Send[1]); tag == current || k != frameRecord {
		t.Fatalf("the second frame is of kind %#x under %s; want the attempt's echo, under the attempt's tag", k, tag)
	}
	if tag, k := kind(out.Send[2]); tag != current || k != frameRecord {
		t.Fatalf("the third frame is of kind %#x under %s; want the probe's echo under %s", k, tag, current)
	}
}

// An attempt at its deadline is destroyed before the part of the run that
// would retransmit its handshake, and the request for a handshake comes
// last: the run that destroys the attempt sends nothing for it and makes
// the request whose time has come.
func TestLinkTickDestroysAnAttemptAtItsDeadlineBeforeItSendsOrAsks(t *testing.T) {
	n := newLinkSim(t)
	n.capture()
	n.start()
	a := n.a
	if s := a.l.Status(); !s.Attempt {
		t.Fatalf("after the start: %s", statusString(s))
	}
	// The application starts the request step over, so that the request
	// after the attempt waits for nothing but the attempt.
	n.now = linkStart.Add(linkTimeout - linkResend)
	n.resetBackoff(a)
	n.now = linkStart.Add(linkTimeout)
	out, err := a.l.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	if s := a.l.Status(); s.Attempt {
		t.Fatalf("a Tick at the attempt's deadline left the attempt: %s", statusString(s))
	}
	if len(out.SendHandshake) != 0 {
		t.Errorf("a Tick at the attempt's deadline retransmitted %d handshakes; the attempt is destroyed first", len(out.SendHandshake))
	}
	if !out.NeedHandshake {
		t.Errorf("a Tick at the attempt's deadline, with the request step started over, asked for no handshake; the request comes after the attempt is destroyed, in the same run")
	}
}

// A seek that a failed probe begins has its first request made in the run
// that finds the probe failed, and that run starts no other probe.
func TestLinkTickAsksInTheRunThatFindsAProbeFailed(t *testing.T) {
	n := upLinkSim(t)
	n.capture()
	a := n.a
	out, err := n.probes(a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.now = n.now.Add(linkTimeout / 2)
	out, err = a.l.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(out.Events, LinkStalled) || !out.NeedHandshake {
		t.Fatalf("the Tick half a rekey timeout after a probe nobody answered: events %v, a request: %v; want LinkStalled and the first request of the seek", out.Events, out.NeedHandshake)
	}
	if s := a.l.Status(); s.Probing || !s.Seeking || !s.Up {
		t.Fatalf("after that Tick: %s", statusString(s))
	}
}

// Sealing, starting the request step over, asking for a new channel and
// reading the status destroy nothing: an attempt and a candidate that are
// past their deadlines are still in the status after those calls, and gone
// after the next call that counts as something arriving, a refused start of
// a rekey among them, with a nil session as well, as the documentation of
// StartRekey says.
func TestLinkApplicationCallsThatAreGivenNothingDestroyNothing(t *testing.T) {
	// The four acts of the application that count as something arriving,
	// two of them also refused for a nil session, which counts as well.
	acts := map[string]func(n *linkSim, a *simEnd){
		"a start": func(n *linkSim, a *simEnd) {
			// The start finds the attempt gone and, the request step having
			// been started over, is itself the next request: it begins an
			// attempt of its own at this moment.
			session, _ := newLinkHandshake(t, a.party, a.peer.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
			if _, err := a.l.StartChannel(n.now, session, []byte("handshake")); err != nil {
				session.Zero()
				t.Fatalf("StartChannel past the deadline of the attempt before = %v, want the start accepted", err)
			}
			if started, _ := a.attemptTimes(); !started.Equal(n.now) {
				t.Fatalf("after a start past the deadline, the attempt began %v ago; want the attempt before destroyed and another begun", n.now.Sub(started))
			}
			withLock(a.l, func() { a.l.dropAttempt(n.now, false) })
		},
		"the word that it cannot start": func(n *linkSim, a *simEnd) {
			if _, err := a.l.CannotInitiate(n.now); err != nil {
				t.Fatal(err)
			}
		},
		"a request for a probe": func(n *linkSim, a *simEnd) {
			if _, err := a.l.Probe(n.now); !errors.Is(err, ErrNoChannel) {
				t.Fatalf("Probe without a channel = %v", err)
			}
		},
		"the start of a rekey": func(n *linkSim, a *simEnd) {
			if _, err := a.l.StartRekey(n.now, new(ake.Session), ChannelTag{}, nil); !errors.Is(err, ErrNoChannel) {
				t.Fatalf("StartRekey without a channel = %v", err)
			}
		},
		// A start of a rekey refused for its nil session counts all the
		// same, as a start refused for a nil session does.
		"the start of a rekey with a nil session": func(n *linkSim, a *simEnd) {
			if _, err := a.l.StartRekey(n.now, nil, ChannelTag{}, nil); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrNoChannel) {
				t.Fatalf("StartRekey with a nil session = %v, want ake.ErrUsage", err)
			}
		},
		"a start with a nil session": func(n *linkSim, a *simEnd) {
			if _, err := a.l.StartChannel(n.now, nil, nil); err == nil {
				t.Fatal("StartChannel with a nil session was accepted")
			}
		},
	}
	for name, act := range acts {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		a, b := n.a, n.b
		n.arrive(take(t, held, "handshake", handshakeFrom(b)))
		if s := a.l.Status(); !s.Attempt || s.Candidates != 1 {
			t.Fatalf("after the peer's handshake: %s", statusString(s))
		}
		n.now = n.now.Add(linkTimeout + linkResend)
		if _, err := a.l.Seal([]byte("x")); !errors.Is(err, ErrNoChannel) {
			t.Fatalf("Seal without a channel = %v", err)
		}
		if _, err := a.l.ResetBackoff(n.now); err != nil {
			t.Fatal(err)
		}
		if _, err := a.l.Rebuild(n.now); err != nil {
			t.Fatal(err)
		}
		if s := a.l.Status(); !s.Attempt || s.Candidates != 1 {
			t.Fatalf("after Seal, ResetBackoff and Rebuild, %v past the deadlines: %s; want the attempt and the candidate still shown", linkResend, statusString(s))
		}
		act(n, a)
		if s := a.l.Status(); s.Attempt || s.Candidates != 0 {
			t.Fatalf("after %s, past the deadlines: %s; want neither the attempt nor the candidate", name, statusString(s))
		}
	}
	// Each start of a rekey above was refused, one of them for its nil
	// session, and each destroyed what had passed its time, as the
	// documentation of StartRekey says.
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{{
		`(\w[^.:;]*), a call on a Link that Zero has not closed counts as something arriving, as StartChannel does: ` +
			`it destroys first an attempt, a candidate or a held handshake whose time has passed \(SPEC\.md section 13, rule 3\), ([^.]+)\.`,
		[]string{"Whatever it returns", "a call with a nil session included"},
	}})
}

// An endpoint whose application asked for a new channel keeps the channel
// it has, and seals and opens on it, until it adopts another.
func TestLinkRebuildKeepsTheChannelInUse(t *testing.T) {
	n := upLinkSim(t)
	n.capture()
	a, b := n.a, n.b
	tag := a.l.Status().Tag
	n.rebuild(a)
	n.tick(a)
	if s := a.l.Status(); !s.Up || s.Tag != tag || !s.Seeking || !s.Attempt || a.count(LinkDown) != 0 {
		t.Fatalf("after Rebuild and the Tick that started the attempt: %s, events %v", statusString(s), a.events)
	}
	for _, way := range [][2]*simEnd{{a, b}, {b, a}} {
		frame, err := way[0].l.Seal([]byte("beside the seek"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receive(way[1], frame); !out.Delivered || string(out.Plaintext) != "beside the seek" {
			t.Fatalf("a record from %s on the channel in use: delivered=%v dropped=%v", way[0].name, out.Delivered, out.Dropped)
		}
	}
}

// A probe that a hint starts, and one that a frame with an unknown tag
// starts, is started in the call that takes the hint or the frame: the
// output of that call holds the first echo.
func TestLinkStartsTheProbeOfAHintAndOfAnUnknownTagInTheCallThatTakesIt(t *testing.T) {
	n := upLinkSim(t)
	n.capture()
	a, b := n.a, n.b
	out := n.hint(a)
	if len(out.Send) != 1 || !a.l.Status().Probing {
		t.Fatalf("ReceiveHint on a Link with a channel: %d frames; %s; want the probe started and its echo to send", len(out.Send), statusString(a.l.Status()))
	}
	if _, _, _, _, ok := recordHeader(out.Send[0]); !ok {
		t.Fatalf("the frame a hint drew is no record: %x", out.Send[0])
	}
	unknown := frameFor(ChannelTag{9, 9, 9, 9, 9, 9, 9, 9}, append([]byte{frameRecord}, make([]byte, recordOverhead)...))
	out, err := b.l.Receive(n.now, unknown)
	if err != nil || !errors.Is(out.Dropped, ErrNoChannel) || len(out.Send) != 1 || !b.l.Status().Probing {
		t.Fatalf("a frame with an unknown tag: %d frames, dropped=%v, %v; %s; want the probe started and its echo to send", len(out.Send), out.Dropped, err, statusString(b.l.Status()))
	}
}

// An initiator that adopts on an echo seals the ready that answers it
// first and the echo of its own confirmation after it: the ready is the
// earlier record of its direction, and by itself it confirms the peer.
func TestLinkInitiatorAdoptingOnAnEchoSealsTheReadyBeforeItsOwnEcho(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	n.arrive(take(t, held, "handshake", handshakeFrom(b)))
	n.arrive(take(t, held, "answer", answerFrom(a)))
	n.arrive(take(t, held, "the attempt's echo", recordFrom(b)))
	if s := a.l.Status(); !s.Up || !s.Confirming || s.Initiator {
		t.Fatalf("the responder after the echo on its candidate: %s", statusString(s))
	}
	// The responder's ready is lost, and its confirmation's echo arrives.
	take(t, held, "the responder's ready", recordFrom(a))
	echo := take(t, held, "the responder's echo", recordFrom(a))
	out := n.receive(b, echo.data)
	if s := b.l.Status(); !s.Up || !s.Confirming || !s.Initiator || len(out.Send) != 2 {
		t.Fatalf("the initiator after the responder's echo on its attempt: %s, %d frames; want it up, confirming, with a ready and an echo to send", statusString(s), len(out.Send))
	}
	_, _, _, first, ok := recordHeader(out.Send[0])
	_, _, _, second, also := recordHeader(out.Send[1])
	if !ok || !also || second != first+1 {
		t.Fatalf("the two frames are numbered %d and %d (records: %v, %v); want two records in the order sealed", first, second, ok, also)
	}
	// The first of the two is the ready: alone, it confirms the responder
	// and draws nothing. The second is the echo, which draws a ready.
	if got := n.receive(a, out.Send[0]); a.l.Status().Confirming || len(got.Send) != 0 || !got.Opened {
		t.Fatalf("the initiator's first record at the responder: opened=%v, %d frames drawn, confirming %v; want the ready, which confirms it", got.Opened, len(got.Send), a.l.Status().Confirming)
	}
	if got := n.receive(a, out.Send[1]); len(got.Send) != 1 || !got.Opened {
		t.Fatalf("the initiator's second record at the responder: opened=%v, %d frames drawn; want the echo, which draws a ready", got.Opened, len(got.Send))
	}
}

// An echo that is sealed again carries the nonce of the first: the ready
// that answers the first echo of a probe passes the probe after the echo
// was resent, and the ready that answers the first echo of an attempt
// adopts the attempt, as a ready carrying its own nonce, after that echo
// was resent.
func TestLinkResendsAnEchoWithTheNonceOfTheFirst(t *testing.T) {
	t.Run("a probe", func(t *testing.T) {
		n := upLinkSim(t)
		held := n.capture()
		a, b := n.a, n.b
		out, err := n.probes(a)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(a, out)
		first := take(t, held, "the first echo", recordFrom(a))
		n.now = n.now.Add(linkResend)
		n.tick(a)
		second := take(t, held, "the second echo", recordFrom(a))
		if bytes.Equal(first.data, second.data) {
			t.Fatal("the echo was retransmitted and not sealed again")
		}
		n.arrive(first)
		n.arrive(take(t, held, "the ready for the first echo", recordFrom(b)))
		if s := a.l.Status(); s.Probing {
			t.Fatalf("the ready that answers the first echo, after the echo was resent, left the probe running: %s", statusString(s))
		}
	})
	t.Run("an attempt", func(t *testing.T) {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		a, b := n.a, n.b
		n.arrive(take(t, held, "handshake", handshakeFrom(b)))
		n.arrive(take(t, held, "answer", answerFrom(a)))
		first := take(t, held, "the first echo", recordFrom(b))
		n.now = n.now.Add(linkResend)
		n.tick(b)
		second := take(t, held, "the second echo", recordFrom(b))
		if bytes.Equal(first.data, second.data) {
			t.Fatal("the echo was retransmitted and not sealed again")
		}
		n.arrive(first)
		n.arrive(take(t, held, "the ready for the first echo", recordFrom(a)))
		if s := b.l.Status(); !s.Up || s.Confirming || s.Attempt {
			t.Fatalf("the ready that answers the first echo of the attempt, after the echo was resent: %s; want the attempt adopted on a ready of its own nonce, with nothing to confirm", statusString(s))
		}
	})
}

// A confirmation and a probe fail at the timers that find them failed, and
// the delays that follow a failure run from those timers and not from the
// deadline: the request after a failed confirmation comes one to one and a
// half confirmation steps after the Tick, and the delay of a failed probe
// ends one probe step after the Tick.
func TestLinkDatesAFailureAtTheTimersThatFindIt(t *testing.T) {
	t.Run("a confirmation", func(t *testing.T) {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		a, b := n.a, n.b
		n.arrive(take(t, held, "handshake", handshakeFrom(b)))
		n.arrive(take(t, held, "answer", answerFrom(a)))
		n.arrive(take(t, held, "echo", recordFrom(b)))
		if s := a.l.Status(); !s.Confirming {
			t.Fatalf("after the echo on its candidate: %s", statusString(s))
		}
		// Three resend intervals after the deadline, less than a rekey
		// timeout: the timers find the confirmation failed.
		n.now = n.now.Add(linkTimeout/2 + 3*linkResend)
		n.tick(a)
		s := a.l.Status()
		if s.Up || !s.Seeking || a.count(LinkDown) != 1 {
			t.Fatalf("after the Tick past the confirmation's deadline: %s, events %v", statusString(s), a.events)
		}
		if lo, hi := n.now.Add(linkResend), n.now.Add(linkResend+linkResend/2); s.StartAfter.Before(lo) || s.StartAfter.After(hi) {
			t.Fatalf("the next request is due %v after the Tick that found the confirmation failed; want %v to %v, a delay drawn from the confirmation step and counted from that Tick", s.StartAfter.Sub(n.now), linkResend, linkResend+linkResend/2)
		}
	})
	t.Run("a probe", func(t *testing.T) {
		n := upLinkSim(t)
		n.capture()
		a := n.a
		out, err := n.probes(a)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(a, out)
		// One resend interval short of a rekey timeout after the probe
		// began: later than its deadline by less than a rekey timeout.
		n.now = n.now.Add(linkTimeout - linkResend)
		n.tick(a)
		if a.count(LinkStalled) != 1 {
			t.Fatalf("after the Tick past the probe's deadline: events %v", a.events)
		}
		if got, want := a.l.Status().ProbeAfter, n.now.Add(2*linkResend); !got.Equal(want) {
			t.Fatalf("the next probe is allowed %v after the Tick that found the probe failed; want %v, the probe step counted from that Tick", got.Sub(n.now), want.Sub(n.now))
		}
	})
}

// The digest of a handshake is remembered for one rekey timeout from the
// call that finds its candidate gone, and not from the candidate's
// deadline: a candidate that nothing looked at for two rekey timeouts past
// its deadline is found gone by the next offer of its handshake, which is
// answered as known, and so is every offer for a rekey timeout from then.
func TestLinkRemembersADigestFromTheCallThatFindsItsCandidateGone(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	a, b := n.a, n.b
	frame := take(t, held, "handshake", handshakeFrom(b))
	h := n.shakes[binary.BigEndian.Uint64(frame.data)]
	n.arrive(frame)
	if s := a.l.Status(); s.Candidates != 1 {
		t.Fatalf("after the peer's handshake: %s", statusString(s))
	}
	offer := func(what string, known bool) {
		t.Helper()
		out, err := a.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil || out.Known != known {
			t.Fatalf("the handshake offered %s: known=%v, %v; want known=%v", what, out.Known, err, known)
		}
	}
	n.now = n.now.Add(3 * linkTimeout)
	offer("two rekey timeouts after its candidate's deadline, in the call that finds the candidate gone", true)
	if s := a.l.Status(); s.Candidates != 0 {
		t.Fatalf("after that offer: %s", statusString(s))
	}
	n.now = n.now.Add(linkTimeout - time.Nanosecond)
	offer("a nanosecond less than a rekey timeout after that call", true)
	n.now = n.now.Add(time.Nanosecond)
	offer("a rekey timeout after that call", false)
}

// A hint that reaches an endpoint before its timers have first run moves
// nothing and uses the allowance of one request brought forward per eight
// rekey timeouts: the endpoint asks at its first Tick as it would have, and
// a hint that arrives after that request does not bring the next forward,
// where it does for an endpoint that had no hint before its first Tick.
func TestLinkHintBeforeTheFirstTimersUsesTheAllowance(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	for _, early := range []bool{false, true} {
		l, err := NewLink(linkTestOptions(alice, bob))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Zero)
		now := linkStart
		if early {
			if out, err := l.ReceiveHint(now); err != nil || out.NeedHandshake || len(out.Send) != 0 {
				t.Fatalf("a hint before the first Tick: %+v, %v", out, err)
			}
			// The hint moved nothing: Wake is still the time that has passed
			// which a Link not ticked yet reports.
			if wake := l.Wake(); !wake.Equal(time.Time{}.Add(time.Nanosecond)) {
				t.Fatalf("after a hint before the first Tick, Wake is %v, want the first instant after the zero time", wake)
			}
		}
		if out, err := l.Tick(now); err != nil || !out.NeedHandshake {
			t.Fatalf("hint before the first Tick: %v: the first Tick asked for a handshake: %v, %v", early, out.NeedHandshake, err)
		}
		now = now.Add(time.Millisecond)
		if _, err := l.ReceiveHint(now); err != nil {
			t.Fatal(err)
		}
		out, err := l.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		if out.NeedHandshake == early {
			t.Fatalf("hint before the first Tick: %v: the Tick after a hint that followed the first request asked again: %v; a hint brings one request forward in eight rekey timeouts, and the one before the first Tick counts", early, out.NeedHandshake)
		}
	}
}

// An answer frame or a refusal frame under the tag of the channel in use is
// one that names a channel already past it. Both ends drop it with
// ErrReplay, which is not ErrMalformed, send nothing and report nothing.
func TestLinkDropsAnAnswerOrRefusalForTheChannelInUseAsAReplay(t *testing.T) {
	n := newLinkSim(t)
	var answers [][]byte
	n.sent = func(f *simFrame) {
		if f.isAnswer() {
			answers = append(answers, bytes.Clone(f.data))
		}
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.sent = nil
	tag := n.a.l.Status().Tag
	var answer []byte
	for _, frame := range answers {
		if ChannelTag(frame[:ChannelTagSize]) == tag {
			answer = frame
		}
	}
	if answer == nil {
		t.Fatalf("no answer frame of the channel in use among %d", len(answers))
	}
	refusal := frameFor(tag, append([]byte{frameRefusal}, make([]byte, linkRefusalMACSize)...))
	for _, e := range []*simEnd{n.a, n.b} {
		for what, frame := range map[string][]byte{"the answer": answer, "a refusal": refusal} {
			marks := len(e.events)
			out := n.receive(e, frame)
			if !errors.Is(out.Dropped, ErrReplay) || errors.Is(out.Dropped, ErrMalformed) || out.Opened || len(out.Send) != 0 || len(e.events) != marks {
				t.Fatalf("%s, %s under the tag of the channel in use: dropped=%v opened=%v, %d frames, events %v; want ErrReplay and nothing else",
					e.name, what, out.Dropped, out.Opened, len(out.Send), e.events[marks:])
			}
		}
	}
	n.exchange("after the frames")
}
