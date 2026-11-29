// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
	"time"
)

// An echo is a record and uses a sequence number up. However many probes an
// application starts at a peer that is not heard, the Link seals at most
// three eighths of MaxSkip in echoes, so that the channel it keeps still
// carries the application's records when the path works again: first a
// quarter with resends, then one echo for each probe, then none, and Probe
// says so. Once the peer is heard again, one more probe may seal one echo.
func TestLinkUnansweredEchoesLeaveTheChannelUsable(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	tag := a.l.Status().Tag
	maxSkip := a.l.maxSkip
	if maxSkip != 64 {
		t.Fatalf("MaxSkip %d, the test is written for 64", maxSkip)
	}
	before := a.l.Status().NextSequence
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	probes, single, spent := 0, 0, false
	for i := 0; i < 200 && !spent; i++ {
		start := a.l.Status().NextSequence
		out, err := a.l.Probe(n.now)
		switch {
		case errors.Is(err, ErrProbeSpent):
			spent = true
			continue
		case errors.Is(err, ErrProbeLimited):
			n.now = a.l.Status().ProbeAfter
			continue
		case err != nil:
			t.Fatal(err)
		}
		n.handle(a, out)
		n.run(linkTimeout/2 + 2*linkResend)
		probes++
		if a.l.Status().NextSequence == start+1 {
			single++
		}
		if got := a.l.Status().NextSequence - before; got > maxSkip/8*3 {
			t.Fatalf("%d echoes sealed after %d probes, more than three eighths of MaxSkip", got, probes)
		}
	}
	if !spent || a.count(LinkStalled) != probes {
		t.Fatalf("spent=%v after %d probes, events %v", spent, probes, a.events)
	}
	if got := a.l.Status().NextSequence - before; got != maxSkip/8*3 {
		t.Fatalf("%d echoes sealed in all, want %d", got, maxSkip/8*3)
	}
	// The probe that reaches the quarter with its first echo counts too.
	if single < int(maxSkip/8) || single > int(maxSkip/8)+1 {
		t.Fatalf("%d probes sealed one echo each, want %d or one more", single, maxSkip/8)
	}
	if s := a.l.Status(); !s.Up || s.Tag != tag || !s.Seeking {
		t.Fatalf("after the probes: %s", statusString(s))
	}

	// The path works again. The application's records still open at the
	// peer, in both directions.
	n.fate = nil
	n.exchange("on the channel that was probed")
	if s := b.l.Status(); s.Tag != tag {
		t.Fatalf("the peer: %s", statusString(s))
	}
	// The peer's records open here again, which lets this end seal one echo
	// for one more probe: the probe passes, and it stops seeking.
	n.run(20 * linkTimeout)
	if s := a.l.Status(); s.Seeking || s.Tag != tag || a.count(LinkRecovered) != 1 {
		t.Fatalf("twenty rekey timeouts of honest network later: %s; events %v", statusString(s), a.events)
	}
	if _, err := a.l.Probe(a.l.Status().ProbeAfter.Add(time.Nanosecond)); errors.Is(err, ErrProbeSpent) {
		t.Fatalf("Probe after the peer answered: %v", err)
	}
}

// A confirmation and a probe that the peer answers do not use the Link's
// share up: the count starts over with each answer.
func TestLinkAnsweredEchoesAreNotCounted(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	// The responder of a new channel confirms it with an echo, and the
	// initiator's ready answers that. Each end is the responder of one of
	// the two channels here: the first, and the one that the first one's
	// responder starts when it has restarted.
	confirmed := func(what string) (responder *simEnd) {
		t.Helper()
		responder = n.b
		if n.b.l.Status().Initiator {
			responder = n.a
		}
		if sealed := responder.l.Status().NextSequence; sealed != 3 {
			t.Fatalf("%s: the responder sealed %d records, want its answer, its ready and one echo", what, sealed)
		}
		for _, e := range []*simEnd{n.a, n.b} {
			if s := e.l.Status(); s.Confirming || e.l.echoes != 0 {
				t.Fatalf("%s: %s is %s, with %d echoes counted", what, e.name, statusString(s), e.l.echoes)
			}
		}
		return responder
	}
	first := confirmed("the first channel")
	n.boot(first)
	n.run(linkTimeout)
	n.requireSettled("after the restart")
	if second := confirmed("the channel after the restart"); second == first {
		t.Fatalf("%s is the responder of both channels", first.name)
	}
	for i := range 40 {
		if after := a.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		out, err := a.l.Probe(n.now)
		if err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
		n.handle(a, out)
		n.run(2 * linkResend)
		if s := a.l.Status(); s.Probing || s.Seeking || a.l.echoes != 0 {
			t.Fatalf("probe %d: %s, %d echoes counted", i, statusString(s), a.l.echoes)
		}
	}
	if a.count(LinkStalled) != 0 {
		t.Fatalf("events %v", a.events)
	}
}
