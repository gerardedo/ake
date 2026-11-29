// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math/rand/v2"
	"testing"
	"time"
)

// Records of the channel in use that are refused as too far ahead start a
// probe one rekey timeout after the first of them, however many follow it.
// Here one arrives every ten seconds, which is steady traffic in a direction
// that has stopped: the count runs from the first refusal and is not begun
// again by the later ones, so the probe starts at that moment and not one
// rekey timeout after the traffic ends.
func TestLinkRecordsRefusedAsTooFarAheadStartAProbeUnderSteadyTraffic(t *testing.T) {
	n := upLinkSim(t)
	rng := rand.New(rand.NewPCG(1, 2))
	e := n.a
	n.run(2 * linkTimeout)
	first := n.now
	for n.now.Sub(first) < 2*linkTimeout && e.lastProbe.Before(first) {
		out := n.receive(e, forgedAhead(e, rng))
		if !errors.Is(out.Dropped, ErrTooFarAhead) {
			t.Fatalf("the forged record was dropped as %v", out.Dropped)
		}
		n.run(10 * time.Second)
	}
	if e.lastProbe.Before(first) {
		t.Fatalf("no probe started in %v of records refused as too far ahead", n.now.Sub(first))
	}
	if want := first.Add(linkTimeout); !e.lastProbe.Equal(want) {
		t.Fatalf("the probe started %v after the first record refused as too far ahead; rule 12 starts it after %v", e.lastProbe.Sub(first), linkTimeout)
	}
	// The peer holds the channel and answered: nothing changed.
	if e.count(LinkStalled) != 0 {
		t.Fatalf("the probe of a channel the peer holds failed: events %v", e.events)
	}
	n.exchange("after the probe")
}

// Records refused as too far ahead start no probe where the limit on echoes
// leaves no room for the probe's first echo, and the simulation counts no
// such probe as one to come: neither when it judges whether the pair is
// settled (settledBut) nor when a search waits for the probes of a settled
// pair (tooFarProbeWait). The end is bob, whose application asked for
// another channel and cannot start a handshake, so that it seeks beside the
// channel both hold. A probe of bob's passes on its fifteenth echo and
// leaves fourteen unanswered; a second, which alice does not hear, fails
// after fifteen more. Twenty-nine of a MaxSkip of 64 are then unanswered:
// at or past three eighths, with no record of alice's opened since that
// probe's first echo, which leaves no room for a first echo, while fifteen
// since the last answer, below a quarter, would leave room for a repeat.
// Then a record arrives that is refused as too far ahead, and for three
// rekey timeouts with nothing of alice's arriving bob starts no probe.
func TestLinkTooFarAheadStartsNoProbeWithoutRoomForItsFirstEcho(t *testing.T) {
	n := newLinkSim(t)
	n.strict = true
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	a, b := n.a, n.b
	// Hints are lost throughout, so that alice probes for none, and what
	// alice sends on the record path is lost until cutUntil.
	var cutUntil time.Time
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind == pathHint || f.kind == pathRecord && f.from == a && n.now.Before(cutUntil), 0
	}
	b.canInitiate = false
	n.rebuild(b)
	probe := func() {
		t.Helper()
		if after := b.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		out, err := n.probes(b)
		if err != nil {
			t.Fatal(err)
		}
		n.handle(b, out)
	}
	cutUntil = n.now.Add(14*linkResend - linkResend/2)
	probe()
	n.run(linkTimeout/2 + linkResend)
	if s := b.l.Status(); s.Probing || b.echoCarried != 14 || b.echoSent != 0 {
		t.Fatalf("after a probe answered at its fifteenth echo: %s, %d echoes since the answer and %d left by the test it answered; want none and fourteen", statusString(s), b.echoSent, b.echoCarried)
	}
	cutUntil = n.now.Add(time.Hour)
	probe()
	n.run(linkTimeout/2 + linkResend)
	s := b.l.Status()
	if s.Probing || !s.Up || !s.Seeking || b.echoSent != 15 || b.echoCarried != 14 || b.echoHeard {
		t.Fatalf("after a probe alice did not hear: %s, %d echoes since the last answer, %d left by the test it answered, alice heard since: %v; want fifteen, fourteen and no", statusString(s), b.echoSent, b.echoCarried, b.echoHeard)
	}
	if s.MaxSkip != 64 || b.echoRoom(s, true) || !b.echoRoom(s, false) {
		t.Fatalf("with a MaxSkip of %d the limit on echoes leaves room for a first echo: %v, and for a repeat: %v; want none and room", s.MaxSkip, b.echoRoom(s, true), b.echoRoom(s, false))
	}
	if out := n.receive(b, forgedAhead(b, rand.New(rand.NewPCG(3, 4)))); !errors.Is(out.Dropped, ErrTooFarAhead) {
		t.Fatalf("the record ahead was dropped as %v", out.Dropped)
	}
	if b.tooFarAt.IsZero() {
		t.Fatal("the simulation saw no record refused as too far ahead")
	}
	for end := n.now.Add(3 * linkTimeout); n.now.Before(end); n.run(linkResend) {
		s := b.l.Status()
		if s.Probing {
			t.Fatalf("%v after a record refused as too far ahead, with no room for a first echo, bob probes: %s", n.now.Sub(b.tooFarAt), statusString(s))
		}
		if why := n.unsettledBy(false); why != "" {
			t.Fatalf("%v after the record refused as too far ahead the simulation finds the pair unsettled: %s", n.now.Sub(b.tooFarAt), why)
		}
		if wait, due := n.tooFarProbeWait(b, s); due {
			t.Fatalf("a search would wait %v for a probe after records refused as too far ahead, which the limit on echoes never lets start", wait)
		}
	}
}
