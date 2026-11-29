// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
	"time"
)

// echoOptions are the three sets of options the tests of the limit on
// unanswered echoes run with: the default, the longest rekey timeout a Link
// accepts, and the smallest MaxSkip that the shortest one fits.
var echoOptions = []struct {
	name    string
	maxSkip uint64
	timeout time.Duration
	options func(LinkOptions) LinkOptions
}{
	{"MaxSkip 64, T = 30 r", 64, 30 * linkResend, nil},
	{"MaxSkip 64, T = 32 r", 64, 32 * linkResend, func(o LinkOptions) LinkOptions {
		o.Driver.RekeyTimeout = 32 * linkResend
		return o
	}},
	{"MaxSkip 32, T = 16 r", 32, 16 * linkResend, func(o LinkOptions) LinkOptions {
		o.Channel.MaxSkip, o.Driver.RekeyTimeout = 32, 16*linkResend
		return o
	}},
}

// lateReadyThenSilence runs the schedule that leaves the most echoes of one
// end unanswered. The first end probes. Its first echo arrives, and the
// peer's ready is held back until half a resend interval before the probe
// would fail, so that the probe has sealed all its resends by then and
// passes. From then on nothing the first end sends arrives, for 300 rekey
// timeouts, and its application probes whenever the Link lets it. Neither
// end can start a handshake, no hint arrives, and neither application seals
// a record but as follows, from the moment the first end has spent three
// eighths of MaxSkip. With hinted false the peer's application seals one
// record per rekey timeout, which is how the first end hears it. With
// hinted true a forged hint reaches the peer every rekey timeout instead,
// so that the peer probes, and the first end hears those echoes and seals a
// ready for each.
//
// It returns the simulation and the sequence number of the one echo the
// peer opened: every record the first end sealed after it is one the peer
// has not opened.
func lateReadyThenSilence(t *testing.T, options func(LinkOptions) LinkOptions, timeout time.Duration, hinted bool) (n *linkSim, opened uint64) {
	t.Helper()
	n, opened, silent := lateReady(t, options, timeout)
	a, b := n.a, n.b
	*silent = true
	// The peer is heard only once the first end has spent the three eighths
	// it seals without hearing it, which Probe then says: everything the
	// peer sends from there on lets the first end seal one more echo.
	spent := false
	for end := n.now.Add(300 * timeout); n.now.Before(end); n.run(timeout) {
		out, err := a.l.Probe(n.now)
		if err == nil {
			n.handle(a, out)
		}
		spent = spent || errors.Is(err, ErrProbeSpent)
		switch {
		case !spent:
		case hinted:
			n.arrive(&simFrame{at: n.now, from: a, to: b, kind: pathHint})
		default:
			if frame, err := b.l.Seal([]byte("heard")); err == nil {
				n.send(b, pathRecord, frame)
			}
		}
	}
	n.run(timeout)
	n.fate = nil
	return n, opened
}

// lateReady runs the first part of that schedule: a probe of the first end
// that passes on a ready which arrives when the probe has sealed all its
// resends, of which the peer opened the first echo and no other. Neither
// end can start a handshake and no hint arrives. Setting silent loses
// everything the first end sends from then on.
func lateReady(t *testing.T, options func(LinkOptions) LinkOptions, timeout time.Duration) (n *linkSim, opened uint64, silent *bool) {
	t.Helper()
	n = newLinkSim(t)
	n.a.options, n.b.options = options, options
	n.start()
	n.settleWithin("first channel", timeout)
	n.run(timeout)
	a, b := n.a, n.b
	a.canInitiate, b.canInitiate = false, false
	silent, fromA := new(bool), 0
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.kind != pathRecord:
			return true, 0
		case f.from == a:
			fromA++
			return *silent || fromA > 1, 0
		case !*silent:
			// The ready, which arrives when all the resends are sealed.
			return false, timeout/2 - linkResend/2
		}
		return false, 0
	}
	opened = a.l.Status().NextSequence
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(timeout / 2)
	if s := a.l.Status(); s.Probing || s.Seeking || a.count(LinkStalled) != 0 {
		t.Fatalf("after the probe whose ready came late: %s; events %v", statusString(s), a.events)
	}
	return n, opened, silent
}

// The remainder is left out of the bound on resends. The echoes that an
// answered probe left counted are not among those that the quarter of
// MaxSkip limits: the probe after one whose ready came late seals an echo
// every resend interval for its half of a rekey timeout, as on a channel
// with nothing counted. A probe with fewer tries fails more often on a path
// that loses frames, and each such failure ends in a handshake.
//
// This holds the exclusion and not the remainder: a Link that kept no
// remainder at all would pass it. That the remainder is kept, and counts
// toward the three eighths and the half, is what
// TestLinkEchoesLeftByAnAnsweredProbeStayCounted holds.
func TestLinkRemainderOfAnAnsweredProbeTakesNoResendFromTheNext(t *testing.T) {
	for _, c := range echoOptions {
		n, opened, silent := lateReady(t, c.options, c.timeout)
		a := n.a
		tries := uint64(c.timeout / (2 * linkResend))
		if left := a.l.Status().NextSequence - (opened + 1); left != tries-1 {
			t.Fatalf("%s: the probe whose ready came late sealed %d echoes after the one the peer opened, want %d", c.name, left, tries-1)
		}
		*silent = true
		if sealed, err := n.probeSealing(a); err != nil || sealed != tries {
			t.Errorf("%s: the probe after it, which nothing answers, sealed %d echoes, %v; want %d", c.name, sealed, err, tries)
		}
	}
}

// A ready that answers a probe shows that the peer opened one of its
// echoes. The resends sealed after the first stay counted as unanswered, so
// that an end whose ready came late, and whose peer then opens nothing more,
// still spends no more than half of MaxSkip on echoes the peer has not
// opened. The application of the first end seals nothing here and the peer
// sends no echo, so every record the first end seals is an echo of its own.
func TestLinkEchoesLeftByAnAnsweredProbeStayCounted(t *testing.T) {
	for _, c := range echoOptions {
		n, opened := lateReadyThenSilence(t, c.options, c.timeout, false)
		a := n.a
		unanswered := a.l.Status().NextSequence - (opened + 1)
		if unanswered > c.maxSkip/2 {
			t.Errorf("%s: %d echoes sealed past the one the peer opened, more than half of MaxSkip", c.name, unanswered)
		}
		if unanswered < c.maxSkip/8*3 {
			t.Errorf("%s: %d echoes sealed past the one the peer opened: the schedule does not spend the share", c.name, unanswered)
		}
		// The share is spent, and Probe says so once the limit on probes is
		// out of the way.
		if after := a.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		if _, err := a.l.Probe(n.now); !errors.Is(err, ErrProbeSpent) {
			t.Errorf("%s: with %d echoes unanswered Probe returned %v, want ErrProbeSpent", c.name, unanswered, err)
		}
	}
}

// A record of the peer's that opens after the first echo of a probe allows
// the next probe its first echo, wherever the unanswered echoes stood at
// the moment it opened. Here a probe that passed on a late ready left
// fourteen echoes counted. The first echo of the next probe makes fifteen,
// a record of the peer's opens, and the resends of that probe, which
// nothing answers, take the unanswered echoes to twenty-nine, past three
// eighths of MaxSkip. The peer was heard since the last first echo, so the
// probe after that seals its echo, and the one after it, with the peer not
// heard again, is refused.
func TestLinkRecordOpenedSinceTheLastFirstEchoAllowsTheNextProbe(t *testing.T) {
	n, _, silent := lateReady(t, nil, linkTimeout)
	a, b := n.a, n.b
	*silent = true
	unanswered := func() uint64 {
		a.l.mu.Lock()
		defer a.l.mu.Unlock()
		return a.l.echoesCarried + a.l.echoes
	}
	if got := unanswered(); got != 14 {
		t.Fatalf("%d echoes unanswered after the probe whose ready came late, want 14", got)
	}
	if after := a.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	if got := unanswered(); got != 15 {
		t.Fatalf("%d echoes unanswered after the first echo of the next probe, want 15", got)
	}
	frame, err := b.l.Seal([]byte("heard"))
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receive(a, frame); !out.Delivered {
		t.Fatalf("the peer's record: dropped %v", out.Dropped)
	}
	n.run(linkTimeout/2 + 2*linkResend)
	if got := unanswered(); a.l.Status().Probing || got != 29 {
		t.Fatalf("after the probe nothing answered: %d echoes unanswered, want 29; %s", got, statusString(a.l.Status()))
	}
	if sealed, err := n.probeSealing(a); err != nil || sealed != 1 {
		t.Fatalf("the probe after a record of the peer's opened: %d echoes, %v; want one echo, since the peer was heard after the last first echo", sealed, err)
	}
	if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
		t.Fatalf("a second probe with the peer not heard again: %v, want ErrProbeSpent", err)
	}
}

// The same schedule with a peer that probes: the first end seals a ready
// for each of the peer's echoes on top of its own. The peer's echoes are
// within half of MaxSkip as well, so the two together leave the first end's
// direction within what the peer accepts, and the application's next record
// opens.
func TestLinkRecordOpensAfterALateReadyAndAnOutageOfOneDirection(t *testing.T) {
	for _, c := range echoOptions {
		n, opened := lateReadyThenSilence(t, c.options, c.timeout, true)
		a, b := n.a, n.b
		ahead := a.l.Status().NextSequence - (opened + 1)
		frame, err := a.l.Seal([]byte("after the outage"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: the first end's direction is %d records past the last one the peer opened", c.name, ahead)
		if out := n.receive(b, frame); !out.Delivered {
			t.Errorf("%s: the first end's direction is %d records past the last one the peer opened, and its next record was dropped: %v", c.name, ahead, out.Dropped)
		}
	}
}
