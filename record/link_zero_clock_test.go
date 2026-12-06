// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
	"time"
)

// This file holds the tests of a Link with a Signer on a simulated clock
// that runs before the zero time, or reaches it exactly at a deadline: the
// key age limit and the identity check are armed or not whatever time they
// hold.

// inbandSimAt is inbandSim on a clock that starts at start, a time before
// the zero time. A new Link asks for its first handshake from the zero time
// on (NewLink), so the application of each end has it ask at once, with
// ResetBackoff.
func inbandSimAt(t *testing.T, start time.Time, change func(LinkOptions) LinkOptions) *linkSim {
	t.Helper()
	n := newLinkSim(t)
	n.now = start
	signWith(n, change)
	n.start()
	n.resetBackoff(n.a)
	n.resetBackoff(n.b)
	n.settleWithin("first channel", linkTimeout)
	return n
}

// keyedUntilOf reads when the keys of e's channel reach MaxKeyAge.
func keyedUntilOf(e *simEnd) (until time.Time) {
	withLock(e.l, func() { until = e.l.keyedUntil })
	return until
}

// requireKeyAge runs n, whose pair is idle, to a minute before limit, where
// the key age limit must not stop the Seal of the end e and its Link must
// not seek, and to a second past it, where its Seal must be refused with
// ErrKeyAge and its Link must seek a new channel. Nothing is sealed before
// the limit: an application record would make an in-band rekey due, which
// gives the keys a new age (keyAgedOf).
func requireKeyAge(t *testing.T, n *linkSim, e *simEnd, limit time.Time) {
	t.Helper()
	n.answers = func(*simEnd) bool { return false }
	n.run(limit.Add(-time.Minute).Sub(n.now))
	if keyAgedOf(e) || e.l.Status().Seeking {
		t.Fatalf("%s a minute before the key age limit: aged %v, %s", e.name, keyAgedOf(e), statusString(e.l.Status()))
	}
	n.run(limit.Add(time.Second).Sub(n.now))
	if _, err := e.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) {
		t.Fatalf("%s past the key age limit: Seal = %v, want ErrKeyAge", e.name, err)
	}
	if s := e.l.Status(); !s.Up || !s.Seeking {
		t.Fatalf("%s past the key age limit: %s", e.name, statusString(s))
	}
}

// The key age limit runs from the adoption of a channel on a clock before
// the zero time as on any other: the keys of a channel adopted there are not
// old at once, Seal works for MaxKeyAge, and is refused from then on.
func TestLinkMaxKeyAgeBeforeTheZeroTime(t *testing.T) {
	start := time.Time{}.Add(-100 * time.Hour)
	n := inbandSimAt(t, start, func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	})
	for _, e := range []*simEnd{n.a, n.b} {
		if keyAgedOf(e) || e.l.Status().Seeking {
			t.Fatalf("%s right after the adoption: aged %v, %s", e.name, keyAgedOf(e), statusString(e.l.Status()))
		}
	}
	low, _ := n.lower()
	limit := keyedUntilOf(low)
	if adopted := limit.Add(-defaultMaxKeyAge); adopted.Before(start) || adopted.After(start.Add(linkTimeout)) {
		t.Fatalf("the key age limit is at %v, want two hours after the adoption near %v", limit, start)
	}
	requireKeyAge(t, n, low, limit)
}

// A key age limit that falls exactly on the zero time is a limit like any
// other: Wake reports it, as the earliest time after the zero time, and
// Seal is refused from the Tick at that time on.
func TestLinkMaxKeyAgeAtTheZeroTime(t *testing.T) {
	off := func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	}
	// The time the lower end takes to adopt its first channel, which is the
	// same in every run of the simulation.
	first := time.Time{}.Add(-100 * time.Hour)
	probe := inbandSimAt(t, first, off)
	low, _ := probe.lower()
	taken := keyedUntilOf(low).Add(-defaultMaxKeyAge).Sub(first)
	n := inbandSimAt(t, time.Time{}.Add(-defaultMaxKeyAge-taken), off)
	low, _ = n.lower()
	if until := keyedUntilOf(low); !until.IsZero() {
		t.Fatalf("the key age limit is at %v, and the test needs it at the zero time", until)
	}
	if keyAgedOf(low) {
		t.Fatal("the keys are too old right after the adoption")
	}
	requireKeyAge(t, n, low, time.Time{})
}

// channelResponder returns the end of n whose Driver is its channel's
// responder: one that has no timer of its own while the pair is idle.
func channelResponder(t *testing.T, n *linkSim) *simEnd {
	t.Helper()
	for _, e := range []*simEnd{n.a, n.b} {
		var responder bool
		withLock(e.l, func() { responder = e.l.current != nil && !e.l.current.drv.initiator })
		if responder {
			return e
		}
	}
	t.Fatal("neither end holds its channel as the responder")
	return nil
}

// A key age limit that falls exactly on the zero time and that a call other
// than Tick reaches, a Receive given that time, makes the Link seek, and
// Wake reports the request for a handshake as due at the earliest time after
// the zero time, where the Tick makes it. The end is the one whose Driver is
// its channel's responder, and the identity check is off, so that no other
// timer stands in for the request's.
func TestLinkKeyAgeReachedByReceiveAtTheZeroTime(t *testing.T) {
	off := func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	}
	// The time the responder's end takes to adopt its first channel, which
	// is the same in every run of the simulation.
	first := time.Time{}.Add(-100 * time.Hour)
	probe := inbandSimAt(t, first, off)
	taken := keyedUntilOf(channelResponder(t, probe)).Add(-defaultMaxKeyAge).Sub(first)
	n := inbandSimAt(t, time.Time{}.Add(-defaultMaxKeyAge-taken), off)
	e := channelResponder(t, n)
	if until := keyedUntilOf(e); !until.IsZero() {
		t.Fatalf("the key age limit is at %v, and the test needs it at the zero time", until)
	}
	n.answers = func(*simEnd) bool { return false }
	n.run(time.Time{}.Add(-time.Minute).Sub(n.now))
	if keyAgedOf(e) || e.l.Status().Seeking {
		t.Fatalf("%s a minute before the key age limit: aged %v, %s", e.name, keyAgedOf(e), statusString(e.l.Status()))
	}
	if _, err := e.l.Receive(time.Time{}, nil); err != nil {
		t.Fatal(err)
	}
	if !keyAgedOf(e) || !e.l.Status().Seeking {
		t.Fatalf("%s after a Receive at the key age limit: aged %v, %s", e.name, keyAgedOf(e), statusString(e.l.Status()))
	}
	if wake := e.l.Wake(); !wake.Equal(untickedWake) {
		t.Fatalf("%s seeks from the zero time and wakes at %v, want %v", e.name, wake, untickedWake)
	}
	if out, err := e.l.Tick(untickedWake); err != nil || !out.NeedHandshake {
		t.Fatalf("%s: the Tick that Wake asked for = request %v, %v", e.name, out.NeedHandshake, err)
	}
}

// requireIdentityCheck runs n to a minute before due, where neither end has
// asked for a handshake, and two minutes on, in which the lower end low
// asks, and the pair replaces its channel.
func requireIdentityCheck(t *testing.T, n *linkSim, low *simEnd, due time.Time) {
	t.Helper()
	asked := len(low.asked)
	tag := low.l.Status().Tag
	n.run(due.Add(-time.Minute).Sub(n.now))
	if len(low.asked) != asked || low.l.Status().Seeking {
		t.Fatalf("a request before the identity check was due: %v, %s", low.asked[asked:], statusString(low.l.Status()))
	}
	n.run(3 * time.Minute)
	if len(low.asked) == asked || low.asked[asked].Before(due) || low.asked[asked].After(due.Add(time.Second)) {
		t.Fatalf("the lower end asked at %v, want at %v", low.asked[asked:], due)
	}
	if s := low.l.Status(); !n.common() || s.Tag == tag || s.Seeking {
		t.Fatalf("after the identity check: %s", n.describe())
	}
	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkReplaced) != 1 || e.count(LinkDown) != 0 {
			t.Fatalf("%s: events %v, want one replacement", e.name, e.events)
		}
	}
}

// The identity check runs on a clock before the zero time as on any other:
// the lower end asks for a new channel one IdentityInterval after it adopted
// the first, and the pair replaces its channel.
func TestLinkIdentityCheckBeforeTheZeroTime(t *testing.T) {
	start := time.Time{}.Add(-100 * time.Hour)
	n := inbandSimAt(t, start, nil)
	low, _ := n.lower()
	due := identityDueOf(low)
	if adopted := due.Add(-defaultIdentityInterval); adopted.Before(start) || adopted.After(start.Add(linkTimeout)) {
		t.Fatalf("the identity check is due at %v, want an hour after the adoption near %v", due, start)
	}
	requireIdentityCheck(t, n, low, due)
}

// An identity check that falls exactly on the zero time is made like any
// other: Wake reports it, as the earliest time after the zero time, and the
// Tick at that time asks for the new channel.
func TestLinkIdentityCheckAtTheZeroTime(t *testing.T) {
	// The time the lower end takes to adopt its first channel, which is the
	// same in every run of the simulation.
	first := time.Time{}.Add(-100 * time.Hour)
	probe := inbandSimAt(t, first, nil)
	low, _ := probe.lower()
	taken := identityDueOf(low).Add(-defaultIdentityInterval).Sub(first)
	n := inbandSimAt(t, time.Time{}.Add(-defaultIdentityInterval-taken), nil)
	low, _ = n.lower()
	if due := identityDueOf(low); !due.IsZero() {
		t.Fatalf("the identity check is due at %v, and the test needs it at the zero time", due)
	}
	if until := keyedUntilOf(low); !until.Equal(time.Time{}.Add(defaultMaxKeyAge - defaultIdentityInterval)) {
		t.Fatalf("the key age limit is at %v, so the channel was not adopted an hour before the zero time", until)
	}
	requireIdentityCheck(t, n, low, time.Time{})
}
