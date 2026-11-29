// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math"
	"reflect"
	"testing"
	"time"
)

// A Link that has not been ticked reports from Wake a time that has passed,
// the first instant after the zero time, whatever it holds: an application
// that sets its timer only from a Wake that is not zero runs the first Tick
// at once, and that Tick asks for the first handshake. A hint and a start
// before the first Tick leave it so. From the first Tick on, Wake reports
// the Link's timers, and a Tick leaves nothing due.
func TestLinkNotTickedReportsAWakeThatHasPassed(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	passed := time.Time{}.Add(time.Nanosecond)
	fresh := func() *Link {
		t.Helper()
		opts := linkTestOptions(alice, bob)
		opts.Rand = newStreamReader("not ticked")
		l, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Zero)
		return l
	}
	// The loop of an application that sets its timer only from a Wake that
	// is not zero, run once at now.
	timer := func(l *Link, now time.Time) (LinkOutput, bool) {
		t.Helper()
		wake := l.Wake()
		if wake.IsZero() || wake.After(now) {
			return LinkOutput{}, false
		}
		out, err := l.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		return out, true
	}

	now := linkStart
	l := fresh()
	if wake := l.Wake(); !wake.Equal(passed) {
		t.Fatalf("a new Link reports Wake %v, want the first instant after the zero time", wake)
	}
	out, ticked := timer(l, now)
	if !ticked || !out.NeedHandshake {
		t.Fatalf("an application that ticks on a Wake that is not zero and has come: ticked %v, a handshake asked for: %v", ticked, out.NeedHandshake)
	}
	wake := l.Wake()
	if wake.IsZero() || !wake.After(now) {
		t.Fatalf("after the first Tick Wake is %v from now, want the request's repeat, after now", wake.Sub(now))
	}
	if _, ticked := timer(l, now); ticked {
		t.Fatal("the first Tick left a Tick due")
	}

	// A hint and a start before the first Tick change nothing of that.
	l = fresh()
	if _, err := l.ReceiveHint(now); err != nil {
		t.Fatal(err)
	}
	if wake := l.Wake(); !wake.Equal(passed) {
		t.Fatalf("after a hint before the first Tick Wake is %v, want the first instant after the zero time", wake)
	}
	session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, l.optDigest)
	if _, err := l.StartChannel(now, session, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if wake := l.Wake(); !wake.Equal(passed) {
		t.Fatalf("after a start before the first Tick Wake is %v, want the first instant after the zero time", wake)
	}
	out, ticked = timer(l, now)
	if !ticked || out.NeedHandshake || len(out.SendHandshake) != 0 {
		t.Fatalf("the first Tick of a Link with an attempt just started: ticked %v, asks %v, %d handshakes sent", ticked, out.NeedHandshake, len(out.SendHandshake))
	}
	if wake := l.Wake(); !wake.Equal(now.Add(linkResend)) {
		t.Fatalf("after the first Tick Wake is %v from now, want the attempt's resend, %v", wake.Sub(now), linkResend)
	}

	// After Zero Wake is the zero time, ticked or not.
	l = fresh()
	l.Zero()
	if wake := l.Wake(); !wake.IsZero() {
		t.Fatalf("a Link zeroed before its first Tick reports Wake %v", wake)
	}
}

func TestLinkRequestExhaustionClosesTheLink(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	opts, current := l.Options(), l.current.drv.ch
	l.requestNumber = math.MaxUint64 - 1
	if _, err := l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{n.now, n.now.Add(l.ceiling() * 2)} {
		out, err := l.Tick(now)
		if err != nil || !out.NeedHandshake || out.Request != math.MaxUint64 {
			t.Fatalf("last request and its repeat: request %d, asked %v, err %v", out.Request, out.NeedHandshake, err)
		}
	}
	now := n.now.Add(l.ceiling() * 2)
	if _, err := l.ResetBackoff(now); err != nil {
		t.Fatal(err)
	}
	// Both ticks need a new number. One closes the Link under its lock,
	// and the other observes the closed state.
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			out, err := l.Tick(now)
			if !reflect.DeepEqual(out, LinkOutput{}) {
				t.Errorf("exhausted Tick returned output %+v", out)
			}
			errs <- err
		}()
	}
	first, second := <-errs, <-errs
	if !(first == ErrExhausted && second == ErrClosed || first == ErrClosed && second == ErrExhausted) {
		t.Fatalf("two ticks at exhaustion returned %v and %v", first, second)
	}
	if l.requestNumber != math.MaxUint64 || !l.Wake().IsZero() {
		t.Fatalf("closed Link: last number %d, wake %v", l.requestNumber, l.Wake())
	}
	requireChannelDestroyed(t, "channel at request exhaustion", current)
	if _, err := l.Rebuild(now); err != ErrClosed {
		t.Fatalf("Rebuild on exhausted Link returned %v", err)
	}
	replacement, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Zero()
	if out, err := replacement.Tick(now); err != nil || !out.NeedHandshake || out.Request != 1 {
		t.Fatalf("first request of replacement Link: %d, asked %v, err %v", out.Request, out.NeedHandshake, err)
	}
}

// LinkOutput.Request names the request NeedHandshake carries: every repeat
// of a request has its number, and a new request a number no request had
// before. A new request comes after the one before was answered, by
// CannotInitiate or by an attempt, and after ResetBackoff. Nothing else
// changes the number: not a hint that brings the repeat forward, not a
// frame that is dropped, not a refused Probe, not Rebuild on a Link that
// seeks. Request is zero in every output without NeedHandshake.
func TestLinkRequestNumberIsKeptByRepeatsAndChangedOnlyByANewRequest(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	opts := linkTestOptions(alice, bob)
	opts.Rand = newStreamReader("request numbers")
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	now := linkStart
	seen := map[uint64]bool{}
	// check holds what every output holds: a number only with a request. A
	// Link that holds no channel refuses Probe, and that is all it refuses
	// here.
	check := func(out LinkOutput, err error) LinkOutput {
		t.Helper()
		if err != nil && !errors.Is(err, ErrNoChannel) {
			t.Fatal(err)
		}
		if out.NeedHandshake != (out.Request != 0) {
			t.Fatalf("NeedHandshake %v with Request %d", out.NeedHandshake, out.Request)
		}
		return out
	}
	// next ticks at Wake until the Link asks, and returns the number.
	next := func(what string) uint64 {
		t.Helper()
		for range 100 {
			now = l.Wake()
			if out := check(l.Tick(now)); out.NeedHandshake {
				return out.Request
			}
		}
		t.Fatalf("%s: the Link asked for no handshake", what)
		return 0
	}
	fresh := func(what string, number uint64) uint64 {
		t.Helper()
		if seen[number] {
			t.Fatalf("%s carries Request %d, which an earlier request had", what, number)
		}
		seen[number] = true
		return number
	}
	// repeats holds that the next asks of the Link, with whatever the
	// inputs between them, all carry number.
	repeats := func(what string, number uint64, between func()) {
		t.Helper()
		for i := range 4 {
			between()
			if got := next(what); got != number {
				t.Fatalf("%s: repeat %d carries Request %d, want the request's %d", what, i+1, got, number)
			}
		}
	}

	out := check(l.Tick(now))
	if !out.NeedHandshake {
		t.Fatal("the first Tick asked for no handshake")
	}
	first := fresh("the first request", out.Request)
	repeats("the first request", first, func() {
		check(l.ReceiveHint(now))
		check(l.Receive(now, []byte{1, 2, 3}))
		check(l.Receive(now, make([]byte, ChannelTagSize+1+HeaderSize)))
		check(l.Probe(now))
		check(l.Rebuild(now))
		l.Status()
	})

	// CannotInitiate answers the request: the next one is another.
	check(l.CannotInitiate(now))
	second := fresh("the request after CannotInitiate", next("the request after CannotInitiate"))
	repeats("the request after CannotInitiate", second, func() {})

	// An attempt answers the request: the one after it is another.
	session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, l.optDigest)
	check(l.StartChannel(now, session, []byte("handshake")))
	third := fresh("the request after an attempt", next("the request after an attempt"))
	repeats("the request after an attempt", third, func() {})

	// ResetBackoff has the Link make its next request anew.
	check(l.ResetBackoff(now))
	if out = check(l.Tick(now)); !out.NeedHandshake {
		t.Fatal("the Tick after ResetBackoff asked for no handshake")
	}
	fourth := fresh("the request after ResetBackoff", out.Request)
	repeats("the request after ResetBackoff", fourth, func() {})
}
