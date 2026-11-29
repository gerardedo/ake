// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"testing"
	"time"

	"edo.dev/ake/record"
)

// newWakePair returns a LinkPair of two parties that trust each other and
// publish prekeys, advanced until it settles when settled is true and not
// advanced at all otherwise, so that its Links have never been ticked.
func newWakePair(t *testing.T, settled bool) *LinkPair {
	t.Helper()
	dir := NewDirectory()
	alice, bob := newTestParty(t, "alice", dir), newTestParty(t, "bob", dir)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*Party{alice, bob} {
		if err := p.Publish(8); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := NewLinkPair(alice, bob, "wake")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pair.Close)
	for step := 0; settled && !pair.Settled(); step++ {
		if step == 20 {
			t.Fatal("the pair did not settle")
		}
		pair.Advance(time.Second)
	}
	return pair
}

// A Delivery that no call has passed a time reports from Wake a time that
// is not zero and has passed, over a Link that has never been ticked and
// over one that has a channel alike. An application that runs Tick only for
// a Wake that is not zero and has come therefore runs the first Tick at
// once, with no flag of its own: over the new Link that Tick has the Link
// ask for a handshake, and over the Link with a channel the Delivery takes
// up the channel. After that call Wake is the Delivery's and its Link's
// next time.
func TestDeliveryWakeIsDueAtOnceBeforeItsFirstCall(t *testing.T) {
	for _, settled := range []bool{false, true} {
		pair := newWakePair(t, settled)
		now := pair.now
		d, err := NewDelivery(pair.first.link, DeliveryOptions{})
		if err != nil {
			t.Fatal(err)
		}
		wake := d.Wake()
		if wake.IsZero() || wake.After(now) {
			t.Fatalf("a channel %v: a new Delivery's Wake is %v at %v: want a time that is not zero and has passed", settled, wake, now)
		}
		out, err := d.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		if settled {
			if status := d.Status(); !d.up || status.Queued != 0 {
				t.Fatalf("the first Tick over a Link with a channel did not take up the channel: up %v, %+v", d.up, status)
			}
		} else if !out.Link.NeedHandshake || out.Link.Request == 0 {
			t.Fatalf("the first Tick over a new Link: NeedHandshake %v, Request %d: want the Link's first request", out.Link.NeedHandshake, out.Link.Request)
		}
		if after := d.Wake(); after.Equal(wake) || (!after.IsZero() && !after.After(now)) {
			t.Fatalf("a channel %v: after the first Tick Wake is %v at %v: want the next time of the Delivery and its Link, or none", settled, after, now)
		}
	}
}

// An end of a LinkPair keys its preparation of a handshake on the Request
// of the NeedHandshake that began it. While the fetch runs, a repeat of
// that request and a request the Link made since begin nothing and are
// counted as repeats, and the end keeps the Request that began the
// preparation, as the documentation of package record says to; when the
// fetch returns the preparation ends and the Request is cleared, so the
// next NeedHandshake begins one again.
func TestLinkPairKeysItsPreparationOnTheRequest(t *testing.T) {
	pair := newWakePair(t, true)
	pair.FetchDelay = [2]time.Duration{5 * time.Second, 5 * time.Second}
	e := pair.first
	ask := func(request uint64) {
		pair.handle(e, record.LinkOutput{NeedHandshake: true, Request: request})
	}
	ask(3)
	if e.request != 3 || e.repeats != 0 || !e.fetched.Equal(pair.now.Add(5*time.Second)) {
		t.Fatalf("after the first request: kept %d, %d repeats, fetch returns at %v", e.request, e.repeats, e.fetched)
	}
	ask(3)
	if e.request != 3 || e.repeats != 1 {
		t.Fatalf("after the request repeated: kept %d, %d repeats; want 3 and 1", e.request, e.repeats)
	}
	ask(4)
	if e.request != 3 || e.repeats != 2 {
		t.Fatalf("after a request made since: kept %d, %d repeats; want 3 and 2", e.request, e.repeats)
	}
	// The fetch returns. The Link holds its channel and does not seek, so
	// the status read stops the preparation, and the Request is cleared.
	stopped := e.stopped
	pair.prepare(e)
	if e.request != 0 || e.stopped != stopped+1 {
		t.Fatalf("after the fetch returned: kept %d, %d stopped; want none kept and one more stopped", e.request, e.stopped-stopped)
	}
	ask(5)
	if e.request != 5 || e.repeats != 2 {
		t.Fatalf("a request after the preparation ended: kept %d, %d repeats; want 5 kept and no repeat", e.request, e.repeats)
	}
}
