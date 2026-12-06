// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
)

// This file holds the tests of a Link whose channels rekey in-band: a Link
// with a Signer, its identity check, its escalations and its key age limit.

// inbandSim returns a simulation whose two Links have their identities as
// in-band signers, with change applied to the options of each where it is
// given, started and settled on a channel.
func inbandSim(t testing.TB, change func(LinkOptions) LinkOptions) *linkSim {
	t.Helper()
	n := newLinkSim(t)
	signWith(n, change)
	n.start()
	n.settleWithin("first channel", linkTimeout)
	return n
}

// signWith gives the Links that n boots their identities as in-band signers,
// and applies change to their options where it is given.
func signWith(n *linkSim, change func(LinkOptions) LinkOptions) {
	for _, e := range []*simEnd{n.a, n.b} {
		e.options = func(o LinkOptions) LinkOptions {
			o.Signer = e.party.id
			if change != nil {
				o = change(o)
			}
			return o
		}
	}
}

// talked is what the applications of the two ends sealed while talk ran:
// the texts each sealed, and the errors of the seals each was refused.
type talked struct {
	sealed  map[*simEnd][]string
	refused map[*simEnd][]error
}

// talk runs the simulation for d while the application of each end seals
// one record each step, each with a text of its own.
func (n *linkSim) talk(d, step time.Duration) talked {
	n.t.Helper()
	got := talked{sealed: map[*simEnd][]string{}, refused: map[*simEnd][]error{}}
	for end := n.now.Add(d); n.now.Before(end); {
		for _, e := range []*simEnd{n.a, n.b} {
			text := fmt.Sprintf("%s %d", e.name, n.seq)
			frame, err := e.l.Seal([]byte(text))
			if err != nil {
				got.refused[e] = append(got.refused[e], err)
				continue
			}
			got.sealed[e] = append(got.sealed[e], text)
			n.send(e, pathRecord, frame)
		}
		n.run(min(step, end.Sub(n.now)))
	}
	return got
}

// talkUntil talks in steps of step until done reports true, and fails if
// that takes longer than limit.
func (n *linkSim) talkUntil(what string, limit, step time.Duration, done func() bool) {
	n.t.Helper()
	for start := n.now; !done(); {
		if n.now.Sub(start) > limit {
			n.fatalf("%s: not within %v; %s; alice's events %v, bob's %v", what, limit, n.describe(), n.a.events, n.b.events)
		}
		n.talk(step, step)
	}
}

// initiatorOf returns the end that started the channel both ends hold, and
// the other.
func (n *linkSim) initiatorOf() (initiator, responder *simEnd) {
	n.t.Helper()
	if !n.common() {
		n.fatalf("the ends do not hold one channel: %s", n.describe())
	}
	if n.a.l.Status().Initiator {
		return n.a, n.b
	}
	return n.b, n.a
}

// channelOf returns the Channel of the channel e uses.
func channelOf(e *simEnd) (c *Channel) {
	withLock(e.l, func() { c = e.l.current.drv.ch })
	return c
}

// identityDueOf reads when the identity check of e's Link is due.
func identityDueOf(e *simEnd) (due time.Time) {
	withLock(e.l, func() { due = e.l.identityDue })
	return due
}

// isInband reports whether a frame of the record path is an in-band offer
// or answer of a Link.
func isInband(f *simFrame) bool {
	return f.kind == pathRecord && len(f.data) > ChannelTagSize &&
		(f.data[ChannelTagSize] == frameInbandOffer || f.data[ChannelTagSize] == frameInbandAnswer)
}

// isReply reports whether a frame of the record path is a Link's control
// frame carrying a reply.
func isReply(f *simFrame) bool {
	return f.kind == pathRecord && len(f.data) == ChannelTagSize+controlFrameSize &&
		f.data[ChannelTagSize] == frameControl && f.data[ChannelTagSize+1] == controlReply
}

// A Link with a Signer passes the in-band rekeys of its Driver through: two
// Links with the defaults that carry traffic complete one after two minutes,
// both report LinkInbandRekeyCompleted, and they seal and open in the next
// epoch. Each offer and answer is a Link frame of 6340 bytes. The schedule
// of rekeys and checks is each end's own, so the options digest does not
// cover it; whether a Link has a Signer it covers.
func TestLinkInbandRekeyPassesThrough(t *testing.T) {
	n := inbandSim(t, nil)
	var sizes []int
	n.sent = func(f *simFrame) {
		if isInband(f) {
			sizes = append(sizes, len(f.data))
		}
	}
	n.talk(3*time.Minute, time.Second)
	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkInbandRekeyCompleted) == 0 || e.count(LinkInbandRekeyAborted) != 0 || e.count(LinkDown) != 0 || e.count(LinkReplaced) != 0 {
			t.Fatalf("%s: events %v, want an in-band rekey completed and the channel kept", e.name, e.events)
		}
	}
	sa, sb := n.a.l.Status(), n.b.l.Status()
	if sa.Epoch == 0 || sa.Epoch != sb.Epoch || sa.ReceiveEpoch != sb.Epoch || sb.ReceiveEpoch != sa.Epoch {
		t.Fatalf("epochs after the in-band rekey: %+v and %+v", sa, sb)
	}
	if len(sizes) < 2 {
		t.Fatalf("%d in-band frames sent, want an offer and an answer at least", len(sizes))
	}
	for _, size := range sizes {
		if size != 6340 {
			t.Fatalf("an in-band frame of a Link is %d bytes, want 6340", size)
		}
	}
	n.exchange("after the in-band rekey")

	base := linkTestOptions(n.a.party, n.b.party)
	base.Signer = n.a.party.id
	for name, change := range map[string]func(*LinkOptions){
		"an identity interval":     func(o *LinkOptions) { o.IdentityInterval = 5 * time.Minute },
		"no identity check":        func(o *LinkOptions) { o.IdentityInterval = -1 },
		"a key age limit":          func(o *LinkOptions) { o.MaxKeyAge = 10 * time.Minute },
		"no key age limit":         func(o *LinkOptions) { o.MaxKeyAge = -1 },
		"a rekey interval":         func(o *LinkOptions) { o.Driver.RekeyInterval = time.Hour },
		"rekeys after few records": func(o *LinkOptions) { o.Driver.RekeyAfterRecords = 3 },
		"another signer":           func(o *LinkOptions) { o.Signer = n.b.party.id },
	} {
		o := base
		change(&o)
		if o.Digest() != base.Digest() {
			t.Errorf("%s changes the options digest", name)
		}
	}
	without := base
	without.Signer = nil
	if without.Digest() == base.Digest() {
		t.Fatal("options with a Signer and without one have one digest")
	}
	if without.Digest() != linkTestOptions(n.a.party, n.b.party).Digest() {
		t.Fatal("options without a Signer do not have the digest of the same options")
	}
}

// Two Links of which one has a Signer and the other not refuse each other's
// handshakes for their options, and neither holds a channel.
func TestLinkOptionsMismatchWhenOnlyOneEndSigns(t *testing.T) {
	n := newLinkSim(t)
	n.a.options = func(o LinkOptions) LinkOptions {
		o.Signer = n.a.party.id
		return o
	}
	n.start()
	n.run(3 * linkTimeout)
	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkOptionsMismatch) == 0 || e.l.Status().Up {
			t.Fatalf("%s: events %v, status %s; want the options mismatch reported and no channel", e.name, e.events, statusString(e.l.Status()))
		}
	}
}

// NewLink checks RekeyInterval as NewDriver does, refuses a Signer that is
// not the Local identity's and a Channel.Signer, and fills in the defaults
// of the identity check and the key age limit for a Link with a Signer
// only.
func TestNewLinkChecksItsInbandOptions(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xb2), newLinkParty(t, "bob", 0xa1)
	signed := linkTestOptions(alice, bob)
	signed.Signer = alice.id
	for name, change := range map[string]func(*LinkOptions){
		"a negative rekey interval":               func(o *LinkOptions) { o.Signer, o.Driver.RekeyInterval = nil, -time.Nanosecond },
		"a negative rekey interval with a signer": func(o *LinkOptions) { o.Driver.RekeyInterval = -time.Minute },
		"the peer's identity as the signer":       func(o *LinkOptions) { o.Signer = bob.id },
		"a signer of the channel options":         func(o *LinkOptions) { o.Channel.Signer = alice.id },
		"a signer of the channel options only":    func(o *LinkOptions) { o.Signer, o.Channel.Signer = nil, alice.id },
	} {
		o := signed
		change(&o)
		if l, err := NewLink(o); !errors.Is(err, ake.ErrUsage) {
			l.Zero()
			t.Errorf("%s: NewLink = %v, want an error wrapping ake.ErrUsage", name, err)
		}
	}
	for _, c := range []struct {
		name                  string
		signer                ake.InbandSigner
		identity, age         time.Duration
		wantIdentity, wantAge time.Duration
	}{
		{"the defaults", alice.id, 0, 0, time.Hour, 2 * time.Hour},
		{"both off", alice.id, -1, -time.Hour, 0, 0},
		{"both set", alice.id, 3 * time.Minute, 7 * time.Minute, 3 * time.Minute, 7 * time.Minute},
		{"no signer", nil, 3 * time.Minute, 7 * time.Minute, 0, 0},
	} {
		o := signed
		o.Signer, o.IdentityInterval, o.MaxKeyAge = c.signer, c.identity, c.age
		l, err := NewLink(o)
		if err != nil {
			t.Fatalf("%s: NewLink: %v", c.name, err)
		}
		if l.identityInterval != c.wantIdentity || l.maxKeyAge != c.wantAge {
			t.Errorf("%s: the identity check every %v and the key age limit %v, want %v and %v", c.name, l.identityInterval, l.maxKeyAge, c.wantIdentity, c.wantAge)
		}
		l.Zero()
	}
}

// The events of the in-band path have names of their own, after the ones a
// Link had before them, so that a name stored by a program without them
// reads back as it was.
func TestLinkEventNamesInband(t *testing.T) {
	for _, c := range []struct {
		event LinkEvent
		name  string
	}{
		{LinkInbandRekeyCompleted, "in-band rekey completed"},
		{LinkInbandRekeyAborted, "in-band rekey aborted"},
	} {
		if c.event <= LinkRecovered || c.event.String() != c.name {
			t.Errorf("LinkEvent %d is %q, want %q after LinkRecovered", uint8(c.event), c.event, c.name)
		}
		var got LinkEvent
		if err := got.UnmarshalText([]byte(c.name)); err != nil || got != c.event {
			t.Errorf("%q reads back as %v, %v", c.name, got, err)
		}
	}
}

// Hostile in-band frames cost no signature verification and no X25519 or
// ML-KEM work unless their admission tag is that of the channel in use: one
// of another length, one for a tag the Link does not hold, and one for a
// candidate or the Link's own attempt are dropped as they arrive. A Link
// without a Signer drops them all as frames of a kind it does not know.
func TestLinkInbandFramesCostNoPublicKeyWork(t *testing.T) {
	work := countInbandWork(t)
	for _, signs := range []bool{false, true} {
		t.Run(fmt.Sprintf("signer %v", signs), func(t *testing.T) {
			n := newLinkSim(t)
			if signs {
				signWith(n, nil)
			}
			n.start()
			n.settleWithin("first channel", linkTimeout)
			victim, peer := n.a, n.b
			// A handshake of the peer's makes a candidate, and the victim's
			// application asks for an attempt of its own.
			session, h := newLinkHandshake(t, peer.party, victim.party, PurposeNewChannel, ChannelTag{}, victim.l.optDigest)
			session.Zero()
			pending, err := h.accept()
			if err != nil {
				t.Fatal(err)
			}
			if _, consumed, err := victim.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext); !consumed || err != nil {
				t.Fatalf("AcceptHandshake: %v, %v", consumed, err)
			}
			n.answers = func(*simEnd) bool { return false }
			n.rebuild(victim)
			n.tick(victim)
			n.starts(victim)
			var candidate, attempt ChannelTag
			withLock(victim.l, func() {
				candidate = victim.l.candidates[0].tag
				attempt = victim.l.attempt.tag
			})
			current := victim.l.Status().Tag
			unknown := ChannelTag{0xee, 1, 2, 3, 4, 5, 6, 7}
			size := ChannelTagSize + inbandDriverFrameSize
			for _, kind := range []byte{frameInbandOffer, frameInbandAnswer} {
				for _, c := range []struct {
					name string
					tag  ChannelTag
					size int
				}{
					{"for the channel in use", current, size},
					{"one byte short", current, size - 1},
					{"one byte long", current, size + 1},
					{"for a tag the Link does not hold", unknown, size},
					{"for a candidate", candidate, size},
					{"for the attempt", attempt, size},
				} {
					frame := make([]byte, c.size)
					copy(frame, c.tag[:])
					frame[ChannelTagSize] = kind
					for i := ChannelTagSize + 1; i < len(frame); i++ {
						frame[i] = byte(i)
					}
					verifications, publicKey := work.verifications.Load(), work.publicKey.Load()
					out, err := victim.l.Receive(n.now, frame)
					if err != nil {
						t.Fatalf("kind %#x %s: Receive: %v", kind, c.name, err)
					}
					if work.verifications.Load() != verifications || work.publicKey.Load() != publicKey {
						t.Fatalf("kind %#x %s: %d verifications and %d public-key operations", kind, c.name,
							work.verifications.Load()-verifications, work.publicKey.Load()-publicKey)
					}
					if out.Opened || out.Delivered || len(out.Events) != 0 {
						t.Fatalf("kind %#x %s: opened %v, delivered %v, events %v", kind, c.name, out.Opened, out.Delivered, out.Events)
					}
					if !signs && c.tag == current && !errors.Is(out.Dropped, ErrMalformed) {
						t.Fatalf("kind %#x %s, without a signer: dropped for %v, want ErrMalformed", kind, c.name, out.Dropped)
					}
					if (c.tag == candidate || c.tag == attempt) && !errors.Is(out.Dropped, ErrMalformed) {
						t.Fatalf("kind %#x %s: dropped for %v, want ErrMalformed", kind, c.name, out.Dropped)
					}
					// Without a signer, what a Link without in-band rekeys
					// says of a kind it does not know.
					if !signs && c.size == size && (c.tag == current || c.tag == candidate) && !strings.Contains(out.Dropped.Error(), "unknown frame kind") {
						t.Fatalf("kind %#x %s, without a signer: dropped for %v, want an unknown frame kind", kind, c.name, out.Dropped)
					}
					n.handle(victim, out)
				}
			}
		})
	}
}

// requireArrived fails unless every record either application sealed in the
// talks given arrived at the other end, and none was refused.
func requireArrived(t *testing.T, n *linkSim, talks ...talked) {
	t.Helper()
	for _, e := range []*simEnd{n.a, n.b} {
		for _, got := range talks {
			if len(got.refused[e]) != 0 {
				t.Fatalf("%s: seals refused: %v", e.name, got.refused[e])
			}
			for _, text := range got.sealed[e] {
				if !slices.Contains(e.peer.delivered, text) {
					t.Fatalf("%q, which %s sealed, did not arrive; %s", text, e.name, n.describe())
				}
			}
		}
	}
}

// With a Signer, the Link of the endpoint whose identity key is the lower
// one asks for a new channel once the channel it adopted is IdentityInterval
// old, an hour by default, and the other end, whose own check would come a
// quarter of an hour later, does not ask: the new channel replaces the one
// it would ask about. The new channel
// is built beside the one in use, both ends report LinkReplaced, and on a
// path that loses nothing but takes its time, every record either
// application sealed arrives: the records sealed on the replaced channel
// after the peer moved are opened on it, which each end keeps for one
// rekey timeout.
func TestLinkIdentityCheckRequestsHandshake(t *testing.T) {
	n := inbandSim(t, nil)
	n.delayToA, n.delayToB = 150*time.Millisecond, 150*time.Millisecond
	low, high := n.lower()
	due := identityDueOf(low)
	if due.IsZero() || !identityDueOf(high).After(due) {
		t.Fatalf("the identity check is due at %v at the lower end and at %v at the higher, want the lower first", due, identityDueOf(high))
	}
	if adopted := due.Add(-time.Hour); adopted.After(n.now) || adopted.Before(n.now.Add(-linkTimeout)) {
		t.Fatalf("the identity check is due %v after the settled pair, want an hour after the adoption", due.Sub(n.now))
	}
	askedLow, askedHigh := len(low.asked), len(high.asked)
	tag := low.l.Status().Tag
	before := n.talk(due.Add(-time.Minute).Sub(n.now), time.Minute)
	if len(low.asked) != askedLow || len(high.asked) != askedHigh {
		t.Fatalf("a request before the identity check was due: %v and %v", low.asked[askedLow:], high.asked[askedHigh:])
	}
	after := n.talk(2*time.Minute, time.Second)
	if len(high.asked) != askedHigh {
		t.Fatalf("the higher end asked for a handshake at %v", high.asked[askedHigh:])
	}
	if len(low.asked) == askedLow || !low.asked[askedLow].Equal(due) {
		t.Fatalf("the lower end asked at %v, want at %v", low.asked[askedLow:], due)
	}
	sa, sb := n.a.l.Status(), n.b.l.Status()
	if !n.common() || sa.Tag == tag || sa.Seeking || sb.Seeking {
		t.Fatalf("after the identity check: %s", n.describe())
	}
	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkReplaced) != 1 || e.count(LinkDown) != 0 {
			t.Fatalf("%s: events %v, want one replacement", e.name, e.events)
		}
	}
	requireArrived(t, n, before, after)
	// The next check is due an hour after the new channel's adoption.
	if next := identityDueOf(low); !next.After(due) {
		t.Fatalf("the next identity check is due at %v, before the first at %v", next, due)
	}
}

// Where the endpoint with the lower identity key cannot start a handshake,
// the other one asks for a new channel a quarter of an interval after the
// first would have, and the channel is replaced within 1.25 identity
// intervals.
func TestLinkIdentityCheckFallsBackToTheHigherEnd(t *testing.T) {
	n := inbandSim(t, nil)
	low, high := n.lower()
	low.canInitiate = false
	tag := low.l.Status().Tag
	due := identityDueOf(high)
	if want := identityDueOf(low).Add(15 * time.Minute); due.Before(want.Add(-linkTimeout)) || due.After(want.Add(linkTimeout)) {
		t.Fatalf("the higher end's check is due %v after the lower end's, want a quarter of an hour", due.Sub(identityDueOf(low)))
	}
	asked := len(high.asked)
	n.run(due.Add(-time.Second).Sub(n.now))
	if len(high.asked) != asked {
		t.Fatalf("the higher end asked before its check was due: %v", high.asked[asked:])
	}
	n.run(linkTimeout)
	if len(high.asked) == asked || !high.asked[asked].Equal(due) {
		t.Fatalf("the higher end asked at %v, want at %v", high.asked[asked:], due)
	}
	n.settleWithin("the higher end's identity check", 15*linkTimeout)
	if low.l.Status().Tag == tag {
		t.Fatal("the identity check did not replace the channel")
	}
}

// The seek of the identity check is not ended by a probe of the current
// channel that passes: that the channel answers says nothing of the identity
// keys. NeedHandshake stands, repeated, until a new channel replaces the
// current one. That holds also where a probe that failed began the seek just
// before the check was due, a seek that a probe which passes would end, as it
// does where the identity check is off.
func TestLinkIdentityCheckOutlivesAPassingProbe(t *testing.T) {
	for _, check := range []bool{true, false} {
		t.Run(fmt.Sprintf("identity check %v", check), func(t *testing.T) {
			n := newLinkSim(t)
			signWith(n, func(o LinkOptions) LinkOptions {
				o.IdentityInterval = time.Hour
				if !check {
					o.IdentityInterval = -1
				}
				return o
			})
			n.start()
			n.settleWithin("first channel", linkTimeout)
			low, _ := n.lower()
			due := n.now.Add(time.Hour)
			if check {
				due = identityDueOf(low)
			}
			n.run(due.Add(-time.Minute).Sub(n.now))
			cut := true
			n.fate = func(*simFrame) (bool, time.Duration) { return cut, 0 }
			n.answers = func(*simEnd) bool { return false }
			if _, err := n.probe(low); err != nil {
				t.Fatal(err)
			}
			n.run(linkTimeout)
			if low.count(LinkStalled) != 1 || !low.l.Status().Seeking {
				t.Fatalf("the probe over the cut path: events %v, %s", low.events, statusString(low.l.Status()))
			}
			n.run(due.Add(time.Second).Sub(n.now))
			cut = false
			n.run(max(low.l.Status().ProbeAfter.Sub(n.now), 0))
			if _, err := n.probe(low); err != nil {
				t.Fatal(err)
			}
			n.run(time.Second)
			if !check {
				if low.count(LinkRecovered) != 1 || low.l.Status().Seeking {
					t.Fatalf("without the identity check the probe that passed did not end the seek: events %v, %s", low.events, statusString(low.l.Status()))
				}
				return
			}
			if low.count(LinkRecovered) != 0 || !low.l.Status().Seeking {
				t.Fatalf("the probe that passed ended the seek of the identity check: events %v, %s", low.events, statusString(low.l.Status()))
			}
			asked := len(low.asked)
			n.run(2 * linkTimeout)
			if len(low.asked) == asked {
				t.Fatal("the request of the identity check was not repeated")
			}
			tag := low.l.Status().Tag
			n.answers = nil
			n.settleWithin("the application answers the identity check", 15*linkTimeout)
			if low.l.Status().Tag == tag || low.count(LinkReplaced) != 1 {
				t.Fatalf("the identity check did not replace the channel: events %v, %s", low.events, n.describe())
			}
		})
	}
}

// Three rekeys from handshakes that abort in a row have a Link with a Signer
// seek a new channel beside the one in use, which goes on carrying the
// traffic: each abort is LinkRekeyAborted, no LinkDown comes, NeedHandshake
// is raised, and once a handshake gets through the new channel replaces the
// old one, with no record lost on a path that loses nothing else. A Link
// without a Signer reports all three as aborted and does not seek.
func TestLinkEscalatesAfterThreeAborts(t *testing.T) {
	for _, signs := range []bool{true, false} {
		t.Run(fmt.Sprintf("signer %v", signs), func(t *testing.T) {
			n := newLinkSim(t)
			if signs {
				signWith(n, nil)
			}
			n.start()
			n.settleWithin("first channel", linkTimeout)
			n.delayToA, n.delayToB = 150*time.Millisecond, 150*time.Millisecond
			initiator, _ := n.initiatorOf()
			tag := initiator.l.Status().Tag
			drop := true
			n.fate = func(f *simFrame) (bool, time.Duration) {
				return drop && f.from == initiator && f.kind == pathHandshake, 0
			}
			asked := len(initiator.asked)
			var talks []talked
			for range 3 {
				if err := n.rekey(); err != nil {
					t.Fatal(err)
				}
				talks = append(talks, n.talk(linkTimeout+linkResend, time.Second))
			}
			s := initiator.l.Status()
			if initiator.count(LinkRekeyAborted) != 3 || initiator.count(LinkDown) != 0 || !s.Up || s.Tag != tag {
				t.Fatalf("three aborts in a row: events %v, %s", initiator.events, statusString(s))
			}
			if !signs {
				if s.Seeking || len(initiator.asked) != asked {
					t.Fatalf("without a signer: %s, requests %v", statusString(s), initiator.asked[asked:])
				}
				return
			}
			if !s.Seeking || len(initiator.asked) == asked {
				t.Fatalf("three aborts in a row did not have the Link seek: %s, requests %v", statusString(s), initiator.asked[asked:])
			}
			n.exchange("beside the escalation")
			drop = false
			n.talkUntil("the new channel", 15*linkTimeout, time.Second, func() bool {
				return initiator.count(LinkReplaced) != 0 && initiator.peer.count(LinkReplaced) != 0
			})
			talks = append(talks, n.talk(2*linkTimeout, time.Second))
			for _, e := range []*simEnd{n.a, n.b} {
				if e.count(LinkDown) != 0 || e.count(LinkReplaced) != 1 {
					t.Fatalf("%s: events %v, want one replacement and no channel given up", e.name, e.events)
				}
			}
			if initiator.l.Status().Tag == tag {
				t.Fatal("the pair is on the channel the escalation replaces")
			}
			requireArrived(t, n, talks...)
		})
	}
}

// The aborts that escalate are counted in a row over both kinds: two in-band
// aborts and one of a rekey from a handshake have the Link seek a new channel
// beside the one in use, and so do three in-band aborts, while an in-band
// rekey that completes between them starts the count again. No abort gives
// the channel up.
func TestLinkAbortCountMixedKinds(t *testing.T) {
	for _, c := range []struct {
		name            string
		inbandAborts    int
		success, shaken bool
		escalates       bool
	}{
		{"two in-band and one handshake abort", 2, false, true, true},
		{"three in-band aborts", 3, false, false, true},
		{"an in-band success in between", 2, true, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := inbandSim(t, nil)
			// The requests stand unanswered, so that a seek shows.
			n.answers = func(*simEnd) bool { return false }
			initiator, _ := n.initiatorOf()
			asked := len(initiator.asked)
			keyedUntil := func() (until time.Time) {
				withLock(initiator.l, func() { until = initiator.l.keyedUntil })
				return until
			}
			keyed := keyedUntil()
			dropOffers, dropShakes := true, false
			n.fate = func(f *simFrame) (bool, time.Duration) {
				if f.from != initiator {
					return false, 0
				}
				offer := f.kind == pathRecord && len(f.data) > ChannelTagSize && f.data[ChannelTagSize] == frameInbandOffer
				return (dropOffers && offer) || (dropShakes && f.kind == pathHandshake), 0
			}
			aborts := min(c.inbandAborts, 2)
			n.talkUntil("in-band aborts", 15*time.Minute, time.Second, func() bool {
				return initiator.count(LinkInbandRekeyAborted) >= aborts
			})
			if initiator.l.Status().Seeking || len(initiator.asked) != asked {
				t.Fatalf("two aborts had the Link seek: requests %v", initiator.asked[asked:])
			}
			// An aborted rekey gives the keys no new age.
			if !keyedUntil().Equal(keyed) {
				t.Fatalf("the aborts moved the key age limit from %v to %v", keyed, keyedUntil())
			}
			if c.inbandAborts == 3 {
				n.talkUntil("the third in-band abort", 5*time.Minute, time.Second, func() bool {
					return initiator.count(LinkInbandRekeyAborted) == 3
				})
			}
			if c.success {
				dropOffers = false
				n.talkUntil("an in-band rekey", 5*time.Minute, time.Second, func() bool {
					return initiator.count(LinkInbandRekeyCompleted) != 0
				})
			}
			if c.shaken {
				dropShakes = true
				if err := n.rekey(); err != nil {
					t.Fatal(err)
				}
				n.talk(linkTimeout+linkResend, time.Second)
			}
			s := initiator.l.Status()
			if escalated := s.Seeking && len(initiator.asked) > asked; escalated != c.escalates {
				t.Fatalf("events %v, %s, requests %v; want a seek: %v", initiator.events, statusString(s), initiator.asked[asked:], c.escalates)
			}
			if !s.Up || initiator.count(LinkDown) != 0 {
				t.Fatalf("events %v, %s; want the channel kept", initiator.events, statusString(s))
			}
			if c.shaken && initiator.count(LinkRekeyAborted) != 1 {
				t.Fatalf("events %v, want the handshake rekey aborted", initiator.events)
			}
			if _, err := initiator.l.Seal([]byte("still sealing")); err != nil {
				t.Fatalf("Seal after the aborts: %v", err)
			}
		})
	}
}

// A reply to a rekey from a handshake that names its attempt and does not
// verify has a Link seek nothing, with a Signer or without: the reply is
// dropped and the rekey goes on waiting. A forged reply that the genuine one
// follows leaves the rekey to complete. Forged replies with no genuine one,
// one or a hundred while one rekey waits, cost nothing but the check of each
// against the confirmation, and the rekey aborts at its timeout, once: the
// channel stays in use, the Link asks for no handshake, and with a Signer
// the abort counts as one of the aborts in a row, as any abort does.
func TestLinkFailedReplyDoesNotEscalate(t *testing.T) {
	work := countInbandWork(t)
	for _, c := range []struct {
		name    string
		signs   bool
		genuine bool // the genuine reply follows the forged one
		forged  int  // forgeries given directly, the genuine reply lost
	}{
		{"forged replies and no genuine one", true, false, 0},
		{"a forged reply and then the genuine one", true, true, 0},
		{"a hundred forgeries", true, false, 100},
		{"without a signer", false, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newLinkSim(t)
			if c.signs {
				signWith(n, nil)
			}
			n.start()
			n.settleWithin("first channel", linkTimeout)
			initiator, responder := n.initiatorOf()
			tag := initiator.l.Status().Tag
			var reply []byte
			n.fate = func(f *simFrame) (bool, time.Duration) {
				if f.from != responder || !isReply(f) {
					return false, 0
				}
				if reply == nil {
					reply = bytes.Clone(f.data)
				}
				if c.forged > 0 {
					return true, 0
				}
				genuine := bytes.Clone(f.data)
				f.data = flipped(f.data, -1)
				if c.genuine {
					n.inject(&simFrame{from: f.from, to: f.to, kind: f.kind, data: genuine}, 10*time.Millisecond)
				}
				return false, 0
			}
			n.answers = func(*simEnd) bool { return false }
			asked := len(initiator.asked)
			if err := n.rekey(); err != nil {
				t.Fatal(err)
			}
			n.run(linkResend / 2)
			if reply == nil {
				t.Fatal("no reply was sent")
			}
			verifications, publicKey := work.verifications.Load(), work.publicKey.Load()
			for i := range c.forged {
				forged := bytes.Clone(reply)
				forged[len(forged)-1-i%RekeyConfirmationSize/2] ^= byte(i) | 1
				n.receive(initiator, forged)
			}
			if work.verifications.Load() != verifications || work.publicKey.Load() != publicKey {
				t.Fatal("forged replies cost signature or public-key work")
			}
			if s := initiator.l.Status(); s.Seeking || len(initiator.asked) != asked {
				t.Fatalf("a reply that did not verify had the Link seek before the rekey aborted: %s", statusString(s))
			}
			n.run(linkTimeout)
			s := initiator.l.Status()
			if c.genuine {
				if initiator.count(LinkRekeyCompleted) != 1 || s.Seeking || len(initiator.asked) != asked {
					t.Fatalf("the genuine reply after a forged one: events %v, %s", initiator.events, statusString(s))
				}
				return
			}
			if initiator.count(LinkRekeyAborted) != 1 || !s.Up || s.Tag != tag {
				t.Fatalf("events %v, %s; want the rekey aborted once and the channel kept", initiator.events, statusString(s))
			}
			if s.Seeking || len(initiator.asked) != asked || initiator.count(LinkReplaced) != 0 || initiator.count(LinkDown) != 0 {
				t.Fatalf("a rekey that aborted after replies that did not verify had the Link seek: %s, requests %v, events %v",
					statusString(s), initiator.asked[asked:], initiator.events)
			}
			// One abort, counted once where aborts are counted.
			drv := driverOf(initiator)
			drv.mu.Lock()
			aborts := drv.aborts
			drv.mu.Unlock()
			want := 0
			if c.signs {
				want = 1
			}
			if aborts != want {
				t.Fatalf("the Driver counts %d aborts in a row after the one rekey that aborted, want %d", aborts, want)
			}
		})
	}
}

// An in-band transition whose responder has not followed RekeyTimeout after
// the initiator activated it ends the channel at the initiator, as a rekey
// from a handshake does, and the Link asks for a new one at once.
func TestLinkInbandFollowTimeoutRebuilds(t *testing.T) {
	n := inbandSim(t, nil)
	initiator, _ := n.initiatorOf()
	tag := initiator.l.Status().Tag
	lose := true
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if _, _, word, _, ok := recordHeader(f.data); lose && ok && f.from == initiator && word&^(1<<31) >= 1 {
			return true, 0
		}
		return false, 0
	}
	n.talkUntil("the in-band activation", 5*time.Minute, time.Second, func() bool {
		return initiator.l.Status().Epoch == 1
	})
	activated := n.now
	n.talkUntil("the follow timeout", linkTimeout+3*linkResend, time.Second, func() bool {
		return initiator.count(LinkDown) != 0
	})
	if waited := n.now.Sub(activated); waited < linkTimeout-linkResend {
		t.Fatalf("the channel ended %v after the activation, before the rekey timeout", waited)
	}
	// The simulation holds the Tick that ended the channel to asking for a
	// handshake at once (tick).
	if initiator.count(LinkInbandRekeyCompleted) != 0 || initiator.count(LinkDown) != 1 {
		t.Fatalf("after the follow timeout: events %v, %s", initiator.events, statusString(initiator.l.Status()))
	}
	lose = false
	n.settleWithin("after the follow timeout", 15*linkTimeout)
	if initiator.l.Status().Tag == tag {
		t.Fatal("the pair is on the channel the follow timeout ended")
	}
	n.exchange("after the follow timeout")
}

// keyAgedOf reads whether the key age limit stops the Seal of e's Link. A
// test of an idle pair reads it in place of a Seal that works, since an
// application record would make an in-band rekey due, which gives the keys
// a new age.
func keyAgedOf(e *simEnd) (aged bool) {
	withLock(e.l, func() { aged = e.l.keyAged })
	return aged
}

// With a Signer, a channel whose keys no rekey has replaced for MaxKeyAge,
// two hours by default, refuses Seal with ErrKeyAge at both ends from the
// Tick at that time, and both Links ask for a new channel and go on asking
// until they have one. Then Seal works again.
func TestLinkMaxKeyAgeFailsClosed(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	})
	start := n.now
	n.answers = func(*simEnd) bool { return false }
	n.run(start.Add(2*time.Hour - linkTimeout - time.Minute).Sub(n.now))
	asked := map[*simEnd]int{}
	for _, e := range []*simEnd{n.a, n.b} {
		if keyAgedOf(e) || e.l.Status().Seeking {
			t.Fatalf("%s before the key age limit: %s", e.name, statusString(e.l.Status()))
		}
		asked[e] = len(e.asked)
	}
	n.run(start.Add(2*time.Hour + time.Second).Sub(n.now))
	for _, e := range []*simEnd{n.a, n.b} {
		_, err := e.l.Seal([]byte("too old"))
		if !errors.Is(err, ErrKeyAge) || !errors.Is(err, ErrLinkState) {
			t.Fatalf("%s past the key age limit: Seal = %v, want ErrKeyAge", e.name, err)
		}
		if _, _, err := e.l.SealNumbered([]byte("too old")); !errors.Is(err, ErrKeyAge) {
			t.Fatalf("%s past the key age limit: SealNumbered = %v, want ErrKeyAge", e.name, err)
		}
		if s := e.l.Status(); !s.Up || !s.Seeking || len(e.asked) == asked[e] {
			t.Fatalf("%s past the key age limit: %s, requests %v", e.name, statusString(s), e.asked)
		}
		asked[e] = len(e.asked)
	}
	n.run(10 * time.Minute)
	for _, e := range []*simEnd{n.a, n.b} {
		if _, err := e.l.Seal([]byte("still too old")); !errors.Is(err, ErrKeyAge) || len(e.asked) == asked[e] {
			t.Fatalf("%s ten minutes later: Seal = %v, %d requests since", e.name, err, len(e.asked)-asked[e])
		}
	}
	n.answers = nil
	n.settleWithin("the applications answer", 15*linkTimeout)
	n.exchange("on the new channel")
}

// A negative MaxKeyAge turns the limit off, and a Link without a Signer has
// neither the limit nor the identity check, whatever its options say.
func TestLinkMaxKeyAgeDisabled(t *testing.T) {
	for _, c := range []struct {
		name   string
		signs  bool
		change func(LinkOptions) LinkOptions
	}{
		{"off", true, func(o LinkOptions) LinkOptions {
			o.MaxKeyAge, o.IdentityInterval = -1, -1
			return o
		}},
		{"without a signer", false, func(o LinkOptions) LinkOptions {
			o.MaxKeyAge, o.IdentityInterval = time.Minute, time.Minute
			return o
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newLinkSim(t)
			if c.signs {
				signWith(n, c.change)
			} else {
				n.a.options, n.b.options = c.change, c.change
			}
			n.start()
			n.settleWithin("first channel", linkTimeout)
			tag := n.a.l.Status().Tag
			asked := map[*simEnd]int{n.a: len(n.a.asked), n.b: len(n.b.asked)}
			n.run(3 * time.Hour)
			for _, e := range []*simEnd{n.a, n.b} {
				if _, err := e.l.Seal([]byte("old keys")); err != nil {
					t.Fatalf("%s: Seal = %v", e.name, err)
				}
				if s := e.l.Status(); s.Seeking || s.Tag != tag || len(e.asked) != asked[e] {
					t.Fatalf("%s: %s, requests %v", e.name, statusString(s), e.asked)
				}
			}
			n.exchange("after three hours")
		})
	}
}

// A rekey that this endpoint completes, of either kind, gives the channel's
// keys a new age: with in-band rekeys every two minutes of traffic the limit
// is never reached, and a rekey from a handshake moves it two hours on.
func TestLinkMaxKeyAgeResetByInbandRekey(t *testing.T) {
	t.Run("in-band", func(t *testing.T) {
		n := inbandSim(t, func(o LinkOptions) LinkOptions {
			o.IdentityInterval = -1
			return o
		})
		asked := map[*simEnd]int{n.a: len(n.a.asked), n.b: len(n.b.asked)}
		got := n.talk(2*time.Hour+30*time.Minute, 20*time.Second)
		for _, e := range []*simEnd{n.a, n.b} {
			if len(got.refused[e]) != 0 || e.l.Status().Seeking || len(e.asked) != asked[e] || e.count(LinkReplaced) != 0 {
				t.Fatalf("%s: refused %v, events %v, %s", e.name, got.refused[e], e.events, statusString(e.l.Status()))
			}
			if completed := e.count(LinkInbandRekeyCompleted); completed < 60 {
				t.Fatalf("%s completed %d in-band rekeys in two and a half hours", e.name, completed)
			}
		}
	})
	t.Run("from a handshake", func(t *testing.T) {
		n := inbandSim(t, func(o LinkOptions) LinkOptions {
			o.IdentityInterval = -1
			return o
		})
		start := n.now
		n.run(start.Add(time.Hour + 50*time.Minute).Sub(n.now))
		if err := n.rekey(); err != nil {
			t.Fatal(err)
		}
		rekeyed := n.now
		n.run(time.Minute)
		n.answers = func(*simEnd) bool { return false }
		n.run(start.Add(2*time.Hour + 10*time.Minute).Sub(n.now))
		for _, e := range []*simEnd{n.a, n.b} {
			if e.count(LinkRekeyCompleted) != 1 {
				t.Fatalf("%s: events %v, want the rekey completed", e.name, e.events)
			}
			if keyAgedOf(e) || e.l.Status().Seeking {
				t.Fatalf("%s two hours after the channel and twenty minutes after the rekey: %s", e.name, statusString(e.l.Status()))
			}
		}
		n.run(rekeyed.Add(2*time.Hour + time.Minute).Sub(n.now))
		for _, e := range []*simEnd{n.a, n.b} {
			if _, err := e.l.Seal([]byte("rekeyed long ago")); !errors.Is(err, ErrKeyAge) {
				t.Fatalf("%s two hours after the rekey: Seal = %v, want ErrKeyAge", e.name, err)
			}
		}
	})
}

// A party that holds the channel state of both ends, their admission keys
// among it, and neither identity key cannot split the pair. The offers and
// answers it makes carry tags that verify and are dropped at the
// signature, after one verification each and no X25519 or ML-KEM work, and
// change nothing; the genuine in-band rekey completes, and afterwards the
// keys the party holds open nothing of the new epoch.
func TestLinkHolderCannotSplit(t *testing.T) {
	work := countInbandWork(t)
	n := inbandSim(t, nil)
	n.delayToA, n.delayToB = 200*time.Millisecond, 200*time.Millisecond
	initiator, responder := n.initiatorOf()
	tag := initiator.l.Status().Tag
	ci, cr := channelOf(initiator), channelOf(responder)
	holdsI, holdsR := holderOf(t, ci), holderOf(t, cr)
	var offer, answer []byte
	n.sent = func(f *simFrame) {
		switch {
		case !isInband(f):
		case f.data[ChannelTagSize] == frameInbandOffer && offer == nil:
			offer = bytes.Clone(f.data[ChannelTagSize:])
		case f.data[ChannelTagSize] == frameInbandAnswer && answer == nil:
			answer = bytes.Clone(f.data[ChannelTagSize:])
		}
	}
	forge := func(to *simEnd, c *Channel, genuine []byte, holder *Channel, label string) {
		t.Helper()
		for i, data := range [][]byte{{1}, bytes.Repeat([]byte{0x5a}, 40)} {
			frame := frameFor(tag, holderFrame(genuine, data, holder, label))
			c.rekeyMu.Lock()
			before := rekeyStateOf(c)
			c.rekeyMu.Unlock()
			var keyed time.Time
			withLock(to.l, func() { keyed = to.l.keyedUntil })
			verifications, publicKey := work.verifications.Load(), work.publicKey.Load()
			out := n.receive(to, frame)
			// A signature that fails gives the keys no new age.
			withLock(to.l, func() {
				if !to.l.keyedUntil.Equal(keyed) {
					t.Errorf("forgery %d moved %s's key age limit", i, to.name)
				}
			})
			if !errors.Is(out.Dropped, ErrInbandSignature) || len(out.Send) != 0 || len(out.Events) != 0 {
				t.Fatalf("forgery %d to %s: dropped for %v, %d frames, events %v", i, to.name, out.Dropped, len(out.Send), out.Events)
			}
			if work.verifications.Load()-verifications != 1 || work.publicKey.Load() != publicKey {
				t.Fatalf("forgery %d to %s: %d verifications and %d public-key operations, want 1 and none", i, to.name,
					work.verifications.Load()-verifications, work.publicKey.Load()-publicKey)
			}
			c.rekeyMu.Lock()
			after := rekeyStateOf(c)
			c.rekeyMu.Unlock()
			if after != before {
				t.Fatalf("forgery %d changed %s's channel", i, to.name)
			}
		}
	}
	n.talkUntil("the offer", 5*time.Minute, 100*time.Millisecond, func() bool { return offer != nil })
	forge(responder, cr, offer, holdsI, inbandOfferLabel)
	n.talkUntil("the answer", time.Minute, 50*time.Millisecond, func() bool { return answer != nil })
	forge(initiator, ci, answer, holdsR, inbandAnswerLabel)
	n.talkUntil("the in-band rekey", time.Minute, time.Second, func() bool {
		return initiator.count(LinkInbandRekeyCompleted) != 0 && responder.count(LinkInbandRekeyCompleted) != 0
	})
	if n.a.l.Status().Tag != tag || n.a.l.Status().Epoch != 1 || n.b.l.Status().Epoch != 1 {
		t.Fatalf("after the genuine in-band rekey: %s", n.describe())
	}
	for _, c := range []struct {
		holder, channel *Channel
	}{{holdsI, ci}, {holdsR, cr}} {
		c.channel.rekeyMu.Lock()
		same := c.holder.admitKey == c.channel.admitKey || c.holder.rekeySecret == c.channel.rekeySecret
		c.channel.rekeyMu.Unlock()
		if same {
			t.Fatal("the party's copy holds the admission key or the rekey secret of the new epoch")
		}
	}
	frame, err := initiator.l.Seal([]byte("after the rekey"))
	if err != nil {
		t.Fatal(err)
	}
	var aad []byte
	withLock(initiator.l, func() { aad = initiator.l.current.drv.aad })
	if _, err := holdsR.Open(frame[ChannelTagSize+1:], aad); err == nil {
		t.Fatal("the party's copy of the responder's keys opens a record of the new epoch")
	}
	n.send(initiator, pathRecord, frame)
	n.run(time.Second)
	if !slices.Contains(responder.delivered, "after the rekey") {
		t.Fatal("the responder did not open the record of the new epoch")
	}
}

// A party that drops every in-band frame and every handshake can stop the
// rekeys of a pair, and no more: the initiator's in-band attempts abort, the
// third in a row has its Link seek a new channel beside the one in use,
// which goes on carrying the traffic; both ends seal on it until its keys
// are MaxKeyAge old, and are refused from then on, asking for a new channel.
// Once the party lets frames through, the pair settles on a new channel.
func TestLinkHolderBlockingEscalates(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	})
	start := n.now
	initiator, responder := n.initiatorOf()
	block := true
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return block && (f.kind == pathHandshake || isInband(f)), 0
	}
	asked := len(initiator.asked)
	n.talkUntil("the escalation", 20*time.Minute, 10*time.Second, func() bool {
		return initiator.count(LinkInbandRekeyAborted) == 3
	})
	if s := initiator.l.Status(); !s.Up || !s.Seeking || len(initiator.asked) == asked || initiator.count(LinkDown) != 0 {
		t.Fatalf("the initiator after the escalation: events %v, %s, requests %v", initiator.events, statusString(s), initiator.asked[asked:])
	}
	if s := responder.l.Status(); !s.Up || s.Seeking {
		t.Fatalf("the responder after the initiator's escalation: %s", statusString(s))
	}
	got := n.talk(start.Add(2*time.Hour-2*linkTimeout).Sub(n.now), 10*time.Second)
	requireArrived(t, n, got)
	n.talk(start.Add(2*time.Hour+time.Minute).Sub(n.now), 10*time.Second)
	for _, e := range []*simEnd{initiator, responder} {
		if _, err := e.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) || !e.l.Status().Seeking || e.count(LinkDown) != 0 {
			t.Fatalf("%s past the key age limit: Seal = %v, %s, events %v", e.name, err, statusString(e.l.Status()), e.events)
		}
	}
	block = false
	n.settleWithin("once the party lets frames through", 15*linkTimeout)
	n.exchange("after the blocking")
}

// A responder that restarts in the middle of an in-band rekey, its reply on
// the way, leaves the initiator with a transition no one follows: the pair
// settles on a new channel all the same, through the restarted end's own
// handshake or the initiator's follow timeout, whichever comes first.
func TestLinkInbandPeerRestartRebuilds(t *testing.T) {
	n := inbandSim(t, nil)
	n.delayToA, n.delayToB = 200*time.Millisecond, 200*time.Millisecond
	_, responder := n.initiatorOf()
	tag := responder.l.Status().Tag
	replied := false
	n.sent = func(f *simFrame) {
		if f.from == responder && isReply(f) {
			replied = true
		}
	}
	n.talkUntil("the responder's reply", 5*time.Minute, 100*time.Millisecond, func() bool { return replied })
	n.sent = nil
	n.boot(responder)
	n.settleWithin("after the responder restarted", 15*linkTimeout)
	if n.a.l.Status().Tag == tag {
		t.Fatal("the pair is on the channel the responder lost")
	}
	n.exchange("after the restart")
}

// The channel a Link builds has the instance identifier that the vector's
// independent implementation derives from the channel's epoch-0 root, which
// is the root the responder's salt gives and not the Link's root export,
// and both ends of the channel have it.
func TestLinkChannelInstanceKnownAnswer(t *testing.T) {
	vector := loadFramingKAT(t)
	binding := decodeKATArray48(t, vector.Binding)
	link := vector.Link
	alice, bob := newLinkParty(t, "alice", 0xb2), newLinkParty(t, "bob", 0xa1)
	opts := linkTestOptions(alice, bob)
	opts.Signer = alice.id
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	for _, role := range []ake.SessionRole{ake.RoleInitiator, ake.RoleResponder} {
		d, err := l.saltedDriver(&linkBase{key: decodeKATArray32(t, link.LinkRoot), role: role, binding: binding}, decodeKATBytes(t, link.Salt))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Zero)
		if d.ch.signing == nil || !d.inband {
			t.Fatalf("role %v: the channel of a Link with a Signer has no in-band signer", role)
		}
		assertKATBytes(t, "channel instance identifier", d.ch.instanceID[:], link.ChannelInstance)
	}
	root := decodeKATArray32(t, link.LinkRoot)
	var unsalted [32]byte
	if err := deriveChannelInstanceID(&root, binding, &unsalted); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(decodeKATBytes(t, link.ChannelInstance), unsalted[:]) {
		t.Fatal("the vector's instance identifier is that of the unsalted root export")
	}
}

// inbandHookSigner is an in-band signer that runs offering before it signs
// an offer, where it is set.
type inbandHookSigner struct {
	*ake.Identity
	offering *func()
}

func (s inbandHookSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if f := *s.offering; f != nil {
		f()
	}
	return s.Identity.SignInbandOffer(ctx, binding, instance, offer)
}

// A record that opened in a Receive whose Driver became unusable while the
// call had an offer signed is delivered all the same, and the Link gives the
// channel up and asks for a new one.
func TestLinkDeliversTheRecordOfADriverThatFailedWhileSigning(t *testing.T) {
	n := newLinkSim(t)
	var offering func()
	for _, e := range []*simEnd{n.a, n.b} {
		e.options = func(o LinkOptions) LinkOptions {
			o.Signer = inbandHookSigner{Identity: e.party.id, offering: &offering}
			o.Driver.RekeyAfterRecords = 1
			return o
		}
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	initiator, responder := n.initiatorOf()
	tag := initiator.l.Status().Tag
	var drv *Driver
	withLock(initiator.l, func() { drv = initiator.l.current.drv })
	offering = func() { drv.Zero() }
	frame, pos, err := responder.l.SealNumbered([]byte("the last record"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := initiator.l.Receive(n.now, frame)
	offering = nil
	if err != nil {
		t.Fatal(err)
	}
	if !out.Delivered || string(out.Plaintext) != "the last record" || !out.Opened || out.OpenedAt != pos || out.Dropped != nil {
		t.Fatalf("delivered %v %q, opened %v at %+v, dropped %v; want the record delivered at %+v", out.Delivered, out.Plaintext, out.Opened, out.OpenedAt, out.Dropped, pos)
	}
	if !slices.Contains(out.Events, LinkDown) || initiator.l.Status().Up || !initiator.l.Status().Seeking {
		t.Fatalf("events %v, %s; want the channel given up", out.Events, statusString(initiator.l.Status()))
	}
	n.handle(initiator, out)
	n.settleWithin("after the Driver failed", 15*linkTimeout)
	if n.a.l.Status().Tag == tag {
		t.Fatal("the pair is on the channel whose Driver failed")
	}
}

// blockingSigner is an in-band signer that holds each offer it is asked to
// sign while hold is set, until release is closed or its context ends, and
// says so on entered.
type blockingSigner struct {
	*ake.Identity
	hold    *atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (s blockingSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if s.hold.Load() {
		s.entered <- struct{}{}
		select {
		case <-s.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.Identity.SignInbandOffer(ctx, binding, instance, offer)
}

// returnsWithin runs f and fails the test if it does not return within ten
// seconds of real time.
func returnsWithin(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s waited for the signer", what)
	}
}

// A signer that waits holds up no call of the Link but the one that has it
// sign: while the initiator's Tick, or its Receive of a record that makes a
// rekey due, waits in the signer, Seal, the Receive of another record,
// Status, Wake and Zero return at once. Released, the rekey completes;
// after Zero the waiting call returns ErrClosed.
func TestLinkSignerDoesNotBlockTheLink(t *testing.T) {
	for _, c := range []struct {
		name   string
		inTick bool
		zero   bool
	}{
		{"inside Tick, released", true, false},
		{"inside Tick, zeroed", true, true},
		{"inside Receive, released", false, false},
		{"inside Receive, zeroed", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			hold := new(atomic.Bool)
			entered, release := make(chan struct{}, 1), make(chan struct{})
			n := newLinkSim(t)
			for _, e := range []*simEnd{n.a, n.b} {
				e.options = func(o LinkOptions) LinkOptions {
					o.Signer = blockingSigner{Identity: e.party.id, hold: hold, entered: entered, release: release}
					o.Driver.RekeyAfterRecords = 1
					return o
				}
			}
			n.start()
			n.settleWithin("first channel", linkTimeout)
			initiator, responder := n.initiatorOf()
			now := n.now
			hold.Store(true)
			type result struct {
				out LinkOutput
				err error
			}
			done := make(chan result, 1)
			if c.inTick {
				if _, err := initiator.l.Seal([]byte("makes a rekey due")); err != nil {
					t.Fatal(err)
				}
				go func() {
					out, err := initiator.l.Tick(now)
					done <- result{out, err}
				}()
			} else {
				frame, err := responder.l.Seal([]byte("makes a rekey due"))
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					out, err := initiator.l.Receive(now, frame)
					done <- result{out, err}
				}()
			}
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the signer was not called")
			}
			returnsWithin(t, "Seal", func() {
				if _, err := initiator.l.Seal([]byte("beside the signer")); err != nil {
					t.Errorf("Seal beside the signer: %v", err)
				}
			})
			frame, err := responder.l.Seal([]byte("arrives beside the signer"))
			if err != nil {
				t.Fatal(err)
			}
			returnsWithin(t, "Receive", func() {
				out, err := initiator.l.Receive(now, frame)
				if err != nil || !out.Delivered || string(out.Plaintext) != "arrives beside the signer" {
					t.Errorf("Receive beside the signer: delivered %v %q, dropped %v, %v", out.Delivered, out.Plaintext, out.Dropped, err)
				}
			})
			returnsWithin(t, "Status and Wake", func() {
				if s := initiator.l.Status(); !s.Up || !s.Rekeying {
					t.Errorf("status beside the signer: %s, rekeying %v", statusString(s), s.Rekeying)
				}
				initiator.l.Wake()
			})
			if c.zero {
				returnsWithin(t, "Zero", initiator.l.Zero)
				select {
				case r := <-done:
					if !errors.Is(r.err, ErrClosed) {
						t.Fatalf("the call that waited for the signer returned %v after Zero, want ErrClosed", r.err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the call that waited for the signer did not return after Zero")
				}
				return
			}
			hold.Store(false)
			close(release)
			var r result
			select {
			case r = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("the call that waited for the signer did not return once released")
			}
			if r.err != nil {
				t.Fatal(r.err)
			}
			n.handle(initiator, r.out)
			n.talkUntil("the in-band rekey", time.Minute, time.Second, func() bool {
				return initiator.count(LinkInbandRekeyCompleted) != 0 && responder.count(LinkInbandRekeyCompleted) != 0
			})
		})
	}
}

// The key age limit is applied by every call that is given the time, not
// only by Tick: a Receive past the limit has the next Seal refused.
func TestLinkMaxKeyAgeAppliedByEveryTimedCall(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval = -1
		return o
	})
	e := n.a
	var until time.Time
	withLock(e.l, func() { until = e.l.keyedUntil })
	n.run(until.Add(-time.Second).Sub(n.now))
	if keyAgedOf(e) {
		t.Fatal("the limit applied before its time")
	}
	if _, err := e.l.Receive(until.Add(time.Second), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) || !e.l.Status().Seeking {
		t.Fatalf("Seal after a Receive past the limit: %v, %s", err, statusString(e.l.Status()))
	}
}

// A rekey that completes ends a seek that only the key age limit began, and
// Seal works again; a seek that the identity check began, before or after
// the limit asked, goes on.
func TestLinkKeyAgeSeekEndsWithARekey(t *testing.T) {
	for _, c := range []struct {
		name          string
		identity, age time.Duration
		ends          bool
	}{
		{"the key age limit alone", -1, 30 * time.Minute, true},
		{"the limit, then the identity check", 45 * time.Minute, 30 * time.Minute, false},
		{"the identity check, then the limit", 20 * time.Minute, 30 * time.Minute, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := inbandSim(t, func(o LinkOptions) LinkOptions {
				o.IdentityInterval, o.MaxKeyAge = c.identity, c.age
				return o
			})
			n.answers = func(*simEnd) bool { return false }
			low, _ := n.lower()
			n.run(50 * time.Minute)
			if !keyAgedOf(low) || !low.l.Status().Seeking {
				t.Fatalf("past the limit: aged %v, %s", keyAgedOf(low), statusString(low.l.Status()))
			}
			if err := n.rekey(); err != nil {
				t.Fatal(err)
			}
			n.run(time.Second)
			if low.count(LinkRekeyCompleted) != 1 || keyAgedOf(low) {
				t.Fatalf("after the rekey: events %v, aged %v", low.events, keyAgedOf(low))
			}
			if seeking := low.l.Status().Seeking; seeking == c.ends {
				t.Fatalf("after the rekey the Link seeks: %v, want %v", seeking, !c.ends)
			}
			if _, err := low.l.Seal([]byte("new keys")); err != nil {
				t.Fatalf("Seal after the rekey: %v", err)
			}
		})
	}
}

// switchedSigner is an in-band signer whose offers fail while fail is set.
type switchedSigner struct {
	*ake.Identity
	fail *atomic.Bool
}

func (s switchedSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if s.fail.Load() {
		return nil, errors.New("the signer is not available")
	}
	return s.Identity.SignInbandOffer(ctx, binding, instance, offer)
}

// A record of application data that adopts the Link's own attempt, and makes
// an in-band rekey due whose signer fails, reports that abort with the
// adoption: LinkInbandRekeyAborted is among the events of that Receive.
func TestLinkAdoptionReportsTheInbandAbortItCaused(t *testing.T) {
	fail := new(atomic.Bool)
	n := newLinkSim(t)
	for _, e := range []*simEnd{n.a, n.b} {
		e.options = func(o LinkOptions) LinkOptions {
			o.Signer = switchedSigner{Identity: e.party.id, fail: fail}
			o.Driver.RekeyAfterRecords = 1
			return o
		}
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	low, high := n.lower()
	// The records the higher end seals on the new channel before its data,
	// its ready and its confirmation's echo, are lost, so that its data is
	// what adopts the lower end's attempt.
	var tag ChannelTag
	dropping := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from != high || f.kind != pathRecord || len(f.data) <= ChannelTagSize {
			return false, 0
		}
		if f.data[ChannelTagSize] == frameAnswer {
			copy(tag[:], f.data)
			dropping = true
			return false, 0
		}
		return dropping && bytes.Equal(f.data[:ChannelTagSize], tag[:]), 0
	}
	n.rebuild(low)
	n.run(linkResend / 2)
	if high.l.Status().Tag != tag || low.l.Status().Tag == tag {
		t.Fatalf("the higher end has not adopted the attempt alone: %s", n.describe())
	}
	dropping = false
	fail.Store(true)
	events := len(low.events)
	frame, err := high.l.Seal([]byte("adopts the attempt"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(high, pathRecord, frame)
	n.run(time.Millisecond)
	got := low.events[events:]
	if !slices.Contains(got, LinkReplaced) || !slices.Contains(got, LinkInbandRekeyAborted) || !slices.Contains(low.delivered, "adopts the attempt") {
		t.Fatalf("the record that adopted the attempt: events %v, delivered %v", got, low.delivered)
	}
}

// Options gives no signer back: it holds a private key. The digest of what
// Options returns is that of options without one, and a Link made from it
// needs the signer set again to have the digest of the first.
func TestLinkOptionsHoldNoSigner(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xb2), newLinkParty(t, "bob", 0xa1)
	opts := linkTestOptions(alice, bob)
	opts.Signer = alice.id
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	got := l.Options()
	if got.Signer != nil {
		t.Fatal("Options returned the signer")
	}
	if got.Digest() == opts.Digest() {
		t.Fatal("the options Options returned have the digest of options with a signer")
	}
	got.Signer = alice.id
	if got.Digest() != opts.Digest() {
		t.Fatal("the options Options returned, with the signer set again, have another digest")
	}
}

// The Tick that aborts a rekey from a handshake at its timeout also starts
// the in-band rekey that came due while that attempt stood: its output holds
// the end of the one and the offer of the other, and it leaves nothing due,
// so that an application which sets its timer from Wake is not called back
// at once.
func TestLinkTickStartsTheInbandRekeyDueAtAHandshakeRekeysTimeout(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.Driver.RekeyAfterRecords = 1
		return o
	})
	initiator, responder := n.initiatorOf()
	tag := initiator.l.Status().Tag
	now := n.now
	// A rekey from a handshake that the peer never hears of.
	session, _ := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	if _, err := initiator.l.StartRekey(now, session, tag, []byte("never arrives")); err != nil {
		session.Zero()
		t.Fatal(err)
	}
	if _, err := initiator.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	at := now.Add(linkTimeout)
	out, err := initiator.l.Tick(at)
	if err != nil {
		t.Fatal(err)
	}
	offers := 0
	for _, f := range out.Send {
		if len(f) == inbandLinkFrameSize && f[ChannelTagSize] == frameInbandOffer {
			offers++
		}
	}
	if !slices.Contains(out.Events, LinkRekeyAborted) || offers != 1 {
		t.Fatalf("the Tick at the rekey's timeout: events %v, %d in-band offers; want the rekey aborted and the in-band rekey that was due started", out.Events, offers)
	}
	if wake := initiator.l.Wake(); !wake.After(at) {
		t.Fatalf("after the Tick at %v, Wake is %v: the Tick left something due", at, wake)
	}
	if s := initiator.l.Status(); !s.Up || !s.Rekeying {
		t.Fatalf("after the Tick: %s, rekeying %v; want the in-band attempt under way", statusString(s), s.Rekeying)
	}
}

// The soak: six hours of simulated time over a path that loses one frame in
// twenty and reorders, with a thousand records a minute, both Links with a
// Signer. Every in-band rekey completes within one interval of traffic, no
// attempt aborts, no record is refused for the grace of old-epoch records,
// the losses reported are never more than what did not arrive, and no
// channel is ever given up: the only replacements are those of the hourly
// identity check. Under -short it runs half an hour of simulated time and
// does not skip, as AGENTS.md allows a test to cut its work.
func TestLinkInbandSoak(t *testing.T) {
	duration := 6 * time.Hour
	if testing.Short() {
		duration = 30 * time.Minute
	}
	n := inbandSim(t, nil)
	rng := rand.New(rand.NewPCG(7, 0x736f616b))
	n.fate = func(*simFrame) (bool, time.Duration) {
		if rng.IntN(20) == 0 {
			return true, 0
		}
		return false, time.Duration(rng.IntN(5)) * 40 * time.Millisecond
	}
	const every = 120 * time.Millisecond
	interval := defaultRekeyInterval + linkTimeout + 5*linkResend
	renewed := map[*simEnd]time.Time{n.a: n.now, n.b: n.now}
	seen := map[*simEnd]int{}
	sealed := map[*simEnd]int{}
	var lost map[*simEnd]uint64
	end := n.now.Add(duration)
	for n.now.Before(end) {
		got := n.talk(10*time.Second, every)
		for _, e := range []*simEnd{n.a, n.b} {
			sealed[e] += len(got.sealed[e])
			if len(got.refused[e]) != 0 {
				t.Fatalf("%s: seals refused: %v", e.name, got.refused[e][0])
			}
			for _, event := range e.events[seen[e]:] {
				switch event {
				case LinkInbandRekeyCompleted, LinkReplaced, LinkUp:
					renewed[e] = n.now
				case LinkInbandRekeyAborted, LinkDown, LinkRekeyAborted, LinkLossAnomaly:
					t.Fatalf("%s at %v: %v; events %v", e.name, n.now.Sub(end.Add(-duration)), event, e.events)
				}
			}
			seen[e] = len(e.events)
			if since := n.now.Sub(renewed[e]); since > interval {
				t.Fatalf("%s: no in-band rekey and no new channel for %v", e.name, since)
			}
		}
	}
	lost = map[*simEnd]uint64{n.a: n.a.lost, n.b: n.b.lost}
	for _, e := range []*simEnd{n.a, n.b} {
		if replaced := e.count(LinkReplaced); replaced > int(duration/time.Hour)+1 {
			t.Fatalf("%s: %d replacements in %v", e.name, replaced, duration)
		}
		if completed := e.count(LinkInbandRekeyCompleted); completed < int(duration/(3*time.Minute)) {
			t.Fatalf("%s: %d in-band rekeys in %v", e.name, completed, duration)
		}
		for _, dropped := range e.dropped {
			if errors.Is(dropped, ErrRekeyStalled) {
				t.Fatalf("%s refused a record for the grace of old-epoch records: %v", e.name, dropped)
			}
		}
		missing := sealed[e.peer] - len(e.delivered)
		if lost[e] > uint64(missing) {
			t.Fatalf("%s reports %d records lost, and %d of the %d its peer sealed did not arrive", e.name, lost[e], missing, sealed[e.peer])
		}
	}
	t.Logf("sealed %d and %d, delivered %d and %d, lost %d and %d, in-band rekeys %d, replacements %d",
		sealed[n.a], sealed[n.b], len(n.b.delivered), len(n.a.delivered), lost[n.b], lost[n.a],
		n.a.count(LinkInbandRekeyCompleted), n.a.count(LinkReplaced))
}
