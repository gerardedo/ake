// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"context"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// slowFetchEnd is an application whose fetch of the peer's bundle and
// one-time prekey takes time. It does what the package documentation says
// under "An application that cannot start at once", and nothing else: it
// keeps the Request of the NeedHandshake that begins a preparation, begins
// none on a NeedHandshake that finds one kept, reads Status just before it
// reserves the prekey, and clears what it keeps when the preparation ends,
// however it ends.
type slowFetchEnd struct {
	e *linkExampleEnd
	// fetch is how long a preparation takes before the prekey is reserved.
	fetch time.Duration
	// cannot: the application can start no handshake, and says so.
	cannot bool
	// keepsFlag has the Request kept for a preparation cleared only by a
	// call of StartChannel or CannotInitiate, and so kept where the status
	// read ends a preparation with neither.
	keepsFlag bool
	// says has the application call CannotInitiate and send the hint while
	// it prepares: at the NeedHandshake that begins the preparation
	// (saysOnce), or at that one and at every NeedHandshake that finds the
	// preparation running (saysAtEveryRequest).
	says int
	// loses is the number of hints this end sends that the path loses, the
	// first ones it sends.
	loses int

	// perRequest has the application break the rule of one preparation at
	// a time: it begins one at every NeedHandshake whose Request is not the
	// one it last began one for, whatever runs, and reserves its prekey
	// with no status read. It stands for an application that reads a new
	// Request as a reason to prepare, to compare with one that follows the
	// documentation.
	perRequest bool
	lastBegun  uint64
	others     []time.Time

	// preparing is the Request of the NeedHandshake that began the
	// preparation running, and zero while none runs.
	preparing uint64
	readyAt   time.Time

	ignored, stopped, reserved, started, refused, hinted int
	// repeats counts the NeedHandshakes ignored while a preparation ran
	// that carried the Request of that preparation.
	repeats int
}

const (
	saysOnce = iota + 1
	saysAtEveryRequest
)

func (a *slowFetchEnd) handle(now time.Time, out record.LinkOutput) {
	e := a.e
	e.events = append(e.events, out.Events...)
	e.peer.frames = append(e.peer.frames, out.Send...)
	e.peer.handshakes = append(e.peer.handshakes, out.SendHandshake...)
	if out.SendHint {
		a.hinted++
		if a.loses > 0 {
			a.loses--
		} else {
			e.peer.hints++
		}
	}
	if !out.NeedHandshake {
		return
	}
	if a.cannot {
		hint, err := e.link.CannotInitiate(now)
		if err != nil {
			panic(err)
		}
		a.handle(now, hint)
		return
	}
	// cannotYet says that no handshake is ready, which has the hint sent,
	// and leaves the preparation running.
	cannotYet := func() {
		hint, err := e.link.CannotInitiate(now)
		if err != nil {
			panic(err)
		}
		a.handle(now, hint)
	}
	if a.perRequest {
		if out.Request == a.lastBegun {
			a.ignored++
			a.repeats++
			return
		}
		a.lastBegun = out.Request
		a.others = append(a.others, now.Add(a.fetch))
		if a.says != 0 {
			cannotYet()
		}
		return
	}
	if a.preparing != 0 {
		// The request being answered, asked again, or one made since, which
		// the preparation answers.
		a.ignored++
		if out.Request == a.preparing {
			a.repeats++
		}
		if a.says == saysAtEveryRequest {
			cannotYet()
		}
		return
	}
	a.preparing, a.readyAt = out.Request, now.Add(a.fetch)
	if a.says != 0 {
		cannotYet()
	}
}

// finish ends the preparation whose fetch has returned.
func (a *slowFetchEnd) finish(now time.Time) {
	e, peer := a.e, a.e.peer
	if s := e.link.Status(); !a.perRequest && (!s.Seeking || s.Attempt || s.StartAfter.After(now)) {
		// The preparation ends here, with no call.
		a.stopped++
		if !a.keepsFlag {
			a.preparing = 0
		}
		return
	}
	verified, err := peer.bundle.Verify(ake.VerifyOptions{
		Context: linkExampleContext, ExpectedPartyID: peer.name, ExpectedIdentity: peer.identity.Public(),
		Now: linkExampleStart.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	reserved := peer.published[0]
	peer.published = peer.published[1:]
	a.reserved++
	otk, err := reserved.Verify(verified)
	if err != nil {
		panic(err)
	}
	session, initial, err := ake.Initiate(e.identity, verified, otk, ake.InitiateOptions{InitiatorID: e.name, AppInfo: linkExampleAppInfo})
	if err != nil {
		panic(err)
	}
	nonce, ciphertext, _, err := e.link.SealPurpose(session, record.PurposeNewChannel)
	if err != nil {
		panic(err)
	}
	*e.shakes = append(*e.shakes, linkExampleHandshake{initial, nonce, ciphertext})
	out, err := e.link.StartChannel(now, session, []byte{byte(len(*e.shakes) - 1)})
	a.preparing = 0
	if err != nil {
		session.Zero()
		a.refused++
		return
	}
	a.started++
	a.handle(now, out)
}

func (a *slowFetchEnd) accept(now time.Time, h linkExampleHandshake) {
	e := a.e
	digest, err := h.initial.Digest()
	if err != nil {
		return
	}
	out, err := e.link.OfferHandshake(now, digest, h.nonce, h.ciphertext)
	a.handle(now, out)
	if err != nil || out.Known {
		return
	}
	pending, err := ake.Accept(context.Background(), e.identity, e.spk, e.store, h.initial, ake.AcceptOptions{
		ExpectedInitiatorID: e.peer.name, ExpectedIdentity: e.peer.identity.Public(), ExpectedAppInfo: linkExampleAppInfo,
	})
	if err != nil {
		return
	}
	out, consumed, err := e.link.AcceptHandshake(now, pending, digest, h.nonce, h.ciphertext)
	if !consumed {
		pending.Zero()
	}
	if err == nil {
		a.handle(now, out)
	}
}

// step takes what arrived, runs the timer when it is due, and ends the
// preparation whose fetch has returned.
func (a *slowFetchEnd) step(now time.Time) {
	e := a.e
	frames, handshakes, hints := e.frames, e.handshakes, e.hints
	e.frames, e.handshakes, e.hints = nil, nil, 0
	for _, frame := range frames {
		out, err := e.link.Receive(now, frame)
		if err != nil {
			panic(err)
		}
		a.handle(now, out)
	}
	for _, name := range handshakes {
		a.accept(now, (*e.shakes)[name[0]])
	}
	for range hints {
		out, err := e.link.ReceiveHint(now)
		if err != nil {
			panic(err)
		}
		a.handle(now, out)
	}
	if wake := e.link.Wake(); !wake.IsZero() && !wake.After(now) {
		out, err := e.link.Tick(now)
		if err != nil {
			panic(err)
		}
		a.handle(now, out)
	}
	if a.preparing != 0 && !a.readyAt.IsZero() && !a.readyAt.After(now) {
		a.readyAt = time.Time{}
		a.finish(now)
	}
	for len(a.others) > 0 && !a.others[0].After(now) {
		a.others = a.others[1:]
		a.finish(now)
	}
}

// slowFetchRun steps both ends every 100 ms from now until they hold one
// channel with nothing in progress, or until limit has passed. It returns
// the time it stopped at and whether the pair settled.
func slowFetchRun(a, b *slowFetchEnd, now time.Time, limit time.Duration) (time.Time, bool) {
	idle := func(e *linkExampleEnd) bool {
		s := e.link.Status()
		return s.Up && !s.Seeking && !s.Attempt && !s.Confirming
	}
	for end := now.Add(limit); now.Before(end); {
		now = now.Add(100 * time.Millisecond)
		a.step(now)
		b.step(now)
		if idle(a.e) && idle(b.e) && a.e.link.Status().Tag == b.e.link.Status().Tag {
			return now, true
		}
	}
	return now, false
}

// An application that takes 20 seconds to fetch, and follows the package
// documentation to the letter, brings its pair back after the peer restarts
// unable to start a handshake. Its first preparation is one that the status
// read stops: the peer fetches faster, the pair's first channel is the
// peer's, and when the slower fetch returns the Link wants no channel, so
// the preparation ends with neither StartChannel nor CannotInitiate. The
// flag is cleared there, the NeedHandshake that follows the restart begins
// a preparation, and the pair settles.
//
// The same application with the flag kept until one of the two calls never
// prepares again: every NeedHandshake after the restart finds the flag set,
// and half an hour later the pair holds no channel in common.
func TestLinkSlowFetchClearsItsFlagWhenAPreparationEndsWithNoCall(t *testing.T) {
	const fetch = 20 * time.Second
	for _, keepsFlag := range []bool{false, true} {
		var shakes []linkExampleHandshake
		alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
		alice.peer, bob.peer = bob, alice
		alice.start()
		bob.start()
		a := &slowFetchEnd{e: alice, fetch: fetch, keepsFlag: keepsFlag}
		b := &slowFetchEnd{e: bob, fetch: fetch * 3 / 4}

		now, settled := slowFetchRun(a, b, linkExampleStart, 3*time.Minute)
		if !settled {
			t.Fatalf("flag kept %v: the pair did not settle on its first channel in three minutes", keepsFlag)
		}
		// Let the slower fetch return.
		for end := now.Add(fetch); now.Before(end); {
			now = now.Add(100 * time.Millisecond)
			a.step(now)
			b.step(now)
		}
		if a.stopped != 1 || a.started != 0 || a.reserved != 0 {
			t.Fatalf("flag kept %v: alice's status read stopped %d preparations, she reserved %d prekeys and started %d handshakes; want one stopped and nothing reserved: the test shows nothing otherwise",
				keepsFlag, a.stopped, a.reserved, a.started)
		}

		// Bob restarts and can start no handshake. Only alice can bring the
		// pair back.
		bob.start()
		b = &slowFetchEnd{e: bob, cannot: true}
		ignored := a.ignored
		restarted := now
		now, settled = slowFetchRun(a, b, now, 30*time.Minute)
		switch {
		case !keepsFlag && !settled:
			t.Errorf("an application that clears its flag when a preparation ends did not settle in half an hour after the peer restarted: alice ignored %d requests, reserved %d prekeys, started %d handshakes; %+v",
				a.ignored-ignored, a.reserved, a.started, alice.link.Status())
		case !keepsFlag && (now.Sub(restarted) > 2*time.Minute || a.reserved != 1 || a.started != 1 || a.refused != 0):
			t.Errorf("after the peer restarted the pair settled in %v with %d prekeys reserved, %d handshakes started and %d refused; want two minutes at most and one handshake, with no prekey spent for nothing",
				now.Sub(restarted), a.reserved, a.started, a.refused)
		case keepsFlag && (settled || a.ignored == ignored || a.reserved != 0):
			t.Errorf("an application that keeps its flag after the status read stopped a preparation: settled %v, %d requests ignored, %d prekeys reserved; want a pair that never settles, which is what the test above is compared with",
				settled, a.ignored-ignored, a.reserved)
		}
		t.Logf("flag kept %v: settled %v, %v after the restart; alice ignored %d requests", keepsFlag, settled, now.Sub(restarted), a.ignored-ignored)
		alice.link.Zero()
		bob.link.Zero()
	}
}

// An application that takes ninety seconds over each preparation, against a
// peer that can start no handshake, is asked again every second or two
// while it prepares. Every one of those NeedHandshakes carries the Request
// of the one that began the preparation: each is the same request, and the
// application that keys its preparation on the number begins no second
// one. It reserves one prekey and starts one handshake, which settles the
// pair.
func TestLinkSlowPreparationSeesEveryRepeatWithItsRequest(t *testing.T) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()
	a := &slowFetchEnd{e: alice, fetch: 90 * time.Second}
	b := &slowFetchEnd{e: bob, cannot: true}
	now, settled := slowFetchRun(a, b, linkExampleStart, 3*time.Minute)
	t.Logf("settled %v after %v; alice was asked %d times while she prepared, %d of them with the Request of the preparation", settled, now.Sub(linkExampleStart), a.ignored, a.repeats)
	if !settled {
		t.Fatalf("the pair did not settle in three minutes: %+v", alice.link.Status())
	}
	if a.ignored == 0 || a.repeats != a.ignored {
		t.Errorf("alice was asked %d times while she prepared, %d of them with the Request of the preparation; want every one, and some", a.ignored, a.repeats)
	}
	if a.reserved != 1 || a.started != 1 || a.refused != 0 {
		t.Errorf("alice reserved %d prekeys, started %d handshakes and had %d refused; want one, one and none", a.reserved, a.started, a.refused)
	}
}

// moreOneTimePreKeys has e publish n more one-time prekeys.
func moreOneTimePreKeys(e *linkExampleEnd, n int) {
	otks, err := e.identity.NewOneTimePreKeys(e.spk, n)
	if err != nil {
		panic(err)
	}
	for _, otk := range otks {
		e.store[otk.ID()] = otk
		e.published = append(e.published, otk.Public())
	}
}

// An endpoint restarts and takes ninety seconds over a preparation, and
// says at its start that it cannot start a handshake yet, which has the
// hint sent. Each CannotInitiate answers the request that stands, so the
// NeedHandshake after it carries a new Request while the preparation runs.
// An application that follows the documentation, one preparation at a time
// whatever the Request and a status read before the prekey is reserved,
// spends one prekey of the pair: the peer's handshake gives the pair its
// channel, and the slow preparation ends at the status read. One that
// begins a preparation at every new Request and reads no status reserves a
// prekey for each of them, for handshakes StartChannel refuses.
func TestLinkSlowPreparationThatSaysItCannotFirstReservesOnePrekey(t *testing.T) {
	const fetch = 90 * time.Second
	for _, perRequest := range []bool{false, true} {
		var shakes []linkExampleHandshake
		alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
		alice.peer, bob.peer = bob, alice
		alice.start()
		bob.start()
		moreOneTimePreKeys(alice, 16)
		moreOneTimePreKeys(bob, 16)
		a, b := &slowFetchEnd{e: alice}, &slowFetchEnd{e: bob}
		now, settled := slowFetchRun(a, b, linkExampleStart, 3*time.Minute)
		if !settled {
			t.Fatalf("per Request %v: the pair did not settle on its first channel in three minutes", perRequest)
		}
		bob.start()
		b = &slowFetchEnd{e: bob, fetch: fetch, says: saysOnce, perRequest: perRequest}
		reserved, restarted := a.reserved, now
		now, settled = slowFetchRun(a, b, now, 10*time.Minute)
		took := now.Sub(restarted)
		// Every preparation begun ends, whatever became of the pair.
		for end := now.Add(fetch + 3*time.Minute); now.Before(end); {
			now = now.Add(100 * time.Millisecond)
			a.step(now)
			b.step(now)
		}
		prekeys := a.reserved - reserved + b.reserved
		t.Logf("per Request %v: settled %v, %v after the restart; %d prekeys reserved, bob's StartChannel refused %d times, %d hints sent", perRequest, settled, took, prekeys, b.refused, b.hinted)
		switch {
		case !settled:
			t.Errorf("per Request %v: the pair did not settle in ten minutes after the restart", perRequest)
		case !perRequest && (prekeys != 1 || b.refused != 0 || a.refused != 0):
			t.Errorf("one preparation at a time: %d prekeys reserved and %d starts refused; want one prekey and none refused", prekeys, a.refused+b.refused)
		case perRequest && prekeys <= 1:
			t.Errorf("a preparation at every new Request reserved %d prekeys: the comparison shows nothing", prekeys)
		}
		alice.link.Zero()
		bob.link.Zero()
	}
}

// An endpoint that restarted and takes a minute to prepare its handshake
// says first that it cannot start one, so that its hint has the peer test
// the channel it still holds. The hint is one message that nothing
// authenticates and nothing repeats: where it is lost, the peer learns of
// the restart only from the handshake, a minute later. An application that
// says so again at every NeedHandshake that finds its preparation running
// has a hint sent each time, at the delays of its requests, and the peer
// acts on the first that arrives: it probes, the probe fails, and its own
// handshake gives the pair a channel before the slow preparation ends,
// which then ends at the status read with no prekey reserved. Either way
// the pair spends one one-time prekey and starts one handshake.
func TestLinkSlowApplicationMaySayItCannotAtEveryRequest(t *testing.T) {
	const fetch = time.Minute
	for _, c := range []struct {
		name        string
		says, loses int
		// The pair settles no earlier than least and no later than most
		// after the restart.
		least, most time.Duration
	}{
		{"said once, the hint arrives", saysOnce, 0, 0, 30 * time.Second},
		{"said once, the hint lost", saysOnce, 1, fetch, fetch + 30*time.Second},
		{"said at every request, the first hint lost", saysAtEveryRequest, 1, 0, 30 * time.Second},
		{"said at every request, the first three hints lost", saysAtEveryRequest, 3, 0, fetch - time.Second},
	} {
		var shakes []linkExampleHandshake
		alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
		alice.peer, bob.peer = bob, alice
		alice.start()
		bob.start()
		a, b := &slowFetchEnd{e: alice}, &slowFetchEnd{e: bob}
		now, settled := slowFetchRun(a, b, linkExampleStart, 3*time.Minute)
		if !settled {
			t.Fatalf("%s: the pair did not settle on its first channel in three minutes", c.name)
		}

		// Bob restarts, and his application takes a minute over a handshake.
		bob.start()
		b = &slowFetchEnd{e: bob, fetch: fetch, says: c.says, loses: c.loses}
		reserved, started, restarted := a.reserved, a.started, now
		now, settled = slowFetchRun(a, b, now, 10*time.Minute)
		took := now.Sub(restarted)
		// The slow preparation ends, whatever became of the pair meanwhile.
		for end := restarted.Add(fetch + 5*time.Second); now.Before(end); {
			now = now.Add(100 * time.Millisecond)
			a.step(now)
			b.step(now)
		}
		prekeys, handshakes := a.reserved-reserved+b.reserved, a.started-started+b.started
		t.Logf("%-52s settled %v after the restart; bob had %d hints sent, %d prekeys reserved, %d handshakes started", c.name, took, b.hinted, prekeys, handshakes)
		if !settled || took < c.least || took > c.most {
			t.Errorf("%s: settled %v, %v after the restart; want within %v to %v", c.name, settled, took, c.least, c.most)
		}
		if prekeys != 1 || handshakes != 1 || a.refused != 0 || b.refused != 0 {
			t.Errorf("%s: %d prekeys reserved, %d handshakes started, %d and %d refused; want one prekey, one handshake and none refused", c.name, prekeys, handshakes, a.refused, b.refused)
		}
		if c.says == saysOnce && b.hinted != 1 {
			t.Errorf("%s: bob had %d hints sent, want one", c.name, b.hinted)
		}
		if c.says == saysAtEveryRequest && b.hinted <= c.loses {
			t.Errorf("%s: bob had %d hints sent, want more than the %d the path lost", c.name, b.hinted, c.loses)
		}
		alice.link.Zero()
		bob.link.Zero()
	}
}
