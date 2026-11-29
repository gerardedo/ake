// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// The tests in this file hold sentences of SPEC.md and of the package
// documentation to what the implementation does, where the sentence states
// a number, a fraction or an order in words that no other test reads. Each
// value the sentence is compared with is taken from the implementation at
// the moment of the test: measured on a Channel, a Driver or a Link, or
// computed from the constants the Link uses.

// highestFirstRecord returns the highest sequence number that a Channel
// with the given MaxSkip opens as the first record of an epoch.
func highestFirstRecord(t *testing.T, maxSkip uint) int {
	t.Helper()
	options := ChannelOptions{ReplayWindow: 2 * maxSkip, MaxSkip: maxSkip}
	for number := 2 * int(maxSkip); number >= 0; number-- {
		a, b := testChannels(t, options, options)
		var record []byte
		for range number + 1 {
			sealed, err := a.Seal([]byte("x"), nil)
			if err != nil {
				t.Fatal(err)
			}
			record = sealed
		}
		_, err := b.Open(record, nil)
		if err == nil {
			return number
		}
		if !errors.Is(err, ErrTooFarAhead) {
			t.Fatalf("the record numbered %d as the first of its epoch, MaxSkip %d: %v", number, maxSkip, err)
		}
	}
	t.Fatalf("no record opens as the first of its epoch with MaxSkip %d", maxSkip)
	return 0
}

// repliesWithinOneResendInterval counts the replies a responder's Driver
// sends for one confirmation that arrives five times within one resend
// interval, the first arrival included.
func repliesWithinOneResendInterval(t *testing.T) int {
	t.Helper()
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := one(t, "StartRekey", started)
	replies := 0
	for i := range 5 {
		at := now.Add(time.Duration(i) * (testResend - time.Nanosecond) / 4)
		replies += len(receive(t, "confirmation", b, at, confirmation).Send)
	}
	if again := receive(t, "confirmation", b, now.Add(testResend), confirmation); len(again.Send) != 1 {
		t.Fatalf("a repeat one resend interval after the first reply drew %d frames, want the reply", len(again.Send))
	}
	return replies
}

// startRefusals returns the names of the errors with which a Link refuses
// a start, in the order of the three reasons rule 3 gives: an attempt is
// pending; the endpoint is not seeking; it is seeking, no request stands
// and the time of the next one has not come.
func startRefusals(t *testing.T) []string {
	t.Helper()
	name := func(err error) string {
		for _, known := range []struct {
			err  error
			name string
		}{{ErrAttemptPending, "ErrAttemptPending"}, {ErrNotSeeking, "ErrNotSeeking"}, {ErrStartEarly, "ErrStartEarly"}} {
			if errors.Is(err, known.err) {
				return known.name
			}
		}
		return fmt.Sprint(err)
	}
	start := func(n *linkSim, e *simEnd) string {
		t.Helper()
		session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		defer session.Zero()
		_, err := e.l.StartChannel(n.now, session, []byte("a start nobody asked for"))
		if err == nil {
			t.Fatalf("%s accepted a start in a state that refuses one: %s", e.name, statusString(e.l.Status()))
		}
		return name(err)
	}
	pending := newLinkSim(t)
	pending.capture()
	pending.start()
	if s := pending.a.l.Status(); !s.Attempt {
		t.Fatalf("after the start: %s", statusString(s))
	}
	names := []string{start(pending, pending.a)}

	settled := upLinkSim(t)
	if s := settled.a.l.Status(); s.Seeking || s.Attempt {
		t.Fatalf("a settled end: %s", statusString(s))
	}
	names = append(names, start(settled, settled.a))

	// The attempt ends unadopted: the endpoint seeks, no request stands,
	// and the next one waits the delay last drawn.
	early := pending
	early.now = linkStart.Add(linkTimeout)
	if out, err := early.a.l.Tick(early.now); err != nil || out.NeedHandshake {
		t.Fatalf("the Tick at the attempt's deadline: a request: %v, %v", out.NeedHandshake, err)
	}
	if s := early.a.l.Status(); !s.Seeking || s.Attempt || !s.StartAfter.After(early.now) {
		t.Fatalf("after the attempt ended unadopted: %s", statusString(s))
	}
	return append(names, start(early, early.a))
}

// recordsSealedBeforeStalled runs the traffic of the package
// documentation's measurement of a cut path: two applications that each
// seal one record a second, probe when no record of the peer's has opened
// for ten seconds, and seal nothing new once LinkStalled was raised. It
// cuts both directions and returns how many records one application sealed
// from the cut until it saw LinkStalled.
func recordsSealedBeforeStalled(t *testing.T) int {
	t.Helper()
	n := newLinkSim(t)
	n.delayToA, n.delayToB = 50*time.Millisecond, 50*time.Millisecond
	n.start()
	n.settleWithin("first channel", linkTimeout)
	type application struct {
		e          *simEnd
		opened     int
		lastOpened time.Time
		nextProbe  time.Time
		sealed     int
		stalled    bool
	}
	apps := []*application{{e: n.a}, {e: n.b}}
	for _, p := range apps {
		p.lastOpened, p.opened = n.now, p.e.opened
	}
	cut := false
	n.fate = func(*simFrame) (bool, time.Duration) { return cut, 0 }
	second := func() {
		for _, p := range apps {
			e := p.e
			if e.count(LinkStalled) != 0 {
				p.stalled = true
			}
			if e.opened != p.opened {
				p.opened, p.lastOpened = e.opened, n.now
			}
			if !p.stalled {
				frame, err := e.l.Seal([]byte("one a second"))
				if err != nil {
					t.Fatalf("%s seals: %v", e.name, err)
				}
				if cut {
					p.sealed++
				}
				n.send(e, pathRecord, frame)
			}
			if p.stalled || n.now.Before(p.nextProbe) || n.now.Sub(p.lastOpened) < 10*time.Second {
				continue
			}
			out, err := n.probes(e)
			if err != nil {
				t.Fatalf("%s probes after ten seconds of silence: %v", e.name, err)
			}
			p.nextProbe = n.now.Add(linkTimeout)
			n.handle(e, out)
		}
	}
	for end := n.now.Add(5 * time.Second); n.now.Before(end); n.run(time.Second) {
		second()
	}
	cut = true
	for end := n.now.Add(4 * linkTimeout); n.now.Before(end) && !(apps[0].stalled && apps[1].stalled); n.run(time.Second) {
		second()
	}
	if !apps[0].stalled || !apps[1].stalled || apps[0].sealed != apps[1].sealed {
		t.Fatalf("through the cut the applications sealed %d and %d records; stalled: %v and %v", apps[0].sealed, apps[1].sealed, apps[0].stalled, apps[1].stalled)
	}
	return apps[0].sealed
}

// wordsFor writes a small count as the documents do in a sentence.
func wordsFor(t *testing.T, n int) string {
	t.Helper()
	words := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}
	if n < 0 || n >= len(words) {
		t.Fatalf("no word for %d", n)
	}
	return words[n]
}

// SPEC.md sections 10, 12 and 13 state in words and in symbols what the
// first record of an epoch may be numbered, how often a repeated rekey
// confirmation is answered, how long after its start a handshake whose
// refusal was lost can be followed by the next request, and which error
// each of the three refusals of a start is. Each is what the
// implementation does.
func TestSpecificationWordsAreWhatTheImplementationDoes(t *testing.T) {
	const maxSkip = 5
	first := "`MaxSkip`"
	if got := highestFirstRecord(t, maxSkip); got != maxSkip {
		first = fmt.Sprintf("`MaxSkip %+d`", got-maxSkip)
	}
	times, found := map[int]string{1: "once", 2: "twice"}[repliesWithinOneResendInterval(t)]
	if !found {
		times = fmt.Sprintf("%d times", repliesWithinOneResendInterval(t))
	}
	checkStatedNumbers(t, "SPEC.md outside section 13", specOutsideTheLink(t), []statedNumber{
		{`the next expected sequence number is (\d+), so the record numbered (\x60[^\x60]+\x60) is accepted, the one after it is refused as too far ahead`,
			[]string{"0", first}},
		{`A repeat of the confirmation it last answered draws the reply again at most (\w+(?: times)?) per resend interval`,
			[]string{times}},
	})
	// An attempt whose refusal is lost lasts one rekey timeout, and the
	// next request waits the longest delay a request draws, one and a half
	// times the ceiling of the request step, from its end.
	const longest = 1 + linkBackoffCap + linkBackoffCap/2
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), []statedNumber{
		{`(?:can come|as far as) \x60(\d+) T\x60 after that handshake was started`, []string{decimal(longest)}},
		{`an attempt is pending; the endpoint is not seeking; or it is seeking, no request stands and the time of the next one has not come\. The implementation returns \x60(\w+)\x60, \x60(\w+)\x60 and \x60(\w+)\x60`,
			startRefusals(t)},
	})
}

// The package documentation states in words the share of MaxSkip that a
// Link's echoes take while the peer answers none, the delay a failed probe
// puts on the next one at its start and at its ceiling, and how many
// records an application seals between a cut of the path and LinkStalled
// in the measurement it describes. Each is what the implementation does.
func TestPackageDocumentationWordsAreWhatTheImplementationDoes(t *testing.T) {
	share, found := map[int]string{2: "half", 4: "a quarter", 8: "an eighth"}[linkEchoLimitShare]
	if !found {
		t.Fatalf("no words for one part in %d of MaxSkip", linkEchoLimitShare)
	}
	// The delay after the first probe that fails, read from a Link.
	n := upLinkSim(t)
	n.capture()
	out, err := n.probes(n.a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.now = n.now.Add(linkTimeout - linkResend)
	n.tick(n.a)
	delay := n.a.l.Status().ProbeAfter.Sub(n.now)
	if n.a.count(LinkStalled) != 1 || delay <= 0 || delay%linkResend != 0 {
		t.Fatalf("after a first probe that failed the next is allowed in %v; events %v", delay, n.a.events)
	}
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`of its confirmations and probes, up to ([a-z ]+?) of MaxSkip while the peer answers none`, []string{share}},
		{`by a delay that doubles with each failure, from ([a-z]+) resend intervals up to ([a-z]+) rekey timeouts`,
			[]string{wordsFor(t, int(delay/linkResend)), wordsFor(t, linkBackoffCap)}},
		{`a probe after ten seconds of silence, (\d+) records are sealed before LinkStalled`,
			[]string{decimal(recordsSealedBeforeStalled(t))}},
	})
}
