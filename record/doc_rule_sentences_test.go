// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"
)

// stepOf reads the request step and the time of the next request of l.
func stepOf(l *Link) (step time.Duration, next time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.step, l.nextNeed
}

// startAfterResetBackoff returns the words for what a start that the
// application makes after ResetBackoff and before the timers have run does
// to the request step: where a request stood, whether it charges that
// request; where none stood, whether it charges itself and draws its delay
// from the step at its start.
func startAfterResetBackoff(t *testing.T) (stood, none, drawn string) {
	t.Helper()
	alice, bob, la, _ := particularPair(t)
	start := func(l *Link) {
		t.Helper()
		session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, l.optDigest)
		if _, err := l.StartChannel(linkStart, session, []byte("handshake")); err != nil {
			session.Zero()
			t.Fatal(err)
		}
	}
	// The first Tick of la asked for a handshake, which stands.
	if _, err := la.ResetBackoff(linkStart); err != nil {
		t.Fatal(err)
	}
	base, _ := stepOf(la)
	start(la)
	stood = "does not charge it"
	if step, _ := stepOf(la); step == 2*base {
		stood = "charges it"
	}

	// A Link whose timers have not run has no request standing.
	fresh, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Zero)
	if _, err := fresh.ResetBackoff(linkStart); err != nil {
		t.Fatal(err)
	}
	base, _ = stepOf(fresh)
	start(fresh)
	step, next := stepOf(fresh)
	none = "charges nothing"
	if step == 2*base {
		none = "charges itself"
	}
	drawn = "draws no delay"
	if delay := next.Sub(linkStart); delay >= base && delay <= base+base/2 {
		drawn = "draws its delay from the step at its start"
	}
	return stood, none, drawn
}

// halvedOnceOnAFailedConfirmation returns the words for how often an
// endpoint that destroys its current channel on a failed confirmation, and
// so begins to seek, halves the request step for a time of its next request
// two whole spans of eight rekey timeouts in the past.
func halvedOnceOnAFailedConfirmation(t *testing.T) string {
	t.Helper()
	n, _ := confirming(t)
	l := n.a.l
	if s := l.Status(); s.Seeking {
		t.Fatalf("the end that confirms seeks already: %s", statusString(s))
	}
	ceiling := linkBackoffCap * linkTimeout
	l.mu.Lock()
	l.step = ceiling
	l.nextNeed = n.now.Add(-2*ceiling - linkTimeout)
	l.mu.Unlock()
	for limit := n.now.Add(linkTimeout); l.Status().Up; n.run(linkResend / 10) {
		if !n.now.Before(limit) {
			t.Fatalf("the confirmation did not fail: %s", statusString(l.Status()))
		}
	}
	if s := l.Status(); !s.Seeking {
		t.Fatalf("the failed confirmation began no seek: %s", statusString(s))
	}
	switch step, _ := stepOf(l); step {
	case ceiling / 4:
		return "once and not twice"
	case ceiling / 16:
		return "twice"
	default:
		return step.String()
	}
}

// rekeyAbortedReportedBy returns the name of the call whose output carries
// LinkRekeyAborted when a rekey's reply never arrives.
func rekeyAbortedReportedBy(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	session, h := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	var (
		tag ChannelTag
		err error
	)
	if h.nonce, h.ciphertext, tag, err = e.l.SealPurpose(session, PurposeRekey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.l.StartRekey(n.now, session, tag, []byte("rekey")); err != nil {
		t.Fatal(err)
	}
	// Nothing the rekey sends is delivered, and the timer runs every
	// resend interval.
	for at := n.now.Add(linkResend); at.Before(n.now.Add(2 * linkTimeout)); at = at.Add(linkResend) {
		out, err := e.l.Tick(at)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(out.Events, LinkRekeyAborted) {
			return "Tick"
		}
	}
	return "nothing"
}

// handshakeCopies returns how many times a Link sends the handshake of an
// attempt that nothing answers: at its start and at each run of the timers
// every resend interval until the attempt ends.
func handshakeCopies(t *testing.T) int {
	t.Helper()
	alice, bob, la, _ := particularPair(t)
	session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, la.optDigest)
	out, err := la.StartChannel(linkStart, session, []byte("handshake"))
	if err != nil {
		t.Fatal(err)
	}
	copies := len(out.SendHandshake)
	for at := linkStart.Add(linkResend); la.Status().Attempt; at = at.Add(linkResend) {
		out, err := la.Tick(at)
		if err != nil {
			t.Fatal(err)
		}
		copies += len(out.SendHandshake)
	}
	return copies
}

// refusedHandshakeProbes returns the words for when a Link that refuses a
// handshake for its options tests the channel it holds: " and no attempt"
// where it starts a probe, or remembers one, with no attempt in flight and
// starts and remembers none with an attempt in flight; "" where it does so
// in both; and a description of anything else.
func refusedHandshakeProbes(t *testing.T) string {
	t.Helper()
	probes := func(withAttempt bool) bool {
		t.Helper()
		n := upLinkSim(t)
		e := n.a
		if withAttempt {
			// Nothing reaches the peer, so the attempt stays in flight.
			n.fate = func(f *simFrame) (bool, time.Duration) { return f.to == e.peer, 0 }
			n.rebuild(e)
			n.tick(e)
		}
		if s := e.l.Status(); !s.Up || s.Attempt != withAttempt || s.Probing {
			t.Fatalf("before the refused handshake: %s", statusString(s))
		}
		session, h := newLinkHandshake(t, e.peer.party, e.party, PurposeNewChannel, ChannelTag{}, LinkOptionsDigest{0xee})
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
		if !consumed || err != nil || !errors.Is(out.Dropped, ErrOptionsMismatch) {
			t.Fatalf("the refused handshake: consumed %v, %v, dropped %v", consumed, err, out.Dropped)
		}
		var remembered bool
		withLock(e.l, func() { remembered = e.l.hintPending })
		return e.l.Status().Probing || remembered
	}
	switch idle, busy := probes(false), probes(true); {
	case idle && !busy:
		return " and no attempt"
	case idle && busy:
		return ""
	default:
		return fmt.Sprintf(" (a probe without an attempt: %v; with one: %v)", idle, busy)
	}
}

// sealedDirection returns "has a direction" where every record that the two
// ends of a Link pair and of a Driver pair seal has a position whose
// Direction is not NoDirection, and "may have none" otherwise.
func sealedDirection(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	var positions []RecordPosition
	for _, e := range []*simEnd{n.a, n.b} {
		_, pos, err := e.l.SealNumbered([]byte("a direction"))
		if err != nil {
			t.Fatal(err)
		}
		positions = append(positions, pos)
	}
	a, b := testDrivers(t)
	for _, d := range []*Driver{a, b} {
		_, pos, err := d.SealNumbered([]byte("a direction"))
		if err != nil {
			t.Fatal(err)
		}
		positions = append(positions, pos)
	}
	for _, pos := range positions {
		if pos.Direction == NoDirection {
			return "may have none"
		}
	}
	return "has a direction"
}

// zeroTagFrame returns the words for what a Link does with a record of its
// current channel whose tag is set to the all-zero tag.
func zeroTagFrame(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	frame, err := n.b.l.Seal([]byte("under the zero tag"))
	if err != nil {
		t.Fatal(err)
	}
	clear(frame[:ChannelTagSize])
	out, err := n.a.l.Receive(n.now, frame)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Opened && errors.Is(out.Dropped, ErrNoChannel) && out.OpenedAt == (RecordPosition{}) {
		return "refuses"
	}
	return "accepts"
}

// Sentences of SPEC.md rule 2, of the package documentation and of
// link.go that say in words what the implementation does: what a start
// after ResetBackoff does to the request step, with a request standing and
// without one; that a step which both destroys the current channel and
// begins a seek halves the step once; which call reports LinkRekeyAborted;
// how many copies of a handshake each attempt sends, which the figures of a
// replaced node multiply; and why no record has the zero position.
func TestRuleTwoRekeyAbortAndPositionSentencesAreWhatTheImplementationDoes(t *testing.T) {
	stood, none, drawn := startAfterResetBackoff(t)
	checkStatedNumbers(t, "SPEC.md", foldDocument(t, "../SPEC.md"), []statedNumber{
		{`One step that does both, destroying the current channel and so beginning to seek, halves the step for that time (once and not twice|twice)\.`, []string{halvedOnceOnAFailedConfirmation(t)}},
		{`A start that the application makes after starting the step over and before the timers have run answers the request that stood \(rule 3\) and (charges it|does not charge it), so that`, []string{stood}},
		{"Where no request stood, such a start is the request whose time the application's word made come \\(rule 3\\): it (draws its delay from the step at its start|draws no delay) and (charges itself|charges nothing)", []string{drawn, none}},
	})
	checkStatedNumbers(t, "record/doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`LinkRekeyAborted is in the first output the Link makes after the abort, which is normally that of the (\w+) of the goroutine that runs the timer`, []string{rekeyAbortedReportedBy(t)}},
		{`A Link that holds a channel( and no attempt| and an attempt|) when it refuses such a handshake tests that channel with a probe`, []string{refusedHandshakeProbes(t)}},
	})
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{
		{`no record has that position: a Link (refuses|accepts) the all-zero tag for a channel, and every record (has a direction|may have none)`, []string{zeroTagFrame(t), sealedDirection(t)}},
		{`A responder that holds a channel( and no attempt| and an attempt|) when it refuses such a handshake tests that channel with a probe`, []string{refusedHandshakeProbes(t)}},
		{`Every record (has a Direction other than NoDirection|may have NoDirection), so no record has the zero position`, []string{map[string]string{"has a direction": "has a Direction other than NoDirection", "may have none": "may have NoDirection"}[sealedDirection(t)]}},
	})
	checkStatedNumbers(t, "record/driver.go", foldDocument(t, "driver.go"), []statedNumber{
		{`OpenedAt is the zero RecordPosition whenever Opened is false, and no record has that position, since every record (has a direction|may have none)`, []string{sealedDirection(t)}},
	})

	// The refused calls of a replaced node's runs are the handshakes it
	// started, each sent as many times as an attempt sends its handshake.
	copies := handshakeCopies(t)
	doc := foldDocument(t, "doc.go")
	numbers := func(pattern string) []int {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(doc)
		if match == nil {
			t.Fatalf("doc.go does not say: %s", pattern)
		}
		var out []int
		for _, s := range match[1:] {
			n, err := strconv.Atoi(s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		return out
	}
	probing := numbers(`that was (\d+) to (\d+) of the peer's one-time prekeys in the first hour and (\d+) to (\d+) in the second`)
	probingCalls := numbers(`in those 24 runs that was (\d+) to (\d+) refused calls in two hours`)
	quiet := numbers(`it was (\d+) to (\d+) of the peer's one-time prekeys in the first hour and (\d+) to (\d+) in the second`)
	quietCalls := numbers(`in eight such runs (\d+) to (\d+) refused calls in the first hour and (\d+) to (\d+) in the second: (\d+) for each handshake`)
	if quietCalls[4] != copies {
		t.Errorf("doc.go says each handshake of a replaced node is refused %d times, and an attempt sends its handshake %d times", quietCalls[4], copies)
	}
	for i := range 4 {
		if quietCalls[i] != copies*quiet[i] {
			t.Errorf("doc.go says %d refused calls where it states %d handshakes, which are %d calls", quietCalls[i], quiet[i], copies*quiet[i])
		}
	}
	if low, high := copies*(probing[0]+probing[2]), copies*(probing[1]+probing[3]); probingCalls[0] < low || probingCalls[1] > high {
		t.Errorf("doc.go says %d to %d refused calls in two hours where peers probe, and the handshakes it states for those runs are %d to %d calls", probingCalls[0], probingCalls[1], low, high)
	}
}
