// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file hold the sentences of SPEC.md section 13 and of the
// package documentation that state, in words, how often a probe resends its
// echo for a record of the peer's, how far apart probes start and how long
// they last, and what Zero through a copy of a Channel, a Driver or a Link
// does; and the sentences of the Link's documentation on a nil session and
// on a time older than the last call's.

// timesInWords writes a count of occurrences as the documents do.
func timesInWords(t *testing.T, n int) string {
	t.Helper()
	word, found := map[int]string{1: "once", 2: "twice"}[n]
	if !found {
		return fmt.Sprintf("%d times", n)
	}
	return word
}

// fractionOfT writes a duration as the documents do, as a fraction of the
// rekey timeout.
func fractionOfT(d time.Duration) string {
	switch d {
	case linkTimeout:
		return "T"
	case linkTimeout / 2:
		return "T / 2"
	}
	return d.String()
}

// probeResendsForRecords returns how many echoes a probe whose first echo
// was sealed with its count past a quarter of MaxSkip seals while five
// records of the peer's open on the channel and nothing it sends arrives:
// the resends that records of the peer's draw over the probe's life.
func probeResendsForRecords(t *testing.T) int {
	t.Helper()
	n, silent := echoSim(t)
	a, b := n.a, n.b
	*silent = true
	spendEchoes(t, n, a)
	heard := func() {
		t.Helper()
		frame, err := b.l.Seal([]byte("heard"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(a, frame); !out.Opened {
			t.Fatalf("the peer's record: dropped %v", out.Dropped)
		}
	}
	if after := a.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	heard()
	start := a.l.Status().NextSequence
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatalf("Probe after the peer was heard: %v", err)
	}
	n.handle(a, out)
	n.run(3 * linkResend)
	if got := a.l.Status().NextSequence - start; got != 1 {
		t.Fatalf("the probe sealed %d echoes in three resend intervals, want its first only", got)
	}
	for range 5 {
		heard()
		n.run(linkResend)
	}
	if !a.l.Status().Probing {
		t.Fatalf("the probe ended while the records of the peer's opened: %s", statusString(a.l.Status()))
	}
	return int(a.l.Status().NextSequence - start - 1)
}

// probeSpacingAndLife returns how long after a probe starts the next one may
// start, read from LinkStatus.ProbeAfter after a probe that passed, and how
// long after its start a probe that nobody answers fails.
func probeSpacingAndLife(t *testing.T) (spacing, life time.Duration) {
	t.Helper()
	n := upLinkSim(t)
	n.run(linkTimeout)
	start := n.now
	out, err := n.a.l.Probe(start)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.run(linkResend)
	if s := n.a.l.Status(); s.Probing {
		t.Fatalf("the probe was not answered: %s", statusString(s))
	}
	spacing = n.a.l.Status().ProbeAfter.Sub(start)

	n = upLinkSim(t)
	n.run(linkTimeout)
	n.fate = loseEverything
	start = n.now
	if out, err = n.a.l.Probe(start); err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	for n.a.l.Status().Probing {
		if n.now.Sub(start) > linkTimeout {
			t.Fatal("the probe nobody answers runs for a rekey timeout")
		}
		n.now = n.a.l.Wake()
		n.tick(n.a)
	}
	return spacing, n.now.Sub(start)
}

// SPEC.md section 13 says, in rule 12 and in "Limits", how often a probe
// resends its echo for records of the peer's that open while it runs and
// between which shares of MaxSkip, how far apart probes start, how long
// they last, how many of them a half-open span of one rekey timeout
// overlaps, and what the schedules of late Ticks and of a delay that varies
// gave; the package documentation says the first again. Each is what the
// implementation does.
func TestSpecificationProbeResendSentencesAreWhatTheImplementationDoes(t *testing.T) {
	resends := timesInWords(t, probeResendsForRecords(t))
	spacing, life := probeSpacingAndLife(t)
	// Probes that start at least spacing apart and each last life overlap a
	// half-open span of one rekey timeout only where they start within the
	// open interval of linkTimeout+life that ends with the span.
	overlap := int((linkTimeout + life + spacing - 1) / spacing)
	f := probeWindowFigures
	// The schedule of the bound, with Ticks on time and every frame held
	// back by the same time: what a closed span of one rekey timeout holds
	// beyond the half-open one.
	halfOpen, closed, kept := probeWindowSchedule(t, 7200*time.Millisecond, 0, 0, 0)
	if !kept || closed < halfOpen {
		t.Fatalf("the schedule of the bound: %d records in a half-open span, %d in a closed one, pair kept %v", halfOpen, closed, kept)
	}
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), []statedNumber{
		{"while the count is at or past `floor\\(MaxSkip / (\\d+)\\)` and the unanswered echoes are below `floor\\(MaxSkip / (\\d+)\\)`, resends its echo (\\w+) more in the step that takes that record, after the ready where the record is an echo of the peer's, and at most (\\w+) in its life",
			[]string{decimal(linkEchoResendShare), decimal(linkEchoLimitShare), resends, resends}},
		// The bound is for half-open spans and Ticks on time, which the test
		// of the bound holds, and not for late Ticks or a varying delay.
		{"on a path that holds every frame back by the same time, with Ticks at the times that Wake reports, therefore has each end seal, within any half-open span `\\[t, t \\+ T\\)`, up to", nil},
		{"Probes start at least `([^`]+)` apart and seal their echoes at their resend times within `([^`]+)`, so such a span overlaps at most (\\w+) probes of an end",
			[]string{fractionOfT(spacing), fractionOfT(life), wordsFor(t, overlap)}},
		{"each of the two makes the resend that a record of the peer's draws at most (\\w+),", []string{resends}},
		{"A closed span `\\[t, t \\+ T\\]` can hold the first echoes of two probes that start exactly `T` apart, (\\w+) more than the bound counts", []string{wordsFor(t, closed-halfOpen)}},
		{"in each of (\\d+) hours with draws of their own, one Tick in sixty run 50 to 300 milliseconds late had an end seal at most (\\d+) records within one `T`, against the (\\d+) of the bound, and a probe failed in (\\d+) of those hours; with Ticks on time and each frame held back by a time drawn from 7\\.15 to 7\\.25 seconds, at most (\\d+), and from 5\\.5 to 7\\.5 seconds, at most (\\d+)",
			[]string{decimal(probeWindowHours), decimal(f.late), decimal(2 * int(linkTimeout/(2*linkResend))), decimal(f.lateFailed), decimal(f.spreadNarrow), decimal(f.spreadWide)}},
	})
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{"and a running probe's (\\w+) more past that when a record of the peer's opens", []string{resends}},
		{"until the Link's share of resends was spent, resends its echo (\\w+) more when the peer's frame opens", []string{resends}},
	})
}

// declarationDoc returns the folded text of the comment that stands
// directly above the line of file that begins with decl.
func declarationDoc(t *testing.T, file, decl string) string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, decl) {
			continue
		}
		var comment []string
		for j := i - 1; j >= 0 && strings.HasPrefix(lines[j], "//"); j-- {
			comment = append([]string{strings.TrimPrefix(lines[j], "//")}, comment...)
		}
		return strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
	}
	t.Fatalf("%s has no line that begins with %q", file, decl)
	return ""
}

// The package documentation says how often a frame sent only once in a hold
// lets a handshake replace the channel, at what pace an application seals
// what it kept through an outage, and, in its synopsis, the Channel and,
// built on it, the Driver and the Link. AddRekeyCandidate says, as
// StageRekey does, that which of its refusals is reported when several
// apply is not specified, and a call to which two apply gets one of them.
func TestPackageDocumentationHoldingSynopsisAndRekeyOrderSentences(t *testing.T) {
	h := holdingFigures
	// The frame sent once kept the channel after fewer than half of the
	// cuts after which the frame sent every second kept it, on every stream
	// (TestLinkHoldingApplicationKeepsItsChannelBySendingItsFrameUntilTheHoldEnds).
	often := "mostly"
	if 2*h.sixtyOnceKept.most >= h.sixtyAgainKept.least {
		often = "sometimes"
	}
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`peer could open when the path is back, and a handshake (\w+) replaces the channel before any probe passes`, []string{often}},
		{`and seal what was kept unsealed through the outage \("Holding on a stall"\) at the pace that "The two paths" asks for`, nil},
	})
	synopsis := declarationDoc(t, "doc.go", "package record")
	first, _, _ := strings.Cut(synopsis, ". ")
	// The Channel is named before the sentence refers to it.
	at := 0
	for _, part := range []string{"provides a Channel, which", "on that Channel a Driver, which runs the rekeys of one channel", "a Link, which keeps one channel toward a peer and replaces it when it is lost"} {
		found := strings.Index(first[at:], part)
		if found < 0 {
			t.Errorf("the first sentence of the package documentation does not name, in this order, %q: %q", part, first)
			continue
		}
		at += found + len(part)
	}
	const unspecified = "Which of these is reported when several apply is not specified."
	for _, decl := range []string{"func (c *Channel) StageRekey(", "func (c *Channel) AddRekeyCandidate("} {
		if doc := declarationDoc(t, "record.go", decl); !strings.Contains(doc, unspecified) {
			t.Errorf("the documentation of %s does not say %q", decl, unspecified)
		}
	}
	// A nil session on a responder Channel that was zeroed: ErrClosed and
	// ake.ErrUsage both apply, and the call reports one of the two.
	_, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	b.Zero()
	if err := b.AddRekeyCandidate(nil); !errors.Is(err, ErrClosed) && !errors.Is(err, ake.ErrUsage) {
		t.Errorf("AddRekeyCandidate with a nil session on a zeroed Channel = %v, want ErrClosed or an error matching ake.ErrUsage", err)
	}
}

// closedThroughCopy returns the words for what Zero through one handle of a
// copied value does to the other: "both" where Seal through the other
// returns ErrClosed whichever of the two was zeroed, "neither" where it
// never does, and "one" otherwise. seal is Seal through the handle given;
// fresh returns a new value and a copy of it.
func closedThroughCopy[T any](t *testing.T, fresh func() (original, copied *T), zero func(*T), seal func(*T) error) string {
	t.Helper()
	closed := 0
	for _, zeroCopy := range []bool{false, true} {
		original, copied := fresh()
		zeroed, other := original, copied
		if zeroCopy {
			zeroed, other = copied, original
		}
		if err := seal(other); err != nil {
			t.Fatalf("Seal before Zero: %v", err)
		}
		zero(zeroed)
		if errors.Is(seal(other), ErrClosed) {
			closed++
		}
	}
	return map[int]string{0: "neither", 1: "one", 2: "both"}[closed]
}

// The documentation of Channel, Driver and Link says what a copy of one is:
// another handle on the same state, closed by Zero through either. Each
// sentence names what Zero through one handle does to the other, as the
// implementation does it.
func TestDocumentedCopiesAreClosedByZeroOfEither(t *testing.T) {
	channel := closedThroughCopy(t,
		func() (*Channel, *Channel) {
			a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
			return a, copiedValue(a)
		},
		(*Channel).Zero,
		func(c *Channel) error { _, err := c.Seal([]byte("x"), nil); return err })
	driver := closedThroughCopy(t,
		func() (*Driver, *Driver) {
			a, _ := testDrivers(t)
			return a, copiedValue(a)
		},
		(*Driver).Zero,
		func(d *Driver) error { _, err := d.Seal([]byte("x")); return err })
	link := closedThroughCopy(t,
		func() (*Link, *Link) {
			n := upLinkSim(t)
			return n.a.l, copiedValue(n.a.l)
		},
		(*Link).Zero,
		func(l *Link) error { _, err := l.Seal([]byte("x")); return err })
	const sentence = "A copy, which go vet's copylocks check reports, is another handle on the same state: Zero through either closes (\\w+)\\."
	for _, c := range []struct{ file, want string }{{"record.go", channel}, {"driver.go", driver}, {"link.go", link}} {
		checkStatedNumbers(t, c.file, foldDocument(t, c.file), []statedNumber{{sentence, []string{c.want}}})
	}
}

// Link.StartRekey refuses a nil session with an error matching ake.ErrUsage,
// as its documentation lists, and stages nothing.
func TestLinkStartRekeyRefusesANilSessionAsMisuse(t *testing.T) {
	n := upLinkSim(t)
	initiator := n.a
	if !initiator.l.Status().Initiator {
		initiator = n.b
	}
	s := initiator.l.Status()
	out, err := initiator.l.StartRekey(n.now, nil, s.Tag, []byte("handshake"))
	if !errors.Is(err, ake.ErrUsage) || len(out.Send) != 0 || len(out.SendHandshake) != 0 {
		t.Fatalf("StartRekey with a nil session = %d frames, %d handshakes, %v; want nothing and an error matching ake.ErrUsage", len(out.Send), len(out.SendHandshake), err)
	}
	if initiator.l.Status().Rekeying {
		t.Fatal("StartRekey with a nil session left a rekey running")
	}
	checkStatedNumbers(t, "link.go", foldDocument(t, "link.go"), []statedNumber{
		{`an error wrapping ake\.ErrUsage on the endpoint that did not start the channel, (for a nil session) and on a nil Link`, []string{"for a nil session"}},
	})
}

// A Link compares each time it is given with its deadlines. A call given a
// time older than the call before it, as a goroutine that read the clock
// before it waited for the Link's lock gives, is accepted, and what falls
// due between the two times is done by a later call: here a probe whose
// deadline a Receive had passed is still running after a Tick given a time
// before that deadline, and fails at the next Tick that reaches it.
func TestLinkTimeOlderThanTheLastCallsLeavesWhatFallsDueToALaterCall(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	n.fate = loseEverything
	start := n.now
	out, err := a.l.Probe(start)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	deadline := start.Add(linkTimeout / 2)
	frame, err := b.l.Seal([]byte("after the deadline"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.l.Receive(deadline.Add(time.Millisecond), frame); err != nil || !got.Opened {
		t.Fatalf("Receive past the probe's deadline: opened %v, %v", got.Opened, err)
	}
	older, err := a.l.Tick(deadline.Add(-time.Millisecond))
	if err != nil {
		t.Fatalf("Tick given a time older than the Receive before it: %v", err)
	}
	if !a.l.Status().Probing || len(older.Events) != 0 {
		t.Fatalf("a Tick given a time before the probe's deadline, after a Receive given one past it: probing %v, events %v; want the probe still running", a.l.Status().Probing, older.Events)
	}
	later, err := a.l.Tick(deadline)
	if err != nil {
		t.Fatal(err)
	}
	if a.l.Status().Probing || len(later.Events) == 0 || later.Events[0] != LinkStalled {
		t.Fatalf("the Tick that reaches the deadline: probing %v, events %v; want the probe failed", a.l.Status().Probing, later.Events)
	}
	checkStatedNumbers(t, "link.go", foldDocument(t, "link.go"), []statedNumber{
		{`The Link compares each time with its deadlines, and what is due at the newer time and not at the older one is done by a later call\.`, nil},
		{`Where several goroutines call a Link, the one that owns the timer reads Wake again after each of the others' calls has returned`, nil},
	})
}
