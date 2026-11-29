// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file hold sentences of SPEC.md sections 10 to 13 and 17
// and of the package documentation that state in words which of two things
// the implementation does: which error, which order, from which moment a
// time runs. Each sentence is read from the document, and the words it has
// to hold are chosen by a value measured on a Channel, a Driver or a Link at
// the moment of the test. Other tests hold the behaviour itself; these hold
// the sentence to it.

// nameOf returns the name of the first of the listed errors that err
// matches, "nothing" for no error, and the error's text otherwise.
func nameOf(err error, known ...namedError) string {
	if err == nil {
		return "nothing"
	}
	for _, k := range known {
		if errors.Is(err, k.err) {
			return k.name
		}
	}
	return err.Error()
}

type namedError struct {
	err  error
	name string
}

// jsonV2NullRecorded is what encoding/json/v2 does with the JSON value null
// read into a ChannelTag, in the words of the package documentation. A
// build with GOEXPERIMENT=jsonv2 measures it and holds this value to the
// measurement; a build without that package has only this.
const jsonV2NullRecorded = "sets it to the zero tag"

var linkEventNames = map[LinkEvent]string{
	LinkUp: "LinkUp", LinkReplaced: "LinkReplaced", LinkDown: "LinkDown", LinkStalled: "LinkStalled",
	LinkRekeyCompleted: "LinkRekeyCompleted", LinkRekeyAborted: "LinkRekeyAborted",
	LinkOptionsMismatch: "LinkOptionsMismatch", LinkRecovered: "LinkRecovered",
}

// strictRefusals returns the names of the errors with which a Channel with
// StrictOrder refuses a record numbered below the next expected one and one
// numbered above it.
func strictRefusals(t *testing.T) []string {
	t.Helper()
	options := ChannelOptions{StrictOrder: true}
	a, b := testChannels(t, options, options)
	var records [][]byte
	for range 3 {
		record, err := a.Seal([]byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	known := []namedError{{ErrOutOfOrder, "ErrOutOfOrder"}, {ErrTooFarAhead, "ErrTooFarAhead"}, {ErrTooOld, "ErrTooOld"}, {ErrReplay, "ErrReplay"}}
	_, above := b.Open(records[1], nil)
	for i, record := range records {
		if _, err := b.Open(record, nil); err != nil {
			t.Fatalf("record %d in order: %v", i, err)
		}
	}
	_, below := b.Open(records[0], nil)
	return []string{nameOf(below, known...), nameOf(above, known...)}
}

// driverAADIsTheCallerAAD returns "is" where a record that a Driver seals
// opens on the Channel under the label and the ChannelAAD as the whole of
// its associated data, and "is not" otherwise.
func driverAADIsTheCallerAAD(t *testing.T) string {
	t.Helper()
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	a, err := NewDriver(chA, DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout, AAD: []byte("channel-7")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Zero)
	aad, err := ake.BuildAAD([]byte("ake-record-driver-v1"), []byte("channel-7"))
	if err != nil {
		t.Fatal(err)
	}
	frame, err := a.Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chB.Open(frame[1:], aad); err != nil {
		return "is not"
	}
	return "is"
}

// driverReports returns what a Driver reports in three places where section
// 12 says so in words: for a reply that arrives when the initiator awaits
// none; when the initiator aborts an attempt at its timeout; and when the
// responder destroys candidates that no confirmation named.
func driverReports(t *testing.T) (lateReply, aborted, unnamed string) {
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
	reply := one(t, "confirmation", receive(t, "confirmation", b, now, one(t, "StartRekey", started)))
	receive(t, "reply", a, now, reply)
	epoch, _ := a.Epoch()
	again, err := a.Receive(now, reply)
	if err != nil {
		t.Fatal(err)
	}
	lateReply = nameOf(again.Dropped, namedError{ErrMalformed, "ErrMalformed"}, namedError{ErrRekeyConfirmation, "ErrRekeyConfirmation"})
	if after, _ := a.Epoch(); after != epoch || len(again.Send) != 0 || again.Event != DriverNoEvent || again.Opened {
		lateReply = "something"
	}

	c, d := testDrivers(t)
	freshC, freshD := testSessions(t)
	if _, err := d.AddHandshake(now, freshD); err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartRekey(now, freshC); err != nil {
		t.Fatal(err)
	}
	events := map[DriverEvent]string{DriverNoEvent: "nothing", DriverRekeyCompleted: "DriverRekeyCompleted", DriverRekeyAborted: "DriverRekeyAborted", DriverRebuildRequired: "DriverRebuildRequired"}
	out, err := c.Tick(now.Add(testTimeout))
	if err != nil || c.Rekeying() {
		t.Fatalf("the initiator's Tick at the rekey timeout: %v, rekeying %v", err, c.Rekeying())
	}
	aborted = events[out.Event]
	out, err = d.Tick(now.Add(testTimeout))
	if err != nil {
		t.Fatal(err)
	}
	unnamed = events[out.Event]
	if out.LossUnknown || out.LossAnomaly || len(out.Send) != 0 || out.Dropped != nil {
		unnamed = "something"
	}
	return lateReply, aborted, unnamed
}

// lossAnomalyRule returns "an anomaly and no number" where a Driver reports
// an anomaly, and no count, exactly when the peer's opener states fewer
// records sealed since the last opener read than the endpoint opened since
// then, or a count below that of the last opener, and a number otherwise.
// The counts are set on the Driver: a peer that follows the rules never
// states either.
func lossAnomalyRule(t *testing.T) string {
	t.Helper()
	report := func(count uint64) DriverOutput {
		_, b := testDrivers(t)
		b.mu.Lock()
		defer b.mu.Unlock()
		// The last opener read stated 10 records sealed when 4 had been
		// opened, and 5 more have opened since.
		b.openerPending, b.reportedSent, b.reportedOpened, b.cumPrev = true, 10, 4, 9
		var out DriverOutput
		b.lossReport(binary.BigEndian.AppendUint64(nil, count), &out)
		return out
	}
	// 14 is above every count of the endpoint's own and 4 more than the
	// last opener stated, where 5 opened; 9 is below the last opener; 16 is
	// 6 more, of which 5 opened.
	fewer, lower, more := report(14), report(9), report(16)
	if fewer.LossAnomaly && fewer.Lost == 0 && lower.LossAnomaly && lower.Lost == 0 && !more.LossAnomaly && more.Lost == 1 {
		return "an anomaly and no number"
	}
	return fmt.Sprintf("anomaly %v and %d, anomaly %v and %d, anomaly %v and %d", fewer.LossAnomaly, fewer.Lost, lower.LossAnomaly, lower.Lost, more.LossAnomaly, more.Lost)
}

// epochZeroOpener returns "no" twice where neither Driver of a fresh pair
// has sealed a record before its application has, and neither reports a
// loss as unknown two rekey timeouts on.
func epochZeroOpener(t *testing.T) []string {
	t.Helper()
	a, b := testDrivers(t)
	opener, unknown := "no", "no"
	for _, d := range []*Driver{a, b} {
		if next, err := d.NextSequence(); err != nil || next != 0 {
			opener = "an"
		}
		if out, err := d.Tick(driverEpochStart.Add(2 * testTimeout)); err != nil || out.LossUnknown {
			unknown = "a"
		}
	}
	return []string{opener, unknown}
}

// SPEC.md sections 10 and 12 say in words which error a Channel with
// StrictOrder gives a record below and one above the next expected, that
// the associated data of a Driver's records is the CallerAAD of section 10,
// what is reported for a reply nobody awaits, for an attempt aborted at its
// timeout and for candidates destroyed unnamed, when a loss report is an
// anomaly, and that epoch 0 has no opener. Each is what the implementation
// does.
func TestSpecificationChannelAndDriverSentencesAreWhatTheImplementationDoes(t *testing.T) {
	lateReply, aborted, unnamed := driverReports(t)
	passed := map[string]string{"DriverRekeyAborted": "LinkRekeyAborted", "DriverRekeyCompleted": "LinkRekeyCompleted"}[aborted]
	checkStatedNumbers(t, "SPEC.md outside section 13", specOutsideTheLink(t), []statedNumber{
		{`refused as a replay and one numbered above it as out of order \(\x60(\w+)\x60 and \x60(\w+)\x60 in the Go package\)`, strictRefusals(t)},
		{`not only in the epoch it leaves\. \x60AAD\x60 (is|is not) the \x60CallerAAD\x60 of section 10`, []string{driverAADIsTheCallerAAD(t)}},
		{`A reply that arrives when the initiator awaits none is ignored: it changes nothing and (\w+) is reported for it`, []string{lateReply}},
		{`the initiator aborts the attempt and reports that \(\x60(\w+)\x60, which a Link passes on as \x60(\w+)\x60\)`, []string{aborted, passed}},
		{`since the last handshake it was given\. It reports (\w+) for that`, []string{unnamed}},
		{`If the first difference is lower than the second, the peer stating fewer records sealed since that opener than the endpoint opened, or \x60Count\x60 is lower than \x60Count'\x60, it reports ([a-z ]+)\.`, []string{lossAnomalyRule(t)}},
		{`Epoch 0 has (\w+) opener, and (\w+) loss is reported as unknown for it`, epochZeroOpener(t)},
	})
	// The Link passes the Driver's word on under the name the sentence gives.
	n := upLinkSim(t)
	n.capture()
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	n.now = n.now.Add(linkTimeout)
	out, err := e.l.Tick(n.now)
	if err != nil || len(out.Events) != 1 || linkEventNames[out.Events[0]] != passed {
		t.Fatalf("the Tick one rekey timeout after a rekey nobody answered: events %v, %v; want %s", out.Events, err, passed)
	}
}

// confirming returns a simulation whose first end has adopted a candidate
// and runs its confirmation, every frame held.
func confirming(t *testing.T) (n *linkSim, held *[]*simFrame) {
	t.Helper()
	n = newLinkSim(t)
	held = n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.b)))
	n.arrive(take(t, held, "answer", answerFrom(n.a)))
	n.arrive(take(t, held, "echo", recordFrom(n.b)))
	if s := n.a.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("after the echo on its candidate: %s", statusString(s))
	}
	return n, held
}

// pendingWithCandidate returns a simulation whose first end holds an
// attempt and one candidate, both begun at linkStart, and the handshake the
// candidate was made from.
func pendingWithCandidate(t *testing.T) (*linkSim, *linkHandshake) {
	t.Helper()
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	frame := take(t, held, "handshake", handshakeFrom(n.b))
	h := n.shakes[binary.BigEndian.Uint64(frame.data)]
	n.arrive(frame)
	if s := n.a.l.Status(); !s.Attempt || s.Candidates != 1 {
		t.Fatalf("after the peer's handshake: %s", statusString(s))
	}
	return n, h
}

// probeAnswers returns the names of the three errors with which a Link
// refuses the application's request for a probe: with no channel, with an
// attempt pending while a probe runs, and within the limit on probes.
func probeAnswers(t *testing.T) []string {
	t.Helper()
	known := []namedError{{ErrNoChannel, "ErrNoChannel"}, {ErrAttemptPending, "ErrAttemptPending"}, {ErrProbeLimited, "ErrProbeLimited"}, {ErrProbeSpent, "ErrProbeSpent"}}
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	fresh, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Zero)
	_, none := fresh.Probe(linkStart)

	n := upLinkSim(t)
	n.capture()
	out, err := n.probes(n.a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.rebuild(n.a)
	n.tick(n.a)
	if s := n.a.l.Status(); !s.Attempt || !s.Probing {
		t.Fatalf("after Rebuild and its Tick: %s", statusString(s))
	}
	_, pending := n.a.l.Probe(n.now)

	m := upLinkSim(t)
	out, err = m.probes(m.a)
	if err != nil {
		t.Fatal(err)
	}
	m.handle(m.a, out)
	m.run(3 * linkResend)
	_, limited := m.a.l.Probe(m.now)
	return []string{nameOf(none, known...), nameOf(pending, known...), nameOf(limited, known...)}
}

// failureDatedFrom returns "those timers" where the delays that follow a
// failed confirmation and a failed probe run from the Tick that found the
// failure, some time after its deadline, and "that deadline"
// where they run from the deadline.
func failureDatedFrom(t *testing.T) string {
	t.Helper()
	// One resend interval short of a rekey timeout after the test began:
	// later than its deadline by less than a rekey timeout, and late enough
	// for the delay of a failed probe to end after the limit of one probe
	// per rekey timeout does.
	const late = linkTimeout/2 - linkResend
	n, _ := confirming(t)
	deadline := n.now.Add(linkTimeout / 2)
	n.now = deadline.Add(late)
	n.tick(n.a)
	after := n.a.l.Status().StartAfter
	confirmation := "neither"
	switch {
	case !after.Before(n.now.Add(linkResend)) && !after.After(n.now.Add(linkResend+linkResend/2)):
		confirmation = "those timers"
	case !after.Before(deadline.Add(linkResend)) && !after.After(deadline.Add(linkResend+linkResend/2)):
		confirmation = "that deadline"
	}
	m := upLinkSim(t)
	m.capture()
	out, err := m.probes(m.a)
	if err != nil {
		t.Fatal(err)
	}
	m.handle(m.a, out)
	deadline = m.now.Add(linkTimeout / 2)
	m.now = deadline.Add(late)
	m.tick(m.a)
	probe := "neither"
	switch allowed := m.a.l.Status().ProbeAfter; {
	case allowed.Equal(m.now.Add(2 * linkResend)):
		probe = "those timers"
	case allowed.Equal(deadline.Add(linkTimeout / 2)):
		// Counted from the deadline the delay would have ended before the
		// limit of one probe per rekey timeout, which then decides.
		probe = "that deadline"
	}
	if confirmation != probe {
		t.Fatalf("the delay after a failed confirmation runs from %s and the delay after a failed probe from %s", confirmation, probe)
	}
	return probe
}

// digestRememberedFrom returns the words for the moment from which a Link
// counts the rekey timeout it remembers a digest for, and the words for the
// moment it does not count from: a candidate that nothing looked at for two
// rekey timeouts past its deadline is found gone by an offer of its
// handshake, and the digest is known until one rekey timeout after one of
// the two.
func digestRememberedFrom(t *testing.T) []string {
	t.Helper()
	const step, deadline = "the step that finds it gone", "the deadline it passed"
	n, h := pendingWithCandidate(t)
	a := n.a
	known := func(at time.Time) bool {
		out, err := a.l.OfferHandshake(at, h.digest, h.nonce, h.ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		return out.Known
	}
	found := linkStart.Add(3 * linkTimeout)
	if !known(found) || a.l.Status().Candidates != 0 {
		t.Fatalf("the offer two rekey timeouts after the candidate's deadline: %s", statusString(a.l.Status()))
	}
	switch before, at := known(found.Add(linkTimeout-time.Nanosecond)), known(found.Add(linkTimeout)); {
	case before && !at:
		return []string{step, deadline}
	case !before:
		return []string{deadline, step}
	}
	return []string{"neither", "neither"}
}

// readyAndOwnEcho returns "before" where an initiator that adopts on an echo
// seals the ready that answers it before the echo of its own confirmation,
// and "after" otherwise.
func readyAndOwnEcho(t *testing.T) string {
	t.Helper()
	n, held := confirming(t)
	a, b := n.a, n.b
	take(t, held, "the responder's ready", recordFrom(a))
	echo := take(t, held, "the responder's echo", recordFrom(a))
	out := n.receive(b, echo.data)
	if s := b.l.Status(); !s.Up || !s.Confirming || len(out.Send) != 2 {
		t.Fatalf("the initiator after the responder's echo on its attempt: %s, %d frames", statusString(s), len(out.Send))
	}
	// The ready confirms the responder and draws nothing; the echo draws a
	// ready.
	if got := n.receive(a, out.Send[0]); !a.l.Status().Confirming && len(got.Send) == 0 {
		return "before"
	}
	return "after"
}

// hintProbeStartsIn returns the words for when the probe of a hint starts:
// in the call that takes the hint, whose output then holds the first echo,
// or at the timers after it.
func hintProbeStartsIn(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	n.capture()
	if out := n.hint(n.a); len(out.Send) == 1 && n.a.l.Status().Probing {
		return "in the step"
	}
	return "when the timers next run after the step"
}

// resentEchoCarries returns the words for the nonce of an echo that is
// sealed again: the ready that answers the first echo of a probe passes the
// probe after the echo was resent exactly where the resent echo carries the
// nonce of the first.
func resentEchoCarries(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	held := n.capture()
	a, b := n.a, n.b
	out, err := n.probes(a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	first := take(t, held, "the first echo", recordFrom(a))
	n.now = n.now.Add(linkResend)
	n.tick(a)
	second := take(t, held, "the second echo", recordFrom(a))
	if bytes.Equal(first.data, second.data) {
		t.Fatal("the echo was retransmitted and not sealed again")
	}
	n.arrive(first)
	n.arrive(take(t, held, "the ready for the first echo", recordFrom(b)))
	if a.l.Status().Probing {
		return "a nonce of its own"
	}
	return "the nonce of the first one"
}

// earlyHintAndTheAllowance returns the words for what a hint does that
// reaches a Link before its first Tick: it uses the allowance where a hint
// after the first request then brings nothing forward.
func earlyHintAndTheAllowance(t *testing.T) string {
	t.Helper()
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	l, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	if _, err := l.ReceiveHint(linkStart); err != nil {
		t.Fatal(err)
	}
	if out, err := l.Tick(linkStart); err != nil || !out.NeedHandshake {
		t.Fatalf("the first Tick asked for a handshake: %v, %v", out.NeedHandshake, err)
	}
	now := linkStart.Add(time.Millisecond)
	if _, err := l.ReceiveHint(now); err != nil {
		t.Fatal(err)
	}
	out, err := l.Tick(now)
	if err != nil {
		t.Fatal(err)
	}
	if out.NeedHandshake {
		return "leaves the allowance whole"
	}
	return "uses the allowance"
}

// actsThatCountAsArrivals returns how many of the application's eight acts
// destroy a candidate at exactly one rekey timeout after it was made, none
// of them doing so a nanosecond earlier.
func actsThatCountAsArrivals(t *testing.T) int {
	t.Helper()
	acts := map[string]func(a *simEnd, now time.Time){
		"starting an attempt": func(a *simEnd, now time.Time) {
			session, _ := newLinkHandshake(t, a.party, a.peer.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
			if _, err := a.l.StartChannel(now, session, []byte("handshake")); err != nil {
				session.Zero()
			}
		},
		"saying that it cannot start one": func(a *simEnd, now time.Time) { _, _ = a.l.CannotInitiate(now) },
		"asking for a probe":              func(a *simEnd, now time.Time) { _, _ = a.l.Probe(now) },
		"starting a rekey":                func(a *simEnd, now time.Time) { _, _ = a.l.StartRekey(now, nil, ChannelTag{}, nil) },
		"sealing a record":                func(a *simEnd, now time.Time) { _, _ = a.l.Seal([]byte("x")) },
		"starting the request step over":  func(a *simEnd, now time.Time) { _, _ = a.l.ResetBackoff(now) },
		"asking for a new channel":        func(a *simEnd, now time.Time) { _, _ = a.l.Rebuild(now) },
		"reading the state":               func(a *simEnd, now time.Time) { _ = a.l.Status(); _ = a.l.Wake() },
	}
	count := 0
	for name, act := range acts {
		n, _ := pendingWithCandidate(t)
		act(n.a, linkStart.Add(linkTimeout-time.Nanosecond))
		if got := n.a.l.Status().Candidates; got != 1 {
			t.Fatalf("%s a nanosecond before the candidate's deadline left %d candidates", name, got)
		}
		n, _ = pendingWithCandidate(t)
		act(n.a, linkStart.Add(linkTimeout))
		if n.a.l.Status().Candidates == 0 {
			count++
		}
	}
	return count
}

// overdueTestResends returns the words for what the run of the timers does
// that finds a confirmation's deadline more than a rekey timeout in the
// past: it keeps the confirmation and seals its echo again.
func overdueTestResends(t *testing.T) string {
	t.Helper()
	n, _ := confirming(t)
	out, err := n.a.l.Tick(n.now.Add(linkTimeout/2 + linkTimeout + linkResend))
	if err != nil {
		t.Fatal(err)
	}
	if s := n.a.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("a Tick more than a rekey timeout past the confirmation's deadline: %s", statusString(s))
	}
	if len(out.Send) == 1 {
		return "resends the echo of that test where one is due"
	}
	return "resends nothing"
}

// answerAndRefusalElsewhere returns "dropped and change nothing" where an
// answer frame and a refusal frame under the tag of the current channel,
// and under that of a candidate, are dropped, send nothing, raise nothing
// and leave the status as it was.
func answerAndRefusalElsewhere(t *testing.T) string {
	t.Helper()
	inert := func(n *linkSim, e *simEnd, tag ChannelTag) bool {
		for _, kind := range []byte{frameAnswer, frameRefusal} {
			before, marks := e.l.Status(), len(e.events)
			body := make([]byte, linkRefusalMACSize)
			if kind == frameAnswer {
				body = make([]byte, linkSaltSize+recordOverhead)
			}
			out := n.receive(e, frameFor(tag, append([]byte{kind}, body...)))
			if out.Dropped == nil || out.Opened || len(out.Send) != 0 || len(e.events) != marks || e.l.Status() != before {
				return false
			}
		}
		return true
	}
	up := upLinkSim(t)
	n, _ := pendingWithCandidate(t)
	var candidate ChannelTag
	withLock(n.a.l, func() { candidate = n.a.l.candidates[0].tag })
	if inert(up, up.a, up.a.l.Status().Tag) && inert(n, n.a, candidate) {
		return "dropped and change nothing"
	}
	return "acted on"
}

// answerRecordOnTheCurrentChannel returns what a Link reports for a record
// of the answer type that opens on its current channel: "nothing" where it
// opens, is dropped for no reason, and draws no frame and no event.
func answerRecordOnTheCurrentChannel(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	var (
		wire []byte
		err  error
		tag  ChannelTag
	)
	withLock(n.b.l, func() {
		wire, err = n.b.l.current.drv.sealInner(driverAnswer, nil)
		tag = n.b.l.current.tag
	})
	if err != nil {
		t.Fatal(err)
	}
	marks := len(n.a.events)
	out := n.receive(n.a, frameFor(tag, wire))
	if !out.Opened || out.Delivered || len(out.Send) != 0 || len(n.a.events) != marks {
		t.Fatalf("an answer record on the current channel: opened=%v delivered=%v, %d frames, events %v", out.Opened, out.Delivered, len(out.Send), n.a.events[marks:])
	}
	n.exchange("after the answer record")
	return nameOf(out.Dropped, namedError{ErrDriverRecord, "\x60ErrDriverRecord\x60"})
}

// sealingWithoutAndWhileConfirming returns the name of the error with which
// a Link that holds no channel refuses the application's record, and the
// words for what one does whose confirmation runs.
func sealingWithoutAndWhileConfirming(t *testing.T) []string {
	t.Helper()
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	fresh, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Zero)
	_, none := fresh.Seal([]byte("x"))
	n, _ := confirming(t)
	frame, err := n.a.l.Seal([]byte("x"))
	words := "seals nothing"
	if s := n.a.l.Status(); err == nil && s.Confirming && ChannelTag(frame[:ChannelTagSize]) == s.Tag {
		words = "seals on the channel it confirms"
	}
	return []string{nameOf(none, namedError{ErrNoChannel, "ErrNoChannel"}, namedError{ErrLinkState, "ErrLinkState"}), words}
}

// reportNames returns the names of the events a Link raises when a probe
// fails, when a probe that passes ends the seek a failed probe began, and
// at both ends of a pair whose options differ.
func reportNames(t *testing.T) (stalled, recovered, mismatch string) {
	t.Helper()
	n := upLinkSim(t)
	cut := true
	n.fate = func(*simFrame) (bool, time.Duration) { return cut, 0 }
	// The application answers no request: no attempt is in the way of the
	// probe that ends the seek.
	n.answers = func(*simEnd) bool { return false }
	out, err := n.probes(n.a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	marks := len(n.a.events)
	n.run(linkTimeout / 2)
	if got := n.a.events[marks:]; len(got) == 1 {
		stalled = linkEventNames[got[0]]
	}
	cut = false
	frame, err := n.b.l.Seal([]byte("the path is back"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(n.b, pathRecord, frame)
	marks = len(n.a.events)
	n.run(linkTimeout)
	if got := n.a.events[marks:]; len(got) == 1 && !n.a.l.Status().Seeking {
		recovered = linkEventNames[got[0]]
	}

	m := newLinkSim(t)
	m.b.options = func(o LinkOptions) LinkOptions {
		o.Driver.AAD = []byte("other")
		return o
	}
	m.start()
	m.run(5 * linkResend)
	for _, e := range []*simEnd{m.a, m.b} {
		for _, event := range e.events {
			if name := linkEventNames[event]; mismatch == "" || name == mismatch {
				mismatch = name
			} else {
				mismatch = "several"
			}
		}
		if len(e.events) == 0 {
			mismatch = "nothing at " + e.name
		}
	}
	return stalled, recovered, mismatch
}

// ignoredEchoAgain returns the words for what a copy of an echo is refused
// as, at the end with the lower key that ignored the echo on its candidate
// because its own attempt was answered.
func ignoredEchoAgain(t *testing.T) string {
	t.Helper()
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	low, high := n.lower()
	n.arrive(take(t, held, "the higher end's handshake", handshakeFrom(high)))
	n.arrive(take(t, held, "the lower end's handshake", handshakeFrom(low)))
	n.arrive(take(t, held, "the answer to the lower end", answerFrom(high)))
	n.arrive(take(t, held, "the answer to the higher end", answerFrom(low)))
	echo := take(t, held, "the higher end's echo", recordFrom(high))
	first := n.receive(low, echo.data)
	if s := low.l.Status(); !errors.Is(first.Dropped, ErrLinkState) || s.Up || !s.Answered || s.Candidates != 1 {
		t.Fatalf("the higher end's echo at the lower end, whose attempt is answered: dropped=%v, %s; want it ignored", first.Dropped, statusString(s))
	}
	again := n.receive(low, echo.data)
	return nameOf(again.Dropped, namedError{ErrReplay, "a replay"}, namedError{ErrLinkState, "an echo it ignores"})
}

// SPEC.md section 13 says in words which error answers a request for a
// probe in each state, from which moment the delays after a failure and
// the memory of a digest run, in which order an initiator that adopts on an
// echo seals, in which step the probe of a hint starts, which nonce a
// resent echo carries, what an early hint does to the allowance, how many
// acts of the application count as something arriving, and what several
// records and frames are reported as. Each is what the implementation
// does.
func TestSpecificationLinkSentencesAreWhatTheImplementationDoes(t *testing.T) {
	stalled, recovered, mismatch := reportNames(t)
	const longest = 1 + linkBackoffCap + linkBackoffCap/2
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), []statedNumber{
		{`An endpoint that holds no channel refuses it \(\x60(\w+)\x60\)\. One that has an attempt pending refuses it \(\x60(\w+)\x60\)\..*? the request is refused \(\x60(\w+)\x60\), which tells`, probeAnswers(t)},
		{`every delay that this rule and rule 12 count from a failure runs from (those timers|that deadline)`, []string{failureDatedFrom(t)}},
		{`counted from (the step that finds it gone|the deadline it passed)[^.;]*?, and not from (the step that finds it gone|the deadline it passed)`, digestRememberedFrom(t)},
		{`sealed (before|after) the echo of its own confirmation as in rule 7`, []string{readyAndOwnEcho(t)}},
		{`A probe that a hint, such a frame, such a handshake or the application starts is started (in the step|when the timers next run after the step) that takes the hint, the frame, the handshake or the request`, []string{hintProbeStartsIn(t)}},
		{`an echo that is resent carries (the nonce of the first one|a nonce of its own)`, []string{resentEchoCarries(t)}},
		{`moves nothing: it (uses the allowance|leaves the allowance whole)`, []string{earlyHintAndTheAllowance(t)}},
		{`handshake or a hint, and (\w+) acts of the application count with them`, []string{wordsFor(t, actsThatCountAsArrivals(t))}},
		{`The run of the timers that finds it (resends the echo of that test where one is due|resends nothing)`, []string{overdueTestResends(t)}},
		{`Kinds 0x02 and 0x03 under the tag of the current channel or of a candidate are ([a-z ]+)\.`, []string{answerAndRefusalElsewhere(t)}},
		{`An answer record that opens on the current channel is ignored, with (nothing|\x60\w+\x60) reported`, []string{answerRecordOnTheCurrentChannel(t)}},
		{`whose record it refuses \(\x60(\w+)\x60\), and one whose confirmation runs (seals on the channel it confirms|seals nothing)`, sealingWithoutAndWhileConfirming(t)},
		{`reports that the channel is stalled \(\x60(\w+)\x60\)`, []string{stalled}},
		{`reports that the channel answers again \(\x60(\w+)\x60\)`, []string{recovered}},
		{`reports the mismatch \(\x60(\w+)\x60, as the initiator does on a refusal under rule 6\)`, []string{mismatch}},
		{`the echo has opened all the same, and a copy of it is refused as ([a-z ]+)\.`, []string{ignoredEchoAgain(t)}},
		{`the initiator's next request comes at most \x60(\d+) T\x60 after the start of the attempt whose echo was copied, or sooner where a hint of the responder's brings it forward once the initiator has been seeking beside the channel it had for \x60(\d+) T\x60`, []string{decimal(longest), decimal(linkBackoffCap)}},
	})
}

// linkTickParts lists what one run of a Link's timers does, in the order in
// which it does it. spec is how SPEC.md section 13, "One run of the
// timers", names the part, and code the statement of Link.Tick that begins
// or marks it. TestLinkTickSendsInTheOrderOfItsParts holds the frames of one
// Tick to the order of this table, and the test below holds the table to
// the text of Tick and the specification to the table.
var linkTickParts = []struct{ part, spec, code string }{
	{"driver", "the timers of the current channel's Driver", "l.current.drv.Tick(now)"},
	{"deadlines", "whose time has passed are destroyed", "l.expire(now)"},
	{"attempt", "an attempt that remains has its handshake retransmitted or its echo resent", "if a := l.attempt; a != nil {"},
	{"rekey", "the handshake of a rekey is retransmitted", "if l.rekeyHS != nil {"},
	{"ahead", "the probe that records refused as too far ahead", "l.tooFarSince = now"},
	{"remembered", "the probe that a remembered request asks for", "if l.hintPending {"},
	{"confirmation", "the confirmation is found failed or its echo is resent", "l.failConfirm(now, &out)"},
	{"probe", "the probe is found failed or its echo is resent", "l.failedProbe(now)"},
	{"request", "The request for a handshake is", "out.NeedHandshake = true"},
}

// linkTickPart returns the place of a part in linkTickParts.
func linkTickPart(t *testing.T, part string) int {
	t.Helper()
	for i, row := range linkTickParts {
		if row.part == part {
			return i
		}
	}
	t.Fatalf("linkTickParts has no part %q", part)
	return -1
}

// SPEC.md section 13 numbers the parts of one run of the timers, first to
// eighth and the request last. That is the order in which Link.Tick does
// them: the statements that mark the parts stand in Tick in the order of
// linkTickParts, and the specification's numbered sentences name the parts
// in that order. No run has both a confirmation and a probe to judge, so
// the order of those two shows in no output and is held by the text of Tick
// alone.
func TestSpecificationOrderOfOneRunOfTheTimersIsTheOrderOfTick(t *testing.T) {
	raw, err := os.ReadFile("link.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, found := strings.Cut(string(raw), "\nfunc (l *Link) Tick(now time.Time) (LinkOutput, error) {\n")
	body, _, foundEnd := strings.Cut(body, "\nfunc (l *Link) Wake() time.Time {\n")
	if !found || !foundEnd {
		t.Fatal("link.go has no Tick followed by Wake")
	}
	last := -1
	for _, row := range linkTickParts {
		at := strings.Index(body, row.code)
		if at < 0 || strings.Count(body, row.code) != 1 {
			t.Fatalf("Tick has the statement %q %d times; the table follows the code", row.code, strings.Count(body, row.code))
		}
		if at < last {
			t.Errorf("Tick does the part %q before the one that linkTickParts lists before it", row.part)
		}
		last = at
	}

	section := specLinkSection(t)
	_, text, found := strings.Cut(section, "One run of the timers. ")
	text, _, foundEnd = strings.Cut(text, " What one run gives the application to send")
	if !found || !foundEnd {
		t.Fatal("SPEC.md section 13 has no paragraph on one run of the timers that ends with what the run gives the application to send")
	}
	ordinals := []string{"First ", "Second, ", "Third, ", "Fourth, ", "Fifth ", "sixth ", "Seventh, ", "Eighth, "}
	var starts []int
	from := 0
	for _, ordinal := range ordinals {
		at := strings.Index(text[from:], ordinal)
		if at < 0 {
			t.Fatalf("the paragraph has no %q after the ordinal before it", strings.TrimSpace(ordinal))
		}
		starts = append(starts, from+at)
		from += at + len(ordinal)
	}
	request := linkTickParts[len(linkTickParts)-1]
	closing := strings.Index(text[from:], request.spec)
	if closing < 0 {
		t.Fatalf("the paragraph does not close with %q after the eighth part", request.spec)
	}
	starts = append(starts, from+closing, len(text))
	for i, row := range linkTickParts {
		if segment := text[starts[i]:starts[i+1]]; !strings.Contains(segment, row.spec) {
			t.Errorf("SPEC.md names something else than %q as part %d of one run of the timers, which is what Tick does there: %q", row.spec, i+1, segment)
		}
	}
	// The second part forgets the times of handshakes as old as the window
	// that the limit of rule 4 counts them in, and the fourth refers to the
	// rule on rekeys by its number.
	deadlines := linkTickPart(t, "deadlines")
	if want := fmt.Sprintf("the handshakes taken `T / %d` ago or more, which the limit of rule 4 counts", linkEvictDivisor); !strings.Contains(text[starts[deadlines]:starts[deadlines+1]], want) {
		t.Errorf("SPEC.md does not say %q in the second part of one run of the timers, where Tick forgets the handshakes taken a %dth of a rekey timeout ago", want, linkEvictDivisor)
	}
	rule := regexp.MustCompile(`(\d+)\. \*Rekey\.\*`).FindStringSubmatch(section)
	if rule == nil {
		t.Fatal("SPEC.md section 13 has no rule titled Rekey")
	}
	rekey := linkTickPart(t, "rekey")
	if want := "(rule " + rule[1] + ")"; !strings.HasSuffix(strings.TrimSpace(text[starts[rekey]:starts[rekey+1]]), want+".") {
		t.Errorf("SPEC.md does not end the fourth part of one run of the timers with %q, the rule on rekeys: %q", want, text[starts[rekey]:starts[rekey+1]])
	}
	// The request is the part after the eighth, and the sentence says so.
	place := map[int]string{0: "first", len(linkTickParts) - 1: "last"}[linkTickPart(t, "request")]
	if want := request.spec + " " + place + " (rule 2)."; !strings.Contains(text[starts[len(starts)-2]:], want) {
		t.Errorf("SPEC.md does not say %q, where Tick makes the request %s", want, place)
	}
}

// SPEC.md section 17 states, of a copy of a lost echo, how long after the
// copy the responder gives the channel up, how long before its end an
// attempt sends its handshake last, how far after its start the pair can be
// without a common channel, and what a party that copies every lost echo
// did to a pair in a thousand rekey timeouts. Each is what the
// implementation does.
func TestSpecificationLostCopySentencesAreWhatTheImplementationDoes(t *testing.T) {
	fraction := func(d time.Duration) string {
		switch d {
		case linkTimeout / 2:
			return "T / 2"
		case linkTimeout:
			return "T"
		case linkTimeout - linkResend:
			return "T - r"
		}
		return d.String()
	}
	c := newLostCopy(t, true, false, linkTimeout-linkResend, linkBackoffCap*linkTimeout)
	if _, adopted := c.copyAt(t, linkTimeout+5*linkResend); !adopted {
		t.Fatalf("the copy was not adopted: %s", c.n.describe())
	}
	downs, givenUp := c.res.count(LinkDown), time.Duration(0)
	for _, after := range []time.Duration{linkTimeout/2 - time.Nanosecond, linkTimeout / 2, linkTimeout - time.Nanosecond, linkTimeout} {
		c.n.run(c.started.Add(linkTimeout + 5*linkResend + after).Sub(c.n.now))
		if c.res.count(LinkDown) != downs {
			givenUp = after
			break
		}
	}
	lost := newLostCopy(t, true, false, linkTimeout, linkBackoffCap*linkTimeout)
	lost.n.run(2 * linkTimeout)
	const span = 1000
	run := repeatedCopies(t, true, span*linkTimeout)
	if run.initiator != run.responder {
		t.Fatalf("the two ends started %d and %d handshakes; the sentence gives one figure for each", run.initiator, run.responder)
	}
	const longest = 1 + linkBackoffCap + linkBackoffCap/2
	checkStatedNumbers(t, "SPEC.md outside section 13", specOutsideTheLink(t), []statedNumber{
		{`Its confirmation is not answered, and exactly \x60([^\x60]+)\x60 after the copy it gives the channel up`, []string{fraction(givenUp)}},
		{`The longest \x60h\x60 is \x60([^\x60]+)\x60, when the last retransmission of the handshake goes out`, []string{fraction(lost.lastCopy.Sub(lost.started))}},
		{`as far as \x60(\d+) T\x60 after the attempt started where the step stood at its ceiling`, []string{decimal(longest)}},
		{`on a common channel for (\d+) seconds of \x60(\d+) T\x60, the responder gave a channel up (\d+) times, and each endpoint started (\d+) handshakes`,
			[]string{decimal(int(run.common / time.Second)), decimal(span), decimal(run.down), decimal(run.initiator)}},
	})
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`on a common channel for (\d+) seconds of a thousand rekey timeouts, the responder reported LinkDown (\d+) times, and each endpoint started (\d+) handshakes`,
			[]string{decimal(int(run.common / time.Second)), decimal(run.down), decimal(run.initiator)}},
	})
}

// The package documentation says in words for how long after the peer gave
// a channel up a copy of its lost record is taken, how many handshakes that
// costs the pair, and what the two JSON packages do with null for a tag.
// Each is what the implementation does.
func TestPackageDocumentationLostCopyAndNullSentencesAreWhatTheImplementationDoes(t *testing.T) {
	// The longest time: the copy of the handshake accepted at its last
	// retransmission, and the copy of the echo a nanosecond before the
	// candidate ends. It is counted in rekey timeouts begun.
	const h = linkTimeout - linkResend
	c := newLostCopy(t, true, false, h, linkBackoffCap*linkTimeout)
	if _, adopted := c.copyAt(t, linkTimeout+h-time.Nanosecond); !adopted {
		t.Fatalf("the copy was not adopted: %s", c.n.describe())
	}
	timeouts := int((h - time.Nanosecond + linkTimeout - 1) / linkTimeout)
	// The handshakes from the copy until the pair is on one channel again.
	p := newLostCopy(t, true, false, 20*linkResend, 0)
	if _, adopted := p.copyAt(t, linkTimeout+p.drawn()/2); !adopted {
		t.Fatalf("the copy was not adopted: %s", p.n.describe())
	}
	before := p.ini.handshakes + p.res.handshakes
	if _, ok := settlesAfter(p.n, linkTimeout); !ok {
		t.Fatalf("the pair is not on one channel a rekey timeout after the copy: %s", p.n.describe())
	}
	more := p.ini.handshakes + p.res.handshakes - before
	tag := goldenStatus().Tag
	v1 := "leaves the tag it reads into as it was"
	if err := json.Unmarshal([]byte("null"), &tag); err != nil || tag != goldenStatus().Tag {
		v1 = "changes the tag"
	}
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`delivered up to (\w+) rekey timeouts? after the peer gave the new channel up`, []string{wordsFor(t, timeouts)}},
		{`costs the pair the channel it had and (\w+) more handshakes?`, []string{wordsFor(t, more)}},
		{`encoding/json (leaves the tag it reads into as it was|changes the tag), and encoding/json/v2 (sets it to the zero tag|leaves it unchanged too)`, []string{v1, jsonV2NullOnATag(t)}},
	})
}

// channelRefusals returns the names of the errors with which a Channel with
// the default options refuses a record it opened before, one that has
// fallen behind the replay window unopened, and one more than MaxSkip ahead
// of the next one it expects.
func channelRefusals(t *testing.T) (again, behind, ahead string) {
	t.Helper()
	window, maxSkip, _ := ChannelOptions{}.defaults()
	known := []namedError{{ErrOutOfOrder, "ErrOutOfOrder"}, {ErrTooFarAhead, "ErrTooFarAhead"}, {ErrTooOld, "ErrTooOld"}, {ErrReplay, "ErrReplay"}}
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	seal := func() []byte {
		record, err := a.Seal([]byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	first, old := seal(), seal()
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("the first record: %v", err)
	}
	_, refused := b.Open(first, nil)
	again = nameOf(refused, known...)
	// The records after old, up to MaxSkip past the next one expected at a
	// time, carry the receiver past the window that old is in.
	for opened := uint(0); opened <= window; {
		var last []byte
		for range maxSkip {
			last = seal()
		}
		if _, err := b.Open(last, nil); err != nil {
			t.Fatalf("a record %d ahead: %v", maxSkip, err)
		}
		opened += maxSkip
	}
	_, refused = b.Open(old, nil)
	behind = nameOf(refused, known...)
	var far []byte
	for range maxSkip + 2 {
		far = seal()
	}
	_, refused = b.Open(far, nil)
	ahead = nameOf(refused, known...)
	return again, behind, ahead
}

// The package documentation names, in the table of a responder's rekey
// steps, the errors of Open that tell a responder its first record of a new
// epoch was lost, and, where it says what a gap of more than MaxSkip does,
// the error every later record is refused with. Each is the error a Channel
// returns there.
func TestPackageDocumentationRefusalNamesAreTheChannelsRefusals(t *testing.T) {
	again, behind, ahead := channelRefusals(t)
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`Open returns (\w+) none or (\w+) while those`, []string{again, behind}},
		{`that direction stops: every later record is refused with (\w+),`, []string{ahead}},
	})
}
