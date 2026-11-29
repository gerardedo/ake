// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"
)

// The tests in this file hold the count a Link keeps of its unanswered
// echoes: how its share of MaxSkip is spent, what a record of the peer's
// allows once it is spent, and what starts the count over. They read it
// from LinkStatus.NextSequence and from what Probe returns.

// probeSealing starts a probe at e as soon as the limit on probes allows,
// runs the simulation until the probe has passed or failed, and returns the
// number of records e sealed meanwhile. The error is Probe's.
func (n *linkSim) probeSealing(e *simEnd) (sealed uint64, err error) {
	n.t.Helper()
	if after := e.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	before := e.l.Status().NextSequence
	out, err := e.l.Probe(n.now)
	if err != nil {
		return 0, err
	}
	n.handle(e, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if e.l.Status().Probing {
		n.t.Fatalf("%s: the probe is still running", e.name)
	}
	return e.l.Status().NextSequence - before, nil
}

// echoSim returns a settled pair whose first end cannot start a handshake,
// on a path that carries no hints and, while silent is set, nothing else.
func echoSim(t *testing.T) (n *linkSim, silent *bool) {
	t.Helper()
	n = upLinkSim(t)
	n.run(linkTimeout)
	n.a.canInitiate = false
	silent = new(bool)
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return *silent || f.kind == pathHint, 0
	}
	return n, silent
}

// spendEchoes probes a silent peer until Probe says the share is spent, and
// returns the echoes each probe sealed.
func spendEchoes(t *testing.T, n *linkSim, e *simEnd) (each []uint64) {
	t.Helper()
	for len(each) < 200 {
		sealed, err := n.probeSealing(e)
		if errors.Is(err, ErrProbeSpent) {
			return each
		}
		if err != nil {
			t.Fatal(err)
		}
		each = append(each, sealed)
	}
	t.Fatal("the share of echoes was never spent")
	return nil
}

// With MaxSkip at 64 and a peer that is not heard, the first sixteen echoes
// are spent with a resend every resend interval and the next eight with one
// echo for each probe, and then Probe is refused: a quarter, and up to three
// eighths. Past that, each probe that follows a record of the peer's seals
// one echo, and one only, up to thirty-two, half of MaxSkip; then nothing
// the peer sends allows another.
func TestLinkSpendsItsShareOfEchoesInThreeSteps(t *testing.T) {
	n, silent := echoSim(t)
	a, b := n.a, n.b
	*silent = true
	start := a.l.Status().NextSequence
	each := spendEchoes(t, n, a)
	// A probe lasts fifteen resend intervals: the first seals its echo
	// fifteen times.
	if len(each) < 2 || each[0] != 15 {
		t.Fatalf("echoes sealed by each probe: %v; want fifteen by the first", each)
	}
	var total uint64
	for i, sealed := range each {
		total += sealed
		if sealed != 1 && total > 16 {
			t.Fatalf("probe %d sealed %d echoes and took the count to %d: resends went past a quarter of MaxSkip; each probe: %v", i+1, sealed, total, each)
		}
	}
	if total != 24 {
		t.Fatalf("%d echoes sealed before Probe was refused, want three eighths of MaxSkip; each probe: %v", total, each)
	}
	// Refused from here on, and nothing more is sealed.
	n.run(2 * linkTimeout)
	if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
		t.Fatalf("Probe with the share spent: %v", err)
	}
	if got := a.l.Status().NextSequence - start; got != 24 {
		t.Fatalf("%d records sealed with the share spent, want 24 still", got)
	}

	// heard passes this end records the peer sealed. The limit on probes
	// has ended by then, so that the probe after it is the test's.
	heard := func(records int) {
		t.Helper()
		for i := range records {
			frame, err := b.l.Seal([]byte("heard"))
			if err != nil {
				t.Fatal(err)
			}
			if out := n.receiveOn(a, frame); !out.Delivered {
				t.Fatalf("the peer's record %d: dropped %v", i, out.Dropped)
			}
		}
	}
	for ; total < 32; total++ {
		// One record or three: one echo either way.
		heard(1 + 2*int(total%2))
		if sealed, err := n.probeSealing(a); err != nil || sealed != 1 {
			t.Fatalf("with %d echoes unanswered, the probe after the peer was heard: %d echoes, %v", total, sealed, err)
		}
		if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
			t.Fatalf("with %d echoes unanswered, a second probe after the peer was heard: %v", total+1, err)
		}
	}
	heard(3)
	if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
		t.Fatalf("a probe after the peer was heard, with half of MaxSkip unanswered: %v", err)
	}
	if got := a.l.Status().NextSequence - start; got != 32 {
		t.Fatalf("%d records sealed in all, want half of MaxSkip", got)
	}
	// The application's half is untouched: its record still opens.
	*silent = false
	frame, err := a.l.Seal([]byte("the application's"))
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receiveOn(b, frame); !out.Delivered {
		t.Fatalf("the application's record after the echoes: dropped %v", out.Dropped)
	}
}

// spendToHalf probes a silent peer until the share of echoes of e is spent,
// and then has e hear a record of the peer's before each further probe,
// until half of MaxSkip in echoes are unanswered.
func spendToHalf(t *testing.T, n *linkSim, e *simEnd) {
	t.Helper()
	var total uint64
	for _, sealed := range spendEchoes(t, n, e) {
		total += sealed
	}
	half := uint64(e.l.Status().MaxSkip) / 2
	for ; total < half; total++ {
		// The limit on probes has ended before the peer is heard, so that
		// the probe after it is the test's and not one the record asks for.
		if after := e.l.Status().ProbeAfter; after.After(n.now) {
			n.run(after.Sub(n.now))
		}
		frame, err := e.peer.l.Seal([]byte("heard"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(e, frame); !out.Delivered {
			t.Fatalf("the peer's record: dropped %v", out.Dropped)
		}
		if sealed, err := n.probeSealing(e); err != nil || sealed != 1 {
			t.Fatalf("with %d echoes unanswered, the probe after the peer was heard: %d echoes, %v", total, sealed, err)
		}
	}
}

// An end that cannot start a handshake, whose probes failed while the peer
// did not hear it, and that has half of MaxSkip in echoes unanswered, stays
// up and seeking while records flow in both directions (SPEC.md section 13,
// "A channel that cannot be tested"). No echo can be sealed: neither the
// first echo of a probe nor the resend that a record of the peer's draws
// for a running probe is sealed at the half, so Probe returns ErrProbeSpent
// and no probe ends the seek. A rekey by the channel's initiator gives each
// sending direction a new epoch, which counts no echo: the next record of
// the peer's asks for a probe, the probe passes, and the seek ends with
// LinkRecovered, with no channel adopted and no handshake but the rekey's.
func TestLinkEndAtItsShareOfEchoesSeeksUntilTheInitiatorRekeys(t *testing.T) {
	n, silent := echoSim(t)
	a, b := n.a, n.b
	*silent = true
	spendToHalf(t, n, a)
	*silent = false
	for i := range 3 {
		n.exchange(fmt.Sprintf("with the share spent, exchange %d", i+1))
		n.run(linkTimeout)
	}
	if _, err := n.probeSealing(a); !errors.Is(err, ErrProbeSpent) {
		t.Fatalf("Probe with half of MaxSkip unanswered while records flow: %v", err)
	}
	if s := a.l.Status(); !s.Up || !s.Seeking || s.Attempt {
		t.Fatalf("with half of MaxSkip unanswered while records flow: %s; want up and seeking, with no attempt", statusString(s))
	}
	adoptions := func() int {
		return a.count(LinkUp) + a.count(LinkReplaced) + b.count(LinkUp) + b.count(LinkReplaced)
	}
	recovered, adopted, started := a.count(LinkRecovered), adoptions(), a.handshakes+b.handshakes
	if err := n.rekey(); err != nil {
		t.Fatalf("a rekey by the initiator of the channel: %v", err)
	}
	start := n.now
	for a.count(LinkRecovered) == recovered {
		if n.now.Sub(start) > 2*linkResend {
			t.Fatalf("two resend intervals after the initiator began a rekey the seek has not ended: %s; events %v", n.describe(), a.events)
		}
		n.run(linkResend / 10)
	}
	t.Logf("the seek ended %v after the rekey began", n.now.Sub(start))
	if s := a.l.Status(); s.Seeking || !s.Up || adoptions() != adopted || a.handshakes+b.handshakes != started {
		t.Fatalf("after the rekey: %s; %d adoptions and %d handshakes for a new channel; want the seek over on the channel both held, and none of either", statusString(s), adoptions()-adopted, a.handshakes+b.handshakes-started)
	}
}

// The resend that a record of the peer's draws is a probe's, and a
// confirmation does not make it. With MaxSkip at 60 a quarter is 15, the
// number of echoes a confirmation seals in half a rekey timeout of thirty
// resend intervals, so the count of an initiator's confirmation reaches the
// quarter at its last echo. The schedule is that of
// TestLinkAttemptsEchoesComeOnTopOfTheConfirmationsWhileThePeerConfirms:
// nothing of the initiator's arrives after the echo the responder adopted
// on. Just before both confirmations end, a record of the responder's
// application opens at the initiator, which data does not confirm: it
// seals nothing in that step.
func TestLinkConfirmationMakesNoResendForARecordOfThePeers(t *testing.T) {
	sequence := func(f *simFrame) (uint64, bool) {
		if f.kind != pathRecord || len(f.data) < ChannelTagSize+1+HeaderSize || f.data[ChannelTagSize] != frameRecord {
			return 0, false
		}
		return binary.BigEndian.Uint64(f.data[ChannelTagSize+1+6:]), true
	}
	const skip = 60
	const hold = 29*linkResend + linkResend/2
	n := newLinkSim(t)
	a, b := n.a, n.b
	for _, e := range []*simEnd{a, b} {
		e.options = func(o LinkOptions) LinkOptions {
			o.Channel.MaxSkip = skip
			return o
		}
	}
	b.canInitiate = false
	echoes := 0
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch {
		case f.kind == pathHint:
			return true, 0
		case f.kind == pathHandshake || f.isAnswer():
			return false, 0
		}
		number, ok := sequence(f)
		switch {
		case !ok:
			return true, 0
		case f.from == a:
			return number != 0, hold
		case number < 2:
			return true, 0
		}
		echoes++
		return echoes > 1, 0
	}
	n.start()
	n.run(hold + linkTimeout/2 - linkResend/10)
	sa, sb := a.l.Status(), b.l.Status()
	if !sa.Up || !sb.Up || sa.Tag != sb.Tag || !sa.Confirming || sa.Probing || !sa.Initiator {
		t.Fatalf("when both confirmations are about to end: %s", n.describe())
	}
	a.l.mu.Lock()
	counted := a.l.echoes
	a.l.mu.Unlock()
	if counted < skip/linkEchoResendShare {
		t.Fatalf("the initiator's confirmation counts %d echoes, want the quarter of MaxSkip, %d", counted, skip/linkEchoResendShare)
	}
	frame, err := b.l.Seal([]byte("the responder's"))
	if err != nil {
		t.Fatal(err)
	}
	before := a.l.Status().NextSequence
	out := n.receiveOn(a, frame)
	if !out.Opened {
		t.Fatalf("the responder's record did not open at the initiator: %v", out.Dropped)
	}
	if s := a.l.Status(); s.NextSequence != before || !s.Confirming {
		t.Fatalf("a record of the peer's opened while the initiator's confirmation ran at the quarter: it sealed %d records and confirms %v; want none, and the confirmation running", s.NextSequence-before, s.Confirming)
	}
}

// A probe whose first echo is sealed with the count past the quarter, on
// the credit of a record of the peer's, makes no resend at its resend times,
// and one when a record of the peer's opens while it runs: two echoes in
// all, the second past the quarter. A second record draws nothing more.
// When the probe is answered it leaves a remainder of one, which is within
// a quarter of MaxSkip, as SPEC.md section 13, rule 12, says every
// remainder is.
func TestLinkProbePastTheQuarterSealsTwoEchoesAndLeavesARemainderWithinIt(t *testing.T) {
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
		t.Fatalf("Probe after the peer was heard, past three eighths: %v", err)
	}
	n.handle(a, out)
	n.run(3 * linkResend)
	if got := a.l.Status().NextSequence - start; got != 1 {
		t.Fatalf("the probe sealed %d echoes in three resend intervals, want its first only", got)
	}
	// The path is back: the echo that the next record of the peer's draws
	// reaches the peer, whose ready answers the probe.
	*silent = false
	heard()
	heard()
	if got := a.l.Status().NextSequence - start; got != 2 || !a.l.Status().Probing {
		t.Fatalf("after two records of the peer's opened, the probe sealed %d echoes in all, probing %v; want two, and the probe running", got, a.l.Status().Probing)
	}
	n.run(linkTimeout/2 + linkResend)
	if a.l.Status().Probing || a.count(LinkRecovered) == 0 {
		t.Fatalf("the probe was not answered: %s; events %v", statusString(a.l.Status()), a.events)
	}
	a.l.mu.Lock()
	carried, quarter := a.l.echoesCarried, a.l.maxSkip/linkEchoResendShare
	a.l.mu.Unlock()
	if carried > quarter || carried != 1 {
		t.Fatalf("the answered probe left a remainder of %d, want one, within the quarter %d", carried, quarter)
	}
}

// The count of unanswered echoes belongs to a sending epoch, and the resend
// that a record of the peer's draws for a running probe is refused only by a
// count of the epoch the endpoint seals in. Here a probe runs with the
// count past the quarter when a rekey gives the endpoint's direction a new
// epoch; a record of the peer's that opens at the moment the new epoch
// begins draws no echo, since the count of the old epoch says nothing of
// the new one, and the probe resends at its next resend time as any probe
// of a new epoch does.
func TestLinkProbeResendDrawnByARecordCountsOnlyTheEpochItSealsIn(t *testing.T) {
	n, silent := echoSim(t)
	a, b := n.a, n.b
	*silent = true
	spendEchoes(t, n, a)
	if after := a.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	frame, err := b.l.Seal([]byte("heard"))
	if err != nil {
		t.Fatal(err)
	}
	n.receiveOn(a, frame)
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	// The rekey runs with the path back for everything but the records a
	// seals in its old epoch, its echoes among them, which a party drops:
	// the probe is not answered. The rekey's control frames are no records,
	// and a's records of the new epoch pass.
	epoch := a.l.Status().Epoch
	direction := byte(directionR2I)
	if a.l.Status().Initiator {
		direction = directionI2R
	}
	old := epochWord(direction, epoch)
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.kind == pathHint {
			return true, 0
		}
		_, _, word, _, ok := recordHeader(f.data)
		return ok && f.from == a && word == old, 0
	}
	*silent = false
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	for a.l.Status().Epoch == epoch {
		if !a.l.Status().Probing {
			t.Fatalf("the probe ended before the rekey gave the endpoint a new epoch: %s; events %v", statusString(a.l.Status()), a.events)
		}
		n.run(linkResend / 100)
	}
	frame, err = b.l.Seal([]byte("in the new epoch"))
	if err != nil {
		t.Fatal(err)
	}
	before := a.l.Status().NextSequence
	if got := n.receiveOn(a, frame); !got.Opened {
		t.Fatalf("the peer's record after the rekey: dropped %v", got.Dropped)
	}
	if s := a.l.Status(); s.NextSequence != before || !s.Probing {
		t.Fatalf("a record of the peer's opened at the start of a new sending epoch, with a probe running: it sealed %d records, probing %v; want none, and the probe running", s.NextSequence-before, s.Probing)
	}
}

// A ready that answers the probe that is running starts the count over: the
// probe after it has the whole first quarter for its resends again.
func TestLinkAnsweredProbeStartsTheEchoCountOver(t *testing.T) {
	n, silent := echoSim(t)
	a := n.a
	*silent = true
	if sealed, err := n.probeSealing(a); err != nil || sealed != 15 {
		t.Fatalf("a probe nothing answers: %d echoes, %v", sealed, err)
	}
	*silent = false
	if sealed, err := n.probeSealing(a); err != nil || sealed != 1 || a.count(LinkRecovered) != 1 {
		t.Fatalf("a probe the peer answers: %d echoes, %v; events %v", sealed, err, a.events)
	}
	*silent = true
	if sealed, err := n.probeSealing(a); err != nil || sealed != 15 {
		t.Fatalf("a probe nothing answers, after one that was answered: %d echoes, %v; want fifteen again", sealed, err)
	}
}

// The count belongs to the channel. A channel adopted in place of one whose
// share was spent has its own: it is confirmed and probed like any other.
func TestLinkAdoptionStartsTheEchoCountOver(t *testing.T) {
	n, silent := echoSim(t)
	a, b := n.a, n.b
	*silent = true
	spendEchoes(t, n, a)
	old := a.l.Status().Tag
	// The peer restarts and starts a channel, which this end adopts and
	// confirms with an echo of its own.
	*silent = false
	n.boot(b)
	n.run(4 * linkResend)
	n.requireSettled("after the peer restarted")
	if s := a.l.Status(); s.Tag == old || s.Initiator || a.count(LinkDown) != 0 {
		t.Fatalf("after the peer restarted: %s; events %v", statusString(s), a.events)
	}
	*silent = true
	if sealed, err := n.probeSealing(a); err != nil || sealed != 15 {
		t.Fatalf("a probe nothing answers on the new channel: %d echoes, %v; want fifteen", sealed, err)
	}
}

// The readies an end seals for the peer's echoes are not counted against
// its own: an end that answers a peer's probes for as long as the peer sends
// them still has its whole share.
func TestLinkAnswersToThePeersEchoesAreNotCounted(t *testing.T) {
	n, silent := echoSim(t)
	a, b := n.a, n.b
	// What this end sends is lost, so the peer's probes go unanswered and
	// each seals its echo again and again.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return *silent || f.from == a || f.kind == pathHint, 0
	}
	b.canInitiate = false
	before := a.l.Status().NextSequence
	for range 3 {
		if _, err := n.probeSealing(b); err != nil {
			t.Fatal(err)
		}
	}
	if answered := a.l.Status().NextSequence - before; answered < 16 {
		t.Fatalf("this end sealed %d readies for the peer's echoes", answered)
	}
	*silent = true
	if each := spendEchoes(t, n, a); len(each) != 10 || each[0] != 15 {
		t.Fatalf("echoes sealed by each probe after the peer's: %v", each)
	}
}

// The echoes of an attempt are not counted, and they come on top of those
// of the initiator's own confirmation for as long as the peer's
// confirmation of the channel runs. The schedule here has the most of them
// there can be with MaxSkip at 64 and a rekey timeout of thirty resend
// intervals. The first echo of the attempt is held back until half a
// resend interval before the attempt's deadline and is the only record of
// the initiator's that arrives; the responder adopts on it, and the one
// echo of its confirmation that arrives has the initiator adopt and
// confirm. When both confirmations are about to end, the initiator has
// sealed 29 echoes of the attempt and 15 of its confirmation past the one
// record the responder opened: 44.
//
// With paused set the initiator's process then stops for more than a rekey
// timeout. The Tick that finds its confirmation that far overdue gives it
// one further resend interval and seals a sixteenth echo. That is not a
// forty-fifth past what the peer opened on a channel the peer holds: the
// responder's confirmation ended long before, and it gave the channel up.
func TestLinkAttemptsEchoesComeOnTopOfTheConfirmationsWhileThePeerConfirms(t *testing.T) {
	sequence := func(f *simFrame) (uint64, bool) {
		if f.kind != pathRecord || len(f.data) < ChannelTagSize+1+HeaderSize || f.data[ChannelTagSize] != frameRecord {
			return 0, false
		}
		return binary.BigEndian.Uint64(f.data[ChannelTagSize+1+6:]), true
	}
	const hold = 29*linkResend + linkResend/2
	for _, paused := range []bool{false, true} {
		n := newLinkSim(t)
		a, b := n.a, n.b
		b.canInitiate = false
		echoes := 0
		n.fate = func(f *simFrame) (bool, time.Duration) {
			switch {
			case f.kind == pathHint:
				return true, 0
			case f.kind == pathHandshake || f.isAnswer():
				return false, 0
			}
			number, ok := sequence(f)
			switch {
			case !ok:
				return true, 0
			case f.from == a:
				// The first echo of the attempt arrives late, and nothing
				// else the initiator seals arrives at all.
				return number != 0, hold
			case number < 2:
				// The responder's ready.
				return true, 0
			}
			// Of the responder's confirmation the first echo arrives.
			echoes++
			return echoes > 1, 0
		}
		n.start()
		n.run(hold + linkTimeout/2 - linkResend/10)
		sa, sb := a.l.Status(), b.l.Status()
		if !sa.Up || !sb.Up || sa.Tag != sb.Tag || !sa.Confirming || !sb.Confirming {
			t.Fatalf("paused %v: when both confirmations are about to end: %s", paused, n.describe())
		}
		own := func() uint64 {
			a.l.mu.Lock()
			defer a.l.mu.Unlock()
			return a.l.echoes
		}
		// The responder opened the record numbered zero and no other. The
		// initiator sealed one ready, for the one echo it opened.
		const readies = 1
		if past, counted := sa.NextSequence-1-readies, own(); past != 44 || counted != 15 {
			t.Fatalf("paused %v: the initiator has %d echoes past the one record the peer opened, %d of them its confirmation's; want 44 and 15", paused, past, counted)
		}
		if !paused {
			continue
		}
		a.pausedUntil = n.now.Add(linkTimeout + 2*linkResend)
		n.run(linkTimeout + 2*linkResend + linkResend/2)
		sa, sb = a.l.Status(), b.l.Status()
		if !sa.Up || !sa.Confirming || own() != 16 || sa.NextSequence-1-readies != 45 {
			t.Fatalf("after a pause of more than a rekey timeout: %s; the initiator counts %d echoes of its confirmation and has %d past the record the peer opened; want the confirmation given one further resend interval, 16 and 45",
				statusString(sa), own(), sa.NextSequence-1-readies)
		}
		if sb.Up || b.count(LinkDown) != 1 {
			t.Fatalf("after the pause the peer still holds the channel: %s; events %v", statusString(sb), b.events)
		}
		n.run(linkResend)
		if s := a.l.Status(); s.Up || a.count(LinkDown) != 1 {
			t.Fatalf("one resend interval after the pause: %s; events %v", statusString(s), a.events)
		}
	}
}
