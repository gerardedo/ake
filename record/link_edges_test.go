// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// The tests in this file each hold one rule of a Link at the one value or
// the one input where it decides something: which ready passes a probe, what
// starts the count of echoes over, where the steps stop, which header an
// answer may have, and how old a candidate is before a full table gives it
// up.

// probeWithReadiesHeldBack returns a settled pair whose first end cannot
// start a handshake and has probed once: the peer answered every echo, the
// path held every answer back, and the probe failed. held has the readies.
// From then on the path carries nothing.
func probeWithReadiesHeldBack(t *testing.T) (n *linkSim, held []*simFrame) {
	t.Helper()
	n = upLinkSim(t)
	n.run(linkTimeout)
	a, b := n.a, n.b
	a.canInitiate = false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from == b && f.kind == pathRecord {
			held = append(held, f)
			return true, 0
		}
		return f.kind != pathRecord, 0
	}
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkStalled) != 1 || len(held) != 15 {
		t.Fatalf("after the first probe: %s; events %v; %d readies held back, want 15", statusString(s), a.events, len(held))
	}
	n.fate = loseEverything
	return n, held
}

// sealedByNextProbe runs until the next probe of e is over, on a path that
// carries nothing, and returns the number of records e sealed meanwhile:
// the probe's echoes. The probe is the application's, unless one that the
// Link remembered starts first when the limit on probes ends.
func (n *linkSim) sealedByNextProbe(e *simEnd) uint64 {
	n.t.Helper()
	before := e.l.Status().NextSequence
	if after := e.l.Status().ProbeAfter; after.After(n.now) {
		n.run(after.Sub(n.now))
	}
	out, err := e.l.Probe(n.now)
	if err != nil {
		n.t.Fatalf("%s: Probe: %v", e.name, err)
	}
	n.handle(e, out)
	if !e.l.Status().Probing {
		n.t.Fatalf("%s: no probe is running: %s", e.name, statusString(e.l.Status()))
	}
	n.run(linkTimeout/2 + 2*linkResend)
	if e.l.Status().Probing {
		n.t.Fatalf("%s: the probe is still running", e.name)
	}
	return e.l.Status().NextSequence - before
}

// Only the ready that returns the running probe's nonce passes it. A ready
// for an earlier probe, which the path held back until a later one runs,
// opens and passes nothing: the probe goes on, and the Link seeks on.
func TestLinkReadyOfAnEarlierProbeDoesNotPassTheRunningOne(t *testing.T) {
	n, held := probeWithReadiesHeldBack(t)
	a := n.a
	n.run(a.l.Status().ProbeAfter.Sub(n.now))
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	if !a.l.Status().Probing {
		t.Fatal("the second probe did not start")
	}
	for i, f := range held[:3] {
		if got := n.receiveOn(a, f.data); !got.Opened || len(got.Events) != 0 {
			t.Fatalf("held-back ready %d: opened=%v dropped=%v events=%v", i, got.Opened, got.Dropped, got.Events)
		}
		if s := a.l.Status(); !s.Probing || !s.Seeking || a.count(LinkRecovered) != 0 {
			t.Fatalf("a ready for an earlier probe passed the running one: %s; events %v", statusString(s), a.events)
		}
	}
	// Nothing answers the second probe, and it fails like the first.
	n.run(linkTimeout/2 + 2*linkResend)
	if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkStalled) != 2 || a.count(LinkRecovered) != 0 {
		t.Fatalf("after the second probe: %s; events %v", statusString(s), a.events)
	}
}

// A ready that arrives while the Link seeks and no probe is running ends
// nothing either: the probe it answers has failed, and what it says about
// the peer is as old as the path made it. Nor does it start the count of
// echoes over, which only an answer to the running test does: the probe
// after it seals one echo, and no resend, as it would have without it.
func TestLinkReadyWithNoProbeRunningNeitherEndsTheSeekNorStartsTheCountOver(t *testing.T) {
	n, held := probeWithReadiesHeldBack(t)
	a := n.a
	if got := n.receiveOn(a, held[0].data); !got.Opened || len(got.Events) != 0 {
		t.Fatalf("the held-back ready: opened=%v dropped=%v events=%v", got.Opened, got.Dropped, got.Events)
	}
	if s := a.l.Status(); s.Probing || !s.Seeking || a.count(LinkRecovered) != 0 {
		t.Fatalf("a ready for a probe that had failed ended the seek: %s; events %v", statusString(s), a.events)
	}
	// The first probe sealed fifteen echoes, one short of the quarter of
	// MaxSkip that resends may use.
	if a.l.maxSkip != 64 {
		t.Fatalf("MaxSkip %d, the test is written for 64", a.l.maxSkip)
	}
	if sealed := n.sealedByNextProbe(a); sealed != 1 {
		t.Fatalf("the probe after a ready that answered no running test sealed %d echoes, want 1", sealed)
	}
}

// A new sending epoch numbers its records from zero, so the echoes of the
// epoch before use up none of its sequence numbers: a rekey that completes
// on a channel whose share of echoes is partly spent leaves the share whole.
func TestLinkCompletedRekeyStartsTheEchoCountOver(t *testing.T) {
	n, silent := echoSim(t)
	a := n.a
	*silent = true
	if sealed := n.sealedByNextProbe(a); sealed != 15 {
		t.Fatalf("a probe nothing answers: %d echoes, want 15", sealed)
	}
	// The rekey completes well inside the limit on probes, so that no probe
	// is answered meanwhile.
	*silent = false
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(3 * linkResend)
	if s := a.l.Status(); s.Epoch != 1 || s.ReceiveEpoch != 1 || s.Rekeying || a.count(LinkRekeyCompleted) != 1 || a.count(LinkRecovered) != 0 {
		t.Fatalf("after the rekey: %+v; events %v", s, a.events)
	}
	if !a.l.Status().ProbeAfter.After(n.now) {
		t.Fatal("the limit on probes ended during the rekey")
	}
	*silent = true
	if sealed := n.sealedByNextProbe(a); sealed != 15 {
		t.Fatalf("a probe nothing answers, in the epoch after a rekey: %d echoes, want 15 again", sealed)
	}
}

// The first echo of a confirmation is counted like any other. A responder
// whose confirmation is answered by the initiator's data, and by no ready,
// has one echo unanswered: its probes of a peer that is then not heard seal
// twenty-three more, not twenty-four.
func TestLinkConfirmationsFirstEchoIsCounted(t *testing.T) {
	n := newLinkSim(t)
	a, b := n.a, n.b
	b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(a)))
	n.arrive(take(t, held, "answer", answerFrom(b)))
	n.arrive(take(t, held, "echo", recordFrom(a)))
	n.arrive(take(t, held, "ready", recordFrom(b)))
	// The responder's confirmation echo is lost, so no ready answers it.
	take(t, held, "the responder's confirmation echo", recordFrom(b))
	if slices.ContainsFunc(*held, recordFrom(b)) {
		t.Fatal("the responder sealed more than its ready and one echo")
	}
	if s := b.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("the responder before the data: %s", statusString(s))
	}
	frame, err := a.l.Seal([]byte("confirms"))
	if err != nil {
		t.Fatal(err)
	}
	if out := n.receiveOn(b, frame); !out.Delivered || b.l.Status().Confirming {
		t.Fatalf("the initiator's data: delivered=%v dropped=%v, status %s", out.Delivered, out.Dropped, statusString(b.l.Status()))
	}
	if b.l.maxSkip != 64 {
		t.Fatalf("MaxSkip %d, the test is written for 64", b.l.maxSkip)
	}
	n.fate = loseEverything
	before := b.l.Status().NextSequence
	each := spendEchoes(t, n, b)
	if got := b.l.Status().NextSequence - before; got != 23 {
		t.Fatalf("%d echoes sealed by probes after a confirmation's one, want 23; each probe: %v", got, each)
	}
}

// A probe that fails finds the probe step halved once for every whole eight
// rekey timeouts since the probe that failed before it, and not a nanosecond
// sooner. The step does not go below two resend intervals, where it starts,
// and the failure doubles what it found, up to eight rekey timeouts.
func TestLinkProbeStepHalvesForEveryEightTimeoutsSinceTheLastFailedProbe(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout)
	a := n.a
	a.canInitiate = false
	n.fate = loseEverything
	l := a.l
	const eight = linkBackoffCap * linkTimeout
	var failed time.Time
	// fails sets the probe step and has a probe fail that long after the
	// probe that failed before it. It returns how long the failure holds the
	// next probe back and the step it leaves. The probe fails at a Tick one
	// rekey timeout after it started, so that the limit of one probe per
	// rekey timeout ends with it and what holds the next one back is the
	// step alone.
	fails := func(step, after time.Duration) (delay, left time.Duration) {
		t.Helper()
		l.mu.Lock()
		l.probeStep = step
		l.mu.Unlock()
		at := n.now.Add(linkTimeout)
		if !failed.IsZero() {
			at = failed.Add(after)
		}
		n.now = at.Add(-linkTimeout)
		out, err := l.Probe(n.now)
		if err != nil {
			t.Fatalf("Probe %v after the last probe failed: %v", n.now.Sub(failed), err)
		}
		n.handle(a, out)
		n.now = at
		n.tick(a)
		if s := l.Status(); s.Probing || !s.Up {
			t.Fatalf("the probe did not fail: %s", statusString(s))
		}
		failed = at
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.probeAllowed.Sub(at), l.probeStep
	}
	for _, tc := range []struct {
		name        string
		step, after time.Duration
		want        time.Duration
	}{
		{"the first probe to fail", 16 * linkResend, 0, 16 * linkResend},
		{"a probe that fails four rekey timeouts after the last", 16 * linkResend, eight / 2, 16 * linkResend},
		{"a probe that fails a nanosecond under eight rekey timeouts after the last", 16 * linkResend, eight - time.Nanosecond, 16 * linkResend},
		{"a probe that fails eight rekey timeouts after the last", 16 * linkResend, eight, 8 * linkResend},
		{"a probe that fails a nanosecond under sixteen rekey timeouts after the last", 16 * linkResend, 2*eight - time.Nanosecond, 8 * linkResend},
		{"a probe that fails sixteen rekey timeouts after the last", 16 * linkResend, 2 * eight, 4 * linkResend},
		{"a probe that fails twenty-four rekey timeouts after the last", 16 * linkResend, 3 * eight, 2 * linkResend},
		{"a probe that fails thirty-two rekey timeouts after the last", 16 * linkResend, 4 * eight, 2 * linkResend},
		{"a step of three resend intervals, eight rekey timeouts after the last", 3 * linkResend, eight, 2 * linkResend},
		{"a step of two resend intervals, eight rekey timeouts after the last", 2 * linkResend, eight, 2 * linkResend},
		{"a step at its ceiling, eight rekey timeouts after the last", eight, eight, eight / 2},
		{"a step at its ceiling, a nanosecond under eight rekey timeouts after the last", eight, eight - time.Nanosecond, eight},
	} {
		delay, left := fails(tc.step, tc.after)
		if delay != tc.want {
			t.Fatalf("%s, with the step at %v, holds the next back for %v, want %v", tc.name, tc.step, delay, tc.want)
		}
		if want := min(2*tc.want, eight); left != want {
			t.Fatalf("%s leaves the probe step at %v, want %v: twice the delay, up to eight rekey timeouts", tc.name, left, want)
		}
	}
}

// The confirmation step doubles with each channel given up on a failed
// confirmation until it reaches eight rekey timeouts, and stays there: the
// wait before the next request is never drawn from a longer step.
func TestLinkConfirmationStepStopsAtEightTimeouts(t *testing.T) {
	n := upLinkSim(t)
	e, peer := n.a, n.b
	const ceiling = linkBackoffCap * linkTimeout
	step := linkResend
	for i := 1; i <= 12; i++ {
		n.requireSettled("before the channel is given up")
		// The peer says, on the channel, that it gave the channel up.
		c := peer.l.current
		wire, err := c.drv.sealInner(driverAbandoned, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := n.receiveOn(e, frameFor(c.tag, wire))
		if s := e.l.Status(); !slices.Contains(out.Events, LinkDown) || s.Up || !s.Seeking {
			t.Fatalf("abandoned record %d: events %v, status %s", i, out.Events, statusString(s))
		}
		if delay := e.l.Wake().Sub(n.now); !within(delay, step) {
			t.Fatalf("channel %d given up: the next request is due in %v, want a step of %v", i, delay, step)
		}
		step = min(2*step, ceiling)
		e.l.mu.Lock()
		got := e.l.confStep
		e.l.mu.Unlock()
		if got != step {
			t.Fatalf("channel %d given up: the confirmation step is %v, want %v", i, got, step)
		}
		// The application has the next request made at once, so that the
		// failures follow each other closely and no time brings the step
		// back.
		if _, err := e.l.ResetBackoff(n.now); err != nil {
			t.Fatal(err)
		}
		n.settleWithin("the next channel", linkTimeout)
	}
	if step != ceiling {
		t.Fatalf("the step reached %v in twelve failures, want the ceiling", step)
	}
}

// The answer is the first record of its channel, and its header is checked
// before its salt is used: a frame whose version, direction, epoch or
// sequence number is another's is malformed, whatever its salt, and no key
// is derived to find that out. The attempt is as it was, and the genuine
// answer is still taken.
func TestLinkAnswerWithAnotherHeaderIsMalformedBeforeItsSaltIsUsed(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	answer := take(t, held, "answer", answerFrom(n.b))
	const headerAt = ChannelTagSize + 1 + linkSaltSize
	genuine := answer.data[headerAt : headerAt+HeaderSize]
	if want := header(directionR2I, initialEpoch, 0); !slices.Equal(genuine, want[:]) {
		t.Fatalf("the genuine answer's header is %x, want %x", genuine, want)
	}
	l := n.a.l
	for name, change := range map[string]func(h []byte){
		"another version":                 func(h []byte) { h[0] = wireVersion + 1 },
		"version zero":                    func(h []byte) { h[0] = 0 },
		"the initiator's direction":       func(h []byte) { h[1] = directionI2R },
		"an unknown direction":            func(h []byte) { h[1] = 2 },
		"the next epoch":                  func(h []byte) { binary.BigEndian.PutUint32(h[2:6], epochWord(directionR2I, initialEpoch+1)) },
		"the initiator's epoch word":      func(h []byte) { binary.BigEndian.PutUint32(h[2:6], epochWord(directionI2R, initialEpoch)) },
		"one bit of the epoch word, high": func(h []byte) { h[2] ^= 0x80 },
		"one bit of the epoch word, low":  func(h []byte) { h[5] ^= 1 },
		"the second sequence number":      func(h []byte) { h[HeaderSize-1] = 1 },
		"a sequence number far ahead":     func(h []byte) { h[6] = 1 },
	} {
		forged := append([]byte(nil), answer.data...)
		change(forged[headerAt : headerAt+HeaderSize])
		if slices.Equal(forged, answer.data) {
			t.Fatalf("%s: the frame is the genuine one", name)
		}
		var base linkBase
		withLock(l, func() { base = *l.attempt.base })
		out, err := l.Receive(n.now, forged)
		if err != nil || !errors.Is(out.Dropped, ErrMalformed) || len(out.Send) != 0 || len(out.Events) != 0 || out.Opened {
			t.Fatalf("%s: dropped=%v send=%d events=%v opened=%v, %v; want it dropped as malformed", name, out.Dropped, len(out.Send), out.Events, out.Opened, err)
		}
		// The refusal is the Link's own, made on the header alone. A frame
		// that got as far as a channel derived from its salt would be
		// refused by that channel, in its words.
		if !strings.Contains(out.Dropped.Error(), "answer is not the first record of its channel") {
			t.Fatalf("%s: dropped for %q, which is not the refusal of the header check", name, out.Dropped)
		}
		var unchanged bool
		withLock(l, func() {
			unchanged = l.attempt != nil && !l.attempt.gotAnswer && l.attempt.ch == nil && *l.attempt.base == base
		})
		if s := l.Status(); !unchanged || !s.Attempt || s.Answered || s.Up {
			t.Fatalf("%s changed the attempt: %s", name, statusString(s))
		}
	}
	n.arrive(answer)
	if s := l.Status(); !s.Answered {
		t.Fatalf("the genuine answer after the forged ones: %s", statusString(s))
	}
}

// A full candidate table gives up its oldest candidate for a newcomer once
// that one is a quarter of a rekey timeout old, and not a moment sooner.
// The limit on admissions has the same length, so the age decides by itself
// only for candidates that were made later than their handshakes were
// taken: those whose first record arrived damaged and whose later copy
// opened.
func TestLinkFullTableGivesUpItsOldestAfterAQuarterTimeout(t *testing.T) {
	n := upLinkSim(t)
	const quarter = linkTimeout / linkEvictDivisor
	n.run(quarter)
	e := n.b
	fresh := func() *linkHandshake {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		return h
	}
	// Eight handshakes are taken with their first record damaged, and held.
	var shakes []*linkHandshake
	for range maxLinkCandidates {
		h := fresh()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, []byte("not the record")); !consumed || !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("a damaged first record: consumed=%v, %v", consumed, err)
		}
		shakes = append(shakes, h)
	}
	// A quarter of a rekey timeout later the limit on admissions has room
	// again, and the intact copies arrive: eight candidates, made then.
	n.now = n.now.Add(quarter)
	made := n.now
	for i, h := range shakes {
		out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 1 {
			t.Fatalf("intact copy %d: known=%v dropped=%v, %d frames, %v", i, out.Known, out.Dropped, len(out.Send), err)
		}
	}
	if s := e.l.Status(); s.Candidates != maxLinkCandidates {
		t.Fatalf("%d candidates, want %d", s.Candidates, maxLinkCandidates)
	}
	for _, age := range []time.Duration{0, linkResend, 2 * linkResend, quarter / 2, quarter - time.Nanosecond} {
		n.now = made.Add(age)
		h := fresh()
		if _, offerErr, _ := offer(t, n, e, h); !errors.Is(offerErr, ErrNotAdmitted) || h.spent {
			t.Fatalf("a ninth handshake with the oldest candidate %v old: %v, spent=%v; want it refused unspent", age, offerErr, h.spent)
		}
	}
	n.now = made.Add(quarter)
	ninth := fresh()
	if sent, offerErr, acceptErr := offer(t, n, e, ninth); offerErr != nil || acceptErr != nil || len(sent) != 1 {
		t.Fatalf("a ninth handshake with the oldest candidate a quarter timeout old: offer %v, accept %v, %d frames", offerErr, acceptErr, len(sent))
	}
	if s := e.l.Status(); s.Candidates != maxLinkCandidates {
		t.Fatalf("%d candidates after the ninth, want %d", s.Candidates, maxLinkCandidates)
	}
	// The oldest made room: its handshake is known, and no answer is kept
	// for it. The second oldest still has its own.
	n.now = n.now.Add(linkResend)
	for i, frames := range []int{0, 1} {
		h := shakes[i]
		out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil || !out.Known || len(out.Send) != frames {
			t.Fatalf("candidate %d after the ninth: known=%v, %d frames, %v; want %d", i, out.Known, len(out.Send), err, frames)
		}
	}
}

// ErrSessionBinding from AcceptHandshake comes with either value of
// consumed. A rekey handshake of the channel's initiator, between the Link's
// two identity keys and for the channel in use, made with another AppInfo
// that this application's ake.Accept admits, passes the Link's own check of
// the identities and is refused by the channel's Driver for its binding:
// the error is ErrSessionBinding, the Link has taken the pending session
// over and destroyed it, and the channel is as it was.
func TestLinkAcceptHandshakeConsumesARekeyHandshakeWithAnotherBinding(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	tag := initiator.l.Status().Tag
	from, to := initiator.party, responder.party
	pair := to.prekey(t)
	public := pair.Public()
	otk, err := public.Verify(to.bundle)
	if err != nil {
		t.Fatal(err)
	}
	const other = "record-link-test-other-v1"
	session, initial, err := ake.Initiate(from.id, to.bundle, otk, ake.InitiateOptions{InitiatorID: from.name, AppInfo: other})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := initial.Digest()
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := SealLinkPurpose(session, PurposeRekey, tag, initiator.l.optDigest)
	session.Zero()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := responder.l.OfferHandshake(n.now, digest, nonce, ciphertext); err != nil || out.Known {
		t.Fatalf("OfferHandshake: known=%v, %v", out.Known, err)
	}
	store := &memoryStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{pair.ID(): pair}}
	pending, err := ake.Accept(context.Background(), to.id, to.spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: from.name, ExpectedIdentity: from.id.Public(), ExpectedAppInfo: other,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, consumed, err := responder.l.AcceptHandshake(n.now, pending, digest, nonce, ciphertext)
	if !consumed || !errors.Is(err, ErrSessionBinding) || len(out.Send) != 0 || len(out.Events) != 0 {
		t.Fatalf("AcceptHandshake: consumed=%v, %d frames, events %v, %v; want it consumed and ErrSessionBinding", consumed, len(out.Send), out.Events, err)
	}
	// The Link took the pending session over and destroyed it.
	if _, _, err := pending.Open(nonce, ciphertext, []byte(linkPurposeLabel)); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the pending session after AcceptHandshake took it over: %v, want it closed", err)
	}
	// A later copy is known, and the channel carries records as before.
	if out, err := responder.l.OfferHandshake(n.now, digest, nonce, ciphertext); err != nil || !out.Known {
		t.Fatalf("a later copy: known=%v, %v", out.Known, err)
	}
	if s := responder.l.Status(); !s.Up || s.Tag != tag || s.Rekeying {
		t.Fatalf("the responder after it: %s, rekeying %v", statusString(s), s.Rekeying)
	}
	n.exchange("after the refused rekey handshake")
}

// A frame for a candidate that the candidate's Driver refuses is reported
// in LinkOutput.Dropped: a damaged echo with the reason Channel.Open gives,
// ErrAuthentication. A Link destroys a candidate together with its Driver,
// so it holds none whose Driver cannot be used; were it to hold one, the
// error of that Driver's Receive would be the reason reported.
func TestAFrameACandidateRefusesIsReportedInDropped(t *testing.T) {
	p := newRefusalPair(t)
	now := linkStart
	h := p.start(p.a, now)
	p.tick(p.b, now)
	answer := p.offer(p.b, now, h)
	if len(answer.Send) != 1 {
		t.Fatalf("the responder sent %d frames for the handshake, want its answer", len(answer.Send))
	}
	echoed := p.receive(p.a, now, answer.Send[0])
	if len(echoed.Send) == 0 {
		t.Fatal("the initiator sent nothing on the channel its answer made")
	}
	damaged := slices.Clone(echoed.Send[0])
	damaged[len(damaged)-1] ^= 1
	if out := p.receive(p.b, now, damaged); !errors.Is(out.Dropped, ErrAuthentication) {
		t.Fatalf("a damaged frame for the candidate: dropped %v, want ErrAuthentication", out.Dropped)
	}
	withLock(p.b, func() {
		if len(p.b.candidates) != 1 {
			t.Fatalf("the responder holds %d candidates, want the one the handshake made", len(p.b.candidates))
		}
		p.b.candidates[0].drv.Zero()
	})
	if out := p.receive(p.b, now, echoed.Send[0]); !errors.Is(out.Dropped, ErrClosed) {
		t.Fatalf("a frame for a candidate whose Driver is zeroed: dropped %v, want ErrClosed", out.Dropped)
	}
}
