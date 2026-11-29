// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// refusalPair is two Links driven by hand, with no path between them, and a
// second Link of bob's whose options differ: a handshake of alice's that is
// offered to it is refused for its options.
type refusalPair struct {
	t      *testing.T
	a, b   *Link
	pa, pb *linkParty
	other  *Link
}

func newRefusalPair(t *testing.T) *refusalPair {
	t.Helper()
	p := &refusalPair{t: t, pa: newLinkParty(t, "alice", 0xa1), pb: newLinkParty(t, "bob", 0xb2)}
	link := func(local, peer *linkParty, stream string, change func(*LinkOptions)) *Link {
		opts := linkTestOptions(local, peer)
		opts.Rand = newStreamReader(stream)
		if change != nil {
			change(&opts)
		}
		l, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Zero)
		return l
	}
	p.a = link(p.pa, p.pb, "refusal alice", nil)
	p.b = link(p.pb, p.pa, "refusal bob", nil)
	p.other = link(p.pb, p.pa, "refusal other", func(o *LinkOptions) { o.Driver.RekeyTimeout = 20 * linkResend })
	return p
}

func (p *refusalPair) tick(l *Link, now time.Time) LinkOutput {
	p.t.Helper()
	out, err := l.Tick(now)
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

func (p *refusalPair) receive(l *Link, now time.Time, frame []byte) LinkOutput {
	p.t.Helper()
	out, err := l.Receive(now, frame)
	if err != nil {
		p.t.Fatal(err)
	}
	return out
}

// offer passes a handshake to l as an application does.
func (p *refusalPair) offer(l *Link, now time.Time, h *linkHandshake) LinkOutput {
	p.t.Helper()
	out, err := l.OfferHandshake(now, h.digest, h.nonce, h.ciphertext)
	if err != nil || out.Known {
		p.t.Fatalf("OfferHandshake: known %v, %v", out.Known, err)
	}
	pending, err := h.accept()
	if err != nil {
		p.t.Fatal(err)
	}
	out, consumed, err := l.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
	if !consumed || err != nil {
		p.t.Fatalf("AcceptHandshake: consumed %v, %v", consumed, err)
	}
	return out
}

// start has from start a new-channel attempt at now, after its timers ran.
func (p *refusalPair) start(from *Link, now time.Time) *linkHandshake {
	p.t.Helper()
	fp, tp := p.pa, p.pb
	if from == p.b {
		fp, tp = p.pb, p.pa
	}
	p.tick(from, now)
	session, h := newLinkHandshake(p.t, fp, tp, PurposeNewChannel, ChannelTag{}, from.optDigest)
	if _, err := from.StartChannel(now, session, []byte("handshake")); err != nil {
		session.Zero()
		p.t.Fatalf("StartChannel: %v; %s", err, statusString(from.Status()))
	}
	return h
}

// refuse has bob's Link with other options refuse alice's handshake at now
// and alice receive the refusal.
func (p *refusalPair) refuse(now time.Time, h *linkHandshake) {
	p.t.Helper()
	refusal := p.offer(p.other, now, h)
	if len(refusal.Send) != 1 || !slices.Contains(refusal.Events, LinkOptionsMismatch) {
		p.t.Fatalf("the Link with other options sent %d frames, events %v; want one refusal", len(refusal.Send), refusal.Events)
	}
	out := p.receive(p.a, now, refusal.Send[0])
	if !errors.Is(out.Dropped, ErrOptionsMismatch) || !slices.Contains(out.Events, LinkOptionsMismatch) || p.a.Status().Attempt {
		p.t.Fatalf("the refusal at alice: dropped %v, events %v, %s", out.Dropped, out.Events, statusString(p.a.Status()))
	}
}

// times reads the time of alice's next request and the end of the delay
// that a channel given up put on it.
func (p *refusalPair) times() (next, held time.Time) {
	p.a.mu.Lock()
	defer p.a.mu.Unlock()
	return p.a.nextNeed, p.a.heldUntil
}

// A refusal puts the next request eight rekey timeouts ahead and keeps a
// later time that stood. Here the later time is the end of the delay of a
// channel given up while the attempt was pending, drawn from a confirmation
// step at its ceiling: the request comes at the end of that delay, a start
// eight rekey timeouts after the refusal is refused as early, and a hint
// does not bring the request forward.
func TestLinkRefusalKeepsTheDelayOfAChannelGivenUpMeanwhile(t *testing.T) {
	p := newRefusalPair(t)
	t0 := linkStart
	ceiling := linkBackoffCap * linkTimeout

	// Alice adopts a channel that bob started and confirms it. Nothing
	// answers the confirmation.
	h := p.start(p.b, t0)
	answer := p.offer(p.a, t0, h)
	if len(answer.Send) != 1 {
		t.Fatalf("alice answered bob's handshake with %d frames", len(answer.Send))
	}
	echo := p.receive(p.b, t0, answer.Send[0])
	if len(echo.Send) != 1 {
		t.Fatalf("bob sent %d frames on the answer", len(echo.Send))
	}
	p.receive(p.a, t0, echo.Send[0])
	if s := p.a.Status(); !s.Up || !s.Confirming {
		t.Fatalf("alice after bob's echo: %s", statusString(s))
	}
	// The confirmation step stands at its ceiling, as after a run of
	// channels given up.
	p.a.mu.Lock()
	p.a.confStep, p.a.lastGivenUp = ceiling, t0
	p.a.mu.Unlock()

	// The application asks for a new channel, and the attempt is pending
	// when the confirmation fails.
	t1 := t0.Add(linkTimeout/2 - linkResend)
	if _, err := p.a.Rebuild(t1); err != nil {
		t.Fatal(err)
	}
	own := p.start(p.a, t1)
	t2 := t0.Add(linkTimeout / 2)
	out := p.tick(p.a, t2)
	if s := p.a.Status(); !slices.Contains(out.Events, LinkDown) || !s.Attempt || s.Up {
		t.Fatalf("half a rekey timeout after the adoption: events %v, %s; want the channel given up and the attempt kept", out.Events, statusString(s))
	}
	next, held := p.times()
	if !held.Equal(next) || held.Before(t2.Add(ceiling)) {
		t.Fatalf("the channel given up put the next request %v ahead and holds it for %v; want one time, %v ahead or more", next.Sub(t2), held.Sub(t2), ceiling)
	}

	t3 := t2.Add(linkResend)
	if !held.After(t3.Add(ceiling)) {
		t.Fatalf("the delay of the channel given up ends %v after the refusal, which is not later than %v: the test shows nothing", held.Sub(t3), ceiling)
	}
	p.refuse(t3, own)
	if next, _ := p.times(); !next.Equal(held) {
		t.Fatalf("after a refusal the next request is %v ahead; the delay of the channel given up ends %v ahead, and the later time is kept", next.Sub(t3), held.Sub(t3))
	}
	if p.a.step != ceiling {
		t.Fatalf("after a refusal the request step is %v, want %v", p.a.step, ceiling)
	}
	// A hint does not cut the delay of a channel given up short.
	if _, err := p.a.ReceiveHint(t3); err != nil {
		t.Fatal(err)
	}
	if next, _ := p.times(); !next.Equal(held) {
		t.Fatalf("a hint after the refusal put the next request %v ahead; the delay of the channel given up ends %v ahead", next.Sub(t3), held.Sub(t3))
	}

	// Eight rekey timeouts after the refusal nothing is asked, and a start
	// is refused as early.
	at := t3.Add(ceiling)
	if out := p.tick(p.a, at); out.NeedHandshake {
		t.Fatalf("the Link asked %v after the refusal, %v before the delay of the channel given up ends", ceiling, held.Sub(at))
	}
	session, _ := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(at, session, []byte("early")); !errors.Is(err, ErrStartEarly) {
		if err != nil {
			session.Zero()
		}
		t.Fatalf("a start %v before the delay of the channel given up ends returned %v, want ErrStartEarly", held.Sub(at), err)
	}
	if out := p.tick(p.a, held.Add(-time.Nanosecond)); out.NeedHandshake {
		t.Fatal("the Link asked a nanosecond before the delay of the channel given up ended")
	}
	if out := p.tick(p.a, held); !out.NeedHandshake {
		t.Fatalf("the Link did not ask when the delay of the channel given up ended; %s", statusString(p.a.Status()))
	}
	if _, err := p.a.StartChannel(held, session, []byte("due")); err != nil {
		session.Zero()
		t.Fatalf("the start that answers the request: %v", err)
	}
}

// The package documentation and the specification state how many one-time
// prekeys of each endpoint a pair whose options differ spends in an hour,
// for the options the simulation runs with: about twelve, and no fewer
// than ten and no more than sixteen. Every handshake an end starts is
// refused and has spent one of the other end's prekeys, so the count is of
// handshakes started, in the first hour and in the one after, over the
// jitter streams. The two bounds are what the rule gives, a request eight
// to twelve rekey timeouts after the one before, and every hour of every
// end is held to them; "about twelve" is held as the mean over the hours,
// which no single hour need equal.
func TestMismatchedPairSpendsThePrekeysTheDocumentationStates(t *testing.T) {
	const stated = "with a ResendInterval of one second and a RekeyTimeout of 30 seconds at both endpoints, about twelve prekeys of each in an hour, no fewer than ten and no more than sixteen"
	const about, least, most = 12, 10, 16
	if !strings.Contains(foldDocument(t, "doc.go"), stated) {
		t.Fatalf("doc.go does not say: %s", stated)
	}
	const specified = "with `T` of thirty seconds about twelve an hour of each, and no fewer than ten nor more than sixteen in any hour"
	if !strings.Contains(foldDocument(t, "../SPEC.md"), specified) {
		t.Fatalf("SPEC.md does not say: %s", specified)
	}
	if linkResend != time.Second || linkTimeout != 30*time.Second {
		t.Fatalf("the simulation runs with %v and %v, which are not the options doc.go names", linkResend, linkTimeout)
	}
	// The bounds follow from the delay between two requests, drawn from 1
	// to 1.5 times a step of linkBackoffCap rekey timeouts: an hour holds
	// at least the whole delays of the longest that fit in it, and at most
	// one request more than the whole delays of the shortest.
	shortest := linkBackoffCap * linkTimeout
	if fewest, greatest := int(time.Hour/(shortest*3/2)), int(time.Hour/shortest)+1; fewest != least || greatest != most {
		t.Fatalf("the rule gives %d to %d requests in an hour, and the documents say %d to %d", fewest, greatest, least, most)
	}
	total, hours := 0, 0
	defer func() {
		if hours == 0 {
			return
		}
		if mean := float64(total) / float64(hours); mean < about-1 || mean > about+1 {
			t.Errorf("an end started %.2f handshakes an hour on average over %d hours, and the documents say about %d", mean, hours, about)
		}
	}()
	for _, stream := range figureStreams() {
		n := newLinkSim(t)
		n.stream = stream
		n.b.options = func(o LinkOptions) LinkOptions {
			o.Driver.AAD = []byte("other")
			return o
		}
		n.start()
		for hour := 1; hour <= 2; hour++ {
			a, b := n.a.handshakes, n.b.handshakes
			n.run(time.Hour)
			for _, got := range []int{n.a.handshakes - a, n.b.handshakes - b} {
				total, hours = total+got, hours+1
				if got < least || got > most {
					t.Errorf("jitter %q, hour %d: an end started %d handshakes, and the documents say %d to %d", stream, hour, got, least, most)
				}
			}
			if n.a.count(LinkUp)+n.b.count(LinkUp) != 0 {
				t.Fatalf("jitter %q: a pair whose options differ settled on a channel", stream)
			}
		}
	}
}

// mismatchedStarts runs a pair in which bob has other options than alice,
// bob cannot start a handshake and his hints arrive, for span after bob
// starts with those options, and returns the times at which alice started a
// handshake, each of which spends one of bob's one-time prekeys, and the
// time bob started. With stale, the pair first settles with matching
// options and bob is then restarted with the other ones, so alice holds a
// channel to bob's earlier process and seeks beside it.
func mismatchedStarts(t *testing.T, stream string, stale bool, span time.Duration) (starts []time.Time, from time.Time) {
	t.Helper()
	n := newLinkSim(t)
	n.stream = stream
	other := func(o LinkOptions) LinkOptions {
		o.Driver.AAD = []byte("other")
		return o
	}
	if stale {
		n.start()
		n.run(2 * time.Minute)
		if !n.common() {
			t.Fatalf("no channel before bob's restart: %s", n.describe())
		}
		n.b.options = other
		n.b.canInitiate = false
		n.boot(n.b)
	} else {
		n.b.options = other
		n.b.canInitiate = false
		n.start()
	}
	from = n.now
	last := n.a.handshakes
	for end := n.now.Add(span); n.now.Before(end); n.run(100 * time.Millisecond) {
		for ; last < n.a.handshakes; last++ {
			starts = append(starts, n.now)
		}
	}
	if n.b.hints == 0 {
		t.Fatalf("jitter %q: bob sent no hint", stream)
	}
	return starts, from
}

// mostInAnHour returns the most times that fall within one hour, [w, w+1h).
func mostInAnHour(times []time.Time) int {
	most := 0
	for i := range times {
		k := i
		for k < len(times) && times[k].Before(times[i].Add(time.Hour)) {
			k++
		}
		most = max(most, k-i)
	}
	return most
}

// Where the end whose options differ cannot start a handshake and its hints
// arrive, each hint that finds the allowance of rule 13 whole brings the
// other end's request forward, and that end asks up to twice in eight to
// twelve rekey timeouts. SPEC.md section 13 (rule 6 and "Limits") and
// doc.go state what that came to over six hours in four jitter streams,
// hours two to six counted, at an end that holds no channel and at one
// that holds a channel to the other's earlier process: a mean of 18.15
// prekeys of the other an hour and at most 23 in any one hour at the first,
// and 18.25 and at most 22 at the second. Every hour of every stream is
// held to that most, and the run to the mean it states, with -short as
// well: the mean is what a Link that lets no hint bring a request forward
// beside its channel, or that lets one do so more often than once in
// eight rekey timeouts, moves. The first hour is left out: the request step
// climbs to its ceiling there.
func TestMismatchedPairWithHintsSpendsWhatTheDocumentsMeasure(t *testing.T) {
	for _, document := range []struct{ name, text, words string }{
		{"SPEC.md", foldDocument(t, "../SPEC.md"), "the endpoint spent a mean of 18.15 OTKs of the other an hour and at most 23 in any one hour where it held no channel, and 18.25 and at most 22 where it held a channel to the other's earlier process."},
		{"SPEC.md", foldDocument(t, "../SPEC.md"), "which rule 6 measures at a mean of about 18 an hour and at most 23 in any hour"},
		{"doc.go", foldDocument(t, "doc.go"), "that was a mean of 18.15 prekeys of the peer an hour and at most 23 in any one hour at a Link that held no channel, and 18.25 and at most 22 at one that held a channel to the peer's earlier process."},
	} {
		if !strings.Contains(document.text, document.words) {
			t.Errorf("%s does not say: %s", document.name, document.words)
		}
	}
	if linkResend != time.Second || linkTimeout != 30*time.Second {
		t.Fatalf("the simulation runs with %v and %v, which are not the options the documents name", linkResend, linkTimeout)
	}
	streams := []string{"", "stream 1: ", "stream 2: ", "stream 3: "}
	span := 6 * time.Hour
	for _, c := range []struct {
		stale bool
		most  int
		mean  string
	}{{false, 23, "18.15"}, {true, 22, "18.25"}} {
		stale, most := c.stale, c.most
		worst, total := 0, 0
		for _, stream := range streams {
			starts, from := mismatchedStarts(t, stream, stale, span)
			var later []time.Time
			for _, at := range starts {
				if !at.Before(from.Add(time.Hour)) {
					later = append(later, at)
				}
			}
			hour := mostInAnHour(later)
			worst, total = max(worst, hour), total+len(later)
			if hour > most {
				t.Errorf("jitter %q, channel to bob's earlier process %v: alice started %d handshakes in one hour, and the documents say at most %d", stream, stale, hour, most)
			}
		}
		hours := float64(len(streams)) * (span - time.Hour).Hours()
		mean := fmt.Sprintf("%.2f", float64(total)/hours)
		t.Logf("channel to bob's earlier process %v: at most %d in one hour, a mean of %s an hour", stale, worst, mean)
		if mean != c.mean {
			t.Errorf("channel to bob's earlier process %v: a mean of %s handshakes an hour, and the documents state %s", stale, mean, c.mean)
		}
	}
}

// A handshake refused for its options that only the limit of one probe per
// rekey timeout holds back is remembered as a hint is, as rule 12 of SPEC.md
// section 13 says: no probe starts at the refusal, the Link remembers the
// request, and the probe starts when the timers run once the limit is over.
func TestOptionsRefusalThatTheProbeLimitHoldsBackIsRemembered(t *testing.T) {
	const said = "A handshake refused for its options (rule 5) that only the limit of one per `T` or the delay of a failed probe refuses is remembered as a hint is."
	if !strings.Contains(specLinkSection(t), said) {
		t.Fatalf("SPEC.md section 13 does not say: %s", said)
	}
	n := upLinkSim(t)
	e := n.a
	started := n.now
	out, err := e.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(e, out)
	// The peer answers, so the probe passes and only the limit remains.
	n.run(2 * linkResend)
	if s := e.l.Status(); s.Probing || !s.Up || s.Attempt {
		t.Fatalf("after an answered probe: %s", statusString(s))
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
	remembered := func() (held bool) {
		withLock(e.l, func() { held = e.l.hintPending })
		return held
	}
	if e.l.Status().Probing || !remembered() {
		t.Fatalf("the refusal within the limit: probing %v, remembered %v; want no probe and a remembered one", e.l.Status().Probing, remembered())
	}
	if _, err := e.l.Tick(started.Add(linkTimeout - time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	if e.l.Status().Probing || !remembered() {
		t.Fatal("the remembered probe started, or was forgotten, before the limit was over")
	}
	if _, err := e.l.Tick(started.Add(linkTimeout)); err != nil {
		t.Fatal(err)
	}
	if !e.l.Status().Probing || remembered() {
		t.Fatalf("when the limit was over: probing %v, remembered %v; want the remembered probe started", e.l.Status().Probing, remembered())
	}
}

// The time that a refusal keeps where it is later is also the one the
// answered request drew: with the request step at its ceiling that is up to
// twelve rekey timeouts after the request, and the refusal that comes one
// resend interval later leaves it there. That wait is not one a channel
// given up imposed, so a hint brings the request forward to its moment.
func TestLinkRefusalKeepsTheLaterTimeTheAnsweredRequestDrew(t *testing.T) {
	p := newRefusalPair(t)
	t0 := linkStart
	ceiling := linkBackoffCap * linkTimeout
	p.a.mu.Lock()
	p.a.step = ceiling
	p.a.mu.Unlock()
	own := p.start(p.a, t0)
	drew, _ := p.times()
	t1 := t0.Add(linkResend)
	if !drew.After(t1.Add(ceiling)) {
		t.Fatalf("the request drew a delay of %v, which ends no later than %v after the refusal: the test shows nothing", drew.Sub(t0), ceiling)
	}
	p.refuse(t1, own)
	next, held := p.times()
	if !next.Equal(drew) {
		t.Fatalf("after a refusal the next request is %v ahead; the answered request had put it %v ahead, and the later time is kept", next.Sub(t1), drew.Sub(t1))
	}
	if !held.IsZero() {
		t.Fatalf("a refusal with no channel given up holds the request until %v", held)
	}
	if p.a.step != ceiling || p.a.curDelay != ceiling {
		t.Fatalf("after a refusal the request step is %v and the delay last drawn %v, want %v for both", p.a.step, p.a.curDelay, ceiling)
	}
	if out := p.tick(p.a, t1.Add(ceiling)); out.NeedHandshake {
		t.Fatalf("the Link asked %v after the refusal, %v before the time the answered request drew", ceiling, drew.Sub(t1.Add(ceiling)))
	}
	t2 := t1.Add(ceiling + linkResend)
	if _, err := p.a.ReceiveHint(t2); err != nil {
		t.Fatal(err)
	}
	if next, _ := p.times(); !next.Equal(t2) {
		t.Fatalf("a hint to an endpoint without a channel left the next request %v ahead; want it brought forward to that moment", next.Sub(t2))
	}
}
