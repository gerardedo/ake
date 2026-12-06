// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// capture makes the simulation hold every frame that is sent, for a test
// that delivers them by hand, and returns the frames held.
func (n *linkSim) capture() *[]*simFrame {
	held := new([]*simFrame)
	n.fate = func(f *simFrame) (bool, time.Duration) {
		*held = append(*held, f)
		return true, 0
	}
	return held
}

// take removes and returns the first held frame that match accepts.
func take(t *testing.T, held *[]*simFrame, what string, match func(*simFrame) bool) *simFrame {
	t.Helper()
	for i, f := range *held {
		if match(f) {
			*held = append((*held)[:i], (*held)[i+1:]...)
			return f
		}
	}
	t.Fatalf("no frame held: %s", what)
	return nil
}

func handshakeFrom(e *simEnd) func(*simFrame) bool {
	return func(f *simFrame) bool { return f.from == e && f.kind == pathHandshake }
}

func answerFrom(e *simEnd) func(*simFrame) bool {
	return func(f *simFrame) bool { return f.from == e && f.isAnswer() }
}

func recordFrom(e *simEnd) func(*simFrame) bool {
	return func(f *simFrame) bool { return f.from == e && f.kind == pathRecord && !f.isAnswer() }
}

func lastDropped(e *simEnd) error {
	if len(e.dropped) == 0 {
		return nil
	}
	return e.dropped[len(e.dropped)-1]
}

// Two ends that start at the same moment both ask for a handshake at once.
// They settle on one channel, with one initiator, and each started one
// handshake.
func TestLinkPairSettlesFromAColdStart(t *testing.T) {
	n := newLinkSim(t)
	n.start()
	took := n.settleWithin("cold start", linkTimeout)
	if took > 2*linkResend {
		t.Fatalf("a cold start with no delay took %v", took)
	}
	n.exchange("first")
	for _, e := range []*simEnd{n.a, n.b} {
		if e.handshakes != 1 || e.count(LinkUp) != 1 || e.count(LinkDown)+e.count(LinkReplaced) != 0 {
			t.Fatalf("%s: %d handshakes, events %v", e.name, e.handshakes, e.events)
		}
		if !e.l.Wake().IsZero() {
			// Nothing is pending on a settled pair but the expiry of what it
			// remembers, which needs no timer.
			t.Fatalf("%s: a settled Link asks to be woken at %v", e.name, e.l.Wake())
		}
	}
	// An hour later nothing has changed.
	n.run(time.Hour)
	n.requireSettled("an hour on")
	n.exchange("later")
	if n.a.handshakes+n.b.handshakes != 2 {
		t.Fatalf("an idle hour cost %d handshakes", n.a.handshakes+n.b.handshakes-2)
	}
}

func TestNewLinkChecksItsOptions(t *testing.T) {
	n := newLinkSim(t)
	base := linkTestOptions(n.a.party, n.b.party)
	if _, err := NewLink(base); err != nil {
		t.Fatalf("valid options: %v", err)
	}
	for name, change := range map[string]func(*LinkOptions){
		"equal identities":         func(o *LinkOptions) { o.Peer = o.Local },
		"no resend interval":       func(o *LinkOptions) { o.Driver.ResendInterval = 0 },
		"timeout below the bound":  func(o *LinkOptions) { o.Driver.RekeyTimeout = 16*linkResend - 1 },
		"timeout above the bound":  func(o *LinkOptions) { o.Driver.RekeyTimeout = 32*linkResend + 1 },
		"more resends than skips":  func(o *LinkOptions) { o.Channel.ReplayWindow, o.Channel.MaxSkip = 64, 40 },
		"strict order":             func(o *LinkOptions) { o.Channel.StrictOrder = true },
		"timeout below one resend": func(o *LinkOptions) { o.Driver.RekeyTimeout = linkResend / 2 },
	} {
		opts := base
		change(&opts)
		if _, err := NewLink(opts); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s: %v, want ErrUsage", name, err)
		}
	}
	for _, timeout := range []time.Duration{16 * linkResend, 32 * linkResend} {
		opts := base
		opts.Driver.RekeyTimeout = timeout
		if _, err := NewLink(opts); err != nil {
			t.Errorf("timeout of %v: %v", timeout, err)
		}
	}
	// The resends of half a rekey timeout may use up a quarter of MaxSkip,
	// to the last one: a timeout of which half is exactly that many resend
	// intervals is accepted, and one with MaxSkip so much lower that its
	// quarter is one less, or a nanosecond longer, is refused. That is the
	// one bound these rows hold. The resends of the whole timeout are then
	// within half of MaxSkip, and no row can show that apart: twice a
	// quarter is at most a half, so no options keep within the quarter and
	// go past the half.
	for name, c := range map[string]struct {
		timeout time.Duration
		maxSkip uint
		valid   bool
	}{
		"8 resends in half, a quarter of 32":            {16 * linkResend, 32, true},
		"8 resends in half, more than a quarter of 31":  {16 * linkResend, 31, false},
		"16 resends in half, a quarter of 64":           {32 * linkResend, 64, true},
		"16 resends in half, more than a quarter of 63": {32 * linkResend, 63, false},
		"9 resends in half, a quarter of 36":            {16*linkResend + 1, 36, true},
		"9 resends in half, more than a quarter of 35":  {16*linkResend + 1, 35, false},
		"9 resends in half of 18, a quarter of 36":      {18 * linkResend, 36, true},
		"10 resends in half, more than a quarter of 36": {18*linkResend + 1, 36, false},
	} {
		opts := base
		opts.Driver.RekeyTimeout = c.timeout
		opts.Channel.ReplayWindow, opts.Channel.MaxSkip = 64, c.maxSkip
		if _, err := NewLink(opts); (err == nil) != c.valid || (err != nil && !errors.Is(err, ake.ErrUsage)) {
			t.Errorf("%s: a rekey timeout of %v with MaxSkip %d: %v", name, c.timeout, c.maxSkip, err)
		}
	}
	// The digest covers what both ends must share and nothing else.
	other := base
	other.Local, other.Peer, other.Rand = base.Peer, base.Local, newStreamReader("x")
	if base.Digest() != other.Digest() {
		t.Error("the digest depends on which end computes it")
	}
	other.Driver.AAD = []byte("another")
	if base.Digest() == other.Digest() {
		t.Error("the digest does not cover the associated data")
	}
	defaults := base
	defaults.Channel.ReplayWindow, defaults.Channel.MaxSkip = DefaultReplayWindow, DefaultReplayWindow
	if base.Digest() != defaults.Digest() {
		t.Error("the digest tells a default from the same value stated")
	}
}

// A nil Link, one no constructor returned and one that was zeroed refuse
// every call; the accessors return zero values.
func TestLinkNilZeroAndClosed(t *testing.T) {
	n := newLinkSim(t)
	closed, err := NewLink(linkTestOptions(n.a.party, n.b.party))
	if err != nil {
		t.Fatal(err)
	}
	closed.Zero()
	closed.Zero()
	for name, c := range map[string]struct {
		l    *Link
		want error
	}{
		"nil":           {nil, ake.ErrUsage},
		"unconstructed": {new(Link), ake.ErrUsage},
		"closed":        {closed, ErrClosed},
	} {
		l, now := c.l, linkStart
		calls := map[string]error{}
		_, calls["StartChannel"] = l.StartChannel(now, nil, nil)
		// A zero Session, not a nil one: StartRekey refuses a nil session
		// before it looks at the Link.
		_, calls["StartRekey"] = l.StartRekey(now, new(ake.Session), ChannelTag{}, nil)
		_, calls["CannotInitiate"] = l.CannotInitiate(now)
		_, calls["OfferHandshake"] = l.OfferHandshake(now, ake.InitialMessageDigest{}, nil, nil)
		_, _, calls["AcceptHandshake"] = l.AcceptHandshake(now, nil, ake.InitialMessageDigest{}, nil, nil)
		_, calls["ReceiveHint"] = l.ReceiveHint(now)
		_, calls["Receive"] = l.Receive(now, make([]byte, 32))
		_, calls["Seal"] = l.Seal([]byte("x"))
		_, calls["Rebuild"] = l.Rebuild(now)
		_, calls["Probe"] = l.Probe(now)
		_, calls["ResetBackoff"] = l.ResetBackoff(now)
		_, calls["Tick"] = l.Tick(now)
		for call, err := range calls {
			if !errors.Is(err, c.want) {
				t.Errorf("%s Link: %s = %v, want %v", name, call, err, c.want)
			}
		}
		if !l.Wake().IsZero() || l.Status() != (LinkStatus{}) {
			t.Errorf("%s Link: Wake %v, Status %+v", name, l.Wake(), l.Status())
		}
		l.Zero()
	}
}

// requireChannelDestroyed requires a Channel that a Link held to be closed
// and to hold no key.
func requireChannelDestroyed(t *testing.T, what string, ch *Channel) {
	t.Helper()
	if _, err := ch.Seal([]byte("x"), nil); !errors.Is(err, ErrClosed) {
		t.Errorf("%s: Seal = %v, want ErrClosed", what, err)
	}
	if ch.sendChain != ([32]byte{}) || ch.recv.chain != ([32]byte{}) || ch.rekeySecret != ([32]byte{}) || ch.admitKey != ([32]byte{}) || ch.binding != ([48]byte{}) {
		t.Errorf("%s still holds a key", what)
	}
}

// Zero destroys everything a Link holds: the channel in use, every
// candidate, and the attempt, whether it holds only what its channel would
// be derived from and its refusal key or, once its answer has opened, the
// channel itself. Each of those Channels is closed and holds no key.
func TestLinkZeroDestroysTheChannelInUseTheAttemptAndTheCandidates(t *testing.T) {
	t.Run("channel in use, candidate and unanswered attempt", func(t *testing.T) {
		n := upLinkSim(t)
		// Past the handshakes of the first channel, which count toward the
		// admission limit.
		n.run(linkTimeout / linkEvictDivisor)
		e := n.a
		peerSession, h := newLinkHandshake(t, n.b.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		peerSession.Zero()
		if _, offerErr, acceptErr := offer(t, n, e, h); offerErr != nil || acceptErr != nil {
			t.Fatalf("the peer's handshake: %v, %v", offerErr, acceptErr)
		}
		if _, err := e.l.Rebuild(n.now); err != nil {
			t.Fatal(err)
		}
		if out, err := e.l.Tick(n.now); err != nil || !out.NeedHandshake {
			t.Fatalf("Tick after Rebuild: NeedHandshake %v, %v", out.NeedHandshake, err)
		}
		session, _ := newLinkHandshake(t, e.party, n.b.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		if _, err := e.l.StartChannel(n.now, session, []byte("handshake")); err != nil {
			session.Zero()
			t.Fatal(err)
		}
		if e.l.current == nil || len(e.l.candidates) != 1 || e.l.attempt == nil || e.l.attempt.ch != nil {
			t.Fatalf("the Link holds: %s", statusString(e.l.Status()))
		}
		current, candidate := e.l.current.drv.ch, e.l.candidates[0].drv.ch
		base, refusalKey := e.l.attempt.base, e.l.attempt.refusalKey
		if base.key == ([32]byte{}) || *refusalKey == ([32]byte{}) {
			t.Fatal("the attempt holds no base or no refusal key before Zero")
		}
		e.l.Zero()
		requireChannelDestroyed(t, "the channel in use, after Link.Zero", current)
		requireChannelDestroyed(t, "the candidate, after Link.Zero", candidate)
		if base.key != ([32]byte{}) {
			t.Error("the attempt's base is not erased after Link.Zero")
		}
		if *refusalKey != ([32]byte{}) {
			t.Error("the attempt's refusal key is not erased after Link.Zero")
		}
	})
	t.Run("answered attempt", func(t *testing.T) {
		n := newLinkSim(t)
		n.b.canInitiate = false
		held := n.capture()
		n.start()
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
		n.arrive(take(t, held, "answer", answerFrom(n.b)))
		a := n.a.l.attempt
		if a == nil || !a.gotAnswer || a.ch == nil {
			t.Fatalf("the initiator holds no answered attempt: %s", statusString(n.a.l.Status()))
		}
		ch := a.ch.drv.ch
		n.a.l.Zero()
		requireChannelDestroyed(t, "the channel of the answered attempt, after Link.Zero", ch)
	})
}

// A channel the Link gives up is destroyed: once the peer's abandoned
// record has ended it in LinkDown, its Channel is closed and holds no key.
// The refusal of a handshake made under other options erases the refusal
// secret that authenticates it and the root of the handshake's channel.
func TestLinkErasesTheChannelItGivesUpAndTheRefusalSecret(t *testing.T) {
	t.Run("channel given up", func(t *testing.T) {
		n := upLinkSim(t)
		e := n.a
		given := e.l.current
		c := e.peer.l.current
		if given == nil || c == nil {
			t.Fatalf("the pair holds no channel: %s", n.describe())
		}
		wire, err := c.drv.sealInner(driverAbandoned, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := n.receive(e, frameFor(c.tag, wire))
		if !slices.Contains(out.Events, LinkDown) || e.l.current != nil {
			t.Fatalf("the abandoned record: events %v, dropped %v; the Link holds %s", out.Events, out.Dropped, statusString(e.l.Status()))
		}
		requireChannelDestroyed(t, "the channel given up", given.drv.ch)
	})
	t.Run("refusal secret", func(t *testing.T) {
		m := linkseam.Material{Tag: [32]byte{1}, Refusal: [32]byte{2}, Root: [32]byte{3}}
		refusal := m.Refusal
		tag := ChannelTag{4}
		frame := refusalFrame(tag, &m)
		want := append(append(tag[:], frameRefusal), refusalMAC(&refusal)...)
		if !bytes.Equal(frame, want) {
			t.Fatalf("the refusal frame is %x, want %x", frame, want)
		}
		if m.Refusal != ([32]byte{}) || m.Root != ([32]byte{}) {
			t.Error("the options-refusal secret or the root is not erased once the refusal is made")
		}
	})
}

func TestLinkErrorRelations(t *testing.T) {
	named := []error{ErrAttemptPending, ErrNotSeeking, ErrStartEarly, ErrNotAdmitted, ErrProbeLimited, ErrProbeSpent, ErrTagInUse}
	for i, err := range named {
		if !errors.Is(err, ErrLinkState) {
			t.Errorf("%v does not match ErrLinkState", err)
		}
		// Each names one refusal: none matches another.
		for j, other := range named {
			if i != j && errors.Is(err, other) {
				t.Errorf("%v matches %v", err, other)
			}
		}
	}
	all := []error{ErrNoChannel, ErrLinkState, ErrOptionsMismatch, ErrDriverRecord, ErrMalformed, ErrClosed, ake.ErrUsage}
	for i, a := range all {
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Errorf("%v matches %v", a, b)
			}
		}
	}
	for event, want := range map[LinkEvent]string{LinkNoEvent: "none", LinkUp: "up", LinkReplaced: "replaced", LinkDown: "down", LinkEvent(200): "LinkEvent(200)"} {
		if event.String() != want {
			t.Errorf("%d.String() = %q, want %q", uint8(event), event.String(), want)
		}
	}
}

// StartChannel takes a Session only when the Link wants a channel and has no
// attempt in flight, and leaves it untouched otherwise.
func TestLinkStartChannelTakesTheSessionOnlyOnSuccess(t *testing.T) {
	n := newLinkSim(t)
	l, err := NewLink(linkTestOptions(n.a.party, n.b.party))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	now := linkStart
	live := func(what string, s *ake.Session) {
		t.Helper()
		if _, err := s.Export("still-live"); err != nil {
			t.Fatalf("%s consumed the Session: %v", what, err)
		}
	}
	if _, err := l.StartChannel(now, nil, nil); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("nil session: %v", err)
	}
	// A responder's Session cannot start a channel.
	wrongRole, pendingShake := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, l.optDigest)
	pending, err := pendingShake.accept()
	if err != nil {
		t.Fatal(err)
	}
	responder, _, _, _, err := openLinkPurpose(pending, pendingShake.nonce, pendingShake.ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	wrongRole.Zero()
	if _, err := l.StartChannel(now, responder, nil); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("responder's session: %v", err)
	}
	live("a refused role", responder)
	responder.Zero()

	first, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, l.optDigest)
	out, err := l.StartChannel(now, first, []byte("handshake bytes"))
	if err != nil || len(out.SendHandshake) != 1 || string(out.SendHandshake[0]) != "handshake bytes" {
		t.Fatalf("StartChannel = %d handshakes, %v", len(out.SendHandshake), err)
	}
	if _, err := first.Export("x"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the Session after a successful StartChannel: %v", err)
	}
	if s := l.Status(); !s.Attempt || s.Answered || !s.Seeking || s.Up {
		t.Fatalf("status after StartChannel: %+v", s)
	}
	second, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, l.optDigest)
	if _, err := l.StartChannel(now, second, nil); !errors.Is(err, ErrAttemptPending) {
		t.Fatalf("second attempt: %v", err)
	}
	live("a second attempt", second)

	// The Link has not been ticked, so it is due at once, and its first Tick
	// at the start sends nothing. The handshake is retransmitted every
	// resend interval, as the same bytes, until the deadline, and the
	// attempt then ends silently.
	if wake := l.Wake(); !wake.Equal(time.Time{}.Add(time.Nanosecond)) {
		t.Fatalf("wake %v before the first Tick, want the first instant after the zero time", wake)
	}
	if out, err := l.Tick(now); err != nil || len(out.SendHandshake) != 0 || out.NeedHandshake {
		t.Fatalf("the first Tick at the start of the attempt: %d handshakes, asks %v, %v", len(out.SendHandshake), out.NeedHandshake, err)
	}
	if wake := l.Wake(); !wake.Equal(now.Add(linkResend)) {
		t.Fatalf("wake %v, want one resend interval", wake)
	}
	out, err = l.Tick(now.Add(linkResend))
	if err != nil || len(out.SendHandshake) != 1 || string(out.SendHandshake[0]) != "handshake bytes" {
		t.Fatalf("retransmission: %d handshakes, %v", len(out.SendHandshake), err)
	}
	out, err = l.Tick(now.Add(linkTimeout))
	if err != nil || len(out.Events) != 0 {
		t.Fatalf("deadline: events %v, %v", out.Events, err)
	}
	if s := l.Status(); s.Attempt || !s.Seeking {
		t.Fatalf("status after the deadline: %+v", s)
	}
	second.Zero()

	// A settled Link does not want a channel.
	up := upLinkSim(t)
	extra, _ := newLinkHandshake(t, up.a.party, up.b.party, PurposeNewChannel, ChannelTag{}, up.a.l.optDigest)
	if _, err := up.a.l.StartChannel(up.now, extra, nil); !errors.Is(err, ErrNotSeeking) {
		t.Fatalf("StartChannel on a settled Link: %v", err)
	}
	live("a Link that is not seeking", extra)
	extra.Zero()
}

// A Link is bound to its two identity keys. A Session between any other
// pair, whichever of the two keys is wrong and also when they are swapped,
// is refused by every call that takes one, and is left as it was.
func TestLinkRefusesASessionOfAnotherPair(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	carol := newLinkParty(t, "carol", 0xc3)
	tag := initiator.l.Status().Tag
	digest := initiator.l.optDigest
	live := func(what string, s *ake.Session) {
		t.Helper()
		if _, err := s.Export("still-live"); err != nil {
			t.Fatalf("%s consumed the Session: %v", what, err)
		}
		s.Zero()
	}
	others := map[string][2]*linkParty{
		"another peer":           {initiator.party, carol},
		"another local identity": {carol, responder.party},
		"the pair swapped":       {responder.party, initiator.party},
	}

	// StartRekey, on the channel's initiator.
	for name, pair := range others {
		session, _ := newLinkHandshake(t, pair[0], pair[1], PurposeRekey, tag, digest)
		if _, err := initiator.l.StartRekey(n.now, session, tag, nil); !errors.Is(err, ErrSessionBinding) {
			t.Fatalf("StartRekey with %s: %v, want ErrSessionBinding", name, err)
		}
		live("StartRekey with "+name, session)
	}
	if initiator.l.Status().Rekeying {
		t.Fatal("a refused Session started a rekey")
	}

	// StartChannel, on a Link that is seeking.
	seeking, err := NewLink(linkTestOptions(initiator.party, responder.party))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(seeking.Zero)
	for name, pair := range others {
		session, _ := newLinkHandshake(t, pair[0], pair[1], PurposeNewChannel, ChannelTag{}, digest)
		if _, err := seeking.StartChannel(n.now, session, nil); !errors.Is(err, ErrSessionBinding) {
			t.Fatalf("StartChannel with %s: %v, want ErrSessionBinding", name, err)
		}
		live("StartChannel with "+name, session)
	}
	if seeking.Status().Attempt {
		t.Fatal("a refused Session started an attempt")
	}

	// AcceptHandshake. The Link at the responder expects handshakes from
	// the initiator to the responder; the pending session of any other
	// handshake is refused before its first record is opened.
	accepted := map[string][2]*linkParty{
		"another peer":           {carol, responder.party},
		"another local identity": {initiator.party, carol},
		"the pair swapped":       {responder.party, initiator.party},
	}
	for name, pair := range accepted {
		session, h := newLinkHandshake(t, pair[0], pair[1], PurposeNewChannel, ChannelTag{}, digest)
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := responder.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
		if consumed || !errors.Is(err, ErrSessionBinding) || len(out.Send) != 0 {
			t.Fatalf("AcceptHandshake with %s: consumed=%v send=%d, %v", name, consumed, len(out.Send), err)
		}
		opened, _, _, _, err := openLinkPurpose(pending, h.nonce, h.ciphertext)
		if err != nil {
			t.Fatalf("AcceptHandshake with %s spent the pending session: %v", name, err)
		}
		opened.Zero()
	}
	if s := responder.l.Status(); s.Candidates != 0 {
		t.Fatalf("a refused handshake made a candidate: %+v", s)
	}
	n.exchange("after refused sessions")
}

// errOfferKnown is what the offer helper returns for a handshake the Link
// said it had taken before.
var errOfferKnown = errors.New("handshake known")

// offer passes a handshake to e as an application does and returns the
// frames the Link asked to send.
func offer(t *testing.T, n *linkSim, e *simEnd, h *linkHandshake) (sent [][]byte, offerErr, acceptErr error) {
	t.Helper()
	out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil {
		return out.Send, err, nil
	}
	if out.Known {
		return out.Send, errOfferKnown, nil
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	out, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
	if !consumed {
		t.Fatalf("AcceptHandshake did not take the pending session: %v", err)
	}
	return out.Send, nil, err
}

// A new-channel handshake that arrives makes a candidate and an answer and
// destroys nothing: the current channel works on, whatever the handshake
// was, and the candidate is gone one rekey timeout later.
func TestLinkHandshakeAloneDestroysNothing(t *testing.T) {
	n := upLinkSim(t)
	// Past the handshakes of the first channel, which count toward the
	// admission limit like any other.
	n.run(linkTimeout / linkEvictDivisor)
	e := n.a
	stored := func() *linkHandshake {
		session, h := newLinkHandshake(t, n.b.party, n.a.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		return h
	}
	first := stored()
	sent, offerErr, acceptErr := offer(t, n, e, first)
	if offerErr != nil || acceptErr != nil || len(sent) != 1 || sent[0][ChannelTagSize] != frameAnswer {
		t.Fatalf("first handshake: %d frames, %v, %v", len(sent), offerErr, acceptErr)
	}
	answer, answered := sent[0], n.now
	if s := e.l.Status(); !s.Up || s.Candidates != 1 || s.Seeking {
		t.Fatalf("status with one candidate: %+v", s)
	}
	n.exchange("beside a candidate")

	// The same handshake again is known. Its answer is retransmitted as the
	// same bytes, at most once per resend interval, counted from the time
	// the answer was last sent: a copy offered one nanosecond before the
	// interval is over draws no frame, and one offered at it draws the
	// answer.
	if out, err := e.l.OfferHandshake(n.now, first.digest, first.nonce, first.ciphertext); err != nil || !out.Known || len(out.Send) != 0 {
		t.Fatalf("repeat within the interval: %d frames, %v", len(out.Send), err)
	}
	for _, sentAt := range []time.Time{answered, answered.Add(linkResend)} {
		n.now = sentAt.Add(linkResend - time.Nanosecond)
		if out, err := e.l.OfferHandshake(n.now, first.digest, first.nonce, first.ciphertext); err != nil || !out.Known || len(out.Send) != 0 {
			t.Fatalf("repeat one nanosecond before the interval is over: %d frames, %v", len(out.Send), err)
		}
		n.now = sentAt.Add(linkResend)
		out, err := e.l.OfferHandshake(n.now, first.digest, first.nonce, first.ciphertext)
		if err != nil || !out.Known || len(out.Send) != 1 || string(out.Send[0]) != string(answer) {
			t.Fatalf("repeat after the interval: %d frames, %v", len(out.Send), err)
		}
	}

	// The table holds eight. A ninth is refused, unspent, while the oldest
	// is younger than a quarter of the timeout, and admitted after that in
	// place of the oldest.
	for range maxLinkCandidates - 1 {
		if _, offerErr, acceptErr := offer(t, n, e, stored()); offerErr != nil || acceptErr != nil {
			t.Fatalf("filling the table: %v, %v", offerErr, acceptErr)
		}
	}
	ninth := stored()
	if out, err := e.l.OfferHandshake(n.now, ninth.digest, ninth.nonce, ninth.ciphertext); !errors.Is(err, ErrNotAdmitted) || out.Known || ninth.spent {
		t.Fatalf("ninth handshake: %v, spent=%v", err, ninth.spent)
	}
	n.now = n.now.Add(linkTimeout / linkEvictDivisor)
	if _, offerErr, acceptErr := offer(t, n, e, ninth); offerErr != nil || acceptErr != nil {
		t.Fatalf("ninth handshake after the oldest aged: %v, %v", offerErr, acceptErr)
	}
	if s := e.l.Status(); s.Candidates != maxLinkCandidates {
		t.Fatalf("%d candidates, want %d", s.Candidates, maxLinkCandidates)
	}
	// The evicted handshake is remembered, and no answer is kept for it.
	if out, err := e.l.OfferHandshake(n.now, first.digest, first.nonce, first.ciphertext); err != nil || !out.Known || len(out.Send) != 0 {
		t.Fatalf("evicted handshake: %d frames, %v", len(out.Send), err)
	}

	n.run(linkTimeout)
	if s := e.l.Status(); !s.Up || s.Candidates != 0 || s.Seeking {
		t.Fatalf("status after the candidates expired: %+v", s)
	}
	n.exchange("after the candidates")
	if len(e.events) != 1 {
		t.Fatalf("events at the end that held candidates: %v", e.events)
	}
}

// When both ends have started a channel, the end with the lower key decides
// which one the pair uses. Once the answer to its own attempt has opened it
// ignores the peer's echo, and the peer follows; before that it follows the
// peer. Either way one channel results.
func TestLinkLowerKeyEndDecidesBetweenCrossedChannels(t *testing.T) {
	t.Run("its own answer first", func(t *testing.T) {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		low, high := n.lower()

		n.arrive(take(t, held, "handshake from the higher end", handshakeFrom(high)))
		n.arrive(take(t, held, "handshake from the lower end", handshakeFrom(low)))
		n.arrive(take(t, held, "answer from the higher end", answerFrom(high)))
		n.arrive(take(t, held, "answer from the lower end", answerFrom(low)))
		if s := low.l.Status(); !s.Answered || s.Candidates != 1 || s.Up {
			t.Fatalf("lower end before the echoes: %+v", s)
		}

		n.arrive(take(t, held, "echo from the higher end", recordFrom(high)))
		if err := lastDropped(low); !errors.Is(err, ErrLinkState) {
			t.Fatalf("the lower end's answered attempt did not decide: dropped for %v", err)
		}
		if s := low.l.Status(); s.Up || !s.Answered {
			t.Fatalf("lower end after the peer's echo: %+v", s)
		}

		n.arrive(take(t, held, "echo from the lower end", recordFrom(low)))
		if s := high.l.Status(); !s.Up || s.Initiator || s.Attempt || !s.Confirming {
			t.Fatalf("higher end after the echo: %+v", s)
		}
		n.arrive(take(t, held, "ready", recordFrom(high)))
		if s := low.l.Status(); !s.Up || !s.Initiator || s.Confirming || s.Candidates != 0 {
			t.Fatalf("lower end after the ready: %+v", s)
		}
		n.arrive(take(t, held, "confirmation echo", recordFrom(high)))
		n.arrive(take(t, held, "ready for the confirmation", recordFrom(low)))
		n.requireSettled("lower end decided for its own channel")
	})
	t.Run("the peer's echo first", func(t *testing.T) {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		low, high := n.lower()

		n.arrive(take(t, held, "handshake from the higher end", handshakeFrom(high)))
		n.arrive(take(t, held, "answer from the lower end", answerFrom(low)))
		n.arrive(take(t, held, "echo from the higher end", recordFrom(high)))
		if s := low.l.Status(); !s.Up || s.Initiator || s.Attempt || !s.Confirming {
			t.Fatalf("lower end after the peer's echo: %+v", s)
		}
		n.arrive(take(t, held, "ready", recordFrom(low)))
		if s := high.l.Status(); !s.Up || !s.Initiator {
			t.Fatalf("higher end after the ready: %+v", s)
		}
		n.arrive(take(t, held, "confirmation echo", recordFrom(low)))
		n.arrive(take(t, held, "ready for the confirmation", recordFrom(high)))
		n.requireSettled("lower end followed the peer")

		// The lower end's own handshake arrives late. It makes a candidate
		// that nobody will echo on, and nothing else.
		n.arrive(take(t, held, "handshake from the lower end", handshakeFrom(low)))
		if s := high.l.Status(); !s.Up || s.Candidates != 1 {
			t.Fatalf("higher end after the late handshake: %+v", s)
		}
		n.fate = nil
		n.run(linkTimeout + linkResend)
		n.requireSettled("after the late handshake's candidate expired")
		n.exchange("after a crossing")
	})
}

// An end that took a channel into use on an echo asks at once for proof
// that its peer holds it. When the echo was stale, sent by an attempt its
// sender has since given up, no proof comes: the end gives the channel up
// after half a rekey timeout, says so, and the pair starts again. No other
// input is needed, and here the probe that an unknown tag starts is off.
func TestLinkGivesUpAChannelItsPeerDoesNotHold(t *testing.T) {
	n := newLinkSim(t)
	n.a.noTagProbe, n.b.noTagProbe = true, true
	n.b.canInitiate = false
	held := n.capture()
	n.start()

	n.now = n.now.Add(linkResend)
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	echo := take(t, held, "echo", recordFrom(n.a))

	// The attempt reaches its deadline with the echo still on its way.
	n.now = linkStart.Add(linkTimeout)
	n.tick(n.a)
	if s := n.a.l.Status(); s.Attempt || s.Up || !s.Seeking {
		t.Fatalf("initiator after its deadline: %+v", s)
	}
	n.a.canInitiate = false
	n.arrive(echo)
	if s := n.b.l.Status(); !s.Up || s.Initiator || !s.Confirming {
		t.Fatalf("responder after the stale echo: %+v", s)
	}
	adopted := n.now

	// From here the path is honest, and only the responder can initiate.
	*held = nil
	n.fate = nil
	n.b.canInitiate = true
	var down time.Time
	for n.b.count(LinkDown) == 0 && n.now.Sub(adopted) < linkTimeout {
		n.run(100 * time.Millisecond)
		down = n.now
	}
	if wait := down.Sub(adopted); wait < linkTimeout/2 || wait > linkTimeout/2+linkResend {
		t.Fatalf("the channel was given up %v after it was adopted, want half a rekey timeout", wait)
	}
	if _, err := n.b.l.Seal([]byte("x")); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("Seal after the channel was given up: %v", err)
	}
	took := n.settleWithin("after a channel nobody else held", linkTimeout)
	if took > 4*linkResend {
		t.Fatalf("the pair took %v to settle after the channel was given up", took)
	}
	n.exchange("after a stale echo")
}

// A responder whose confirmation fails may give up a channel its initiator
// still holds: here the path toward the responder is cut just after the
// channel came up. Its last record on the channel says so, and the
// initiator stops sealing into it at once.
func TestLinkAbandonedRecordTellsThePeer(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	var responder *simEnd
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if responder == nil {
			for _, e := range []*simEnd{n.a, n.b} {
				if s := e.l.Status(); s.Up && !s.Initiator {
					responder = e
				}
			}
		}
		return responder != nil && f.to == responder && f.kind == pathRecord, 0
	}
	n.start()
	n.run(linkTimeout/2 - linkResend)
	initiator := responder.peer
	if s := initiator.l.Status(); !s.Up || !s.Initiator {
		t.Fatalf("initiator before the confirmation failed: %+v", s)
	}
	if _, err := initiator.l.Seal([]byte("into the hole")); err != nil {
		t.Fatalf("Seal while the peer still confirms: %v", err)
	}
	n.run(2 * linkResend)
	if responder.count(LinkDown) != 1 || initiator.count(LinkDown) != 1 {
		t.Fatalf("events: responder %v, initiator %v", responder.events, initiator.events)
	}
	if _, err := initiator.l.Seal([]byte("x")); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("Seal after the abandoned record: %v", err)
	}
	// With the path restored the pair comes back after the confirmation
	// step, which is short for a first failure.
	n.fate = nil
	n.b.canInitiate = true
	if took := n.settleWithin("after an abandoned channel", linkTimeout); took > 6*linkResend {
		t.Fatalf("the pair took %v to come back", took)
	}
	n.exchange("after an abandoned channel")
}

// Application data that a responder seals right after adopting can reach
// the initiator before the ready does. It is delivered, and the initiator,
// which has then adopted without the ready that answers its own echo,
// confirms the channel for itself.
func TestLinkDeliversDataThatArrivesBeforeTheReady(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	// The ready and the confirmation echo are lost.
	take(t, held, "ready", recordFrom(n.b))
	take(t, held, "confirmation echo", recordFrom(n.b))

	early, err := n.b.l.Seal([]byte("early"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.a.l.Receive(n.now, early)
	if err != nil || out.Dropped != nil || !out.Delivered || string(out.Plaintext) != "early" {
		t.Fatalf("early data: delivered=%v dropped=%v, %v", out.Delivered, out.Dropped, err)
	}
	n.handle(n.a, out)
	if s := n.a.l.Status(); !s.Up || !s.Initiator || !s.Confirming {
		t.Fatalf("initiator after early data: %+v", s)
	}
	// The same bytes again are a replay and are not delivered twice.
	if out, _ := n.a.l.Receive(n.now, early); !errors.Is(out.Dropped, ErrReplay) || out.Delivered {
		t.Fatalf("early data again: delivered=%v dropped=%v", out.Delivered, out.Dropped)
	}
	n.arrive(take(t, held, "initiator's confirmation echo", recordFrom(n.a)))
	n.arrive(take(t, held, "ready for it", recordFrom(n.b)))
	if n.a.l.Status().Confirming {
		t.Fatal("the initiator is not confirmed by the ready for its echo")
	}
	// The responder is confirmed by data the initiator seals.
	reply, err := n.a.l.Seal([]byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := n.b.l.Receive(n.now, reply); !out.Delivered || n.b.l.Status().Confirming {
		t.Fatalf("responder after the initiator's data: delivered=%v status %+v", out.Delivered, n.b.l.Status())
	}
	n.requireSettled("after early data")
}

// A record that opens on a channel candidate and is not its echo adopts
// nothing, and application data there is neither delivered nor counted.
func TestLinkCandidateTakesOnlyItsEcho(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	take(t, held, "echo", recordFrom(n.a))
	// The initiator's attempt holds the channel. Seal data on it directly,
	// as a peer that does not follow the procedure could.
	data, err := n.a.l.attempt.ch.drv.Seal([]byte("too early"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.b.l.Receive(n.now, frameFor(n.a.l.attempt.tag, data))
	if err != nil || !errors.Is(out.Dropped, ErrDriverRecord) || out.Delivered || len(out.Events) != 0 {
		t.Fatalf("data on a candidate: delivered=%v dropped=%v events=%v, %v", out.Delivered, out.Dropped, out.Events, err)
	}
	if s := n.b.l.Status(); s.Up || s.Candidates != 1 {
		t.Fatalf("responder after data on its candidate: %+v", s)
	}
	if got := n.b.l.candidates[0].drv.appOpened; got != 0 {
		t.Fatalf("the candidate counts %d application records as received", got)
	}
	// An answer frame for a candidate, and frames too short to route.
	for _, frame := range [][]byte{
		append(append([]byte{}, n.a.l.attempt.tag[:]...), frameAnswer, 1, 2, 3),
		make([]byte, ChannelTagSize),
		nil,
	} {
		if out, err := n.b.l.Receive(n.now, frame); err != nil || !errors.Is(out.Dropped, ErrMalformed) {
			t.Fatalf("frame of %d bytes: dropped=%v, %v", len(frame), out.Dropped, err)
		}
	}
	if out, _ := n.b.l.Receive(n.now, make([]byte, 40)); !errors.Is(out.Dropped, ErrNoChannel) {
		t.Fatalf("unknown tag: dropped=%v", out.Dropped)
	}
}

// The answer's salt keys the channel. An answer with another salt, another
// record, or a header that is not the first record of a channel, does not
// open and leaves the attempt as it was; the genuine answer then still
// works.
func TestLinkAttemptTakesOnlyTheGenuineAnswer(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	answer := take(t, held, "answer", answerFrom(n.b))
	saltAt, recordAt := ChannelTagSize+1, ChannelTagSize+1+linkSaltSize
	forgedRefusal := append([]byte{frameRefusal}, make([]byte, linkRefusalMACSize)...)
	for name, change := range map[string]func([]byte) []byte{
		"another salt":      func(f []byte) []byte { f[saltAt] ^= 1; return f },
		"a damaged record":  func(f []byte) []byte { f[len(f)-1] ^= 1; return f },
		"another sequence":  func(f []byte) []byte { f[recordAt+HeaderSize-1] ^= 1; return f },
		"another epoch":     func(f []byte) []byte { f[recordAt+5] ^= 1; return f },
		"no record":         func(f []byte) []byte { return f[:recordAt+3] },
		"a record frame":    func(f []byte) []byte { f[ChannelTagSize] = frameRecord; return f },
		"a forged refusal":  func(f []byte) []byte { return append(f[:ChannelTagSize], forgedRefusal...) },
		"a control frame":   func(f []byte) []byte { f[ChannelTagSize] = frameControl; return f[:ChannelTagSize+controlFrameSize] },
		"an unknown kind":   func(f []byte) []byte { f[ChannelTagSize] = 0x7f; return f },
		"only tag and kind": func(f []byte) []byte { return f[:ChannelTagSize+1] },
	} {
		forged := change(append([]byte(nil), answer.data...))
		out, err := n.a.l.Receive(n.now, forged)
		if err != nil || out.Dropped == nil || len(out.Send) != 0 || len(out.Events) != 0 {
			t.Fatalf("%s: dropped=%v send=%d events=%v, %v", name, out.Dropped, len(out.Send), out.Events, err)
		}
		if s := n.a.l.Status(); !s.Attempt || s.Answered {
			t.Fatalf("%s changed the attempt: %+v", name, s)
		}
	}
	n.arrive(answer)
	if s := n.a.l.Status(); !s.Answered {
		t.Fatalf("the genuine answer after forgeries: %+v", s)
	}
	// The answer again is past its use.
	if out, _ := n.a.l.Receive(n.now, answer.data); !errors.Is(out.Dropped, ErrReplay) {
		t.Fatalf("the answer a second time: dropped=%v", out.Dropped)
	}
}

// If a responder's one-time-prekey store were rolled back, a recorded
// handshake would be accepted a second time. The second life draws another
// salt, so the recorded echo opens nothing there; and a responder that still
// holds the channel refuses the handshake outright.
func TestLinkReplayAfterAPrekeyRollbackAdoptsNothing(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	var handshake, answer, echo *simFrame
	n.sent = func(f *simFrame) {
		switch {
		case f.kind == pathHandshake && handshake == nil:
			handshake = f
		case f.isAnswer() && answer == nil:
			answer = f
		case f.kind == pathRecord && f.from == n.a && echo == nil:
			echo = f
		}
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.exchange("before the rollback")
	tag := n.a.l.Status().Tag
	h := n.shakes[0]

	// The store is rolled back and the responder keeps running: it still
	// holds the channel with that tag.
	h.restore()
	pending, err := h.accept()
	if err != nil {
		t.Fatalf("the rolled-back store did not accept the handshake again: %v", err)
	}
	if _, consumed, err := n.b.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext); !consumed || !errors.Is(err, ErrTagInUse) {
		t.Fatalf("handshake whose tag is in use: consumed=%v, %v", consumed, err)
	}
	n.exchange("after the refused replay")

	// The responder restarts as well, so that nothing remembers the
	// handshake, and the recorded frames are sent again.
	h.restore()
	n.a.canInitiate = false
	n.boot(n.b)
	n.arrive(handshake)
	if s := n.b.l.Status(); s.Candidates != 1 || s.Up {
		t.Fatalf("second life after the replayed handshake: %+v", s)
	}
	second := n.b.l.candidates[0].answer
	if string(second[:ChannelTagSize]) != string(tag[:]) {
		t.Fatal("the second life derived another channel tag for the same handshake")
	}
	if string(second) == string(answer.data) {
		t.Fatal("the second life sealed the same answer: its salt repeated")
	}
	out, err := n.b.l.Receive(n.now, echo.data)
	if err != nil || !errors.Is(out.Dropped, ErrAuthentication) || len(out.Events) != 0 {
		t.Fatalf("recorded echo at the second life: dropped=%v events=%v, %v", out.Dropped, out.Events, err)
	}
	if s := n.b.l.Status(); s.Up {
		t.Fatalf("the second life adopted a channel on a recorded echo: %+v", s)
	}
}

// Two ends whose options differ never share a channel. Each learns why: the
// responder from the purpose record, the initiator from the refusal, which
// only that responder could have made. The initiator then waits at the
// ceiling of its backoff.
func TestLinkOptionsMismatchIsReportedAtBothEnds(t *testing.T) {
	n := newLinkSim(t)
	n.b.options = func(o LinkOptions) LinkOptions {
		o.Driver.RekeyTimeout = 20 * linkResend
		return o
	}
	var refusal *simFrame
	n.sent = func(f *simFrame) {
		if f.kind == pathRecord && len(f.data) == ChannelTagSize+1+linkRefusalMACSize && f.data[ChannelTagSize] == frameRefusal && refusal == nil {
			refusal = f
		}
	}
	n.start()
	n.run(10 * time.Minute)
	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkOptionsMismatch) < 2 || e.count(LinkUp) != 0 {
			t.Fatalf("%s: events %v", e.name, e.events)
		}
		// Each end asks once at the start and then at the ceiling.
		if e.handshakes > 5 {
			t.Fatalf("%s started %d handshakes in ten minutes", e.name, e.handshakes)
		}
	}
	if refusal == nil {
		t.Fatal("no refusal frame was sent")
	}
	// A refusal does not apply to another attempt: its authentication code
	// is keyed by the handshake it answers.
	n.run(linkTimeout)
	fresh := upLinkSim(t)
	held := fresh.capture()
	fresh.boot(fresh.a)
	take(t, held, "handshake", handshakeFrom(fresh.a))
	forged := append(append([]byte{}, fresh.a.l.attempt.tag[:]...), refusal.data[ChannelTagSize:]...)
	out, err := fresh.a.l.Receive(fresh.now, forged)
	if err != nil || !errors.Is(out.Dropped, ErrAuthentication) || len(out.Events) != 0 || !fresh.a.l.Status().Attempt {
		t.Fatalf("a refusal of another handshake: dropped=%v events=%v, %v", out.Dropped, out.Events, err)
	}
}

// The responder compares the digest in a handshake's purpose record with
// the Digest of its own options, and with nothing else. An initiator whose
// options differ but whose handshake carries the responder's digest is not
// refused: no end reports a mismatch, the responder holds a candidate and
// sends its answer. Each end authenticates every record under its own
// options' digest, so that answer does not open at the initiator, and no
// channel comes about.
func TestLinkResponderComparesThePurposeDigestWithItsOwnOptionsOnly(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0x61), newLinkParty(t, "bob", 0x62)
	optsA, optsB := linkTestOptions(alice, bob), linkTestOptions(bob, alice)
	optsA.Driver.AAD = []byte("another")
	if optsA.Digest() == optsB.Digest() {
		t.Fatal("the two ends' options have one digest")
	}
	a, err := NewLink(optsA)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Zero()
	b, err := NewLink(optsB)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Zero()
	now := linkStart
	if out, err := a.Tick(now); err != nil || !out.NeedHandshake {
		t.Fatalf("first Tick: NeedHandshake %v, %v", out.NeedHandshake, err)
	}
	session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, optsB.Digest())
	if _, err := a.StartChannel(now, session, []byte("handshake")); err != nil {
		session.Zero()
		t.Fatal(err)
	}
	if out, err := b.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil || out.Known {
		t.Fatalf("OfferHandshake: known %v, %v", out.Known, err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	out, consumed, err := b.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
	if !consumed || err != nil || out.Dropped != nil || len(out.Events) != 0 || len(out.Send) != 1 || out.Send[0][ChannelTagSize] != frameAnswer {
		t.Fatalf("the responder took a handshake carrying its own digest: consumed %v, dropped %v, events %v, %d frames, %v", consumed, out.Dropped, out.Events, len(out.Send), err)
	}
	if s := b.Status(); s.Candidates != 1 {
		t.Fatalf("the responder holds %d candidates, want 1", s.Candidates)
	}
	got, err := a.Receive(now, out.Send[0])
	if err != nil || got.Dropped == nil || errors.Is(got.Dropped, ErrOptionsMismatch) || len(got.Events) != 0 {
		t.Fatalf("the answer at the initiator whose options differ: dropped %v, events %v, %v", got.Dropped, got.Events, err)
	}
	if s := a.Status(); s.Up || s.Answered || !s.Attempt {
		t.Errorf("the initiator after the answer: %s", statusString(s))
	}
}

// A rekey of the current channel goes through the Link: the initiator's
// handshake is retransmitted until the responder has it, the confirmation
// travels as a control frame behind the channel tag, and the loss report
// comes out of the Link's output.
func TestLinkRekeysItsChannel(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	tag := initiator.l.Status().Tag

	// Only the initiator rekeys, and only the channel it names.
	session, _ := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	if _, err := initiator.l.StartRekey(n.now, session, ChannelTag{1}, nil); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("rekey of a channel not held: %v", err)
	}
	if _, err := session.Export("still-live"); err != nil {
		t.Fatalf("a refused rekey consumed the Session: %v", err)
	}
	session.Zero()

	// Three records from the initiator are lost before the rekey, and the
	// first copy of the rekey handshake too.
	for range 3 {
		if _, err := initiator.l.Seal([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	dropped := false
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.kind == pathHandshake && !dropped {
			dropped = true
			return true, 0
		}
		return false, 0
	}
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	if !initiator.l.Status().Rekeying {
		t.Fatal("the initiator is not rekeying")
	}
	n.run(3 * linkResend)
	for _, e := range []*simEnd{initiator, responder} {
		if e.count(LinkRekeyCompleted) != 1 {
			t.Fatalf("%s: events %v", e.name, e.events)
		}
		if s := e.l.Status(); s.Epoch != 1 || s.ReceiveEpoch != 1 || s.Rekeying || s.Tag != tag {
			t.Fatalf("%s after the rekey: %+v", e.name, s)
		}
	}
	if responder.lost != 3 || initiator.lost != 0 {
		t.Fatalf("lost: responder %d, initiator %d; want 3 and 0", responder.lost, initiator.lost)
	}
	n.fate = nil
	n.exchange("after the rekey")
	n.requireSettled("after the rekey")

	// A rekey handshake for another channel is refused by the responder.
	stale, h := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, ChannelTag{9}, initiator.l.optDigest)
	stale.Zero()
	if _, _, acceptErr := offer(t, n, responder, h); !errors.Is(acceptErr, ErrNoChannel) {
		t.Fatalf("rekey handshake naming another channel: %v", acceptErr)
	}
}

// StartRekey while a rekey of the channel has not completed is a step the
// Link refuses for now: the error matches ErrLinkState, as the Link's other
// refusals of that kind do, and ErrRekeyState, as the Driver's refusal does,
// and none of the Link's named refusals. The Session is still the caller's,
// the output is empty, and the text carries the package prefix once.
func TestLinkStartRekeyWhileARekeyRunsIsRefusedForNow(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	tag := initiator.l.Status().Tag
	first, _ := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	if _, err := initiator.l.StartRekey(n.now, first, tag, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if !initiator.l.Status().Rekeying {
		t.Fatal("the initiator is not rekeying")
	}
	second, _ := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	defer second.Zero()
	out, err := initiator.l.StartRekey(n.now, second, tag, []byte("second"))
	if !errors.Is(err, ErrLinkState) || !errors.Is(err, ErrRekeyState) {
		t.Fatalf("StartRekey while a rekey runs = %v, want an error matching ErrLinkState and ErrRekeyState", err)
	}
	for _, other := range []error{ErrAttemptPending, ErrNotSeeking, ErrStartEarly, ErrNotAdmitted, ErrProbeLimited, ErrProbeSpent, ErrTagInUse, ErrNoChannel, ErrClosed, ake.ErrUsage} {
		if errors.Is(err, other) {
			t.Errorf("StartRekey while a rekey runs = %v, which matches %v", err, other)
		}
	}
	if text := err.Error(); text != "ake/record: link refuses this step now: a rekey of the channel has not completed" {
		t.Errorf("StartRekey while a rekey runs reads %q", text)
	}
	if len(out.Send) != 0 || len(out.SendHandshake) != 0 || len(out.Events) != 0 {
		t.Errorf("StartRekey while a rekey runs gave an output: %+v", out)
	}
	if _, err := second.Export("still-live"); err != nil {
		t.Errorf("a refused rekey consumed the Session: %v", err)
	}
	if string(initiator.l.rekeyHS) != "first" {
		t.Errorf("the refused rekey replaced the handshake of the running one: %q", initiator.l.rekeyHS)
	}
}

// Only the endpoint that started a channel starts its rekeys. A rekey
// handshake that the channel's responder sends, with the channel's tag, is
// the peer's fault and is reported as such: the error is ErrMalformed and
// not ake.ErrUsage, which is for the caller's own misuse. The handshake is
// consumed and known from then on, and the channel works on.
func TestLinkRekeyHandshakeFromTheChannelsResponderIsThePeersFault(t *testing.T) {
	n := upLinkSim(t)
	initiator, responder := n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	tag := initiator.l.Status().Tag
	session, h := newLinkHandshake(t, responder.party, initiator.party, PurposeRekey, tag, responder.l.optDigest)
	session.Zero()
	_, offerErr, acceptErr := offer(t, n, initiator, h)
	if offerErr != nil {
		t.Fatalf("OfferHandshake: %v", offerErr)
	}
	if !errors.Is(acceptErr, ErrMalformed) || errors.Is(acceptErr, ake.ErrUsage) || errors.Is(acceptErr, ErrLinkState) {
		t.Fatalf("AcceptHandshake of a rekey handshake from the channel's responder: %v", acceptErr)
	}
	if _, offerErr, _ := offer(t, n, initiator, h); !errors.Is(offerErr, errOfferKnown) {
		t.Fatalf("the handshake offered again: %v", offerErr)
	}
	if s := initiator.l.Status(); !s.Up || s.Tag != tag || s.Rekeying {
		t.Fatalf("the channel after it: %s", statusString(s))
	}
	n.exchange("after the peer's rekey handshake")
}

// A rekey whose initiator activates and whose responder never follows
// leaves the pair unusable. The Link reports the channel down and builds
// another.
func TestLinkReplacesAChannelARekeyLeftUnusable(t *testing.T) {
	n := upLinkSim(t)
	initiator := n.a
	if !initiator.l.Status().Initiator {
		initiator = n.b
	}
	// Everything the initiator sends on the record path after its
	// confirmation is lost: the responder commits and never sees the
	// initiator enter the new epoch.
	confirmations := 0
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from != initiator || f.kind != pathRecord {
			return false, 0
		}
		if f.data[ChannelTagSize] == frameControl {
			confirmations++
			return false, 0
		}
		return true, 0
	}
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(linkTimeout + 2*linkResend)
	if confirmations == 0 || initiator.count(LinkDown) != 1 {
		t.Fatalf("%d confirmations, initiator events %v", confirmations, initiator.events)
	}
	n.fate = nil
	n.settleWithin("after a rekey that could not complete", linkTimeout)
	n.exchange("on the new channel")
	if initiator.peer.count(LinkReplaced) != 1 {
		t.Fatalf("the responder's events: %v", initiator.peer.events)
	}
}

// An end that restarted and cannot start a handshake can only send a hint.
// A peer that holds a channel tests it with a sealed probe before it
// believes the hint, and builds a new channel when the probe goes
// unanswered.
func TestLinkHintMakesAPeerProbeItsChannel(t *testing.T) {
	n := upLinkSim(t)
	n.a.noTagProbe, n.b.noTagProbe = true, true
	n.a.l.noUnknownTagProbe, n.b.l.noUnknownTagProbe = true, true
	n.b.canInitiate = false
	restarted := n.now
	n.boot(n.b)
	n.run(linkResend)
	if n.b.hints == 0 || !n.a.l.Status().Probing {
		t.Fatalf("%d hints, peer status %+v", n.b.hints, n.a.l.Status())
	}
	took := n.settleWithin("after a restart without prekeys", 2*linkTimeout)
	t.Logf("a peer that restarted and could only send a hint was back %v after the restart", n.now.Sub(restarted))
	if wait := n.now.Sub(restarted); wait < linkTimeout/2 || wait > linkTimeout/2+5*linkResend {
		t.Fatalf("the pair was back %v after the restart (%v from the first check)", wait, took)
	}
	n.exchange("after a hinted restart")
	// The probe that failed is reported, so that the application knows the
	// channel it still seals on did not answer, and then the replacement.
	if n.a.count(LinkStalled) != 1 || n.a.count(LinkReplaced) != 1 {
		t.Fatalf("the peer's events: %v", n.a.events)
	}
}

// Hints anyone can send cost a peer with a working channel a probe now and
// then, and nothing else: no handshake, no replacement, no lost record.
func TestLinkForgedHintsCostAWorkingPairNothing(t *testing.T) {
	n := upLinkSim(t)
	events := len(n.a.events) + len(n.b.events)
	probes := 0
	n.sent = func(f *simFrame) {
		if f.kind == pathRecord {
			probes++
		}
	}
	for range 600 {
		for _, e := range []*simEnd{n.a, n.b} {
			n.hint(e)
		}
		n.run(linkResend / 2)
	}
	n.sent = nil
	if n.a.handshakes+n.b.handshakes != 2 || len(n.a.events)+len(n.b.events) != events {
		t.Fatalf("forged hints cost %d handshakes; events %v and %v", n.a.handshakes+n.b.handshakes-2, n.a.events, n.b.events)
	}
	// One probe per rekey timeout at each end, each an echo and a ready.
	if limit := 2 * 2 * int(5*time.Minute/linkTimeout+1); probes > limit {
		t.Fatalf("%d frames were sent for hints in five minutes, want at most %d", probes, limit)
	}
	n.requireSettled("under forged hints")
	n.exchange("under forged hints")
}

// A frame whose tag names nothing an end holds starts, at most, a probe of
// the channel it does hold.
func TestLinkUnknownTagStartsAtMostAProbe(t *testing.T) {
	n := upLinkSim(t)
	junk := make([]byte, 40)
	junk[0] = 0xff
	for i := range 200 {
		out, err := n.a.l.Receive(n.now, junk)
		if err != nil || !errors.Is(out.Dropped, ErrNoChannel) || len(out.Events) != 0 {
			t.Fatalf("junk frame %d: dropped=%v events=%v, %v", i, out.Dropped, out.Events, err)
		}
		n.handle(n.a, out)
		n.run(linkResend / 4)
	}
	if n.a.handshakes+n.b.handshakes != 2 {
		t.Fatalf("junk frames cost %d handshakes", n.a.handshakes+n.b.handshakes-2)
	}
	n.run(linkTimeout)
	n.requireSettled("after junk frames")
}

// The request for a handshake backs off: an end whose peer never answers
// asks at intervals that double up to eight rekey timeouts, and the end
// with the higher key starts from twice the base.
func TestLinkRequestsBackOff(t *testing.T) {
	n := newLinkSim(t)
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	n.start()
	n.run(time.Hour)
	low, high := n.lower()
	// One attempt lasts a rekey timeout, and the wait before the next grows
	// to the ceiling: an hour holds about a dozen attempts at these options.
	for _, e := range []*simEnd{low, high} {
		if e.handshakes < 8 || e.handshakes > 20 {
			t.Fatalf("%s started %d handshakes in an hour with a dead path", e.name, e.handshakes)
		}
	}
	if high.handshakes > low.handshakes {
		t.Fatalf("the higher end started more handshakes (%d) than the lower (%d)", high.handshakes, low.handshakes)
	}
	// Recovery after the path is back is bounded by the ceiling and one
	// attempt.
	n.fate = nil
	took := n.settleWithin("after an hour without a path", (linkBackoffCap*3/2+2)*linkTimeout)
	t.Logf("settled %v after the path came back", took)
	n.exchange("after the outage")

	// ResetBackoff makes the next Tick ask at once.
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	n.boot(n.a)
	n.run(20 * time.Minute)
	before := n.a.handshakes
	if _, err := n.a.l.ResetBackoff(n.now); err != nil {
		t.Fatal(err)
	}
	if n.a.l.Status().Attempt {
		n.run(linkTimeout)
	}
	n.run(linkResend)
	if n.a.handshakes == before {
		t.Fatalf("ResetBackoff did not bring a request forward; wake %v, now %v", n.a.l.Wake(), n.now)
	}
}

// Whatever the delay of the path, up to what a rekey timeout can carry, two
// ends that start together settle on one channel with one handshake each,
// and an idle hour afterwards changes nothing.
func TestLinkSettlesAtAnyWorkableDelay(t *testing.T) {
	delays := [][2]time.Duration{
		{0, 0},
		{linkResend / 2, linkResend / 2},
		{linkResend * 11 / 10, linkResend * 11 / 10},
		{linkResend * 3 / 2, linkResend * 3 / 2},
		{linkResend * 5 / 2, linkResend * 5 / 2},
		{5 * linkResend, 5 * linkResend},
		{7 * linkResend, 7 * linkResend},
		{linkResend * 5 / 2, 0},
		{0, linkResend * 5 / 2},
		{5 * linkResend, linkResend / 5},
	}
	if testing.Short() {
		delays = [][2]time.Duration{delays[0], delays[3], delays[6], delays[7]}
	}
	for _, d := range delays {
		n := newLinkSim(t)
		n.a.noTagProbe, n.b.noTagProbe = true, true
		n.delayToA, n.delayToB = d[0], d[1]
		n.start()
		took := n.settleWithin("cold start", 2*linkTimeout)
		// Four one-way trips make the channel (handshake, answer, echo,
		// ready) and a fifth confirms it to the responder.
		trips := 5*max(d[0], d[1]) + 3*linkResend
		if took > trips {
			t.Errorf("delays %v/%v: settled in %v, want within five trips and three resend intervals (%v)", d[0], d[1], took, trips)
		}
		events := len(n.a.events) + len(n.b.events)
		n.exchange("at this delay")
		n.run(time.Hour)
		n.requireSettled("an hour on")
		if n.a.handshakes != 1 || n.b.handshakes != 1 || len(n.a.events)+len(n.b.events) != events {
			t.Errorf("delays %v/%v: handshakes %d and %d; events %v and %v", d[0], d[1], n.a.handshakes, n.b.handshakes, n.a.events, n.b.events)
		}
		n.a.l.Zero()
		n.b.l.Zero()
	}
}

// A party on the path that drops the records going to whichever end is
// confirming makes every new channel fail. Each failure is charged to a
// delay of its own that doubles, so the handshakes it can force are few,
// and the pair comes back when it stops.
func TestLinkBoundsHandshakesForcedThroughConfirmations(t *testing.T) {
	// An hour of virtual time under attack, or ten minutes with -short. The
	// step doubles from one resend interval, so most of what an hour forces
	// is forced in its first minutes.
	span, limit := time.Hour, 40
	if testing.Short() {
		span, limit = 10*time.Minute, 16
	}
	n := upLinkSim(t)
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind == pathRecord && f.to.l.Status().Confirming, 0
	}
	n.boot(n.b)
	n.run(span)
	forced := n.a.handshakes + n.b.handshakes - 2
	t.Logf("%v of failed confirmations forced %d handshakes", span, forced)
	if forced > limit {
		t.Fatalf("%d handshakes were forced in %v, want at most %d", forced, span, limit)
	}
	n.fate = nil
	took := n.settleWithin("after the attack", (linkBackoffCap*3/2+2)*linkTimeout)
	t.Logf("settled %v after it stopped", took)
	n.exchange("after the attack")
}

// Seal runs concurrently with the calls that own the timer and the frames.
func TestLinkConcurrentUse(t *testing.T) {
	n := upLinkSim(t)
	const messages = 200
	var wg sync.WaitGroup
	frames := make(chan []byte, 2*messages)
	for _, e := range []*simEnd{n.a, n.b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range messages {
				frame, err := e.l.Seal([]byte("from " + e.name))
				if err != nil {
					t.Errorf("%s: Seal: %v", e.name, err)
					return
				}
				frames <- append([]byte{e.name[0]}, frame...)
				e.l.Status()
				e.l.Wake()
			}
		}()
	}
	done := make(chan struct{})
	delivered := 0
	go func() {
		defer close(done)
		for frame := range frames {
			to := n.a
			if frame[0] == 'a' {
				to = n.b
			}
			out, err := to.l.Receive(n.now, frame[1:])
			if err != nil || out.Dropped != nil || !out.Delivered {
				t.Errorf("%s: delivered=%v dropped=%v, %v", to.name, out.Delivered, out.Dropped, err)
				continue
			}
			delivered++
			if _, err := to.l.Tick(n.now); err != nil {
				t.Errorf("%s: Tick: %v", to.name, err)
			}
		}
	}()
	wg.Wait()
	close(frames)
	<-done
	if delivered != 2*messages {
		t.Fatalf("%d of %d messages delivered", delivered, 2*messages)
	}
}

// Every method of a Link runs beside every other. The test's own goroutine
// takes the pair through channel after channel, which calls the methods
// that carry a handshake and changes everything a Link holds: its channel,
// its attempt, its candidates, whether it seeks. Two more goroutines for
// each of the other methods call it all the while, on the same Link, and
// the Link is zeroed while they still run. What is required is that nothing
// is read or written outside the Link's lock, which the race detector
// reports, and that every call returns a refusal a caller can expect.
func TestLinkEveryMethodRunsBesideTheOthers(t *testing.T) {
	n := upLinkSim(t)
	a, b := n.a, n.b
	// The time every call is given: it moves on with each channel.
	var clock atomic.Int64
	now := func() time.Time { return n.now.Add(time.Duration(clock.Load())) }
	junk := make([]byte, 40)
	junk[0] = 0xee
	// A Session that is closed: SealPurpose reads the Link's channel for a
	// rekey record before it finds the Session closed.
	closed, _ := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
	closed.Zero()
	calls := map[string]func(l *Link) error{
		"Seal": func(l *Link) error {
			_, err := l.Seal([]byte("beside the others"))
			return err
		},
		"SealNumbered": func(l *Link) error {
			_, _, err := l.SealNumbered([]byte("beside the others"))
			return err
		},
		"SealPurpose": func(l *Link) error {
			_, _, _, err := l.SealPurpose(closed, PurposeRekey)
			if errors.Is(err, ake.ErrSessionClosed) {
				return nil
			}
			return err
		},
		"Status": func(l *Link) error {
			if s := l.Status(); s.Answered && !s.Attempt {
				return errors.New("a status with an answer and no attempt")
			}
			return nil
		},
		"Wake": func(l *Link) error {
			l.Wake()
			return nil
		},
		"Tick": func(l *Link) error {
			_, err := l.Tick(now())
			return err
		},
		"Receive": func(l *Link) error {
			_, err := l.Receive(now(), junk)
			return err
		},
		"ReceiveHint": func(l *Link) error {
			_, err := l.ReceiveHint(now())
			return err
		},
		"Probe": func(l *Link) error {
			_, err := l.Probe(now())
			return err
		},
		"Rebuild": func(l *Link) error {
			_, err := l.Rebuild(now())
			return err
		},
		"ResetBackoff": func(l *Link) error {
			_, err := l.ResetBackoff(now())
			return err
		},
		"CannotInitiate": func(l *Link) error {
			_, err := l.CannotInitiate(now())
			return err
		},
		"OfferHandshake": func(l *Link) error {
			_, err := l.OfferHandshake(now(), ake.InitialMessageDigest{1}, nil, nil)
			return err
		},
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for name, call := range calls {
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					err := call(a.l)
					if errors.Is(err, ErrClosed) {
						return
					}
					if err != nil && !errors.Is(err, ErrLinkState) && !errors.Is(err, ErrNoChannel) {
						t.Errorf("%s beside the others: %v", name, err)
						return
					}
				}
			}()
		}
	}
	finish := sync.OnceFunc(func() {
		close(stop)
		wg.Wait()
	})
	defer finish()

	// receive passes frames to a Link and returns what it asks to send.
	receive := func(e *simEnd, frames [][]byte) (sent [][]byte) {
		t.Helper()
		for _, frame := range frames {
			out, err := e.l.Receive(now(), frame)
			if err != nil {
				t.Fatalf("%s: Receive: %v", e.name, err)
			}
			sent = append(sent, out.Send...)
		}
		return sent
	}
	const channels = 24
	for i := range channels {
		// A quarter of a rekey timeout on, so that the peer admits the next
		// handshake.
		clock.Add(int64(linkTimeout / linkEvictDivisor))
		old := a.l.Status().Tag
		if _, err := a.l.Rebuild(now()); err != nil {
			t.Fatal(err)
		}
		session, h := newLinkHandshake(t, a.party, b.party, PurposeNewChannel, ChannelTag{}, a.l.optDigest)
		started, err := a.l.StartChannel(now(), session, handshakeName(i))
		if err != nil || len(started.SendHandshake) != 1 {
			session.Zero()
			t.Fatalf("channel %d: StartChannel: %d handshakes to send, %v", i, len(started.SendHandshake), err)
		}
		if out, err := b.l.OfferHandshake(now(), h.digest, h.nonce, h.ciphertext); err != nil || out.Known {
			t.Fatalf("channel %d: the peer's OfferHandshake: known=%v, %v", i, out.Known, err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		answered, consumed, err := b.l.AcceptHandshake(now(), pending, h.digest, h.nonce, h.ciphertext)
		if err != nil || !consumed || len(answered.Send) != 1 {
			t.Fatalf("channel %d: the peer's AcceptHandshake: consumed=%v, %d frames, %v", i, consumed, len(answered.Send), err)
		}
		// The answer, this end's echo, the peer's ready and the echo of its
		// confirmation, and the ready for that.
		receive(b, receive(a, receive(b, receive(a, answered.Send))))
		s := a.l.Status()
		if !s.Up || s.Tag == old || !s.Initiator || s.Attempt {
			t.Fatalf("channel %d was not adopted: %s", i, statusString(s))
		}
		// A rekey of the new channel is started and left to the channel
		// after it, which ends it.
		rekey, _ := newLinkHandshake(t, a.party, b.party, PurposeRekey, s.Tag, a.l.optDigest)
		if _, err := a.l.StartRekey(now(), rekey, s.Tag, handshakeName(channels+i)); err != nil {
			rekey.Zero()
			t.Fatalf("channel %d: StartRekey: %v", i, err)
		}
	}
	a.l.Zero()
	finish()
	if s := a.l.Status(); s != (LinkStatus{}) || !a.l.Wake().IsZero() {
		t.Fatalf("after Zero: %+v, Wake %v", s, a.l.Wake())
	}
}

// A Link runs one call at a time, Seal included: every method waits while
// another call holds the Link. The test holds the Link's lock as a call
// would and requires each method to return only after it is released.
//
// The race detector does not show this for every method by itself. Seal,
// Status, Wake and CannotInitiate only read what the Link holds, so a read
// outside the lock is reported only when it happens to fall beside one of
// the few writes of the same field.
func TestLinkEveryMethodWaitsForTheCallThatHoldsTheLink(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	now := n.now
	methods := []struct {
		name string
		call func()
	}{
		{"Seal", func() { _, _ = l.Seal([]byte("waits")) }},
		{"Status", func() { l.Status() }},
		{"Wake", func() { l.Wake() }},
		{"Tick", func() { _, _ = l.Tick(now) }},
		{"Receive", func() { _, _ = l.Receive(now, nil) }},
		{"ReceiveHint", func() { _, _ = l.ReceiveHint(now) }},
		{"Probe", func() { _, _ = l.Probe(now) }},
		{"Rebuild", func() { _, _ = l.Rebuild(now) }},
		{"ResetBackoff", func() { _, _ = l.ResetBackoff(now) }},
		{"CannotInitiate", func() { _, _ = l.CannotInitiate(now) }},
		{"OfferHandshake", func() { _, _ = l.OfferHandshake(now, ake.InitialMessageDigest{}, nil, nil) }},
		{"AcceptHandshake", func() { _, _, _ = l.AcceptHandshake(now, nil, ake.InitialMessageDigest{}, nil, nil) }},
		{"StartChannel", func() { _, _ = l.StartChannel(now, nil, nil) }},
		{"StartRekey", func() { _, _ = l.StartRekey(now, nil, ChannelTag{}, nil) }},
		// Last: it closes the Link.
		{"Zero", l.Zero},
	}
	for _, m := range methods {
		returned := make(chan struct{})
		l.mu.Lock()
		go func() {
			defer close(returned)
			m.call()
		}()
		select {
		case <-returned:
			l.mu.Unlock()
			t.Fatalf("%s returned while another call held the Link", m.name)
		case <-time.After(20 * time.Millisecond):
		}
		l.mu.Unlock()
		select {
		case <-returned:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s did not return once the Link was free", m.name)
		}
	}
}

func TestSealLinkPurpose(t *testing.T) {
	n := newLinkSim(t)
	digest := linkTestOptions(n.a.party, n.b.party).Digest()
	session, h := newLinkHandshake(t, n.a.party, n.b.party, PurposeRekey, ChannelTag{7}, digest)
	defer session.Zero()
	if len(h.ciphertext) != linkPurposeSize+linkPurposeTagSize {
		t.Fatalf("purpose record ciphertext is %d bytes", len(h.ciphertext))
	}
	other, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, digest)
	defer other.Zero()
	if _, _, err := SealLinkPurpose(nil, PurposeRekey, ChannelTag{}, digest); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("nil session: %v", err)
	}
	if _, _, err := SealLinkPurpose(other, HandshakePurpose(9), ChannelTag{}, digest); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("unknown purpose: %v", err)
	}
	if _, _, err := SealLinkPurpose(other, PurposeNewChannel, ChannelTag{1}, digest); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("new channel with a tag: %v", err)
	}

	// The Link's purpose record and the bare one do not open as each other.
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenHandshakePurpose(pending, h.nonce, h.ciphertext); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a Link purpose record opened as a bare one: %v", err)
	}
	bare, bareShake := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, digest)
	nonce, ciphertext, err := SealHandshakePurpose(bare, PurposeNewChannel)
	if err != nil {
		t.Fatal(err)
	}
	bare.Zero()
	barePending, err := bareShake.accept()
	if err != nil {
		t.Fatal(err)
	}
	l, err := NewLink(linkTestOptions(n.b.party, n.a.party))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Zero()
	if _, consumed, err := l.AcceptHandshake(linkStart, barePending, bareShake.digest, nonce, ciphertext); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a bare purpose record at a Link: consumed=%v, %v", consumed, err)
	}
}
