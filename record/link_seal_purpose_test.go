// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
)

// SealPurpose seals the purpose record with what the Link holds: the
// digest of its own options, and for a rekey the tag of its current
// channel. A new-channel record carries the zero tag and the digest, and
// opens at the responder as a purpose record with those values. A rekey
// sealed with it completes, which it does only where the responder finds
// its own digest and the tag of the channel it holds.
func TestLinkSealPurposeSealsTheLinksDigestAndTheCurrentTag(t *testing.T) {
	t.Run("a new channel", func(t *testing.T) {
		alice, bob, la, _ := particularPair(t)
		// The record newLinkHandshake seals carries another digest, and is
		// not the one sent.
		session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, LinkOptionsDigest{1})
		nonce, ciphertext, sealed, err := la.SealPurpose(session, PurposeNewChannel)
		if err != nil || sealed != (ChannelTag{}) {
			t.Fatalf("SealPurpose for a new channel returned the tag %v, %v; want the zero tag", sealed, err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		opened, purpose, tag, options, err := openLinkPurpose(pending, nonce, ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		opened.Zero()
		if want := linkTestOptions(alice, bob).Digest(); purpose != PurposeNewChannel || tag != (ChannelTag{}) || options != want {
			t.Fatalf("SealPurpose for a new channel sealed purpose %v, tag %v and a digest that is the Link's: %v", purpose, tag, options == want)
		}
		session.Zero()
	})
	t.Run("a rekey", func(t *testing.T) {
		n := upLinkSim(t)
		e := n.a
		if !e.l.Status().Initiator {
			e = n.b
		}
		before := e.l.Status()
		// The record newLinkHandshake seals names no channel and carries no
		// digest; the one sent is SealPurpose's.
		session, h := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
		var (
			sealed ChannelTag
			err    error
		)
		if h.nonce, h.ciphertext, sealed, err = e.l.SealPurpose(session, PurposeRekey); err != nil || sealed != before.Tag {
			t.Fatalf("SealPurpose for a rekey returned the tag %v, %v; want the current channel's, %v", sealed, err, before.Tag)
		}
		out, err := e.l.StartRekey(n.now, session, sealed, handshakeName(len(n.shakes)))
		if err != nil {
			t.Fatal(err)
		}
		n.shakes = append(n.shakes, h)
		n.handle(e, out)
		n.run(5 * linkResend)
		if e.count(LinkRekeyCompleted) != 1 || e.peer.count(LinkRekeyCompleted) != 1 {
			t.Fatalf("a rekey whose record SealPurpose sealed: completed at the initiator %d times and at the responder %d times, want once each; events %v and %v",
				e.count(LinkRekeyCompleted), e.peer.count(LinkRekeyCompleted), e.events, e.peer.events)
		}
		if s := e.l.Status(); s.Tag != before.Tag || s.Epoch != before.Epoch+1 {
			t.Fatalf("after the rekey: %s", statusString(s))
		}
	})
}

// SealPurpose refuses what SealLinkPurpose refuses, the same way: a nil
// session and an unknown purpose as misuse, a closed Session as closed. A
// rekey record needs a current channel. Like SealLinkPurpose it seals for a
// Session between other identities, which StartChannel then refuses
// without consuming it. A nil Link is misuse and a zeroed one is closed.
func TestLinkSealPurposeRefusesWhatSealLinkPurposeRefuses(t *testing.T) {
	alice, bob, la, _ := particularPair(t)
	digest := la.optDigest
	closed, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, digest)
	closed.Zero()
	live, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, digest)
	t.Cleanup(live.Zero)
	for _, c := range []struct {
		name    string
		session *ake.Session
		purpose HandshakePurpose
		want    error
	}{
		{"a nil session", nil, PurposeNewChannel, ake.ErrUsage},
		{"a closed session", closed, PurposeNewChannel, ake.ErrSessionClosed},
		{"an unknown purpose", live, HandshakePurpose(9), ake.ErrUsage},
		{"the zero purpose", live, HandshakePurpose(0), ake.ErrUsage},
	} {
		_, _, _, got := la.SealPurpose(c.session, c.purpose)
		_, _, given := SealLinkPurpose(c.session, c.purpose, ChannelTag{}, digest)
		if !errors.Is(got, c.want) || !errors.Is(given, c.want) || got.Error() != given.Error() {
			t.Errorf("%s: SealPurpose returns %v and SealLinkPurpose %v, want both %v", c.name, got, given, c.want)
		}
	}
	if _, _, _, err := la.SealPurpose(live, PurposeRekey); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("a rekey record on a Link with no channel: %v, want ErrNoChannel", err)
	}

	carol := newLinkParty(t, "carol", 0xc3)
	other, _ := newLinkHandshake(t, carol, bob, PurposeNewChannel, ChannelTag{}, digest)
	t.Cleanup(other.Zero)
	if _, _, _, err := la.SealPurpose(other, PurposeNewChannel); err != nil {
		t.Fatalf("a Session between other identities: %v; SealLinkPurpose seals for it too", err)
	}
	if _, err := la.StartChannel(linkStart, other, []byte("handshake")); !errors.Is(err, ErrSessionBinding) {
		t.Fatalf("StartChannel with a Session between other identities: %v, want ErrSessionBinding", err)
	}
	if _, err := other.Export("still-live"); err != nil {
		t.Fatalf("the refused Session was consumed: %v", err)
	}

	var none *Link
	if _, _, _, err := none.SealPurpose(live, PurposeNewChannel); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a nil Link: %v, want ake.ErrUsage", err)
	}
	la.Zero()
	if _, _, _, err := la.SealPurpose(live, PurposeNewChannel); !errors.Is(err, ErrClosed) {
		t.Fatalf("a zeroed Link: %v, want ErrClosed", err)
	}
}

// A rekey record that SealPurpose sealed for a channel which is replaced
// before StartRekey is refused there with ErrNoChannel when the tag passed
// is the one SealPurpose returned, and the Session stays with the caller:
// no one-time prekey is sent to the peer, and nothing waits for a reply
// that cannot come. The tag of the new channel, read from Status after the
// replacement, would have started a rekey that the responder drops and
// that is withdrawn a rekey timeout later.
func TestLinkStartRekeyRefusesARecordSealedForAReplacedChannel(t *testing.T) {
	n := upLinkSim(t)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(session.Zero)
	_, _, sealed, err := e.l.SealPurpose(session, PurposeRekey)
	if err != nil {
		t.Fatal(err)
	}
	// Another channel replaces the one the record was sealed for, with the
	// same endpoint as its initiator.
	n.rebuild(e)
	for i := 0; i < 200 && (e.l.Status().Tag == sealed || !n.settled()); i++ {
		n.run(linkResend)
	}
	if s := e.l.Status(); s.Tag == sealed || !s.Initiator || !n.settled() {
		t.Fatalf("the channel was not replaced by one of this endpoint's: %s", statusString(s))
	}
	if _, err := e.l.StartRekey(n.now, session, sealed, handshakeName(len(n.shakes))); !errors.Is(err, ErrNoChannel) {
		t.Fatalf("StartRekey with the tag SealPurpose returned, after the channel was replaced: %v, want ErrNoChannel", err)
	}
	if _, err := session.Export("still-live"); err != nil {
		t.Fatalf("the refused Session was consumed: %v", err)
	}
	if s := e.l.Status(); s.Rekeying {
		t.Fatalf("a refused StartRekey left a rekey running: %s", statusString(s))
	}
}

// SealPurpose checks the Link before what SealLinkPurpose checks, and
// reports the first check that fails: a nil Link before a nil session, a
// nil session before a zeroed Link, a zeroed Link before an unknown
// purpose, and, for a rekey, a Link with no channel and a channel the peer
// started before a closed Session. On a channel this end started, a closed
// Session is refused as closed. Every refusal returns the zero tag. The two
// examples the documentation of SealPurpose gives of that order name the
// errors these calls return.
func TestLinkSealPurposeChecksTheLinkFirst(t *testing.T) {
	n := upLinkSim(t)
	responder, initiator := n.a, n.b
	if responder.l.Status().Initiator {
		responder, initiator = n.b, n.a
	}
	alice, bob, empty, _ := particularPair(t)
	closed, _ := newLinkHandshake(t, alice, bob, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	closed.Zero()
	live, _ := newLinkHandshake(t, alice, bob, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(live.Zero)
	_, _, zeroed, _ := particularPair(t)
	zeroed.Zero()
	var none *Link

	returned := map[string]error{}
	for _, c := range []struct {
		name      string
		l         *Link
		session   *ake.Session
		purpose   HandshakePurpose
		want, not error
		// says is what the error's text holds where two refusals match the
		// same error: a nil Link and a nil session are both misuse.
		says string
	}{
		{"a nil Link and a nil session", none, nil, PurposeRekey, ake.ErrUsage, nil, errNilLink.Error()},
		{"a nil session on a zeroed Link", zeroed, nil, PurposeRekey, ake.ErrUsage, ErrClosed, "session required"},
		{"an unknown purpose on a zeroed Link", zeroed, live, HandshakePurpose(9), ErrClosed, ake.ErrUsage, ErrClosed.Error()},
		{"a closed Session for a rekey on a Link with no channel", empty, closed, PurposeRekey, ErrNoChannel, ake.ErrSessionClosed, ErrNoChannel.Error()},
		{"a closed Session for a rekey on a channel the peer started", responder.l, closed, PurposeRekey, ErrLinkState, ake.ErrSessionClosed, errRekeyNotOurs.Error()},
		{"a closed Session for a rekey on a channel this end started", initiator.l, closed, PurposeRekey, ake.ErrSessionClosed, ErrLinkState, ake.ErrSessionClosed.Error()},
		{"a closed Session for a new channel", empty, closed, PurposeNewChannel, ake.ErrSessionClosed, nil, ake.ErrSessionClosed.Error()},
	} {
		nonce, ciphertext, tag, err := c.l.SealPurpose(c.session, c.purpose)
		returned[c.name] = err
		if !errors.Is(err, c.want) || (c.not != nil && errors.Is(err, c.not)) {
			t.Errorf("%s: %v; want %v and not %v", c.name, err, c.want, c.not)
		}
		if err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v; want an error that says %q", c.name, err, c.says)
		}
		if nonce != nil || ciphertext != nil || tag != (ChannelTag{}) {
			t.Errorf("%s: %d+%d bytes and the tag %v with the error", c.name, len(nonce), len(ciphertext), tag)
		}
	}

	known := []namedError{{ErrNoChannel, "ErrNoChannel"}, {ErrClosed, "ErrClosed"}, {ErrLinkState, "ErrLinkState"}, {ake.ErrSessionClosed, "ake.ErrSessionClosed"}, {ake.ErrUsage, "ake.ErrUsage"}}
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{{
		`a closed Session given for a rekey on a Link with no channel draws (\w+), and an unknown purpose on a zeroed Link draws (\w+)\.`,
		[]string{
			nameOf(returned["a closed Session for a rekey on a Link with no channel"], known...),
			nameOf(returned["an unknown purpose on a zeroed Link"], known...),
		},
	}})
}

// StartRekey reports the first check that fails, in the order its
// documentation gives: a nil Link, then a nil session, as SealPurpose
// checks, a zeroed Link, a tag that names no channel, also while a
// new-channel attempt is pending, the endpoint that did not start the
// channel, and only then the rest of the Session, a zeroed one between the
// Link's own identities and then one between other identities. Every
// refusal leaves the Session the caller's. The order the documentation
// gives names the errors the calls return where two checks fail at once,
// its examples name the errors the calls return, and so does its place for
// a zeroed Session.
func TestLinkStartRekeyChecksTheLinkFirst(t *testing.T) {
	n := upLinkSim(t)
	responder, initiator := n.a, n.b
	if responder.l.Status().Initiator {
		responder, initiator = n.b, n.a
	}
	tag := initiator.l.Status().Tag
	_, _, empty, _ := particularPair(t)
	_, _, zeroed, _ := particularPair(t)
	zeroed.Zero()
	// A Link that holds no channel and has started a new-channel attempt.
	p := newRefusalPair(t)
	p.tick(p.a, linkStart)
	starting, _ := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(linkStart, starting, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	var pending bool
	withLock(p.a, func() { pending = p.a.attempt != nil && p.a.current == nil })
	if !pending {
		t.Fatal("StartChannel left no pending attempt on a Link with no channel: the test shows nothing")
	}
	carol, dave := newLinkParty(t, "carol", 0xc3), newLinkParty(t, "dave", 0xd4)
	foreign, _ := newLinkHandshake(t, carol, dave, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(foreign.Zero)
	closed, _ := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
	closed.Zero()
	var none *Link

	returned := map[string]error{}
	for _, c := range []struct {
		name      string
		l         *Link
		session   *ake.Session
		tag       ChannelTag
		want, not error
		says      string
	}{
		{"a nil Link and a nil session", none, nil, tag, ake.ErrUsage, nil, errNilLink.Error()},
		{"a nil session on a zeroed Link", zeroed, nil, tag, ake.ErrUsage, ErrClosed, "session required"},
		{"a zeroed Session on a zeroed Link", zeroed, closed, tag, ErrClosed, ake.ErrSessionClosed, ErrClosed.Error()},
		{"a nil session on a Link that holds no channel", empty, nil, ChannelTag{}, ake.ErrUsage, ErrNoChannel, "session required"},
		{"a zeroed Session on a Link that holds no channel", empty, closed, ChannelTag{}, ErrNoChannel, ake.ErrSessionClosed, ErrNoChannel.Error()},
		{"a nil session and the tag of no channel", initiator.l, nil, ChannelTag{1}, ake.ErrUsage, ErrNoChannel, "session required"},
		{"a zeroed Session and the tag of no channel", initiator.l, closed, ChannelTag{1}, ErrNoChannel, ake.ErrSessionClosed, ErrNoChannel.Error()},
		{"a nil session on the endpoint that did not start the channel", responder.l, nil, responder.l.Status().Tag, ake.ErrUsage, nil, "session required"},
		{"a Session between other identities on the endpoint that did not start the channel", responder.l, foreign, responder.l.Status().Tag, ake.ErrUsage, ErrSessionBinding, "only the endpoint that started the channel"},
		{"a zeroed Session on the endpoint that did not start the channel", responder.l, closed, responder.l.Status().Tag, ake.ErrUsage, ake.ErrSessionClosed, "only the endpoint that started the channel"},
		{"a nil session on the endpoint that started the channel", initiator.l, nil, tag, ake.ErrUsage, ErrSessionBinding, "session required"},
		{"a zeroed Session", initiator.l, closed, tag, ake.ErrSessionClosed, ErrSessionBinding, ""},
		{"a Session between other identities", initiator.l, foreign, tag, ErrSessionBinding, nil, ""},
	} {
		out, err := c.l.StartRekey(n.now, c.session, c.tag, []byte("handshake"))
		returned[c.name] = err
		if !errors.Is(err, c.want) || (c.not != nil && errors.Is(err, c.not)) {
			t.Errorf("%s: %v; want %v and not %v", c.name, err, c.want, c.not)
		}
		if err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v; want an error that says %q", c.name, err, c.says)
		}
		if len(out.Send) != 0 || len(out.SendHandshake) != 0 || len(out.Events) != 0 {
			t.Errorf("%s: an output with the error: %+v", c.name, out)
		}
	}
	if _, err := foreign.Export("still-live"); err != nil {
		t.Fatalf("a refused Session was consumed: %v", err)
	}
	if s := initiator.l.Status(); s.Rekeying {
		t.Fatalf("a refused StartRekey left a rekey running: %s", statusString(s))
	}

	// No channel and an attempt pending: the check that comes first names
	// the error, and the other comes after it.
	_, pendingErr := p.a.StartRekey(linkStart, closed, ChannelTag{}, []byte("handshake"))
	withLock(p.a, func() { pending = p.a.attempt != nil })
	if !pending {
		t.Fatal("the attempt ended before StartRekey checked it: the test shows nothing")
	}

	known := []namedError{{ErrNoChannel, "ErrNoChannel"}, {ErrAttemptPending, "ErrAttemptPending"}, {ErrClosed, "ErrClosed"}, {ErrSessionBinding, "ErrSessionBinding"}, {ake.ErrSessionClosed, "ake.ErrSessionClosed"}, {ake.ErrUsage, "ake.ErrUsage"}}
	first, second := nameOf(pendingErr, known...), "ErrAttemptPending"
	if first == "ErrAttemptPending" {
		second = "ErrNoChannel"
	}
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{{
		`It checks in this order and returns the error of the first check that fails: an error wrapping ([\w.]+) for a nil Link, then the same for a nil session, as SealPurpose checks; (\w+) after Zero; (\w+), then (\w+), then the error wrapping ake\.ErrUsage on the endpoint that did not start the channel;`,
		[]string{nameOf(returned["a nil session on a zeroed Link"], known...), nameOf(returned["a zeroed Session on a zeroed Link"], known...), first, second},
	}, {
		`a nil session given on a Link that holds no channel draws ([\w.]+), and a zeroed Session given on a Link that holds no channel draws (\w+)\.`,
		[]string{nameOf(returned["a nil session on a Link that holds no channel"], known...), nameOf(returned["a zeroed Session on a Link that holds no channel"], known...)},
	}, {
		`then ([\w.]+) for a closed or zeroed Session, and (\w+);`,
		[]string{nameOf(returned["a zeroed Session"], known...), nameOf(returned["a Session between other identities"], known...)},
	}})
}

// An application reads Status, which shows that this endpoint started the
// channel, and prepares a rekey handshake; before it calls SealPurpose, a
// Receive adopts a channel the peer started. SealPurpose then refuses the
// rekey record with an error that matches ErrLinkState, not a caller
// mistake and not ErrNoChannel, seals nothing and leaves the Session and
// the Link as they were. A new-channel record seals on the same Link.
func TestLinkSealPurposeRefusesARekeyOnAChannelThePeerStarted(t *testing.T) {
	n := newLinkSim(t)
	n.start()
	n.settleWithin("the first channel", linkTimeout)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	before := e.l.Status()
	if !before.Initiator {
		t.Fatal("neither end started the channel")
	}
	e.canInitiate = false
	n.rebuild(e.peer)
	n.settleWithin("the channel the peer started", 2*linkTimeout)
	after := e.l.Status()
	if after.Initiator || after.Tag == before.Tag {
		t.Fatalf("the channel was not replaced by one the peer started: %s", statusString(after))
	}

	session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(session.Zero)
	nonce, ciphertext, tag, err := e.l.SealPurpose(session, PurposeRekey)
	if matched := matchesOnly(err); !slices.Equal(matched, []string{"ErrLinkState"}) || errors.Is(err, ake.ErrUsage) {
		t.Fatalf("SealPurpose for a rekey on a channel the peer started: %v, which matches %q of this package's errors; want an error matching ErrLinkState alone", err, matched)
	}
	if nonce != nil || ciphertext != nil || tag != (ChannelTag{}) {
		t.Fatalf("the refused SealPurpose returned %d+%d bytes and the tag %v", len(nonce), len(ciphertext), tag)
	}
	if _, err := session.Export("still-live"); err != nil {
		t.Fatalf("the refused Session was consumed: %v", err)
	}
	if s := e.l.Status(); s != after {
		t.Fatalf("the refusal changed the Link: %s, before it %s", statusString(s), statusString(after))
	}
	if _, _, sealed, err := e.l.SealPurpose(session, PurposeNewChannel); err != nil || sealed != (ChannelTag{}) {
		t.Fatalf("a new-channel record on the same Link: the tag %v, %v", sealed, err)
	}
}
