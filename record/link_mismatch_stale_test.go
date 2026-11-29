// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// mismatchedHandshake sends a new-channel handshake from one end whose
// purpose record carries a digest that is no Link's options.
func (n *linkSim) mismatchedHandshake(from *simEnd) {
	n.t.Helper()
	session, h := newLinkHandshake(n.t, from.party, from.peer.party, PurposeNewChannel, ChannelTag{}, LinkOptionsDigest{0xee})
	session.Zero()
	n.shakes = append(n.shakes, h)
	n.send(from, pathHandshake, handshakeName(len(n.shakes)-1))
}

// A responder up on a channel to the peer's earlier process finds the
// channel stale when it refuses a handshake of the peer's for its options.
// The pair is up; the peer restarts with options of its own, so that its
// handshakes are refused; then it restarts again with the right options,
// cannot start a handshake, and every hint it sends is lost. The pair has a
// channel again without the application asking for one: the handshake the
// responder refused started a probe of its channel, as a hint would have,
// the probe failed, and the Link sought and asked for a handshake, which
// the corrected peer answers.
func TestLinkOnAStaleChannelProbesOnAHandshakeRefusedForItsOptions(t *testing.T) {
	for _, stream := range figureStreams() {
		n := newLinkSim(t)
		n.stream = stream
		n.start()
		n.settleWithin("the first channel", linkTimeout)
		responder, peer := n.a, n.b
		if responder.l.Status().Initiator {
			responder, peer = n.b, n.a
		}

		peer.options = func(o LinkOptions) LinkOptions {
			o.Driver.AAD = []byte("other")
			return o
		}
		n.boot(peer)
		for limit := n.now.Add(2 * time.Minute); responder.count(LinkOptionsMismatch) == 0; n.run(100 * time.Millisecond) {
			if !n.now.Before(limit) {
				t.Fatalf("jitter %q: the responder refused no handshake for its options within two minutes; %s", stream, n.describe())
			}
		}
		n.run(time.Minute)

		peer.options = nil
		peer.canInitiate = false
		n.fate = loseHints
		restart := n.now
		n.boot(peer)
		limit := restart.Add(2 * linkBackoffCap * linkTimeout)
		for !n.settled() {
			if !n.now.Before(limit) {
				t.Fatalf("jitter %q: the pair has no channel %v after the peer restarted with the right options; the responder raised LinkStalled %d times; %s",
					stream, n.now.Sub(restart), responder.count(LinkStalled), n.describe())
			}
			n.run(100 * time.Millisecond)
		}
		if responder.rebuilt || peer.rebuilt {
			t.Fatalf("jitter %q: the application asked for a new channel", stream)
		}
		t.Logf("jitter %q: a channel %v after the corrected restart", stream, n.now.Sub(restart))
		n.exchange("after the correction")
	}
}

// A hint, or a handshake refused for its options, that arrives while a
// confirmation runs starts no probe and is not remembered: the confirmation
// answers the same question (rule 12). Here the limit on probes stands as
// well, which is where a remembered request would start its probe later,
// once the confirmation has passed and the limit has ended. None starts.
func TestLinkHintOrMismatchedHandshakeDuringAConfirmationStartsNoProbeAfterIt(t *testing.T) {
	for _, mismatched := range []bool{false, true} {
		n := newLinkSim(t)
		held := n.capture()
		n.start()
		n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
		n.arrive(take(t, held, "answer", answerFrom(n.b)))
		n.arrive(take(t, held, "echo", recordFrom(n.a)))
		a, b := n.a, n.b
		if s := b.l.Status(); !s.Up || !s.Confirming {
			t.Fatalf("responder after the echo: %s", statusString(s))
		}
		// The limit on probes stands, as after a probe that began less
		// than a rekey timeout ago.
		withLock(b.l, func() { b.l.probeAllowed = n.now.Add(linkTimeout / 4) })
		what := "a hint"
		if mismatched {
			what = "a handshake refused for its options"
			n.mismatchedHandshake(a)
			n.arrive(take(t, held, "the mismatched handshake", handshakeFrom(a)))
			if b.count(LinkOptionsMismatch) != 1 {
				t.Fatalf("the mismatched handshake was not refused for its options: events %v", b.events)
			}
		} else {
			n.arrive(&simFrame{at: n.now, from: a, to: b, kind: pathHint})
		}
		if s := b.l.Status(); s.Probing || !s.Confirming {
			t.Fatalf("after %s during the confirmation: %s; want the confirmation running and no probe", what, statusString(s))
		}
		// The path works from here, and the confirmation passes.
		frames := *held
		*held = nil
		n.fate = nil
		for _, f := range frames {
			f.at = n.now
			n.queue = append(n.queue, f)
		}
		n.run(2 * linkTimeout)
		if s := b.l.Status(); !n.settled() || s.Probing || s.Confirming {
			t.Fatalf("after %s during the confirmation, two rekey timeouts on: %s; %s", what, statusString(s), n.describe())
		}
		if !b.lastProbe.IsZero() || b.count(LinkStalled) != 0 {
			t.Fatalf("%s during the confirmation started a probe %v after it: the confirmation answered it", what, b.lastProbe.Sub(linkStart))
		}
	}
}

// Handshakes refused for their options start probes of the current channel
// under the limit that hints start them under: one every resend interval
// for twenty rekey timeouts starts no more probes than a hint every resend
// interval does, and no more than one per rekey timeout.
func TestLinkHandshakesRefusedForTheirOptionsStartNoMoreProbesThanHints(t *testing.T) {
	const span = 20 * linkTimeout
	probes := func(send func(n *linkSim, from *simEnd)) int {
		n := upLinkSim(t)
		responder, peer := n.a, n.b
		if responder.l.Status().Initiator {
			responder, peer = n.b, n.a
		}
		count, last := 0, responder.lastProbe
		for end := n.now.Add(span); n.now.Before(end); {
			send(n, peer)
			n.run(linkResend)
			if !responder.lastProbe.Equal(last) {
				count, last = count+1, responder.lastProbe
			}
		}
		if s := responder.l.Status(); !s.Up || s.Seeking {
			t.Fatalf("the responder after the inputs: %s; the peer holds the channel, so every probe passes", statusString(s))
		}
		return count
	}
	refused := probes(func(n *linkSim, from *simEnd) { n.mismatchedHandshake(from) })
	hinted := probes(func(n *linkSim, from *simEnd) { n.send(from, pathHint, nil) })
	t.Logf("in %v, %d probes from handshakes refused for their options and %d from hints", span, refused, hinted)
	// The span, both ends counted, holds one probe at each whole rekey
	// timeout from its start.
	if refused == 0 || refused > hinted || refused > int(span/linkTimeout)+1 {
		t.Fatalf("handshakes refused for their options started %d probes in %v, and hints %d; want at least one, and no more than the hints or one per rekey timeout", refused, span, hinted)
	}
}
