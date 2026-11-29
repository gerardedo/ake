// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"slices"
	"testing"
	"time"
)

// adoptedByResponder has the attempt la starts at now adopted by lb on the
// attempt's first echo, and nothing lb sends after that is passed on. It
// returns the handshake, whose candidate lb now holds as its channel, with
// the confirmation that adoption began unanswered.
func adoptedByResponder(t *testing.T, alice, bob *linkParty, la, lb *Link, now time.Time) *linkHandshake {
	t.Helper()
	session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, la.optDigest)
	if _, err := la.StartChannel(now, session, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if out, err := lb.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil || out.Known {
		t.Fatalf("the first copy of the handshake offered: known %v, %v", out.Known, err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	answered, consumed, err := lb.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
	if err != nil || !consumed || len(answered.Send) != 1 {
		t.Fatalf("the responder's answer: %d frames, consumed %v, %v", len(answered.Send), consumed, err)
	}
	echoed, err := la.Receive(now, answered.Send[0])
	if err != nil || echoed.Dropped != nil || len(echoed.Send) != 1 {
		t.Fatalf("the answer at the initiator: %d frames, dropped %v, %v", len(echoed.Send), echoed.Dropped, err)
	}
	adopted, err := lb.Receive(now, echoed.Send[0])
	if err != nil || !slices.Contains(adopted.Events, LinkUp) || !lb.Status().Confirming {
		t.Fatalf("the echo at the responder: events %v, %v; %s", adopted.Events, err, statusString(lb.Status()))
	}
	return h
}

// A frame of the record path that arrives exactly one rekey timeout after
// an attempt began, or after a candidate was made, finds neither, whatever
// its length: one too short to carry a tag and a kind is dropped as
// malformed, and what has passed its deadline is gone for it all the same
// (SPEC.md section 13, rule 3). A nanosecond before the deadline the frame
// leaves both.
func TestLinkShortFrameFindsNothingPastItsDeadline(t *testing.T) {
	for _, early := range []bool{true, false} {
		alice, bob, la, lb := particularPair(t)
		session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, la.optDigest)
		if _, err := la.StartChannel(linkStart, session, []byte("handshake")); err != nil {
			t.Fatal(err)
		}
		if _, err := lb.OfferHandshake(linkStart, h.digest, h.nonce, h.ciphertext); err != nil {
			t.Fatal(err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		if _, consumed, err := lb.AcceptHandshake(linkStart, pending, h.digest, h.nonce, h.ciphertext); err != nil || !consumed {
			t.Fatalf("the responder took the handshake: %v, %v", consumed, err)
		}
		at := linkStart.Add(linkTimeout)
		if early {
			at = at.Add(-time.Nanosecond)
		}
		for _, frame := range [][]byte{nil, {1, 2, 3}, make([]byte, ChannelTagSize)} {
			for _, l := range []*Link{la, lb} {
				out, err := l.Receive(at, frame)
				if err != nil || !errors.Is(out.Dropped, ErrMalformed) {
					t.Fatalf("a frame of %d bytes: dropped %v, %v; want ErrMalformed", len(frame), out.Dropped, err)
				}
			}
		}
		if attempt, candidates := la.Status().Attempt, lb.Status().Candidates; attempt != early || (candidates == 1) != early {
			t.Fatalf("short frames %v before the deadline: the initiator holds its attempt: %v, the responder %d candidates; want them held only before the deadline",
				linkStart.Add(linkTimeout).Sub(at), attempt, candidates)
		}
	}
}

// A responder that gives up the channel it made from a handshake, here on a
// confirmation nobody answered, remembers the handshake: a copy that
// arrives later, as the initiator's retransmission held up on the path, is
// Known and is not accepted again, whose one-time prekey is spent. It is
// remembered for one rekey timeout from the moment the channel was given
// up, and forgotten after (SPEC.md section 13, "State").
func TestLinkRemembersTheHandshakeOfAChannelItGivesUp(t *testing.T) {
	alice, bob, la, lb := particularPair(t)
	h := adoptedByResponder(t, alice, bob, la, lb, linkStart)
	givenUp := linkStart.Add(linkTimeout / 2)
	out, err := lb.Tick(givenUp)
	if err != nil || !slices.Contains(out.Events, LinkDown) || lb.Status().Up {
		t.Fatalf("the responder's confirmation unanswered for half a rekey timeout: events %v, %v; %s", out.Events, err, statusString(lb.Status()))
	}
	for _, at := range []time.Duration{0, linkTimeout - time.Nanosecond} {
		out, err := lb.OfferHandshake(givenUp.Add(at), h.digest, h.nonce, h.ciphertext)
		if err != nil || !out.Known || len(out.Send) != 0 {
			t.Fatalf("a copy of the handshake %v after the channel made from it was given up: known %v, %d frames, %v; want it known, with nothing to send",
				at, out.Known, len(out.Send), err)
		}
	}
	out, err = lb.OfferHandshake(givenUp.Add(linkTimeout), h.digest, h.nonce, h.ciphertext)
	if err != nil || out.Known {
		t.Fatalf("a copy one rekey timeout after the channel was given up: known %v, %v; want it forgotten", out.Known, err)
	}
}

// ResetBackoff ends the delay that a channel given up put on the next
// request, with every other delay drawn before it (SPEC.md section 13, rule
// 2, and rule 13, by which that delay holds until the application starts
// the request step over). A hint that arrives later, at an endpoint that
// holds no channel, then brings the next request forward to the next Tick,
// where without the call it brings it forward no earlier than the end of
// that delay. After the call the request is answered at once by an attempt
// that the peer refuses for its options, which puts the next request eight
// rekey timeouts off, for the hint to bring forward; the hint arrives well
// within the delay the channel given up had drawn.
func TestLinkResetBackoffEndsTheDelayOfAChannelGivenUp(t *testing.T) {
	for _, reset := range []bool{false, true} {
		alice, bob, la, lb := particularPair(t)
		adoptedByResponder(t, alice, bob, la, lb, linkStart)
		now := linkStart.Add(linkTimeout / 2)
		if out, err := lb.Tick(now); err != nil || !slices.Contains(out.Events, LinkDown) {
			t.Fatalf("the responder's confirmation unanswered: events %v, %v", out.Events, err)
		}
		held := lb.Status().StartAfter
		if held.Sub(now) < linkResend {
			t.Fatalf("after the channel was given up the next request is due in %v, want the delay of the channel given up, a resend interval at least", held.Sub(now))
		}
		hint := func() LinkOutput {
			t.Helper()
			now = now.Add(10 * time.Millisecond)
			if _, err := lb.ReceiveHint(now); err != nil {
				t.Fatal(err)
			}
			out, err := lb.Tick(now)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		if !reset {
			if out := hint(); out.NeedHandshake || !lb.Status().StartAfter.Equal(held) {
				t.Fatalf("a hint while the delay of a channel given up runs: asks %v, the next request due in %v; want it at the end of that delay, in %v",
					out.NeedHandshake, lb.Status().StartAfter.Sub(now), held.Sub(now))
			}
			continue
		}
		if _, err := lb.ResetBackoff(now); err != nil {
			t.Fatal(err)
		}
		if out, err := lb.Tick(now); err != nil || !out.NeedHandshake {
			t.Fatalf("the Tick after ResetBackoff: asks %v, %v", out.NeedHandshake, err)
		}
		// The request is answered by an attempt sealed with options the peer
		// does not have, which the peer refuses.
		session, h := newLinkHandshake(t, bob, alice, PurposeNewChannel, ChannelTag{}, LinkOptionsDigest{1})
		if _, err := lb.StartChannel(now, session, []byte("handshake")); err != nil {
			t.Fatal(err)
		}
		if _, err := la.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
			t.Fatal(err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		refused, _, err := la.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
		if err != nil || len(refused.Send) != 1 {
			t.Fatalf("the peer's refusal: %d frames, %v", len(refused.Send), err)
		}
		now = now.Add(10 * time.Millisecond)
		if out, err := lb.Receive(now, refused.Send[0]); err != nil || !slices.Contains(out.Events, LinkOptionsMismatch) {
			t.Fatalf("the refusal at the responder: events %v, %v", out.Events, err)
		}
		if after := lb.Status().StartAfter; after.Sub(now) < linkBackoffCap*linkTimeout {
			t.Fatalf("after the refusal the next request is due in %v, want eight rekey timeouts", after.Sub(now))
		}
		if !now.Before(held) {
			t.Fatal("the hint comes after the delay of the channel given up: the test shows nothing")
		}
		if out := hint(); !out.NeedHandshake {
			t.Fatalf("a hint after ResetBackoff, within the delay the channel given up had drawn, did not bring the request forward to the next Tick: it is due in %v",
				lb.Status().StartAfter.Sub(now))
		}
	}
}
