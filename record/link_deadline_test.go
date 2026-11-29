// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

// An attempt lasts one rekey timeout from its start, whichever call finds it
// then. The ready that would adopt it is held back and passed to Receive
// with no Tick in between: one nanosecond before the deadline it adopts the
// attempt, and at the deadline it finds none, the end has no channel, and
// its next request waits the delay drawn at the last one, counted from that
// moment.
func TestLinkAttemptIsDestroyedAtItsDeadlineByWhateverCallComesFirst(t *testing.T) {
	for name, c := range map[string]struct {
		after   time.Duration
		adopted bool
	}{
		"one nanosecond before the deadline": {linkTimeout - time.Nanosecond, true},
		"at the deadline":                    {linkTimeout, false},
	} {
		t.Run(name, func(t *testing.T) {
			n := newLinkSim(t)
			held := n.capture()
			n.start()
			low, high := n.lower()
			n.arrive(take(t, held, "the lower end's handshake", handshakeFrom(low)))
			n.arrive(take(t, held, "its answer", answerFrom(high)))
			n.arrive(take(t, held, "the echo", recordFrom(low)))
			ready := take(t, held, "the ready", recordFrom(high))
			if s := low.l.Status(); !s.Attempt || !s.Answered || s.Up {
				t.Fatalf("the initiator before the ready: %s", statusString(s))
			}
			low.l.mu.Lock()
			drawn := low.l.curDelay
			low.l.mu.Unlock()
			n.now = linkStart.Add(c.after)
			out := n.receive(low, ready.data)
			s := low.l.Status()
			if c.adopted {
				if !s.Up || s.Attempt || s.Seeking || out.Dropped != nil {
					t.Fatalf("a ready before the deadline: %s, dropped %v", statusString(s), out.Dropped)
				}
				return
			}
			if s.Up || s.Attempt || !s.Seeking || !errors.Is(out.Dropped, ErrNoChannel) || len(out.Events) != 0 {
				t.Fatalf("a ready at the deadline: %s, dropped %v, events %v", statusString(s), out.Dropped, out.Events)
			}
			if wake := low.l.Wake(); !wake.Equal(n.now.Add(drawn)) {
				t.Fatalf("the next request is due %v after the attempt was destroyed; the delay last drawn is %v", wake.Sub(n.now), drawn)
			}
		})
	}
}

// A probe, a rekey and a second start are refused while an attempt is in
// flight, a hint is ignored, CannotInitiate asks for no hint, and a frame
// with an unknown tag starts no probe. An attempt that is past its deadline
// is not in flight for any of them, nor for a handshake of the peer's that
// is offered or accepted, although no Tick has run since.
func TestLinkCallsAfterAnAttemptsDeadlineFindNoAttempt(t *testing.T) {
	for name, call := range map[string]func(n *linkSim, e *simEnd) error{
		"StartChannel": func(n *linkSim, e *simEnd) error {
			session, _ := newLinkHandshake(n.t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			defer session.Zero()
			// The attempt is over, and the delay it leaves has begun: the
			// start is early, and not beside an attempt.
			_, err := e.l.StartChannel(n.now, session, nil)
			if errors.Is(err, ErrStartEarly) {
				return nil
			}
			return fmt.Errorf("StartChannel returned %v, want ErrStartEarly", err)
		},
		"Receive": func(n *linkSim, e *simEnd) error {
			junk := make([]byte, 40)
			junk[0] = 0xee
			out, err := e.l.Receive(n.now, junk)
			if err == nil && (!errors.Is(out.Dropped, ErrNoChannel) || !e.l.Status().Probing) {
				err = fmt.Errorf("a frame with an unknown tag was dropped for %v and started no probe", out.Dropped)
			}
			return err
		},
		"OfferHandshake": func(n *linkSim, e *simEnd) error {
			_, h := newLinkHandshake(n.t, e.peer.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
			if err == nil && out.Known {
				err = errors.New("a handshake never offered is known")
			}
			return err
		},
		"AcceptHandshake": func(n *linkSim, e *simEnd) error {
			_, h := newLinkHandshake(n.t, e.peer.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			pending, err := h.accept()
			if err != nil {
				return err
			}
			out, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
			if !consumed {
				pending.Zero()
			}
			if err == nil && len(out.Send) != 1 {
				err = fmt.Errorf("the handshake made no candidate: %d frames to send", len(out.Send))
			}
			return err
		},
		"Probe": func(n *linkSim, e *simEnd) error {
			_, err := e.l.Probe(n.now)
			return err
		},
		"ReceiveHint": func(n *linkSim, e *simEnd) error {
			n.hint(e)
			if !e.l.Status().Probing {
				return errors.New("the hint started no probe")
			}
			return nil
		},
		"CannotInitiate": func(n *linkSim, e *simEnd) error {
			out, err := e.l.CannotInitiate(n.now)
			if err == nil && !out.SendHint {
				err = errors.New("no hint is asked for")
			}
			return err
		},
		"StartRekey": func(n *linkSim, e *simEnd) error {
			tag := e.l.Status().Tag
			session, _ := newLinkHandshake(n.t, e.party, e.peer.party, PurposeRekey, tag, e.l.optDigest)
			_, err := e.l.StartRekey(n.now, session, tag, nil)
			if err != nil {
				session.Zero()
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := upLinkSim(t)
			n.run(2 * linkTimeout)
			e := n.a
			if !e.l.Status().Initiator {
				e = n.b
			}
			n.fate = loseEverything
			n.rebuild(e)
			n.tick(e)
			if s := e.l.Status(); !s.Attempt || !s.Up {
				t.Fatalf("after the rebuild: %s", statusString(s))
			}
			n.now = n.now.Add(linkTimeout)
			if err := call(n, e); err != nil {
				t.Fatalf("at the attempt's deadline: %v", err)
			}
			if s := e.l.Status(); s.Attempt || !s.Seeking || !s.Up {
				t.Fatalf("at the attempt's deadline: %s", statusString(s))
			}
		})
	}
}

// An attempt destroyed unadopted makes the next request wait the delay last
// drawn, counted from the destruction, and a later time that stood is kept.
// Here the later time is the one a failed confirmation set while the attempt
// was pending, with the confirmation step at its ceiling: the attempt's own
// wait is a few resend intervals, and the request comes no earlier than the
// eight rekey timeouts the failed confirmation put it at.
func TestLinkAttemptDestroyedUnadoptedKeepsALaterRequestTimeThatStood(t *testing.T) {
	n := newLinkSim(t)
	held := n.capture()
	n.start()
	low, high := n.lower()
	n.arrive(take(t, held, "the lower end's handshake", handshakeFrom(low)))
	n.arrive(take(t, held, "its answer", answerFrom(high)))
	n.arrive(take(t, held, "the echo", recordFrom(low)))
	if s := high.l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("the responder after the echo: %s", statusString(s))
	}
	// The step as several channels given up in a row leave it.
	withLock(high.l, func() { high.l.confStep = high.l.ceiling() })
	n.rebuild(high)
	n.tick(high)
	if !high.l.Status().Attempt {
		t.Fatalf("no attempt after the rebuild: %s", statusString(high.l.Status()))
	}
	before := high.handshakes
	n.run(linkTimeout/2 + 2*linkResend)
	if high.count(LinkDown) == 0 || high.l.Status().Up {
		t.Fatalf("the confirmation did not fail: %s, events %v", statusString(high.l.Status()), high.events)
	}
	failed := n.now
	high.l.mu.Lock()
	stood := high.l.nextNeed
	high.l.mu.Unlock()
	n.run(linkTimeout)
	if high.handshakes != before {
		t.Fatalf("a request came within %v of the failed confirmation, which put it at least %v away", n.now.Sub(failed), high.l.ceiling())
	}
	if high.l.Status().Attempt {
		t.Fatalf("the attempt is still pending: %s", statusString(high.l.Status()))
	}
	if wake := high.l.Wake(); !wake.Equal(stood) || wake.Before(failed.Add(linkBackoffCap*linkTimeout-linkTimeout)) {
		t.Fatalf("after the attempt was destroyed the next request is due %v after the failed confirmation; the time that stood was %v after it", wake.Sub(failed), stood.Sub(failed))
	}
	n.run(3 * linkTimeout)
	if high.handshakes != before {
		t.Fatalf("a request came within %v of the failed confirmation, which put it at least %v away", n.now.Sub(failed), high.l.ceiling())
	}
}
