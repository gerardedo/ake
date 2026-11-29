// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"testing"
	"time"
)

// A request that the application has answered neither with a handshake nor
// with its word that it cannot has the Link send nothing: for two hours of
// repeats no output holds a hint, a frame or a handshake, so a peer that
// holds an earlier channel and does not probe it hears nothing of this
// endpoint. CannotInitiate is what sends the hint, and a start made right
// after it is accepted: the request still admits its one attempt.
func TestLinkSendsNothingForARequestUntilTheApplicationAnswersIt(t *testing.T) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()

	now := linkExampleStart
	asked := 0
	for end := now.Add(2 * time.Hour); now.Before(end); {
		out, err := alice.link.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		if out.NeedHandshake {
			asked++
		}
		if out.SendHint || len(out.Send) != 0 || len(out.SendHandshake) != 0 {
			t.Fatalf("%v after its start, with a request unanswered, the Link sends: hint %v, %d frames, %d handshakes",
				now.Sub(linkExampleStart), out.SendHint, len(out.Send), len(out.SendHandshake))
		}
		wake := alice.link.Wake()
		if !wake.After(now) {
			t.Fatalf("%v after its start a Link with a request unanswered is next due at %v, which is not later", now.Sub(linkExampleStart), wake)
		}
		now = wake
	}
	if asked < 2 {
		t.Fatalf("the Link asked %d times in two hours: the request was not repeated, and the test shows nothing", asked)
	}

	out, err := alice.link.CannotInitiate(now)
	if err != nil || !out.SendHint {
		t.Fatalf("CannotInitiate for a request that stands: hint %v, error %v; want the hint", out.SendHint, err)
	}
	if s := alice.link.Status(); !s.Seeking || s.Attempt || s.StartAfter.After(now) {
		t.Fatalf("after CannotInitiate the status refuses a start: seeking %v, attempt %v, start after %v", s.Seeking, s.Attempt, s.StartAfter.Sub(now))
	}
	alice.initiate(now)
	if !alice.link.Status().Attempt || len(bob.handshakes) != 1 {
		t.Fatalf("a start right after CannotInitiate was refused: attempt %v, %d handshakes sent", alice.link.Status().Attempt, len(bob.handshakes))
	}
}

// The request that CannotInitiate answered still stands, and admits its one
// attempt before the time of the next request has come: a start strictly
// between the word and that time is accepted, where a start with no request
// standing would be refused as early. The word does not move that time, and
// the status says that the start is welcome.
func TestLinkStartBetweenCannotInitiateAndTheNextRequestIsAccepted(t *testing.T) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()

	asked := linkExampleStart
	out, err := alice.link.Tick(asked)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the first Tick: NeedHandshake %v, error %v", out.NeedHandshake, err)
	}
	due := alice.link.Wake()
	if due.Sub(asked) < 4*time.Nanosecond {
		t.Fatalf("the next request is due %v after the first: there is no time strictly between them", due.Sub(asked))
	}
	said := asked.Add(due.Sub(asked) / 2)
	if out, err = alice.link.CannotInitiate(said); err != nil || !out.SendHint {
		t.Fatalf("CannotInitiate: hint %v, error %v; want the hint", out.SendHint, err)
	}
	if wake := alice.link.Wake(); !wake.Equal(due) {
		t.Fatalf("CannotInitiate moved the time of the next request by %v", wake.Sub(due))
	}
	start := said.Add(due.Sub(said) / 2)
	if !start.After(said) || !start.Before(due) {
		t.Fatalf("the start at %v is not strictly between the word at %v and the next request at %v", start, said, due)
	}
	if s := alice.link.Status(); !s.Seeking || s.Attempt || s.StartAfter.After(start) {
		t.Fatalf("%v before the next request, after CannotInitiate, the status refuses a start: seeking %v, attempt %v, start after %v",
			due.Sub(start), s.Seeking, s.Attempt, s.StartAfter.Sub(start))
	}
	alice.initiate(start)
	if !alice.link.Status().Attempt || len(bob.handshakes) != 1 {
		t.Fatalf("a start %v before the next request, after CannotInitiate, was refused: attempt %v, %d handshakes sent",
			due.Sub(start), alice.link.Status().Attempt, len(bob.handshakes))
	}
}

// CannotInitiate while an attempt of the Link is in flight sends no hint:
// the hint is sent only while the Link seeks and has no attempt, and the
// attempt is what the peer hears from.
func TestLinkCannotInitiateWhileAnAttemptIsInFlightSendsNoHint(t *testing.T) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()

	now := linkExampleStart
	out, err := alice.link.Tick(now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the first Tick: NeedHandshake %v, error %v", out.NeedHandshake, err)
	}
	alice.initiate(now)
	if s := alice.link.Status(); !s.Attempt || !s.Seeking {
		t.Fatalf("after the start: attempt %v, seeking %v; want an attempt in flight while the Link seeks", s.Attempt, s.Seeking)
	}
	out, err = alice.link.CannotInitiate(now)
	if err != nil || out.SendHint {
		t.Fatalf("CannotInitiate with an attempt in flight: hint %v, error %v; want no hint", out.SendHint, err)
	}
}

// A start that comes after CannotInitiate and after the request that
// followed it is accepted as well: that request took the place of the one
// the application said it could not answer, and admits one attempt. Between
// the hint and that request the Link sends nothing.
func TestLinkStartAfterCannotInitiateAndTheNextRequestIsAccepted(t *testing.T) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()

	now := linkExampleStart
	out, err := alice.link.Tick(now)
	if err != nil || !out.NeedHandshake {
		t.Fatalf("the first Tick: NeedHandshake %v, error %v", out.NeedHandshake, err)
	}
	if out, err = alice.link.CannotInitiate(now); err != nil || !out.SendHint {
		t.Fatalf("CannotInitiate: hint %v, error %v; want the hint", out.SendHint, err)
	}
	for asked := false; !asked; {
		wake := alice.link.Wake()
		if !wake.After(now) || wake.Sub(linkExampleStart) > time.Minute {
			t.Fatalf("after CannotInitiate the Link is next due %v after its start; want the next request within the minute", wake.Sub(linkExampleStart))
		}
		now = wake
		if out, err = alice.link.Tick(now); err != nil {
			t.Fatal(err)
		}
		if out.SendHint || len(out.Send) != 0 || len(out.SendHandshake) != 0 {
			t.Fatalf("between the hint and the next request the Link sends: hint %v, %d frames, %d handshakes", out.SendHint, len(out.Send), len(out.SendHandshake))
		}
		asked = out.NeedHandshake
	}
	alice.initiate(now)
	if !alice.link.Status().Attempt || len(bob.handshakes) != 1 {
		t.Fatalf("a start after CannotInitiate and the request that followed was refused: attempt %v, %d handshakes sent", alice.link.Status().Attempt, len(bob.handshakes))
	}
}
