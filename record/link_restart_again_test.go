// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// restartedAgain settles a pair and restarts bob unable to start a
// handshake, so that its hint has alice probe the channel she still holds
// and her handshake gives the pair a channel. corrected has bob run for ten
// minutes with options that differ from alice's before that restart, so
// that alice seeks beside her channel from the failure of a probe that a
// refused handshake started, and the hint of bob's corrected process brings
// her request forward beside it. again after that restart bob restarts
// once more, still unable to start. It returns how long the pair took to
// have a channel after each of the two restarts.
func restartedAgain(t *testing.T, corrected bool, again time.Duration) (first, second time.Duration) {
	t.Helper()
	n := newLinkSim(t)
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	if corrected {
		n.b.options = func(o LinkOptions) LinkOptions {
			o.Driver.AAD = []byte("other")
			return o
		}
		n.boot(n.b)
		n.run(10 * time.Minute)
		if s := n.a.l.Status(); !s.Up || !s.Seeking {
			t.Fatalf("after ten minutes of options that differ alice is %s; want her up and seeking beside the channel to bob's first process", statusString(s))
		}
		n.b.options = nil
	}
	n.b.canInitiate = false
	restart := func(what string) time.Duration {
		t.Helper()
		start, hints := n.now, n.b.hints
		n.boot(n.b)
		if n.b.hints != hints+1 {
			t.Fatalf("%s: bob sent %d hints as it started; want its one hint at once", what, n.b.hints-hints)
		}
		for limit := start.Add(30 * time.Minute); !n.settled(); n.run(100 * time.Millisecond) {
			if !n.now.Before(limit) {
				t.Fatalf("%s: no channel %v after the restart; %s", what, n.now.Sub(start), n.describe())
			}
		}
		n.exchange(what)
		return n.now.Sub(start)
	}
	first = restart("after the restart")
	if first >= again {
		t.Fatalf("the pair had its channel %v after the restart, and bob restarts again %v after it", first, again)
	}
	n.run(again - first)
	second = restart("after the second restart")
	return first, second
}

// An endpoint that cannot start a handshake restarts, its hint gives the
// pair a channel, and it restarts again, still unable to start, 30
// seconds, 2 minutes, 5 minutes, 3m40s and 3m45s after that hint. Where the
// hint brought the peer's request forward beside the channel the peer still
// held, as after a corrected mismatch, the seek that the peer's next failed
// probe begins makes its first request no earlier than eight rekey timeouts
// after that hint (rule 13 of SPEC.md section 13), and the second restart
// waits for it where that probe fails within those eight rekey timeouts:
// at 3m40s it does, and at 3m45s, seven and a half rekey timeouts, it fails
// at their end and nothing waits. Where the hint did not bring the request
// forward, as after a plain restart, the pair has a channel about half a
// rekey timeout after each restart. The times are those of the package's
// simulation; doc.go states those of the first three second restarts.
func TestRestartAgainSoonAfterAHintThatBroughtTheRequestForwardWaits(t *testing.T) {
	if linkResend != time.Second || linkTimeout != 30*time.Second {
		t.Fatalf("the simulation runs with %v and %v, which are not the options doc.go names", linkResend, linkTimeout)
	}
	agains := []time.Duration{30 * time.Second, 2 * time.Minute, 5 * time.Minute, 3*time.Minute + 40*time.Second, 3*time.Minute + 45*time.Second}
	const stated = 3
	var afterCorrection, plain []string
	for _, corrected := range []bool{true, false} {
		for i, again := range agains {
			first, second := restartedAgain(t, corrected, again)
			t.Logf("corrected mismatch %v: a channel %v after the restart, and %v after a second restart %v after the first", corrected, first, second, again)
			// The peer's probe fails half a rekey timeout after the new
			// hint, and the seek it begins asks at once, or, after a
			// corrected mismatch, no earlier than eight rekey timeouts after
			// the earlier hint: the pair has its channel within a resend
			// interval of the later of the two.
			wait := max(linkBackoffCap*linkTimeout-again, linkTimeout/2)
			if !corrected {
				wait = linkTimeout / 2
			}
			if second < wait || second > wait+linkResend {
				t.Errorf("corrected mismatch %v, a second restart %v after the first: a channel %v after it; want %v to %v", corrected, again, second, wait, wait+linkResend)
			}
			if corrected {
				// The corrected restart's hint brought the request forward.
				if first > linkResend {
					t.Errorf("the restart after a corrected mismatch had a channel %v after it; want within %v", first, linkResend)
				}
				if i < stated {
					afterCorrection = append(afterCorrection, second.String())
				}
				continue
			}
			if first != second {
				t.Errorf("a plain restart had a channel %v after it, and a second restart %v later had one %v after it; want the same", first, again, second)
			}
			if len(plain) == 0 {
				plain = append(plain, first.String())
			}
		}
	}
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`In the package's simulation, with a RekeyTimeout of 30 seconds, an endpoint that still could not start and restarted again 30 seconds, 2 minutes and 5 minutes after the hint that had given the pair its channel after a corrected mismatch had a channel again (\S+), (\S+) and (\S+) after that restart;`, afterCorrection},
		{`after a plain restart the pair had a channel (\S+) after it, and (\S+) after each of those second restarts\.`, append(plain, plain...)},
		{`meets that wait where that hint brought the request of a seeking peer forward beside the channel the peer still held, as the hint that follows a corrected mismatch does \("What to watch"\)\. After a plain restart the peer does not seek when the hint arrives: the hint has it probe, and nothing waits\.`, nil},
		{`waits longer where the peer's probe fails within eight rekey timeouts of that earlier hint: the probe fails about half a RekeyTimeout after the new hint, as after any hint, and the peer's first request then waits until eight rekey timeouts after the earlier hint \(Link\.Probe\), as "An application that cannot start at once" measures\. A second restart seven and a half rekey timeouts or more after the earlier hint meets no such wait\.`, nil},
	})
}
