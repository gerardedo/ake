// SPDX-License-Identifier: Apache-2.0

package record

import (
	"strings"
	"testing"
	"time"
)

// correctedPair runs a pair whose options differ, bob's being the wrong
// ones, until alice has just been refused, and then restarts bob with the
// options alice has. hinted has bob unable to start a handshake from the
// beginning, so that its hints reach alice while the options differ, and
// the pair is then run until the refusal that follows a request a hint
// brought forward: alice's allowance for such a request is used at that
// moment. canStart says whether the corrected bob can start a handshake,
// and lost whether every hint is lost from the restart on. It returns the
// simulation and the time from the restart until the pair has settled on a
// channel.
func correctedPair(t *testing.T, stream string, hinted, canStart, lost bool) (*linkSim, time.Duration) {
	t.Helper()
	n := newLinkSim(t)
	n.stream = stream
	n.b.options = func(o LinkOptions) LinkOptions {
		o.Driver.AAD = []byte("other")
		return o
	}
	n.b.canInitiate = !hinted
	n.start()
	n.run(20 * time.Minute)

	// The moment just after a refusal of alice's attempt: of any attempt,
	// or of the one that answered a request a hint brought forward.
	forward := func() time.Time {
		n.a.l.mu.Lock()
		defer n.a.l.mu.Unlock()
		return n.a.l.broughtForward
	}
	pending := func() bool {
		n.a.l.mu.Lock()
		defer n.a.l.mu.Unlock()
		return n.a.l.attempt != nil
	}
	started, brought := n.a.handshakes, forward()
	for limit := n.now.Add(2 * time.Hour); ; {
		if !n.now.Before(limit) {
			t.Fatalf("no refusal of the kind the test waits for within two hours; %s", n.describe())
		}
		n.run(100 * time.Millisecond)
		if n.a.handshakes == started || pending() {
			continue
		}
		if !hinted || n.now.Sub(forward()) < linkResend && !forward().Equal(brought) {
			break
		}
		started, brought = n.a.handshakes, forward()
	}
	if n.a.count(LinkUp)+n.b.count(LinkUp) != 0 {
		t.Fatal("a pair whose options differ settled on a channel")
	}

	n.b.options = nil
	n.b.canInitiate = canStart
	if lost {
		n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind == pathHint, 0 }
	}
	restart := n.now
	n.boot(n.b)
	for limit := restart.Add(2 * linkBackoffCap * linkTimeout); !n.settled(); {
		if !n.now.Before(limit) {
			t.Fatalf("the corrected pair has no channel %v after the restart; %s", n.now.Sub(restart), n.describe())
		}
		n.run(100 * time.Millisecond)
	}
	n.exchange("after the correction")
	return n, n.now.Sub(restart)
}

// redeployedPair settles a pair, restarts bob with options that differ from
// alice's for the given time, and then restarts it with alice's options and
// unable to start a handshake, as where alice's prekeys ran out meanwhile.
// alice keeps the channel it had with bob's first process throughout, and
// seeks beside it from when a probe that one of bob's refused handshakes
// started has failed. lost says whether every hint is lost from the
// correction on. It returns the time from the correction until the pair
// has settled on a channel.
func redeployedPair(t *testing.T, stream string, mismatch time.Duration, lost bool) time.Duration {
	t.Helper()
	n := newLinkSim(t)
	n.stream = stream
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	n.b.options = func(o LinkOptions) LinkOptions {
		o.Driver.AAD = []byte("other")
		return o
	}
	n.boot(n.b)
	n.run(mismatch)
	s := n.a.l.Status()
	if !s.Up || !s.Seeking || n.a.count(LinkOptionsMismatch) == 0 {
		t.Fatalf("after %v of options that differ alice is %s with %d mismatches; want it up and seeking beside the channel to bob's first process", mismatch, statusString(s), n.a.count(LinkOptionsMismatch))
	}
	if age := n.now.Sub(n.a.seekAt); mismatch < linkBackoffCap*linkTimeout && age >= linkBackoffCap*linkTimeout {
		t.Fatalf("after a mismatch of %v alice has sought beside its channel for %v", mismatch, age)
	}
	n.b.options = nil
	n.b.canInitiate = false
	if lost {
		n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind == pathHint, 0 }
	}
	correction := n.now
	n.boot(n.b)
	for limit := correction.Add(3 * linkBackoffCap * linkTimeout); !n.settled(); {
		if !n.now.Before(limit) {
			t.Fatalf("the corrected pair has no channel %v after the correction; %s", n.now.Sub(correction), n.describe())
		}
		n.run(100 * time.Millisecond)
	}
	n.exchange("after the correction")
	return n.now.Sub(correction)
}

// One end is redeployed with options that differ from its peer's, which
// still holds the channel it had with the end's earlier process, and is
// then corrected while it cannot start a handshake, so that it can only
// hint. The peer has sought beside that channel since the probe that a
// refused handshake started failed. Where the mismatch lasted longer than
// eight rekey timeouts beyond that, the first hint brings the peer's
// request forward and the pair has a channel within a resend interval of
// the correction. Where the hints are lost, or the mismatch was too short
// for the peer's seek to be eight rekey timeouts old when they arrive, the
// pair waits longer than that.
func TestRedeployedMismatchCorrectedWithAHintSettlesAtOnceBesideAStaleChannel(t *testing.T) {
	for _, stream := range figureStreams() {
		for _, c := range []struct {
			name     string
			mismatch time.Duration
			lost     bool
			atOnce   bool
		}{
			{"a mismatch of twenty minutes, hints arrive", 20 * time.Minute, false, true},
			{"a mismatch of twenty minutes, hints lost", 20 * time.Minute, true, false},
			{"a mismatch of two rekey timeouts, hints arrive", 2 * linkTimeout, false, false},
		} {
			took := redeployedPair(t, stream, c.mismatch, c.lost)
			t.Logf("jitter %q, %s: a channel %v after the correction", stream, c.name, took)
			if took <= linkResend != c.atOnce {
				t.Errorf("jitter %q, %s: the pair had a channel %v after the correction; within %v is what a hint that brings the request forward gives, and is right here: %v", stream, c.name, took, linkResend, c.atOnce)
			}
		}
	}
}

// What the documents say a correction of mismatched options costs. The
// endpoint that was wrong restarts with the corrected options. Where it can
// start a handshake, or cannot and its hint arrives while its peer's
// allowance for a request brought forward is whole, the pair has a channel
// within a resend interval. Where it cannot start one and its hints are
// lost, or the allowance is used, the peer asks only at its next request:
// no earlier than eight rekey timeouts after its last refusal, less the
// moment the restart took, and no later than twelve.
func TestCorrectedMismatchSettlesAtOnceOrAtTheNextRequest(t *testing.T) {
	for document, stated := range map[string][]string{
		"doc.go": {
			"The correction takes effect when the endpoint that was wrong restarts with the corrected options.",
			"if its application can start a handshake the pair has a channel as soon as that one is answered",
			"the peer has let no hint and no record bring a request forward in the last eight rekey timeouts and, if the peer still holds the channel it had with the endpoint's earlier process, has been seeking beside that channel for eight rekey timeouts",
			"Where the hints are lost, or arrive with that allowance used or that seek younger, the peer asks only at its next request, which can be up to twelve rekey timeouts after the refusal",
		},
		"link.go": {
			"if it still holds the channel it had with the peer's earlier process, has been seeking beside that channel for eight rekey timeouts",
			"Where the peer cannot start a handshake and every hint is lost, or arrives with that allowance used or that seek younger, this Link asks only at its next request, up to twelve rekey timeouts after the refusal",
		},
		"../SPEC.md": {
			"which a peer that has restarted ends with its hint where the hint arrives and the allowance below is whole",
			"where the other still holds the channel it had with the endpoint's earlier process, while the seek beside that channel has lasted `8 T`",
			"Where every hint is lost, or arrives with the allowance used or that seek younger, the other endpoint asks only at its next request, which rule 6 put as far as `12 T` after the last refusal",
		},
	} {
		text := foldDocument(t, document)
		for _, words := range stated {
			if !strings.Contains(text, words) {
				t.Errorf("%s does not say: %s", document, words)
			}
		}
	}

	ceiling := linkBackoffCap * linkTimeout
	// The restart comes within two resend intervals of the refusal: the
	// refusal crosses, and the simulation looks every tenth of a second.
	const slack = 2 * linkResend
	for _, stream := range figureStreams() {
		for _, c := range []struct {
			name                   string
			hinted, canStart, lost bool
			atOnce                 bool
		}{
			{"the corrected endpoint starts a handshake", false, true, false, true},
			{"it cannot, and its hint arrives with the allowance whole", false, false, false, true},
			{"it cannot, and its hints are lost", false, false, true, false},
			{"it cannot, and its hint arrives with the allowance used", true, false, false, false},
		} {
			_, took := correctedPair(t, stream, c.hinted, c.canStart, c.lost)
			t.Logf("jitter %q, %s: a channel %v after the restart", stream, c.name, took)
			switch {
			case c.atOnce && took > linkResend:
				t.Errorf("jitter %q, %s: the pair had a channel %v after the restart, want within %v", stream, c.name, took, linkResend)
			case !c.atOnce && (took < ceiling-slack || took > ceiling*3/2):
				t.Errorf("jitter %q, %s: the pair had a channel %v after the restart, want %v to %v, at the request that follows the refusal", stream, c.name, took, ceiling-slack, ceiling*3/2)
			}
		}
	}
}
