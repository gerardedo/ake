// SPDX-License-Identifier: Apache-2.0

package record

import (
	"strings"
	"testing"
	"time"
)

// SPEC.md section 13, "State", has a Link keep when a hint or a record
// refused as too far ahead was last let bring a request forward and, apart
// from that, when one was last let do so beside a channel. A hint at a Link
// that holds no channel brings its request forward and sets only the
// first; one at a Link that has sought beside its channel for eight rekey
// timeouts sets both, and the second is the one the seek that a failed
// probe begins waits on (rule 13).
func TestLinkKeepsWhenARequestWasLastBroughtForwardAndWhenOneWasBesideAChannel(t *testing.T) {
	const said = "when it began to seek, when a hint or a record refused as too far ahead was last let bring a request forward, and when one was last let do so beside a channel (rule 13)"
	if !strings.Contains(specLinkSection(t), said) {
		t.Fatalf("SPEC.md section 13 does not say: %s", said)
	}
	times := func(l *Link) (forward, beside time.Time) {
		withLock(l, func() { forward, beside = l.broughtForward, l.besideForward })
		return forward, beside
	}

	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	l, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	if out, err := l.Tick(linkStart); err != nil || !out.NeedHandshake {
		t.Fatalf("the first Tick asked for a handshake: %v, %v", out.NeedHandshake, err)
	}
	if _, err := l.CannotInitiate(linkStart); err != nil {
		t.Fatal(err)
	}
	hinted := linkStart.Add(linkResend)
	if _, err := l.ReceiveHint(hinted); err != nil {
		t.Fatal(err)
	}
	if forward, beside := times(l); !forward.Equal(hinted) || !beside.IsZero() {
		t.Fatalf("a hint at a Link with no channel: brought forward at %v and beside a channel at %v; want the first at the hint, %v, and no second", forward, beside, hinted)
	}

	n := newLinkSim(t)
	n.strict = true
	n.start()
	n.settleWithin("first channel", linkTimeout)
	a := n.a
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := n.probes(a)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run((linkBackoffCap + 1) * linkTimeout)
	if s := a.l.Status(); !s.Up || !s.Seeking {
		t.Fatalf("after a failed probe and a cut of eight rekey timeouts: %s; want up and seeking beside the channel", statusString(s))
	}
	before, _ := times(a.l)
	hinted = n.now
	n.hint(a)
	if forward, beside := times(a.l); !forward.Equal(hinted) || !beside.Equal(hinted) || forward.Equal(before) {
		t.Fatalf("a hint beside a channel sought beside for %v: brought forward at %v, before at %v, and beside a channel at %v; want both at the hint, %v", hinted.Sub(a.seekAt), forward, before, beside, hinted)
	}
}
