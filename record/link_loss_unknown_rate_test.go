// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math"
	"math/rand/v2"
	"strconv"
	"testing"
	"time"
)

// lossUnknownFigures is what one run of a Link pair whose record path loses
// one frame in five measures of LinkLossUnknown, and what record/doc.go
// states of it: the loss, the events raised, counting both ends, and the
// rekeys the run completed. TestLinkLossUnknownRunRaisesWhatTheDocumentationStates
// holds the run to them.
var lossUnknownFigures = struct {
	lossOneIn, raised, rekeys int
}{5, 50, lossUnknownRekeys}

// lossUnknownRekeys is the number of rekeys the run starts.
const lossUnknownRekeys = 300

// One run of a Link pair over a record path that loses one frame in five,
// drawn from a fixed seed, with a record sealed every second each way and a
// rekey every two rekey timeouts, raises LinkLossUnknown at either end for
// some of its rekeys: the record that states a count is sent again only
// until its sender sees that the peer has followed, which any record of the
// new epoch shows. The run completes every rekey it starts, on the channel
// it began with, and its counts are the ones record/doc.go states.
func TestLinkLossUnknownRunRaisesWhatTheDocumentationStates(t *testing.T) {
	n := upLinkSim(t)
	initiator := n.a
	if !initiator.l.Status().Initiator {
		initiator = n.b
	}
	tag := initiator.l.Status().Tag
	rng := rand.New(rand.NewPCG(5, 0x6c6f7373))
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.kind == pathRecord && rng.IntN(lossUnknownFigures.lossOneIn) == 0, 0
	}
	traffic := func(d time.Duration) {
		t.Helper()
		for range d / linkResend {
			for _, e := range []*simEnd{n.a, n.b} {
				frame, err := e.l.Seal([]byte("record"))
				if err != nil {
					t.Fatalf("%s seals: %v", e.name, err)
				}
				n.send(e, pathRecord, frame)
			}
			n.run(linkResend)
		}
	}
	for range lossUnknownRekeys {
		traffic(2 * linkTimeout)
		if err := n.rekey(); err != nil {
			t.Fatal(err)
		}
	}
	traffic(2 * linkTimeout)
	n.fate = nil
	n.run(2 * linkTimeout)

	for _, e := range []*simEnd{n.a, n.b} {
		if e.count(LinkDown)+e.count(LinkReplaced)+e.count(LinkRekeyAborted) != 0 || e.l.Status().Tag != tag {
			t.Fatalf("%s: the run left its channel or withdrew a rekey: events down %d, replaced %d, aborted %d", e.name, e.count(LinkDown), e.count(LinkReplaced), e.count(LinkRekeyAborted))
		}
	}
	raised := n.a.count(LinkLossUnknown) + n.b.count(LinkLossUnknown)
	rekeys := initiator.count(LinkRekeyCompleted)
	t.Logf("one record-path frame in %d lost: LinkLossUnknown raised %d times in %d rekeys, counting both ends; %d at the initiator, %d at the responder",
		lossUnknownFigures.lossOneIn, raised, rekeys, initiator.count(LinkLossUnknown), initiator.peer.count(LinkLossUnknown))
	if rekeys != lossUnknownRekeys {
		t.Errorf("%d rekeys completed of the %d started", rekeys, lossUnknownRekeys)
	}
	if raised != lossUnknownFigures.raised || rekeys != lossUnknownFigures.rekeys {
		t.Errorf("the run raised LinkLossUnknown %d times in %d rekeys, and record/doc.go states %d in %d", raised, rekeys, lossUnknownFigures.raised, lossUnknownFigures.rekeys)
	}
}

// numberInWords writes a number below forty as the documents write it in
// words.
func numberInWords(t *testing.T, n int) string {
	t.Helper()
	ones := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
		"eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"}
	tens := []string{"twenty", "thirty"}
	switch {
	case n < 0 || n >= 40:
		t.Fatalf("no word for %d", n)
	case n >= 20 && n%10 == 0:
		return tens[n/10-2]
	case n >= 20:
		return tens[n/10-2] + "-" + ones[n%10]
	}
	return ones[n]
}

// lossUnknownRow is the sentence of record/doc.go that states the run of
// TestLinkLossUnknownRunRaisesWhatTheDocumentationStates, read against its
// figures: the loss, the events, the rekeys, and the rate at each end in
// rekeys per event, rounded.
func lossUnknownRow(t *testing.T) statedNumber {
	f := lossUnknownFigures
	if f.raised == 0 {
		t.Fatal("the run that lossUnknownFigures states raised no event")
	}
	each := int(math.Round(float64(2*f.rekeys) / float64(f.raised)))
	return statedNumber{
		`one run in which one record-path frame in ([a-z]+) was lost raised it (\d+) times in (\d+) rekeys, counting both ends, which is about one rekey in ([a-z]+) at each end`,
		[]string{numberInWords(t, f.lossOneIn), decimal(f.raised), decimal(f.rekeys), numberInWords(t, each)},
	}
}

// attemptShareInWords is the time from one request to the next, in rekey
// timeouts, of an endpoint whose request step stands at its ceiling and
// whose every attempt runs to its deadline, in words: the attempt, and the
// mean of the delays drawn from one to one and a half times the ceiling.
func attemptShareInWords(t *testing.T) string {
	return numberInWords(t, 1+linkBackoffCap*5/4)
}

// stoppedDirectionStall measures, in rekey timeouts rounded to the half,
// how long after the first record it refuses as too far ahead an end whose
// peer's direction stopped on a gap reports the stall, at the Tick that
// begins its seek and asks for the handshake that replaces the channel: a
// rekey timeout of such records, then the probe they start, which cannot be
// answered across the stopped direction.
func stoppedDirectionStall(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	for range DefaultReplayWindow + 6 {
		if _, err := n.a.l.Seal([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	frame, err := n.a.l.Seal([]byte("past the gap"))
	if err != nil {
		t.Fatal(err)
	}
	refused := n.now
	n.send(n.a, pathRecord, frame)
	n.run(0)
	if !errors.Is(lastDropped(n.b), ErrTooFarAhead) {
		t.Fatalf("the record past the gap: %v", lastDropped(n.b))
	}
	for n.b.count(LinkStalled) == 0 {
		if n.now.Sub(refused) > 4*linkTimeout {
			t.Fatalf("no stall reported %v after the first record refused as too far ahead", n.now.Sub(refused))
		}
		n.run(linkResend / 10)
	}
	halves := math.Round(2 * float64(n.now.Sub(refused)) / float64(linkTimeout))
	return strconv.FormatFloat(halves/2, 'f', -1, 64)
}
