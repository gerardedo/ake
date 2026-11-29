// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"
	"testing"
)

// linkFigure is one figure that SPEC.md section 13, "Limits", gives for a
// party on the path: handshakes started by one end in a thousand rekey
// timeouts, or by both ends for the pair. stated is the figure as the
// document writes it, which is what the schedule draws from the jitter
// stream a simulation uses unless it is given another. least and most are
// the range the document gives: the least and the most that the schedule
// draws over linkFigureStreams jitter streams, that one among them. For a
// figure that does not change with the draws both are the figure itself.
// The range is of those streams and no others: more streams can draw a
// figure outside it.
//
// The table below is the one place in the tests where these figures are
// written. The tests of the party hold each schedule to its row, over
// linkFigureStreams jitter streams, and the test of the document holds
// section 13 to the same rows, so a figure edited in the document, or a
// rule changed so that a schedule draws another, fails one of the two. A
// run over all the streams holds both ends of every range as well
// (figureRanges): a range stated wider than what the streams drew fails
// like one stated narrower.
type linkFigure struct {
	stated, least, most int
}

// exactly is a figure that every jitter stream draws alike.
func exactly(n int) linkFigure { return linkFigure{n, n, n} }

// about is a figure that changes with the delays drawn.
func about(stated, least, most int) linkFigure { return linkFigure{stated, least, most} }

// linkFigureSpan is the time the figures are counted over, and
// linkFigureStreams the number of jitter streams each is held over.
const (
	linkFigureSpan    = 1000 * linkTimeout
	linkFigureStreams = 10
)

var linkFigures = struct {
	// Every confirmation failing; and every other handshake lost as well,
	// which is the most the request step and the confirmation step admit
	// together; and that under hints timed to move a request.
	confirmations, ladder, ladderHinted linkFigure
	// Every probe failing, which is what the probe step admits; every
	// other handshake lost as well; and that under records far ahead timed
	// to move a request, and under hints beside the channel timed alike.
	probes, probesLost, probesAhead, probesBeside linkFigure
	// Every handshake lost, and that under timed hints.
	lost, lostHinted linkFigure
	// A peer that refuses for its options, and that under timed hints.
	refused, refusedHinted linkFigure
	// Confirmations and probes failing under a hint every resend interval,
	// with every handshake arriving.
	hintedEveryInterval linkFigure
	// Confirmations and probes failing under timed hints, at one end: the
	// most any schedule draws from one end. And the same party at both
	// ends: the pair, and each of its ends in the run the document states.
	worst, pair         linkFigure
	pairFirst, pairNext int
}{
	confirmations:       about(131, 129, 133),
	ladder:              about(174, 172, 176),
	ladderHinted:        exactly(254),
	probes:              exactly(160),
	probesLost:          about(182, 176, 182),
	probesAhead:         exactly(227),
	probesBeside:        exactly(215),
	lost:                about(97, 93, 99),
	lostHinted:          exactly(131),
	refused:             about(101, 97, 103),
	refusedHinted:       about(202, 198, 204),
	hintedEveryInterval: about(245, 241, 253),
	worst:               about(385, 384, 385),
	pair:                about(655, 542, 671),
	pairFirst:           329,
	pairNext:            326,
}

// The three sources that "Limits" adds up for one end. The first two are
// figures of the table. The third follows from rule 13: one request
// brought forward in every linkBackoffCap rekey timeouts.
var (
	partyLadder  = linkFigures.ladder.stated
	partyProbes  = linkFigures.probes.stated
	partyForward = int(linkFigureSpan / (linkBackoffCap * linkTimeout))
)

// figureStreams returns the names of the jitter streams a figure is held
// over: the simulation's own, which has no name, and others. A short run
// takes two of them.
func figureStreams() []string {
	count := linkFigureStreams
	if testing.Short() {
		count = 2
	}
	streams := []string{""}
	for k := 1; k < count; k++ {
		streams = append(streams, fmt.Sprintf("stream %d: ", k))
	}
	return streams
}

// holds requires that a schedule drew what its figure says from one jitter
// stream: the stated figure from the simulation's own stream, and a figure
// within the stated range from any other.
func (f linkFigure) holds(t *testing.T, what, stream string, got int) {
	t.Helper()
	if stream == "" && got != f.stated {
		t.Errorf("%s: %d handshakes, and the figure stated for this run is %d", what, got, f.stated)
	}
	if got < f.least || got > f.most {
		t.Errorf("%s, jitter %q: %d handshakes, outside the stated range of %d to %d", what, stream, got, f.least, f.most)
	}
}

// figureRanges keeps, for each schedule a test runs over the jitter streams,
// the least and the most it drew, so that the ends of the stated range can
// be held as well as its inside.
type figureRanges struct {
	order []string
	drawn map[string]*drawnRange
}

// drawnRange is what one schedule drew over the streams it was run with.
type drawnRange struct {
	figure      linkFigure
	least, most int
}

// holds requires what linkFigure.holds does of one stream, and notes what
// the schedule drew from it.
func (r *figureRanges) holds(t *testing.T, f linkFigure, what, stream string, got int) {
	t.Helper()
	f.holds(t, what, stream, got)
	seen, ok := r.drawn[what]
	if !ok {
		if r.drawn == nil {
			r.drawn = map[string]*drawnRange{}
		}
		r.order = append(r.order, what)
		r.drawn[what] = &drawnRange{figure: f, least: got, most: got}
		return
	}
	seen.least, seen.most = min(seen.least, got), max(seen.most, got)
}

// exact requires, of a run over all linkFigureStreams streams, that the
// least and the most each schedule drew are the two ends of its stated
// range: the range says what those streams gave, no less and no more. A
// short run takes two streams and holds each figure within its range only.
func (r *figureRanges) exact(t *testing.T) {
	t.Helper()
	if testing.Short() {
		return
	}
	for _, what := range r.order {
		seen := r.drawn[what]
		t.Logf("%-90s %4d to %4d handshakes over %d jitter streams", what, seen.least, seen.most, linkFigureStreams)
		if seen.least != seen.figure.least || seen.most != seen.figure.most {
			t.Errorf("%s: %d to %d handshakes over %d jitter streams, and the range stated is %d to %d", what, seen.least, seen.most, linkFigureStreams, seen.figure.least, seen.figure.most)
		}
	}
}
