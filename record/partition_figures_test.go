// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// The figures of the partition schedules that SPEC.md section 13, "Limits",
// and the package documentation state, with a resend interval of one second
// and a rekey timeout of thirty. The tests of link_partition_test.go hold the
// schedules to them, and the tests of the documents (doc_numbers_test.go)
// hold the documents to them, so each is written once, here.

// partitionPathDelay is the delay of the path each way in the partition
// schedules, and partitionJitter the most that a schedule which delays the
// frames sent after the path came back adds to it: such a path delays each
// of them by 50 to 250 milliseconds.
const (
	partitionPathDelay = 50 * time.Millisecond
	partitionJitter    = 200 * time.Millisecond
)

// partitionFigures are the times of the partition schedules of the default
// jitter stream until records flow both ways again after the path is back,
// in whole seconds: the schedules run in steps of a quarter of a second,
// and the documents leave out the part of a second that adds. never is that
// of a pair whose applications never probe, after each of partitionCuts and
// after a cut of an hour whose handshake path comes back late. within bounds
// that of a pair of which one application probes or both do, after each of
// partitionCuts and on every one of the holdingStreamCount jitter streams,
// in seconds begun, except where only one probes and the cut stopped only
// what it sent: that pair takes never. lateProbing is that of a pair whose
// applications both probe after the late cut, and lateAnswered that of one
// on whose jitter stream a request falls after the handshake path is back.
// lateAnsweredBoth and lateAnsweredOne are the numbers of
// holdingStreamCount jitter streams on which that happens, for a cut of
// both directions and for a cut of one. Where only one application probes
// after the late cut, a pair takes never or lateAnswered after a cut of
// both directions, lateAnswered on lateAloneBoth of the streams whichever
// application probes; never on every stream after a cut of only what the
// probing application sends; and lateProbing or lateAnswered after a cut of
// only what the other one sends, lateAnswered on lateAloneOther streams.
var partitionFigures = struct {
	never, within, lateProbing, lateAnswered time.Duration
	lateAnsweredBoth, lateAnsweredOne        int
	lateAloneBoth, lateAloneOther            int
}{
	never:            46 * time.Second,
	within:           3 * time.Second,
	lateProbing:      4*time.Minute + time.Second,
	lateAnswered:     36 * time.Second,
	lateAnsweredBoth: 4,
	lateAnsweredOne:  2,
	lateAloneBoth:    2,
	lateAloneOther:   2,
}

// holdingStreamCountInWords returns holdingStreamCount as the documents
// write it.
func holdingStreamCountInWords(t *testing.T) string {
	t.Helper()
	if holdingStreamCount != 16 {
		t.Fatalf("the documents count sixteen jitter streams, and the tests run %d", holdingStreamCount)
	}
	return "sixteen"
}

// holdingFigures are the figures of an application that holds on a stall:
// the least and the most over holdingStreamCount jitter streams.
var holdingFigures = struct {
	// Of sixty cuts of ten to seventy-six minutes: those at whose end an
	// attempt was in flight, those of them after which the channel was
	// kept, those in which an attempt started before the probes passed, and
	// the longest that records took to flow both ways again, in seconds
	// begun, where neither happened and with an attempt in flight.
	sixtyInFlight, sixtyKeptInFlight, sixtyStarted holdingRange
	sixtySlowest, sixtySlowestInFlight             holdingRange
	// Of the same cuts: those after which the frame sent again every second
	// kept the channel with no attempt in flight at the end and none
	// started before the probes passed, and those of them after which the
	// frame sent only in the first second of the hold kept it.
	sixtyAgainKept, sixtyOnceKept holdingRange
	// Of the same cuts on a path that, once it is back, loses one frame in
	// ten and delays the others by 50 to 250 milliseconds: those with no
	// attempt in flight at the end and none started before the probes
	// passed in which a probe failed after the path came back, and those of
	// them after which the channel was kept and after which it was
	// replaced; and, over the streams on which there were any, the longest
	// that records took to flow both ways again after one of them, in
	// seconds begun.
	lossyStalled, lossyKept, lossyReplaced holdingRange
	lossyStalledSlowest                    holdingRange
	// Of the cuts from twenty seconds to ten minutes in steps of 23
	// seconds: those shorter than four minutes and those of seven minutes
	// or more, the ones of each in which the channel was kept, and those of
	// all the cuts in which an attempt started before the probes passed,
	// with none in flight when the path came back.
	short, long                       int
	shortKept, longKept, shortStarted holdingRange
}{
	sixtyInFlight: holdingRange{8, 13}, sixtyKeptInFlight: holdingRange{0, 2}, sixtyStarted: holdingRange{0, 1},
	sixtySlowest: holdingRange{32, 32}, sixtySlowestInFlight: holdingRange{2, 59},
	short: 10, long: 8,
	shortKept: holdingRange{1, 2}, longKept: holdingRange{4, 7}, shortStarted: holdingRange{0, 2},
	sixtyAgainKept: holdingRange{47, 52}, sixtyOnceKept: holdingRange{0, 7},
	lossyStalled: holdingRange{0, 6}, lossyKept: holdingRange{0, 6}, lossyReplaced: holdingRange{0, 2},
	lossyStalledSlowest: holdingRange{24, 207},
}
