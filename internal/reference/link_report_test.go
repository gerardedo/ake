// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// A Tick that closes its Link because the request numbers are used up
// returns ErrExhausted with the events and the loss count no output had
// given out yet. The end reports them in that Advance, replaces the closed
// Link with a new one, and the pair settles again. A Link gets to
// ErrExhausted only after 2^64-1 requests, so the test has the first end's
// first Tick return what it returns then.
func TestLinkPairReplacesALinkWhoseTickIsExhausted(t *testing.T) {
	pair := newWakePair(t, false)
	exhausted := pair.first.link
	last := record.LinkOutput{Events: []record.LinkEvent{record.LinkRekeyAborted, record.LinkDown}, Lost: 7}
	tick := linkTick
	t.Cleanup(func() { linkTick = tick })
	linkTick = func(link *record.Link, now time.Time) (record.LinkOutput, error) {
		if link == exhausted {
			return last, record.ErrExhausted
		}
		return tick(link, now)
	}

	report := pair.Advance(time.Second)
	if !slices.Equal(report.Events[0], last.Events) || report.Lost[0] != last.Lost {
		t.Fatalf("the Advance of the exhausted Tick reports events %v and a loss count of %d, want %v and %d",
			report.Events[0], report.Lost[0], last.Events, last.Lost)
	}
	if pair.first.link == exhausted {
		t.Fatal("the end kept the Link whose Tick returned ErrExhausted")
	}
	for step := 0; !pair.Settled(); step++ {
		if step == 20 {
			t.Fatal("the pair did not settle over the replacement Link")
		}
		pair.Advance(time.Second)
	}
}

// What StartRekey's output reports between two Advances, the loss count
// and the events among it, is in the report of the next Advance: a Link
// gives each of them in exactly one output, and that output was
// StartRekey's.
func TestLinkPairReportsWhatStartRekeyReported(t *testing.T) {
	pair := newWakePair(t, true)
	start := linkStartRekey
	t.Cleanup(func() { linkStartRekey = start })
	linkStartRekey = func(link *record.Link, now time.Time, session *ake.Session, tag record.ChannelTag, handshake []byte) (record.LinkOutput, error) {
		out, err := start(link, now, session, tag, handshake)
		if err == nil {
			out.Lost += 5
			out.Events = append(out.Events, record.LinkLossUnknown)
		}
		return out, err
	}
	first, _ := pair.Status()
	initiator := 1
	if first.Initiator {
		initiator = 0
	}
	if err := pair.StartRekey(); err != nil {
		t.Fatal(err)
	}
	report := pair.Advance(time.Second)
	if report.Lost[initiator] < 5 || !slices.Contains(report.Events[initiator], record.LinkLossUnknown) {
		t.Fatalf("the Advance after StartRekey reports a loss count of %d and events %v at the initiator, want at least 5 and %v",
			report.Lost[initiator], report.Events[initiator], record.LinkLossUnknown)
	}
}

// What an Advance reports belongs to its caller. An end keeps none of it
// for the next Advance, so plaintext the application was handed does not
// stay with the pair, across a Restart included, and a later Advance does
// not change an earlier report.
func TestLinkPairKeepsNoReportBetweenAdvances(t *testing.T) {
	pair := newWakePair(t, true)
	if err := pair.Send(true, []byte("first message")); err != nil {
		t.Fatal(err)
	}
	report := pair.Advance(time.Second)
	if len(report.Delivered[1]) != 1 || string(report.Delivered[1][0]) != "first message" {
		t.Fatalf("second end received %q, want the first message", report.Delivered[1])
	}
	for i, e := range []*linkEnd{pair.first, pair.second} {
		if len(e.delivered) != 0 || len(e.events) != 0 {
			t.Fatalf("end %d keeps %d plaintexts and %d events after the Advance that reported them", i, len(e.delivered), len(e.events))
		}
	}
	if err := pair.Send(true, []byte("second message")); err != nil {
		t.Fatal(err)
	}
	later := pair.Advance(time.Second)
	if len(later.Delivered[1]) != 1 || string(later.Delivered[1][0]) != "second message" {
		t.Fatalf("second end received %q, want the second message", later.Delivered[1])
	}
	if string(report.Delivered[1][0]) != "first message" {
		t.Fatalf("a later Advance changed an earlier report to %q", report.Delivered[1][0])
	}
	if err := pair.Restart(false); err != nil {
		t.Fatal(err)
	}
	if len(pair.second.delivered) != 0 || len(pair.second.events) != 0 {
		t.Fatal("the restarted end keeps what it had received")
	}
}
