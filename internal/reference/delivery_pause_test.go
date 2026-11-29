// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// deliveryPauseRun is what one schedule of
// TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp measured.
type deliveryPauseRun struct {
	reports  int  // of nothing acknowledged, before that end's own pause
	probes   int  // Probe calls that returned nil at those reports
	queued   int  // frames that had queued up when that end's process resumed
	ticked   bool // the resume called Tick among the queued frames
	resumed  int  // reports of nothing acknowledged from the resume on
	rebuilds int  // Rebuild calls, of both ends
	kept     bool // the channel is the one the pair had before the pauses
	// told: from the resume on, an output of the end that resumed carried
	// LinkStalled or LinkReplaced in its Link's events.
	told bool
}

// resumeDeliveryPause starts end i's process again. With a negative
// tickAfter it is deliveryNet.resume: the application passes everything
// that queued up before any Tick. Otherwise the application reads its queue
// in parts and runs its timers between them: once it has passed tickAfter
// frames of the queue, and before the first of them when tickAfter is zero,
// it calls Tick, and then passes the rest. It returns how many frames of
// the record path had queued up and whether that Tick was called, which it
// is when that many frames had queued up.
func resumeDeliveryPause(n *deliveryNet, i, tickAfter int) (frames int, ticked bool) {
	n.t.Helper()
	if tickAfter < 0 {
		return n.resume(i), false
	}
	e := n.ends[i]
	inbox := e.inbox
	e.paused, e.inbox = false, nil
	tick := func() {
		out, err := e.d.Tick(n.now)
		if err != nil {
			n.t.Fatal(err)
		}
		ticked = true
		n.act(i, out)
	}
	if tickAfter == 0 {
		tick()
	}
	for _, packet := range inbox {
		n.receive(i, packet)
		if packet.kind != linkItemFrame {
			continue
		}
		if frames++; frames == tickAfter {
			tick()
		}
	}
	// The bound on silence that advance checks counts from here.
	e.progressAt = n.now
	return frames, ticked
}

// resumeDeliveryPauseTwice starts end i's process again and has it stop a
// second time in the middle of its queue. The application passes tickAfter
// frames of what queued up and calls Tick, before the first of them when
// tickAfter is zero. Then its process stops for second with the rest of the
// queue unread. When it runs again it calls Tick first, as an application
// does whose timer came due meanwhile, and then passes the rest, with what
// arrived during the second stop. It returns how many frames of the record
// path it passed and whether the first Tick was called.
func resumeDeliveryPauseTwice(n *deliveryNet, i, tickAfter int, second time.Duration) (frames int, ticked bool) {
	n.t.Helper()
	e := n.ends[i]
	inbox := e.inbox
	// The end stays stopped for advance: this function makes its calls.
	e.inbox = nil
	tick := func() {
		out, err := e.d.Tick(n.now)
		if err != nil {
			n.t.Fatal(err)
		}
		n.act(i, out)
	}
	read := 0
	if tickAfter == 0 {
		tick()
		ticked = true
	}
	for !ticked && read < len(inbox) {
		packet := inbox[read]
		read++
		n.receive(i, packet)
		if packet.kind != linkItemFrame {
			continue
		}
		if frames++; frames == tickAfter {
			tick()
			ticked = true
		}
	}
	n.advance(second)
	tick()
	rest := append(inbox[read:len(inbox):len(inbox)], e.inbox...)
	e.paused, e.inbox = false, nil
	for _, packet := range rest {
		if packet.kind == linkItemFrame {
			frames++
		}
		n.receive(i, packet)
	}
	// The bound on silence that advance checks counts from here.
	e.progressAt = n.now
	return frames, ticked
}

// runDeliveryPauses has two applications that test their channel at every
// report of nothing acknowledged, on a path that loses nothing. The second
// end's process stops for peerPause. The first end reports the stall and
// probes; after seconds later its own process stops for own, and resumes
// when the second end is back. What queued up meanwhile it passes to
// Receive, with a Tick where tickAfter puts it (resumeDeliveryPause). With
// a second that is not zero its process stops again for that long after
// that Tick, with the rest of the queue unread (resumeDeliveryPauseTwice).
func runDeliveryPauses(t *testing.T, seed uint64, peerPause, after, own time.Duration, tickAfter int, second time.Duration) deliveryPauseRun {
	t.Helper()
	const step = 100 * time.Millisecond
	n := newDeliveryNet(t, seed, DeliveryOptions{}, deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	n.tests = true
	rate := [2]int{10, 10}
	n.traffic(20*time.Second, rate, nil)
	a, b := n.ends[0], n.ends[1]
	status := a.link.Status()
	if !status.Up || status.Tag != b.link.Status().Tag {
		t.Fatalf("no channel after twenty seconds: %+v and %+v", status, b.link.Status())
	}
	var r deliveryPauseRun
	events := 0
	n.pause(1)
	stopped := n.now
	var reported, paused, resumed time.Time
	for limit := n.now.Add(time.Hour); resumed.IsZero() || n.now.Sub(resumed) < 2*time.Minute; {
		if n.now.After(limit) {
			t.Fatalf("the schedule did not end: first report at %v, own pause at %v", reported, paused)
		}
		n.traffic(step, rate, nil)
		if b.paused && n.now.Sub(stopped) >= peerPause {
			n.resume(1)
		}
		if reported.IsZero() && a.stalls[DeliveryUnacknowledged] > 0 {
			reported = n.now
		}
		switch {
		case reported.IsZero() || !resumed.IsZero():
		case paused.IsZero() && n.now.Sub(reported) >= after:
			n.pause(0)
			paused = n.now
		case a.paused && n.now.Sub(paused) >= own:
			if b.paused {
				t.Fatalf("the first end resumes before its peer: the schedule is not the one meant")
			}
			r.reports, r.probes = a.stalls[DeliveryUnacknowledged], a.probes
			events = len(a.events)
			if second > 0 {
				r.queued, r.ticked = resumeDeliveryPauseTwice(n, 0, tickAfter, second)
			} else {
				r.queued, r.ticked = resumeDeliveryPause(n, 0, tickAfter)
			}
			resumed = n.now
		}
	}
	n.drain(10*time.Minute, "after the pauses")
	r.resumed = a.stalls[DeliveryUnacknowledged] - r.reports
	r.rebuilds = a.rebuilds + b.rebuilds
	r.kept = a.link.Status().Up && a.link.Status().Tag == status.Tag && b.link.Status().Tag == status.Tag
	r.told = slices.Contains(a.events[events:], record.LinkStalled) || slices.Contains(a.events[events:], record.LinkReplaced)
	return r
}

// An application that tests its channel at every report of nothing
// acknowledged, as DeliveryUnacknowledged states the test, calls
// Link.Rebuild on no channel that works. The peer's process stops, this
// end's Delivery reports the stall and the application probes; then this
// end's own process stops too, for longer than StallAfter, and resumes when
// the peer is back, with the peer's acknowledgements queued up. No report
// follows the resume, and Rebuild is not called, in whatever order the
// application passes its queue and runs its timers: the whole queue before
// any Tick; a Tick before the first queued frame; or a Tick after the first
// 1, 2, 3, 5, 10 or 20 frames, as an application does that reads its queue
// in parts and runs its timers between them. Every message is handed over
// once and in order across the pauses, which the schedule checks at each
// one.
//
// Two things give that. A report is made by Tick alone: one made by the
// first queued frame, which a Receive would make before the
// acknowledgements behind that frame are read, meets every condition of the
// application's test. And a Tick that finds the report more than
// ResendInterval overdue, which the resume's Tick does in every schedule,
// makes none and puts it off by sixteen ResendIntervals, within which the
// rest of the queue is read and its acknowledgements end the stall. A Tick
// that made the report there has an application replace a channel that was
// delivering: over these 36 schedules, a Tick before the first frame
// reports in all 36, with the Link probing or seeking, so that the
// test calls no Rebuild; a Tick after the first frame reports in 23 and
// Rebuild is called in each of them, after two frames in 16, after three
// in 11, after five in 7 and after ten in 1.
func TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp(t *testing.T) {
	for _, tickAfter := range []int{-1, 0, 1, 2, 3, 5, 10, 20} {
		order := "the whole queue passed before any Tick"
		if tickAfter >= 0 {
			order = fmt.Sprintf("Tick after %d of the queued frames", tickAfter)
		}
		// The orders share nothing, and run beside one another.
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			runs, ticked, reported, rebuilt, replaced := 0, 0, 0, 0, 0
			for _, peerPause := range []time.Duration{40 * time.Second, 47 * time.Second, 60 * time.Second} {
				for _, after := range []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 14 * time.Second} {
					for _, own := range []time.Duration{31 * time.Second, 45 * time.Second, 2 * time.Minute} {
						// The first report comes StallAfter into the peer's
						// pause. A schedule in which this end would resume
						// before its peer is another case: the stall is not
						// over then.
						if 30*time.Second+after+own < peerPause+time.Second {
							continue
						}
						r := runDeliveryPauses(t, 9500+uint64(runs), peerPause, after, own, tickAfter, 0)
						runs++
						if !r.kept {
							replaced++
						}
						if r.ticked {
							ticked++
						}
						if r.reports == 0 || r.probes == 0 || r.queued == 0 {
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v: %d reports, %d probes started at them, %d frames queued up: want a report with a probe, and frames to pass at the resume",
								peerPause, after, own, r.reports, r.probes, r.queued)
						}
						if tickAfter >= 0 && tickAfter <= r.queued && !r.ticked {
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v: %d frames queued up and no Tick was called among them: the schedule does not try the order it means to",
								peerPause, after, own, r.queued)
						}
						if r.resumed != 0 {
							reported++
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v: %d reports of nothing acknowledged from the resume on, with the peer back and its acknowledgements in the queue (%d frames queued up)",
								peerPause, after, own, r.resumed, r.queued)
						}
						if r.rebuilds != 0 {
							rebuilt++
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v: Rebuild was called %d times, on a channel whose peer was back and acknowledging (%d reports before the pause, %d frames queued up)",
								peerPause, after, own, r.rebuilds, r.reports, r.queued)
						}
					}
				}
			}
			if runs < 30 {
				t.Fatalf("%d schedules ran, want the thirty and more the loops give", runs)
			}
			t.Logf("%d schedules, the Tick called in %d; a report from the resume on in %d, Rebuild called in %d; the pair ended on another channel in %d",
				runs, ticked, reported, rebuilt, replaced)
			if tickAfter < 0 && replaced != deliveryQueueBeforeTickReplaced {
				t.Errorf("with the whole queue passed before Tick the pair ended on another channel in %d of %d schedules, and the documents state %d (deliveryQueueBeforeTickReplaced)",
					replaced, runs, deliveryQueueBeforeTickReplaced)
			}
		})
	}
}

// A process that stops a second time with part of its queue unread is told
// of no stall that the rest of the queue ends. The schedules are those of
// TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp. At its resume
// the application calls Tick before the first queued frame, or after 1, 2,
// 3 or 5 of them; that Tick finds the report overdue and puts it off by
// sixteen ResendIntervals. Then the process stops again, for 20 seconds,
// five times as long. The Tick it calls when it runs again finds the report
// overdue once more, and puts it off once more; the rest of the queue,
// passed after it, has the peer's acknowledgements. No report follows the
// resume and Rebuild is not called, in any of the schedules and orders.
//
// The Link's own timers are not put off by any of this. The same Tick runs
// them, and the Link allows a queue one of its own resend intervals: the
// last order here is a Tick before the first queued frame and the queue 1.1
// seconds later. The Delivery reports nothing and Rebuild is not called,
// and the pair ends on another channel in deliveryTickBeforeQueueReplaced
// of the 36 schedules, where a queue passed before Tick ends on another in
// deliveryQueueBeforeTickReplaced: the Link probed, sought or replaced a
// channel that worked. The application is told by the Link and not by the
// Delivery: in every run that ends on another channel, an output of the
// end that resumed carries LinkStalled or LinkReplaced in its Link's
// events. The rule that a queue is passed before Tick is the Link's (SPEC
// section 13, rule 15), and a Delivery does not lift it.
func TestDeliveryReportsNoStallWhenItsProcessStopsAgainWithItsQueueUnread(t *testing.T) {
	for _, c := range []struct {
		tickAfter int
		second    time.Duration
	}{{0, 20 * time.Second}, {1, 20 * time.Second}, {2, 20 * time.Second}, {3, 20 * time.Second}, {5, 20 * time.Second}, {0, 1100 * time.Millisecond}} {
		tickAfter, second := c.tickAfter, c.second
		t.Run(fmt.Sprintf("Tick after %d of the queued frames, then stopped for %v", tickAfter, second), func(t *testing.T) {
			t.Parallel()
			runs, reported, rebuilt, replaced := 0, 0, 0, 0
			for _, peerPause := range []time.Duration{40 * time.Second, 47 * time.Second, 60 * time.Second} {
				for _, after := range []time.Duration{time.Second, 5 * time.Second, 10 * time.Second, 14 * time.Second} {
					for _, own := range []time.Duration{31 * time.Second, 45 * time.Second, 2 * time.Minute} {
						if 30*time.Second+after+own < peerPause+time.Second {
							continue
						}
						r := runDeliveryPauses(t, 9500+uint64(runs), peerPause, after, own, tickAfter, second)
						runs++
						if !r.kept {
							replaced++
							if !r.told {
								t.Errorf("peer stopped %v, own process stopped %v after the report for %v and again for %v: the pair ended on another channel, and no output of the end that resumed carried LinkStalled or LinkReplaced: the documents state that the Link's events tell the application",
									peerPause, after, own, second)
							}
						}
						if r.reports == 0 || r.probes == 0 || r.queued == 0 || !r.ticked {
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v: %d reports, %d probes started at them, %d frames passed, Tick called among them %v: want a report with a probe, frames to pass and the Tick",
								peerPause, after, own, r.reports, r.probes, r.queued, r.ticked)
						}
						if r.resumed != 0 {
							reported++
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v and again for %v: %d reports of nothing acknowledged from the resume on, with the peer's acknowledgements in the queue",
								peerPause, after, own, second, r.resumed)
						}
						if r.rebuilds != 0 {
							rebuilt++
							t.Errorf("peer stopped %v, own process stopped %v after the report for %v and again for %v: Rebuild was called %d times, on a channel whose peer was back and acknowledging",
								peerPause, after, own, second, r.rebuilds)
						}
					}
				}
			}
			if runs < 30 {
				t.Fatalf("%d schedules ran, want the thirty and more the loops give", runs)
			}
			t.Logf("%d schedules; a report from the resume on in %d, Rebuild called in %d; the pair ended on another channel in %d",
				runs, reported, rebuilt, replaced)
			if tickAfter == 0 && second == 1100*time.Millisecond && replaced != deliveryTickBeforeQueueReplaced {
				t.Errorf("with Tick before the queue and the queue %v later the pair ended on another channel in %d of %d schedules, and the documents state %d (deliveryTickBeforeQueueReplaced)",
					second, replaced, runs, deliveryTickBeforeQueueReplaced)
			}
		})
	}
}

// deliveryQueueBeforeTickReplaced is in how many of the 36 schedules of
// TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp the pair ends on
// another channel than it began on when the application passes its whole
// queue before Tick: its Link had probed at the report before the pause,
// and the probe failed while the process was stopped.
// deliveryTickBeforeQueueReplaced is the same with Tick called before the
// queue and the queue passed 1.1 seconds later, more than the one resend
// interval the Link allows a queue.
const (
	deliveryQueueBeforeTickReplaced = 14
	deliveryTickBeforeQueueReplaced = 35
)

// Receive and Send report no stall that is due. A message waits
// unacknowledged, and the application's process stops until StallAfter has
// passed and half a ResendInterval more: the report is due, and a Tick at
// this moment makes it. The application passes a frame to Receive and a
// message to Send first. Neither output has a stall, the time of the report
// stays where it was, and Wake goes on reporting a time that has passed.
// The Tick after them makes the report.
func TestDeliveryReceiveAndSendLeaveADueReportToTick(t *testing.T) {
	n := newDeliveryNet(t, 9562, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(5*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before the cut")
	a, b := n.ends[0], n.ends[1]
	n.cut[1] = true
	n.offer(0)
	due := a.d.stallAt
	if !due.Equal(n.now.Add(a.d.opts.StallAfter)) {
		t.Fatalf("the report is due %v after the message was passed to Send, want StallAfter, %v", due.Sub(n.now), a.d.opts.StallAfter)
	}
	n.pause(0)
	n.advance(a.d.opts.StallAfter + a.d.opts.ResendInterval/2)
	if len(a.inbox) != 0 {
		t.Fatalf("%d items arrived for the first end, and its peer had nothing to send", len(a.inbox))
	}
	a.paused = false
	still := func(call string, out DeliveryOutput, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		n.act(0, out)
		if out.Stalled != DeliveryNotStalled {
			t.Errorf("%s reported the stall %q with the report due for %v, want none: Tick makes the report", call, out.Stalled, n.now.Sub(due))
		}
		if !a.d.stallAt.Equal(due) {
			t.Errorf("%s moved the time of the report by %v, want it left where it was", call, a.d.stallAt.Sub(due))
		}
		if wake := a.d.Wake(); wake.IsZero() || wake.After(due) {
			t.Errorf("after %s Wake reports %v, want a time no later than the report's, %v", call, wake, due)
		}
	}
	frame, err := b.link.Seal([]byte("not a delivery record"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.d.Receive(n.now, frame)
	still("Receive", out, err)
	message := binary.BigEndian.AppendUint64(nil, a.sent)
	a.sent++
	out, err = a.d.Send(n.now, message)
	still("Send", out, err)
	out, err = a.d.Tick(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.act(0, out)
	if out.Stalled != DeliveryUnacknowledged {
		t.Fatalf("the Tick half a ResendInterval after the report was due reported the stall %q, want %q", out.Stalled, DeliveryUnacknowledged)
	}
	n.cut[1] = false
	n.drain(time.Minute, "after the cut")
}

// Through a cut, Tick makes the report and no other call does. The path
// toward the peer carries nothing, and the first end's process stops with a
// message unacknowledged for twice StallAfter. When it resumes, neither
// Receive nor Send reports, with StallAfter long past: the output of each
// has no stall. The Tick after them finds the report more than
// ResendInterval overdue and makes none either: it puts the report off by
// sixteen ResendIntervals, 4 seconds with the defaults. Nothing is
// acknowledged in that time, and the Tick at its end reports. From there
// the application calls Tick when Wake says so, and its Delivery reports
// nothing acknowledged once every StallAfter.
func TestDeliveryReportsAStallFromTickAlone(t *testing.T) {
	n := newDeliveryNet(t, 9560, DeliveryOptions{}, deliveryEvenPath)
	rate := [2]int{10, 10}
	n.traffic(5*time.Second, rate, nil)
	n.drain(time.Minute, "before the cut")
	a, b := n.ends[0], n.ends[1]
	var reportedAt []time.Time
	n.seen = func(i int, out DeliveryOutput) {
		if i == 0 && out.Stalled != DeliveryNotStalled {
			reportedAt = append(reportedAt, n.now)
		}
	}
	stalled := func(out DeliveryOutput, err error) DeliveryStall {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		n.act(0, out)
		return out.Stalled
	}

	// The first end's process stops with a message unacknowledged, for
	// longer than StallAfter, and its peer's frames queue up.
	n.cut[1] = true
	n.offer(0)
	n.advance(time.Second)
	n.pause(0)
	frame, err := b.link.Seal([]byte("not a delivery record"))
	if err != nil {
		t.Fatal(err)
	}
	n.advance(2 * a.d.opts.StallAfter)
	if wake := a.d.Wake(); wake.IsZero() || wake.After(n.now) {
		t.Fatalf("Wake reports %v at %v with a message unacknowledged for twice StallAfter: want a time that has passed", wake, n.now)
	}
	n.resume(0)
	if a.stalls[DeliveryUnacknowledged] != 0 {
		t.Fatalf("the Delivery made %d reports before its application called Tick", a.stalls[DeliveryUnacknowledged])
	}
	if got := stalled(a.d.Receive(n.now, frame)); got != DeliveryNotStalled {
		t.Errorf("Receive reported the stall %q, want none: Tick makes the report", got)
	}
	message := binary.BigEndian.AppendUint64(nil, a.sent)
	a.sent++
	if got := stalled(a.d.Send(n.now, message)); got != DeliveryNotStalled {
		t.Errorf("Send reported the stall %q, want none: Tick makes the report", got)
	}
	// The report is overdue by StallAfter and more. Tick makes none and
	// puts it off, and the Tick at the end of that time makes it.
	resumed := n.now
	grace := 16 * a.d.opts.ResendInterval
	if got := a.d.stallGrace(); got != grace || grace != 4*time.Second {
		t.Fatalf("an overdue report is put off by %v, want sixteen ResendIntervals, %v, which is 4 s with the defaults", got, grace)
	}
	if got := stalled(a.d.Tick(n.now)); got != DeliveryNotStalled {
		t.Errorf("the Tick that found the report overdue by more than StallAfter reported the stall %q, want none: the report is put off", got)
	}
	n.advance(grace - time.Nanosecond)
	if len(reportedAt) != 0 {
		t.Fatalf("the Delivery reported a stall %v after the resume, before the %v the report was put off by", reportedAt[0].Sub(resumed), grace)
	}
	n.advance(time.Nanosecond)
	if len(reportedAt) != 1 || !reportedAt[0].Equal(resumed.Add(grace)) || a.stalls[DeliveryUnacknowledged] != 1 {
		t.Fatalf("with nothing acknowledged, the Delivery made %d reports of nothing acknowledged by %v after the resume (%v), want one, %v after it",
			a.stalls[DeliveryUnacknowledged], grace, reportedAt, grace)
	}
	if got := stalled(a.d.Tick(n.now)); got != DeliveryNotStalled {
		t.Errorf("a second Tick at the moment of the report reported the stall %q, want none until StallAfter has passed again", got)
	}

	// Through the rest of the cut the reports come once every StallAfter.
	n.advance(2 * time.Minute)
	if len(reportedAt) != 5 {
		t.Fatalf("two minutes further into the cut the Delivery had made %d reports, want one every StallAfter: 4 more", len(reportedAt))
	}
	for i := 1; i < len(reportedAt); i++ {
		if apart := reportedAt[i].Sub(reportedAt[i-1]); apart != a.d.opts.StallAfter {
			t.Errorf("reports %d and %d are %v apart, want StallAfter, %v", i, i+1, apart, a.d.opts.StallAfter)
		}
	}
	n.cut[1] = false
	n.drain(time.Minute, "after the cut")
	if a.count(record.LinkReplaced) != 0 {
		t.Errorf("the Link replaced its channel %d times, and nothing asked it to", a.count(record.LinkReplaced))
	}
}

// deliveryLateTickReports is how many reports of nothing acknowledged an
// application is told in a cut of an hour when each of its Ticks comes the
// given time after the time Wake reported. One that calls Tick on time is
// told one every StallAfter.
var deliveryLateTickReports = []struct {
	late    time.Duration
	reports int
}{
	{0, 120},
	{250 * time.Millisecond, 119},
	{251 * time.Millisecond, 65},
	{5 * time.Second, 34},
	{31 * time.Second, 11},
}

// An application whose every Tick is late is told of every stall, further
// apart than StallAfter. Through a cut of an hour with a message
// unacknowledged, each Tick comes the same time after the time Wake
// reported. With Ticks no more than ResendInterval late the reports are
// StallAfter and that time apart, 120 in the hour with Ticks on time. With
// later ones each report is put off
// until the times it was put off by add up to StallAfter, so two reports
// are at least StallAfter apart and no more than twice StallAfter and the
// time the Ticks between them were late: the hour has the number of
// reports that deliveryLateTickReports states for each lateness, and the
// run holds every distance to that bound.
func TestDeliveryReportsEveryStallToAnApplicationWhoseTicksAreLate(t *testing.T) {
	for _, c := range deliveryLateTickReports {
		n := newDeliveryNet(t, 9563, DeliveryOptions{}, deliveryEvenPath)
		n.traffic(5*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Minute, "before the cut")
		a := n.ends[0]
		stallAfter, grace := a.d.opts.StallAfter, a.d.stallGrace()
		n.cut = [2]bool{true, true}
		n.offer(0)
		start := n.now
		// The end is stopped for advance: this loop makes its calls.
		n.pause(0)
		var at []time.Time
		// spent is the time between a Tick and the time Wake had reported
		// for it, added up since the last report, for the Ticks that came
		// after the report was due.
		var spent, worst time.Duration
		for n.now.Sub(start) < time.Hour {
			wake := a.d.Wake()
			if wake.IsZero() {
				t.Fatalf("Ticks %v late: Wake reports no time with a message unacknowledged", c.late)
			}
			if target := wake.Add(c.late); target.After(n.now) {
				n.advance(target.Sub(n.now))
			}
			if len(a.inbox) != 0 {
				t.Fatalf("Ticks %v late: %d items arrived through the cut", c.late, len(a.inbox))
			}
			if due := a.d.stallAt; !n.now.Before(due) {
				spent += n.now.Sub(due)
			}
			out, err := a.d.Tick(n.now)
			if err != nil {
				t.Fatal(err)
			}
			n.act(0, out)
			if out.Stalled == DeliveryNotStalled {
				continue
			}
			if out.Stalled != DeliveryUnacknowledged {
				t.Fatalf("Ticks %v late: the stall %q was reported through a cut with the channel up", c.late, out.Stalled)
			}
			if len(at) > 0 {
				apart := n.now.Sub(at[len(at)-1])
				if apart < stallAfter || apart > 2*stallAfter+spent {
					t.Errorf("Ticks %v late: two reports are %v apart, want StallAfter, %v, at the least, and twice that and the %v the Ticks between them were late at the most",
						c.late, apart, stallAfter, spent)
				}
				worst = max(worst, apart)
			}
			at, spent = append(at, n.now), 0
		}
		if len(at) == 0 {
			t.Fatalf("Ticks %v late: no report in an hour's cut with a message unacknowledged", c.late)
		}
		t.Logf("Ticks %v late: %d reports in an hour's cut, the first %v into it, up to %v apart (the report is put off %v at a time)",
			c.late, len(at), at[0].Sub(start).Round(time.Millisecond), worst.Round(time.Millisecond), grace)
		if len(at) != c.reports {
			t.Errorf("Ticks %v late: %d reports in an hour's cut, want %d (deliveryLateTickReports)", c.late, len(at), c.reports)
		}
		a.paused = false
	}
}

// A report that Tick finds overdue is put off for as long as the Ticks that
// find it are late, by StallAfter in all at the most, and a Tick that is
// late every time is told of every stall all the same. Through a cut, with
// a message unacknowledged: a Tick that comes ResendInterval after the
// report was due makes it, and one that comes later than that makes none
// and puts it off by sixteen ResendIntervals; no Tick before the end of
// that time reports. A Tick that comes more than ResendInterval after the
// end of that time puts the report off again, and so does each one after
// it, until the times add up to StallAfter: eight times with the defaults,
// seven of 4 seconds and one of the 2 that are left. The Tick that finds
// the report due after that makes it, however late it is itself. The next
// report is due StallAfter after that one, as after any other.
//
// What was put off is counted for one report. After a report, and after an
// acknowledgement, a late Tick puts the next report off as the first time,
// and a Tick that comes on time at the end of that makes it. The time a
// report is put off by at once is never more than StallAfter.
func TestDeliveryPutsAnOverdueReportOffWhileItsTicksAreLate(t *testing.T) {
	n := newDeliveryNet(t, 9561, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(5*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before the cut")
	a := n.ends[0]
	stallAfter, interval, grace := a.d.opts.StallAfter, a.d.opts.ResendInterval, a.d.stallGrace()
	n.cut = [2]bool{true, true}
	n.offer(0)
	due := n.now.Add(stallAfter)
	// tick is the application's Tick at the given time, with none between
	// this one and the one before it.
	tick := func(at time.Time) DeliveryStall {
		t.Helper()
		n.now = at
		out, err := a.d.Tick(at)
		if err != nil {
			t.Fatal(err)
		}
		n.act(0, out)
		return out.Stalled
	}
	want := func(what string, got, want DeliveryStall) {
		t.Helper()
		if got != want {
			t.Fatalf("%s reported the stall %q, want %q", what, got, want)
		}
	}
	want("a Tick before StallAfter has passed", tick(due.Add(-time.Nanosecond)), DeliveryNotStalled)
	want("a Tick one ResendInterval after the report was due", tick(due.Add(interval)), DeliveryUnacknowledged)

	if grace != 4*time.Second || stallAfter != 30*time.Second {
		t.Fatalf("an overdue report is put off by %v with a StallAfter of %v: the counts below are written for 4 s and 30 s", grace, stallAfter)
	}
	// lateTicks has every Tick come more than ResendInterval after the time
	// the report is due, or was put off to, for as long as that puts it off,
	// and returns how often it did and the time the report is due at last.
	lateTicks := func(due time.Time) (int, time.Time) {
		t.Helper()
		var off time.Duration
		times := 0
		for off < stallAfter {
			at := due.Add(interval + time.Nanosecond)
			want(fmt.Sprintf("a Tick more than one ResendInterval late, with the report put off by %v in all so far,", off), tick(at), DeliveryNotStalled)
			step := min(grace, stallAfter-off)
			if !a.d.stallAt.Equal(at.Add(step)) {
				t.Fatalf("with the report put off by %v in all so far, a late Tick put it off by %v, want %v", off, a.d.stallAt.Sub(at), step)
			}
			want("a Tick before the end of the time the report was put off by", tick(at.Add(step-time.Nanosecond)), DeliveryNotStalled)
			off, due = off+step, at.Add(step)
			times++
		}
		return times, due
	}
	times, due := lateTicks(n.now.Add(stallAfter))
	if times != 8 {
		t.Fatalf("late Ticks put the report off %d times, want eight: seven times 4 s and once the 2 s left of StallAfter", times)
	}
	last := due.Add(10 * interval)
	want("a Tick ten ResendIntervals late, the report having been put off by StallAfter in all,", tick(last), DeliveryUnacknowledged)

	want("a Tick before StallAfter has passed since that report", tick(last.Add(stallAfter-time.Nanosecond)), DeliveryNotStalled)
	want("a Tick StallAfter after that report", tick(last.Add(stallAfter)), DeliveryUnacknowledged)

	// After a report the count starts over: a late Tick puts the next one
	// off, and a Tick on time at the end of that makes it.
	late := n.now.Add(stallAfter + interval + time.Nanosecond)
	want("a late Tick after a report that followed eight late ones", tick(late), DeliveryNotStalled)
	want("a Tick one ResendInterval after the end of the time the report was put off by", tick(late.Add(grace+interval)), DeliveryUnacknowledged)

	// After an acknowledgement it starts over as well. Late Ticks use up
	// all of StallAfter, the peer acknowledges the message, and the next
	// message that waits has its report put off eight times again.
	if times, _ = lateTicks(n.now.Add(stallAfter)); times != 8 {
		t.Fatalf("late Ticks put the report off %d times, want eight", times)
	}
	b := n.ends[1]
	frame := n.seal(1, deliveryAck, b.d.stream, a.d.stream, 0, b.d.acked+1, a.d.acked+1)
	n.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: frame})
	if queued := a.d.Status().Queued; queued != 0 {
		t.Fatalf("after the peer's acknowledgement %d messages wait, want none", queued)
	}
	n.offer(0)
	if times, due = lateTicks(n.now.Add(stallAfter)); times != 8 {
		t.Fatalf("after an acknowledgement late Ticks put the report off %d times, want eight as the first time", times)
	}
	want("a Tick on time, the report having been put off by StallAfter in all,", tick(due), DeliveryUnacknowledged)

	want("a Tick before StallAfter has passed since that report", tick(due.Add(stallAfter-time.Nanosecond)), DeliveryNotStalled)

	slow, err := NewDelivery(a.link, DeliveryOptions{ResendInterval: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if got := slow.stallGrace(); got != slow.opts.StallAfter {
		t.Errorf("with a ResendInterval of 10 s and a StallAfter of %v an overdue report is put off by %v, want StallAfter: sixteen intervals are more", slow.opts.StallAfter, got)
	}
}
