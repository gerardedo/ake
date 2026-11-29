// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"testing"
	"time"
)

// A frame that waits for its acknowledgement goes out again when its wait is
// over, and each wait is double the one before. A record of the peer's that
// opens starts the waits over, and sends the frame at once, in one case
// only: none had opened for sixteen ResendIntervals, the longest wait, and
// the frame is past its first wait. A record that opens one nanosecond
// sooner than that after the one before it sends nothing, and neither does
// one that finds the message in its first wait. After the record that did,
// the next wait is one interval.
func TestDeliveryRecordAfterSixteenSilentIntervalsSendsAWaitingFrameAtOnce(t *testing.T) {
	h := newDeliveryByHand(t, 602, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	silence := a.d.wait(deliveryBackoffCap)
	if silence != 16*interval {
		t.Fatalf("the longest wait is %v with a ResendInterval of %v, want sixteen times it", silence, interval)
	}
	// opens has a record of the peer's open at the first end and returns
	// how many frames the first end's Delivery sent in that call.
	opens := func() int {
		t.Helper()
		own := a.own
		h.opens(0)
		return a.own - own
	}
	if quiet := h.now.Sub(a.d.openedAt); quiet < silence {
		t.Fatalf("the first end opened a record %v ago, want %v and more of silence to begin with", quiet, silence)
	}
	h.offer(0)
	if sent := opens(); sent != 0 {
		t.Fatalf("a record of the peer's opened after %v of silence, in the message's first wait, and the Delivery sent %d frames: want none", silence, sent)
	}
	own := a.own
	h.advance(interval + 50*time.Millisecond)
	if sent := a.own - own; sent != 1 || a.d.queue[0].tries != 2 {
		t.Fatalf("the Delivery sent %d frames after one interval and counts %d, want the message once more and 2", sent, a.d.queue[0].tries)
	}
	if sent := opens(); sent != 0 {
		t.Fatalf("a record of the peer's opened %v after the one before it, in the message's second wait, and the Delivery sent %d frames: want none, the peer is not back from a silence", interval+50*time.Millisecond, sent)
	}
	h.advance(silence - time.Nanosecond)
	if sent := opens(); sent != 0 {
		t.Fatalf("a record of the peer's opened %v after the one before it and the Delivery sent %d frames: want none before %v of silence", silence-time.Nanosecond, sent, silence)
	}
	h.advance(silence)
	if tries := a.d.queue[0].tries; tries < 2 {
		t.Fatalf("the message counts %d sendings since its waits started, want two and more", tries)
	}
	// What was measured before the silence is dropped with it: a time of a
	// second would make the next wait three.
	a.d.ackTime, a.d.ackDev, a.d.slow = time.Second, time.Second/2, 3
	if sent := opens(); sent != 1 {
		t.Fatalf("a record of the peer's opened after %v of silence and the Delivery sent %d frames: want the waiting message at once", silence, sent)
	}
	if a.d.ackTime != 0 || a.d.ackDev != 0 || a.d.slow != 0 {
		t.Fatalf("after the silence the Delivery keeps a measured time of %v, a deviation of %v and %d doublings: want none of them", a.d.ackTime, a.d.ackDev, a.d.slow)
	}
	own = a.own
	h.advance(interval - time.Nanosecond)
	if sent := a.own - own; sent != 0 {
		t.Fatalf("the Delivery sent %d frames within an interval of the one a record drew, want none", sent)
	}
	h.advance(time.Nanosecond)
	if sent := a.own - own; sent != 1 {
		t.Fatalf("the Delivery sent %d frames one interval after the one a record drew, want one: the waits started over", sent)
	}
}

// A frame that went out exactly twice since its waits started is past its
// first wait as well: a record of the peer's that opens after sixteen
// silent ResendIntervals sends it at once. The test puts the end of the
// message's second wait past the silence, so that the frame has gone out
// twice and no more when the record opens.
func TestDeliveryRecordAfterSixteenSilentIntervalsSendsAFrameThatWentOutTwice(t *testing.T) {
	h := newDeliveryByHand(t, 603, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	silence := a.d.wait(deliveryBackoffCap)
	h.offer(0)
	own := a.own
	h.advance(interval + 50*time.Millisecond)
	if sent := a.own - own; sent != 1 || a.d.queue[0].tries != 2 {
		t.Fatalf("the Delivery sent %d frames after one interval and counts %d, want the message once more and 2", sent, a.d.queue[0].tries)
	}
	a.d.queue[0].at = h.now.Add(2 * silence)
	own = a.own
	h.advance(silence)
	if sent, tries := a.own-own, a.d.queue[0].tries; sent != 0 || tries != 2 {
		t.Fatalf("through the silence the Delivery sent %d frames and counts %d, want none and 2", sent, tries)
	}
	if quiet := h.now.Sub(a.d.openedAt); quiet < silence {
		t.Fatalf("the first end opened a record %v ago, want %v and more of silence", quiet, silence)
	}
	own = a.own
	h.opens(0)
	if sent := a.own - own; sent != 1 {
		t.Fatalf("a record of the peer's opened after %v of silence, with the frame sent twice, and the Delivery sent %d frames: want the waiting message at once", silence, sent)
	}
}

// The wait of a frame ends one ResendInterval after the frame went out when
// the peer reports a position past it and has not acknowledged its message:
// the peer opened a frame sealed after it, so the frame was lost or
// overtaken, and an interval is what an overtaken one is left to arrive in.
//
// The first waits are four intervals here, by a measured time that the test
// sets, so that only a position ends a wait sooner. Three messages are sealed and the
// peer is passed the third alone. Its answer reports a position one past
// the third frame, and arrives within the interval. No frame goes out for
// it at once. One interval after they went out the first two do, and the
// third does not: the position is one past the frame the peer opened. From
// then on the two wait by ResendInterval, and go out once more an interval
// later.
//
// A later frame of the peer's reports the same position and makes neither
// due. A position past the numbering as it stood when the two were made due
// makes the first unacknowledged frame due again, and the second not: the
// first is missing at the peer for as long as its message is not
// acknowledged, and of the second the position says nothing new.
func TestDeliveryPositionPastAFrameEndsItsWaitAfterOneInterval(t *testing.T) {
	h := newDeliveryByHand(t, 606, 2*time.Second)
	a, b := h.a, h.b
	interval, ackDelay := a.d.opts.ResendInterval, b.d.opts.AckDelay
	// A record opens here, so that none of the frames below opens after a
	// silence of sixteen intervals, which sends what waits by itself.
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 4*interval, 0, 0
	for range 3 {
		h.offer(0)
	}
	if len(h.caught[1]) != 3 || len(a.d.queue) != 3 {
		t.Fatalf("%d frames on their way and %d messages held, want three of each", len(h.caught[1]), len(a.d.queue))
	}
	frames := h.caught[1]
	first, second, third := string(frames[0]), string(frames[1]), string(frames[2])
	q := a.d.queue
	if q[0].seq+2 != q[2].seq {
		t.Fatalf("the three frames have the numbers %d, %d and %d, want three in a row", q[0].seq, q[1].seq, q[2].seq)
	}
	sentAt := h.now
	for i, m := range q {
		if wait := m.at.Sub(sentAt); wait != 4*interval {
			t.Fatalf("message %d waits %v for its acknowledgement, want the four intervals the test set", i+1, wait)
		}
	}
	// passed hands the first end the frames of its peer's that were caught,
	// and returns how many frames its Delivery sent in those calls.
	passed := func() int {
		t.Helper()
		a.records = map[string]struct{}{}
		own := a.own
		h.pass(0)
		return a.own - own
	}
	// sentIn returns how many frames the first end's Delivery sends in d,
	// and which of the three.
	sentIn := func(d time.Duration) (sent int, one, two, three bool) {
		a.records = map[string]struct{}{}
		own := a.own
		h.advance(d)
		_, one = a.records[first]
		_, two = a.records[second]
		_, three = a.records[third]
		return a.own - own, one, two, three
	}

	// The third frame alone reaches the peer, and its answer comes back
	// within the interval.
	h.caught[1] = frames[2:]
	h.pass(1)
	h.advance(ackDelay + 10*time.Millisecond)
	if len(h.caught[0]) != 1 {
		t.Fatalf("the peer sent %d frames for a message ahead of the one it expects, want its acknowledgement", len(h.caught[0]))
	}
	if sent := passed(); sent != 0 || a.d.peerNext != q[2].seq+1 || a.d.Status().Queued != 3 {
		t.Fatalf("within the interval, a position of %d with the third frame numbered %d and %d messages held drew %d frames: want the position one past the third, three held and no frame at once",
			a.d.peerNext, q[2].seq, a.d.Status().Queued, sent)
	}
	if !q[0].at.Equal(sentAt.Add(interval)) || !q[1].at.Equal(sentAt.Add(interval)) || !q[2].at.Equal(sentAt.Add(4*interval)) {
		t.Fatalf("the three frames went out at %v and are due %v, %v and %v after that: want the two the position is past one interval after, and the third left to its wait",
			sentAt.UnixNano(), q[0].at.Sub(sentAt), q[1].at.Sub(sentAt), q[2].at.Sub(sentAt))
	}
	if sent, _, _, _ := sentIn(sentAt.Add(interval).Sub(h.now) - time.Nanosecond); sent != 0 {
		t.Fatalf("the Delivery sent %d frames before the interval was over, want none", sent)
	}
	if sent, one, two, three := sentIn(time.Nanosecond); sent != 2 || !one || !two || three {
		t.Fatalf("one interval after the frames went out the Delivery sent %d, the first %v, the second %v, the third %v: want the first two and no other", sent, one, two, three)
	}

	// From then on the two wait by ResendInterval.
	if sent, _, _, _ := sentIn(interval - time.Nanosecond); sent != 0 {
		t.Fatalf("the Delivery sent %d frames within an interval of the two a position drew, want none", sent)
	}
	if sent, one, two, three := sentIn(time.Nanosecond); sent != 2 || !one || !two || three {
		t.Fatalf("one interval after a position drew them the Delivery sent %d frames, the first %v, the second %v, the third %v: want the first two again", sent, one, two, three)
	}

	// The same position makes neither due.
	h.caught = [2][][]byte{}
	h.offer(1)
	if sent := passed(); sent != 0 || q[0].tries == 0 || q[1].tries == 0 {
		t.Fatalf("a second frame of the peer's with the same position drew %d frames and left the two counting %d and %d sendings: want no frame, and neither made due", sent, q[0].tries, q[1].tries)
	}

	// A fourth message is sealed after the two were made due, and reaches
	// the peer alone: the position it reports is past that numbering.
	h.caught = [2][][]byte{}
	h.offer(0)
	if len(h.caught[1]) != 1 || a.d.queue[3].seq < q[0].since {
		t.Fatalf("%d frames on their way after a fourth message, numbered %d with the first made due at %d: want the one frame, sealed after that", len(h.caught[1]), a.d.queue[3].seq, q[0].since)
	}
	h.pass(1)
	h.caught = [2][][]byte{}
	h.advance(ackDelay + 10*time.Millisecond)
	if len(h.caught[0]) == 0 {
		t.Fatalf("the peer sent no frame for the fourth message, want its acknowledgement")
	}
	q = a.d.queue
	if q[0].tries == 0 || q[1].tries == 0 {
		t.Fatalf("the two count %d and %d sendings before the later position, want both waiting", q[0].tries, q[1].tries)
	}
	out, since, sends, due := q[0].out, q[0].since, [2]uint{q[0].sends, q[1].sends}, q[1].at
	if a.d.peerNext > since {
		t.Fatalf("the position is %d before the peer's frame is passed, with the first made due at %d: want it no later", a.d.peerNext, since)
	}
	passed()
	// Made due, the frame went out in that call, or waits for the end of
	// the interval since it last went out.
	if a.d.peerNext <= since || q[0].since <= since || (q[0].sends == sends[0] && (q[0].tries != 0 || q[0].at.After(out.Add(interval)))) {
		t.Fatalf("a position of %d, past the numbering of %d at which the first unacknowledged frame was made due, left it counted from %d, out %d times against %d before, counting %d sendings and due %v after it last went out: want it made due again, an interval after that at the latest",
			a.d.peerNext, since, q[0].since, q[0].sends, sends[0], q[0].tries, q[0].at.Sub(out))
	}
	if q[1].sends != sends[1] || q[1].tries == 0 || !q[1].at.Equal(due) {
		t.Fatalf("the same position left the second frame out %d times against %d before, counting %d sendings and due at another time %v: want it left to its wait, made due once and no more", q[1].sends, sends[1], q[1].tries, !q[1].at.Equal(due))
	}
}

// The first wait of a frame follows the time acknowledgements take. The
// time is measured from a message that went out once: here a message is
// acknowledged 400 ms after it went out, with nothing measured before, and
// the next one waits that time and four times its deviation, which the
// first measurement puts at an eighth of it: 600 ms, where ResendInterval
// is 250 ms. Each further wait is double the one before, and no wait is
// longer than sixteen intervals.
//
// A message that went out twice measures nothing, and neither do the
// messages acknowledged with it: the estimate stands as it was after such
// an acknowledgement.
func TestDeliveryFirstWaitFollowsTheTimeAcknowledgementsTake(t *testing.T) {
	h := newDeliveryByHand(t, 611, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	const took = 400 * time.Millisecond
	h.opens(0)
	// Nothing measured, and a first wait long enough for the message to be
	// acknowledged within it.
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 1
	// acknowledged has the peer take what is on its way and the first end
	// its answer, d after the frames went out.
	acknowledged := func(d time.Duration) {
		t.Helper()
		h.pass(1)
		h.advance(d)
		if len(h.caught[0]) == 0 {
			t.Fatalf("the peer sent nothing in %v, want its acknowledgement", d)
		}
		h.pass(0)
		h.caught = [2][][]byte{}
	}
	h.offer(0)
	acknowledged(took)
	if len(a.d.queue) != 0 || a.d.ackTime != took || a.d.ackDev != took/8 || a.d.slow != 0 {
		t.Fatalf("a message acknowledged %v after it went out, once, left %d held, a time of %v, a deviation of %v and %d doublings: want none held, %v, %v and no doubling",
			took, len(a.d.queue), a.d.ackTime, a.d.ackDev, a.d.slow, took, took/8)
	}
	want := took + 4*(took/8)
	h.offer(0)
	m := a.d.queue[0]
	if wait := m.at.Sub(h.now); wait != want || want <= interval {
		t.Fatalf("the next message waits %v for its acknowledgement, want the time and four times the deviation, %v, which is more than the interval of %v", wait, want, interval)
	}
	own := a.own
	h.advance(want - time.Nanosecond)
	if sent := a.own - own; sent != 0 {
		t.Fatalf("the Delivery sent %d frames within the first wait of %v, want none", sent, want)
	}
	h.advance(time.Nanosecond)
	if sent := a.own - own; sent != 1 || m.at.Sub(h.now) != 2*want {
		t.Fatalf("at the end of the first wait the Delivery sent %d frames and the message waits %v: want the frame once more and double the first wait, %v", sent, m.at.Sub(h.now), 2*want)
	}
	h.advance(2 * want)
	if m.at.Sub(h.now) != 4*want {
		t.Fatalf("the third wait is %v, want four times the first, %v", m.at.Sub(h.now), 4*want)
	}
	// The fourth would be eight times the first, which is past the longest.
	if longest, fourth := a.d.wait(deliveryBackoffCap), a.d.resendWait(&deliveryMessage{tries: 3}); fourth != longest || 8*want <= longest {
		t.Fatalf("the fourth wait is %v, want the longest, %v, which eight times the first wait of %v is past", fourth, longest, want)
	}

	// The message went out three times. A second one goes out once, and
	// both are acknowledged by one record: nothing is measured.
	h.offer(0)
	time1, dev1 := a.d.ackTime, a.d.ackDev
	acknowledged(150 * time.Millisecond)
	if len(a.d.queue) != 0 || a.d.ackTime != time1 || a.d.ackDev != dev1 {
		t.Fatalf("an acknowledgement of a message that went out three times and one that went out once left %d held, a time of %v and a deviation of %v: want none held and the %v and %v of before",
			len(a.d.queue), a.d.ackTime, a.d.ackDev, time1, dev1)
	}
	// One that went out once, by itself, is measured: the time moves an
	// eighth of the way to it and the deviation a quarter of the way to its
	// distance from the time.
	h.offer(0)
	acknowledged(200 * time.Millisecond)
	wantDev := dev1 + ((200*time.Millisecond-time1).Abs()-dev1)/4
	wantTime := time1 + (200*time.Millisecond-time1)/8
	if a.d.ackTime != wantTime || a.d.ackDev != wantDev {
		t.Fatalf("a message acknowledged 200ms after it went out moved the time from %v to %v and the deviation from %v to %v: want %v and %v", time1, a.d.ackTime, dev1, a.d.ackDev, wantTime, wantDev)
	}
}

// The first waits double when the first wait of a frame, or any wait of the
// first unacknowledged frame, ends and a record of the peer's opened since
// that frame went out: the peer is there, and takes longer to acknowledge
// than the waits allow. A
// wait that ends with nothing of the peer's opened since doubles nothing:
// that is a cut, of which the time the peer takes says nothing. A position
// past the frame's last sending ends the doubling, and so does a
// measurement (TestDeliveryFirstWaitFollowsTheTimeAcknowledgementsTake).
//
// A message is sealed and its frame reaches nobody. Its first wait ends in
// silence, and nothing doubles. A record of the peer's opens in its second
// wait, at whose end the first waits are doubled once: a message sealed
// then waits two intervals. One more message is sealed, reaches the peer
// alone, and the position it reports ends the doubling.
func TestDeliveryFirstWaitsDoubleWhileThePeerIsHeardAndAcknowledgesLate(t *testing.T) {
	h := newDeliveryByHand(t, 612, 2*time.Second)
	a, b := h.a, h.b
	interval, ackDelay := a.d.opts.ResendInterval, b.d.opts.AckDelay
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	h.offer(0)
	second := a.d.queue[0]
	h.advance(interval)
	if second.tries != 2 || a.d.slow != 0 {
		t.Fatalf("one interval of silence after the frame went out, it counts %d sendings and the first waits are doubled %d times: want 2 and none", second.tries, a.d.slow)
	}
	h.advance(interval)
	h.opens(0)
	h.advance(interval)
	if second.tries != 3 || a.d.slow != 1 {
		t.Fatalf("with a record of the peer's opened in the frame's wait, it counts %d sendings at the end of it and the first waits are doubled %d times: want 3 and once", second.tries, a.d.slow)
	}
	h.offer(0)
	if wait := a.d.queue[1].at.Sub(h.now); wait != 2*interval {
		t.Fatalf("a message sealed then waits %v, want two intervals", wait)
	}
	// One more message goes out after the first one's last sending, and
	// reaches the peer alone.
	h.caught = [2][][]byte{}
	h.advance(10 * time.Millisecond)
	h.offer(0)
	if len(h.caught[1]) != 1 || len(a.d.queue) != 3 || a.d.queue[2].seq < second.last {
		t.Fatalf("%d frames on their way and %d messages held after one more, numbered %d with the first last sent at %d: want its one frame, sealed after that", len(h.caught[1]), len(a.d.queue), a.d.queue[2].seq, second.last)
	}
	h.pass(1)
	h.advance(ackDelay + 10*time.Millisecond)
	if a.d.slow != 1 {
		t.Fatalf("the first waits are doubled %d times before the position arrives, want once", a.d.slow)
	}
	h.pass(0)
	if a.d.slow != 0 {
		t.Fatalf("a position past the first unacknowledged frame's last sending left the first waits doubled %d times, want none", a.d.slow)
	}
}

// The frames of one burst double the first waits once, and not once each:
// four frames go out together, a record of the peer's opens, and the four
// first waits end together; a wait that was set before the doubling in
// force counts for nothing more. A frame that goes out after it waits two
// intervals, and the next waits to end with the peer heard, which were set
// at the doubling in force, double the first waits once more.
func TestDeliveryFirstWaitsOfABurstDoubleOnce(t *testing.T) {
	h := newDeliveryByHand(t, 614, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	for range 4 {
		h.offer(0)
	}
	h.advance(10 * time.Millisecond)
	h.opens(0)
	h.advance(interval)
	if len(a.d.queue) != 4 || a.d.slow != 1 {
		t.Fatalf("%d messages held, and the first waits of four frames that went out together ended with the peer heard, doubling the first waits %d times: want 4 held and once", len(a.d.queue), a.d.slow)
	}
	h.offer(0)
	fifth := a.d.queue[4]
	if wait := fifth.at.Sub(h.now); wait != 2*interval {
		t.Fatalf("a message sealed after the doubling waits %v, want two intervals", wait)
	}
	h.advance(10 * time.Millisecond)
	h.opens(0)
	h.advance(2*interval - 10*time.Millisecond)
	if a.d.slow != 2 {
		t.Fatalf("waits set at the doubling in force ended with the peer heard, and the first waits are doubled %d times: want twice", a.d.slow)
	}
}

// The first waits double up to sixteen intervals and no further, and the
// count of doublings stops where the waits stop doubling: each one it holds
// is a doubling that applies. A message is sealed and its frame reaches
// nobody; a record of the peer's opens 10 ms after each sending and every
// four intervals after that, so every wait of the frame ends with the peer
// heard and no silence of sixteen intervals starts the waits over. After
// eight such waits the first waits are doubled four times, and a message
// sealed then waits sixteen intervals.
func TestDeliveryFirstWaitsDoubleNoFurtherThanSixteenIntervals(t *testing.T) {
	h := newDeliveryByHand(t, 651, 2*time.Second)
	a := h.a
	interval := a.d.opts.ResendInterval
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	h.offer(0)
	first := a.d.queue[0]
	for wait := range 8 {
		tries := first.tries
		h.advance(10 * time.Millisecond)
		h.opens(0)
		for first.at.Sub(h.now) > 4*interval {
			h.advance(4 * interval)
			h.opens(0)
		}
		h.advance(first.at.Sub(h.now))
		if first.tries != tries+1 {
			t.Fatalf("at the end of wait %d the frame counts %d sendings, want %d", wait, first.tries, tries+1)
		}
		if a.d.slow > deliveryBackoffCap {
			t.Fatalf("after wait %d the first waits are doubled %d times, past the %d after which they stop doubling", wait, a.d.slow, deliveryBackoffCap)
		}
	}
	if a.d.slow != deliveryBackoffCap {
		t.Fatalf("eight waits ended with the peer heard, and the first waits are doubled %d times: want %d", a.d.slow, deliveryBackoffCap)
	}
	h.offer(0)
	if wait := a.d.queue[1].at.Sub(h.now); wait != interval<<deliveryBackoffCap {
		t.Fatalf("a message sealed then waits %v, want sixteen intervals, %v", wait, interval<<deliveryBackoffCap)
	}
}

// The first waits follow the time acknowledgements take when it grows
// under steady traffic past the wait in force: ten messages a second each
// way over a path of 10 ms, and then every frame toward the first end held
// 0.3 to 1.5 seconds more, so its acknowledgements come after the first
// wait has ended. The first waits double while every frame goes out
// twice, until one goes out once and is measured. Ten seconds after the
// change the first wait is longer than the time an acknowledgement takes,
// and over the minute after that the first end sends 1.1 frames of its
// Delivery at the most for each message its peer is handed. Every message
// is handed over once and in order (act), and the backlog drains when the
// hold ends.
func TestDeliveryFirstWaitFollowsAnAcknowledgementTimeThatGrows(t *testing.T) {
	type held struct {
		at   time.Time
		data []byte
	}
	for _, extra := range []time.Duration{300 * time.Millisecond, 600 * time.Millisecond, time.Second, 1500 * time.Millisecond} {
		if testing.Short() && extra != time.Second {
			continue
		}
		path := deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 10 * time.Millisecond}
		n := newDeliveryNet(t, 9610+uint64(extra/time.Millisecond)+deliverySeedOffset(t), DeliveryOptions{}, path)
		n.traffic(20*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Minute, "before the hold")
		a, b := n.ends[0], n.ends[1]
		var queue []held
		n.hold = func(to int, kind linkItemKind, data []byte) bool {
			if to != 0 || kind != linkItemFrame {
				return true
			}
			queue = append(queue, held{n.now.Add(path.MaxDelay + extra), data})
			return false
		}
		run := func(d time.Duration) {
			for k := range int(d / (10 * time.Millisecond)) {
				if k%10 == 0 {
					n.offer(0)
					n.offer(1)
				}
				n.advance(10 * time.Millisecond)
				due := queue
				queue = nil
				var rest []held
				for _, p := range due {
					if p.at.After(n.now) {
						rest = append(rest, p)
						continue
					}
					n.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: p.data})
				}
				queue = append(rest, queue...)
			}
		}
		run(10 * time.Second)
		if first := a.d.resendWait(&deliveryMessage{}); first <= extra {
			t.Errorf("held %v: ten seconds after the change the first wait is %v, no longer than the time an acknowledgement takes", extra, first)
		}
		own, got := a.own, b.got
		run(time.Minute)
		perMessage := float64(a.own-own) / float64(max(1, b.got-got))
		t.Logf("held %v: %.2f frames of the first end's Delivery for each message its peer was handed, a first wait of %v", extra, perMessage, a.d.resendWait(&deliveryMessage{}))
		if perMessage > 1.1 || b.got-got < 590 {
			t.Errorf("held %v: the first end sent %.2f frames for each of the %d messages its peer was handed in a minute, want 1.1 at the most and about 600 messages", extra, perMessage, b.got-got)
		}
		n.hold = nil
		for _, p := range queue {
			n.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: p.data})
		}
		n.drain(30*time.Minute, "after the hold")
	}
}

// A frame that goes out again as the last frame sealed, in answer to a
// frame of the peer's refused as a replay, is a sending of its message like
// any other: the message counts two sendings, and its acknowledgement, which
// may be of either, measures nothing.
func TestDeliveryLastFrameSentAgainCountsASending(t *testing.T) {
	h := newDeliveryByHand(t, 9302, 2*time.Second)
	a := h.a
	h.opens(0)
	// A first wait of four intervals, so that no wait ends in what follows.
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 2
	h.offer(1)
	if len(h.caught[0]) != 1 {
		t.Fatalf("%d frames toward the first end, want the peer's one", len(h.caught[0]))
	}
	fromPeer := h.caught[0][0]
	h.pass(0)
	h.offer(0)
	if len(h.caught[1]) != 1 || len(a.d.queue) != 1 {
		t.Fatalf("%d frames toward the peer and %d messages held, want one of each", len(h.caught[1]), len(a.d.queue))
	}
	m := a.d.queue[0]
	// A copy of the peer's frame arrives again, and the Link refuses it as a
	// replay: the answer is the last frame sealed, the message's.
	h.receive(0, deliveryPacket{to: 0, kind: linkItemFrame, data: fromPeer})
	h.advance(150 * time.Millisecond)
	copies := 0
	for _, frame := range h.caught[1] {
		if bytes.Equal(frame, m.frame) {
			copies++
		}
	}
	if copies != 2 || m.sends != 2 {
		t.Fatalf("the message's frame is on its way %d times and the message counts %d sendings, want 2 and 2", copies, m.sends)
	}
	h.pass(1)
	h.advance(150 * time.Millisecond)
	h.pass(0)
	if len(a.d.queue) != 0 || a.d.ackTime != 0 {
		t.Fatalf("after the acknowledgement %d messages are held and the time is %v, want none held and nothing measured", len(a.d.queue), a.d.ackTime)
	}
}

// One record of the peer's that acknowledges two messages is one
// measurement, of the last of them, which waited least for the record: the
// two go out 60 ms apart, both once, and one acknowledgement arrives 150 ms
// after the second. The time is 150 ms and the deviation an eighth of it,
// as after one measurement, where a measurement of each message would have
// counted the first as well, 210 ms.
func TestDeliveryMeasuresOneRecordOnce(t *testing.T) {
	h := newDeliveryByHand(t, 9301, 2*time.Second)
	a := h.a
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 2
	h.offer(0)
	h.advance(60 * time.Millisecond)
	h.offer(0)
	if len(h.caught[1]) != 2 {
		t.Fatalf("%d frames on their way, want 2", len(h.caught[1]))
	}
	h.pass(1)
	h.advance(150 * time.Millisecond)
	if len(h.caught[0]) != 1 {
		t.Fatalf("the peer sent %d frames, want one acknowledgement of both messages", len(h.caught[0]))
	}
	h.pass(0)
	const took = 150 * time.Millisecond
	if len(a.d.queue) != 0 || a.d.ackTime != took || a.d.ackDev != took/8 {
		t.Fatalf("one acknowledgement of two messages left %d held, a time of %v and a deviation of %v: want none held, %v and %v", len(a.d.queue), a.d.ackTime, a.d.ackDev, took, took/8)
	}
}

// The measurement is of the last message an acknowledgement acknowledged,
// so a list of none measures nothing: the time acknowledgements take, its
// deviation and the doubling of the first waits stay as they were. take
// passes a list of at least one message; measure holds this for any caller.
func TestDeliveryMeasuresNothingForNoMessages(t *testing.T) {
	const took, deviation = 150 * time.Millisecond, 20 * time.Millisecond
	d := &Delivery{ackTime: took, ackDev: deviation, slow: 2}
	now := time.Unix(1_700_000_000, 0)
	for _, acked := range [][]*deliveryMessage{nil, {}} {
		d.measure(now, acked)
		if d.ackTime != took || d.ackDev != deviation || d.slow != 2 {
			t.Fatalf("a measurement of %d messages left a time of %v, a deviation of %v and a doubling of %d: want %v, %v and 2",
				len(acked), d.ackTime, d.ackDev, d.slow, took, deviation)
		}
	}
}

// A message sealed anew, because the numbering left its frame the replay
// window behind, is made due for a position again: what was done once for
// its frame before is not held against the one in its place. The second of
// two waiting messages has been made due for a position, and its frame's
// number is moved out of the window by hand, which a test can do without
// the hundreds of records it takes. The Tick that finds its wait over seals
// it anew. A third message is sealed after it and reaches the peer alone;
// the position the peer reports is past the new frame, and the second
// message is made due for it.
func TestDeliveryMessageSealedAnewIsMadeDueForAPositionAgain(t *testing.T) {
	h := newDeliveryByHand(t, 613, 2*time.Second)
	a, b := h.a, h.b
	h.opens(0)
	a.d.slow = 2
	h.offer(0)
	h.offer(0)
	second := a.d.queue[1]
	old := second.seq
	second.passed, second.seq, second.at = true, a.d.next+1, h.now
	h.tick(0)
	if second.seq == old || second.seq >= a.d.next || second.passed || second.since != second.seq+1 {
		t.Fatalf("the Tick left the second message with the number %d (it had %d, and the next is %d), made due for a position %v, counted from %d: want a new number, not made due, counted from one past it",
			second.seq, old, a.d.next, second.passed, second.since)
	}
	h.caught = [2][][]byte{}
	h.offer(0)
	if len(h.caught[1]) != 1 {
		t.Fatalf("%d frames on their way after a third message, want its one", len(h.caught[1]))
	}
	h.pass(1)
	h.advance(b.d.opts.AckDelay + 10*time.Millisecond)
	if second.tries == 0 {
		t.Fatalf("the second message counts no sending before the position arrives, want it waiting")
	}
	sends := second.sends
	h.pass(0)
	if a.d.peerNext <= second.seq+1 || (second.sends == sends && second.tries != 0) {
		t.Fatalf("a position of %d, past the frame numbered %d that the second message was sealed in anew, left it out %d times against %d before and counting %d sendings: want it made due for the position",
			a.d.peerNext, second.seq, second.sends, sends, second.tries)
	}
}

// readSlowly runs the pair for d with an application at the second end
// that reads slowly: twenty times a second it takes at most perTurn of the
// items that arrived for it, then runs its timers. Ten messages a second
// are offered each way. Without reading, the second end's process is
// stopped for d: it takes nothing, offers nothing and runs no timer. It
// returns how many messages wait at the two ends, offered and not
// acknowledged, and how many items wait to be read.
func (n *deliveryNet) readSlowly(d time.Duration, perTurn int, reading bool) (waiting, unread int) {
	n.t.Helper()
	const turn = 50 * time.Millisecond
	e := n.ends[1]
	// The end is stopped for advance, which hands it nothing and runs none
	// of its timers: this loop makes its calls.
	e.paused = true
	for k := range int(d / turn) {
		if k%2 == 0 {
			n.offer(0)
			if reading {
				e.paused = false
				n.offer(1)
				e.paused = true
			}
		}
		n.advance(turn)
		if !reading {
			continue
		}
		e.paused = false
		take := min(perTurn, len(e.inbox))
		batch := e.inbox[:take]
		e.inbox = e.inbox[take:]
		for _, packet := range batch {
			n.receive(1, packet)
		}
		if wake := e.d.Wake(); !wake.IsZero() && !wake.After(n.now) {
			out, err := e.d.Tick(n.now)
			if err != nil {
				n.t.Fatal(err)
			}
			n.act(1, out)
		}
		n.flush(1)
		e.paused = true
	}
	for _, end := range n.ends {
		waiting += len(end.pending) + end.d.Status().Queued
	}
	return waiting, len(e.inbox)
}

// A peer that is there and slow does not have every waiting frame sent to
// it again for each record it sends: the waits of a frame grow while the
// records of the peer go on opening, so a queue that built up at a slow
// reader drains. The second end's application reads 40 frames a second,
// twice what the traffic of ten messages a second each way needs, on a path
// that loses nothing. Its process stops for 5 seconds and for 45, and reads
// at that rate again. Five minutes after the shorter stop and fifteen after
// the longer one, whose backlog is nine times as long and is read at the
// same rate, no more messages wait than before the stop, and nothing waits
// to be read. Every message is handed over once and in order (act), and no
// stall is reported from the resume on.
//
// With every waiting frame sent again for each record that opens, the first
// end sends its sixteen unacknowledged frames again for each of the twenty
// records a second it opens, more than the reader takes: after either stop
// thousands of messages wait by then, and the number grows for as long as
// the traffic lasts, with no stall reported, since acknowledgements go on
// arriving.
func TestDeliveryQueueOfASlowReaderDrainsAfterItsPause(t *testing.T) {
	const perTurn = 2
	for _, c := range []struct{ stop, settle time.Duration }{
		{5 * time.Second, 5 * time.Minute},
		{45 * time.Second, 15 * time.Minute},
	} {
		stop := c.stop
		n := newDeliveryNet(t, 9580, DeliveryOptions{}, deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
		n.traffic(20*time.Second, [2]int{10, 10}, nil)
		a, b := n.ends[0], n.ends[1]
		tag := a.link.Status().Tag
		if !a.link.Status().Up || b.link.Status().Tag != tag {
			t.Fatalf("no channel after twenty seconds: %+v and %+v", a.link.Status(), b.link.Status())
		}
		before, unread := n.readSlowly(time.Minute, perTurn, true)
		if before > 2*a.d.inFlight || unread > perTurn {
			t.Fatalf("with no stop, %d messages wait and %d items are unread after a minute: the reader does not keep up with steady traffic, and the schedule is not the one meant", before, unread)
		}
		stopped, queued := n.readSlowly(stop, perTurn, false)
		stalls := a.stalls[DeliveryUnacknowledged] + b.stalls[DeliveryUnacknowledged]
		frames, got := a.frames+b.frames, a.got+b.got
		minute, _ := n.readSlowly(time.Minute, perTurn, true)
		after, unread := n.readSlowly(c.settle-time.Minute, perTurn, true)
		perMessage := float64(a.frames+b.frames-frames) / float64(a.got+b.got-got)
		t.Logf("reader of %d frames a second stopped for %v: %d messages waited before, %d at the resume with %d items to read, %d a minute later and %d after %v with %d to read; %.1f frames a message in that time",
			perTurn*20, stop, before, stopped, queued, minute, after, c.settle, unread, perMessage)
		if after > max(before, a.d.inFlight) || unread > perTurn {
			t.Errorf("%v after a stop of %v, %d messages wait and %d items are unread: want no more than the %d that waited before it, and nothing unread", c.settle, stop, after, unread, max(before, a.d.inFlight))
		}
		if reported := a.stalls[DeliveryUnacknowledged] + b.stalls[DeliveryUnacknowledged] - stalls; reported != 0 {
			t.Errorf("%d stalls were reported after a stop of %v, with the peer back and acknowledging", reported, stop)
		}
		b.paused = false
		n.resume(1)
		n.drain(10*time.Minute, "after the slow reader")
		if a.link.Status().Tag != tag || b.link.Status().Tag != tag {
			t.Errorf("the pair ended on another channel after a stop of %v", stop)
		}
	}
}

// What it costs that the first unacknowledged frame is sent again for every
// later position: a party on the path that lets everything pass but that
// one frame draws it once for each ResendInterval, and no more. The first
// end's frame of its first unacknowledged message never arrives, for five
// minutes of ten messages a second each way on a path that loses nothing;
// the peer goes on opening what the first end seals after it, and reports
// its positions. The frame goes out no more than once an interval, the
// first end's Delivery sends no more than 6,000 frames in all, where the
// traffic by itself takes 3,000, and its peer is handed nothing while the
// first end is handed every message of the peer's. When the party lets the
// frame through, the backlog drains over the channel the pair had.
func TestDeliveryFrameThatNeverArrivesIsSentForPositionsOnceAnInterval(t *testing.T) {
	const d = 5 * time.Minute
	n := newDeliveryNet(t, 9585+deliverySeedOffset(t), DeliveryOptions{}, deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	n.traffic(20*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before the party")
	a, b := n.ends[0], n.ends[1]
	tag := a.link.Status().Tag
	if !a.link.Status().Up || b.link.Status().Tag != tag {
		t.Fatalf("no channel: %+v and %+v", a.link.Status(), b.link.Status())
	}
	blocking, sends := true, 0
	n.hold = func(to int, kind linkItemKind, data []byte) bool {
		if !blocking || to != 1 || kind != linkItemFrame || len(a.d.queue) == 0 || a.d.queue[0].frame == nil || string(data) != string(a.d.queue[0].frame) {
			return true
		}
		sends++
		return false
	}
	own, gotA, gotB := a.own, a.got, b.got
	n.traffic(d, [2]int{10, 10}, nil)
	interval := a.d.opts.ResendInterval
	t.Logf("%v with the first unacknowledged frame never let through: it was sent %d times, the first end's Delivery sent %d frames, its peer was handed %d messages and it %d", d, sends, a.own-own, b.got-gotB, a.got-gotA)
	if most := int(d/interval) + 16; sends > most || sends < int(d/interval)/2 {
		t.Errorf("the frame that never arrived was sent %d times in %v: want one for each interval of %v, %d and a few for the times its message was sealed anew, and no fewer than half of that", sends, d, interval, int(d/interval))
	}
	if sent := a.own - own; sent > 6000 {
		t.Errorf("the first end's Delivery sent %d frames in %v, and the documents state no more than 6,000", sent, d)
	}
	if sent := int(a.own - own); holdsFigures(t) && (sends < deliveryNeverArrives.sends[0] || sends > deliveryNeverArrives.sends[1] || sent < deliveryNeverArrives.frames[0] || sent > deliveryNeverArrives.frames[1]) {
		t.Errorf("the frame went out %d times and the first end's Delivery sent %d frames, and the documents state %v and %v (deliveryNeverArrives)", sends, sent, deliveryNeverArrives.sends, deliveryNeverArrives.frames)
	}
	if b.got != gotB || a.got-gotA < 2990 {
		t.Errorf("the peer was handed %d messages and the first end %d: want none past the frame that never arrived, and the peer's 3,000", b.got-gotB, a.got-gotA)
	}
	blocking = false
	n.drain(10*time.Minute, "after the party")
	if a.link.Status().Tag != tag || b.link.Status().Tag != tag {
		t.Errorf("the pair ended on another channel")
	}
}

// A frame that the peer reports positions past goes out no more than once
// an interval, also when a position arrives soon after the frame went out
// by its own wait. The first end's first message never reaches the peer.
// Four times, the frame goes out by its own wait for the second time since
// a position made it due, and right after that a message sealed later
// reaches the peer, whose answer brings a position past the frame within
// the interval: the frame is left to the end of the interval, and every
// two of its sendings are an interval apart at the least.
func TestDeliveryPassedFrameGoesOutAtMostOnceAnIntervalWhilePositionsArrive(t *testing.T) {
	h := newDeliveryByHand(t, 616, 2*time.Second)
	a, b := h.a, h.b
	interval, ackDelay := a.d.opts.ResendInterval, b.d.opts.AckDelay
	// A record opens here, so that no frame below opens after a silence of
	// sixteen intervals, and nothing is measured.
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	h.caught = [2][][]byte{}
	h.offer(0)
	lost := a.d.queue[0]
	if len(h.caught[1]) != 1 {
		t.Fatalf("%d frames on their way for one message, want one", len(h.caught[1]))
	}
	missing := string(h.caught[1][0])
	h.caught = [2][][]byte{}
	sendings := []time.Time{h.now}
	h.hold = func(to int, kind linkItemKind, data []byte) bool {
		switch {
		case kind != linkItemFrame:
		case to == 1 && string(data) == missing:
			sendings = append(sendings, h.now)
		default:
			h.caught[to] = append(h.caught[to], data)
		}
		return false
	}
	// positionPast has the first end seal a message after the missing one,
	// which reaches the peer, and read the answer: a position past the
	// missing frame.
	positionPast := func(cycle int) {
		t.Helper()
		h.offer(0)
		h.pass(1)
		h.advance(ackDelay + 10*time.Millisecond)
		if len(h.caught[0]) == 0 {
			t.Fatalf("cycle %d: the peer sent nothing for a message sealed after the missing one, want its acknowledgement", cycle)
		}
		since := lost.since
		h.pass(0)
		if a.d.peerNext <= since || !lost.passed {
			t.Fatalf("cycle %d: a position of %d with the frame counted from %d left it made due %v: want a position past it, and the frame made due", cycle, a.d.peerNext, since, lost.passed)
		}
	}
	// The first position makes the frame due one interval after it went
	// out, as it does any frame that went out once.
	positionPast(-1)
	for cycle := range 4 {
		// The frame goes out by its own wait, the second sending since a
		// position made it due.
		for steps := 0; lost.tries < 2 || !lost.out.Equal(h.now); steps++ {
			if steps > 8 {
				t.Fatalf("cycle %d: the frame counts %d sendings, the last at %v with the clock at %v: want it sent by its own wait", cycle, lost.tries, lost.out.UnixNano(), h.now.UnixNano())
			}
			h.advance(lost.at.Sub(h.now))
		}
		positionPast(cycle)
	}
	h.advance(4 * interval)
	if len(sendings) < 10 {
		t.Fatalf("the missing frame went out %d times, want ten and more", len(sendings))
	}
	for k := 1; k < len(sendings); k++ {
		if gap := sendings[k].Sub(sendings[k-1]); gap < interval {
			t.Errorf("the missing frame went out %v after its sending before, the %d-th of %d: want an interval of %v at the least", gap, k, len(sendings)-1, interval)
		}
	}
}

// A position that is exactly the numbering as it stood at the last sending
// of the first unacknowledged frame leaves the first waits doubled: the
// peer opened what was sealed before that sending, and nothing sealed after
// it, so the position says nothing of whether the peer reads what that
// sending sent. The first message's frame reaches nobody, and the first
// waits double once
// (TestDeliveryFirstWaitsDoubleWhileThePeerIsHeardAndAcknowledgesLate).
// A second message is sealed, the first frame goes out once more after it,
// and the second alone reaches the peer: the position one past it, which is
// the numbering at that last sending, leaves the doubling as it was.
func TestDeliveryPositionAtTheLastSendingLeavesTheFirstWaitsDoubled(t *testing.T) {
	h := newDeliveryByHand(t, 617, 2*time.Second)
	a, b := h.a, h.b
	interval, ackDelay := a.d.opts.ResendInterval, b.d.opts.AckDelay
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	h.offer(0)
	first := a.d.queue[0]
	h.advance(interval)
	h.advance(interval)
	h.opens(0)
	h.advance(interval)
	if first.tries != 3 || a.d.slow != 1 {
		t.Fatalf("the first frame counts %d sendings and the first waits are doubled %d times: want 3 and once", first.tries, a.d.slow)
	}
	h.caught = [2][][]byte{}
	h.offer(0)
	second := a.d.queue[1]
	if len(h.caught[1]) != 1 {
		t.Fatalf("%d frames on their way for the second message, want one", len(h.caught[1]))
	}
	frame := h.caught[1][0]
	for steps := 0; first.last <= second.seq; steps++ {
		if steps > 4 {
			t.Fatalf("the first frame was last sent with the numbering at %d, and the second frame is numbered %d: want it sent after the second was sealed", first.last, second.seq)
		}
		h.advance(first.at.Sub(h.now))
	}
	if first.last != second.seq+1 || a.d.slow != 1 {
		t.Fatalf("the first frame was last sent with the numbering at %d, the second frame numbered %d, and the first waits are doubled %d times: want one past the second frame, and once", first.last, second.seq, a.d.slow)
	}
	h.caught = [2][][]byte{{}, {frame}}
	h.pass(1)
	h.advance(ackDelay + 10*time.Millisecond)
	if len(h.caught[0]) == 0 {
		t.Fatalf("the peer sent nothing for the second message, want its acknowledgement")
	}
	h.pass(0)
	if a.d.peerNext != first.last || a.d.slow != 1 {
		t.Fatalf("a position of %d, with the first frame last sent with the numbering at %d, left the first waits doubled %d times: want the position at that numbering, and the doubling once as before", a.d.peerNext, first.last, a.d.slow)
	}
}

// An acknowledgement that the application reads after the wait of its
// frame ended measures nothing: the application did not call Tick when
// Wake said so, and the time since the frame went out includes how late it
// is. A message goes out once and its acknowledgement, read within the
// wait, is measured. A second one goes out once, its acknowledgement is on
// its way within the wait, and the first end reads it a millisecond after
// the wait ended, with no Tick in between: the message is acknowledged, and
// the measured time and its deviation are what they were.
func TestDeliveryAcknowledgementReadAfterItsWaitMeasuresNothing(t *testing.T) {
	h := newDeliveryByHand(t, 618, 2*time.Second)
	a, b := h.a, h.b
	ackDelay := b.d.opts.AckDelay
	h.opens(0)
	a.d.ackTime, a.d.ackDev, a.d.slow = 0, 0, 0
	// answered has the first end send one message and the peer's
	// acknowledgement of it caught, and returns the message.
	answered := func() *deliveryMessage {
		t.Helper()
		h.caught = [2][][]byte{}
		h.offer(0)
		m := a.d.queue[0]
		h.pass(1)
		h.advance(ackDelay + 10*time.Millisecond)
		if len(h.caught[0]) == 0 || m.sends != 1 || !h.now.Before(m.at) {
			t.Fatalf("the peer sent %d frames, and the message went out %d times and waits until %v with the clock at %v: want an acknowledgement within the wait of a message that went out once",
				len(h.caught[0]), m.sends, m.at.UnixNano(), h.now.UnixNano())
		}
		return m
	}
	answered()
	h.pass(0)
	if len(a.d.queue) != 0 || a.d.ackTime == 0 {
		t.Fatalf("an acknowledgement read within the wait left %d messages held and a measured time of %v: want none held, and the time measured", len(a.d.queue), a.d.ackTime)
	}
	took, deviation := a.d.ackTime, a.d.ackDev
	m := answered()
	h.now = m.at.Add(time.Millisecond)
	if wake := a.d.Wake(); wake.IsZero() || wake.After(m.at) {
		t.Fatalf("Wake reports %v with the message's wait ending at %v: want a Tick due when the wait ended", wake.UnixNano(), m.at.UnixNano())
	}
	h.pass(0)
	if len(a.d.queue) != 0 || m.sends != 1 || a.d.ackTime != took || a.d.ackDev != deviation {
		t.Fatalf("an acknowledgement read a millisecond after the wait ended left %d messages held, the message out %d times, a time of %v and a deviation of %v: want none held, once, and %v and %v as before",
			len(a.d.queue), m.sends, a.d.ackTime, a.d.ackDev, took, deviation)
	}
}
