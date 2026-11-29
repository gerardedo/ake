// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"regexp"
	"strconv"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// newOptionsLink returns a Link of the net's first end made with the given
// Channel options, which the net does not operate.
func newOptionsLink(t *testing.T, n *deliveryNet, channel record.ChannelOptions) *record.Link {
	t.Helper()
	link, err := record.NewLink(record.LinkOptions{
		Driver:  record.DriverOptions{ResendInterval: DriverResendInterval, RekeyTimeout: DriverRekeyTimeout, AAD: n.aad},
		Channel: channel,
		Local:   n.ends[0].party.PublicIdentity(),
		Peer:    n.ends[1].party.PublicIdentity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(link.Zero)
	return link
}

// A Delivery counts with the MaxSkip and the ReplayWindow its Link was made
// with, which the Link's status reports. Zero in DeliveryOptions, for either,
// means the Link's, and NewDelivery refuses every other value that is not
// the Link's with ake.ErrUsage: a higher one, a lower one, and the two that
// are another Link's defaults. That holds over Links made with the default
// Channel options and with others, and the Deliveries made with zero deliver
// over each.
func TestNewDeliveryCountsWithItsLinksLimitsAndRefusesOthers(t *testing.T) {
	for name, c := range map[string]struct {
		channel         record.ChannelOptions
		maxSkip, window uint
	}{
		"the default Channel options":         {record.ChannelOptions{}, record.DefaultReplayWindow, record.DefaultReplayWindow},
		"a replay window of 128":              {record.ChannelOptions{ReplayWindow: 128}, record.DefaultReplayWindow, 128},
		"a MaxSkip of 128 in a window of 256": {record.ChannelOptions{MaxSkip: 128, ReplayWindow: 256}, 128, 256},
	} {
		t.Run(name, func(t *testing.T) {
			n := newDeliveryNet(t, 9401, DeliveryOptions{}, deliveryEvenPath)
			n.channel = c.channel
			n.traffic(2*time.Second, [2]int{10, 10}, nil)
			n.drain(time.Minute, "messages over Deliveries made with zero for the Link's limits")
			link := n.ends[0].link
			if st := link.Status(); st.MaxSkip != c.maxSkip || st.ReplayWindow != c.window {
				t.Fatalf("the Link reports a MaxSkip of %d and a ReplayWindow of %d, want %d and %d", st.MaxSkip, st.ReplayWindow, c.maxSkip, c.window)
			}
			for _, e := range n.ends {
				if e.d.maxSkip != uint64(c.maxSkip) || e.d.window != uint64(c.window) || e.d.inFlight != int(c.maxSkip/4) {
					t.Errorf("a Delivery made with zero for both counts with a MaxSkip of %d, a ReplayWindow of %d and %d messages in flight: want the Link's %d and %d, and a quarter of the first",
						e.d.maxSkip, e.d.window, e.d.inFlight, c.maxSkip, c.window)
				}
			}
			for _, opts := range []DeliveryOptions{
				{MaxSkip: c.maxSkip}, {ReplayWindow: c.window}, {MaxSkip: c.maxSkip, ReplayWindow: c.window},
			} {
				d, err := NewDelivery(link, opts)
				if err != nil {
					t.Errorf("NewDelivery with a MaxSkip of %d and a ReplayWindow of %d over a Link with %d and %d: %v", opts.MaxSkip, opts.ReplayWindow, c.maxSkip, c.window, err)
					continue
				}
				if d.maxSkip != uint64(c.maxSkip) || d.window != uint64(c.window) || d.opts.MaxSkip != c.maxSkip || d.opts.ReplayWindow != c.window {
					t.Errorf("NewDelivery with a MaxSkip of %d and a ReplayWindow of %d counts with %d and %d, want the Link's %d and %d", opts.MaxSkip, opts.ReplayWindow, d.maxSkip, d.window, c.maxSkip, c.window)
				}
			}
			for _, opts := range []DeliveryOptions{
				{MaxSkip: c.maxSkip + 1}, {MaxSkip: c.maxSkip - 1}, {MaxSkip: 8}, {MaxSkip: 1},
				{ReplayWindow: c.window + 1}, {ReplayWindow: c.window - 1},
				{MaxSkip: c.maxSkip, ReplayWindow: c.window + 1}, {MaxSkip: c.maxSkip + 1, ReplayWindow: c.window},
				{MaxSkip: 4 * c.maxSkip, ReplayWindow: 4 * c.window},
				{MaxSkip: 2 * record.DefaultReplayWindow, ReplayWindow: 2 * record.DefaultReplayWindow},
			} {
				if d, err := NewDelivery(link, opts); !errors.Is(err, ake.ErrUsage) || d != nil {
					t.Errorf("NewDelivery with a MaxSkip of %d and a ReplayWindow of %d over a Link with %d and %d = a Delivery %v, %v; want none and ErrUsage",
						opts.MaxSkip, opts.ReplayWindow, c.maxSkip, c.window, d != nil, err)
				}
			}
		})
	}
}

// A Delivery made with a QueueLimit of zero holds as many messages waiting
// for their acknowledgement as the documentation of QueueLimit says zero
// means, and refuses the next with ErrDeliveryQueueFull, taking nothing.
// The messages wait for a channel that never comes, so none is
// acknowledged.
func TestDeliveryQueueLimitOfZeroIsTheDocumentedNumber(t *testing.T) {
	found := regexp.MustCompile(`QueueLimit is how many messages may wait for their acknowledgement, sent or not\. Zero means (\d+)\.`).
		FindAllStringSubmatch(foldedDocument(t, "delivery.go"), -1)
	if len(found) != 1 {
		t.Fatalf("delivery.go has %d sentences that say what a QueueLimit of zero means, want one", len(found))
	}
	limit, err := strconv.Atoi(found[0][1])
	if err != nil {
		t.Fatal(err)
	}
	n := newDeliveryNet(t, 9404, DeliveryOptions{}, deliveryEvenPath)
	n.cutHandshakes = true
	n.advance(time.Second)
	e := n.ends[0]
	for i := range limit {
		if _, err := e.d.Send(n.now, []byte(strconv.Itoa(i))); err != nil {
			t.Fatalf("Send of message %d of %d: %v", i+1, limit, err)
		}
	}
	if _, err := e.d.Send(n.now, []byte("one more")); !errors.Is(err, ErrDeliveryQueueFull) {
		t.Fatalf("Send with %d messages waiting = %v, want ErrDeliveryQueueFull", limit, err)
	}
	if status := e.d.Status(); status.Queued != limit {
		t.Fatalf("status %+v, want the %d messages waiting and nothing more", status, limit)
	}
}

// A Link after Zero reports no limits, and no Delivery is made over it or
// passed it: NewDelivery and SetLink return ake.ErrUsage.
func TestDeliveryRefusesALinkAfterZero(t *testing.T) {
	n := newDeliveryNet(t, 9402, DeliveryOptions{}, deliveryEvenPath)
	n.advance(5 * time.Second)
	closed := newOptionsLink(t, n, record.ChannelOptions{})
	closed.Zero()
	if d, err := NewDelivery(closed, DeliveryOptions{}); !errors.Is(err, ake.ErrUsage) || d != nil {
		t.Errorf("NewDelivery over a Link after Zero = a Delivery %v, %v; want none and ErrUsage", d != nil, err)
	}
	e := n.ends[0]
	before, link := movedOf(e.d), e.link
	if err := e.d.SetLink(closed); !errors.Is(err, ake.ErrUsage) || e.d.link != link || movedOf(e.d) != before {
		t.Errorf("SetLink with a Link after Zero = %v, the Delivery on the Link it had %v:%s\nwant ErrUsage and nothing changed", err, e.d.link == link, before.changes(movedOf(e.d)))
	}
}

// SetLink takes a Link made with the limits the Delivery counts with and
// refuses one made with others, with ake.ErrUsage. The refused call changes
// nothing: the Delivery keeps its Link and everything it counts, and goes on
// delivering.
func TestDeliverySetLinkRefusesALinkWithOtherLimits(t *testing.T) {
	n := newDeliveryNet(t, 9403, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before SetLink")
	e := n.ends[0]
	n.offer(0)
	for name, channel := range map[string]record.ChannelOptions{
		"a higher MaxSkip and ReplayWindow": {MaxSkip: 128, ReplayWindow: 256},
		"a higher ReplayWindow":             {ReplayWindow: 128},
		"a lower MaxSkip":                   {MaxSkip: 60},
	} {
		other := newOptionsLink(t, n, channel)
		before, link := movedOf(e.d), e.link
		if err := e.d.SetLink(other); !errors.Is(err, ake.ErrUsage) || e.d.link != link || movedOf(e.d) != before {
			t.Errorf("SetLink with a Link of %s = %v, the Delivery on the Link it had %v:%s\nwant ErrUsage and nothing changed", name, err, e.d.link == link, before.changes(movedOf(e.d)))
		}
	}
	n.drain(time.Minute, "a message after the refused calls")

	// A Delivery of its own, so that the net's is left on the Link the net
	// operates.
	d, err := NewDelivery(e.link, DeliveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	same := newOptionsLink(t, n, record.ChannelOptions{MaxSkip: record.DefaultReplayWindow, ReplayWindow: record.DefaultReplayWindow})
	if err := d.SetLink(same); err != nil || d.link != same {
		t.Errorf("SetLink with a Link made with the Delivery's limits = %v, the Delivery on it %v; want it taken", err, d.link == same)
	}
}

// Why NewDelivery and SetLink refuse limits that are not the Link's: a
// Delivery that counts with higher ones stops delivering for good, and no
// call returns an error. The test makes such Deliveries, which the exported
// functions refuse to, by setting the limits they count with.
//
// Both Deliveries count with a MaxSkip and a ReplayWindow of 256 over Links
// of the default 64, ten messages a second are offered each way, and the
// path is cut for two minutes. Twenty minutes after its return neither
// backlog has drained, and no message was handed over in the last ten of
// them. The Links hold the channel they had and performed no handshake, and
// no call returned an error (the schedule fails the test on one). Two
// things show it. Each end reports DeliveryUnacknowledged every StallAfter,
// as a cut path draws it. And in those ten minutes each Link refuses every
// frame of the peer's Delivery that arrives, hundreds of them, as older
// than its replay window: record.ErrTooOld in DeliveryOutput.Link.Dropped,
// and none as too far ahead. The same schedule with the Links' own limits
// drains.
func TestDeliveryCountingWithLimitsAboveItsLinksStopsDelivering(t *testing.T) {
	type result struct {
		n              *deliveryNet
		drained, kept  bool
		handedLate     uint64
		handshakes     int
		tooOld, tooFar [2]int // refusals in the last ten minutes, by end
		// Records that opened then, and those of them that were frames of a
		// Delivery sealed later than every one opened before: the output
		// does not pass on what the Link opened, so the position the
		// Delivery sends back, which such a frame moves, shows them.
		opened, deliveries [2]int
	}
	run := func(limits uint) (r result) {
		n := newDeliveryNet(t, 9400, DeliveryOptions{}, deliveryCutPath)
		r.n = n
		// The ends start, and before anything is sealed their Deliveries are
		// made to count with limits.
		n.advance(0)
		for _, e := range n.ends {
			if e.d.next != 0 || len(e.d.queue) != 0 {
				t.Fatalf("a Delivery has sealed or taken something before its limits are set: %+v", e.d.Status())
			}
			e.d.opts.MaxSkip, e.d.opts.ReplayWindow = limits, limits
			e.d.maxSkip, e.d.window, e.d.inFlight = uint64(limits), uint64(limits), int(limits/4)
		}
		late := false
		var position [2]uint64
		n.seen = func(i int, out DeliveryOutput) {
			moved := n.ends[i].d.recvNext != position[i]
			position[i] = n.ends[i].d.recvNext
			if !late {
				return
			}
			switch {
			case errors.Is(out.Link.Dropped, record.ErrTooOld):
				r.tooOld[i]++
			case errors.Is(out.Link.Dropped, record.ErrTooFarAhead):
				r.tooFar[i]++
			}
			if out.Link.Opened {
				r.opened[i]++
			}
			if moved {
				r.deliveries[i]++
			}
		}
		rate := [2]int{10, 10}
		n.traffic(10*time.Second, rate, nil)
		a, b := n.ends[0], n.ends[1]
		tag := a.link.Status().Tag
		before := a.handshakes + b.handshakes
		n.cut = [2]bool{true, true}
		n.traffic(2*time.Minute, rate, nil)
		n.cut = [2]bool{}
		healed := n.now
		var half uint64
		for !n.done() && n.now.Sub(healed) < 20*time.Minute {
			n.advance(100 * time.Millisecond)
			if n.now.Sub(healed) == 10*time.Minute {
				half, late = a.got+b.got, true
			}
		}
		r.drained, r.handedLate, r.handshakes = n.done(), a.got+b.got-half, a.handshakes+b.handshakes-before
		r.kept = a.link.Status().Up && b.link.Status().Up && a.link.Status().Tag == tag && b.link.Status().Tag == tag
		return r
	}

	if r := run(record.DefaultReplayWindow); !r.drained || r.handshakes != 0 || !r.kept {
		t.Fatalf("Deliveries that count with their Links' limits: drained %v, %d handshakes, channel kept %v, statuses %+v and %+v: want the backlog drained on the same channel",
			r.drained, r.handshakes, r.kept, r.n.ends[0].d.Status(), r.n.ends[1].d.Status())
	}

	r := run(4 * record.DefaultReplayWindow)
	a, b := r.n.ends[0], r.n.ends[1]
	t.Logf("Deliveries that count with limits of %d over Links of %d, twenty minutes after a cut of two: drained %v; handed over %d of %d and %d of %d, %d of them in the last ten minutes; %d handshakes, channel kept %v; stalls reported %d and %d; in the last ten minutes the Links refused %v frames as too old and %v as too far ahead, and opened %v records, %v of them frames of a Delivery that moved a position; statuses %+v and %+v",
		4*record.DefaultReplayWindow, record.DefaultReplayWindow, r.drained, a.got, b.sent, b.got, a.sent, r.handedLate, r.handshakes, r.kept,
		a.stalls[DeliveryUnacknowledged], b.stalls[DeliveryUnacknowledged], r.tooOld, r.tooFar, r.opened, r.deliveries, a.d.Status(), b.d.Status())
	if r.drained || r.handedLate != 0 {
		t.Errorf("the backlog drained (%v), or %d messages were handed over in the last ten minutes: the documents state that such a Delivery stops delivering", r.drained, r.handedLate)
	}
	if r.handshakes != 0 || !r.kept {
		t.Errorf("%d handshakes were performed and the channel was kept %v: the documents state that nothing replaces the channel", r.handshakes, r.kept)
	}
	// Neither end's messages are handed over, and each Link refuses the
	// frames of the peer's Delivery.
	if a.d.Status().Queued == 0 || b.d.Status().Queued == 0 {
		t.Errorf("the ends hold %d and %d messages unacknowledged: the documents state that neither backlog drains", a.d.Status().Queued, b.d.Status().Queued)
	}
	if a.stalls[DeliveryUnacknowledged] < 20 || b.stalls[DeliveryUnacknowledged] < 20 || a.stalls[DeliveryNoChannel]+b.stalls[DeliveryNoChannel] != 0 {
		t.Errorf("the ends reported %d and %d times that nothing is acknowledged, and %d times no channel: the documents state a report every StallAfter of the twenty minutes at each, and none of no channel",
			a.stalls[DeliveryUnacknowledged], b.stalls[DeliveryUnacknowledged], a.stalls[DeliveryNoChannel]+b.stalls[DeliveryNoChannel])
	}
	if min(r.tooOld[0], r.tooOld[1]) < 500 || r.tooFar != [2]int{} || r.deliveries != [2]int{} {
		t.Errorf("in the last ten minutes the Links refused %v frames as too old and %v as too far ahead, and %v frames of a Delivery opened and moved a position: the documents state hundreds at each end, none too far ahead and none opened",
			r.tooOld, r.tooFar, r.deliveries)
	}
}
