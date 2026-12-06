// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"slices"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// The Tick of a Link that closes it because its request numbers are used up
// returns, with ErrExhausted, the events and the loss count the Link had not
// reported yet, and no later call reports them. A Delivery's Tick passes on
// what its Link's Tick returned with an error, in DeliveryOutput.Link, and
// does nothing of its own then: it reports no stall and sends nothing,
// although a message waits unacknowledged, its stall is due and its frame is
// due again, as the Tick after it shows. A Link gets to ErrExhausted only
// after 2^64-1 requests, so the test has the Link's Tick return what it
// returns then.
func TestDeliveryTickKeepsTheLinksReportsAtExhaustion(t *testing.T) {
	pair := newWakePair(t, true)
	d, err := NewDelivery(pair.first.link, DeliveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	now := pair.now
	// A message that nothing acknowledges: at late its stall is due and its
	// frame is due again.
	sent, err := d.Send(now, []byte("waits unacknowledged"))
	if err != nil || len(sent.Send) == 0 || sent.SealError != nil {
		t.Fatalf("Send = %d frames, seal error %v, %v", len(sent.Send), sent.SealError, err)
	}
	late := d.stallAt
	if !late.After(now) {
		t.Fatalf("the stall of the queued message is due at %v, not after %v", late, now)
	}
	stallAt, seen := d.stallAt, d.now

	tick := linkTick
	t.Cleanup(func() { linkTick = tick })
	for name, c := range map[string]struct {
		last record.LinkOutput
		err  error
	}{
		"exhausted":                       {record.LinkOutput{Events: []record.LinkEvent{record.LinkRekeyAborted, record.LinkDown}, Lost: 7}, record.ErrExhausted},
		"any other error, with an output": {record.LinkOutput{Events: []record.LinkEvent{record.LinkStalled}, Lost: 2}, record.ErrClosed},
	} {
		linkTick = func(*record.Link, time.Time) (record.LinkOutput, error) { return c.last, c.err }
		out, err := d.Tick(late)
		if !errors.Is(err, c.err) {
			t.Fatalf("%s: Tick = %v, want %v", name, err, c.err)
		}
		if !slices.Equal(out.Link.Events, c.last.Events) || out.Link.Lost != c.last.Lost {
			t.Fatalf("%s: Tick passes on events %v and a loss count of %d, want what the Link returned, %v and %d",
				name, out.Link.Events, out.Link.Lost, c.last.Events, c.last.Lost)
		}
		if len(out.Send) != 0 || len(out.Delivered) != 0 || out.SealError != nil || out.Stalled != DeliveryNotStalled {
			t.Fatalf("%s: Tick returned more than the Link's output: %d frames, %d messages, seal error %v, stall %v",
				name, len(out.Send), len(out.Delivered), out.SealError, out.Stalled)
		}
		if !d.stallAt.Equal(stallAt) || !d.now.Equal(seen) {
			t.Fatalf("%s: the failed Tick moved the Delivery: stall due %v, was %v; time seen %v, was %v", name, d.stallAt, stallAt, d.now, seen)
		}
	}

	// The same Tick over a Link that works reports the stall and sends the
	// frame again: the failed ones had both to leave alone.
	linkTick = tick
	out, err := d.Tick(late)
	if err != nil || out.Stalled == DeliveryNotStalled || len(out.Send) == 0 {
		t.Fatalf("the Tick at %v over a working Link: stall %v, %d frames, %v; want the stall reported and the frame sent again", late, out.Stalled, len(out.Send), err)
	}
}
