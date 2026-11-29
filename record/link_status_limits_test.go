// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
)

// LinkStatus reports the MaxSkip and the ReplayWindow every channel of the
// Link is built with: the Channel options of the Link's options, with their
// defaults where the options have zero. Both ends report the same two
// values, and each reports them unchanged before it holds a channel, on its
// first channel and on the channel that replaces it. A Link after Zero, and
// a nil one, report the zero status.
//
// The values are the ones the channels enforce, which the test checks on
// the channel that replaced the first: of records the first end seals and
// the second is handed out of order, the one exactly MaxSkip past the next
// expected opens and the one after it is refused as too far ahead; and once
// the highest opened is ReplayWindow+1 past the first of them, that first
// one is refused as too old and the one after it, exactly ReplayWindow
// below, opens.
func TestLinkStatusReportsTheMaxSkipAndReplayWindowOfItsChannels(t *testing.T) {
	for name, c := range map[string]struct {
		channel         ChannelOptions
		maxSkip, window uint
	}{
		"the default Channel options":          {ChannelOptions{}, DefaultReplayWindow, DefaultReplayWindow},
		"a replay window of 128":               {ChannelOptions{ReplayWindow: 128}, DefaultReplayWindow, 128},
		"a replay window of 60":                {ChannelOptions{ReplayWindow: 60}, 60, 60},
		"a MaxSkip of 128 in a window of 256":  {ChannelOptions{MaxSkip: 128, ReplayWindow: 256}, 128, 256},
		"a MaxSkip of 64 in the widest window": {ChannelOptions{MaxSkip: 64, ReplayWindow: MaxReplayWindow}, 64, MaxReplayWindow},
	} {
		t.Run(name, func(t *testing.T) {
			n := newLinkSim(t)
			ends := []*simEnd{n.a, n.b}
			for _, e := range ends {
				e.options = func(opts LinkOptions) LinkOptions {
					opts.Channel = c.channel
					return opts
				}
			}
			check := func(when string, up bool) {
				t.Helper()
				for _, e := range ends {
					s := e.l.Status()
					if s.Up != up {
						t.Fatalf("%s: %s holds a channel %v, want %v", when, e.name, s.Up, up)
					}
					if s.MaxSkip != c.maxSkip || s.ReplayWindow != c.window {
						t.Errorf("%s: %s reports a MaxSkip of %d and a ReplayWindow of %d, want %d and %d", when, e.name, s.MaxSkip, s.ReplayWindow, c.maxSkip, c.window)
					}
				}
			}
			n.start()
			check("before the first channel", false)
			n.settleWithin("the first channel", linkTimeout)
			check("on the first channel", true)
			first := n.a.l.Status().Tag
			n.run(linkTimeout)
			n.rebuild(n.a)
			n.settleWithin("the channel in its place", 4*linkTimeout)
			if tag := n.a.l.Status().Tag; tag == first || n.b.l.Status().Tag != tag {
				t.Fatalf("the rebuild left the ends on channels %s and %s, and the one before was %s: want both on a new one", tag, n.b.l.Status().Tag, first)
			}
			check("on the channel that replaced the first", true)

			// The first end seals ReplayWindow+2 records, numbered from the
			// one the second end expects next, and the second is handed
			// them by index.
			maxSkip, window := int(c.maxSkip), int(c.window)
			records := make([][]byte, window+2)
			for i := range records {
				frame, err := n.a.l.Seal([]byte("a record"))
				if err != nil {
					t.Fatal(err)
				}
				records[i] = frame
			}
			hand := func(i int) LinkOutput {
				t.Helper()
				out, err := n.b.l.Receive(n.now, records[i])
				if err != nil {
					t.Fatal(err)
				}
				return out
			}
			if out := hand(maxSkip + 1); !errors.Is(out.Dropped, ErrTooFarAhead) || out.Opened {
				t.Fatalf("the record %d past the one expected next: opened %v, dropped %v; want it refused as too far ahead with a MaxSkip of %d", maxSkip+1, out.Opened, out.Dropped, maxSkip)
			}
			if out := hand(maxSkip); !out.Opened || out.Dropped != nil {
				t.Fatalf("the record %d past the one expected next: opened %v, dropped %v; want it opened with a MaxSkip of %d", maxSkip, out.Opened, out.Dropped, maxSkip)
			}
			// On to the last record, in steps the channel accepts.
			for at := maxSkip; at < window+1; {
				at = min(at+1+maxSkip, window+1)
				if out := hand(at); !out.Opened {
					t.Fatalf("record %d, within MaxSkip of the one expected next: opened %v, dropped %v", at, out.Opened, out.Dropped)
				}
			}
			if out := hand(0); !errors.Is(out.Dropped, ErrTooOld) || out.Opened {
				t.Fatalf("the record %d below the highest opened: opened %v, dropped %v; want it refused as too old with a ReplayWindow of %d", window+1, out.Opened, out.Dropped, window)
			}
			if out := hand(1); !out.Opened || out.Dropped != nil {
				t.Fatalf("the record %d below the highest opened: opened %v, dropped %v; want it opened with a ReplayWindow of %d", window, out.Opened, out.Dropped, window)
			}
			check("after the records", true)

			for _, e := range ends {
				e.l.Zero()
				if s := e.l.Status(); s != (LinkStatus{}) {
					t.Errorf("%s after Zero reports %+v, want the zero status", e.name, s)
				}
			}
			if s := (*Link)(nil).Status(); s != (LinkStatus{}) {
				t.Errorf("a nil Link reports %+v, want the zero status", s)
			}
		})
	}
}
