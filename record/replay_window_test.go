// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"strings"
	"testing"
)

// A receiver that skips the maximum number of records must still be able to
// open every one of them afterwards: the replay window covers ReplayWindow
// sequence numbers below the highest accepted one, so a skip of MaxSkip, which
// may equal ReplayWindow, loses nothing.
func TestMaximalSkipLeavesEverySkippedRecordRecoverable(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts ChannelOptions
		skip int
	}{
		{"defaults", ChannelOptions{}, DefaultReplayWindow},
		{"small window", ChannelOptions{ReplayWindow: 3, MaxSkip: 3}, 3},
		{"largest window", ChannelOptions{ReplayWindow: MaxReplayWindow, MaxSkip: MaxReplayWindow}, MaxReplayWindow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := testChannels(t, ChannelOptions{}, tc.opts)
			records := make([][]byte, tc.skip+1)
			for i := range records {
				var err error
				if records[i], err = a.Seal([]byte{byte(i)}, nil); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := b.Open(records[tc.skip], nil); err != nil {
				t.Fatalf("record %d, skipping %d: %v", tc.skip, tc.skip, err)
			}
			for i := 0; i < tc.skip; i++ {
				if _, err := b.Open(records[i], nil); err != nil {
					t.Fatalf("skipped record %d of %d = %v, want it recoverable", i, tc.skip, err)
				}
			}
			if _, err := b.Open(records[0], nil); !errors.Is(err, ErrReplay) {
				t.Fatalf("second open of a recovered record = %v, want ErrReplay", err)
			}
		})
	}
}

// The window edge is exact: the record ReplayWindow below the highest accepted
// one still opens, and the one below that is too old.
func TestReplayWindowCoversExactlyReplayWindowOlderRecords(t *testing.T) {
	const window = 4
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{ReplayWindow: window, MaxSkip: 1})
	records := make([][]byte, window+3)
	for i := range records {
		var err error
		if records[i], err = a.Seal([]byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Skip records 0 and 2 one at a time, then advance the highest accepted
	// sequence number to window+2 in order.
	for _, i := range []int{1, 3, 4, 5, 6} {
		if _, err := b.Open(records[i], nil); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if _, err := b.Open(records[2], nil); err != nil {
		t.Fatalf("record exactly ReplayWindow below the highest = %v, want it accepted", err)
	}
	if _, err := b.Open(records[0], nil); !errors.Is(err, ErrTooOld) {
		t.Fatalf("record below the window = %v, want ErrTooOld", err)
	}
}

// A record that has already opened is refused as a replay while it is
// within the window and as too old once it is below it, as SPEC.md section
// 10 says: the same refusal as a record below the window that never opened.
func TestOpenedRecordBelowTheWindowIsTooOld(t *testing.T) {
	const window = 4
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{ReplayWindow: window, MaxSkip: 1})
	records := make([][]byte, window+2)
	for i := range records {
		var err error
		if records[i], err = a.Seal([]byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Open(records[i], nil); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	// The highest opened is window+1: record 1 is window below it, record 0
	// one further.
	if _, err := b.Open(records[1], nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("an opened record exactly ReplayWindow below the highest = %v, want ErrReplay", err)
	}
	if _, err := b.Open(records[0], nil); !errors.Is(err, ErrTooOld) {
		t.Fatalf("an opened record below the window = %v, want ErrTooOld", err)
	}
	const sentence = "A record that has already opened is refused as a replay while h - s <= ReplayWindow, and as too old once h - s > ReplayWindow, as one that has not opened is (ErrReplay and ErrTooOld in the Go package)."
	if !strings.Contains(strings.ReplaceAll(foldDocument(t, "../SPEC.md"), "`", ""), sentence) {
		t.Errorf("SPEC.md does not say: %s", sentence)
	}
}
