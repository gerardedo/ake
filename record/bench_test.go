// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"testing"
)

var benchmarkRecord []byte

func benchmarkChannels(b *testing.B) (*Channel, *Channel) {
	return benchmarkChannelsWithOptions(b, ChannelOptions{})
}

func benchmarkChannelsWithOptions(b *testing.B, opts ChannelOptions) (*Channel, *Channel) {
	b.Helper()
	initiatorSession, responderSession := testSessions(b)
	initiator, err := NewChannel(initiatorSession, opts)
	if err != nil {
		b.Fatal(err)
	}
	responder, err := NewChannel(responderSession, opts)
	if err != nil {
		b.Fatal(err)
	}
	initiatorSession.Zero()
	responderSession.Zero()
	return initiator, responder
}

func benchmarkForgedGap(b *testing.B, gap uint, opts ChannelOptions) (*Channel, []byte) {
	b.Helper()
	sender, receiver := benchmarkChannelsWithOptions(b, opts)
	b.Cleanup(sender.Zero)
	b.Cleanup(receiver.Zero)
	var record []byte
	for sequence := uint(0); sequence <= gap; sequence++ {
		var err error
		record, err = sender.Seal(nil, nil)
		if err != nil {
			b.Fatal(err)
		}
	}
	record[len(record)-1] ^= 1
	return receiver, record
}

func BenchmarkChannelSealOpen(b *testing.B) {
	for _, size := range []int{0, 1024, 64 * 1024} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
			sender, receiver := benchmarkChannels(b)
			defer sender.Zero()
			defer receiver.Zero()
			plaintext := make([]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				record, err := sender.Seal(plaintext, nil)
				if err != nil {
					b.Fatal(err)
				}
				opened, err := receiver.Open(record, nil)
				if err != nil {
					b.Fatal(err)
				}
				benchmarkRecord = opened
			}
		})
	}
}

// BenchmarkDriverSealReceive and BenchmarkLinkSealReceive measure the same
// round as BenchmarkChannelSealOpen one and two levels up: what the Driver's
// frame kind and record type, and then the Link's channel tag and its lock,
// add to one record.
func BenchmarkDriverSealReceive(b *testing.B) {
	for _, size := range []int{0, 1024, 64 * 1024} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
			chA, chB := benchmarkChannels(b)
			opts := DriverOptions{ResendInterval: testResend, RekeyTimeout: testTimeout}
			sender, err := NewDriver(chA, opts)
			if err != nil {
				b.Fatal(err)
			}
			defer sender.Zero()
			receiver, err := NewDriver(chB, opts)
			if err != nil {
				b.Fatal(err)
			}
			defer receiver.Zero()
			plaintext := make([]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				frame, err := sender.Seal(plaintext)
				if err != nil {
					b.Fatal(err)
				}
				out, err := receiver.Receive(driverEpochStart, frame)
				if err != nil || !out.Delivered {
					b.Fatalf("delivered=%v dropped=%v: %v", out.Delivered, out.Dropped, err)
				}
				benchmarkRecord = out.Plaintext
			}
		})
	}
}

func BenchmarkLinkSealReceive(b *testing.B) {
	for _, size := range []int{0, 1024, 64 * 1024} {
		b.Run(fmt.Sprintf("bytes=%d", size), func(b *testing.B) {
			n := upLinkSim(b)
			plaintext := make([]byte, size)
			b.ReportAllocs()
			b.SetBytes(int64(size))
			for b.Loop() {
				frame, err := n.a.l.Seal(plaintext)
				if err != nil {
					b.Fatal(err)
				}
				out, err := n.b.l.Receive(n.now, frame)
				if err != nil || !out.Delivered {
					b.Fatalf("delivered=%v dropped=%v: %v", out.Delivered, out.Dropped, err)
				}
				benchmarkRecord = out.Plaintext
			}
		})
	}
}

func BenchmarkOpenForgedForwardGap(b *testing.B) {
	for _, gap := range []uint{64, MaxReplayWindow} {
		b.Run(fmt.Sprintf("gap=%d/cold", gap), func(b *testing.B) {
			receiver, record := benchmarkForgedGap(b, gap, ChannelOptions{ReplayWindow: gap, MaxSkip: gap})
			b.ReportAllocs()
			for b.Loop() {
				b.StopTimer()
				receiver.recv.clearAhead()
				b.StartTimer()
				if _, err := receiver.Open(record, nil); !errors.Is(err, ErrAuthentication) {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("gap=%d/warm", gap), func(b *testing.B) {
			receiver, record := benchmarkForgedGap(b, gap, ChannelOptions{ReplayWindow: gap, MaxSkip: gap})
			if _, err := receiver.Open(record, nil); !errors.Is(err, ErrAuthentication) {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := receiver.Open(record, nil); !errors.Is(err, ErrAuthentication) {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("gap=4096/default-reject", func(b *testing.B) {
		receiver, record := benchmarkForgedGap(b, MaxReplayWindow, ChannelOptions{ReplayWindow: MaxReplayWindow})
		b.ReportAllocs()
		for b.Loop() {
			if _, err := receiver.Open(record, nil); !errors.Is(err, ErrTooFarAhead) {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkOpenFullReplayWindowAdvance(b *testing.B) {
	const window = MaxReplayWindow
	sender, receiver := benchmarkChannelsWithOptions(b, ChannelOptions{ReplayWindow: window, MaxSkip: window})
	records := make([][]byte, window+1)
	for i := range records {
		records[i], _ = sender.Seal([]byte("message"), nil)
	}
	if _, err := receiver.Open(records[window-1], nil); err != nil {
		b.Fatal(err)
	}
	template := receiver.recv
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		b.StopTimer()
		receiver.recv = template
		// Open erases skipped keys through their pointers, so each iteration
		// gets its own copies and the template's stay intact.
		receiver.recv.skipped = make(map[uint64]*[32]byte, len(template.skipped))
		for sequence, key := range template.skipped {
			copied := *key
			receiver.recv.skipped[sequence] = &copied
		}
		receiver.recv.replaySeen.bits = append([]uint64(nil), template.replaySeen.bits...)
		b.StartTimer()
		if _, err := receiver.Open(records[window], nil); err != nil {
			b.Fatal(err)
		}
	}
}
