// SPDX-License-Identifier: Apache-2.0

// Every platform but those whose int is 32 bits (seal_size_32bit_test.go):
// there an int holds more than GCM's bound.

//go:build !(386 || arm || mips || mipsle)

package record

import (
	"encoding/binary"
	"errors"
	"strconv"
	"testing"
	"time"

	"edo.dev/ake"
)

// On a 64-bit platform the bound that applies is GCM's: a plaintext one byte
// longer than one AES-GCM encryption carries is refused with ake.ErrUsage by
// Channel.Seal before anything is derived, and so is one of exactly that
// length by a Driver and by a Link, whose record type takes a byte of it.
// The slices are of a fake length: nothing reads their bytes.
func TestSealRefusesMoreThanOneGCMEncryptionOnA64BitPlatform(t *testing.T) {
	if strconv.IntSize != 64 {
		t.Fatalf("built for a 64-bit platform, and an int holds %d bits", strconv.IntSize)
	}
	fake := func(n uint64) []byte { return fakeLength(t, int(n)) }
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	p, err := sealOutcome(func() error { _, err := a.Seal(fake(gcmMaxPlaintext+1), nil); return err })
	if p != "" || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Channel.Seal of %d bytes: error %v, panic %q; want an error wrapping ake.ErrUsage", gcmMaxPlaintext+1, err, p)
	}
	record, err := a.Seal([]byte("next"), nil)
	if err != nil {
		t.Fatalf("Channel.Seal after the refusal: %v", err)
	}
	if seq := binary.BigEndian.Uint64(record[6:HeaderSize]); seq != 0 {
		t.Fatalf("the record after the refusal has sequence number %d, want 0: the refusal derived nothing", seq)
	}
	if got, err := b.Open(record, nil); err != nil || string(got) != "next" {
		t.Fatalf("the record after the refusal opens as %q, %v", got, err)
	}
	// A Driver refuses the size in any state, so on one that is zeroed a
	// Driver that did not check it would answer ErrClosed, and copy nothing.
	c, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	d, err := NewDriver(c, DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	d.Zero()
	p, err = sealOutcome(func() error { _, err := d.Seal(fake(gcmMaxPlaintext)); return err })
	if p != "" || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Driver.Seal of %d bytes: error %v, panic %q; want an error wrapping ake.ErrUsage", gcmMaxPlaintext, err, p)
	}
	// On a Link that holds no channel the size is refused first, so a Link
	// that did not check it would answer ErrNoChannel.
	p, err = sealOutcome(func() error { _, _, err := channelLessLink(t).SealNumbered(fake(gcmMaxPlaintext)); return err })
	if p != "" || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Link.SealNumbered of %d bytes: error %v, panic %q; want an error wrapping ake.ErrUsage", gcmMaxPlaintext, err, p)
	}
	// A Link refuses the size in any state, as a Driver does: a zeroed one
	// refuses the plaintext one byte too long with ake.ErrUsage, and the
	// longest it would carry with ErrClosed.
	zeroed := upLinkSim(t).a.l
	zeroed.Zero()
	p, err = sealOutcome(func() error { _, err := zeroed.Seal(fake(gcmMaxPlaintext)); return err })
	if p != "" || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Seal of %d bytes on a zeroed Link: error %v, panic %q; want an error wrapping ake.ErrUsage", gcmMaxPlaintext, err, p)
	}
	p, err = sealOutcome(func() error { _, err := zeroed.Seal(fake(gcmMaxPlaintext - 1)); return err })
	if p != "" || !errors.Is(err, ErrClosed) {
		t.Fatalf("Seal of %d bytes on a zeroed Link: error %v, panic %q; want ErrClosed", gcmMaxPlaintext-1, err, p)
	}
}
