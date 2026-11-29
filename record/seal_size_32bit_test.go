// SPDX-License-Identifier: Apache-2.0

// The GOARCH values of the platforms whose int is 32 bits: only there is the
// bound of an int below GCM's.

//go:build 386 || arm || mips || mipsle

package record

import (
	"encoding/binary"
	"errors"
	"math"
	"strconv"
	"testing"
	"time"

	"edo.dev/ake"
)

// On a 32-bit platform a plaintext whose length an int holds but whose
// frame it does not is refused with ake.ErrUsage by every Seal, before
// anything is derived: the Channel seals its next record at the sequence
// number it would have used, and the Driver and the Link go on sealing. The
// slices are of a fake length: nothing reads their bytes.
func TestSealRefusesAPlaintextItsFrameCannotHoldOnA32BitPlatform(t *testing.T) {
	if strconv.IntSize != 32 {
		t.Fatalf("built for a 32-bit platform, and an int holds %d bits", strconv.IntSize)
	}
	fake := func(n int) []byte { return fakeLength(t, n) }
	refused := func(what string, err error, panicked string) {
		t.Helper()
		if panicked != "" || !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s: error %v, panic %q; want an error wrapping ake.ErrUsage", what, err, panicked)
		}
	}

	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	p, err := sealOutcome(func() error { _, err := a.Seal(fake(math.MaxInt-41), nil); return err })
	refused("Channel.Seal of the largest int less 41 bytes", err, p)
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

	c, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	d, err := NewDriver(c, DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p, err = sealOutcome(func() error { _, err := d.Seal(fake(math.MaxInt)); return err })
	refused("Driver.Seal of the largest int", err, p)
	if _, err := d.Seal([]byte("after")); err != nil {
		t.Fatalf("Driver.Seal after the refusal: %v", err)
	}
	// The Driver's exact bound, its record type counted: a zeroed Driver
	// checks the size first, so it refuses the plaintext one byte longer
	// than its frame can hold with ake.ErrUsage, and the longest it would
	// carry with ErrClosed.
	d.Zero()
	p, err = sealOutcome(func() error { _, err := d.Seal(fake(math.MaxInt - 43)); return err })
	refused("Driver.Seal of the largest int less 43 bytes, on a zeroed Driver", err, p)
	p, err = sealOutcome(func() error { _, err := d.Seal(fake(math.MaxInt - 44)); return err })
	if p != "" || !errors.Is(err, ErrClosed) {
		t.Errorf("Driver.Seal of the largest int less 44 bytes, on a zeroed Driver: error %v, panic %q; want ErrClosed", err, p)
	}

	n := upLinkSim(t)
	l := n.a.l
	p, err = sealOutcome(func() error { _, err := l.Seal(fake(math.MaxInt)); return err })
	refused("Link.Seal of the largest int", err, p)
	if _, err := l.Seal([]byte("after")); err != nil {
		t.Fatalf("Link.Seal after the refusal: %v", err)
	}
	// The Link's own bound, which the Driver's leaves room past: on a Link
	// that holds no channel the size is refused first, so a Link that did
	// not check it would answer ErrNoChannel and allocate nothing.
	p, err = sealOutcome(func() error { _, _, err := channelLessLink(t).SealNumbered(fake(math.MaxInt - 51)); return err })
	refused("Link.SealNumbered of the largest int less 51 bytes", err, p)
	// A zeroed Link checks the size first as well.
	l.Zero()
	p, err = sealOutcome(func() error { _, err := l.Seal(fake(math.MaxInt - 51)); return err })
	refused("Link.Seal of the largest int less 51 bytes, on a zeroed Link", err, p)
	p, err = sealOutcome(func() error { _, err := l.Seal(fake(math.MaxInt - 52)); return err })
	if p != "" || !errors.Is(err, ErrClosed) {
		t.Errorf("Link.Seal of the largest int less 52 bytes, on a zeroed Link: error %v, panic %q; want ErrClosed", err, p)
	}
}
