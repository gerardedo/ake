// SPDX-License-Identifier: Apache-2.0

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

// aadBoundShorts returns what the documents take off 2^32 for each bound of
// recordAADBounds where an int has 64 bits, and off 2^31 where it has 32:
// of a Channel's aad, of a Driver's AAD and of a Link's AAD.
func aadBoundShorts() (wide, narrow [3]int) {
	short := func(maxInt, power uint64) (out [3]int) {
		channel, driver, link := recordAADBounds(maxInt)
		for i, bound := range []uint64{channel, driver, link} {
			out[i] = int(power - bound)
		}
		return out
	}
	return short(math.MaxInt64, 1<<32), short(math.MaxInt32, 1<<31)
}

// The longest associated data each layer takes is what the layer below it
// takes less what the layer adds, and what each adds is what its framing
// writes around an empty value: the record's label and header around a
// Channel's aad, the Driver's label before its AAD, and a Link's label and
// options digest around its AAD. A Channel's aad is a field of ake.BuildAAD
// whose encoding an int holds. The bounds are those the documents state,
// 2^32 - 1, 2^32 - 29 and 2^32 - 115 bytes where an int has 64 bits and
// 2^31 - 44, 2^31 - 72 and 2^31 - 158 where it has 32, and this platform's
// are the ones of its int.
func TestEachLayersAADBoundIsTheOneBelowLessItsFraming(t *testing.T) {
	var h [HeaderSize]byte
	channelFraming, err := effectiveAAD(h[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	driverFraming, err := ake.BuildAAD([]byte(driverAADLabel), nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := LinkOptions{}.Digest()
	linkFraming, err := ake.BuildAAD([]byte(linkOptionsLabel), nil, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what   string
		framed int
		bound  int
	}{
		{"effectiveAAD", len(channelFraming), channelAADFraming},
		{"NewDriver", len(driverFraming), driverAADFraming},
		{"NewLink", len(linkFraming), linkAADFraming},
	} {
		if c.framed != c.bound {
			t.Errorf("%s frames an empty value in %d bytes, and the bounds count %d", c.what, c.framed, c.bound)
		}
	}
	for _, c := range []struct {
		maxInt                uint64
		channel, driver, link uint64
	}{
		{math.MaxInt64, 1<<32 - 1, 1<<32 - 29, 1<<32 - 115},
		{math.MaxInt32, 1<<31 - 44, 1<<31 - 72, 1<<31 - 158},
	} {
		channel, driver, link := recordAADBounds(c.maxInt)
		if channel != c.channel || driver != c.driver || link != c.link {
			t.Errorf("where an int holds at most %d the bounds are %d, %d and %d, and the documents state %d, %d and %d", c.maxInt, channel, driver, link, c.channel, c.driver, c.link)
		}
		if channel != min(maxAADField, c.maxInt-uint64(len(channelFraming))) {
			t.Errorf("where an int holds at most %d a Channel takes an aad of %d bytes, and ake.BuildAAD a field of %d whose encoding is a length", c.maxInt, channel, min(maxAADField, c.maxInt-uint64(len(channelFraming))))
		}
		if driver+uint64(len(driverFraming)) != channel || link+uint64(len(linkFraming)) != driver {
			t.Errorf("where an int holds at most %d the framed AAD of the longest a Driver takes is %d bytes and the aad a Channel takes %d; that of the longest a Link takes %d and the AAD a Driver takes %d", c.maxInt, driver+uint64(len(driverFraming)), channel, link+uint64(len(linkFraming)), driver)
		}
	}
	here := map[int][3]uint64{64: {1<<32 - 1, 1<<32 - 29, 1<<32 - 115}, 32: {1<<31 - 44, 1<<31 - 72, 1<<31 - 158}}[strconv.IntSize]
	if [3]uint64{maxChannelAAD, maxDriverAAD, maxLinkAAD} != here {
		t.Errorf("on a %d-bit platform the bounds are %d, %d and %d, want %v", strconv.IntSize, maxChannelAAD, maxDriverAAD, maxLinkAAD, here)
	}
}

// Channel.Seal refuses an aad one byte longer than its bound with an error
// wrapping ake.ErrUsage, after the plaintext's bound, ErrClosed and
// ErrExhausted, and leaves the Channel as it was: the next record is
// sequence zero and opens. Channel.Open refuses that aad after the replay
// check, and the replay window is as it was: the record opens afterwards.
// The aad is never read. Seal's and Open's documentation say so.
func TestChannelRefusesAnAADLongerThanItFramesAndStaysAsItWas(t *testing.T) {
	long := fakeLength(t, int(maxChannelAAD+1))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	if rec, err := a.Seal([]byte("refused"), long); rec != nil || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Seal with an aad of %d bytes: a record %v, %v; want ErrUsage", maxChannelAAD+1, rec != nil, err)
	}
	if next, err := a.NextSequence(); err != nil || next != 0 {
		t.Fatalf("after the refusal the next sequence is %d, %v; want 0", next, err)
	}
	rec, err := a.Seal([]byte("after"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	if pos := recordPosition(ChannelTag{}, append([]byte{frameRecord}, rec...)); pos.Sequence != 0 {
		t.Errorf("the record sealed after the refusal is sequence %d, want 0", pos.Sequence)
	}
	if _, err := b.Open(rec, long); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Open with an aad of %d bytes: %v; want ErrUsage", maxChannelAAD+1, err)
	}
	if pt, err := b.Open(rec, []byte("aad")); err != nil || string(pt) != "after" {
		t.Fatalf("Open after the refused aad: %q, %v", pt, err)
	}
	// Open's replay check comes first.
	if _, err := b.Open(rec, long); !errors.Is(err, ErrReplay) {
		t.Errorf("Open of a record already opened, with an aad of %d bytes: %v; want ErrReplay", maxChannelAAD+1, err)
	}
	// Seal's refusals of the plaintext's bound and of the Channel's state
	// come first.
	if longest := min(uint64(math.MaxInt-recordOverhead), gcmMaxPlaintext); longest < math.MaxInt {
		if _, err := a.Seal(fakeLength(t, int(longest+1)), long); !errors.Is(err, errTooLarge) {
			t.Errorf("Seal of a plaintext of %d bytes with an aad of %d bytes: %v; want the plaintext's refusal", longest+1, maxChannelAAD+1, err)
		}
	}
	exhausted, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	exhausted.sendSeq = math.MaxUint64
	if _, err := exhausted.Seal(nil, long); !errors.Is(err, ErrExhausted) {
		t.Errorf("Seal on an exhausted Channel with an aad of %d bytes: %v; want ErrExhausted", maxChannelAAD+1, err)
	}
	closed, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	closed.Zero()
	if _, err := closed.Seal(nil, long); !errors.Is(err, ErrClosed) {
		t.Errorf("Seal on a zeroed Channel with an aad of %d bytes: %v; want ErrClosed", maxChannelAAD+1, err)
	}

	wide, narrow := aadBoundShorts()
	checkStatedNumbers(t, "record.go", foldDocument(t, "record.go"), []statedNumber{
		{
			`An aad longer than ake\.BuildAAD accepts as a field after the record's label and header, 2\^(\d+) - (\d+) bytes, or on a (\d+)-bit platform 2\^(\d+) - (\d+) bytes, ` +
				`beyond which what the record is sealed under is longer than an int holds, returns an error wrapping ake\.ErrUsage\. ` +
				`Seal returns it after the plaintext's bound, ErrClosed and ErrExhausted, and before anything is derived; the Channel is unchanged\.`,
			[]string{"32", decimal(wide[0]), "32", "31", decimal(narrow[0])},
		},
	})
}

// Channel.Open refuses an aad longer than Seal accepts only after every
// other refusal its documentation names before it: given that aad, a
// zeroed Channel, a record too short or of another version, of the wrong
// direction, of another epoch, of an epoch whose grace is used up, numbered
// 2^64 - 1, already opened, older than the replay window, and under
// StrictOrder already opened or out of order, each returns its own error and
// not ake.ErrUsage. The documentation names them in the order Open checks
// them.
func TestChannelOpenRefusesAnOverlongAADAfterItsOtherRefusals(t *testing.T) {
	long := fakeLength(t, int(maxChannelAAD+1))
	pair := func(opts ChannelOptions) (*Channel, *Channel, []byte) {
		a, b := testChannels(t, opts, opts)
		rec, err := a.Seal([]byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return a, b, rec
	}
	edited := func(rec []byte, edit func(h []byte)) []byte {
		out := append([]byte(nil), rec...)
		edit(out[:HeaderSize])
		return out
	}
	open := func(what string, c *Channel, rec []byte, want error) {
		t.Helper()
		if _, err := c.Open(rec, long); !errors.Is(err, want) || errors.Is(err, ake.ErrUsage) {
			t.Errorf("Open of %s with an aad of %d bytes: %v; want %v", what, maxChannelAAD+1, err, want)
		}
	}

	_, closed, rec := pair(ChannelOptions{})
	closed.Zero()
	open("a record on a zeroed Channel", closed, rec, ErrClosed)

	a, b, rec := pair(ChannelOptions{})
	open("a record one byte too short", b, rec[:recordOverhead-1], ErrMalformed)
	open("a record of another version", b, edited(rec, func(h []byte) { h[0]++ }), ErrMalformed)
	open("the Channel's own record", a, rec, ErrWrongDirection)
	open("a record of another epoch", b, edited(rec, func(h []byte) { h[5] ^= 1 }), ErrEpoch)
	open("a record numbered 2^64 - 1", b, edited(rec, func(h []byte) { binary.BigEndian.PutUint64(h[6:14], math.MaxUint64) }), ErrExhausted)
	if _, err := b.Open(rec, nil); err != nil {
		t.Fatal(err)
	}
	open("a record already opened", b, rec, ErrReplay)

	_, stalled, rec := pair(ChannelOptions{})
	stalled.graceLive = true
	stalled.oldSinceActivate = stalled.rekeyGrace
	open("a record of an epoch whose grace is used up", stalled, rec, ErrRekeyStalled)

	a, b = testChannels(t, ChannelOptions{}, ChannelOptions{})
	var recs [][]byte
	for range DefaultReplayWindow + 2 {
		rec, err := a.Seal([]byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	for _, rec := range recs[1:] {
		if _, err := b.Open(rec, nil); err != nil {
			t.Fatal(err)
		}
	}
	open("a record older than the replay window", b, recs[0], ErrTooOld)

	strict := ChannelOptions{StrictOrder: true}
	a, b, first := pair(strict)
	second, err := a.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	open("a record out of order under StrictOrder", b, second, ErrOutOfOrder)
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	open("a record already opened under StrictOrder", b, first, ErrReplay)

	checkStatedNumbers(t, "record.go", foldDocument(t, "record.go"), []statedNumber{
		{`An aad longer than Seal accepts returns an error wrapping ake\.ErrUsage\. ` +
			`Open returns it only for a record that none of ErrClosed, ErrMalformed, ErrWrongDirection, ErrEpoch, ErrRekeyStalled, ErrExhausted and the replay check ` +
			`\(ErrReplay and ErrTooOld, or under StrictOrder ErrReplay and ErrOutOfOrder\) refuses first, and before any key is derived; the replay window is unchanged\.`, nil},
	})
}

// The length checks of NewDriver and NewLink take an AAD of their bound
// and of one byte less, and refuse one of a byte more. NewDriver, given a
// zeroed channel, passes an AAD of its bound on without reading it and
// reports ErrClosed, and refuses one of a byte more with ake.ErrUsage.
func TestAADLengthChecksTakeTheBoundAndRefuseOneByteMore(t *testing.T) {
	for _, c := range []struct {
		what     string
		tooLong  func(int) bool
		boundary uint64
	}{
		{"NewDriver", driverAADTooLong, maxDriverAAD},
		{"NewLink", linkAADTooLong, maxLinkAAD},
	} {
		for _, n := range []uint64{c.boundary - 1, c.boundary, c.boundary + 1} {
			if got, want := c.tooLong(int(n)), n > c.boundary; got != want {
				t.Errorf("%s: an AAD of %d bytes, the bound %+d: refused by its length %v, want %v", c.what, n, int64(n-c.boundary), got, want)
			}
		}
	}
	opts := DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second}
	for _, n := range []uint64{maxDriverAAD, maxDriverAAD + 1} {
		closed, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
		closed.Zero()
		opts.AAD = fakeLength(t, int(n))
		d, err := NewDriver(closed, opts)
		want, other := ErrClosed, ake.ErrUsage
		if n > maxDriverAAD {
			want, other = other, want
		}
		if d != nil || !errors.Is(err, want) || errors.Is(err, other) {
			t.Errorf("NewDriver on a zeroed channel with an AAD of %d bytes: a Driver %v, %v; want %v", n, d != nil, err, want)
		}
	}
}

// NewDriver refuses, with an error wrapping ake.ErrUsage, an AAD one byte
// longer than the longest whose framed form is an aad Channel.Seal takes,
// and NewLink one byte longer than the longest whose framed form is an AAD
// NewDriver takes: each judges the AAD by its length, before it reads it,
// and the channel given to NewDriver is still the caller's, as it was. A
// Driver with an aad one byte longer than a Channel takes, which is what
// NewDriver would have made from such an AAD, could seal no record. The
// documentation of DriverOptions.AAD, LinkOptions.Driver, NewDriver and
// NewLink says so.
func TestNewDriverAndNewLinkRefuseAnAADNoRecordCanCarry(t *testing.T) {
	opts := DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second}
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	opts.AAD = fakeLength(t, int(maxDriverAAD+1))
	if d, err := NewDriver(a, opts); d != nil || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("NewDriver with an AAD of %d bytes: a Driver %v, %v; want ErrUsage", maxDriverAAD+1, d != nil, err)
	}
	rec, err := a.Seal([]byte("still the caller's"), nil)
	if err != nil {
		t.Fatalf("Seal on the channel NewDriver refused: %v", err)
	}
	if pt, err := b.Open(rec, nil); err != nil || string(pt) != "still the caller's" {
		t.Fatalf("Open of the record of the channel NewDriver refused: %q, %v", pt, err)
	}

	c, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	opts.AAD = []byte("short")
	d, err := NewDriver(c, opts)
	if err != nil {
		t.Fatal(err)
	}
	framed := int(maxDriverAAD) + 1 + driverAADFraming
	d.aad = fakeLength(t, framed)
	if _, err := d.Seal([]byte("x")); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("Driver.Seal under an aad of %d bytes: %v; want ErrUsage", framed, err)
	}
	d.aad = nil

	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	link := linkTestOptions(alice, bob)
	link.Driver.AAD = fakeLength(t, int(maxLinkAAD+1))
	if l, err := NewLink(link); l != nil || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("NewLink with an AAD of %d bytes: a Link %v, %v; want ErrUsage", maxLinkAAD+1, l != nil, err)
	}

	wide, narrow := aadBoundShorts()
	checkStatedNumbers(t, "driver.go", foldDocument(t, "driver.go"), []statedNumber{
		{
			`It is at most 2\^(\d+) - (\d+) bytes, or 2\^(\d+) - (\d+) on a (\d+)-bit platform: the Driver adds (\d+) bytes to it and seals every record with the result as the aad of Channel\.Seal, ` +
				`which takes at most 2\^(\d+) - (\d+) bytes, or 2\^(\d+) - (\d+), so NewDriver refuses a longer AAD\.`,
			[]string{"32", decimal(wide[1]), "31", decimal(narrow[1]), "32", decimal(driverAADFraming), "32", decimal(wide[0]), "31", decimal(narrow[0])},
		},
		{`or an AAD longer than DriverOptions\.AAD allows, with which no record could be sealed, and ErrClosed for a channel that has been zeroed\.`, nil},
		{`It also returns an error wrapping ake\.ErrUsage for a live channel that has left epoch 0 or has a rekey under way\.`, nil},
	})
	checkStatedNumbers(t, "link.go", foldDocument(t, "link.go"), []statedNumber{
		{
			`A Link adds (\d+) bytes to Driver\.AAD, its label and the options digest, and builds each Driver with the result, ` +
				`so Driver\.AAD is at most 2\^(\d+) - (\d+) bytes, or 2\^(\d+) - (\d+) on a (\d+)-bit platform, and NewLink refuses a longer one\.`,
			[]string{decimal(linkAADFraming), "32", decimal(wide[2]), "31", decimal(narrow[2]), "32"},
		},
		{`when Signer's Public is not Local, and when Driver\.AAD is longer than LinkOptions\.Driver allows, so that NewDriver would refuse the Driver of every channel\.`, nil},
	})
}
