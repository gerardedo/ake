// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// fakeLength returns a slice of n bytes of which only the first is memory
// of its own, and fails the test where the slice would reach past the end
// of the address space. It is for a call that must refuse the slice by its
// length before it reads any of it: a call that read past the first byte
// would read memory that is not the slice's. The function is left out of
// the pointer checks of a race or checkptr build, which refuse such a slice
// however it is used.
//
//go:nocheckptr
func fakeLength(t *testing.T, n int) []byte {
	t.Helper()
	first := new(byte)
	if uintptr(unsafe.Pointer(first)) > math.MaxUint-uintptr(n) {
		t.Fatalf("a slice of %d bytes from the address of a new byte would reach past the end of the address space", n)
	}
	return unsafe.Slice(first, n)
}

// The largest plaintext each Seal accepts, as SPEC.md section 10 and the
// Seal documentation give it: one AES-GCM encryption carries at most
// 2^32 - 2 blocks of 16 bytes, the Driver and the Link put a record type
// inside the plaintext, and the frame, with the record's 42 bytes and the
// bytes each layer adds around the record, has a length an int holds.
func TestSealBoundIsTheLeastOfGCMAndAnInt(t *testing.T) {
	if gcmMaxPlaintext != 68719476704 {
		t.Fatalf("GCM's limit is %d bytes, and SPEC.md states 68,719,476,704", gcmMaxPlaintext)
	}
	for _, c := range []struct {
		name          string
		inner, outer  int
		overhead      int
		limitOfAnInt  uint64
		limitOfTheGCM uint64
	}{
		{"Channel.Seal", 0, 0, 42, uint64(math.MaxInt - 42), gcmMaxPlaintext},
		{"Driver.Seal", driverTypeSize, driverFrameKindSize, 44, uint64(math.MaxInt - 44), gcmMaxPlaintext - 1},
		{"Link.Seal", driverTypeSize, ChannelTagSize + driverFrameKindSize, 52, uint64(math.MaxInt - 52), gcmMaxPlaintext - 1},
	} {
		if got := recordOverhead + c.inner + c.outer; got != c.overhead {
			t.Errorf("%s: a frame is %d bytes longer than its plaintext, and the documents state %d", c.name, got, c.overhead)
		}
		limit := min(c.limitOfAnInt, c.limitOfTheGCM)
		if !sealable(int(limit), c.inner, c.outer) {
			t.Errorf("%s: a plaintext of %d bytes, the most one record carries on this platform, is refused", c.name, limit)
		}
		if limit < math.MaxInt && sealable(int(limit+1), c.inner, c.outer) {
			t.Errorf("%s: a plaintext of %d bytes, one more than one record carries on this platform, is accepted", c.name, limit+1)
		}
		// Which bound applies: GCM's on a 64-bit platform, the int's on a
		// 32-bit one.
		if want := map[int]uint64{64: c.limitOfTheGCM, 32: c.limitOfAnInt}[strconv.IntSize]; limit != want {
			t.Errorf("%s: the bound on a %d-bit platform is %d, want %d", c.name, strconv.IntSize, limit, want)
		}
	}
}

func TestOpenRecordLengthBound(t *testing.T) {
	limit := gcmMaxPlaintext + recordOverhead
	if !recordLengthAllowed(limit) {
		t.Fatalf("record length %d at the GCM limit is refused", limit)
	}
	if recordLengthAllowed(limit + 1) {
		t.Fatalf("record length %d beyond the GCM limit is accepted", limit+1)
	}
}

// sealOutcome runs seal and returns the text of the panic it raised, or its
// error.
func sealOutcome(seal func() error) (panicked string, err error) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprint(r)
		}
	}()
	return "", seal()
}

// Link.Seal says in which order it refuses a plaintext that no record
// carries: on a Link of any state, before what the state of the Link calls
// for, and after a nil or zero Link only. A nil Link and a zero Link report
// themselves; a Link that was zeroed, whose state calls for ErrClosed, a
// Link that holds no channel, whose state calls for ErrNoChannel, and a
// Link that holds one report the size, each for the plaintext one byte
// longer than the most a Link's record carries on this platform.
func TestLinkSealRefusesTheSizeAfterANilLinkAndBeforeTheState(t *testing.T) {
	const said = "That plaintext is refused on a Link of any state, as Channel.Seal and Driver.Seal refuse it, and only a nil or zero Link is reported first."
	if !strings.Contains(declarationDoc(t, "link.go", "func (l *Link) Seal("), said) {
		t.Fatalf("the documentation of Link.Seal does not say: %s", said)
	}
	longest := min(uint64(math.MaxInt-52), gcmMaxPlaintext-1)
	if longest >= math.MaxInt {
		t.Fatalf("the most a Link's record carries, %d bytes, leaves no longer plaintext an int holds", longest)
	}
	tooLong := fakeLength(t, int(longest+1))
	zeroed := upLinkSim(t).a.l
	zeroed.Zero()
	if _, err := zeroed.Seal([]byte("after Zero")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Seal of a short plaintext on a zeroed Link: %v; want ErrClosed", err)
	}
	for _, c := range []struct {
		what string
		l    *Link
		want error
	}{
		{"a nil Link", nil, errNilLink},
		{"a zero Link", new(Link), errNilLink},
		{"a zeroed Link", zeroed, errTooLarge},
		{"a Link that holds no channel", channelLessLink(t), errTooLarge},
		{"a Link that holds a channel", upLinkSim(t).a.l, errTooLarge},
	} {
		if p, err := sealOutcome(func() error { _, err := c.l.Seal(tooLong); return err }); p != "" || !errors.Is(err, c.want) {
			t.Errorf("Seal of %d bytes on %s: error %v, panic %q; want %v", longest+1, c.what, err, p, c.want)
		}
	}
}

// channelLessLink returns a Link that has asked for its first handshake and
// holds no channel.
func channelLessLink(t *testing.T) *Link {
	t.Helper()
	n := newLinkSim(t)
	n.capture()
	n.start()
	if s := n.a.l.Status(); s.Up {
		t.Fatalf("the Link holds a channel: %s", statusString(s))
	}
	return n.a.l
}
