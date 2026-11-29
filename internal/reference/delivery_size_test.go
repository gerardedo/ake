// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"edo.dev/ake"
	"edo.dev/ake/record"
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

// Send refuses a message whose frame no record carries, with an error
// matching ake.ErrUsage, before it copies or queues anything, and the
// Delivery goes on delivering. The bound is the Link's: Link.SealNumbered
// takes the frame of the longest message Send takes, and refuses for its
// size the frame of a message one byte longer. Where Send queued such a
// message, the Link would refuse its frame at every pump, and the stream
// would stop behind it for good. Send checks the size before its queue, so
// on a Delivery whose queue is full the longest message draws
// ErrDeliveryQueueFull and one a byte longer the refusal of its size. The
// documentation of Send and the README name the error of that refusal and
// state the bound for a 64-bit and a 32-bit platform. The slices are of a
// fake length: nothing reads their bytes.
func TestDeliverySendRefusesAMessageNoRecordCarries(t *testing.T) {
	longest := min(uint64(1<<32-2)*16-1, uint64(math.MaxInt-52)) - deliveryHeaderSize
	// On a Link that holds no channel the size is checked first: the frame
	// of the longest message passes it and finds no channel, and the frame
	// of one byte more is refused for its size.
	n := newDeliveryNet(t, 9404, DeliveryOptions{}, deliveryEvenPath)
	idle := newOptionsLink(t, n, record.ChannelOptions{})
	if _, _, err := idle.SealNumbered(fakeLength(t, int(deliveryHeaderSize+longest))); !errors.Is(err, record.ErrNoChannel) {
		t.Fatalf("Link.SealNumbered of the frame of a %d-byte message on a Link without a channel: %v; want ErrNoChannel, its size taken", longest, err)
	}
	if _, _, err := idle.SealNumbered(fakeLength(t, int(deliveryHeaderSize+longest+1))); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Link.SealNumbered of the frame of a %d-byte message: %v; want ake.ErrUsage for its size", longest+1, err)
	}
	full, err := NewDelivery(idle, DeliveryOptions{QueueLimit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := full.Send(n.now, []byte("waits")); err != nil {
		t.Fatal(err)
	}
	if _, err := full.Send(n.now, fakeLength(t, int(longest))); !errors.Is(err, ErrDeliveryQueueFull) {
		t.Fatalf("Send of a %d-byte message with the queue full: %v; want ErrDeliveryQueueFull, its size taken", longest, err)
	}
	if _, err := full.Send(n.now, fakeLength(t, int(longest+1))); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrDeliveryQueueFull) {
		t.Fatalf("Send of a %d-byte message with the queue full: %v; want an error matching ake.ErrUsage for its size", longest+1, err)
	}

	n.advance(5 * time.Second)
	e := n.ends[0]
	if !e.link.Status().Up {
		t.Fatalf("no channel: %+v", e.link.Status())
	}
	before := e.d.Status()
	out, err := e.d.Send(n.now, fakeLength(t, int(longest+1)))
	if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrDeliveryQueueFull) {
		t.Fatalf("Send of a %d-byte message: %v; want an error matching ake.ErrUsage", longest+1, err)
	}
	if len(out.Send) != 0 || len(out.Delivered) != 0 {
		t.Fatalf("the refused Send returned %d frames and %d messages", len(out.Send), len(out.Delivered))
	}
	if after := e.d.Status(); after != before {
		t.Fatalf("the refused Send changed the Delivery: %+v, before it %+v", after, before)
	}
	n.offer(0)
	n.offer(1)
	n.drain(time.Minute, "messages after the refused Send")

	// The documents give the bound for both kinds of platform.
	grouped := func(v uint64) string {
		s := strconv.FormatUint(v, 10)
		for i := len(s) - 3; i > 0; i -= 3 {
			s = s[:i] + "," + s[i:]
		}
		return s
	}
	header := strconv.Itoa(deliveryHeaderSize)
	bounds := []string{grouped(uint64(1<<32-2)*16 - 1 - deliveryHeaderSize), grouped(math.MaxInt32 - 52 - deliveryHeaderSize)}
	// Each names the error the refusals above matched.
	for _, c := range []struct {
		name, pattern, refusal string
	}{
		{"delivery.go", `Send returns ([^,]+), and takes nothing, for a message`, "an error wrapping ake.ErrUsage"},
		{"README.md", "`Send` also refuses, with an error matching `([^`]+)`, a message", "ake.ErrUsage"},
	} {
		stated := regexp.MustCompile(c.pattern + ` that no record carries with the (\d+)-byte header of its frame: ` +
			`one longer than ([\d,]+) bytes on a 64-bit platform and than ([\d,]+) bytes on a 32-bit one`)
		want := append([]string{c.refusal, header}, bounds...)
		found := stated.FindAllStringSubmatch(foldedDocument(t, c.name), -1)
		if len(found) != 1 || !slices.Equal(found[0][1:], want) {
			t.Errorf("%s states what Send refuses for its size as %q; want one sentence that says %q", c.name, found, want)
		}
	}
}
