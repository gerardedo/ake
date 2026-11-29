// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"testing"
)

// An answer frame whose record is shorter than a record header is
// malformed, whatever of the header it carries: the attempt it names is
// left as it was, before any key is derived from its salt. The bodies here
// are the first 0 to 14 bytes of the header the answer must have, so each
// is right as far as it goes; the 14-byte one is a whole header with no IV,
// ciphertext or tag, which the Driver refuses.
func TestLinkAnswerWithABodyShorterThanARecordIsMalformed(t *testing.T) {
	n := newLinkSim(t)
	n.capture()
	n.start()
	a := n.a
	var tag ChannelTag
	withLock(a.l, func() {
		if a.l.attempt == nil {
			t.Fatal("the first end has no attempt")
		}
		tag = a.l.attempt.tag
	})
	h := header(directionR2I, initialEpoch, 0)
	for size := 0; size <= HeaderSize; size++ {
		frame := append(tag[:], frameAnswer)
		frame = append(frame, make([]byte, linkSaltSize)...)
		frame = append(frame, h[:size]...)
		// No capacity past the frame: a read beyond the body is a read
		// beyond the slice, as it is for a frame read off the network.
		frame = frame[:len(frame):len(frame)]
		out, panicked := receiveOutcome(a.l, n, frame)
		if panicked != "" {
			t.Fatalf("an answer with a body of %d bytes: panic %q", size, panicked)
		}
		if !errors.Is(out.Dropped, ErrMalformed) || out.Opened {
			t.Errorf("an answer with a body of %d bytes: dropped %v, opened %v; want it dropped as malformed", size, out.Dropped, out.Opened)
		}
		if s := a.l.Status(); !s.Attempt || s.Answered || s.Up {
			t.Fatalf("after an answer with a body of %d bytes: %s; want the attempt as it was", size, statusString(s))
		}
	}
}

// receiveOutcome passes frame to l and returns the output, or the text of
// the panic Receive raised.
func receiveOutcome(l *Link, n *linkSim, frame []byte) (out LinkOutput, panicked string) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprint(r)
		}
	}()
	out, err := l.Receive(n.now, frame)
	if err != nil {
		panicked = "error " + err.Error()
	}
	return out, panicked
}
