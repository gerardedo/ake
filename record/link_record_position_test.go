// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"

	"edo.dev/ake"
)

// headerPosition reads the channel tag, the direction, the epoch and the
// sequence number of a Link record frame as SPEC.md lays it out: the
// channel tag, the kind, and a Channel record whose header holds the
// version, the direction, the epoch word with the direction in its high
// bit, and the sequence number.
func headerPosition(t *testing.T, frame []byte) RecordPosition {
	t.Helper()
	if len(frame) < ChannelTagSize+1+HeaderSize || frame[ChannelTagSize] != frameRecord {
		t.Fatalf("a frame of %d bytes is not a record frame", len(frame))
	}
	pos := driverHeaderPosition(t, frame[ChannelTagSize:])
	pos.Tag = ChannelTag(frame[:ChannelTagSize])
	return pos
}

// driverHeaderPosition reads the direction, the epoch and the sequence
// number of a Driver record frame as SPEC.md lays it out, the kind and a
// Channel record, with the zero tag: direction byte 0 is the initiator's,
// to the responder, and 1 the responder's.
func driverHeaderPosition(t *testing.T, frame []byte) RecordPosition {
	t.Helper()
	if len(frame) < 1+HeaderSize || frame[0] != frameRecord {
		t.Fatalf("a frame of %d bytes is not a record frame", len(frame))
	}
	h := frame[1:]
	direction := map[byte]Direction{0: InitiatorToResponder, 1: ResponderToInitiator}[h[1]]
	if direction == NoDirection || h[2]>>7 != h[1] {
		t.Fatalf("a record header with direction byte %d and epoch word %x", h[1], h[2:6])
	}
	return RecordPosition{
		Direction: direction,
		Epoch:     binary.BigEndian.Uint32(h[2:6]) & 0x7fffffff,
		Sequence:  binary.BigEndian.Uint64(h[6:14]),
	}
}

// The position SealNumbered returns is the one in the header of the record
// it sealed, and the peer's Receive reports that same position in OpenedAt
// when the record opens there: on the first channel, in the epoch a rekey
// leads to, and on the channel that replaces the first. Records sealed one
// after another with nothing between them take consecutive sequence
// numbers.
func TestLinkSealNumberedPositionIsTheHeadersAndThePeersOpenedAt(t *testing.T) {
	n := upLinkSim(t)
	check := func(stage string, epoch uint32) {
		t.Helper()
		for _, e := range []*simEnd{n.a, n.b} {
			var last RecordPosition
			for i := range 3 {
				message := fmt.Sprintf("%s %s %d", stage, e.name, i)
				frame, pos, err := e.l.SealNumbered([]byte(message))
				if err != nil {
					t.Fatalf("%s: %s seals: %v", stage, e.name, err)
				}
				if got := headerPosition(t, frame); got != pos {
					t.Fatalf("%s: %s's SealNumbered returned %+v for a record whose header holds %+v", stage, e.name, pos, got)
				}
				if pos.Epoch != epoch || pos != e.l.Status().positionBefore() {
					t.Fatalf("%s: %s sealed at %+v; want epoch %d and the sequence number before the status's next, %s", stage, e.name, pos, epoch, statusString(e.l.Status()))
				}
				if i > 0 && pos != (RecordPosition{Tag: last.Tag, Direction: last.Direction, Epoch: last.Epoch, Sequence: last.Sequence + 1}) {
					t.Fatalf("%s: %s sealed at %+v after %+v with nothing between", stage, e.name, pos, last)
				}
				last = pos
				out, err := e.peer.l.Receive(n.now, frame)
				if err != nil || !out.Delivered || string(out.Plaintext) != message {
					t.Fatalf("%s: %s's record at the peer: delivered %v, dropped %v, %v", stage, e.name, out.Delivered, out.Dropped, err)
				}
				if !out.Opened || out.OpenedAt != pos {
					t.Fatalf("%s: the record %s sealed at %+v opened at the peer with OpenedAt %+v, opened %v", stage, e.name, pos, out.OpenedAt, out.Opened)
				}
				n.handle(e.peer, out)
			}
		}
	}
	check("the first channel", 0)

	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(5 * linkResend)
	if a, b := n.a.l.Status(), n.b.l.Status(); a.Epoch != 1 || b.Epoch != 1 || a.Rekeying || b.Rekeying {
		t.Fatalf("after the rekey: %s and %s", statusString(a), statusString(b))
	}
	check("after a rekey", 1)

	first := n.a.l.Status().Tag
	n.rebuild(n.a)
	for i := 0; i < 200 && (n.a.l.Status().Tag == first || !n.settled()); i++ {
		n.run(linkResend)
	}
	if n.a.l.Status().Tag == first || !n.settled() {
		t.Fatalf("the channel was not replaced: %s", n.describe())
	}
	check("on the channel that replaced the first", 0)
}

// positionBefore is the position of the record sealed last on the current
// channel, read from a status taken right after it: the sequence number
// before the next one, in the sending epoch of the channel the status names,
// in the direction of the endpoint's role on that channel.
func (s LinkStatus) positionBefore() RecordPosition {
	direction := ResponderToInitiator
	if s.Initiator {
		direction = InitiatorToResponder
	}
	return RecordPosition{Tag: s.Tag, Direction: direction, Epoch: s.Epoch, Sequence: s.NextSequence - 1}
}

// SealNumbered called from several goroutines at once, beside Seal, gives
// every record a position of its own, each the one in the header of the
// record it returned: the frame and the position come from one locked call.
// The race detector checks the calls.
func TestLinkSealNumberedConcurrentCallsGiveDistinctPositions(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	const goroutines, each = 8, 50
	positions := make(chan RecordPosition, goroutines*each)
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if g%2 == 1 && i%2 == 1 {
					if _, err := l.Seal([]byte("unnumbered")); err != nil {
						t.Error(err)
						return
					}
				}
				frame, pos, err := l.SealNumbered([]byte("numbered"))
				if err != nil {
					t.Error(err)
					return
				}
				if got := headerPosition(t, frame); got != pos {
					t.Errorf("SealNumbered returned %+v for a record whose header holds %+v", pos, got)
				}
				positions <- pos
			}
		}()
	}
	wg.Wait()
	close(positions)
	seen := map[RecordPosition]bool{}
	for pos := range positions {
		if seen[pos] {
			t.Fatalf("two records were given the position %+v", pos)
		}
		seen[pos] = true
	}
	if len(seen) != goroutines*each {
		t.Fatalf("%d positions for %d records", len(seen), goroutines*each)
	}
}

// OpenedAt is the zero position in every output whose Opened is false: a
// record sent again, which does not open; a control frame, which is not
// sealed; a frame for no channel and a frame too short to be one; and the
// answer that opens on an attempt, a channel the Link does not use yet.
// Where a record of the Link's own opens on the channel in use, an echo or
// a ready, Opened is set and OpenedAt is that record's position.
func TestLinkOpenedAtIsZeroWheneverOpenedIsFalse(t *testing.T) {
	zero := func(what string, out LinkOutput, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if out.Opened || out.OpenedAt != (RecordPosition{}) {
			t.Fatalf("%s: opened %v at %+v; want neither", what, out.Opened, out.OpenedAt)
		}
	}

	alice, bob, la, lb := particularPair(t)
	session, h := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, la.optDigest)
	if _, err := la.StartChannel(linkStart, session, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.OfferHandshake(linkStart, h.digest, h.nonce, h.ciphertext); err != nil {
		t.Fatal(err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	answered, _, err := lb.AcceptHandshake(linkStart, pending, h.digest, h.nonce, h.ciphertext)
	if err != nil || len(answered.Send) != 1 {
		t.Fatalf("the answer: %d frames, %v", len(answered.Send), err)
	}
	out, err := la.Receive(linkStart, answered.Send[0])
	zero("the answer opening on the attempt", out, err)
	if !la.Status().Answered {
		t.Fatal("the answer did not open on the attempt: the test shows nothing")
	}

	n := upLinkSim(t)
	frame, pos, err := n.a.l.SealNumbered([]byte("once"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := n.b.l.Receive(n.now, frame); err != nil || !out.Opened || out.OpenedAt != pos {
		t.Fatalf("the record the first time: opened %v at %+v, %v; want %+v", out.Opened, out.OpenedAt, err, pos)
	}
	out, err = n.b.l.Receive(n.now, frame)
	zero("the same record again", out, err)
	if !errors.Is(out.Dropped, ErrReplay) {
		t.Fatalf("the same record again was dropped with %v, want ErrReplay", out.Dropped)
	}
	tag := n.a.l.Status().Tag
	control := frameFor(tag, controlFrame(controlConfirmation, RekeyConfirmation{Epoch: 1, Attempt: 9}))
	out, err = n.b.l.Receive(n.now, control)
	zero("a control frame", out, err)
	out, err = n.b.l.Receive(n.now, frameFor(ChannelTag{9}, frame[ChannelTagSize:]))
	zero("a record for no channel", out, err)
	out, err = n.b.l.Receive(n.now, []byte{1, 2, 3})
	zero("a short frame", out, err)

	// A probe's echo and its ready are records of the Link's own, and open
	// on the channel in use at their positions.
	probe, err := n.a.l.Probe(n.now)
	if err != nil || len(probe.Send) != 1 {
		t.Fatalf("Probe: %d frames, %v", len(probe.Send), err)
	}
	echo, err := n.b.l.Receive(n.now, probe.Send[0])
	if err != nil || !echo.Opened || echo.OpenedAt != headerPosition(t, probe.Send[0]) || len(echo.Send) != 1 {
		t.Fatalf("the echo at the peer: opened %v at %+v, %d frames, %v", echo.Opened, echo.OpenedAt, len(echo.Send), err)
	}
	ready, err := n.a.l.Receive(n.now, echo.Send[0])
	if err != nil || !ready.Opened || ready.OpenedAt != headerPosition(t, echo.Send[0]) {
		t.Fatalf("the ready at the prober: opened %v at %+v, %v", ready.Opened, ready.OpenedAt, err)
	}
	if bytes.Equal(probe.Send[0], echo.Send[0]) {
		t.Fatal("the echo and the ready are the same frame")
	}
}

// SealNumbered refuses what Seal refuses, with the same error and the zero
// position: on a Link with no channel, after Zero, and on a nil Link.
func TestLinkSealNumberedRefusesWhatSealRefuses(t *testing.T) {
	_, _, la, _ := particularPair(t)
	var none *Link
	for _, c := range []struct {
		name string
		l    *Link
		want error
		zero bool
	}{
		{"a Link with no channel", la, ErrNoChannel, false},
		{"a nil Link", none, ake.ErrUsage, false},
		{"a zeroed Link", la, ErrClosed, true},
	} {
		if c.zero {
			c.l.Zero()
		}
		frame, pos, err := c.l.SealNumbered([]byte("x"))
		sealed, sealErr := c.l.Seal([]byte("x"))
		if !errors.Is(err, c.want) || fmt.Sprint(err) != fmt.Sprint(sealErr) || frame != nil || sealed != nil || pos != (RecordPosition{}) {
			t.Errorf("%s: SealNumbered returned %d bytes at %+v, %v; Seal %d bytes, %v; want both %v and the zero position", c.name, len(frame), pos, err, len(sealed), sealErr, c.want)
		}
	}
}
