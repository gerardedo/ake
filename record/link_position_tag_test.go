// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// positionOnChannel checks that a position a Link reported is the one in
// the header of frame and names, as its Tag, the channel the Link uses
// after the call: the frame's own leading tag and the Tag of its status.
func positionOnChannel(t *testing.T, what string, l *Link, frame []byte, pos RecordPosition) {
	t.Helper()
	if want := headerPosition(t, frame); pos != want {
		t.Errorf("%s: the position %+v; the frame's tag and header hold %+v", what, pos, want)
	}
	if s := l.Status(); !s.Up || pos.Tag != s.Tag || pos.Tag == (ChannelTag{}) {
		t.Errorf("%s: the position names the channel %s; the Link uses %s (up %v)", what, pos.Tag, s.Tag, s.Up)
	}
}

// The records that adopt a channel report their position, the tag of the
// channel they adopt included: the initiator's echo, which adopts the
// responder's candidate, and the responder's ready, which adopts the
// initiator's attempt. The first echo is lost, so the one that adopts is
// sent again with a later sequence number than the first record's.
func TestLinkOpenedAtOfTheRecordsThatAdoptAChannel(t *testing.T) {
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
	if _, err := la.Receive(linkStart, answered.Send[0]); err != nil {
		t.Fatal(err)
	}
	now := linkStart
	var echo []byte
	for i := 0; i < 8 && echo == nil; i++ {
		now = now.Add(linkResend)
		out, err := la.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range out.Send {
			if len(f) > ChannelTagSize && f[ChannelTagSize] == frameRecord {
				echo = f
			}
		}
	}
	if echo == nil {
		t.Fatal("the initiator sent no echo again")
	}
	if headerPosition(t, echo).Sequence == 0 {
		t.Fatal("the echo sent again is the first record of its channel: the test shows less than it says")
	}
	if lb.Status().Up {
		t.Fatal("the responder uses a channel before the echo: the test shows nothing")
	}
	adopted, err := lb.Receive(now, echo)
	if err != nil || !adopted.Opened || len(adopted.Send) == 0 {
		t.Fatalf("the echo at the responder: opened %v, dropped %v, %d frames, %v", adopted.Opened, adopted.Dropped, len(adopted.Send), err)
	}
	positionOnChannel(t, "the echo that adopts the responder's candidate", lb, echo, adopted.OpenedAt)

	if la.Status().Up {
		t.Fatal("the initiator uses a channel before the ready: the test shows nothing")
	}
	ready := adopted.Send[0]
	back, err := la.Receive(now, ready)
	if err != nil || !back.Opened {
		t.Fatalf("the ready at the initiator: opened %v, dropped %v, %v", back.Opened, back.Dropped, err)
	}
	positionOnChannel(t, "the ready that adopts the initiator's attempt", la, ready, back.OpenedAt)
	if back.OpenedAt.Tag != adopted.OpenedAt.Tag {
		t.Errorf("the two ends adopted the channels %s and %s", back.OpenedAt.Tag, adopted.OpenedAt.Tag)
	}
}

// A record of application data that adopts the initiator's attempt (SPEC.md
// section 13, rule 8) is delivered, and OpenedAt is the position the
// responder's SealNumbered returned for it, the tag of the adopted channel
// included. Everything the responder sends after its answer is lost until
// then, so the data record is the first of the responder's to arrive.
func TestLinkOpenedAtOfAnApplicationRecordThatAdoptsAnAttempt(t *testing.T) {
	n := newLinkSim(t)
	n.strict = false
	n.b.canInitiate = false
	responder := n.b
	dropAll := true
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if dropAll && f.from == responder && f.kind == pathRecord && !f.isAnswer() {
			return true, 0
		}
		return false, 0
	}
	n.start()
	for k := 0; k < 100 && !responder.l.Status().Up; k++ {
		n.run(10 * time.Millisecond)
	}
	if !responder.l.Status().Up || n.a.l.Status().Up || !n.a.l.Status().Attempt {
		t.Fatalf("the responder has not adopted, or the initiator has no attempt to adopt: %s", n.describe())
	}
	dropAll = false
	frame, pos, err := responder.l.SealNumbered([]byte("adopting data"))
	if err != nil {
		t.Fatal(err)
	}
	positionOnChannel(t, "the record the responder sealed", responder.l, frame, pos)
	out := n.receive(n.a, frame)
	if !out.Delivered || !out.Opened {
		t.Fatalf("the data record did not adopt and deliver: delivered %v, opened %v, dropped %v", out.Delivered, out.Opened, out.Dropped)
	}
	if out.OpenedAt != pos {
		t.Errorf("OpenedAt %+v for a record sealed at %+v", out.OpenedAt, pos)
	}
	positionOnChannel(t, "the data record that adopts the initiator's attempt", n.a.l, frame, out.OpenedAt)
}

// Each channel numbers its records from zero, so a channel that replaces
// another gives records the epoch and sequence numbers of records of the
// first channel. Their positions differ all the same, in their tags, at the
// end that sealed them and at the peer where they opened.
func TestLinkPositionsWithEqualNumbersOnTwoChannelsDiffer(t *testing.T) {
	n := upLinkSim(t)
	const sealed = 32
	type numbers struct {
		epoch    uint32
		sequence uint64
	}
	sealOne := func(stage string) (sealedAt, openedAt RecordPosition) {
		t.Helper()
		frame, pos, err := n.a.l.SealNumbered([]byte(stage))
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		positionOnChannel(t, stage+", sealed", n.a.l, frame, pos)
		out := n.receive(n.b, frame)
		if !out.Delivered || out.OpenedAt != pos {
			t.Fatalf("%s: delivered %v at %+v; sealed at %+v", stage, out.Delivered, out.OpenedAt, pos)
		}
		positionOnChannel(t, stage+", opened", n.b.l, frame, out.OpenedAt)
		n.handle(n.b, out)
		return pos, out.OpenedAt
	}
	first := map[numbers]RecordPosition{}
	for range sealed {
		pos, _ := sealOne("the first channel")
		first[numbers{pos.Epoch, pos.Sequence}] = pos
	}

	tag := n.a.l.Status().Tag
	n.rebuild(n.a)
	for i := 0; i < 200 && (n.a.l.Status().Tag == tag || !n.settled()); i++ {
		n.run(linkResend)
	}
	if n.a.l.Status().Tag == tag || !n.settled() {
		t.Fatalf("the channel was not replaced: %s", n.describe())
	}
	for range sealed {
		pos, opened := sealOne("the channel that replaced the first")
		earlier, found := first[numbers{pos.Epoch, pos.Sequence}]
		if !found {
			continue
		}
		if pos == earlier || opened == earlier || pos.Tag == earlier.Tag {
			t.Fatalf("a record of the second channel at %+v and one of the first at %+v", pos, earlier)
		}
		return
	}
	t.Fatalf("no record of the second channel has the numbers of one of the first: %v", first)
}
