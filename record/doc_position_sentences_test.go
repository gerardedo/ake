// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"
)

// positionEncodings returns how many fields encoding/json writes for a
// RecordPosition, the words for how it writes Tag and Direction, and the
// words for how encoding/gob writes them: Tag as the text form where a type
// whose Tag is a string reads the gob back, as the array of eight bytes
// where a type whose Tag is that array does, and Direction as its name
// where a type whose Direction is a string reads it back, as its number
// where a type whose Direction is a uint8 does.
func positionEncodings(t *testing.T) (fields int, jsonTag, jsonDirection, gobTag, gobDirection string) {
	t.Helper()
	pos := RecordPosition{Tag: ChannelTag{0xab, 1, 2, 3, 4, 5, 6, 0xcd}, Direction: ResponderToInitiator, Epoch: 2, Sequence: 1 << 40}
	raw, err := json.Marshal(pos)
	if err != nil {
		t.Fatal(err)
	}
	var written map[string]json.RawMessage
	if err := json.Unmarshal(raw, &written); err != nil {
		t.Fatal(err)
	}
	var text string
	jsonTag = "its eight bytes"
	if err := json.Unmarshal(written["Tag"], &text); err == nil && text == pos.Tag.String() {
		jsonTag = "the string ChannelTag.MarshalText gives"
	}
	jsonDirection = "its number"
	if err := json.Unmarshal(written["Direction"], &text); err == nil && text == pos.Direction.String() {
		jsonDirection = "the name Direction.MarshalText gives"
	}

	var stream bytes.Buffer
	if err := gob.NewEncoder(&stream).Encode(pos); err != nil {
		t.Fatal(err)
	}
	var asArray struct {
		Tag      [ChannelTagSize]byte
		Epoch    uint32
		Sequence uint64
	}
	var asText struct {
		Tag      string
		Epoch    uint32
		Sequence uint64
	}
	gobTag = "neither"
	switch {
	case gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&asArray) == nil && asArray.Tag == pos.Tag && asArray.Sequence == pos.Sequence:
		gobTag = "the array of eight bytes"
	case gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&asText) == nil && asText.Tag == pos.Tag.String():
		gobTag = "its text form"
	}
	var directionName struct{ Direction string }
	var directionNumber struct{ Direction uint8 }
	gobDirection = "neither"
	switch {
	case gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&directionName) == nil && directionName.Direction == pos.Direction.String():
		gobDirection = "its name"
	case gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&directionNumber) == nil && Direction(directionNumber.Direction) == pos.Direction:
		gobDirection = "its number"
	}
	return len(written), jsonTag, jsonDirection, gobTag, gobDirection
}

// openedAtWithoutDelivery returns "Opened" where a record that opens on the
// channel in use and carries no application data, a probe's echo, reports
// its position, and "Delivered" where it reports the zero position.
func openedAtWithoutDelivery(t *testing.T) string {
	t.Helper()
	n := upLinkSim(t)
	probe, err := n.a.l.Probe(n.now)
	if err != nil || len(probe.Send) != 1 {
		t.Fatalf("Probe: %d frames, %v", len(probe.Send), err)
	}
	echo, err := n.b.l.Receive(n.now, probe.Send[0])
	if err != nil || !echo.Opened || echo.Delivered {
		t.Fatalf("the echo at the peer: opened %v, delivered %v, %v", echo.Opened, echo.Delivered, err)
	}
	if echo.OpenedAt == (RecordPosition{}) {
		return "Delivered"
	}
	return "Opened"
}

// requestAfterCannotInitiate returns "a new" where the NeedHandshake that
// follows a CannotInitiate carries another Request than the one answered,
// and "the same" where it carries that one, together with the word for
// what Request is in an output without NeedHandshake.
func requestAfterCannotInitiate(t *testing.T) (after, without string) {
	t.Helper()
	_, _, la, _ := particularPair(t)
	now := linkStart
	without = "zero"
	// next ticks the Link at its Wake until an output asks for a handshake.
	next := func() LinkOutput {
		t.Helper()
		for range 64 {
			out, err := la.Tick(now)
			if err != nil {
				t.Fatal(err)
			}
			if out.NeedHandshake {
				return out
			}
			if out.Request != 0 {
				without = "the last number"
			}
			if wake := la.Wake(); wake.After(now) {
				now = wake
			} else {
				now = now.Add(linkResend)
			}
		}
		t.Fatal("the Link asked for no handshake")
		return LinkOutput{}
	}
	first := next()
	answered, err := la.CannotInitiate(now)
	if err != nil {
		t.Fatal(err)
	}
	if !answered.NeedHandshake && answered.Request != 0 {
		without = "the last number"
	}
	if next().Request == first.Request {
		return "the same", without
	}
	return "a new", without
}

// The documentation says in words what SealNumbered returns as the position
// with an error, with no channel and with the sequence numbers of the
// channel used up, when OpenedAt is the zero position, what RecordPosition's
// encodings write, what Request is without NeedHandshake and after a
// CannotInitiate, when the first Tick of a new Link is due, and with which
// error SealPurpose refuses a rekey record with no channel and on a channel
// the peer started. Each is what the implementation does.
func TestPackageDocumentationPositionRequestAndWakeSentencesAreWhatTheImplementationDoes(t *testing.T) {
	alice, bob, la, _ := particularPair(t)
	known := []namedError{{ErrNoChannel, "ErrNoChannel"}, {ErrLinkState, "ErrLinkState"}}
	withError := "zero"
	for _, refused := range sealNumberedRefusals(t, la) {
		if refused.err == nil || refused.pos != (RecordPosition{}) {
			withError = "last"
			t.Logf("SealNumbered %s: %+v, %v", refused.what, refused.pos, refused.err)
		}
	}
	session, _ := newLinkHandshake(t, alice, bob, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(session.Zero)
	_, _, _, noChannel := la.SealPurpose(session, PurposeRekey)
	notOurs := peerStartedRekeyRefusal(t)
	fresh, err := NewLink(linkTestOptions(alice, bob))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fresh.Zero)
	wake := fresh.Wake().Sub(time.Time{}).String()
	switch fresh.Wake().Sub(time.Time{}) {
	case time.Nanosecond:
		wake = "nanosecond"
	case time.Second:
		wake = "second"
	}
	fields, jsonTag, jsonDirection, gobTag, gobDirection := positionEncodings(t)
	after, without := requestAfterCannotInitiate(t)

	checkStatedNumbers(t, "link.go", foldDocument(t, "link.go"), []statedNumber{
		{`It returns what Seal returns, in the same cases, and the (\w+) RecordPosition with every error\.`, []string{withError}},
		{`OpenedAt is the zero RecordPosition whenever (\w+) is false`, []string{openedAtWithoutDelivery(t)}},
		{`It passes through encoding/json as its (\w+) fields, with Tag as (the string ChannelTag\.MarshalText gives|its eight bytes) and Direction as (the name Direction\.MarshalText gives|its number), and through encoding/gob with Tag as (the array of eight bytes|its text form) and Direction as (its name|its number)\.`,
			[]string{wordsFor(t, fields), jsonTag, jsonDirection, gobTag, gobDirection}},
		{`Request identifies the request that NeedHandshake carries, and is (zero|the last number) when NeedHandshake is false\.`, []string{without}},
		{`NewLink returns a Link that holds no channel and is seeking one\. Its Wake is one (\w+) after the zero time`, []string{wake}},
		{`a Link that has not been ticked yet returns that same instant, one (\w+) after the zero time`, []string{wake}},
		{`for PurposeRekey, (\w+) while the Link holds no channel`, []string{nameOf(noChannel, known...)}},
		{`for PurposeRekey on a channel the peer started, SealPurpose returns an error that matches (\w+) and seals nothing`, []string{nameOf(notOurs, known...)}},
	})
	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`the NeedHandshake after it is a new request, with (a new|the same) Request`, []string{after}},
		{`A Link not ticked yet, with nothing left to report, reports the instant one (\w+) after the zero time`, []string{wake}},
		{`SealPurpose then refuses the rekey record with an error that matches (\w+) and seals nothing`, []string{nameOf(notOurs, known...)}},
	})
}

// sealNumberedRefusal is what SealNumbered returned in one case it refuses.
type sealNumberedRefusal struct {
	what string
	pos  RecordPosition
	err  error
}

// sealNumberedRefusals calls SealNumbered where it refuses: on empty, a
// Link with no channel, and on a channel whose sending sequence numbers
// are used up, after the record numbered one below the last, which is
// sealed. The second case is the one where the Link holds a channel and a
// tag it could report.
func sealNumberedRefusals(t *testing.T, empty *Link) []sealNumberedRefusal {
	t.Helper()
	var refusals []sealNumberedRefusal
	_, pos, err := empty.SealNumbered([]byte("x"))
	refusals = append(refusals, sealNumberedRefusal{"on a Link with no channel", pos, err})

	n := upLinkSim(t)
	l := n.a.l
	l.current.drv.ch.sendSeq = math.MaxUint64 - 1
	frame, last, err := l.SealNumbered([]byte("the last record"))
	if err != nil || last.Sequence != math.MaxUint64-1 || last.Tag != l.Status().Tag || headerPosition(t, frame) != last {
		t.Fatalf("the record before the last number: %+v, %v", last, err)
	}
	frame, pos, err = l.SealNumbered([]byte("past the last"))
	if !errors.Is(err, ErrExhausted) || frame != nil {
		t.Fatalf("a record past the last number: %d bytes, %v; want ErrExhausted", len(frame), err)
	}
	refusals = append(refusals, sealNumberedRefusal{"with the sequence numbers used up", pos, err})
	return refusals
}

// peerStartedRekeyRefusal returns SealPurpose's error for a rekey record on
// a channel that the peer started.
func peerStartedRekeyRefusal(t *testing.T) error {
	t.Helper()
	n := upLinkSim(t)
	e := n.a
	if e.l.Status().Initiator {
		e = n.b
	}
	if e.l.Status().Initiator {
		t.Fatal("both ends started the channel")
	}
	session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, ChannelTag{}, LinkOptionsDigest{})
	t.Cleanup(session.Zero)
	_, _, _, err := e.l.SealPurpose(session, PurposeRekey)
	return err
}
