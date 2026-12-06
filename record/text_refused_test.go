// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A program that reads a LinkEvent's name must be at least as new as the
// one that wrote it, as the LinkEvent documentation says: every name this
// version writes reads back as its event, and a name it does not know, as
// a later version may give the first event value that has none here, is
// refused with ErrMalformed and leaves the event as it was. That value as
// this version writes it, LinkEvent(n), reads back.
func TestLinkEventNameReaderMustBeAtLeastAsNewAsTheWriter(t *testing.T) {
	const said = "UnmarshalText refuses a name it does not know with ErrMalformed, so a program that reads a stored or logged name must be at least as new as the one that wrote it."
	if !strings.Contains(declarationDoc(t, "link.go", "type LinkEvent uint8"), said) {
		t.Fatalf("the documentation of LinkEvent does not say: %s", said)
	}
	for e := LinkNoEvent; e < linkEvents; e++ {
		text, err := e.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got LinkEvent
		if err := got.UnmarshalText(text); err != nil || got != e {
			t.Errorf("the name %q of event %d reads back as %d, %v", text, uint8(e), uint8(got), err)
		}
	}
	got := LinkUp
	if err := got.UnmarshalText([]byte("handed over")); !errors.Is(err, ErrMalformed) || got != LinkUp {
		t.Errorf("a name this version does not know: event %v, error %v; want ErrMalformed and the event as it was", got, err)
	}
	next := linkEvents
	text, err := next.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if err := got.UnmarshalText(text); err != nil || got != next {
		t.Errorf("the first event value with no name, written as %q, reads back as %d, %v", text, uint8(got), err)
	}
}

// The error of an UnmarshalText that refuses a text states the length of the
// text and quotes its first 32 bytes at most, for each of the seven types of
// this package that have the method. The text is whatever a caller was given
// to decode: 65,536 bytes of it leave an error of a few hundred bytes at
// most, also where every quoted byte is written as an escape, and nothing of
// the text past its first 32 bytes is in the error. A text of 32 bytes or
// fewer is quoted whole.
func TestUnmarshalTextErrorsQuoteAtMostTheFirstBytesOfWhatTheyRefuse(t *testing.T) {
	calls := map[string]func(text []byte) error{
		"ChannelTag":       func(text []byte) error { return new(ChannelTag).UnmarshalText(text) },
		"ConfirmationTag":  func(text []byte) error { return new(ConfirmationTag).UnmarshalText(text) },
		"LinkEvent":        func(text []byte) error { return new(LinkEvent).UnmarshalText(text) },
		"DriverEvent":      func(text []byte) error { return new(DriverEvent).UnmarshalText(text) },
		"HandshakePurpose": func(text []byte) error { return new(HandshakePurpose).UnmarshalText(text) },
		"InbandOffer":      func(text []byte) error { return new(InbandOffer).UnmarshalText(text) },
		"InbandAnswer":     func(text []byte) error { return new(InbandAnswer).UnmarshalText(text) },
	}
	const shown = 32
	// The longest an error may be: the sentinel, the type, the length and
	// 32 bytes of which each is written as an escape of four characters.
	const longest = 256
	for name, call := range calls {
		for _, size := range []int{shown + 1, 100, 65536} {
			// Letters that need no escape, and a text whose every byte needs
			// one. The bytes past the first 32 are other bytes.
			for what, fill := range map[string][2]byte{"letters": {'a', 'Z'}, "bytes written as escapes": {0x01, 0x02}} {
				text := bytes.Repeat([]byte{fill[1]}, size)
				copy(text, bytes.Repeat([]byte{fill[0]}, shown))
				err := call(text)
				if !errors.Is(err, ErrMalformed) {
					t.Errorf("%s, %d %s: %v, want an error matching ErrMalformed", name, size, what, err)
					continue
				}
				message := err.Error()
				if len(message) > longest {
					t.Errorf("%s, %d %s: the error is %d bytes long, more than %d", name, size, what, len(message), longest)
				}
				if quoted := fmt.Sprintf("%q", text[:shown]); !strings.Contains(message, quoted) {
					t.Errorf("%s, %d %s: the error does not quote the first %d bytes of the text: %.300s", name, size, what, shown, message)
				}
				if past := fmt.Sprintf("%q", text[shown:shown+1]); strings.Contains(message, past[1:len(past)-1]) {
					t.Errorf("%s, %d %s: the error holds a byte of the text past its first %d: %.300s", name, size, what, shown, message)
				}
				if !strings.Contains(message, fmt.Sprintf("%d bytes", size)) {
					t.Errorf("%s, %d %s: the error does not state the length of the text: %.300s", name, size, what, message)
				}
			}
		}
		// A text of 32 bytes or fewer is quoted whole, with its length.
		for _, text := range []string{"", "no such value", strings.Repeat("q", shown)} {
			err := call([]byte(text))
			if !errors.Is(err, ErrMalformed) {
				t.Errorf("%s, %q: %v, want an error matching ErrMalformed", name, text, err)
				continue
			}
			if message := err.Error(); !strings.Contains(message, fmt.Sprintf("%q", text)) || !strings.Contains(message, fmt.Sprintf("%d bytes", len(text))) {
				t.Errorf("%s: the error for the text %q does not quote it whole with its length: %s", name, text, message)
			}
		}
		// The wording changes between 32 and 33 bytes and nowhere else: a
		// text of exactly 32 is "of 32 bytes" and the text, and one of 33 is
		// "of 33 bytes, which begins" and its first 32.
		whole, longer := strings.Repeat("w", shown), strings.Repeat("w", shown+1)
		if err := call([]byte(whole)); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("of %d bytes, %q", shown, whole)) || strings.Contains(err.Error(), "which begins") {
			t.Errorf("%s: the error for a text of exactly %d bytes reads %v; want \"of %d bytes, \" and the text in quotes, which is all of it", name, shown, err, shown)
		}
		if err := call([]byte(longer)); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("of %d bytes, which begins %q", shown+1, whole)) {
			t.Errorf("%s: the error for a text of %d bytes reads %v; want \"of %d bytes, which begins \" and its first %d bytes in quotes", name, shown+1, err, shown+1, shown)
		}
	}
	// A tag of the right length with a character that is no digit is quoted
	// whole: it is sixteen bytes.
	const upper = "0001A2B3C4D5E6FF"
	if err := new(ChannelTag).UnmarshalText([]byte(upper)); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), `"`+upper+`"`) {
		t.Errorf("the error for the tag %q: %v", upper, err)
	}
}

// encoding/json accepts the value null for any field and leaves the field
// as it was, without calling UnmarshalText. That holds for the Tag of a
// LinkStatus and for a ChannelTag read by itself, as the documentation of
// both says: the one JSON value that is not the text of a tag and is not
// refused.
func TestJSONNullLeavesAChannelTagAsItWas(t *testing.T) {
	status := goldenStatus()
	got := status
	if err := json.Unmarshal([]byte(`{"Tag":null}`), &got); err != nil || got != status {
		t.Errorf("a status whose Tag is null is read as %+v, %v; encoding/json accepts null and leaves the field as it was", got, err)
	}
	tag := status.Tag
	if err := json.Unmarshal([]byte(`null`), &tag); err != nil || tag != status.Tag {
		t.Errorf("null is read as the tag %s, %v; encoding/json accepts null and leaves the tag as it was", tag, err)
	}
	// Every other value that is no string is refused, and so is the text
	// null in a string.
	for _, value := range []string{`"null"`, `0`, `false`, `{}`, `[]`} {
		got = status
		if err := json.Unmarshal([]byte(`{"Tag":`+value+`}`), &got); err == nil || got.Tag != status.Tag {
			t.Errorf("a status whose Tag is %s is read with the tag %s, %v", value, got.Tag, err)
		}
	}
}
