// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Every event is written as the name String gives it and read back as the
// same value, a value without a name as LinkEvent(n) or DriverEvent(n), and
// a text that is neither is refused and changes nothing.
func TestEventsAreEncodedAsTheirNames(t *testing.T) {
	for n := range 256 {
		link, driver := LinkEvent(n), DriverEvent(n)
		text, err := link.MarshalText()
		if err != nil || string(text) != link.String() {
			t.Fatalf("LinkEvent(%d).MarshalText() = %q, %v; String is %q", n, text, err, link)
		}
		var gotLink LinkEvent
		if err := gotLink.UnmarshalText(text); err != nil || gotLink != link {
			t.Fatalf("LinkEvent(%d) written as %q is read back as %d, %v", n, text, gotLink, err)
		}
		if text, err = driver.MarshalText(); err != nil || string(text) != driver.String() {
			t.Fatalf("DriverEvent(%d).MarshalText() = %q, %v; String is %q", n, text, err, driver)
		}
		var gotDriver DriverEvent
		if err := gotDriver.UnmarshalText(text); err != nil || gotDriver != driver {
			t.Fatalf("DriverEvent(%d) written as %q is read back as %d, %v", n, text, gotDriver, err)
		}
	}
	// Every event that has a name is written as one. The last of each list
	// is named here, so that an event added after it is noticed.
	if LinkEvent(linkEvents-1) != LinkInbandRekeyAborted || DriverEvent(driverEvents-1) != DriverInbandRekeyAborted {
		t.Fatal("an event was added after the last one this test knows")
	}
	for e := LinkNoEvent; e < linkEvents; e++ {
		if strings.HasPrefix(e.String(), "LinkEvent(") {
			t.Errorf("LinkEvent %d has no name", uint8(e))
		}
	}
	for e := DriverNoEvent; e < driverEvents; e++ {
		if strings.HasPrefix(e.String(), "DriverEvent(") {
			t.Errorf("DriverEvent %d has no name", uint8(e))
		}
	}
	// A value that has a name is also read from its number, so that what one
	// version wrote for an event it had no name for is read by a later one.
	var named LinkEvent
	if err := named.UnmarshalText([]byte("LinkEvent(3)")); err != nil || named != LinkDown {
		t.Errorf("LinkEvent(3) is read as %v, %v", named, err)
	}
	for _, text := range []string{
		"", "Up", "up ", "rebuild required", "LinkEvent", "LinkEvent()", "LinkEvent(256)", "LinkEvent(-1)",
		"LinkEvent(+1)", "LinkEvent(01)", "LinkEvent(1", "LinkEvent(1))", "DriverEvent(1)", "3",
	} {
		link := LinkStalled
		if err := link.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || link != LinkStalled {
			t.Errorf("LinkEvent read from %q: %v, %v", text, link, err)
		}
	}
	for _, text := range []string{"", "up", "Rekey completed", "DriverEvent(256)", "DriverEvent(007)", "LinkEvent(1)", "1"} {
		driver := DriverRekeyAborted
		if err := driver.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || driver != DriverRekeyAborted {
			t.Errorf("DriverEvent read from %q: %v, %v", text, driver, err)
		}
	}
}

// A LinkOutput and a DriverOutput pass through encoding/json unchanged, with
// their events as readable names: the events of a LinkOutput are an array of
// names and not the base64 text a slice of bytes is written as, and the
// event of a DriverOutput is a name and not a number. OpenedAt is written as
// its four fields, the channel tag as its text and the direction as its
// name, and a DriverOutput's with the zero tag. The blank first field of
// each type is not encoded and does not stand in the way.
func TestOutputsRoundTripThroughJSON(t *testing.T) {
	link := LinkOutput{
		Plaintext:     []byte("data"),
		Delivered:     true,
		Lost:          3,
		Send:          [][]byte{{1, 2, 3}, {4}},
		SendHandshake: [][]byte{{5, 6}},
		SendHint:      true,
		NeedHandshake: true,
		Request:       7,
		Opened:        true,
		OpenedAt:      RecordPosition{Tag: ChannelTag{0xab, 1, 2, 3, 4, 5, 6, 0xcd}, Direction: ResponderToInitiator, Epoch: 2, Sequence: 1 << 40},
		Known:         true,
		Events:        []LinkEvent{LinkUp, LinkLossAnomaly, LinkEvent(200)},
	}
	raw, err := json.Marshal(link)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"Events":["up","loss anomaly","LinkEvent(200)"]`; !strings.Contains(string(raw), want) {
		t.Fatalf("a LinkOutput is encoded as %s, which does not hold %s", raw, want)
	}
	if want := `"OpenedAt":{"Tag":"ab010203040506cd","Direction":"responder to initiator","Epoch":2,"Sequence":1099511627776}`; !strings.Contains(string(raw), want) {
		t.Fatalf("a LinkOutput is encoded as %s, which does not hold its position as %s", raw, want)
	}
	var gotLink LinkOutput
	if err := json.Unmarshal(raw, &gotLink); err != nil || !reflect.DeepEqual(gotLink, link) {
		t.Fatalf("a LinkOutput read back from %s: %+v, %v", raw, gotLink, err)
	}
	if err := json.Unmarshal([]byte(`{"Events":["up","sideways"]}`), &gotLink); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a LinkOutput with an event of an unknown name: %v", err)
	}
	// A LinkOutput with no events.
	if raw, err = json.Marshal(LinkOutput{}); err != nil || !strings.Contains(string(raw), `"Events":null`) {
		t.Fatalf("an empty LinkOutput is encoded as %s, %v", raw, err)
	}
	gotLink = LinkOutput{}
	if err := json.Unmarshal(raw, &gotLink); err != nil || !reflect.DeepEqual(gotLink, LinkOutput{}) {
		t.Fatalf("an empty LinkOutput read back from %s: %+v, %v", raw, gotLink, err)
	}

	driver := DriverOutput{
		Plaintext:   []byte("data"),
		Delivered:   true,
		Send:        [][]byte{{7, 8}},
		Event:       DriverRekeyCompleted,
		Opened:      true,
		OpenedAt:    RecordPosition{Direction: InitiatorToResponder, Epoch: 3, Sequence: 9},
		Lost:        2,
		LossUnknown: true,
		LossAnomaly: true,
	}
	if raw, err = json.Marshal(driver); err != nil {
		t.Fatal(err)
	}
	if want := `"Event":"rekey completed"`; !strings.Contains(string(raw), want) {
		t.Fatalf("a DriverOutput is encoded as %s, which does not hold %s", raw, want)
	}
	if want := `"OpenedAt":{"Tag":"0000000000000000","Direction":"initiator to responder","Epoch":3,"Sequence":9}`; !strings.Contains(string(raw), want) {
		t.Fatalf("a DriverOutput is encoded as %s, which does not hold its position as %s", raw, want)
	}
	var gotDriver DriverOutput
	if err := json.Unmarshal(raw, &gotDriver); err != nil || !reflect.DeepEqual(gotDriver, driver) {
		t.Fatalf("a DriverOutput read back from %s: %+v, %v", raw, gotDriver, err)
	}
	if err := json.Unmarshal([]byte(`{"Event":2}`), &gotDriver); err == nil {
		t.Fatal("a DriverOutput whose event is a number was read")
	}
	if err := json.Unmarshal([]byte(`{"Event":"finished"}`), &gotDriver); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a DriverOutput with an event of an unknown name: %v", err)
	}
}

// The name of every event is fixed: MarshalText writes it, so it is in
// whatever an application stored or logged, and a name that changed would
// not be read back. The table states each one, the zero value's included.
func TestEventNamesAreFixed(t *testing.T) {
	links := []struct {
		event LinkEvent
		name  string
	}{
		{LinkNoEvent, "none"},
		{LinkUp, "up"},
		{LinkReplaced, "replaced"},
		{LinkDown, "down"},
		{LinkStalled, "stalled"},
		{LinkRekeyCompleted, "rekey completed"},
		{LinkRekeyAborted, "rekey aborted"},
		{LinkOptionsMismatch, "options mismatch"},
		{LinkLossUnknown, "loss unknown"},
		{LinkLossAnomaly, "loss anomaly"},
		{LinkRecovered, "recovered"},
		{LinkInbandRekeyCompleted, "in-band rekey completed"},
		{LinkInbandRekeyAborted, "in-band rekey aborted"},
	}
	if len(links) != int(linkEvents) {
		t.Fatalf("the table names %d LinkEvents and there are %d", len(links), linkEvents)
	}
	for i, c := range links {
		if int(c.event) != i {
			t.Errorf("%q is LinkEvent %d, and row %d of the table", c.name, uint8(c.event), i)
		}
		text, err := c.event.MarshalText()
		if err != nil || string(text) != c.name || c.event.String() != c.name {
			t.Errorf("LinkEvent %d is written as %q (String %q), %v; its name is %q", uint8(c.event), text, c.event, err, c.name)
		}
		var got LinkEvent = 0xff
		if err := got.UnmarshalText([]byte(c.name)); err != nil || got != c.event {
			t.Errorf("%q is read as LinkEvent %d, %v; want %d", c.name, uint8(got), err, uint8(c.event))
		}
	}
	drivers := []struct {
		event DriverEvent
		name  string
	}{
		{DriverNoEvent, "none"},
		{DriverRekeyCompleted, "rekey completed"},
		{DriverRekeyAborted, "rekey aborted"},
		{DriverRebuildRequired, "rebuild required"},
		{DriverInbandRekeyCompleted, "in-band rekey completed"},
		{DriverInbandRekeyAborted, "in-band rekey aborted"},
	}
	if len(drivers) != int(driverEvents) {
		t.Fatalf("the table names %d DriverEvents and there are %d", len(drivers), driverEvents)
	}
	for i, c := range drivers {
		if int(c.event) != i {
			t.Errorf("%q is DriverEvent %d, and row %d of the table", c.name, uint8(c.event), i)
		}
		text, err := c.event.MarshalText()
		if err != nil || string(text) != c.name || c.event.String() != c.name {
			t.Errorf("DriverEvent %d is written as %q (String %q), %v; its name is %q", uint8(c.event), text, c.event, err, c.name)
		}
		var got DriverEvent = 0xff
		if err := got.UnmarshalText([]byte(c.name)); err != nil || got != c.event {
			t.Errorf("%q is read as DriverEvent %d, %v; want %d", c.name, uint8(got), err, uint8(c.event))
		}
	}
	// A handshake purpose is written the same way, and its names are fixed
	// likewise. The two purposes are the two bytes of the purpose record.
	purposes := []struct {
		purpose HandshakePurpose
		value   byte
		name    string
	}{
		{PurposeNewChannel, 0x01, "new channel"},
		{PurposeRekey, 0x02, "rekey"},
	}
	for _, c := range purposes {
		text, err := c.purpose.MarshalText()
		if err != nil || string(text) != c.name || c.purpose.String() != c.name || byte(c.purpose) != c.value {
			t.Errorf("HandshakePurpose %d is written as %q (String %q), %v; it is %d and its name is %q", byte(c.purpose), text, c.purpose, err, c.value, c.name)
		}
		var got HandshakePurpose = 0xff
		if err := got.UnmarshalText([]byte(c.name)); err != nil || got != c.purpose {
			t.Errorf("%q is read as HandshakePurpose %d, %v; want %d", c.name, byte(got), err, byte(c.purpose))
		}
	}
	// A channel tag has no name: its text is its bytes, and the form is
	// fixed likewise, lower-case hexadecimal in the order of the bytes.
	tags := []struct {
		tag  ChannelTag
		text string
	}{
		{ChannelTag{}, "0000000000000000"},
		{ChannelTag{0x00, 0x01, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xff}, "0001a2b3c4d5e6ff"},
		{ChannelTag{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, "ffffffffffffffff"},
	}
	for _, c := range tags {
		text, err := c.tag.MarshalText()
		if err != nil || string(text) != c.text || c.tag.String() != c.text {
			t.Errorf("the tag of bytes %v is written as %q (String %q), %v; its text is %q", c.tag[:], text, c.tag.String(), err, c.text)
		}
		got := ChannelTag{0x5a}
		if err := got.UnmarshalText([]byte(c.text)); err != nil || got != c.tag {
			t.Errorf("%q is read as the tag of bytes %v, %v; want %v", c.text, got[:], err, c.tag[:])
		}
	}
}

// A handshake purpose is encoded as its name, as an event is: encoding/json
// writes a string and not a number. A value that has no name is written in
// a form that is read back, for every value there is, and anything that is
// neither a name nor that form is refused and leaves the purpose as it was.
func TestHandshakePurposeIsEncodedAsItsName(t *testing.T) {
	raw, err := json.Marshal(struct{ Purpose HandshakePurpose }{PurposeRekey})
	if err != nil || string(raw) != `{"Purpose":"rekey"}` {
		t.Fatalf("a purpose is encoded as %s, %v", raw, err)
	}
	var read struct{ Purpose HandshakePurpose }
	if err := json.Unmarshal(raw, &read); err != nil || read.Purpose != PurposeRekey {
		t.Fatalf("a purpose read back from %s: %v, %v", raw, read.Purpose, err)
	}
	if err := json.Unmarshal([]byte(`{"Purpose":2}`), &read); err == nil {
		t.Fatal("a purpose that is a number was read")
	}
	for n := range 256 {
		purpose := HandshakePurpose(n)
		text, err := purpose.MarshalText()
		if err != nil {
			t.Fatalf("HandshakePurpose %d: %v", n, err)
		}
		named := purpose == PurposeNewChannel || purpose == PurposeRekey
		if form := fmt.Sprintf("HandshakePurpose(%d)", n); !named && string(text) != form {
			t.Errorf("HandshakePurpose %d, which has no name, is written as %q, want %q", n, text, form)
		}
		got := purpose + 1
		if err := got.UnmarshalText(text); err != nil || got != purpose {
			t.Errorf("HandshakePurpose %d, written as %q, is read as %d, %v", n, text, byte(got), err)
		}
		// The numeric form is read for a value that has a name as well.
		got = purpose + 1
		if err := got.UnmarshalText(fmt.Appendf(nil, "HandshakePurpose(%d)", n)); err != nil || got != purpose {
			t.Errorf("HandshakePurpose(%d) is read as %d, %v", n, byte(got), err)
		}
	}
	for _, text := range []string{
		"", "Rekey", "rekey ", " rekey", "new-channel", "newchannel", "none", "up", "HandshakePurpose(256)", "HandshakePurpose(-1)",
		"HandshakePurpose(+1)", "HandshakePurpose(01)", "HandshakePurpose(1", "HandshakePurpose(1))", "LinkEvent(1)", "2",
	} {
		purpose := PurposeRekey
		if err := purpose.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || purpose != PurposeRekey {
			t.Errorf("HandshakePurpose read from %q: %v, %v", text, purpose, err)
		}
	}
}

// An output is a value to act on. Its Dropped field holds an error, and an
// output with it set does not pass through encoding/json or encoding/gob:
// json writes the error as an empty object, so that its text is gone, and
// refuses to read that object back into the field; gob refuses to encode
// the output at all. With Dropped nil both encodings return the output as
// it was. A caller that logs outputs writes the error's text itself.
func TestOutputWithDroppedSetDoesNotPassThroughJSONOrGob(t *testing.T) {
	link := LinkOutput{Dropped: ErrNoChannel, Events: []LinkEvent{LinkDown}}
	driver := DriverOutput{Dropped: ErrReplay, Event: DriverRekeyAborted}
	for _, c := range []struct {
		name    string
		dropped any
		plain   any
		decoded func() any
	}{
		{"LinkOutput", link, LinkOutput{Events: []LinkEvent{LinkDown}, Opened: true}, func() any { return &LinkOutput{} }},
		{"DriverOutput", driver, DriverOutput{Event: DriverRekeyAborted, Opened: true}, func() any { return &DriverOutput{} }},
	} {
		raw, err := json.Marshal(c.dropped)
		if err != nil || !strings.Contains(string(raw), `"Dropped":{}`) {
			t.Errorf("a %s with Dropped set is written by encoding/json as %s, %v; want the error as an empty object", c.name, raw, err)
		}
		var typeErr *json.UnmarshalTypeError
		if err := json.Unmarshal(raw, c.decoded()); !errors.As(err, &typeErr) || typeErr.Field != "Dropped" {
			t.Errorf("a %s read back by encoding/json from %s: %v; want a type error for the field Dropped", c.name, raw, err)
		}
		var buf bytes.Buffer
		if err := gob.NewEncoder(&buf).Encode(c.dropped); err == nil || !strings.Contains(err.Error(), "type not registered for interface") {
			t.Errorf("a %s with Dropped set is encoded by encoding/gob: %v; want its refusal of an interface type that is not registered", c.name, err)
		}
		// With Dropped nil the output passes through both.
		if raw, err = json.Marshal(c.plain); err != nil || !strings.Contains(string(raw), `"Dropped":null`) {
			t.Errorf("a %s with Dropped nil is written by encoding/json as %s, %v", c.name, raw, err)
		}
		got := c.decoded()
		if err := json.Unmarshal(raw, got); err != nil || !reflect.DeepEqual(reflect.ValueOf(got).Elem().Interface(), c.plain) {
			t.Errorf("a %s with Dropped nil read back by encoding/json from %s: %+v, %v", c.name, raw, got, err)
		}
		buf.Reset()
		got = c.decoded()
		if err := gob.NewEncoder(&buf).Encode(c.plain); err != nil {
			t.Errorf("a %s with Dropped nil is refused by encoding/gob: %v", c.name, err)
		} else if err := gob.NewDecoder(&buf).Decode(got); err != nil || !reflect.DeepEqual(reflect.ValueOf(got).Elem().Interface(), c.plain) {
			t.Errorf("a %s with Dropped nil read back by encoding/gob: %+v, %v", c.name, got, err)
		}
	}
	// What a caller that logs outputs does: the text of the error, beside
	// the output with the field cleared.
	text := link.Dropped.Error()
	link.Dropped = nil
	if raw, err := json.Marshal(struct {
		Output  LinkOutput
		Dropped string
	}{link, text}); err != nil || !strings.Contains(string(raw), `"Dropped":"ake/record: link holds no such channel"`) {
		t.Errorf("an output logged with the text of its error is written as %s, %v", raw, err)
	}
}
