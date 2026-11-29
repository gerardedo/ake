// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/rand"
	"encoding"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// ChannelTag has the text methods the encodings look for.
var (
	_ fmt.Stringer             = ChannelTag{}
	_ encoding.TextMarshaler   = ChannelTag{}
	_ encoding.TextUnmarshaler = (*ChannelTag)(nil)
)

// The text of a tag is its bytes in order as lower-case hexadecimal, twice
// as many characters as it has bytes, from String and from MarshalText
// alike, and UnmarshalText reads it back to the same tag, for the zero tag
// and for random ones.
func TestChannelTagTextRoundTrips(t *testing.T) {
	tags := []ChannelTag{{}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}}
	for range 256 {
		var tag ChannelTag
		if _, err := rand.Read(tag[:]); err != nil {
			t.Fatal(err)
		}
		tags = append(tags, tag)
	}
	for _, tag := range tags {
		want := hex.EncodeToString(tag[:])
		text, err := tag.MarshalText()
		if err != nil || string(text) != want || tag.String() != want || len(text) != 2*ChannelTagSize {
			t.Fatalf("the tag of bytes %v is written as %q (String %q), %v; want %q", tag[:], text, tag.String(), err, want)
		}
		got := ChannelTag{0x5a, 0x5a}
		if err := got.UnmarshalText(text); err != nil || got != tag {
			t.Fatalf("%q is read as the tag of bytes %v, %v; want %v", text, got[:], err, tag[:])
		}
		// The text package fmt prints is the same, for the verbs that
		// print text.
		if printed := fmt.Sprintf("%v %s", tag, tag); printed != want+" "+want {
			t.Fatalf("fmt prints the tag of bytes %v as %q, want %q twice", tag[:], printed, want)
		}
	}
	if text := (ChannelTag{}).String(); text != strings.Repeat("0", 2*ChannelTagSize) {
		t.Errorf("the zero tag is written as %q", text)
	}
}

// UnmarshalText accepts the one form MarshalText writes and nothing else.
// Upper-case letters, a prefix, spaces, quotes, a character that is no
// hexadecimal digit and every other length, the empty text included, are
// refused with an error matching ErrMalformed, and the tag is as it was.
func TestChannelTagRefusesEveryOtherText(t *testing.T) {
	const good = "0001a2b3c4d5e6ff"
	malformed := map[string]string{
		"empty":                       "",
		"one character":               "0",
		"one character short":         good[:len(good)-1],
		"one byte short":              good[:len(good)-2],
		"one character long":          good + "0",
		"one byte long":               good + "00",
		"twice the length":            good + good,
		"upper case":                  "0001A2B3C4D5E6FF",
		"one upper-case letter":       "0001a2b3c4d5e6fF",
		"0x prefix, right length":     "0x01a2b3c4d5e6ff",
		"0x prefix before the text":   "0x" + good,
		"leading space":               " " + good,
		"trailing space":              good + " ",
		"space in place of a digit":   " 001a2b3c4d5e6ff",
		"trailing newline":            good + "\n",
		"newline in place of a digit": "0001a2b3c4d5e6f\n",
		"quoted":                      `"` + good + `"`,
		"quotes in place of digits":   `"001a2b3c4d5e6f"`,
		"a letter past f":             "0001a2b3c4d5e6fg",
		"a character before 0":        "0001a2b3c4d5e6f/",
		"a character after 9":         "0001a2b3c4d5e6f:",
		"a character before a":        "0001a2b3c4d5e6f`",
		"a sign":                      "+001a2b3c4d5e6ff",
		"separated bytes":             "00:01:a2:b3:c4:d",
		"separated bytes, all eight":  "00:01:a2:b3:c4:d5:e6:ff",
		"a NUL":                       "0001a2b3c4d5e6f\x00",
		"a byte above ASCII":          "0001a2b3c4d5e6f\xe9",
		"full-width digits":           "００01a2b3c4",
		"the bytes as a JSON array":   "[0,1,162,179,196,213,230,255]",
		"base64 of the bytes":         "AAGis8TV5v8=",
		"a name":                      "ChannelTag(1)",
	}
	held := ChannelTag{1, 2, 3, 4, 5, 6, 7, 8}
	for name, text := range malformed {
		tag := held
		err := tag.UnmarshalText([]byte(text))
		if !errors.Is(err, ErrMalformed) || tag != held {
			t.Errorf("%s: %q is read as the tag of bytes %v, %v; want an error matching ErrMalformed and the tag as it was", name, text, tag[:], err)
		}
	}
	// Every character that is no lower-case hexadecimal digit is refused in
	// every place of a text of the right length.
	for c := range 256 {
		isDigit := c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
		for place := range len(good) {
			text := []byte(good)
			text[place] = byte(c)
			tag := held
			err := tag.UnmarshalText(text)
			if isDigit && (err != nil || tag == held) {
				t.Fatalf("%q is refused: %v", text, err)
			}
			if !isDigit && (!errors.Is(err, ErrMalformed) || tag != held) {
				t.Fatalf("%q, with the byte %#x in place %d, is read as the tag of bytes %v, %v", text, c, place, tag[:], err)
			}
		}
	}
}

// goldenStatus is the LinkStatus whose stored forms the tests below hold.
func goldenStatus() LinkStatus {
	return LinkStatus{
		Up: true, Tag: ChannelTag{0x00, 0x01, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xff}, Initiator: true,
		Epoch: 7, ReceiveEpoch: 6, Rekeying: true, NextSequence: 1<<40 + 5,
		Attempt: true, Answered: true, Candidates: 3, Seeking: true,
		StartAfter: time.Unix(1700000000, 123).UTC(), Probing: true, Confirming: true,
		ProbeAfter: time.Unix(1700000100, 0).UTC(), MaxSkip: 64, ReplayWindow: 1024,
	}
}

// encoding/json writes the tag of a LinkStatus as its text, one string, and
// reads the status back from it. It reads no other form of the tag: not
// the array of numbers that an array of bytes is written as, and not text
// that UnmarshalText refuses.
func TestLinkStatusCarriesItsTagAsTextInJSON(t *testing.T) {
	status := goldenStatus()
	const want = `{"Up":true,"Tag":"0001a2b3c4d5e6ff","Initiator":true,"Epoch":7,"ReceiveEpoch":6,"Rekeying":true,` +
		`"NextSequence":1099511627781,"Attempt":true,"Answered":true,"Candidates":3,"Seeking":true,` +
		`"StartAfter":"2023-11-14T22:13:20.000000123Z","Probing":true,"Confirming":true,` +
		`"ProbeAfter":"2023-11-14T22:15:00Z","MaxSkip":64,"ReplayWindow":1024}`
	raw, err := json.Marshal(status)
	if err != nil || string(raw) != want {
		t.Fatalf("encoding/json writes the status as\n%s\n%v; want\n%s", raw, err, want)
	}
	var got LinkStatus
	if err := json.Unmarshal(raw, &got); err != nil || got != status {
		t.Fatalf("the status read back from JSON: %+v, %v", got, err)
	}
	if raw, err = json.Marshal(LinkStatus{}); err != nil || !strings.Contains(string(raw), `"Tag":"0000000000000000"`) {
		t.Errorf("encoding/json writes the zero status as %s, %v", raw, err)
	}
	if err := json.Unmarshal(raw, &got); err != nil || got != (LinkStatus{}) {
		t.Errorf("the zero status read back from JSON: %+v, %v", got, err)
	}

	for _, tag := range []string{`[0,1,162,179,196,213,230,255]`, `"0001A2B3C4D5E6FF"`, `""`, `"0001a2b3c4d5e6"`, `7`} {
		got = status
		err := json.Unmarshal([]byte(`{"Tag":`+tag+`}`), &got)
		if err == nil || got.Tag != status.Tag {
			t.Errorf("a status whose Tag is %s is read with the tag %s, %v", tag, got.Tag, err)
		}
		if strings.HasPrefix(tag, `"`) && !errors.Is(err, ErrMalformed) {
			t.Errorf("a status whose Tag is the text %s: %v, want an error matching ErrMalformed", tag, err)
		}
	}
}

// A map keyed by ChannelTag passes through encoding/json, each key written
// as the text of its tag, and a key that is not that text is refused.
func TestChannelTagIsAJSONMapKey(t *testing.T) {
	byTag := map[ChannelTag]string{
		{}: "zero",
		{0, 1, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xff}:       "one",
		{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8}: "two",
	}
	const want = `{"0000000000000000":"zero","0001a2b3c4d5e6ff":"one","fffefdfcfbfaf9f8":"two"}`
	raw, err := json.Marshal(byTag)
	if err != nil || string(raw) != want {
		t.Fatalf("encoding/json writes the map as %s, %v; want %s", raw, err, want)
	}
	got := map[ChannelTag]string{}
	if err := json.Unmarshal(raw, &got); err != nil || len(got) != len(byTag) {
		t.Fatalf("the map read back from JSON: %v, %v", got, err)
	}
	for tag, name := range byTag {
		if got[tag] != name {
			t.Errorf("the map read back from JSON holds %q for the tag %s, want %q", got[tag], tag, name)
		}
	}
	for _, key := range []string{"0001A2B3C4D5E6FF", "0001a2b3c4d5e6", "", "0x01a2b3c4d5e6ff"} {
		if err := json.Unmarshal([]byte(`{"`+key+`":"x"}`), &got); !errors.Is(err, ErrMalformed) {
			t.Errorf("a map with the key %q: %v, want an error matching ErrMalformed", key, err)
		}
	}
}

// statusGobWithoutTextMethods and tagGobWithoutTextMethods are what
// encoding/gob writes for goldenStatus and for its tag where ChannelTag is
// declared as the plain array of bytes, with no method: one Encode of each
// on a new Encoder, in a process that encodes nothing else.
const (
	statusGobWithoutTextMethods = "fffa7f0301010a4c696e6b53746174757301ff8000011101025570010200010354616701ff82000109496e69746961746f72010200010545706f6368010600010c5265636569766545706f6368010600010852656b6579696e67010200010c4e65787453657175656e63650106000107417474656d70740102000108416e737765726564010200010a43616e6469646174657301040001075365656b696e67010200010a5374617274416674657201ff8400010750726f62696e67010200010a436f6e6669726d696e67010200010a50726f6265416674657201ff840001074d6178536b6970010600010c5265706c617957696e646f7701060000001aff810101010a4368616e6e656c54616701ff820001060110000010ff830501010454696d6501ff8400000059ff80010101080001ffa2ffb3ffc4ffd5ffe6ffff010101070106010101fa0100000000050101010101060101010f010000000edce5e8000000007bffff01010101010f010000000edce5e86400000000ffff014001fe040000"
	tagGobWithoutTextMethods    = "1aff810101010a4368616e6e656c54616701ff820001060110000012ff8200080001ffa2ffb3ffc4ffd5ffe6ffff"
)

// encoding/gob does not use the text methods: it writes a tag as the array
// of eight bytes that the type is. What gob writes for a status and for a
// tag of a type without the methods is read with them, to the same values.
// What gob writes with them holds the tag as those eight values and not as
// its text, and is read as a status by a type that has no method at all.
// A gob stream numbers its types in the order a process first met them, so
// the bytes written here are compared by their parts and by what they
// decode to, and not whole.
func TestChannelTagTextMethodsAreNotInGob(t *testing.T) {
	status := goldenStatus()
	stored, err := hex.DecodeString(statusGobWithoutTextMethods)
	if err != nil {
		t.Fatal(err)
	}
	var got LinkStatus
	if err := gob.NewDecoder(bytes.NewReader(stored)).Decode(&got); err != nil || got != status {
		t.Fatalf("the status gob writes without the text methods is read as %+v, %v; want %+v", got, err, status)
	}
	if stored, err = hex.DecodeString(tagGobWithoutTextMethods); err != nil {
		t.Fatal(err)
	}
	var tag ChannelTag
	if err := gob.NewDecoder(bytes.NewReader(stored)).Decode(&tag); err != nil || tag != status.Tag {
		t.Fatalf("the tag gob writes without the text methods is read as %s, %v; want %s", tag, err, status.Tag)
	}

	var stream bytes.Buffer
	if err := gob.NewEncoder(&stream).Encode(status); err != nil {
		t.Fatal(err)
	}
	written := stream.Bytes()
	// A value of an array of bytes is written as its length and then each
	// byte as an unsigned integer: one byte below 128, and 0xff before a
	// byte from 128 up.
	arrayValue, err := hex.DecodeString("080001ffa2ffb3ffc4ffd5ffe6ffff")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(written, arrayValue) || bytes.Contains(written, []byte(status.Tag.String())) {
		t.Errorf("gob writes the status as %x: want the tag as its eight bytes, %x, and not as its text", written, arrayValue)
	}
	// The value of the status, which follows the descriptions of its
	// types, is byte for byte what gob writes without the methods; only
	// the number of the type before it depends on the process.
	const valueWithoutTextMethods = "010101080001ffa2ffb3ffc4ffd5ffe6ffff010101070106010101fa0100000000050101010101060101010f010000000edce5e8000000007bffff01010101010f010000000edce5e86400000000ffff014001fe040000"
	value, err := hex.DecodeString(valueWithoutTextMethods)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(statusGobWithoutTextMethods, valueWithoutTextMethods) || !bytes.HasSuffix(written, value) {
		t.Errorf("gob writes the status as\n%x\nwhich does not end with the value written without the text methods,\n%x", written, value)
	}
	// The descriptions give the tag's type as an array, as for a type
	// with no methods.
	arrayType, err := hex.DecodeString("0101010a4368616e6e656c54616701")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(written, arrayType) {
		t.Errorf("gob writes the status as %x, without ChannelTag described as an array type (%x)", written, arrayType)
	}

	// The same fields with types that have no methods, as gob matches them
	// by name.
	type plainStatus struct {
		Up           bool
		Tag          [ChannelTagSize]byte
		Initiator    bool
		Epoch        uint32
		ReceiveEpoch uint32
		Rekeying     bool
		NextSequence uint64
		Attempt      bool
		Answered     bool
		Candidates   int
		Seeking      bool
		StartAfter   time.Time
		Probing      bool
		Confirming   bool
		ProbeAfter   time.Time
		MaxSkip      uint
		ReplayWindow uint
	}
	var plain plainStatus
	if err := gob.NewDecoder(bytes.NewReader(written)).Decode(&plain); err != nil {
		t.Fatalf("the status gob writes, read by a type with no methods: %v", err)
	}
	if plain.Tag != [ChannelTagSize]byte(status.Tag) || plain.NextSequence != status.NextSequence || !plain.StartAfter.Equal(status.StartAfter) || plain.ReplayWindow != status.ReplayWindow {
		t.Errorf("the status gob writes, read by a type with no methods: %+v", plain)
	}
	stream.Reset()
	if err := gob.NewEncoder(&stream).Encode(plain); err != nil {
		t.Fatal(err)
	}
	got = LinkStatus{}
	if err := gob.NewDecoder(&stream).Decode(&got); err != nil || got != status {
		t.Errorf("what gob writes for a type with no methods is read as the status %+v, %v", got, err)
	}

	// A map keyed by tag passes through gob as well.
	byTag := map[ChannelTag]int{status.Tag: 1, {}: 2}
	stream.Reset()
	if err := gob.NewEncoder(&stream).Encode(byTag); err != nil {
		t.Fatal(err)
	}
	var gotMap map[ChannelTag]int
	if err := gob.NewDecoder(&stream).Decode(&gotMap); err != nil || len(gotMap) != 2 || gotMap[status.Tag] != 1 || gotMap[ChannelTag{}] != 2 {
		t.Errorf("a map keyed by tag read back from gob: %v, %v", gotMap, err)
	}
}

// A LinkOutput whose OpenedAt names a channel passes through encoding/gob
// with that position, and gob writes the position's tag as the array of
// eight bytes, as it does a LinkStatus's, and its direction as its number:
// a type whose OpenedAt.Tag is that array and whose OpenedAt.Direction is
// a uint8 reads them. A DriverOutput's position, whose tag is zero, passes
// through gob as well.
func TestLinkOutputPassesItsPositionThroughGob(t *testing.T) {
	out := LinkOutput{
		Delivered: true,
		Opened:    true,
		OpenedAt:  RecordPosition{Tag: ChannelTag{0xab, 1, 2, 3, 4, 5, 6, 0xcd}, Direction: ResponderToInitiator, Epoch: 2, Sequence: 1 << 40},
	}
	var stream bytes.Buffer
	if err := gob.NewEncoder(&stream).Encode(out); err != nil {
		t.Fatal(err)
	}
	written := stream.Bytes()
	var got LinkOutput
	if err := gob.NewDecoder(bytes.NewReader(written)).Decode(&got); err != nil || !reflect.DeepEqual(got, out) {
		t.Fatalf("a LinkOutput read back from gob: %+v, %v", got, err)
	}
	var plain struct {
		Delivered, Opened bool
		OpenedAt          struct {
			Tag       [ChannelTagSize]byte
			Direction uint8
			Epoch     uint32
			Sequence  uint64
		}
	}
	if err := gob.NewDecoder(bytes.NewReader(written)).Decode(&plain); err != nil || plain.OpenedAt.Tag != [ChannelTagSize]byte(out.OpenedAt.Tag) ||
		Direction(plain.OpenedAt.Direction) != out.OpenedAt.Direction || plain.OpenedAt.Sequence != out.OpenedAt.Sequence {
		t.Fatalf("the gob of a LinkOutput read by a type with no methods: %+v, %v", plain, err)
	}

	driver := DriverOutput{Opened: true, OpenedAt: RecordPosition{Direction: InitiatorToResponder, Epoch: 1, Sequence: 5}}
	stream.Reset()
	if err := gob.NewEncoder(&stream).Encode(driver); err != nil {
		t.Fatal(err)
	}
	var gotDriver DriverOutput
	if err := gob.NewDecoder(&stream).Decode(&gotDriver); err != nil || !reflect.DeepEqual(gotDriver, driver) {
		t.Fatalf("a DriverOutput read back from gob: %+v, %v", gotDriver, err)
	}
}

// Of the exported structs of the package, LinkStatus, RecordPosition, and
// LinkOutput and DriverOutput, through their OpenedAt, hold a tag, and the
// encodings of each are examined: LinkStatus's above, RecordPosition's by
// its document test, LinkOutput's JSON with a tag that is not zero and
// DriverOutput's with the zero tag a Driver reports, by
// TestOutputsRoundTripThroughJSON, and their gob by
// TestLinkOutputPassesItsPositionThroughGob. The option structs hold none,
// so the text form of a tag is in no encoding of theirs. The test fails
// when a ChannelTag is added to another, so that the encodings of that
// struct are then examined.
func TestOnlyLinkStatusRecordPositionAndTheOutputsHoldAChannelTag(t *testing.T) {
	tagType := reflect.TypeOf(ChannelTag{})
	var holds func(typ reflect.Type, seen map[reflect.Type]bool) bool
	holds = func(typ reflect.Type, seen map[reflect.Type]bool) bool {
		if typ == tagType {
			return true
		}
		if seen[typ] {
			return false
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			return holds(typ.Elem(), seen)
		case reflect.Map:
			return holds(typ.Key(), seen) || holds(typ.Elem(), seen)
		case reflect.Struct:
			for i := range typ.NumField() {
				if holds(typ.Field(i).Type, seen) {
					return true
				}
			}
		}
		return false
	}
	for _, value := range []any{
		ChannelOptions{}, RekeyConfirmation{}, DriverOptions{}, DriverOutput{},
		LinkOptions{}, LinkOutput{}, LinkStatus{}, RecordPosition{},
	} {
		typ := reflect.TypeOf(value)
		want := typ.Name() == "LinkStatus" || typ.Name() == "RecordPosition" || typ.Name() == "LinkOutput" || typ.Name() == "DriverOutput"
		if got := holds(typ, map[reflect.Type]bool{}); got != want {
			t.Errorf("%s holds a ChannelTag: %v, want %v", typ.Name(), got, want)
		}
	}
}
