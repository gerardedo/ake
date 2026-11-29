// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"encoding"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
	"edo.dev/ake/record"
)

// textCase is one fixed-size byte type of the module, which has a text
// form.
type textCase struct {
	// zero returns a pointer to a new zero value of the type.
	zero func() any
	// refused is the error a text the type refuses matches.
	refused error
	// quotes reports whether that error quotes the text it refuses.
	quotes bool
	// shown is what String and every fmt verb print, when that is not the
	// text form.
	shown string
}

func (c textCase) typ() reflect.Type { return reflect.TypeOf(c.zero()).Elem() }

// privateKeyShown is what String and fmt print of an X25519PrivateKey.
const privateKeyShown = "X25519PrivateKey(…)"

// textCases are the fixed-size byte types of the three packages.
func textCases() []textCase {
	return []textCase{
		{func() any { return new(ake.PublicIdentity) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.X25519PublicKey) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.X25519PrivateKey) }, ake.ErrWire, false, privateKeyShown},
		{func() any { return new(ake.MLKEMEncapsulationKey) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.MLKEMCiphertext) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.EnvelopeDigest) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.InitialMessageDigest) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.OneTimePreKeyDigest) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.SessionBinding) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.StatementKeyID) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.StatementOperationID) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.StatementCreationID) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.StatementDigest) }, ake.ErrWire, true, ""},
		{func() any { return new(ake.StatementPublicKey) }, ake.ErrWire, true, ""},
		{func() any { return new(prekey.BatchID) }, ake.ErrWire, true, ""},
		{func() any { return new(record.ConfirmationTag) }, record.ErrMalformed, true, ""},
		{func() any { return new(record.ChannelTag) }, record.ErrMalformed, true, ""},
		{func() any { return new(record.LinkOptionsDigest) }, record.ErrMalformed, true, ""},
	}
}

// arrayBytes returns the bytes of the array that p points to, sharing its
// memory.
func arrayBytes(p any) []byte {
	v := reflect.ValueOf(p).Elem()
	return v.Slice(0, v.Len()).Bytes()
}

// patterned returns a new value of the case's type whose bytes count up
// from first, and its text form. A first of 0xab puts letters in the text.
func patterned(c textCase, first int) (any, string) {
	p := c.zero()
	raw := arrayBytes(p)
	for i := range raw {
		raw[i] = byte(first + i)
	}
	return p, hex.EncodeToString(raw)
}

// jsonCodec is one JSON package.
type jsonCodec struct {
	name      string
	marshal   func(any) ([]byte, error)
	unmarshal func([]byte, any) error
}

var jsonV1 = jsonCodec{"encoding/json", json.Marshal, json.Unmarshal}

// otherTexts returns texts that differ from valid, a text form, in one way
// each, by that way.
func otherTexts(valid string) map[string]string {
	upper := strings.ToUpper(valid)
	if upper == valid {
		// A text of digits alone has no letter to write in upper case.
		upper = "A" + valid[1:]
	}
	return map[string]string{
		"the empty text":                         "",
		"one byte short":                         valid[:len(valid)-2],
		"one byte long":                          valid + "00",
		"an odd length":                          valid[:len(valid)-1],
		"upper case":                             upper,
		"a 0x prefix in place of the first byte": "0x" + valid[2:],
		"a 0x prefix":                            "0x" + valid,
		"a leading space":                        " " + valid[1:],
		"a letter past f":                        "g" + valid[1:],
		// The characters next to the ranges a digit is read from: before 0,
		// after 9, before A and before a.
		"a slash":      "/" + valid[1:],
		"a colon":      ":" + valid[1:],
		"an at sign":   "@" + valid[1:],
		"a back quote": "`" + valid[1:],
		// Other bytes before the letter: a decoder that wrote as it read
		// would leave them in the value.
		"a letter past f at the end": "00" + valid[2:len(valid)-1] + "g",
	}
}

// otherJSONValues returns JSON values that are not the text form valid of
// the bytes raw, by what each is: each text of otherTexts as a string, the
// bytes as an array of numbers, which is how encoding/json writes a bare
// byte array, and as base64, which is how encoding/json/v2 writes one, and
// values of other kinds.
func otherJSONValues(valid string, raw []byte) map[string]string {
	values := map[string]string{}
	for what, text := range otherTexts(valid) {
		quoted, err := json.Marshal(text)
		if err != nil {
			panic(err)
		}
		values["the string of "+what] = string(quoted)
	}
	numbers := make([]int, len(raw))
	for i, b := range raw {
		numbers[i] = int(b)
	}
	array, err := json.Marshal(numbers)
	if err != nil {
		panic(err)
	}
	values["an array of numbers"] = string(array)
	values["base64"] = `"` + base64.StdEncoding.EncodeToString(raw) + `"`
	values["a number"] = "0"
	values["an object"] = "{}"
	values["true"] = "true"
	return values
}

// Each fixed-size byte value of the module has one text form, its bytes in
// order as lower-case hexadecimal: MarshalText and encoding/json give it,
// and UnmarshalText reads it back. String and the fmt verbs %v and %s give
// it too, and %x formats that text, as the documentation says, and not the
// bytes; an X25519PrivateKey prints as "X25519PrivateKey(…)" with each of
// them. Every byte value is written and read.
func TestFixedSizeValuesAreWrittenAsLowerCaseHexadecimal(t *testing.T) {
	for _, c := range textCases() {
		name := c.typ().Name()
		size := c.typ().Len()
		for first := 0; first < 256; first += size {
			p, want := patterned(c, first)
			value := reflect.ValueOf(p).Elem().Interface()
			text, err := p.(encoding.TextMarshaler).MarshalText()
			if err != nil || string(text) != want {
				t.Errorf("%s.MarshalText = %q, %v; want %q", name, text, err, want)
			}
			printed, printedHex := want, hex.EncodeToString([]byte(want))
			if c.shown != "" {
				printed, printedHex = c.shown, c.shown
			}
			if got := p.(fmt.Stringer).String(); got != printed {
				t.Errorf("%s.String = %q, want %q", name, got, printed)
			}
			for _, verb := range []string{"%v", "%s"} {
				if got := fmt.Sprintf(verb, value); got != printed {
					t.Errorf("%s printed with %s is %q, want %q", name, verb, got, printed)
				}
			}
			if got := fmt.Sprintf("%x", value); got != printedHex {
				t.Errorf("%s printed with %%x is %q, want %q", name, got, printedHex)
			}
			if got := fmt.Sprintf("%x", arrayBytes(p)); got != want {
				t.Errorf("the bytes of %s printed with %%x are %q, want %q", name, got, want)
			}
			back := c.zero()
			if err := back.(encoding.TextUnmarshaler).UnmarshalText(text); err != nil || !bytes.Equal(arrayBytes(back), arrayBytes(p)) {
				t.Errorf("%s.UnmarshalText(%q) = %v, and reads %x; want %x", name, text, err, arrayBytes(back), arrayBytes(p))
			}
		}
	}
}

// UnmarshalText reads the text form and nothing else. It refuses every
// other text with the error of its package for a malformed encoding, and a
// nil receiver with ake.ErrUsage, and leaves the value as it was. The error
// states the length of the text and stays short whatever the text was; for
// a private key it quotes none of the text, which may hold the key.
func TestFixedSizeValuesRefuseEveryOtherText(t *testing.T) {
	for _, c := range textCases() {
		name := c.typ().Name()
		p, valid := patterned(c, 0xab)
		raw := arrayBytes(p)
		kept := bytes.Clone(raw)
		read := p.(encoding.TextUnmarshaler)
		for what, text := range otherTexts(valid) {
			err := read.UnmarshalText([]byte(text))
			if !errors.Is(err, c.refused) {
				t.Errorf("%s.UnmarshalText of %s: %v, want an error matching %v", name, what, err, c.refused)
				continue
			}
			if !bytes.Equal(raw, kept) {
				t.Errorf("%s.UnmarshalText of %s changed the value", name, what)
				copy(raw, kept)
			}
			message := err.Error()
			if !strings.Contains(message, fmt.Sprintf("%d bytes", len(text))) {
				t.Errorf("%s.UnmarshalText of %s: the error does not state the length of the text: %s", name, what, message)
			}
			if !c.quotes && (strings.Contains(message, valid[2:10]) || strings.Contains(message, strings.ToUpper(valid[2:10]))) {
				t.Errorf("%s.UnmarshalText of %s: the error quotes the text: %s", name, what, message)
			}
		}
		if err := read.UnmarshalText(bytes.Repeat([]byte("z"), 65536)); err == nil || len(err.Error()) > 256 {
			t.Errorf("%s.UnmarshalText of 65536 bytes: %.300v; want an error of 256 bytes at most", name, err)
		}
		if c.quotes {
			// A text of 32 bytes is quoted whole, and one of 33 bytes by its
			// first 32: the wording changes there and nowhere else.
			whole := strings.Repeat("z", 32)
			if err := read.UnmarshalText([]byte(whole)); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("of 32 bytes, %q", whole)) || strings.Contains(err.Error(), "which begins") {
				t.Errorf("%s.UnmarshalText of 32 bytes: %v; want the text quoted whole", name, err)
			}
			if err := read.UnmarshalText([]byte(whole + "y")); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("of 33 bytes, which begins %q", whole)) {
				t.Errorf("%s.UnmarshalText of 33 bytes: %v; want its first 32 bytes quoted", name, err)
			}
		}
		nilReceiver := reflect.Zero(reflect.PointerTo(c.typ())).Interface().(encoding.TextUnmarshaler)
		if err := nilReceiver.UnmarshalText([]byte(valid)); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s.UnmarshalText on a nil receiver: %v, want an error matching ake.ErrUsage", name, err)
		}
	}
}

// checkTypeJSON holds the JSON form of one fixed-size type under codec: a
// value is written as the string of its text form and read back, and every
// other JSON value tried is refused and leaves the value as it was.
func checkTypeJSON(t *testing.T, codec jsonCodec, c textCase) {
	t.Helper()
	name := c.typ().Name()
	p, valid := patterned(c, 0xab)
	data, err := codec.marshal(reflect.ValueOf(p).Elem().Interface())
	if want := `"` + valid + `"`; err != nil || string(data) != want {
		t.Errorf("%s writes %s as %.80s, %v; want %.80s", codec.name, name, data, err, want)
	}
	back := c.zero()
	if err := codec.unmarshal(data, back); err != nil || !bytes.Equal(arrayBytes(back), arrayBytes(p)) {
		t.Errorf("%s reads %s back as %x, %v", codec.name, name, arrayBytes(back), err)
	}
	raw := arrayBytes(p)
	kept := bytes.Clone(raw)
	for what, value := range otherJSONValues(valid, raw) {
		if err := codec.unmarshal([]byte(value), p); err == nil {
			t.Errorf("%s reads %s as a %s", codec.name, what, name)
		}
		if !bytes.Equal(raw, kept) {
			t.Errorf("%s reading %s into a %s changed it", codec.name, what, name)
			copy(raw, kept)
		}
	}
}

// checkMapKeys holds the JSON form of a map keyed by one fixed-size type
// under codec: each key is written as its text form and read back, and a
// key in another form is refused.
func checkMapKeys(t *testing.T, codec jsonCodec, c textCase) {
	t.Helper()
	name := c.typ().Name()
	mapType := reflect.MapOf(c.typ(), reflect.TypeFor[bool]())
	keyed := reflect.MakeMap(mapType)
	var texts []string
	for i := range 2 {
		p, text := patterned(c, 0xab+i)
		keyed.SetMapIndex(reflect.ValueOf(p).Elem(), reflect.ValueOf(i == 0))
		texts = append(texts, text)
	}
	data, err := codec.marshal(keyed.Interface())
	if err != nil {
		t.Errorf("%s does not write a map keyed by %s: %v", codec.name, name, err)
		return
	}
	var object map[string]bool
	if err := json.Unmarshal(data, &object); err != nil || len(object) != 2 || !object[texts[0]] || object[texts[1]] {
		t.Errorf("%s writes a map keyed by %s as %.200s, %v; want the keys %q and %q", codec.name, name, data, err, texts[0], texts[1])
	}
	back := reflect.New(mapType)
	if err := codec.unmarshal(data, back.Interface()); err != nil || !reflect.DeepEqual(back.Elem().Interface(), keyed.Interface()) {
		t.Errorf("%s reads a map keyed by %s back as %v, %v", codec.name, name, back.Elem().Interface(), err)
	}
	for what, key := range otherTexts(texts[0]) {
		quoted, err := json.Marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := codec.unmarshal([]byte(`{`+string(quoted)+`:true}`), reflect.New(mapType).Interface()); err == nil {
			t.Errorf("%s reads a map keyed by %s with a key of %s", codec.name, name, what)
		}
	}
}

// Under encoding/json, each fixed-size type is written as the string of
// its text form, also as the key of a map, and every other JSON value is
// refused, the array of numbers in which encoding/json writes a bare byte
// array included.
func TestFixedSizeValuesInJSON(t *testing.T) {
	for _, c := range textCases() {
		checkTypeJSON(t, jsonV1, c)
		checkMapKeys(t, jsonV1, c)
	}
}

// storedGolden are the stored-form files that hold a value of the root
// package or of package prekey, without their extension, and the type of
// that value. Their gob files hold the bytes of every fixed-size value as
// an array of bytes.
var storedGolden = []struct {
	file string
	typ  reflect.Type
}{
	{"testdata/stored-sign-params", reflect.TypeFor[ake.SignParams]()},
	{"testdata/stored-bundle.3", reflect.TypeFor[ake.Bundle]()},
	{"testdata/stored-one-time-prekey.3", reflect.TypeFor[ake.OneTimePreKey]()},
	{"testdata/stored-signed-prekey-restore-params.3", reflect.TypeFor[ake.SignedPreKeyRestoreParams]()},
	{"testdata/stored-one-time-prekey-restore-params.3", reflect.TypeFor[ake.OneTimePreKeyRestoreParams]()},
	{"prekey/testdata/stored-private-epoch.3", reflect.TypeFor[prekey.PrivateEpoch]()},
	{"prekey/testdata/stored-private-one-time-prekey.3", reflect.TypeFor[prekey.PrivateOneTimePreKey]()},
	{"prekey/testdata/stored-private-replenishment.3", reflect.TypeFor[prekey.PrivateReplenishment]()},
	{"prekey/testdata/stored-public-epoch.3", reflect.TypeFor[prekey.PublicEpoch]()},
}

// gobDecode decodes data as a value of typ.
func gobDecode(t *testing.T, data []byte, typ reflect.Type) any {
	t.Helper()
	p := reflect.New(typ)
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(p.Interface()); err != nil {
		t.Fatalf("a gob stream does not decode as %v: %v", typ, err)
	}
	return p.Elem().Interface()
}

// gobEncode encodes value with encoding/gob.
func gobEncode(t *testing.T, value any) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := gob.NewEncoder(&b).Encode(value); err != nil {
		t.Fatalf("encoding/gob does not encode %T: %v", value, err)
	}
	return b.Bytes()
}

// readStored returns the value a stored-form gob file holds.
func readStored(t *testing.T, file string, typ reflect.Type) any {
	t.Helper()
	data, err := os.ReadFile(file + ".gob")
	if err != nil {
		t.Fatal(err)
	}
	return gobDecode(t, data, typ)
}

// fillValue sets every exported field v holds, through structs, pointers
// to structs and slices, to a value that is not zero: the bytes of a
// fixed-size array count up from 0xab plus seed, a byte slice holds 64
// bytes, another slice two elements. Interfaces stay nil.
func fillValue(v reflect.Value, seed int) {
	switch v.Kind() {
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			raw := v.Slice(0, v.Len()).Bytes()
			for i := range raw {
				raw[i] = byte(0xab + seed + i)
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes(bytes.Repeat([]byte{byte(seed + 1)}, 64))
			return
		}
		elements := reflect.MakeSlice(v.Type(), 2, 2)
		for i := range 2 {
			fillValue(elements.Index(i), seed+i+1)
		}
		v.Set(elements)
	case reflect.Pointer:
		if v.Type().Elem().Kind() == reflect.Struct {
			p := reflect.New(v.Type().Elem())
			fillValue(p.Elem(), seed+1)
			v.Set(p)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			v.Set(reflect.ValueOf(time.Unix(1750000000, 0).UTC()))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillValue(v.Field(i), seed+i)
			}
		}
	case reflect.String:
		v.SetString("text")
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(1)
	}
}

// filled returns a value of type T with every exported field set by
// fillValue.
func filled[T any]() any {
	var value T
	fillValue(reflect.ValueOf(&value).Elem(), 0)
	return value
}

// jsonStructCases returns, by type name, a value of each exported struct of
// the three packages that holds a fixed-size byte value, and that a caller
// stores, sends or logs: the stored forms as their gob files hold them,
// and the others with every field set.
func jsonStructCases(t *testing.T) map[string]any {
	t.Helper()
	cases := map[string]any{}
	for _, golden := range storedGolden {
		if golden.typ != reflect.TypeFor[ake.SignParams]() {
			cases[golden.typ.Name()] = readStored(t, golden.file, golden.typ)
		}
	}
	for _, value := range []any{
		filled[ake.InitialMessage](), filled[ake.Envelope](), filled[ake.VerifyOptions](), filled[ake.AcceptOptions](),
		filled[record.RekeyConfirmation](), filled[record.LinkStatus](), filled[record.LinkOptions](),
	} {
		cases[reflect.TypeOf(value).Name()] = value
	}
	return cases
}

// byteArrayPaths appends to paths the path, in the generic JSON form node of
// a value of typ, of every member that holds a fixed-size byte value: the
// names of the members and the indexes of the elements on the way to it.
func byteArrayPaths(typ reflect.Type, node any, path []any, paths *[][]any) {
	switch typ.Kind() {
	case reflect.Pointer:
		byteArrayPaths(typ.Elem(), node, path, paths)
	case reflect.Array:
		if typ.Elem().Kind() == reflect.Uint8 {
			*paths = append(*paths, path)
		}
	case reflect.Slice:
		elements, isArray := node.([]any)
		if typ.Elem().Kind() == reflect.Uint8 || !isArray {
			return
		}
		for i, element := range elements {
			byteArrayPaths(typ.Elem(), element, append(path[:len(path):len(path)], i), paths)
		}
	case reflect.Struct:
		object, isObject := node.(map[string]any)
		if !isObject {
			return
		}
		for i := range typ.NumField() {
			field := typ.Field(i)
			if member, found := object[field.Name]; found && field.IsExported() {
				byteArrayPaths(field.Type, member, append(path[:len(path):len(path)], field.Name), paths)
			}
		}
	}
}

// jsonAt returns the member of the generic JSON form node at path.
func jsonAt(node any, path []any) any {
	for _, step := range path {
		switch step := step.(type) {
		case string:
			node = node.(map[string]any)[step]
		case int:
			node = node.([]any)[step]
		}
	}
	return node
}

// setJSONAt replaces the member of the generic JSON form node at path.
func setJSONAt(node any, path []any, value any) {
	parent := jsonAt(node, path[:len(path)-1])
	switch last := path[len(path)-1].(type) {
	case string:
		parent.(map[string]any)[last] = value
	case int:
		parent.([]any)[last] = value
	}
}

// goAt returns the field or element of v at path.
func goAt(v reflect.Value, path []any) reflect.Value {
	for _, step := range path {
		if v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		switch step := step.(type) {
		case string:
			v = v.FieldByName(step)
		case int:
			v = v.Index(step)
		}
	}
	return v
}

// inSlice reports whether path passes through an element of a slice.
func inSlice(path []any) bool {
	for _, step := range path {
		if _, isIndex := step.(int); isIndex {
			return true
		}
	}
	return false
}

// checkStructJSON holds the JSON form of one struct value under codec: it
// is read back as it was written, every fixed-size byte value in it is
// written as the string of its text form, and a member that holds another
// JSON value in place of that string is refused and leaves that member of
// the value it is read into as it was. When whole is true the rest of the
// value is left as it was too. When it is false, a member inside an
// element of a slice may be left zero instead: encoding/json/v2 sets an
// element to zero before it reads into it.
func checkStructJSON(t *testing.T, codec jsonCodec, name string, value any, whole bool) {
	t.Helper()
	typ := reflect.TypeOf(value)
	decode := func(data []byte) (reflect.Value, error) {
		p := reflect.New(typ)
		return p, codec.unmarshal(data, p.Interface())
	}
	good, err := codec.marshal(value)
	if err != nil {
		t.Errorf("%s does not write a %s: %v", codec.name, name, err)
		return
	}
	if back, err := decode(good); err != nil || !reflect.DeepEqual(back.Elem().Interface(), value) {
		t.Errorf("%s reads a %s back as\n%+v, %v\nwant\n%+v", codec.name, name, back.Elem().Interface(), err, value)
	}
	var tree any
	if err := json.Unmarshal(good, &tree); err != nil {
		t.Fatal(err)
	}
	var paths [][]any
	byteArrayPaths(typ, tree, nil, &paths)
	if len(paths) == 0 {
		t.Errorf("%s writes a %s with no fixed-size byte value in it: %.300s", codec.name, name, good)
	}
	for _, path := range paths {
		valid, isString := jsonAt(tree, path).(string)
		raw, err := hex.DecodeString(valid)
		if !isString || err != nil || hex.EncodeToString(raw) != valid || len(raw) != goAt(reflect.ValueOf(value), path).Len() {
			t.Errorf("%s writes %s %v as %.80v, not as the string of its text form", codec.name, name, path, jsonAt(tree, path))
			continue
		}
		for what, other := range otherJSONValues(valid, raw) {
			var mutated, replacement any
			if err := json.Unmarshal(good, &mutated); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(other), &replacement); err != nil {
				t.Fatal(err)
			}
			setJSONAt(mutated, path, replacement)
			data, err := json.Marshal(mutated)
			if err != nil {
				t.Fatal(err)
			}
			target, _ := decode(good)
			reference, _ := decode(good)
			if err := codec.unmarshal(data, target.Interface()); err == nil {
				t.Errorf("%s reads a %s whose %v holds %s", codec.name, name, path, what)
			}
			member := goAt(target, path)
			kept := reflect.DeepEqual(member.Interface(), goAt(reference, path).Interface())
			if !kept && (whole || !inSlice(path) || !member.IsZero()) {
				t.Errorf("%s reading a %s whose %v holds %s changed that member to %v", codec.name, name, path, what, member.Interface())
			}
			if whole && !reflect.DeepEqual(target.Interface(), reference.Interface()) {
				t.Errorf("%s reading a %s whose %v holds %s changed the value", codec.name, name, path, what)
			}
		}
	}
}

// Under encoding/json, every exported struct of the three packages that
// holds a fixed-size byte value, stored or not, writes it as the string of
// its text form and reads itself back, and a member in any other form,
// the array of numbers of a bare byte array included, is refused and
// leaves the value it is read into as it was.
func TestStructsWriteFixedSizeValuesAsTextInJSON(t *testing.T) {
	for name, value := range jsonStructCases(t) {
		checkStructJSON(t, jsonV1, name, value, true)
	}
}

// plainArrays returns typ with every fixed-size byte array type in it, as
// a field, an element or the type itself, replaced by the bare array of
// the same length, through structs, pointers, slices and arrays: the type a
// value of typ would have if its fixed-size values had no type of their
// own. A type that encodes itself for encoding/gob is kept as it is. A
// struct keeps its exported fields only, which are all encoding/gob reads.
func plainArrays(typ reflect.Type) reflect.Type {
	if typ.Implements(reflect.TypeFor[encoding.BinaryMarshaler]()) || typ.Implements(reflect.TypeFor[gob.GobEncoder]()) {
		return typ
	}
	switch typ.Kind() {
	case reflect.Array:
		if typ.Elem().Kind() == reflect.Uint8 {
			return reflect.ArrayOf(typ.Len(), reflect.TypeFor[byte]())
		}
		return reflect.ArrayOf(typ.Len(), plainArrays(typ.Elem()))
	case reflect.Slice:
		return reflect.SliceOf(plainArrays(typ.Elem()))
	case reflect.Pointer:
		return reflect.PointerTo(plainArrays(typ.Elem()))
	case reflect.Struct:
		var fields []reflect.StructField
		for i := range typ.NumField() {
			if field := typ.Field(i); field.IsExported() {
				fields = append(fields, reflect.StructField{Name: field.Name, Type: plainArrays(field.Type)})
			}
		}
		return reflect.StructOf(fields)
	}
	return typ
}

// encoding/gob does not use the text form: it writes every fixed-size
// value as the array of bytes it is, as it does for a bare byte array. The
// stored-form gob files, which hold bare arrays, read as the values, and a
// stream written from a value reads into the same type with bare arrays
// in place of the named ones, and back, unchanged. A gob stream that held
// the text form would hold a string or a byte slice where the bare array
// is, which encoding/gob does not read into an array. The package
// documentation says so.
func TestGobWritesFixedSizeValuesAsTheirBytes(t *testing.T) {
	if sentence := "encoding/gob does not use the text form and writes the bytes."; !strings.Contains(foldedPackageDocumentation(t), sentence) {
		t.Errorf("doc.go does not say: %s", sentence)
	}
	values := map[string]any{}
	streams := map[string][]byte{}
	for _, golden := range storedGolden {
		data, err := os.ReadFile(golden.file + ".gob")
		if err != nil {
			t.Fatal(err)
		}
		values[golden.file] = gobDecode(t, data, golden.typ)
		streams[golden.file] = data
	}
	for _, value := range []any{filled[ake.InitialMessage](), filled[ake.Envelope](), filled[record.RekeyConfirmation](), filled[record.LinkStatus]()} {
		name := reflect.TypeOf(value).Name()
		values[name] = value
		streams[name] = gobEncode(t, value)
	}
	for name, value := range values {
		typ := reflect.TypeOf(value)
		plain := plainArrays(typ)
		asPlain := gobDecode(t, streams[name], plain)
		if again := gobDecode(t, gobEncode(t, asPlain), typ); !reflect.DeepEqual(again, value) {
			t.Errorf("%s: a stream written with bare arrays reads as\n%+v\nwant\n%+v", name, again, value)
		}
		if again := gobDecode(t, gobEncode(t, value), plain); !reflect.DeepEqual(again, asPlain) {
			t.Errorf("%s: a stream written from the value reads with bare arrays as\n%+v\nwant\n%+v", name, again, asPlain)
		}
	}
}

// mlkemSeedShown is what String, GoString and fmt print of an MLKEMSeed.
const mlkemSeedShown = "MLKEMSeed(…)"

// privateValue is a value that holds private key material, and whether it
// holds the X25519 private scalar, the ML-KEM seed or both.
type privateValue struct {
	value         any
	key, seedHeld bool
}

// privateValues returns, by name, each value that holds private key
// material: the X25519PrivateKey and the MLKEMSeed by themselves and
// through a pointer, and every restore and stored struct of the module that
// holds either, by value and through a pointer, with key and seed in every
// place one of them goes.
func privateValues(key ake.X25519PrivateKey, seed ake.MLKEMSeed) map[string]privateValue {
	oneTime := prekey.PrivateOneTimePreKey{X25519Private: key, MLKEMSeed: seed}
	signed := ake.SignedPreKeyRestoreParams{X25519Private: key}
	restore := ake.OneTimePreKeyRestoreParams{X25519Private: key, MLKEMSeed: seed}
	epoch := prekey.PrivateEpoch{SignedPreKeyPrivate: key, OneTimePreKeys: []prekey.PrivateOneTimePreKey{oneTime}}
	replenishment := prekey.PrivateReplenishment{OneTimePreKeys: []prekey.PrivateOneTimePreKey{oneTime, oneTime}}
	return map[string]privateValue{
		"X25519PrivateKey":            {key, true, false},
		"*X25519PrivateKey":           {&key, true, false},
		"MLKEMSeed":                   {seed, false, true},
		"*MLKEMSeed":                  {&seed, false, true},
		"SignedPreKeyRestoreParams":   {signed, true, false},
		"*SignedPreKeyRestoreParams":  {&signed, true, false},
		"OneTimePreKeyRestoreParams":  {restore, true, true},
		"*OneTimePreKeyRestoreParams": {&restore, true, true},
		"PrivateEpoch":                {epoch, true, true},
		"*PrivateEpoch":               {&epoch, true, true},
		"PrivateOneTimePreKey":        {oneTime, true, true},
		"*PrivateOneTimePreKey":       {&oneTime, true, true},
		"PrivateReplenishment":        {replenishment, true, true},
		"*PrivateReplenishment":       {&replenishment, true, true},
	}
}

// bytesPrinted returns the forms a byte string can take in what fmt
// prints: its hexadecimal in either case, its bytes as decimal numbers and
// the bytes themselves, each of a part long enough to name it.
func bytesPrinted(value []byte) []string {
	text := hex.EncodeToString(value)
	decimal := strings.Trim(fmt.Sprint(value), "[]")
	return []string{text[:16], strings.ToUpper(text[:16]), decimal[:16], string(value[:8])}
}

// fmt prints no byte of a private value, with any verb, in the
// X25519PrivateKey and the MLKEMSeed by themselves and in every restore and
// stored struct that holds them: neither is in any of the forms a byte can
// take in what is printed, and each shows as its name in their place.
// encoding/json writes them all the same, the scalar as its text form and
// the seed as the base64 of a byte slice, which is what the stored forms
// hold.
func TestPrivateKeyPrintsNoKeyMaterial(t *testing.T) {
	var key ake.X25519PrivateKey
	for i := range key {
		key[i] = byte(0xa0 + i)
	}
	seed := make(ake.MLKEMSeed, 64)
	for i := range seed {
		seed[i] = byte(0xc0 + i)
	}
	keyForms, seedForms := bytesPrinted(key[:]), bytesPrinted(seed)
	for name, c := range privateValues(key, seed) {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			printed := fmt.Sprintf(verb, c.value)
			for _, form := range keyForms {
				if strings.Contains(printed, form) {
					t.Errorf("%s printed with %s holds the key as %q: %.200s", name, verb, form, printed)
				}
			}
			for _, form := range seedForms {
				if strings.Contains(printed, form) {
					t.Errorf("%s printed with %s holds the ML-KEM seed as %q: %.200s", name, verb, form, printed)
				}
			}
			if c.key && !strings.Contains(printed, privateKeyShown) {
				t.Errorf("%s printed with %s does not show %q: %.200s", name, verb, privateKeyShown, printed)
			}
			if c.seedHeld && !strings.Contains(printed, mlkemSeedShown) {
				t.Errorf("%s printed with %s does not show %q: %.200s", name, verb, mlkemSeedShown, printed)
			}
		}
		data, err := json.Marshal(c.value)
		if err != nil {
			t.Fatalf("encoding/json writes %s: %v", name, err)
		}
		if c.key && !strings.Contains(string(data), `"`+hex.EncodeToString(key[:])+`"`) {
			t.Errorf("encoding/json writes %s as %.200s: want the key's text form in it", name, data)
		}
		if c.seedHeld && !strings.Contains(string(data), `"`+base64.StdEncoding.EncodeToString(seed)+`"`) {
			t.Errorf("encoding/json writes %s as %.200s: want the seed in base64 in it", name, data)
		}
	}
	if got := key.String(); got != privateKeyShown {
		t.Errorf("X25519PrivateKey.String = %q, want %q", got, privateKeyShown)
	}
	for _, s := range []ake.MLKEMSeed{seed, nil} {
		if got := s.String(); got != mlkemSeedShown {
			t.Errorf("MLKEMSeed.String = %q, want %q", got, mlkemSeedShown)
		}
		if got := s.GoString(); got != mlkemSeedShown {
			t.Errorf("MLKEMSeed.GoString = %q, want %q", got, mlkemSeedShown)
		}
	}
}

// MLKEMSeed has no text form, so encoding/json writes it as the base64 of
// a byte slice and encoding/gob as its bytes: a value written with the
// named type and one written with a bare byte slice are the same JSON and
// read into each other through encoding/gob both ways, so a stored form
// written with either reads as the other.
func TestMLKEMSeedEncodesAsAByteSlice(t *testing.T) {
	seed := make(ake.MLKEMSeed, 64)
	for i := range seed {
		seed[i] = byte(i)
	}
	type named struct{ Seed ake.MLKEMSeed }
	type bare struct{ Seed []byte }
	for _, c := range []struct{ named, bare any }{
		{named{seed}, bare{[]byte(seed)}},
		{named{}, bare{}},
		{named{ake.MLKEMSeed{}}, bare{[]byte{}}},
	} {
		got, err := json.Marshal(c.named)
		if err != nil {
			t.Fatal(err)
		}
		if want, _ := json.Marshal(c.bare); !bytes.Equal(got, want) {
			t.Errorf("encoding/json writes an MLKEMSeed as %s and the byte slice as %s", got, want)
		}
	}
	fromNamed := gobDecode(t, gobEncode(t, named{seed}), reflect.TypeFor[bare]()).(bare)
	if !bytes.Equal(fromNamed.Seed, seed) {
		t.Errorf("a gob stream of an MLKEMSeed reads into a byte slice as %x", fromNamed.Seed)
	}
	fromBare := gobDecode(t, gobEncode(t, bare{[]byte(seed)}), reflect.TypeFor[named]()).(named)
	if !bytes.Equal(fromBare.Seed, seed) {
		t.Errorf("a gob stream of a byte slice reads into an MLKEMSeed as %x", []byte(fromBare.Seed))
	}
}

// pointerText is a fixed-size byte array whose MarshalText has a pointer
// receiver, as X25519PrivateKey's would have if it copied nothing.
type pointerText [4]byte

func (p *pointerText) MarshalText() ([]byte, error) { return []byte("text"), nil }

// X25519PrivateKey's MarshalText has a value receiver because encoding/json
// calls a MarshalText of the pointer receiver only for a value it can
// address: a struct marshalled by value, and the value of a map, would be
// written as an array of numbers, which no decoder of the module reads
// back. A struct marshalled through a pointer is written as text either
// way.
func TestPrivateKeyMarshalTextNeedsAValueReceiver(t *testing.T) {
	for _, c := range []struct {
		value any
		want  string
	}{
		{struct{ K pointerText }{}, `{"K":[0,0,0,0]}`},
		{map[string]pointerText{"k": {}}, `{"k":[0,0,0,0]}`},
		{&struct{ K pointerText }{}, `{"K":"text"}`},
	} {
		if data, err := json.Marshal(c.value); err != nil || string(data) != c.want {
			t.Errorf("encoding/json writes %#v as %s, %v; want %s", c.value, data, err, c.want)
		}
	}
	var key ake.X25519PrivateKey
	for _, value := range []any{struct{ K ake.X25519PrivateKey }{key}, map[string]ake.X25519PrivateKey{"k": key}} {
		if data, err := json.Marshal(value); err != nil || !strings.Contains(string(data), strings.Repeat("0", 64)) {
			t.Errorf("encoding/json writes a private key held by value as %s, %v; want its text form", data, err)
		}
	}
}

// What encoding/json leaves in a value it reads null into, or a value it
// refuses, is what the documentation says: a value by itself, a field of a
// struct and an element of a slice within its length are left as they
// were, with no error for null; the value of a map is set to zero for null,
// with no error, and for a boolean, a number, an array or an object, with
// one; for a refused string it is left as it was where encoding/json is
// built without GOEXPERIMENT=jsonv2, and set to zero where it is built with
// that experiment, whatever the release of Go. An element read past the
// length of a slice, within its capacity, keeps for null what the slice's
// memory held there. The documentation names null as the one value that is
// not a string which neither encoding/json nor encoding/json/v2 refuses;
// TestJSONv2NullAndRefusalsLeaveWhatTheDocumentsSay holds it of the second.
func TestJSONNullAndRefusalsLeaveWhatTheDocumentsSay(t *testing.T) {
	documentation := foldedPackageDocumentation(t)
	for _, sentence := range []string{
		"each refuses any other string and any value that is not a string, an array of numbers included, " +
			"except null, which neither refuses. What null and a refused value leave behind differs. " +
			"encoding/json leaves a value by itself, a field of a struct and an element of a slice within its length as they were, " +
			"for null and for a refused value alike, " +
			"but sets the value of a map to zero for null and for a boolean, a number, an array or an object. " +
			"For a refused string it leaves the value of a map as it was when it is built without GOEXPERIMENT=jsonv2, " +
			"and sets it to zero when it is built with that experiment, as Go 1.27 builds it by default.",
		"encoding/json reads the elements of a slice into the memory the slice already holds, past its length as well, up to its capacity, " +
			"so an element it reads null into there keeps what an earlier value left. " +
			"A reader that needs a value decodes into a fresh one and checks that it is not zero.",
	} {
		if !strings.Contains(documentation, sentence) {
			t.Errorf("doc.go does not say: %s", sentence)
		}
	}
	var held ake.X25519PublicKey
	for i := range held {
		held[i] = byte(0x10 + i)
	}
	quoted := `"` + held.String() + `"`
	for _, c := range []struct {
		value     string
		refused   bool
		mapZeroed bool
	}{
		{"null", false, true},
		{"true", true, true},
		{"0", true, true},
		{"[1,2,3]", true, true},
		{"{}", true, true},
		{`"zz"`, true, jsonV2Experiment},
		{strings.ToUpper(quoted), true, jsonV2Experiment},
	} {
		alone := held
		err := json.Unmarshal([]byte(c.value), &alone)
		if (err != nil) != c.refused || alone != held {
			t.Errorf("%s read into a key: %v, the key kept %v; want refused %v and the key kept", c.value, err, alone == held, c.refused)
		}
		field := struct{ K ake.X25519PublicKey }{held}
		err = json.Unmarshal([]byte(`{"K":`+c.value+`}`), &field)
		if (err != nil) != c.refused || field.K != held {
			t.Errorf("%s read into a field: %v, the field kept %v; want refused %v and the field kept", c.value, err, field.K == held, c.refused)
		}
		slice := []ake.X25519PublicKey{held, held}
		err = json.Unmarshal([]byte(`[`+quoted+`,`+c.value+`]`), &slice)
		if (err != nil) != c.refused || len(slice) != 2 || slice[1] != held {
			t.Errorf("%s read into an element of a slice: %v, the element kept %v; want refused %v and the element kept", c.value, err, len(slice) == 2 && slice[1] == held, c.refused)
		}
		mapped := map[string]ake.X25519PublicKey{"a": held}
		err = json.Unmarshal([]byte(`{"a":`+c.value+`}`), &mapped)
		want := held
		if c.mapZeroed {
			want = ake.X25519PublicKey{}
		}
		if (err != nil) != c.refused || mapped["a"] != want {
			t.Errorf("%s read into the value of a map: %v, the value zero %v; want refused %v and zero %v", c.value, err, mapped["a"] == ake.X25519PublicKey{}, c.refused, c.mapZeroed)
		}
	}
	memory := []ake.X25519PublicKey{{}, held}
	reused := memory[:1]
	if err := json.Unmarshal([]byte(`[`+quoted+`,null]`), &reused); err != nil || len(reused) != 2 || reused[1] != held {
		t.Errorf("null read into an element past the length of a slice, within its capacity: %v, the element kept %v; want it kept", err, len(reused) == 2 && reused[1] == held)
	}
}
