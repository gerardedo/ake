// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && goexperiment.jsonv2

package ake_test

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"reflect"
	"strings"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

var jsonV2 = jsonCodec{
	name:      "encoding/json/v2",
	marshal:   func(value any) ([]byte, error) { return jsonv2.Marshal(value) },
	unmarshal: func(data []byte, value any) error { return jsonv2.Unmarshal(data, value) },
}

// Under encoding/json/v2, as under encoding/json, each fixed-size type is
// written as the string of its text form, also as the key of a map, every
// other JSON value is refused, and every exported struct that holds such a
// value and that encoding/json/v2 can write writes it so and reads itself
// back. Where a member of a struct is
// refused, that member is left as it was, or, inside an element of a slice,
// which encoding/json/v2 sets to zero before it reads into it, zero: the
// refused text writes none of its bytes. encoding/json/v2 promises nothing
// of the rest of a value it failed to read into.
func TestFixedSizeValuesInJSONv2(t *testing.T) {
	for _, c := range textCases() {
		checkTypeJSON(t, jsonV2, c)
		checkMapKeys(t, jsonV2, c)
	}
	for name, value := range jsonStructCases(t) {
		// encoding/json/v2 has no default form for a time.Duration, which
		// these two options hold, and refuses to write them at all.
		if name == "VerifyOptions" || name == "LinkOptions" {
			continue
		}
		checkStructJSON(t, jsonV2, name, value, false)
	}
}

// What encoding/json/v2 leaves in a value it reads null into, or a value it
// refuses, is what the documentation says: null sets a value to zero,
// wherever it is, with no error; an element of a slice is set to zero before
// it is read into, so a refused one is zero; any other refused value is
// left as it was. What its error names of a map keyed by private keys
// json_experiment_test.go holds.
func TestJSONv2NullAndRefusalsLeaveWhatTheDocumentsSay(t *testing.T) {
	var held ake.X25519PublicKey
	for i := range held {
		held[i] = byte(0x10 + i)
	}
	quoted := `"` + held.String() + `"`
	zero := ake.X25519PublicKey{}
	for _, c := range []struct {
		value   string
		refused bool
	}{
		{"null", false}, {"0", true}, {"[1,2,3]", true}, {"{}", true}, {`"zz"`, true}, {strings.ToUpper(quoted), true},
	} {
		kept := held
		if !c.refused {
			kept = zero
		}
		alone := held
		err := jsonv2.Unmarshal([]byte(c.value), &alone)
		if (err != nil) != c.refused || alone != kept {
			t.Errorf("%s read into a key: %v, the key zero %v; want refused %v and zero %v", c.value, err, alone == zero, c.refused, !c.refused)
		}
		slice := []ake.X25519PublicKey{held, held}
		err = jsonv2.Unmarshal([]byte(`[`+quoted+`,`+c.value+`]`), &slice)
		if (err != nil) != c.refused || len(slice) != 2 || slice[1] != zero {
			t.Errorf("%s read into an element of a slice: %v, the element zero %v; want refused %v and the element zero", c.value, err, len(slice) == 2 && slice[1] == zero, c.refused)
		}
		mapped := map[string]ake.X25519PublicKey{"a": held}
		err = jsonv2.Unmarshal([]byte(`{"a":`+c.value+`}`), &mapped)
		if (err != nil) != c.refused || mapped["a"] != kept {
			t.Errorf("%s read into the value of a map: %v, the value zero %v; want refused %v and zero %v", c.value, err, mapped["a"] == zero, c.refused, !c.refused)
		}
	}
}

// encoding/json/v2 writes a nil slice as an empty one where encoding/json
// writes null: an empty string for a byte slice, an empty array for any
// other. Which structs it cannot write json_experiment_test.go holds.
func TestJSONv2WritesWhatTheDocumentsSay(t *testing.T) {
	for _, c := range []struct {
		value     any
		v1, v2    string
		described string
	}{
		{ake.Bundle{}, `"Signature":null`, `"Signature":""`, "a nil byte slice"},
		{prekey.PrivateReplenishment{}, `"OneTimePreKeys":null`, `"OneTimePreKeys":[]`, "a nil slice"},
	} {
		v1, err1 := json.Marshal(c.value)
		v2, err2 := jsonv2.Marshal(c.value)
		if err1 != nil || err2 != nil || !bytes.Contains(v1, []byte(c.v1)) || !bytes.Contains(v2, []byte(c.v2)) {
			t.Errorf("%T with %s: encoding/json writes %.200s, %v and encoding/json/v2 %.200s, %v; want %s and %s in them", c.value, c.described, v1, err1, v2, err2, c.v1, c.v2)
		}
	}
}

// encoding/json and encoding/json/v2 write every stored form as the same
// bytes, the bytes of its stored-form JSON file, and each reads that file
// as the value its gob file holds.
func TestStoredFormsAreTheSameUnderJSONv2(t *testing.T) {
	for _, golden := range storedGolden {
		value := readStored(t, golden.file, golden.typ)
		v1, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		v2, err := jsonv2.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v1, v2) {
			t.Errorf("%s: encoding/json writes\n%s\nand encoding/json/v2\n%s", golden.file, v1, v2)
		}
		file, err := os.ReadFile(golden.file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v2, file) {
			t.Errorf("%s: encoding/json/v2 writes\n%s\nand the file holds\n%s", golden.file, v2, file)
		}
		for _, codec := range []jsonCodec{jsonV1, jsonV2} {
			read := reflect.New(golden.typ)
			if err := codec.unmarshal(file, read.Interface()); err != nil || !reflect.DeepEqual(read.Elem().Interface(), value) {
				t.Errorf("%s: %s reads the file as\n%+v, %v\nwant\n%+v", golden.file, codec.name, read.Elem().Interface(), err, value)
			}
		}
	}
}
