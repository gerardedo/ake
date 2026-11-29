// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"encoding"
	"encoding/json"
	"reflect"
	"regexp"
	"testing"
	"time"

	"edo.dev/ake"
)

// The package documentation says how the two JSON packages write the byte
// slices of the stored forms, the signatures and the ML-KEM seeds, and
// their slices of one-time prekeys: one that holds bytes as base64 in both,
// and a nil one as encoding/json writes it and as encoding/json/v2 does.
// Every such member of a stored form, the ones inside the ake values it
// holds included, is written as the sentence says by encoding/json, and by
// encoding/json/v2 where the build has it.
func TestStoredFormsWriteTheirSlicesAsThePackageDocumentationSays(t *testing.T) {
	found := regexp.MustCompile(`The signatures and the ML-KEM seeds are byte slices, ake\.MLKEMSeed having no text form, ` +
		`which both JSON packages write as (base64); a nil one, and a nil slice of one-time prekeys, encoding/json writes as (\S+) ` +
		`and encoding/json/v2 as (an empty string or array), so the two write different bytes for a value that holds one\.`).
		FindStringSubmatch(foldedComments(t, "doc.go"))
	if found == nil {
		t.Fatal("doc.go does not say how the JSON packages write the slices of the stored forms in the form this test reads")
	}
	if found[1] != "base64" {
		t.Fatalf("doc.go says the byte slices are written as %s, which this test does not know", found[1])
	}
	// nilForms are the bytes a nil byte slice and a nil slice of another
	// element are written as, for each way the sentence words them.
	nilForms := map[string][2]string{"null": {"null", "null"}, "an empty string or array": {`""`, `[]`}}
	v1, known := nilForms[found[2]]
	if !known {
		t.Fatalf("doc.go says encoding/json writes a nil slice as %s, which this test does not know", found[2])
	}
	v2, known := nilForms[found[3]]
	if !known {
		t.Fatalf("doc.go says encoding/json/v2 writes a nil slice as %s, which this test does not know", found[3])
	}
	codecs := []struct {
		name     string
		marshal  func(any) ([]byte, error)
		nilForms [2]string
	}{{"encoding/json", json.Marshal, v1}}
	if jsonV2Marshal != nil {
		codecs = append(codecs, struct {
			name     string
			marshal  func(any) ([]byte, error)
			nilForms [2]string
		}{"encoding/json/v2", jsonV2Marshal, v2})
	}

	for _, codec := range codecs {
		checked := 0
		for _, value := range []any{PrivateEpoch{}, PrivateOneTimePreKey{}, PrivateReplenishment{}, PublicEpoch{}} {
			data, err := codec.marshal(value)
			if err != nil {
				t.Fatalf("%s refuses a zero %T: %v", codec.name, value, err)
			}
			checked += checkNilSlices(t, codec.name, codec.nilForms, reflect.TypeOf(value).String(), reflect.TypeOf(value), data)
		}
		// The members this checks: the signature and the slice of a
		// PrivateEpoch, the seed and the signature of a PrivateOneTimePreKey,
		// the slice of a PrivateReplenishment, and the slice of a
		// PublicEpoch and the signature of its ake.Bundle.
		if checked != 7 {
			t.Errorf("%s: %d slice members of the stored forms were checked, want 7", codec.name, checked)
		}

		held := PrivateOneTimePreKey{MLKEMSeed: ake.MLKEMSeed{1, 2, 3}, Record: ake.OneTimePreKey{Signature: []byte{4, 5, 6}}}
		data, err := codec.marshal(held)
		if err != nil {
			t.Fatal(err)
		}
		var object struct {
			MLKEMSeed json.RawMessage
			Record    struct{ Signature json.RawMessage }
		}
		if err := json.Unmarshal(data, &object); err != nil {
			t.Fatal(err)
		}
		if string(object.MLKEMSeed) != `"AQID"` || string(object.Record.Signature) != `"BAUG"` {
			t.Errorf("%s writes a seed and a signature that hold bytes as %s and %s, want base64", codec.name, object.MLKEMSeed, object.Record.Signature)
		}
	}
}

// checkNilSlices reads data, a zero value of the struct type typ as codec
// wrote it, and checks that each slice member, in typ and in the structs
// it holds that have no form of their own, is written as nilForms gives:
// the first for a byte slice, the second for any other. It returns the
// number of members it checked.
func checkNilSlices(t *testing.T, codec string, nilForms [2]string, path string, typ reflect.Type, data []byte) int {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatalf("%s writes %s as %s, which is not an object: %v", codec, path, data, err)
	}
	checked := 0
	for i := range typ.NumField() {
		field := typ.Field(i)
		if !field.IsExported() {
			continue
		}
		member, found := object[field.Name]
		if !found {
			t.Errorf("%s writes no member %s.%s", codec, path, field.Name)
			continue
		}
		switch {
		case field.Type.Kind() == reflect.Slice:
			want := nilForms[1]
			if field.Type.Elem().Kind() == reflect.Uint8 {
				want = nilForms[0]
			}
			if string(member) != want {
				t.Errorf("%s writes the nil %s.%s as %s, and the package documentation says %s", codec, path, field.Name, member, want)
			}
			checked++
		case field.Type.Kind() == reflect.Struct && !hasOwnJSONForm(field.Type):
			checked += checkNilSlices(t, codec, nilForms, path+"."+field.Name, field.Type, member)
		}
	}
	return checked
}

// hasOwnJSONForm reports whether a value of typ is written in a form of its
// own rather than as an object of its fields.
func hasOwnJSONForm(typ reflect.Type) bool {
	if typ == reflect.TypeFor[time.Time]() {
		return true
	}
	for _, form := range []reflect.Type{reflect.TypeFor[encoding.TextMarshaler](), reflect.TypeFor[json.Marshaler]()} {
		if typ.Implements(form) || reflect.PointerTo(typ).Implements(form) {
			return true
		}
	}
	return false
}
