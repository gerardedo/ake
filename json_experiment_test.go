// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2

package ake_test

import (
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
	"edo.dev/ake/record"
)

// These tests run where encoding/json/v2 exists: in a build with
// GOEXPERIMENT=jsonv2, which Go 1.27 sets by default. jsonV2 is defined for
// Go 1.27 in text_form_jsonv2_test.go and for earlier releases in
// text_form_jsonv2_go126_test.go.

// jsonV2Experiment reports whether this build has GOEXPERIMENT=jsonv2, and
// jsonV2Codecs holds encoding/json/v2 where it does.
const jsonV2Experiment = true

var jsonV2Codecs = []jsonCodec{jsonV2}

// holdsDuration reports whether a value of typ holds a time.Duration, in a
// field of a struct, of a struct within it or of an element, short of a
// pointer, which these structs hold only to types with no exported field.
func holdsDuration(typ reflect.Type) bool {
	switch typ.Kind() {
	case reflect.Struct:
		for i := range typ.NumField() {
			if holdsDuration(typ.Field(i).Type) {
				return true
			}
		}
	case reflect.Int64:
		return typ == reflect.TypeFor[time.Duration]()
	case reflect.Array, reflect.Slice:
		return holdsDuration(typ.Elem())
	}
	return false
}

// encoding/json/v2 has no form for a time.Duration: of the exported structs
// with exported fields of the three packages, it refuses to write exactly
// the ones that hold one, which the package documentation names, and
// writes the others, each given as its zero value.
func TestJSONv2WritesNoStructThatHoldsADuration(t *testing.T) {
	doc := foldedPackageDocumentation(t)
	found := regexp.MustCompile(`encoding/json/v2 has no form for a time\.Duration and does not write the structs that hold one, (.+?); encoding/json writes`).FindStringSubmatch(doc)
	if found == nil {
		t.Fatal("doc.go does not name the structs encoding/json/v2 does not write in the form this test reads")
	}
	named := regexp.MustCompile(`[\w.]+\.\w+|[A-Z]\w+`).FindAllString(found[1], -1)
	lists := regexp.MustCompile(`Those structs are (.+?)\. In package record they are (.+?), and in package prekey (.+?)\. The blank field`).FindStringSubmatch(doc)
	if lists == nil {
		t.Fatal("doc.go does not list the structs that begin with a blank field in the form this test reads")
	}
	var structs []string
	for i, prefix := range []string{"", "record.", "prekey."} {
		for _, name := range regexp.MustCompile(`[A-Z]\w+`).FindAllString(lists[i+1], -1) {
			structs = append(structs, prefix+name)
		}
	}
	values := map[string]any{}
	for _, value := range []any{
		ake.Bundle{}, ake.OneTimePreKey{}, ake.InitialMessage{}, ake.Envelope{}, ake.SignParams{}, ake.VerifyOptions{},
		ake.InitiateOptions{}, ake.AcceptOptions{}, ake.SignedPreKeyRestoreParams{}, ake.OneTimePreKeyRestoreParams{},
		ake.StatementKeyCertificate{}, ake.StatementKeyParams{}, ake.StatementKeyPin{},
		record.ChannelOptions{}, record.RekeyConfirmation{}, record.DriverOptions{}, record.DriverOutput{}, record.LinkOptions{},
		record.LinkOutput{}, record.LinkStatus{}, record.RecordPosition{},
		prekey.PrivateEpoch{}, prekey.PrivateOneTimePreKey{}, prekey.PrivateReplenishment{}, prekey.PublicEpoch{}, prekey.RestoreState{},
	} {
		name := strings.TrimPrefix(reflect.TypeOf(value).String(), "ake.")
		values[name] = value
	}
	var known []string
	for name := range values {
		known = append(known, name)
	}
	slices.Sort(known)
	slices.Sort(structs)
	if !slices.Equal(known, structs) {
		t.Fatalf("doc.go lists the structs %v, and this test writes %v", structs, known)
	}
	for _, name := range known {
		listed := slices.Contains(named, name)
		if holds := holdsDuration(reflect.TypeOf(values[name])); holds != listed {
			t.Errorf("%s holds a time.Duration: %v, and doc.go names it among the structs that hold one: %v", name, holds, listed)
		}
		data, err := jsonV2.marshal(values[name])
		if (err != nil) != listed {
			t.Errorf("encoding/json/v2 writes a %s as %.80s, %v; doc.go names it among the structs it does not write: %v", name, data, err, listed)
		}
	}
}

// encoding/json/v2 writes a nonce as base64 and reads it back, as
// encoding/json does.
func TestJSONv2WritesANonceAsBase64(t *testing.T) {
	checkNonceWrittenAsBase64(t, jsonV2)
}
