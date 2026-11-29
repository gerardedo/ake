// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// A refused value of a map keyed by private keys names its key, as text,
// in the error of encoding/json/v2 for a value its UnmarshalText refuses,
// one its Go type cannot hold, a literal that is not JSON and input that
// ends within the value; in the error of encoding/json built
// with GOEXPERIMENT=jsonv2 only for a value its Go type cannot hold; and in
// the error of encoding/json built without it for none of them. This test
// runs in every build and holds what that build does: the documentation
// says the same in the sentences read here, which is why a private key is
// not the key of a map.
func TestJSONNamesThePrivateKeyOfAMapValueAsTheDocumentationSays(t *testing.T) {
	for _, s := range []struct{ document, sentence string }{
		{"doc.go", "A private key is not the key of a map: encoding/json/v2 names the key of a map value it refuses in its error, as text, " +
			"for a value its UnmarshalText refuses, one its Go type cannot hold, a literal that is not JSON and input that ends within the value alike. " +
			"encoding/json built with GOEXPERIMENT=jsonv2, as Go 1.27 builds it by default, names it for a value the Go type cannot hold, " +
			"such as a number where a string belongs, a string where a number belongs, 1.5 for an int or 1000 for an int8, " +
			"and not for a value its UnmarshalText refuses, a literal that is not JSON or input that ends within the value; built without that experiment it names it for none of these."},
		{"text.go", "It is not a map key: encoding/json/v2 names the key of a map value it refuses in its error, as text, " +
			"and so does encoding/json built with GOEXPERIMENT=jsonv2, as Go 1.27 builds it by default, for a value the Go type cannot hold, " +
			"though not for one its UnmarshalText refuses (the package documentation has the cases)."},
	} {
		if !strings.Contains(foldedComments(t, s.document), s.sentence) {
			t.Errorf("%s does not say: %s", s.document, s.sentence)
		}
	}
	var key ake.X25519PrivateKey
	for i := range key {
		key[i] = byte(0xa0 + i)
	}
	text, err := key.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	type held struct{ A int }
	for _, c := range []struct {
		what, value  string
		into         func() any
		v2, v1jsonv2 bool // whether each names the key
	}{
		{"a number where a string belongs", `5`, func() any { return new(map[ake.X25519PrivateKey]ake.X25519PublicKey) }, true, true},
		{"a string where a number belongs", `"x"`, func() any { return new(map[ake.X25519PrivateKey]int) }, true, true},
		{"1.5 for an int", `1.5`, func() any { return new(map[ake.X25519PrivateKey]int) }, true, true},
		{"1000 for an int8", `1000`, func() any { return new(map[ake.X25519PrivateKey]int8) }, true, true},
		{"a string for a time.Duration", `"1s"`, func() any { return new(map[ake.X25519PrivateKey]time.Duration) }, true, true},
		{"a field that does not hold its value", `{"A":"x"}`, func() any { return new(map[ake.X25519PrivateKey]held) }, true, true},
		{"a text UnmarshalText refuses", `"zz"`, func() any { return new(map[ake.X25519PrivateKey]ake.X25519PublicKey) }, true, false},
		{"a text UnmarshalText refuses in a field", `{"X25519Private":"zz"}`, func() any { return new(map[ake.X25519PrivateKey]ake.SignedPreKeyRestoreParams) }, true, false},
		{"a literal that is not JSON", `tru`, func() any { return new(map[ake.X25519PrivateKey]ake.X25519PublicKey) }, true, false},
		{"input that ends within a string", `"00`, func() any { return new(map[ake.X25519PrivateKey]ake.X25519PublicKey) }, true, false},
		{"input that ends within an object", `{"A":1`, func() any { return new(map[ake.X25519PrivateKey]held) }, true, false},
	} {
		object := []byte(`{"` + string(text) + `":` + c.value)
		if !strings.HasPrefix(c.what, "input that ends") {
			object = append(object, '}')
		}
		codecs := map[*jsonCodec]bool{&jsonV1: jsonV2Experiment && c.v1jsonv2}
		for i := range jsonV2Codecs {
			codecs[&jsonV2Codecs[i]] = c.v2
		}
		for codec, names := range codecs {
			into := c.into()
			err := codec.unmarshal(object, into)
			if err == nil {
				t.Errorf("%s reads %s into a %T", codec.name, c.value, into)
				continue
			}
			if named := strings.Contains(err.Error(), string(text)); named != names {
				t.Errorf("%s, GOEXPERIMENT=jsonv2 %v, reading %s (%s) into a %T: %v; names the key %v, want %v", codec.name, jsonV2Experiment, c.value, c.what, into, err, named, names)
			}
		}
	}
}
