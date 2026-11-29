// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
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

// foldedComments returns the comments of the Go file at path as one line,
// every run of white space folded into one space, so that a sentence is
// found however it is wrapped.
func foldedComments(t *testing.T, path string) string {
	t.Helper()
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(source), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	return strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
}

// nonceReturners are the functions that return a nonce, by the names the
// package documentation gives them, as the type of each.
var nonceReturners = map[string]reflect.Type{
	"Session.Seal":                reflect.TypeOf((*ake.Session).Seal),
	"record.SealHandshakePurpose": reflect.TypeOf(record.SealHandshakePurpose),
	"record.SealLinkPurpose":      reflect.TypeOf(record.SealLinkPurpose),
	"record.Link.SealPurpose":     reflect.TypeOf((*record.Link).SealPurpose),
}

// checkNonceWrittenAsBase64 requires codec to write the nonce of an
// Envelope, the nonce Session.Seal returns, and IdentityPrivateKey as the
// base64 of their bytes, as it writes any byte slice, and to read them back.
func checkNonceWrittenAsBase64(t *testing.T, codec jsonCodec) {
	t.Helper()
	initiator, _, cleanup, err := exampleConfirmedPair("nonce-encoding-v1")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	nonce, _, err := initiator.Seal([]byte("payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := codec.marshal(ake.Envelope{Nonce: nonce})
	if want := `"Nonce":"` + base64.StdEncoding.EncodeToString(nonce) + `"`; err != nil || !bytes.Contains(data, []byte(want)) {
		t.Errorf("%s writes an Envelope as %s, %v; want %s in it", codec.name, data, err, want)
	}
	var read ake.Envelope
	if err := codec.unmarshal(data, &read); err != nil || !bytes.Equal(read.Nonce, nonce) {
		t.Errorf("%s reads the nonce back as %x, %v; want %x", codec.name, read.Nonce, err, nonce)
	}
	private := ake.IdentityPrivateKey(bytes.Repeat([]byte{0x5a}, 96))
	data, err = codec.marshal(private)
	wantPrivate := `"` + base64.StdEncoding.EncodeToString(private) + `"`
	if err != nil || string(data) != wantPrivate {
		t.Errorf("%s writes IdentityPrivateKey as %s, %v; want %s", codec.name, data, err, wantPrivate)
	}
	var readPrivate ake.IdentityPrivateKey
	if err := codec.unmarshal(data, &readPrivate); err != nil || !bytes.Equal(readPrivate, private) {
		t.Errorf("%s reads IdentityPrivateKey back as %x, %v; want %x", codec.name, readPrivate, err, private)
	}
}

// The nonces are byte slices, which have no text form: Envelope.Nonce and
// the first result of each function the package documentation names, which
// are the functions of the module that return a nonce. encoding/json writes
// one as base64, as it writes the signatures, identity private key and seed.
// The package documentation and text.go say so, and except the nonces from the rule
// that every fixed-size value has a text form.
func TestNoncesAreByteSlicesWrittenAsBase64(t *testing.T) {
	doc := foldedPackageDocumentation(t)
	names := regexp.MustCompile(`The signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, of type MLKEMSeed, are byte slices, which both write as base64\. ` +
		`The nonces are Envelope\.Nonce and the nonce that (.+?) return\.`).FindStringSubmatch(doc)
	if names == nil {
		t.Fatal("doc.go does not name the nonces as byte slices in the form this test reads")
	}
	listed := regexp.MustCompile(`[\w.]+\.\w+`).FindAllString(names[1], -1)
	slices.Sort(listed)
	var want []string
	for name := range nonceReturners {
		want = append(want, name)
	}
	slices.Sort(want)
	if !slices.Equal(listed, want) {
		t.Errorf("doc.go names %v as returning a nonce, and this test knows %v", listed, want)
	}
	agentsFile, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	agents := strings.Join(strings.Fields(string(agentsFile)), " ")
	for _, s := range []struct{ document, text, sentence string }{
		{"doc.go", doc, "Every fixed-size byte value of a wire, restore or stored form, and every fixed-size public value the API returns, but the signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, which are byte slices (below), is of a type with a text form"},
		{"text.go", foldedComments(t, "text.go"), "Every fixed-size byte value of a wire, restore or stored form of this package, and every fixed-size public value its API returns, but the signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, is of a named type with one text form"},
		{"AGENTS.md", agents, "every fixed-size public value the API returns, a text form, but the signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, which are byte slices"},
		{"text.go", foldedComments(t, "text.go"), "The nonces, Envelope.Nonce and the nonce Session.Seal returns, are byte slices, which both JSON packages write as base64."},
	} {
		if !strings.Contains(s.text, s.sentence) {
			t.Errorf("%s does not say: %s", s.document, s.sentence)
		}
	}

	byteSlice := reflect.TypeFor[[]byte]()
	if field, _ := reflect.TypeFor[ake.Envelope]().FieldByName("Nonce"); field.Type != byteSlice {
		t.Errorf("Envelope.Nonce is a %v, want []byte", field.Type)
	}
	for name, typ := range nonceReturners {
		if typ.NumOut() == 0 || typ.Out(0) != byteSlice {
			t.Errorf("%s returns its nonce as %v, want []byte", name, typ)
		}
	}
	checkNonceWrittenAsBase64(t, jsonV1)
}

// bundleParty, bundleTime, bundleSignature, restoreParams and driverResend
// each return a value to read JSON into and a function that gives what was
// read, as text.
func bundleParty() (any, func() string) {
	var v ake.Bundle
	return &v, func() string { return v.PartyID }
}

func bundleTime() (any, func() string) {
	var v ake.Bundle
	return &v, func() string { return v.Timestamp.String() }
}

func bundleSignature() (any, func() string) {
	var v ake.Bundle
	return &v, func() string { return fmt.Sprintf("%x", v.Signature) }
}

func restoreParams() (any, func() string) {
	var v ake.SignedPreKeyRestoreParams
	return &v, func() string { return v.SignParams.Context + " " + v.SignParams.PartyID }
}

func driverResend() (any, func() string) {
	var v record.DriverOptions
	return &v, func() string { return v.ResendInterval.String() }
}

// The differences the package documentation names between encoding/json
// and encoding/json/v2, other than the nil slices and the durations they
// write, which tests of their own hold, are what the two packages do: the
// characters encoding/json escapes, the durations, number arrays and base64
// with line breaks it reads, the case of a member's name, a member given
// twice, a string that is not valid UTF-8 or holds a lone surrogate, and
// the times it reads that encoding/json/v2 refuses. What encoding/json/v2
// does is checked in a build that has it; that the two write the same
// bytes for the stored forms of the module's files is
// TestStoredFormsAreTheSameUnderJSONv2.
func TestTheJSONPackagesDifferAsTheDocumentsSay(t *testing.T) {
	doc := foldedPackageDocumentation(t)
	for _, sentence := range []string{
		"What a deployment relies on is this: for the stored forms whose files the tests of this module hold, " +
			"encoding/json and encoding/json/v2 write the same bytes, and each reads back what either wrote.",
		"Elsewhere the two packages differ in more ways than this documentation lists. The differences below are those that " +
			"bear on a stored form of this module, and its tests hold each of them; they are not all the differences between the two packages.",
		"encoding/json writes each of the characters <, >, & and U+2028 and U+2029 of a string, such as a context or a party id, " +
			"which may hold any valid UTF-8, as a JSON escape, a backslash, the letter u and four hexadecimal digits, " +
			"and encoding/json/v2 writes them as they are.",
		"In what they read: encoding/json reads a duration from its number of nanoseconds, and encoding/json/v2 refuses to read one.",
		"encoding/json reads one of these byte slices from a JSON array of numbers, one for each byte, " +
			"as well as from base64, and encoding/json/v2 refuses the array.",
		"encoding/json skips the line breaks, carriage returns and line feeds, in the base64 of one of these byte slices, " +
			"and encoding/json/v2 refuses them.",
		"encoding/json takes a member for a field whose name differs from the member's only in the case of its letters, " +
			"as the long s, U+017F, differs from s, and encoding/json/v2 ignores such a member.",
		"encoding/json reads a member given twice into its field twice, so that the later string replaces the earlier, " +
			"the members of two objects are merged and a later null leaves the earlier value, and encoding/json/v2 refuses the object.",
		"encoding/json reads a string that is not valid UTF-8, or that holds an escaped surrogate that is not one of a pair, " +
			"with U+FFFD in place of what it cannot decode, as above, and encoding/json/v2 refuses it.",
		"encoding/json reads a time whose offset from UTC is +24:00, or whose fraction of a second follows a comma, " +
			"and encoding/json/v2 refuses both.",
	} {
		if !strings.Contains(doc, sentence) {
			t.Errorf("doc.go does not say: %s", sentence)
		}
	}
	codecs := append([]jsonCodec{jsonV1}, jsonV2Codecs...)
	// backslash is the escape character of a JSON string.
	backslash := string(rune(0x5c))
	// escaped is the JSON escape of r: a backslash, u and four hexadecimal
	// digits.
	escaped := func(r rune) string { return backslash + "u" + fmt.Sprintf("%04x", r) }

	// The characters encoding/json escapes, in a party id: each package
	// writes its own form, and each reads both.
	party := "a<b>&c" + string(rune(0x2028)) + "d" + string(rune(0x2029)) + "e"
	forms := map[string]string{
		jsonV1.name: `"PartyID":"a` + escaped('<') + "b" + escaped('>') + escaped('&') + "c" + escaped(0x2028) + "d" + escaped(0x2029) + `e"`,
	}
	for _, codec := range jsonV2Codecs {
		forms[codec.name] = `"PartyID":"` + party + `"`
	}
	for _, codec := range codecs {
		data, err := codec.marshal(ake.Bundle{PartyID: party})
		if err != nil || !bytes.Contains(data, []byte(forms[codec.name])) {
			t.Errorf("%s writes the party id %q as %.120q, %v; want %q in it", codec.name, party, data, err, forms[codec.name])
		}
		for _, form := range forms {
			var read ake.Bundle
			if err := codec.unmarshal([]byte("{"+form+"}"), &read); err != nil || read.PartyID != party {
				t.Errorf("%s reads {%q} as %q, %v; want %q", codec.name, form, read.PartyID, err, party)
			}
		}
	}

	// What each package reads, into a value of the module: a value read with
	// no error, as fmt prints it, or "refused".
	replacement := string(rune(0xfffd))
	for _, c := range []struct {
		name   string
		data   string
		into   func() (any, func() string)
		v1, v2 string
	}{
		{"a member whose name differs in case", `{"partyid":"bob"}`, bundleParty, "bob", ""},
		{"a member whose name has the long s, U+017F, for s", `{"Time` + string(rune(0x017f)) + `tamp":"2025-06-15T15:06:40Z"}`, bundleTime,
			"2025-06-15 15:06:40 +0000 UTC", "0001-01-01 00:00:00 +0000 UTC"},
		{"a string given twice", `{"PartyID":"a","PartyID":"bob"}`, bundleParty, "bob", "refused"},
		{"a null after a string", `{"PartyID":"a","PartyID":null}`, bundleParty, "a", "refused"},
		{"an object given twice", `{"SignParams":{"Context":"x"},"SignParams":{"PartyID":"y"}}`, restoreParams, "x y", "refused"},
		{"a string that is not valid UTF-8", "{\"PartyID\":\"b\xffob\"}", bundleParty, "b" + replacement + "ob", "refused"},
		{"an escaped surrogate that is not one of a pair", `{"PartyID":"b` + escaped(0xd800) + `ob"}`, bundleParty, "b" + replacement + "ob", "refused"},
		{"a time with the offset +24:00", `{"Timestamp":"2025-06-15T15:06:40+24:00"}`, bundleTime, "2025-06-15 15:06:40 +2400 +2400", "refused"},
		{"a time with a comma before its fraction", `{"Timestamp":"2025-06-15T15:06:40,5Z"}`, bundleTime, "2025-06-15 15:06:40.5 +0000 UTC", "refused"},
		{"a duration", `{"ResendInterval":1500000000}`, driverResend, "1.5s", "refused"},
		{"base64 with line breaks", `{"Signature":"AQ` + backslash + "n" + "L6" + backslash + "r" + backslash + `n"}`, bundleSignature, "0102fa", "refused"},
	} {
		for _, codec := range codecs {
			want := c.v2
			if codec.name == jsonV1.name {
				want = c.v1
			}
			value, read := c.into()
			err := codec.unmarshal([]byte(c.data), value)
			got := "refused"
			if err == nil {
				got = read()
			}
			if got != want {
				t.Errorf("%s: %s reads %q as %q, %v; want %q", c.name, codec.name, c.data, got, err, want)
			}
		}
	}

	// A byte slice, a signature, the ML-KEM seed and a nonce alike, from an
	// array of numbers and from base64.
	want := []byte{1, 2, 250}
	for _, c := range []struct {
		name string
		data string
		into func() (any, func() []byte)
	}{
		{"Bundle.Signature", `{"Signature":[1,2,250]}`, func() (any, func() []byte) {
			var v ake.Bundle
			return &v, func() []byte { return v.Signature }
		}},
		{"OneTimePreKeyRestoreParams.MLKEMSeed", `{"MLKEMSeed":[1,2,250]}`, func() (any, func() []byte) {
			var v ake.OneTimePreKeyRestoreParams
			return &v, func() []byte { return v.MLKEMSeed }
		}},
		{"Envelope.Nonce", `{"Nonce":[1,2,250]}`, func() (any, func() []byte) {
			var v ake.Envelope
			return &v, func() []byte { return v.Nonce }
		}},
	} {
		value, read := c.into()
		if err := jsonV1.unmarshal([]byte(c.data), value); err != nil || !bytes.Equal(read(), want) {
			t.Errorf("%s: encoding/json reads %s as %v, %v; want %v", c.name, c.data, read(), err, want)
		}
		base64Form := strings.Replace(c.data, "[1,2,250]", `"`+base64.StdEncoding.EncodeToString(want)+`"`, 1)
		for _, codec := range append([]jsonCodec{jsonV1}, jsonV2Codecs...) {
			value, read := c.into()
			if err := codec.unmarshal([]byte(base64Form), value); err != nil || !bytes.Equal(read(), want) {
				t.Errorf("%s: %s reads %s as %v, %v; want %v", c.name, codec.name, base64Form, read(), err, want)
			}
		}
		for _, codec := range jsonV2Codecs {
			value, _ := c.into()
			if err := codec.unmarshal([]byte(c.data), value); err == nil {
				t.Errorf("%s: %s reads %s, and the documents say it refuses an array of numbers", c.name, codec.name, c.data)
			}
		}
	}
}

// encoding/json writes a nil slice as null, and encoding/json/v2 as an
// empty string for a byte slice and an empty array for any other, as the
// package documentation says, which names a Bundle with no signature and a
// prekey.PrivateReplenishment with no one-time prekeys as values the two
// write apart: those are the values written here. The forms of
// encoding/json/v2 are stated here as well as read from the
// documentation, so that the documentation is held to them in every
// build; a build that has encoding/json/v2 holds them to what it writes.
func TestDocumentsSayHowEachJSONPackageWritesANilSlice(t *testing.T) {
	forms := map[string]string{"null": "null", "an empty string": `""`, "an empty array": "[]"}
	said := regexp.MustCompile(`encoding/json writes a nil slice as (null|an empty string|an empty array), and encoding/json/v2 as ` +
		`(null|an empty string|an empty array) for a byte slice and (null|an empty string|an empty array) for any other, ` +
		`so the two write different bytes for a value that holds one, a Bundle with no signature or a prekey\.PrivateReplenishment ` +
		`with no one-time prekeys among them\.`).FindStringSubmatch(foldedPackageDocumentation(t))
	if said == nil {
		t.Fatal("doc.go does not say how the two JSON packages write a nil slice in the form this test reads")
	}
	const v1, v2Bytes, v2Other = "null", `""`, "[]"
	if forms[said[1]] != v1 || forms[said[2]] != v2Bytes || forms[said[3]] != v2Other {
		t.Errorf("doc.go says encoding/json writes a nil slice as %s, and encoding/json/v2 as %s for a byte slice and %s for any other; they write %s, %s and %s",
			said[1], said[2], said[3], v1, v2Bytes, v2Other)
	}
	for _, c := range []struct {
		value any
		field string
		v2    string
	}{
		{ake.Bundle{}, "Signature", v2Bytes},
		{prekey.PrivateReplenishment{}, "OneTimePreKeys", v2Other},
	} {
		for _, codec := range append([]jsonCodec{jsonV1}, jsonV2Codecs...) {
			form := c.v2
			if codec.name == jsonV1.name {
				form = v1
			}
			data, err := codec.marshal(c.value)
			if want := `"` + c.field + `":` + form; err != nil || !bytes.Contains(data, []byte(want)) {
				t.Errorf("%s writes a %T with a nil %s as %.200s, %v; want %s in it", codec.name, c.value, c.field, data, err, want)
			}
		}
	}
}

// encoding/json writes a time.Duration as its number of nanoseconds, the
// durations of record.DriverOptions and of the record.DriverOptions in
// record.LinkOptions among them, and reads it back.
func TestJSONWritesADurationAsItsNanoseconds(t *testing.T) {
	if !strings.Contains(foldedPackageDocumentation(t), "encoding/json writes a duration as its number of nanoseconds.") {
		t.Error("doc.go does not say how encoding/json writes a duration")
	}
	options := record.LinkOptions{Driver: record.DriverOptions{ResendInterval: 1500 * time.Millisecond, RekeyTimeout: time.Minute}}
	for _, value := range []any{options.Driver, options} {
		data, err := jsonV1.marshal(value)
		if err != nil || !bytes.Contains(data, []byte(`"ResendInterval":1500000000`)) || !bytes.Contains(data, []byte(`"RekeyTimeout":60000000000`)) {
			t.Errorf("encoding/json writes a %T as %s, %v; want its durations in nanoseconds", value, data, err)
		}
	}
	var read record.DriverOptions
	if err := jsonV1.unmarshal([]byte(`{"ResendInterval":1500000000}`), &read); err != nil || read.ResendInterval != 1500*time.Millisecond {
		t.Errorf("encoding/json reads 1500000000 nanoseconds as %v, %v", read.ResendInterval, err)
	}
}
