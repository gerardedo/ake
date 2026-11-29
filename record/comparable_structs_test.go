// SPDX-License-Identifier: Apache-2.0

package record

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The package documentation says that whether an exported struct with an
// exported field can be compared is not promised, and names the structs the
// compiler lets a caller compare as they are declared. The names are held
// to the types: a struct that gains or loses comparability without the
// documentation following fails here. RekeyConfirmation and RecordPosition,
// the two structs promised to stay comparable, are.
func TestDocumentationNamesTheStructsACallerCanCompare(t *testing.T) {
	var compared, examined []string
	for _, value := range []any{
		ChannelOptions{}, RekeyConfirmation{}, DriverOptions{}, DriverOutput{},
		LinkOptions{}, LinkOutput{}, LinkStatus{}, RecordPosition{},
	} {
		typ := reflect.TypeOf(value)
		examined = append(examined, typ.Name())
		if typ.Comparable() {
			compared = append(compared, typ.Name())
		}
	}
	slices.Sort(examined)
	slices.Sort(compared)
	if declared := structsWithExportedFields(t); !slices.Equal(declared, examined) {
		t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, examined)
	}
	if !reflect.TypeOf(RekeyConfirmation{}).Comparable() {
		t.Error("a RekeyConfirmation is not comparable, and the documentation promises that it stays so")
	}

	raw, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	text := strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")

	const rule = "Whether one of those structs can be compared is not part of that promise: the field that is added may be one that is not comparable. A caller does not compare such a struct with ==, use it as a map key, or embed it in a type that is compared or used as a map key."
	_, text, found := strings.Cut(text, "A field can be added to an exported struct of this package.")
	_, text, foundRule := strings.Cut(text, rule)
	_, text, foundList := strings.Cut(text, "the structs the compiler lets a caller compare are ")
	list, text, foundEnd := strings.Cut(text, ". Code that compares")
	if !found || !foundRule || !foundList || !foundEnd {
		t.Fatalf("doc.go does not say, after the promise that a field can be added: %s", rule)
	}
	listed := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
	listed = slices.DeleteFunc(listed, func(word string) bool { return word == "and" })
	slices.Sort(listed)
	if !slices.Equal(listed, compared) {
		t.Errorf("doc.go names %v as the structs a caller can compare, and they are %v", listed, compared)
	}
	if !strings.Contains(text, promisedComparable) {
		t.Errorf("doc.go does not say: %s", promisedComparable)
	}
}

// promisedComparable is the sentence of the package documentation that
// names the structs promised to stay comparable.
const promisedComparable = "Two of them are promised to stay comparable, and any field added to them will be comparable too: RekeyConfirmation, whose fields are its wire form, and RecordPosition, whose fields are what a record's authenticated header and its channel tag say, and which an acknowledgement layer compares and keys maps by. A Driver's positions tell apart the records of that Driver only. A Link's tell its records apart unless two of its channels have equal tags, which for ideal outputs has probability 2^-64 for each pair of handshakes; the tag of a channel the Link no longer holds can recur, so a layer that keys records by position for the whole life of a Link can take two records for one with that probability (RecordPosition)."

// RekeyConfirmation and RecordPosition, the two structs the package
// documentation promises to stay comparable, are, field by field, and
// RecordPosition's own documentation says so. A position SealNumbered
// returned equals the OpenedAt of the peer that opened the record, and the
// peer's position finds what a map keyed by the sealer's holds.
func TestPromisedComparableStructsCompare(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[RekeyConfirmation](), reflect.TypeFor[RecordPosition]()} {
		if !typ.Comparable() {
			t.Errorf("%s is not comparable, and the documentation promises that it stays so", typ.Name())
		}
		for i := range typ.NumField() {
			if field := typ.Field(i); !field.Type.Comparable() {
				t.Errorf("field %s of %s is not comparable", field.Name, typ.Name())
			}
		}
	}
	const promise = "RecordPosition is promised to stay comparable: two positions can be compared with == and a position can key a map, and a field added to it will be comparable too, as the package documentation promises."
	if !strings.Contains(foldDocument(t, "link.go"), promise) {
		t.Error("the documentation of RecordPosition does not promise that it stays comparable")
	}

	n := upLinkSim(t)
	frame, sealed, err := n.a.l.SealNumbered([]byte("acknowledged"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.b.l.Receive(n.now, frame)
	if err != nil || !out.Delivered || out.OpenedAt != sealed {
		t.Fatalf("the record sealed at %+v opened at %+v (delivered %v, %v)", sealed, out.OpenedAt, out.Delivered, err)
	}
	unacknowledged := map[RecordPosition]string{sealed: "acknowledged"}
	if unacknowledged[out.OpenedAt] != "acknowledged" {
		t.Error("the position the peer opened the record at does not find what a map keyed by the sealer's position holds")
	}
}
