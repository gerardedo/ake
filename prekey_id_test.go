// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"testing"
)

func TestPreKeyIDsParseAndPersistCanonically(t *testing.T) {
	t.Parallel()
	type persisted struct {
		Signed  SignedPreKeyID  `json:"signed"`
		OneTime OneTimePreKeyID `json:"one_time"`
	}
	want := persisted{
		Signed:  SignedPreKeyID{value: "0123456789abcdef0123456789abcdef"},
		OneTime: OneTimePreKeyID{value: "fedcba9876543210fedcba9876543210"},
	}
	encoded, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `{"signed":"0123456789abcdef0123456789abcdef","one_time":"fedcba9876543210fedcba9876543210"}`
	if string(encoded) != wantJSON {
		t.Fatalf("json = %s, want %s", encoded, wantJSON)
	}
	var got persisted
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip = %#v, want %#v", got, want)
	}
}

func TestPreKeyIDsRejectNonCanonicalValues(t *testing.T) {
	t.Parallel()
	invalid := []string{
		"",
		"0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdef0",
		"0123456789ABCDEF0123456789ABCDEF",
		"../../one-time-prekey-identifier",
	}
	for _, value := range invalid {
		if _, err := ParseSignedPreKeyID(value); !errors.Is(err, ErrWire) || errors.Is(err, ErrUsage) {
			t.Errorf("ParseSignedPreKeyID(%q) = %v, want ErrWire", value, err)
		}
		if _, err := ParseOneTimePreKeyID(value); !errors.Is(err, ErrWire) || errors.Is(err, ErrUsage) {
			t.Errorf("ParseOneTimePreKeyID(%q) = %v, want ErrWire", value, err)
		}
		if value == "" {
			continue
		}
		var spkID SignedPreKeyID
		if err := spkID.UnmarshalText([]byte(value)); !errors.Is(err, ErrWire) {
			t.Errorf("SignedPreKeyID.UnmarshalText(%q) = %v, want ErrWire", value, err)
		}
		var otkID OneTimePreKeyID
		if err := otkID.UnmarshalText([]byte(value)); !errors.Is(err, ErrWire) {
			t.Errorf("OneTimePreKeyID.UnmarshalText(%q) = %v, want ErrWire", value, err)
		}
	}
	if err := (*SignedPreKeyID)(nil).UnmarshalText([]byte("0123456789abcdef0123456789abcdef")); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil SignedPreKeyID.UnmarshalText = %v, want ErrUsage", err)
	}
	if err := (*OneTimePreKeyID)(nil).UnmarshalText([]byte("0123456789abcdef0123456789abcdef")); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil OneTimePreKeyID.UnmarshalText = %v, want ErrUsage", err)
	}
}

func TestPreKeyIDZeroValuesRoundTripAsEmptyText(t *testing.T) {
	t.Parallel()
	type persisted struct {
		Signed  SignedPreKeyID  `json:"signed"`
		OneTime OneTimePreKeyID `json:"one_time"`
	}
	encoded, err := json.Marshal(persisted{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"signed":"","one_time":""}`; got != want {
		t.Fatalf("zero JSON = %s, want %s", got, want)
	}
	got := persisted{
		Signed:  SignedPreKeyID{value: "0123456789abcdef0123456789abcdef"},
		OneTime: OneTimePreKeyID{value: "fedcba9876543210fedcba9876543210"},
	}
	if err := json.Unmarshal(encoded, &got); err != nil {
		t.Fatal(err)
	}
	if got != (persisted{}) {
		t.Fatalf("empty JSON round trip = %#v, want zero", got)
	}
	if text, err := (SignedPreKeyID{}).MarshalText(); err != nil || len(text) != 0 {
		t.Fatalf("zero SignedPreKeyID.MarshalText = %q, %v; want empty, nil", text, err)
	}
	if text, err := (OneTimePreKeyID{}).MarshalText(); err != nil || len(text) != 0 {
		t.Fatalf("zero OneTimePreKeyID.MarshalText = %q, %v; want empty, nil", text, err)
	}
}

// SignedPreKeyID and OneTimePreKeyID are promised to stay comparable, and
// are, field by field: two identifiers parsed from the same text are equal,
// one parsed from other text is not, and an identifier finds what a map
// keyed by an equal one holds. The documentation of each type and the
// package documentation make the promise.
func TestPreKeyIDsArePromisedComparable(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeFor[SignedPreKeyID](), reflect.TypeFor[OneTimePreKeyID]()} {
		if !typ.Comparable() {
			t.Errorf("%s is not comparable, and the documentation promises that it stays so", typ.Name())
		}
		for i := range typ.NumField() {
			if field := typ.Field(i); !field.Type.Comparable() {
				t.Errorf("field %s of %s is not comparable", field.Name, typ.Name())
			}
		}
	}
	const text, other = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	signed := func(s string) SignedPreKeyID {
		id, err := ParseSignedPreKeyID(s)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	oneTime := func(s string) OneTimePreKeyID {
		id, err := ParseOneTimePreKeyID(s)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	signedA, signedB, signedOther := signed(text), signed(text), signed(other)
	if signedA != signedB || signedA == signedOther {
		t.Error("SignedPreKeyID values do not compare as their text forms do")
	}
	oneTimeA, oneTimeB, oneTimeOther := oneTime(text), oneTime(text), oneTime(other)
	if oneTimeA != oneTimeB || oneTimeA == oneTimeOther {
		t.Error("OneTimePreKeyID values do not compare as their text forms do")
	}
	epochs := map[SignedPreKeyID]string{signedA: "epoch"}
	keys := map[OneTimePreKeyID]string{oneTimeA: "key"}
	if epochs[signedB] != "epoch" || keys[oneTimeB] != "key" {
		t.Error("an identifier does not find what a map keyed by an equal one holds")
	}

	ids := foldDocument(t, "prekey_id.go")
	for _, name := range []string{"SignedPreKeyID", "OneTimePreKeyID"} {
		readSentence(t, "prekey_id.go", ids, `(`+regexp.QuoteMeta(name+" is promised to stay comparable: two identifiers can be compared with ==, "+
			"equal exactly when their text forms are, and an identifier can key a map,")+`)`)
	}
	readSentence(t, "doc.go", foldDocument(t, "doc.go"), `(`+regexp.QuoteMeta("Beside them, two types of this package that have no exported field "+
		"are promised to stay comparable: SignedPreKeyID and OneTimePreKeyID, the identifiers a store keys its epochs and its one-time prekeys by. "+
		"Two identifiers can be compared with ==, and an identifier can key a map.")+`)`)
}
