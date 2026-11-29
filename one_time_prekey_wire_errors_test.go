// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"testing"
)

// OneTimePreKey.Marshal and UnmarshalOneTimePreKey return the errors their
// documentation names: ErrUsage for a nil record, an identifier that is not
// canonical and a signature of the wrong size, and ErrWire for data with
// another version or kind, a field cut short, an identifier that is not
// canonical or bytes after the record. A record the first writes, the
// second reads back.
func TestOneTimePreKeyWireFormReturnsTheDocumentedErrors(t *testing.T) {
	f := newProtocolFixture(t)
	record := f.otk.Public()
	for name, k := range map[string]*OneTimePreKey{
		"a nil record":                 nil,
		"the zero record":              {},
		"an unset ID":                  {ID: OneTimePreKeyID{}, SignedPreKeyID: record.SignedPreKeyID, Signature: record.Signature},
		"an unset SignedPreKeyID":      {ID: record.ID, SignedPreKeyID: SignedPreKeyID{}, Signature: record.Signature},
		"a signature one byte short":   {ID: record.ID, SignedPreKeyID: record.SignedPreKeyID, Signature: record.Signature[:SignatureSize-1]},
		"a signature one byte long":    {ID: record.ID, SignedPreKeyID: record.SignedPreKeyID, Signature: append(bytes.Clone(record.Signature), 0)},
		"an ID that is not canonical":  {ID: OneTimePreKeyID{value: "A" + record.ID.value[1:]}, SignedPreKeyID: record.SignedPreKeyID, Signature: record.Signature},
		"a SignedPreKeyID of one char": {ID: record.ID, SignedPreKeyID: SignedPreKeyID{value: "a"}, Signature: record.Signature},
	} {
		if wire, err := k.Marshal(); wire != nil || !errors.Is(err, ErrUsage) || errors.Is(err, ErrWire) {
			t.Errorf("Marshal of %s = %d bytes, %v; want ErrUsage", name, len(wire), err)
		}
	}

	wire, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalOneTimePreKey(wire)
	if err != nil || back.ID != record.ID || back.SignedPreKeyID != record.SignedPreKeyID || back.X25519 != record.X25519 ||
		back.MLKEM != record.MLKEM || !bytes.Equal(back.Signature, record.Signature) {
		t.Fatalf("UnmarshalOneTimePreKey of what Marshal wrote = %+v, %v", back, err)
	}
	altered := func(change func([]byte) []byte) []byte { return change(bytes.Clone(wire)) }
	for name, data := range map[string][]byte{
		"no data":                   nil,
		"another version":           altered(func(b []byte) []byte { b[0]++; return b }),
		"another kind":              altered(func(b []byte) []byte { b[1] = kindBundle; return b }),
		"a record cut short":        wire[:len(wire)-1],
		"a byte after the record":   append(bytes.Clone(wire), 0),
		"an ID with a capital":      altered(func(b []byte) []byte { b[4] = 'A'; return b }),
		"a SignedPreKeyID with ':'": altered(func(b []byte) []byte { b[4+len(record.ID.value)+2] = ':'; return b }),
	} {
		if k, err := UnmarshalOneTimePreKey(data); k != nil || !errors.Is(err, ErrWire) || errors.Is(err, ErrUsage) {
			t.Errorf("UnmarshalOneTimePreKey of %s = %v, %v; want ErrWire", name, k, err)
		}
	}
}
