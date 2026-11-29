// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// signedForSecond signs a signed prekey of id for the Unix second seconds as
// a signer that applies no rule to the year would, and returns its restore
// form, the restore form of a one-time prekey of its epoch, and its bundle.
func signedForSecond(t *testing.T, id *Identity, seconds int64) (SignedPreKeyRestoreParams, OneTimePreKeyRestoreParams, *Bundle) {
	t.Helper()
	p := SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(seconds, 0).UTC()}
	spkPublic, spkPrivate, err := newX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer zero(spkPrivate)
	input, err := signedPreKeyInput(p, id.Public(), spkPublic)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := id.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	signed := SignedPreKeyRestoreParams{
		SignParams: p, ExpectedX25519Public: spkPublic, Signature: signature, ExpectedID: signedPreKeyID(p, id.Public(), spkPublic),
	}
	copy(signed.X25519Private[:], spkPrivate)

	kem, err := newKEMPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer kem.zero()
	mlkem, err := kem.encapsPublic()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := kem.seed()
	if err != nil {
		t.Fatal(err)
	}
	otkPublic, otkPrivate, err := newX25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer zero(otkPrivate)
	record := OneTimePreKey{ID: OneTimePreKeyID{value: strings.Repeat("a1", 16)}, X25519: otkPublic, MLKEM: mlkem, SignedPreKeyID: signed.ExpectedID}
	otkInput, err := oneTimePreKeyInput(p, id.Public(), spkPublic, &record)
	if err != nil {
		t.Fatal(err)
	}
	otkSignature, err := id.sign(otkInput)
	if err != nil {
		t.Fatal(err)
	}
	oneTime := OneTimePreKeyRestoreParams{
		SignParams: p, SignedPreKeyPublic: spkPublic, ID: record.ID, ExpectedX25519Public: otkPublic,
		ExpectedMLKEMPublic: mlkem, MLKEMSeed: seed, Signature: otkSignature,
	}
	copy(oneTime.X25519Private[:], otkPrivate)
	bundle := &Bundle{PartyID: "bob", IdentityKey: id.Public(), SignedPreKey: spkPublic, Signature: signed.Signature, Timestamp: p.Timestamp}
	return signed, oneTime, bundle
}

// A signed prekey is signed and restored only for a second within the years
// 1 to 9999 UTC, the seconds section 4 of the specification states: the
// first and the last of them are taken by NewSignedPreKey,
// SignedPreKeyFromPrivate and OneTimePreKeyFromPrivate, and the stored forms
// of such a key are written by encoding/json and read back to the second.
// The second before the first and the second after the last are refused by
// all three with ErrUsage and no other error, and encoding/json refuses to
// write a stored form of a second after the year 9999. A verifier takes a
// bundle and a one-time
// prekey that another signer made for such a second.
func TestSigningRefusesTimestampsOutsideTheYears1To9999(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	stated := readSentence(t, "SPEC.md", spec, `the signed seconds run from (-\d+), (\S+), to (\d+), (\S+)\.`)
	first, last := time.Date(1, 1, 1, 0, 0, 1, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	if want := []string{strconv.FormatInt(first.Unix(), 10), first.Format(time.RFC3339), strconv.FormatInt(last.Unix(), 10), last.Format(time.RFC3339)}; strings.Join(stated, " ") != strings.Join(want, " ") {
		t.Errorf("section 4 states the signed seconds as %v, and the years 1 to 9999 UTC are %v", stated, want)
	}

	f := newProtocolFixture(t)
	for _, c := range []struct {
		name      string
		timestamp time.Time
	}{
		{"the first second of the years", first},
		{"the last second of the years", last},
		{"the last nanosecond of the years", last.Add(time.Second - 1)},
	} {
		spk, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: c.timestamp})
		if err != nil {
			t.Errorf("NewSignedPreKey for %s: %v", c.name, err)
			continue
		}
		bundle, err := NewBundle(f.b, spk)
		if err != nil {
			t.Fatal(err)
		}
		signed, oneTime, _ := signedForSecond(t, f.b, c.timestamp.Unix())
		for name, value := range map[string]any{"SignParams": spk.Params(), "Bundle": bundle, "SignedPreKeyRestoreParams": &signed, "OneTimePreKeyRestoreParams": &oneTime} {
			data, err := json.Marshal(value)
			if err != nil {
				t.Errorf("encoding/json does not write the %s of %s: %v", name, c.name, err)
				continue
			}
			var read struct{ Timestamp time.Time }
			if name != "SignParams" && name != "Bundle" {
				var form struct{ SignParams struct{ Timestamp time.Time } }
				err = json.Unmarshal(data, &form)
				read.Timestamp = form.SignParams.Timestamp
			} else {
				err = json.Unmarshal(data, &read)
			}
			if err != nil || read.Timestamp.Unix() != c.timestamp.Unix() {
				t.Errorf("the %s of %s reads back from encoding/json as second %d, %v; want %d", name, c.name, read.Timestamp.Unix(), err, c.timestamp.Unix())
			}
		}
		if pair, err := f.b.SignedPreKeyFromPrivate(signed); err != nil {
			t.Errorf("SignedPreKeyFromPrivate for %s: %v", c.name, err)
		} else {
			pair.Zero()
		}
		if pair, err := f.b.OneTimePreKeyFromPrivate(oneTime); err != nil {
			t.Errorf("OneTimePreKeyFromPrivate for %s: %v", c.name, err)
		} else {
			pair.Zero()
		}
		spk.Zero()
	}

	for _, c := range []struct {
		name      string
		timestamp time.Time
	}{
		{"the second before the year 1", first.Add(-2 * time.Second)},
		{"the first second of the year 10000", last.Add(time.Second)},
		{"the second 2^40 after 1970", time.Unix(1<<40, 0).UTC()},
	} {
		spk, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: c.timestamp})
		if spk != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("NewSignedPreKey for %s: a pair %v, error %v; want ErrUsage and no other", c.name, spk != nil, err)
		}
		signed, oneTime, bundle := signedForSecond(t, f.b, c.timestamp.Unix())
		if _, err := json.Marshal(&signed); c.timestamp.After(last) && err == nil {
			t.Errorf("encoding/json writes the restore form of %s", c.name)
		}
		if pair, err := f.b.SignedPreKeyFromPrivate(signed); pair != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("SignedPreKeyFromPrivate for %s: a pair %v, error %v; want ErrUsage and no other", c.name, pair != nil, err)
		}
		if pair, err := f.b.OneTimePreKeyFromPrivate(oneTime); pair != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("OneTimePreKeyFromPrivate for %s: a pair %v, error %v; want ErrUsage and no other", c.name, pair != nil, err)
		}

		opts := fixtureVerifyOptions(f)
		opts.Now = c.timestamp
		peer, err := bundle.Verify(opts)
		if err != nil {
			t.Errorf("Bundle.Verify of a bundle signed for %s: %v", c.name, err)
			continue
		}
		record := OneTimePreKey{
			ID: oneTime.ID, X25519: oneTime.ExpectedX25519Public, MLKEM: oneTime.ExpectedMLKEMPublic,
			Signature: oneTime.Signature, SignedPreKeyID: peer.SignedPreKeyID(),
		}
		if _, err := record.Verify(peer); err != nil {
			t.Errorf("OneTimePreKey.Verify of a one-time prekey signed for %s: %v", c.name, err)
		}
	}
}

// The package documentation states the years of a time.Time that
// encoding/json refuses to write, and the year below the signed ones that
// it writes. A Bundle decoded from the wire with a second of a refused year
// is refused by encoding/json, at the last second before the first year it
// writes and at the first second after the last; one of the first and the
// last year it writes, the year 0 included at its middle and its end, is
// written.
func TestPackageDocumentationStatesTheYearsEncodingJSONRefuses(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	stated := readSentence(t, "doc.go", doc,
		`encoding/json refuses to write a time\.Time of a year before (\d+) or after (\d+), and writes one of the year (\d+): `+
			`a Bundle decoded from the wire can carry a second of such a year, and encoding/json then refuses to write that Bundle\.`)
	first, err := strconv.Atoi(stated[0])
	if err != nil {
		t.Fatal(err)
	}
	last, err := strconv.Atoi(stated[1])
	if err != nil {
		t.Fatal(err)
	}
	written, err := strconv.Atoi(stated[2])
	if err != nil {
		t.Fatal(err)
	}
	if written < first || written > last || written >= 1 {
		t.Errorf("doc.go names the year %d as one encoding/json writes below the signed years, outside %d to 0", written, first)
	}

	f := newProtocolFixture(t)
	for _, c := range []struct {
		at      time.Time
		refused bool
	}{
		{time.Date(first, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Second), true},
		{time.Date(first, 1, 1, 0, 0, 1, 0, time.UTC), false},
		{time.Date(written, 6, 1, 0, 0, 0, 0, time.UTC), false},
		{time.Date(written, 12, 31, 23, 59, 59, 0, time.UTC), false},
		{time.Date(last, 12, 31, 23, 59, 59, 0, time.UTC), false},
		{time.Date(last+1, 1, 1, 0, 0, 0, 0, time.UTC), true},
	} {
		_, _, signed := signedForSecond(t, f.b, c.at.Unix())
		wire, err := signed.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := UnmarshalBundle(wire)
		if err != nil {
			t.Fatal(err)
		}
		_, err = json.Marshal(bundle)
		if refused := err != nil; refused != c.refused {
			t.Errorf("encoding/json writing a Bundle of the second %d, of the year %d: refused %v (%v); doc.go says refused %v",
				c.at.Unix(), c.at.Year(), refused, err, c.refused)
		}
	}
}
