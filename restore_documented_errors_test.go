// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// restoreSentinels are the errors the lists of the restore functions name.
var restoreSentinels = map[string]error{
	"ErrUsage": ErrUsage, "ErrZeroed": ErrZeroed, "ErrInvalidKey": ErrInvalidKey, "ErrSmallOrderKey": ErrSmallOrderKey,
	"ErrKeyMismatch": ErrKeyMismatch, "ErrInvalidSignature": ErrInvalidSignature,
}

// restoreErrorList returns, in order, the errors that the documentation of
// the Identity method name lists in the order of its checks.
func restoreErrorList(t *testing.T, name string) []error {
	t.Helper()
	source, err := os.ReadFile("persistence.go")
	if err != nil {
		t.Fatal(err)
	}
	comment, _, found := strings.Cut(string(source), "\nfunc (id *Identity) "+name+"(")
	if found {
		comment = comment[strings.LastIndex(comment, "\n}\n")+1:]
	}
	_, list, listed := strings.Cut(comment, " The checks run in the order of this list, and the first that\n// fails gives the error:\n")
	if !found || !listed {
		t.Fatalf("the documentation of %s has no list of errors in the order of its checks", name)
	}
	list, _, _ = strings.Cut(list, "\n//\n")
	var items []error
	for _, item := range regexp.MustCompile(`(?m)^//   - (\w+): `).FindAllStringSubmatch(list, -1) {
		sentinel, known := restoreSentinels[item[1]]
		if !known {
			t.Fatalf("the list of %s names %s, which this test does not know", name, item[1])
		}
		items = append(items, sentinel)
	}
	return items
}

// The documentation of OneTimePreKeyFromPrivate lists its errors in the
// order its checks run. A restore that is at fault in every way is refused
// with the error of the first item of that list, and with the next one once
// that fault is put right: the errors expected here are read from the list
// itself. An expected public value of small order, one that is not
// canonically encoded and an expected encapsulation key that ML-KEM refuses
// are each reported as a mismatch.
func TestOneTimePreKeyFromPrivateReturnsTheErrorsItsDocumentationListsInOrder(t *testing.T) {
	items := restoreErrorList(t, "OneTimePreKeyFromPrivate")

	f := newProtocolFixture(t)
	_, good := restoreFixture(t, f)
	zeroed, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	zeroed.Zero()
	var smallOrder, notCanonical [32]byte
	for i := range notCanonical {
		notCanonical[i] = 0xff
	}
	var refusedKEM [MLKEMEncapsulationKeySize]byte
	for i := range refusedKEM {
		refusedKEM[i] = 0xff
	}
	if _, err := parseKEMPublic(refusedKEM[:]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ML-KEM takes an encapsulation key of 0xff bytes: %v", err)
	}
	otherScalar := good.X25519Private
	otherScalar[1] ^= 1
	otherSeed := bytes.Clone(good.MLKEMSeed)
	otherSeed[0] ^= 1

	// Every fault at once. Each step puts right what the step before was
	// refused for, or replaces it with another fault of the same item.
	identity := (*Identity)(nil)
	restore := good
	restore.SignParams.Context = ""
	restore.ID = OneTimePreKeyID{}
	restore.X25519Private = [32]byte{}
	restore.ExpectedX25519Public = smallOrder
	restore.MLKEMSeed = good.MLKEMSeed[:63]
	restore.ExpectedMLKEMPublic = refusedKEM
	restore.SignedPreKeyPublic = notCanonical
	restore.Signature = good.Signature[:SignatureSize-1]
	steps := []struct {
		item int
		name string
		mend func()
	}{
		{0, "a nil Identity", func() {}},
		{1, "a zeroed Identity", func() { identity = zeroed }},
		{2, "no Context", func() { identity = f.b }},
		{2, "an unset ID", func() { restore.SignParams.Context = good.SignParams.Context }},
		{3, "a scalar of zero bytes", func() { restore.ID = good.ID }},
		{4, "an expected X25519 value of small order", func() { restore.X25519Private = good.X25519Private }},
		{4, "an expected X25519 value that is not canonically encoded", func() { restore.ExpectedX25519Public = notCanonical }},
		{4, "another scalar", func() {
			restore.ExpectedX25519Public, restore.X25519Private = good.ExpectedX25519Public, otherScalar
		}},
		{5, "a seed of 63 bytes", func() { restore.X25519Private = good.X25519Private }},
		{6, "an expected encapsulation key that ML-KEM refuses", func() { restore.MLKEMSeed = good.MLKEMSeed }},
		{6, "another seed", func() { restore.ExpectedMLKEMPublic, restore.MLKEMSeed = good.ExpectedMLKEMPublic, otherSeed }},
		{7, "a signed prekey that is not canonically encoded", func() { restore.MLKEMSeed = good.MLKEMSeed }},
		{8, "a signed prekey of small order", func() { restore.SignedPreKeyPublic = smallOrder }},
		{9, "a signature one byte short", func() { restore.SignedPreKeyPublic = good.SignedPreKeyPublic }},
		{9, "a signature of another record", func() {
			restore.Signature = bytes.Clone(good.Signature)
			restore.Signature[0] ^= 1
		}},
	}
	if last := steps[len(steps)-1].item; len(items) != last+1 {
		t.Fatalf("the documentation lists %d errors, and the checks this test steps through are %d", len(items), last+1)
	}
	for _, step := range steps {
		step.mend()
		want := items[step.item]
		pair, err := identity.OneTimePreKeyFromPrivate(restore)
		if !errors.Is(err, want) || pair != nil {
			t.Errorf("with %s and every later fault: a pair %v, error %v; the documentation lists %v at item %d", step.name, pair != nil, err, want, step.item+1)
			continue
		}
		for name, other := range restoreSentinels {
			if other != want && errors.Is(err, other) {
				t.Errorf("with %s the error %v also matches %s", step.name, err, name)
			}
		}
	}
	restore.Signature = good.Signature
	pair, err := identity.OneTimePreKeyFromPrivate(restore)
	if err != nil {
		t.Fatalf("with every fault put right: %v", err)
	}
	pair.Zero()
}

// The documentation of SignedPreKeyFromPrivate lists its errors in the
// order its checks run, as that of OneTimePreKeyFromPrivate does. A restore
// that is at fault in every way is refused with the error of the first item
// of that list, and with the next one once that fault is put right: the
// errors expected here are read from the list itself.
func TestSignedPreKeyFromPrivateReturnsTheErrorsItsDocumentationListsInOrder(t *testing.T) {
	items := restoreErrorList(t, "SignedPreKeyFromPrivate")

	f := newProtocolFixture(t)
	good, _ := restoreFixture(t, f)
	zeroed, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	zeroed.Zero()
	later, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	defer later.Zero()
	var smallOrder, notCanonical [32]byte
	for i := range notCanonical {
		notCanonical[i] = 0xff
	}
	otherScalar := good.X25519Private
	otherScalar[1] ^= 1

	// Every fault at once. Each step puts right what the step before was
	// refused for, or replaces it with another fault of the same item.
	identity := (*Identity)(nil)
	restore := good
	restore.SignParams.Context = ""
	restore.SignParams.Timestamp = time.Time{}.Add(time.Second / 2)
	restore.ExpectedID = SignedPreKeyID{}
	restore.X25519Private = [32]byte{}
	restore.ExpectedX25519Public = smallOrder
	restore.Signature = good.Signature[:SignatureSize-1]
	steps := []struct {
		item int
		name string
		mend func()
	}{
		{0, "a nil Identity", func() {}},
		{1, "a zeroed Identity", func() { identity = zeroed }},
		{2, "no Context", func() { identity = f.b }},
		{2, "a Timestamp within the first second of the year 1", func() { restore.SignParams.Context = good.SignParams.Context }},
		{2, "an unset ExpectedID", func() { restore.SignParams.Timestamp = good.SignParams.Timestamp }},
		{3, "a scalar of zero bytes", func() { restore.ExpectedID = later.ID() }},
		{4, "an expected X25519 value of small order", func() { restore.X25519Private = good.X25519Private }},
		{4, "an expected X25519 value that is not canonically encoded", func() { restore.ExpectedX25519Public = notCanonical }},
		{4, "another scalar", func() {
			restore.ExpectedX25519Public, restore.X25519Private = good.ExpectedX25519Public, otherScalar
		}},
		{5, "a signature one byte short", func() { restore.X25519Private = good.X25519Private }},
		{5, "a signature of another record", func() {
			restore.Signature = bytes.Clone(good.Signature)
			restore.Signature[0] ^= 1
		}},
		{6, "the identifier of another signed prekey", func() { restore.Signature = good.Signature }},
	}
	if last := steps[len(steps)-1].item; len(items) != last+1 {
		t.Fatalf("the documentation lists %d errors, and the checks this test steps through are %d", len(items), last+1)
	}
	for _, step := range steps {
		step.mend()
		want := items[step.item]
		pair, err := identity.SignedPreKeyFromPrivate(restore)
		if !errors.Is(err, want) || pair != nil {
			t.Errorf("with %s and every later fault: a pair %v, error %v; the documentation lists %v at item %d", step.name, pair != nil, err, want, step.item+1)
			continue
		}
		for name, other := range restoreSentinels {
			if other != want && errors.Is(err, other) {
				t.Errorf("with %s the error %v also matches %s", step.name, err, name)
			}
		}
	}
	restore.ExpectedID = good.ExpectedID
	pair, err := identity.SignedPreKeyFromPrivate(restore)
	if err != nil {
		t.Fatalf("with every fault put right: %v", err)
	}
	pair.Zero()
}
