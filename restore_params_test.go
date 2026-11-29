// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"testing"
)

// restoreFixture returns the stored values of the fixture's signed prekey
// and of its one-time prekey, as a deployment reads them back.
func restoreFixture(t *testing.T, f *protocolFixture) (SignedPreKeyRestoreParams, OneTimePreKeyRestoreParams) {
	t.Helper()
	spkPrivate, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	spkPublic, spkSignature := f.spk.Public()
	x25519Private, kemSeed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	spk := SignedPreKeyRestoreParams{
		SignParams: f.spk.Params(), ExpectedX25519Public: spkPublic,
		X25519Private: spkPrivate, Signature: spkSignature, ExpectedID: f.spk.ID(),
	}
	otk := OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: spkPublic, ID: record.ID,
		ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
		X25519Private: x25519Private, MLKEMSeed: kemSeed, Signature: record.Signature,
	}
	return spk, otk
}

// OneTimePreKeyFromPrivate takes local input only, so an identifier that was
// never set is the caller's mistake, ErrUsage, as an unset ExpectedID is for
// SignedPreKeyFromPrivate. It is not ErrInvalidMessage, which is about what
// a peer sent.
func TestOneTimePreKeyFromPrivateReportsAnUnsetIDAsMisuse(t *testing.T) {
	f := newProtocolFixture(t)
	spk, otk := restoreFixture(t, f)
	if pair, err := f.b.OneTimePreKeyFromPrivate(otk); err != nil {
		t.Fatalf("the stored one-time prekey is not restored: %v", err)
	} else {
		pair.Zero()
	}
	otk.ID = OneTimePreKeyID{}
	pair, err := f.b.OneTimePreKeyFromPrivate(otk)
	if !errors.Is(err, ErrUsage) || errors.Is(err, ErrInvalidMessage) || pair != nil {
		t.Errorf("OneTimePreKeyFromPrivate with an unset ID = %v, %v; want ErrUsage and not ErrInvalidMessage", pair, err)
	}
	spk.ExpectedID = SignedPreKeyID{}
	restored, err := f.b.SignedPreKeyFromPrivate(spk)
	if !errors.Is(err, ErrUsage) || restored != nil {
		t.Errorf("SignedPreKeyFromPrivate with an unset ExpectedID = %v, %v; want ErrUsage", restored, err)
	}
}

// The restore functions take their parameters by value and so hold a copy of
// the private scalar. They clear that copy when they return, with a key and
// with each kind of refusal, and leave the caller's own value as it was.
func TestRestoreClearsItsCopyOfThePrivateScalar(t *testing.T) {
	f := newProtocolFixture(t)
	spk, otk := restoreFixture(t, f)
	if isAllZero(spk.X25519Private[:]) || isAllZero(otk.X25519Private[:]) {
		t.Fatal("the fixture holds no private scalar")
	}

	spkCases := map[string]func(*SignedPreKeyRestoreParams){
		"restored":             func(*SignedPreKeyRestoreParams) {},
		"an unset identifier":  func(p *SignedPreKeyRestoreParams) { p.ExpectedID = SignedPreKeyID{} },
		"no context":           func(p *SignedPreKeyRestoreParams) { p.SignParams.Context = "" },
		"another public value": func(p *SignedPreKeyRestoreParams) { p.ExpectedX25519Public[0] ^= 1 },
		"another signature":    func(p *SignedPreKeyRestoreParams) { p.Signature = make([]byte, len(p.Signature)) },
	}
	for name, alter := range spkCases {
		held := spk
		alter(&held)
		pair, err := f.b.signedPreKeyFromPrivate(&held)
		if (name == "restored") != (err == nil) {
			t.Fatalf("signed prekey, %s: %v", name, err)
		}
		if pair != nil {
			pair.Zero()
		}
		if !isAllZero(held.X25519Private[:]) {
			t.Errorf("signed prekey, %s: the function's copy of the private scalar is left in memory", name)
		}
	}
	// A zeroed Identity is refused before anything else is looked at.
	zeroed, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	zeroed.Zero()
	held := spk
	if _, err := zeroed.signedPreKeyFromPrivate(&held); !errors.Is(err, ErrZeroed) || !isAllZero(held.X25519Private[:]) {
		t.Errorf("signed prekey under a zeroed Identity: %v, scalar cleared %v; want ErrZeroed and a cleared scalar", err, isAllZero(held.X25519Private[:]))
	}

	otkCases := map[string]func(*OneTimePreKeyRestoreParams){
		"restored":                    func(*OneTimePreKeyRestoreParams) {},
		"an unset identifier":         func(p *OneTimePreKeyRestoreParams) { p.ID = OneTimePreKeyID{} },
		"no party":                    func(p *OneTimePreKeyRestoreParams) { p.SignParams.PartyID = "" },
		"another public value":        func(p *OneTimePreKeyRestoreParams) { p.ExpectedX25519Public[0] ^= 1 },
		"a short ML-KEM seed":         func(p *OneTimePreKeyRestoreParams) { p.MLKEMSeed = p.MLKEMSeed[:1] },
		"another encapsulation key":   func(p *OneTimePreKeyRestoreParams) { p.ExpectedMLKEMPublic[0] ^= 1 },
		"another signed prekey epoch": func(p *OneTimePreKeyRestoreParams) { p.SignedPreKeyPublic[0] ^= 1 },
	}
	for name, alter := range otkCases {
		held := otk
		alter(&held)
		pair, err := f.b.oneTimePreKeyFromPrivate(&held)
		if (name == "restored") != (err == nil) {
			t.Fatalf("one-time prekey, %s: %v", name, err)
		}
		if pair != nil {
			pair.Zero()
		}
		if !isAllZero(held.X25519Private[:]) {
			t.Errorf("one-time prekey, %s: the function's copy of the private scalar is left in memory", name)
		}
	}
	heldOTK := otk
	if _, err := zeroed.oneTimePreKeyFromPrivate(&heldOTK); !errors.Is(err, ErrZeroed) || !isAllZero(heldOTK.X25519Private[:]) {
		t.Errorf("one-time prekey under a zeroed Identity: %v, scalar cleared %v; want ErrZeroed and a cleared scalar", err, isAllZero(heldOTK.X25519Private[:]))
	}

	// The exported functions hand their own copy over and nothing else: the
	// caller's value is unchanged, and the restored pairs hold the scalars.
	spkBefore, otkBefore := spk.X25519Private, otk.X25519Private
	restoredSPK, err := f.b.SignedPreKeyFromPrivate(spk)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredSPK.Zero()
	restoredOTK, err := f.b.OneTimePreKeyFromPrivate(otk)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredOTK.Zero()
	if spk.X25519Private != spkBefore || otk.X25519Private != otkBefore {
		t.Error("a restore changed the caller's own private scalar")
	}
	if got, err := restoredSPK.Private(); err != nil || got != spkBefore {
		t.Errorf("the restored signed prekey does not hold the scalar it was given: %v", err)
	}
	if got, _, err := restoredOTK.Private(); err != nil || got != otkBefore {
		t.Errorf("the restored one-time prekey does not hold the scalar it was given: %v", err)
	}
}
