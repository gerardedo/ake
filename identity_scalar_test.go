// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"testing"
)

func TestIdentityUsesIndependentSigningAndDHInputs(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	private, err := id.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	if len(private) != identityPrivateSize {
		t.Fatalf("private identity is %d bytes, want %d", len(private), identityPrivateSize)
	}
	if bytes.Equal(private[:32], private[32:64]) || bytes.Equal(private[:32], private[64:]) || bytes.Equal(private[32:64], private[64:]) {
		t.Fatal("two independently generated identity components are equal")
	}
	public := id.Public()
	_, _, xPublic := identityPublicParts(public)
	derived, err := derivedX25519Public(private[64:])
	if err != nil {
		t.Fatal(err)
	}
	if xPublic != derived {
		t.Fatal("public identity does not carry the independent X25519 key")
	}
	restored, err := IdentityFromPrivate(private, public)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Zero()
	if restored.Public() != public {
		t.Fatal("restored identity changed its public identity")
	}
}

func TestIdentityFromPrivateBindsEveryPrivateComponent(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	private, err := id.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	for _, offset := range []int{0, 32, 65} {
		changed := append(IdentityPrivateKey(nil), private...)
		changed[offset] ^= 1
		if restored, err := IdentityFromPrivate(changed, id.Public()); err != ErrKeyMismatch || restored != nil {
			t.Errorf("change at component offset %d = %v, %v; want nil, ErrKeyMismatch", offset, restored, err)
		}
		changed.Zero()
	}
}
