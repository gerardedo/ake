// SPDX-License-Identifier: Apache-2.0

package record

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"testing"

	"edo.dev/ake"
)

func testIdentityFromByte(t testing.TB, value byte) *ake.Identity {
	t.Helper()
	seed := []byte{value}
	mlSeed := sha256.Sum256(append([]byte("ake-test-mldsa-v1"), seed...))
	edSeed := sha256.Sum256(append([]byte("ake-test-ed25519-v1"), seed...))
	xSeed := sha256.Sum256(append([]byte("ake-test-x25519-v1"), seed...))
	xSeed[0] &= 248
	xSeed[31] &= 127
	xSeed[31] |= 64
	mlPrivate, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mlSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	edPrivate := ed25519.NewKeyFromSeed(edSeed[:])
	xPrivate, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	var public ake.PublicIdentity
	copy(public[:mldsa.MLDSA87PublicKeySize], mlPrivate.PublicKey().Bytes())
	copy(public[mldsa.MLDSA87PublicKeySize:mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize], edPrivate[ed25519.SeedSize:])
	copy(public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:], xPrivate.PublicKey().Bytes())
	private := make(ake.IdentityPrivateKey, 0, 96)
	private = append(private, mlSeed[:]...)
	private = append(private, edSeed[:]...)
	private = append(private, xSeed[:]...)
	id, err := ake.IdentityFromPrivate(private, public)
	private.Zero()
	clear(edPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
