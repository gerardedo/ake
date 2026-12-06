// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"fmt"
	"time"

	"edo.dev/ake"
)

// Example_persistence shows the supported persistence seam for a receiver's
// identity, signed prekey, and hybrid one-time prekeys. A real application stores the exported
// private values under authenticated encryption, atomically with their public
// record, before publishing the bundle. The exported copies are caller-owned
// secrets and must be scrubbed after the storage or restore operation. A
// one-time prekey is restored only while the authoritative store holds no
// tombstone for it.
//
// This restores the same signed-prekey epoch after a restart. Rotation is a
// separate operation: generate and persist a new prekey before publishing it,
// retain the old one only for a bounded in-flight window, then zero it.
func Example_persistence() {
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer identity.Zero()

	params := ake.SignParams{
		Context:   "example-bundle-v1",
		PartyID:   "receiver-7",
		Timestamp: time.Unix(1_750_000_000, 0).UTC(),
	}
	prekey, err := identity.NewSignedPreKey(params)
	if err != nil {
		panic(err)
	}
	defer prekey.Zero()

	identityPrivate, err := identity.Private()
	if err != nil {
		panic(err)
	}
	defer func() {
		clear(identityPrivate)
	}()
	x25519Private, err := prekey.Private()
	if err != nil {
		panic(err)
	}
	defer func() {
		clear(x25519Private[:])
	}()

	// Persist these public fields alongside the encrypted private record.
	identityPublic := identity.Public()
	x25519Public, signature := prekey.Public()
	prekeyID := prekey.ID()
	otks, err := identity.NewOneTimePreKeys(prekey, 1)
	if err != nil {
		panic(err)
	}
	defer otks[0].Zero()
	otkRecord := otks[0].Public()
	otkXPrivate, otkKEMSeed, err := otks[0].Private()
	if err != nil {
		panic(err)
	}
	defer func() {
		clear(otkXPrivate[:])
		clear(otkKEMSeed)
	}()

	// tombstones stands in for the authoritative store's set of consumed and
	// retired one-time prekeys. It is the store's, not this process's: a
	// restart reads it from there, and an older copy of the private records
	// brought back from a backup does not roll it back.
	tombstones := map[ake.OneTimePreKeyID]struct{}{}

	// After a restart, restore and validate the private material against the
	// exact public record that was published.
	restoredIdentity, err := ake.IdentityFromPrivate(identityPrivate, identityPublic)
	if err != nil {
		panic(err)
	}
	defer restoredIdentity.Zero()
	restoredPrekey, err := restoredIdentity.SignedPreKeyFromPrivate(
		ake.SignedPreKeyRestoreParams{
			SignParams:           params,
			ExpectedX25519Public: x25519Public,
			X25519Private:        x25519Private,
			Signature:            signature,
			ExpectedID:           prekeyID,
		},
	)
	if err != nil {
		panic(err)
	}
	defer restoredPrekey.Zero()
	// A stored private record proves only that the key once existed. Before
	// its private half is loaded, the authoritative tombstone decides
	// whether it may exist now: one that was consumed stays gone, whatever
	// copy of its private record survives.
	if _, spent := tombstones[otkRecord.ID]; spent {
		// A consumed key is not restored: an application deletes the
		// surviving copy of its private record and goes on. None is
		// consumed here, so the example stops if it ever happens.
		panic("one-time prekey already consumed")
	}
	restoredOTK, err := restoredIdentity.OneTimePreKeyFromPrivate(
		ake.OneTimePreKeyRestoreParams{
			SignParams: params, SignedPreKeyPublic: x25519Public, ID: otkRecord.ID,
			ExpectedX25519Public: otkRecord.X25519,
			ExpectedMLKEMPublic:  otkRecord.MLKEM,
			X25519Private:        otkXPrivate, MLKEMSeed: otkKEMSeed,
			Signature: otkRecord.Signature,
		},
	)
	if err != nil {
		panic(err)
	}
	defer restoredOTK.Zero()

	fmt.Println("restored signed prekey:", restoredPrekey.ID() == prekeyID)
	fmt.Println("restored one-time prekey:", restoredOTK.ID() == otkRecord.ID)
	// Output:
	// restored signed prekey: true
	// restored one-time prekey: true
}
