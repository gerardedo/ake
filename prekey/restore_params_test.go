// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"reflect"
	"testing"

	"edo.dev/ake"
)

// A backend that persists one-time prekeys through RestoreParams must still be
// able to restore them after the manager has scrubbed the staged value.
func TestPrivateOneTimePreKeyRestoreParamsSurvivesScrub(t *testing.T) {
	id, backend, m := newTestManager(t)
	var restore []ake.OneTimePreKeyRestoreParams
	backend.stageHook = func() {
		staged := backend.seenStage
		for i := range staged.OneTimePreKeys {
			restore = append(restore, staged.OneTimePreKeys[i].RestoreParams(staged.SignParams, staged.SignedPreKeyPublic))
		}
	}
	_, public := stageAndPublish(t, m, testParams(0), 2)
	if len(restore) != 2 || len(public.OneTimePreKeys) != 2 {
		t.Fatalf("captured %d restore values for %d published keys, want 2 and 2", len(restore), len(public.OneTimePreKeys))
	}
	for i, params := range restore {
		pair, err := id.OneTimePreKeyFromPrivate(params)
		if err != nil {
			t.Fatalf("restore one-time prekey %d after scrub: %v", i, err)
		}
		if pair.ID() != public.OneTimePreKeys[i].ID {
			t.Errorf("restored one-time prekey %d has id %s, want %s", i, pair.ID(), public.OneTimePreKeys[i].ID)
		}
		pair.Zero()
	}

	// A nil receiver yields the zero value, which cannot be restored.
	var absent *PrivateOneTimePreKey
	if _, err := id.OneTimePreKeyFromPrivate(absent.RestoreParams(testParams(0), [32]byte{})); err == nil {
		t.Fatal("restore from a nil PrivateOneTimePreKey succeeded")
	}
}

// The value PrivateEpoch.RestoreParams returns during Stage restores, after
// the manager has scrubbed the staged epoch, the signed prekey the Manager
// holds: the same identifier, signed parameters, public key, signature and
// private scalar. A nil PrivateEpoch gives the zero value, which
// SignedPreKeyFromPrivate refuses.
func TestPrivateEpochRestoreParamsGivesTheSamePair(t *testing.T) {
	id, backend, m := newTestManager(t)
	var restore ake.SignedPreKeyRestoreParams
	staged := 0
	backend.stageHook = func() {
		restore = backend.seenStage.RestoreParams()
		staged++
	}
	_, public := stageAndPublish(t, m, testParams(0), 1)
	defer clear(restore.X25519Private[:])
	if staged != 1 {
		t.Fatalf("Stage ran %d times, want 1", staged)
	}
	if allZero(restore.X25519Private[:]) || allZero(restore.Signature) {
		t.Fatal("the restore value lost its scalar or its signature when the manager scrubbed the staged epoch")
	}
	restored, err := id.SignedPreKeyFromPrivate(restore)
	if err != nil {
		t.Fatalf("SignedPreKeyFromPrivate(PrivateEpoch.RestoreParams()) = %v", err)
	}
	defer restored.Zero()

	held := m.current.spk
	if restored.ID() != held.ID() || restored.ID() != public.ID {
		t.Errorf("the restored signed prekey is %s, the Manager holds %s and published %s", restored.ID(), held.ID(), public.ID)
	}
	if restored.Params() != held.Params() {
		t.Errorf("the restored signed prekey was signed with %+v, the Manager's with %+v", restored.Params(), held.Params())
	}
	restoredPublic, restoredSignature := restored.Public()
	heldPublic, heldSignature := held.Public()
	if restoredPublic != heldPublic || !bytes.Equal(restoredSignature, heldSignature) {
		t.Error("the restored signed prekey has another public key or signature than the one the Manager holds")
	}
	restoredPrivate, err := restored.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(restoredPrivate[:])
	heldPrivate, err := held.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(heldPrivate[:])
	if restoredPrivate != heldPrivate {
		t.Error("the restored signed prekey has another private scalar than the one the Manager holds")
	}

	var absent *PrivateEpoch
	if got := absent.RestoreParams(); !reflect.DeepEqual(got, ake.SignedPreKeyRestoreParams{}) {
		t.Errorf("RestoreParams of a nil PrivateEpoch = %+v, want the zero value", got)
	}
	if _, err := id.SignedPreKeyFromPrivate(absent.RestoreParams()); err == nil {
		t.Fatal("restore from a nil PrivateEpoch succeeded")
	}
}
