// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

func TestExampleBackendRejectsTombstonedReplenishmentID(t *testing.T) {
	epochID, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	b := &memoryBackend{
		staged: map[ake.SignedPreKeyID]*prekey.PrivateEpoch{
			epochID: {ID: epochID},
		},
		published:  prekey.PublicEpoch{ID: epochID},
		tombstones: map[ake.OneTimePreKeyID]struct{}{keyID: {}},
	}
	batch := &prekey.PrivateReplenishment{
		EpochID: epochID,
		BatchID: [48]byte{1},
		OneTimePreKeys: []prekey.PrivateOneTimePreKey{
			{Record: ake.OneTimePreKey{ID: keyID}},
		},
	}
	if err := b.Replenish(context.Background(), batch); !errors.Is(err, prekey.ErrNotReplenished) {
		t.Fatalf("Replenish with tombstoned id = %v, want ErrNotReplenished", err)
	}
}

func TestExampleBackendRejectsTombstonedStageID(t *testing.T) {
	epochID, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	b := &memoryBackend{
		tombstones: map[ake.OneTimePreKeyID]struct{}{keyID: {}},
	}
	epoch := &prekey.PrivateEpoch{
		ID: epochID,
		OneTimePreKeys: []prekey.PrivateOneTimePreKey{
			{Record: ake.OneTimePreKey{ID: keyID}},
		},
	}
	if err := b.Stage(context.Background(), epoch); err == nil {
		t.Fatal("Stage accepted a tombstoned one-time-prekey id")
	}
	if len(b.staged) != 0 {
		t.Fatal("failed Stage retained private epoch state")
	}
}
