// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// The example backend returns, from no method, an error that matches an
// exported error of package prekey or of package ake other than the ones
// the Backend contract assigns to that method. Each method is driven to
// every refusal it has: Stage of a tombstoned one-time prekey, Publish of
// an epoch that is not staged, and Replenish for an epoch that is not
// staged, for one that is not published, with an id the epoch holds and
// with a tombstoned id. Discard and Retire refuse nothing.
func TestExampleBackendReturnsNoPackageErrorOutsideTheContract(t *testing.T) {
	ctx := context.Background()
	parseEpoch := func(text string) ake.SignedPreKeyID {
		t.Helper()
		id, err := ake.ParseSignedPreKeyID(text)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	parseKey := func(text string) ake.OneTimePreKeyID {
		t.Helper()
		id, err := ake.ParseOneTimePreKeyID(text)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	published := parseEpoch("11111111111111111111111111111111")
	staged := parseEpoch("22222222222222222222222222222222")
	absent := parseEpoch("33333333333333333333333333333333")
	held := parseKey("00000000000000000000000000000001")
	tombstoned := parseKey("00000000000000000000000000000002")
	unused := parseKey("00000000000000000000000000000003")
	stagedKey := parseKey("00000000000000000000000000000004")

	b := &memoryBackend{tombstones: map[ake.OneTimePreKeyID]struct{}{tombstoned: {}}}
	epoch := func(id ake.SignedPreKeyID, key ake.OneTimePreKeyID) *prekey.PrivateEpoch {
		return &prekey.PrivateEpoch{ID: id, OneTimePreKeys: []prekey.PrivateOneTimePreKey{{Record: ake.OneTimePreKey{ID: key}}}}
	}
	batch := func(id ake.SignedPreKeyID, batchID byte, key ake.OneTimePreKeyID) *prekey.PrivateReplenishment {
		return &prekey.PrivateReplenishment{
			EpochID:        id,
			BatchID:        [48]byte{batchID},
			OneTimePreKeys: []prekey.PrivateOneTimePreKey{{Record: ake.OneTimePreKey{ID: key}}},
		}
	}
	if err := b.Stage(ctx, epoch(published, held)); err != nil {
		t.Fatal(err)
	}
	if err := b.Stage(ctx, epoch(staged, stagedKey)); err != nil {
		t.Fatal(err)
	}
	if err := b.Publish(ctx, prekey.PublicEpoch{ID: published}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, method string
		call         func() error
		wantFail     bool
	}{
		{"Stage of a tombstoned one-time prekey", "Stage", func() error { return b.Stage(ctx, epoch(absent, tombstoned)) }, true},
		{"Publish of an epoch that is not staged", "Publish", func() error { return b.Publish(ctx, prekey.PublicEpoch{ID: absent}) }, true},
		{"Replenish for an epoch that is not staged", "Replenish", func() error { return b.Replenish(ctx, batch(absent, 1, unused)) }, true},
		{"Replenish for an epoch that is not published", "Replenish", func() error { return b.Replenish(ctx, batch(staged, 2, unused)) }, true},
		{"Replenish with an id the epoch holds", "Replenish", func() error { return b.Replenish(ctx, batch(published, 3, held)) }, true},
		{"Replenish with a tombstoned id", "Replenish", func() error { return b.Replenish(ctx, batch(published, 4, tombstoned)) }, true},
		{"Discard of an epoch that is not staged", "Discard", func() error { return b.Discard(ctx, absent) }, false},
		{"Retire of an epoch that is not staged", "Retire", func() error { return b.Retire(ctx, absent) }, false},
		{"Discard of a staged epoch", "Discard", func() error { return b.Discard(ctx, staged) }, false},
		{"Retire of the published epoch", "Retire", func() error { return b.Retire(ctx, published) }, false},
	} {
		err := tc.call()
		if (err != nil) != tc.wantFail {
			t.Errorf("%s = %v, want failure %v", tc.name, err, tc.wantFail)
		}
		if err == nil {
			continue
		}
		if outside := prekey.BackendErrorOutsideContract(tc.method, err); len(outside) != 0 {
			t.Errorf("%s returned %q, which matches %v: the Backend contract assigns %s no such error", tc.name, err, outside, tc.method)
		}
	}
}
