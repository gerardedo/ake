// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"testing"
	"time"

	"edo.dev/ake"
)

// shallowBackend keeps the values Stage and Replenish hand it as copies of
// the structs, which share the one-time prekeys, the records' signatures
// and the ML-KEM seeds with those values, and copies only the private parts
// it needs: the X25519 scalars and the bytes of the seeds.
type shallowBackend struct {
	*memoryBackend
	epochs  []PrivateEpoch
	batches []PrivateReplenishment
	scalars map[ake.OneTimePreKeyID]ake.X25519PrivateKey
	seeds   map[ake.OneTimePreKeyID][]byte
}

func (b *shallowBackend) keep(keys []PrivateOneTimePreKey) {
	for _, k := range keys {
		b.scalars[k.Record.ID] = k.X25519Private
		b.seeds[k.Record.ID] = bytes.Clone(k.MLKEMSeed)
	}
}

func (b *shallowBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	b.epochs = append(b.epochs, *p)
	b.keep(p.OneTimePreKeys)
	return b.memoryBackend.Stage(ctx, p)
}

func (b *shallowBackend) Replenish(ctx context.Context, p *PrivateReplenishment) error {
	b.batches = append(b.batches, *p)
	b.keep(p.OneTimePreKeys)
	return b.memoryBackend.Replenish(ctx, p)
}

// replacingBackend keeps references to the private parts of the values
// Stage and Replenish hand it, then replaces each ML-KEM seed of the value
// with a copy and the value's slice of one-time prekeys with nil, before it
// returns.
type replacingBackend struct {
	*memoryBackend
	keys  [][]PrivateOneTimePreKey
	seeds [][]byte
}

func (b *replacingBackend) replace(keys *[]PrivateOneTimePreKey) {
	b.keys = append(b.keys, *keys)
	for i := range *keys {
		b.seeds = append(b.seeds, (*keys)[i].MLKEMSeed)
		(*keys)[i].MLKEMSeed = bytes.Clone((*keys)[i].MLKEMSeed)
	}
	*keys = nil
}

func (b *replacingBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	err := b.memoryBackend.Stage(ctx, p)
	b.replace(&p.OneTimePreKeys)
	return err
}

func (b *replacingBackend) Replenish(ctx context.Context, p *PrivateReplenishment) error {
	err := b.memoryBackend.Replenish(ctx, p)
	b.replace(&p.OneTimePreKeys)
	return err
}

// The Manager zeroes the private parts it handed Backend.Stage and
// Backend.Replenish whatever the backend did to the value: one that
// replaced the seeds and the slice of one-time prekeys in it finds the
// signed prekey's scalar, and the X25519 scalars and the seeds it was
// handed, zero.
func TestManagerZeroesWhatItHandedABackendThatReplacesTheSlices(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := &replacingBackend{memoryBackend: new(memoryBackend)}
	m, err := NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !allZero(backend.seenStage.SignedPreKeyPrivate[:]) {
		t.Error("the signed prekey's scalar handed to Stage is not zero")
	}
	if err := r.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(backend.keys) != 2 || len(backend.seeds) != 4 {
		t.Fatalf("the backend was handed %d values and %d seeds, want 2 and 4", len(backend.keys), len(backend.seeds))
	}
	for i, keys := range backend.keys {
		for j := range keys {
			if !allZero(keys[j].X25519Private[:]) {
				t.Errorf("value %d, one-time prekey %d: the X25519 scalar handed over is not zero", i, j)
			}
		}
	}
	for i, seed := range backend.seeds {
		if len(seed) != 64 || !allZero(seed) {
			t.Errorf("seed %d handed over is not zero", i)
		}
	}
}

// The Manager zeroes the private parts of the values it hands Backend.Stage
// and Backend.Replenish, and leaves the public parts as they are. A backend
// that keeps a copy of the struct, which shares the one-time prekeys and
// the signatures with the value, therefore keeps records that are the
// published ones and verify, and a signed prekey and one-time prekeys that
// restore from them with the private parts it copied; the private parts in
// the memory it shares with the value are zero.
func TestBackendThatKeepsTheHandedValuesKeepsRecordsThatVerify(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := &shallowBackend{
		memoryBackend: new(memoryBackend),
		scalars:       map[ake.OneTimePreKeyID]ake.X25519PrivateKey{},
		seeds:         map[ake.OneTimePreKeyID][]byte{},
	}
	m, err := NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	public := r.Public()
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(ctx); err != nil {
		t.Fatal(err)
	}
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	added := batch.Public()
	if err := batch.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if len(backend.epochs) != 1 || len(backend.batches) != 1 {
		t.Fatalf("the backend kept %d epochs and %d batches, want 1 and 1", len(backend.epochs), len(backend.batches))
	}

	epoch := backend.epochs[0]
	verified, err := public.Bundle.Verify(ake.VerifyOptions{
		Context:          epoch.SignParams.Context,
		ExpectedPartyID:  epoch.SignParams.PartyID,
		ExpectedIdentity: identity.Public(),
		Now:              epoch.SignParams.Timestamp,
		MaxAge:           time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(epoch.SignedPreKeySignature, public.Bundle.Signature) {
		t.Error("the kept epoch's SignedPreKeySignature is not the published bundle's signature")
	}
	spk, err := identity.SignedPreKeyFromPrivate(epoch.RestoreParams())
	if err != nil {
		t.Fatalf("the signed prekey does not restore from the kept epoch: %v", err)
	}
	spk.Zero()

	keys := append(append([]PrivateOneTimePreKey(nil), epoch.OneTimePreKeys...), backend.batches[0].OneTimePreKeys...)
	records := append(append([]ake.OneTimePreKey(nil), public.OneTimePreKeys...), added...)
	if len(keys) != 4 || len(records) != 4 {
		t.Fatalf("the backend kept %d one-time prekeys and %d were published, want 4 and 4", len(keys), len(records))
	}
	for i, k := range keys {
		if !allZero(k.X25519Private[:]) || !allZero(k.MLKEMSeed) {
			t.Errorf("one-time prekey %d: the memory the backend shares with the value it was handed still holds a private part", i)
		}
		if k.Record.Digest() != records[i].Digest() {
			t.Errorf("one-time prekey %d: the kept record is not the published one", i)
			continue
		}
		if _, err := k.Record.Verify(verified); err != nil {
			t.Errorf("one-time prekey %d: the kept record does not verify: %v", i, err)
		}
		restore := k.RestoreParams(epoch.SignParams, epoch.SignedPreKeyPublic)
		restore.X25519Private = backend.scalars[k.Record.ID]
		restore.MLKEMSeed = backend.seeds[k.Record.ID]
		pair, err := identity.OneTimePreKeyFromPrivate(restore)
		if err != nil {
			t.Errorf("one-time prekey %d does not restore from the kept record and the copied private parts: %v", i, err)
			continue
		}
		pair.Zero()
	}
}
