// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// partyBackend is an in-memory implementation of both prekey.Backend and
// ake.OneTimePreKeyStore. It is deliberately not durable, but it keeps the
// same atomic boundaries a durable adapter must provide.
type partyBackend struct {
	mu       sync.Mutex
	partyID  string
	dir      *Directory
	identity *ake.Identity

	epochs         map[ake.SignedPreKeyID]*storedEpoch
	otks           map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
	tombstones     map[ake.OneTimePreKeyID]struct{}
	completed      map[prekey.BatchID]ake.SignedPreKeyID
	currentID      ake.SignedPreKeyID
	previousID     ake.SignedPreKeyID
	timestampFloor time.Time
	// floorContext and floorPartyID are the Context and PartyID of the
	// epochs this backend published, recorded beside timestampFloor by the
	// Publish that records it and kept with it when no epoch is current, so
	// a restore from the floor alone refuses an epoch for another context or
	// party.
	floorContext string
	floorPartyID string
	// peerFloors is the other side of rollback protection: for each peer
	// this party sends to, the newest bundle timestamp it has verified,
	// scoped to the peer's name, its pinned identity and the signing
	// context. It is kept here, beside the floor of the party's own epochs,
	// because Restart keeps this backend as its stand-in for durable
	// storage; a deployment keeps it in its durable state.
	peerFloors map[peerFloorKey]time.Time
	// lookupCopies counts the records Lookup copied for its caller, the
	// placeholder's included (lookupRecord).
	lookupCopies int

	// publishHook lets package tests inject Publish faults: it receives the
	// real attempt and decides whether to run it and what to report, such as
	// an ambiguous error after a commit. Production code leaves it nil.
	publishHook func(attempt func() error) error
	// stageHook and replenishHook do the same for Stage and Replenish, such as
	// running the attempt and then panicking. Production code leaves them nil.
	stageHook     func(attempt func() error) error
	replenishHook func(attempt func() error) error
}

type storedEpoch struct {
	spk    *ake.SignedPreKeyPair
	bundle ake.Bundle
	otks   map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
}

// peerFloorKey scopes a verifier's rollback floor to one peer name, the
// identity pinned for it and the context the peer signs its bundles with.
type peerFloorKey struct {
	party    string
	identity ake.PublicIdentity
	context  string
}

func newPartyBackend(partyID string, dir *Directory, identity *ake.Identity) *partyBackend {
	return &partyBackend{
		partyID:    partyID,
		dir:        dir,
		identity:   identity,
		epochs:     make(map[ake.SignedPreKeyID]*storedEpoch),
		otks:       make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair),
		tombstones: make(map[ake.OneTimePreKeyID]struct{}),
		completed:  make(map[prekey.BatchID]ake.SignedPreKeyID),
		peerFloors: make(map[peerFloorKey]time.Time),
	}
}

// peerFloor returns the floor recorded for key, or the zero time, which
// VerifyOptions.MinTimestamp takes as no floor, before the first bundle of
// that peer has verified.
func (b *partyBackend) peerFloor(key peerFloorKey) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.peerFloors[key]
}

// advancePeerFloor raises the floor for key to timestamp, and never lowers
// it.
func (b *partyBackend) advancePeerFloor(key peerFloorKey, timestamp time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.peerFloors == nil {
		b.peerFloors = make(map[peerFloorKey]time.Time)
	}
	if floor, ok := b.peerFloors[key]; !ok || timestampBefore(floor, timestamp) {
		b.peerFloors[key] = timestamp
	}
}

func (b *partyBackend) Stage(ctx context.Context, p *prekey.PrivateEpoch) error {
	if b.stageHook != nil {
		return b.stageHook(func() error { return b.stage(ctx, p) })
	}
	return b.stage(ctx, p)
}

func (b *partyBackend) stage(_ context.Context, p *prekey.PrivateEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.epochs[p.ID]; ok {
		return nil
	}
	epoch, err := restoreStoredEpoch(b.identity, p)
	if err != nil {
		// The cause is an error of package ake: a signature that does not
		// verify under this identity, an id that is not the epoch's, an
		// identity that was scrubbed. The Backend contract assigns Stage
		// none of them, so the text quotes the cause and does not wrap it:
		// the caller of Rotation.Stage matches what it receives against
		// the errors of prekey and ake, and must find none here.
		return fmt.Errorf("reference: stage epoch %q: %v", p.ID, err)
	}
	for id := range epoch.otks {
		if _, ok := b.otks[id]; ok {
			epoch.clear()
			return fmt.Errorf("reference: one-time prekey %q is already active", id)
		}
		if _, ok := b.tombstones[id]; ok {
			epoch.clear()
			return fmt.Errorf("reference: one-time prekey %q is tombstoned", id)
		}
	}
	b.epochs[p.ID] = epoch
	for id, key := range epoch.otks {
		b.otks[id] = key
	}
	return nil
}

func (b *partyBackend) Publish(ctx context.Context, p prekey.PublicEpoch) error {
	if b.publishHook != nil {
		return b.publishHook(func() error { return b.publish(ctx, p) })
	}
	return b.publish(ctx, p)
}

func (b *partyBackend) publish(_ context.Context, p prekey.PublicEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.currentID == p.ID {
		return nil
	}
	epoch := b.epochs[p.ID]
	if epoch == nil {
		return prekey.ErrNotPublished
	}
	bundleWire, err := p.Bundle.Marshal()
	if err != nil {
		return fmt.Errorf("%w: encode bundle: %v", prekey.ErrNotPublished, err)
	}
	var retireListed []ake.OneTimePreKeyID
	err = b.dir.update(b.partyID, func(listed []ake.OneTimePreKeyID) ([]byte, []ake.OneTimePreKey, error) {
		for _, id := range listed {
			key := b.otks[id]
			if key != nil && epoch.otks[id] == nil {
				retireListed = append(retireListed, id)
			}
		}
		return bundleWire, p.OneTimePreKeys, nil
	})
	if err != nil {
		return fmt.Errorf("%w: %v", prekey.ErrNotPublished, err)
	}
	for _, id := range retireListed {
		b.tombstoneLocked(id)
	}
	b.previousID = b.currentID
	b.currentID = p.ID
	params := epoch.spk.Params()
	if b.timestampFloor.IsZero() || timestampBefore(b.timestampFloor, params.Timestamp) {
		b.timestampFloor = params.Timestamp
	}
	b.floorContext, b.floorPartyID = params.Context, params.PartyID
	return nil
}

// timestampBefore reports whether a is an earlier epoch timestamp than b.
//
// Epoch timestamps are ordered by their Unix seconds, the number a bundle
// carries on the wire, as the library orders them, and never with the
// methods of time.Time. time.Unix wraps for seconds near the end of the
// int64 range, and the time.Time of such a number orders before every real
// time, so Before and After would take a timestamp from the far future for
// one from the far past. The reference takes its timestamps from the clock
// and meets no such number; a store that reads its floor from a file can.
func timestampBefore(a, b time.Time) bool {
	return a.Unix() < b.Unix()
}

func (b *partyBackend) Discard(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id == b.currentID || id == b.previousID {
		return fmt.Errorf("reference: cannot discard published epoch %q", id)
	}
	b.dropEpochLocked(id, false)
	return nil
}

func (b *partyBackend) Retire(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if id == b.currentID {
		return fmt.Errorf("reference: cannot retire current epoch %q", id)
	}
	if id != b.previousID {
		return nil
	}
	b.dropEpochLocked(id, true)
	b.previousID = ake.SignedPreKeyID{}
	for batchID, epochID := range b.completed {
		if epochID == id {
			delete(b.completed, batchID)
		}
	}
	return nil
}

func (b *partyBackend) Replenish(ctx context.Context, batch *prekey.PrivateReplenishment) error {
	if b.replenishHook != nil {
		return b.replenishHook(func() error { return b.replenish(ctx, batch) })
	}
	return b.replenish(ctx, batch)
}

func (b *partyBackend) replenish(_ context.Context, batch *prekey.PrivateReplenishment) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if epochID, ok := b.completed[batch.BatchID]; ok {
		if epochID == batch.EpochID {
			return nil
		}
		return prekey.ErrNotReplenished
	}
	if b.currentID != batch.EpochID {
		return prekey.ErrNotReplenished
	}
	epoch := b.epochs[batch.EpochID]
	if epoch == nil {
		return prekey.ErrNotReplenished
	}
	fresh := make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair, len(batch.OneTimePreKeys))
	for i := range batch.OneTimePreKeys {
		private := &batch.OneTimePreKeys[i]
		id := private.Record.ID
		if _, ok := fresh[id]; ok {
			zeroPairMap(fresh)
			return prekey.ErrNotReplenished
		}
		if _, ok := b.otks[id]; ok {
			zeroPairMap(fresh)
			return prekey.ErrNotReplenished
		}
		if _, ok := b.tombstones[id]; ok {
			zeroPairMap(fresh)
			return prekey.ErrNotReplenished
		}
		key, err := restoreOneTimePreKey(b.identity, epoch.spk.Params(), epoch.bundle.SignedPreKey, private)
		if err != nil {
			zeroPairMap(fresh)
			return fmt.Errorf("%w: restore one-time prekey: %v", prekey.ErrNotReplenished, err)
		}
		fresh[id] = key
	}
	bundleWire, err := epoch.bundle.Marshal()
	if err != nil {
		zeroPairMap(fresh)
		return fmt.Errorf("%w: encode bundle: %v", prekey.ErrNotReplenished, err)
	}
	err = b.dir.update(b.partyID, func(listed []ake.OneTimePreKeyID) ([]byte, []ake.OneTimePreKey, error) {
		records := make([]ake.OneTimePreKey, 0, len(listed)+len(batch.OneTimePreKeys))
		for _, id := range listed {
			key := epoch.otks[id]
			if key == nil {
				return nil, nil, fmt.Errorf("reference: listed one-time prekey %q is unavailable", id)
			}
			records = append(records, key.Public())
		}
		for i := range batch.OneTimePreKeys {
			records = append(records, batch.OneTimePreKeys[i].Record)
		}
		return bundleWire, records, nil
	})
	if err != nil {
		zeroPairMap(fresh)
		return fmt.Errorf("%w: %v", prekey.ErrNotReplenished, err)
	}
	for id, key := range fresh {
		epoch.otks[id] = key
		b.otks[id] = key
	}
	b.completed[batch.BatchID] = batch.EpochID
	return nil
}

// errOneTimePreKeyAbsent is Lookup's answer for every id it serves no record
// for: one never stored, one tombstoned, and one whose epoch is neither the
// published nor the grace epoch. It is one value, made once, so that the
// answer formats nothing and costs the same whatever the id.
var errOneTimePreKeyAbsent = fmt.Errorf("reference: one-time prekey is unavailable: %w", ake.ErrOneTimePreKeyUnavailable)

// absentOneTimePreKey stands in for the record of an id Lookup serves no
// record for, so that such a lookup copies one record as the lookup of a
// stored id does. Its signature has the length every stored record's has.
var absentOneTimePreKey = ake.OneTimePreKey{Signature: make([]byte, ake.SignatureSize)}

// Lookup serves a sender that nothing has authenticated, and it does the
// same work for every id, as ake.OneTimePreKeyStore requires: one read of
// the tombstones, one of the active one-time prekeys, one record copied,
// which for an id it holds no key for is the placeholder's, and one check of
// the copied record's epoch. Only then does it choose the answer, and the
// answer for an id it serves no record for is errOneTimePreKeyAbsent, with
// nothing formatted into it
// (TestPartyBackendLooksUpAStoredAndAnAbsentPreKeyWithTheSameWork).
func (b *partyBackend) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, tombstoned := b.tombstones[id]
	key := b.otks[id]
	record := b.lookupRecord(key)
	available := b.epochAvailableLocked(record.SignedPreKeyID)
	if tombstoned || key == nil || !available {
		return ake.OneTimePreKey{}, errOneTimePreKeyAbsent
	}
	return record, nil
}

// lookupRecord returns the caller's copy of the record of key, or of the
// placeholder where key is nil, with a signature of its own, and counts it
// in lookupCopies. The caller holds b.mu.
func (b *partyBackend) lookupRecord(key *ake.OneTimePreKeyPair) ake.OneTimePreKey {
	b.lookupCopies++
	if key == nil {
		record := absentOneTimePreKey
		record.Signature = append([]byte(nil), absentOneTimePreKey.Signature...)
		return record
	}
	return key.Public()
}

func (b *partyBackend) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.tombstones[id]; ok {
		return nil, fmt.Errorf("reference: one-time prekey %q is tombstoned: %w", id, ake.ErrOneTimePreKeyUnavailable)
	}
	key := b.otks[id]
	if key == nil {
		return nil, fmt.Errorf("reference: one-time prekey %q is unavailable: %w", id, ake.ErrOneTimePreKeyUnavailable)
	}
	public := key.Public()
	if !b.epochAvailableLocked(public.SignedPreKeyID) {
		return nil, fmt.Errorf("reference: one-time prekey %q is unavailable: %w", id, ake.ErrOneTimePreKeyUnavailable)
	}
	if public.Digest() != expected {
		return nil, fmt.Errorf("reference: one-time prekey %q changed before consumption", id)
	}
	b.removeOTKLocked(id)
	b.tombstones[id] = struct{}{}
	return key, nil
}

func (b *partyBackend) isTombstoned(id ake.OneTimePreKeyID) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.tombstones[id]
	return ok
}

func (b *partyBackend) retireOneTimeKey(id ake.OneTimePreKeyID) {
	if id == (ake.OneTimePreKeyID{}) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	key := b.otks[id]
	b.removeOTKLocked(id)
	b.tombstones[id] = struct{}{}
	if key != nil {
		key.Zero()
	}
}

func (b *partyBackend) epochAvailableLocked(id ake.SignedPreKeyID) bool {
	return id == b.currentID || id == b.previousID
}

func (b *partyBackend) removeOTKLocked(id ake.OneTimePreKeyID) {
	delete(b.otks, id)
	for _, epoch := range b.epochs {
		delete(epoch.otks, id)
	}
}

func (b *partyBackend) tombstoneLocked(id ake.OneTimePreKeyID) {
	key := b.otks[id]
	b.removeOTKLocked(id)
	b.tombstones[id] = struct{}{}
	if key != nil {
		key.Zero()
	}
}

func (b *partyBackend) dropEpochLocked(id ake.SignedPreKeyID, tombstone bool) {
	epoch := b.epochs[id]
	if epoch == nil {
		return
	}
	for keyID, key := range epoch.otks {
		delete(b.otks, keyID)
		if tombstone {
			b.tombstones[keyID] = struct{}{}
		}
		key.Zero()
	}
	epoch.otks = nil
	epoch.spk.Zero()
	delete(b.epochs, id)
}

func (b *partyBackend) restoreState(identity *ake.Identity) (prekey.RestoreState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	state := prekey.RestoreState{
		PublishedID: b.currentID, TimestampFloor: b.timestampFloor,
		Context: b.floorContext, PartyID: b.floorPartyID,
	}
	var err error
	if b.currentID != (ake.SignedPreKeyID{}) {
		state.Current, err = cloneSignedPreKey(identity, b.epochs[b.currentID].spk)
		if err != nil {
			return prekey.RestoreState{}, err
		}
	}
	if b.previousID != (ake.SignedPreKeyID{}) {
		state.Previous, err = cloneSignedPreKey(identity, b.epochs[b.previousID].spk)
		if err != nil {
			if state.Current != nil {
				state.Current.Zero()
			}
			return prekey.RestoreState{}, err
		}
	}
	return state, nil
}

func (b *partyBackend) rebindIdentity(identity *ake.Identity) {
	b.mu.Lock()
	b.identity = identity
	b.mu.Unlock()
}

func (b *partyBackend) destroy() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.epochs {
		b.dropEpochLocked(id, false)
	}
	clear(b.tombstones)
	clear(b.completed)
	clear(b.peerFloors)
	b.currentID = ake.SignedPreKeyID{}
	b.previousID = ake.SignedPreKeyID{}
	b.identity = nil
}

func restoreStoredEpoch(identity *ake.Identity, p *prekey.PrivateEpoch) (*storedEpoch, error) {
	restore := p.RestoreParams()
	spk, err := identity.SignedPreKeyFromPrivate(restore)
	clear(restore.X25519Private[:])
	if err != nil {
		return nil, err
	}
	bundle, err := ake.NewBundle(identity, spk)
	if err != nil {
		spk.Zero()
		return nil, err
	}
	epoch := &storedEpoch{spk: spk, bundle: *bundle, otks: make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair, len(p.OneTimePreKeys))}
	for i := range p.OneTimePreKeys {
		key, err := restoreOneTimePreKey(identity, spk.Params(), bundle.SignedPreKey, &p.OneTimePreKeys[i])
		if err != nil {
			epoch.clear()
			return nil, err
		}
		if _, exists := epoch.otks[key.ID()]; exists {
			key.Zero()
			epoch.clear()
			return nil, fmt.Errorf("reference: duplicate one-time prekey %q", key.ID())
		}
		epoch.otks[key.ID()] = key
	}
	return epoch, nil
}

func restoreOneTimePreKey(identity *ake.Identity, params ake.SignParams, spkPublic ake.X25519PublicKey, p *prekey.PrivateOneTimePreKey) (*ake.OneTimePreKeyPair, error) {
	restore := p.RestoreParams(params, spkPublic)
	defer clear(restore.X25519Private[:])
	defer clear(restore.MLKEMSeed)
	return identity.OneTimePreKeyFromPrivate(restore)
}

func cloneSignedPreKey(identity *ake.Identity, spk *ake.SignedPreKeyPair) (*ake.SignedPreKeyPair, error) {
	private, err := spk.Private()
	if err != nil {
		return nil, err
	}
	defer clear(private[:])
	public, signature := spk.Public()
	defer clear(signature)
	return identity.SignedPreKeyFromPrivate(ake.SignedPreKeyRestoreParams{
		SignParams:           spk.Params(),
		ExpectedX25519Public: public,
		X25519Private:        private,
		Signature:            signature,
		ExpectedID:           spk.ID(),
	})
}

func (e *storedEpoch) clear() {
	if e == nil {
		return
	}
	if e.spk != nil {
		e.spk.Zero()
	}
	zeroPairMap(e.otks)
	clear(e.bundle.Signature)
}

func zeroPairMap(keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair) {
	for _, key := range keys {
		key.Zero()
	}
}

var _ prekey.Backend = (*partyBackend)(nil)
var _ ake.OneTimePreKeyStore = (*partyBackend)(nil)
