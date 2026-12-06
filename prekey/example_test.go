// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// memoryBackend illustrates the atomic operations the manager expects. It is
// intentionally not durable: a production backend encrypts private records,
// persists tombstones and reservations, and reconciles interrupted operations
// after restart.
//
// published is what a directory serving this backend hands out: the bundle
// of the published epoch and the signed records of its one-time prekeys
// that are not consumed. Every record in it is the backend's own copy and
// shares no memory with the private epoch, whose signatures are cleared
// when a prekey is consumed and when an epoch is removed. A record leaves
// the list in the step that consumes its prekey (takeOneTimePreKey), so the
// directory hands out no prekey whose handshake the store would refuse. A
// directory also reserves: it hands each record to one initiator and to no
// other, which this example leaves out.
//
// takeOneTimePreKey removes the record from published in place: the records
// after it move down in the same array and the last slot is zeroed. A reader
// therefore takes its copy under the lock, as publishedEpoch does; a slice
// of published read under the lock and used after it shows other records in
// the same places once a prekey is consumed, and is a data race.
//
// index says where each stored one-time prekey is: for each stored epoch,
// the place of each entry in the epoch's OneTimePreKeys by the id it was
// staged under. It is what a durable store's primary key is. Lookup serves
// senders nothing has authenticated, and a search through the entries would
// take a time that tells such a sender whether the id it named is stored,
// and how far down the list (lookupOneTimePreKey). Every step that adds,
// moves or removes an entry writes the index again under the same lock, and
// the step that removes a stored epoch removes its index with it
// (clearEpoch).
//
// tombstones holds the id of every one-time prekey that was consumed or
// retired. Stage and Replenish refuse an id it holds, and every lookup and
// every take reads it (entry): an id it holds is absent, whatever the
// stored epochs hold.
//
// served holds the id of every epoch whose one-time prekeys the store
// serves: the published epoch and the grace epoch. Publish adds the epoch it
// publishes, and Retire removes the epoch it ends. Every lookup and every
// take reads it (entry): a one-time prekey of an epoch that is staged and
// not published is absent, as the Backend contract requires, although its
// entries are stored.
//
// floor is the newest Timestamp of a bundle this backend published: the
// TimestampFloor a restart hands to RestoreManager. Publish records it, and
// nothing lowers or removes it, not Retire and not Close. signingContext and
// partyID are the Context and PartyID of the epochs it published, which
// Publish records beside the floor and a restart hands to RestoreManager
// with it.
type memoryBackend struct {
	mu             sync.Mutex
	staged         map[ake.SignedPreKeyID]*prekey.PrivateEpoch
	index          map[ake.SignedPreKeyID]map[ake.OneTimePreKeyID]int
	served         map[ake.SignedPreKeyID]struct{}
	published      prekey.PublicEpoch
	floor          time.Time
	signingContext string
	partyID        string
	replenished    map[prekey.BatchID]ake.SignedPreKeyID
	tombstones     map[ake.OneTimePreKeyID]struct{}
	// reads counts the entries that lookups and restores read, the
	// placeholder of an absent one included: entry adds one for each entry
	// it reads. copies counts the records a lookup copied for its caller,
	// the placeholder's included (copyRecord).
	reads, copies int
}

func (b *memoryBackend) Stage(_ context.Context, p *prekey.PrivateEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.staged == nil {
		b.staged = make(map[ake.SignedPreKeyID]*prekey.PrivateEpoch)
	}
	// An exact retry is already durable. Return before replacing the stored
	// epoch: it may have gained replenished keys since the original Stage,
	// and replacing it would orphan those private keys while their public
	// records and completed BatchIDs remained published.
	if b.staged[p.ID] != nil {
		return nil
	}
	// A durable backend checks the global tombstone set before retaining any
	// private material. Random ids reduce collisions but do not replace this
	// rollback-safe uniqueness boundary.
	seen := make(map[ake.OneTimePreKeyID]struct{}, len(p.OneTimePreKeys))
	for _, key := range p.OneTimePreKeys {
		if _, ok := seen[key.Record.ID]; ok {
			return fmt.Errorf("prekey example: duplicate one-time prekey %s", key.Record.ID)
		}
		seen[key.Record.ID] = struct{}{}
		if _, ok := b.tombstones[key.Record.ID]; ok {
			return fmt.Errorf("prekey example: one-time prekey %s is tombstoned", key.Record.ID)
		}
		for epochID, places := range b.index {
			if epochID == p.ID {
				continue
			}
			if _, ok := places[key.Record.ID]; ok {
				return fmt.Errorf("prekey example: one-time prekey %s is already active", key.Record.ID)
			}
		}
	}
	copy := copyPrivateEpoch(*p)
	b.staged[p.ID] = &copy
	b.indexEpoch(p.ID)
	return nil
}

// indexEpoch writes the index of one stored epoch from its entries as they
// are. The caller holds b.mu.
func (b *memoryBackend) indexEpoch(id ake.SignedPreKeyID) {
	stored := b.staged[id]
	if stored == nil {
		delete(b.index, id)
		return
	}
	if b.index == nil {
		b.index = make(map[ake.SignedPreKeyID]map[ake.OneTimePreKeyID]int)
	}
	places := make(map[ake.OneTimePreKeyID]int, len(stored.OneTimePreKeys))
	for i := range stored.OneTimePreKeys {
		places[stored.OneTimePreKeys[i].Record.ID] = i
	}
	b.index[id] = places
}

func (b *memoryBackend) Publish(_ context.Context, p prekey.PublicEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	// Public state is never published without its private half. No state has
	// changed when this check fails, so the refusal is definite.
	if b.staged[p.ID] == nil {
		return fmt.Errorf("%w: epoch %s has no staged private state", prekey.ErrNotPublished, p.ID)
	}
	// An exact Publish retry confirms the publication already in place. It
	// must not replace the current inventory with the candidate's original
	// list after Replenish appended more one-time prekeys.
	if b.published.ID == p.ID {
		return nil
	}
	b.published = copyPublicEpoch(p)
	// The store serves the epoch's one-time prekeys from this step on, and
	// keeps serving those of the epoch published before it, the grace
	// epoch, until Retire names it.
	if b.served == nil {
		b.served = make(map[ake.SignedPreKeyID]struct{})
	}
	b.served[p.ID] = struct{}{}
	// The published bundle's Timestamp is recorded with the publication: a
	// durable backend writes both in one transaction. The floor only rises,
	// by the Unix seconds a bundle carries, which is how the Manager orders
	// epoch timestamps.
	if b.floor.IsZero() || p.Bundle.Timestamp.Unix() > b.floor.Unix() {
		b.floor = p.Bundle.Timestamp
	}
	// The context and party of the epoch are kept beside the floor, in the
	// same step.
	b.signingContext = b.staged[p.ID].SignParams.Context
	b.partyID = b.staged[p.ID].SignParams.PartyID
	return nil
}

// timestampFloor returns the newest Timestamp of a bundle this backend
// published, which is RestoreState.TimestampFloor after a restart, or the
// zero time when it published none.
func (b *memoryBackend) timestampFloor() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.floor
}

// restoreFloor returns the RestoreState of what this backend keeps beside
// the tombstones: the floor and the context and party of its epochs, with
// no epoch. A restart builds its RestoreState from it, and a recovery from
// a backup older than the floor restores it as it is.
func (b *memoryBackend) restoreFloor() prekey.RestoreState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return prekey.RestoreState{TimestampFloor: b.floor, Context: b.signingContext, PartyID: b.partyID}
}

// restoreState returns the whole RestoreState of a restarted process, read
// from what this backend committed and from nothing the process that
// published kept: the floor, the context and the party (restoreFloor), the
// published epoch, which is current, and the other epoch it serves, which
// is the grace epoch, each rebuilt from its stored private epoch. A durable
// backend first reconciles every operation that was interrupted, as a
// Publish whose reply was lost, so that what it reads here is settled; this
// one in memory has none. RestoreManager adopts the two signed prekeys;
// when it refuses them, the caller zeroes them.
func (b *memoryBackend) restoreState(identity *ake.Identity) (prekey.RestoreState, error) {
	state := b.restoreFloor()
	b.mu.Lock()
	current := b.published.ID
	var previous ake.SignedPreKeyID
	for id := range b.served {
		if id != current {
			previous = id
		}
	}
	b.mu.Unlock()
	state.PublishedID = current
	if current == (ake.SignedPreKeyID{}) {
		return state, nil
	}
	var err error
	if state.Current, err = b.restoreSignedPreKey(identity, current); err != nil {
		return prekey.RestoreState{}, err
	}
	if previous != (ake.SignedPreKeyID{}) {
		if state.Previous, err = b.restoreSignedPreKey(identity, previous); err != nil {
			state.Current.Zero()
			return prekey.RestoreState{}, err
		}
	}
	return state, nil
}

// publishedEpoch returns what a directory serving this backend hands out at
// this moment: a copy of the published epoch, made under the lock, that
// shares no memory with the backend. See memoryBackend for why a reader
// copies under the lock.
func (b *memoryBackend) publishedEpoch() prekey.PublicEpoch {
	b.mu.Lock()
	defer b.mu.Unlock()
	return copyPublicEpoch(b.published)
}

func (b *memoryBackend) Discard(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.clearEpoch(id)
	return nil
}

func (b *memoryBackend) Retire(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A durable backend atomically stops reservations and tombstones every
	// remaining OTK in the expired grace epoch here. takeOneTimePreKey
	// records the tombstone of each OTK consumed before that, and removes
	// its private half, so only OTKs not consumed are left to clear.
	if stored := b.staged[id]; stored != nil {
		if b.tombstones == nil {
			b.tombstones = make(map[ake.OneTimePreKeyID]struct{})
		}
		for _, key := range stored.OneTimePreKeys {
			b.tombstones[key.Record.ID] = struct{}{}
		}
	}
	delete(b.served, id)
	for batchID, epochID := range b.replenished {
		if epochID == id {
			delete(b.replenished, batchID)
		}
	}
	b.clearEpoch(id)
	return nil
}

func (b *memoryBackend) Replenish(_ context.Context, batch *prekey.PrivateReplenishment) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.replenished[batch.BatchID]; ok {
		return nil
	}
	stored := b.staged[batch.EpochID]
	if stored == nil || b.published.ID != batch.EpochID {
		return prekey.ErrNotReplenished
	}
	existing := make(map[ake.OneTimePreKeyID]struct{}, len(batch.OneTimePreKeys))
	for _, key := range batch.OneTimePreKeys {
		if _, ok := existing[key.Record.ID]; ok {
			return prekey.ErrNotReplenished
		}
		existing[key.Record.ID] = struct{}{}
		for _, places := range b.index {
			if _, ok := places[key.Record.ID]; ok {
				return prekey.ErrNotReplenished
			}
		}
		if _, ok := b.tombstones[key.Record.ID]; ok {
			return prekey.ErrNotReplenished
		}
	}
	// The epoch's entries move to an array of the new size, and the array
	// they were in is cleared: append would leave it, with the X25519 private
	// key of every entry, to whatever still refers to it and to the memory
	// the runtime hands out next. The ML-KEM seeds are not copied by the
	// move: each entry refers to the same seed before and after.
	//
	// The record that is published is a second copy, with a signature of its
	// own: the stored entry's signature is cleared when the prekey is
	// consumed, and a published record that shared it would stop verifying.
	earlier := stored.OneTimePreKeys
	grown := make([]prekey.PrivateOneTimePreKey, len(earlier), len(earlier)+len(batch.OneTimePreKeys))
	copy(grown, earlier)
	clear(earlier[:cap(earlier)])
	for _, key := range batch.OneTimePreKeys {
		added := key
		added.Record.Signature = append([]byte(nil), key.Record.Signature...)
		added.MLKEMSeed = append([]byte(nil), key.MLKEMSeed...)
		grown = append(grown, added)
		public := key.Record
		public.Signature = append([]byte(nil), key.Record.Signature...)
		b.published.OneTimePreKeys = append(b.published.OneTimePreKeys, public)
	}
	stored.OneTimePreKeys = grown
	b.indexEpoch(batch.EpochID)
	if b.replenished == nil {
		b.replenished = make(map[prekey.BatchID]ake.SignedPreKeyID)
	}
	b.replenished[batch.BatchID] = batch.EpochID
	return nil
}

func (b *memoryBackend) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.staged {
		b.clearEpoch(id)
	}
}

func (b *memoryBackend) clearEpoch(id ake.SignedPreKeyID) {
	p, ok := b.staged[id]
	if !ok {
		return
	}
	clearPrivateEpoch(p)
	delete(b.staged, id)
	delete(b.index, id)
}

func clearPrivateEpoch(p *prekey.PrivateEpoch) {
	clear(p.SignedPreKeyPrivate[:])
	clear(p.SignedPreKeySignature)
	for i := range p.OneTimePreKeys {
		clear(p.OneTimePreKeys[i].X25519Private[:])
		clear(p.OneTimePreKeys[i].MLKEMSeed)
		clear(p.OneTimePreKeys[i].Record.Signature)
	}
}

func copyPrivateEpoch(p prekey.PrivateEpoch) prekey.PrivateEpoch {
	out := p
	out.SignedPreKeySignature = append([]byte(nil), p.SignedPreKeySignature...)
	out.OneTimePreKeys = make([]prekey.PrivateOneTimePreKey, len(p.OneTimePreKeys))
	for i, key := range p.OneTimePreKeys {
		out.OneTimePreKeys[i] = key
		out.OneTimePreKeys[i].Record.Signature = append([]byte(nil), key.Record.Signature...)
		out.OneTimePreKeys[i].MLKEMSeed = append([]byte(nil), key.MLKEMSeed...)
	}
	return out
}

func copyPublicEpoch(p prekey.PublicEpoch) prekey.PublicEpoch {
	out := p
	out.Bundle.Signature = append([]byte(nil), p.Bundle.Signature...)
	out.OneTimePreKeys = make([]ake.OneTimePreKey, len(p.OneTimePreKeys))
	for i, record := range p.OneTimePreKeys {
		out.OneTimePreKeys[i] = record
		out.OneTimePreKeys[i].Signature = append([]byte(nil), record.Signature...)
	}
	return out
}

func (b *memoryBackend) restoreSignedPreKey(identity *ake.Identity, id ake.SignedPreKeyID) (*ake.SignedPreKeyPair, error) {
	b.mu.Lock()
	stored := b.staged[id]
	if stored == nil {
		b.mu.Unlock()
		return nil, fmt.Errorf("missing private epoch %q", id)
	}
	copy := copyPrivateEpoch(*stored)
	b.mu.Unlock()
	defer clearPrivateEpoch(&copy)
	// RestoreParams gathers the epoch's fields; the value holds its own
	// copy of the scalar, which is cleared once the pair exists.
	restore := copy.RestoreParams()
	defer clear(restore.X25519Private[:])
	return identity.SignedPreKeyFromPrivate(restore)
}

// restoreOneTimePreKey rebuilds one private one-time prekey from the staged
// epoch and leaves the stored epoch as it is. A one-time prekey that was
// consumed is not in the stored epoch and is not restored.
func (b *memoryBackend) restoreOneTimePreKey(identity *ake.Identity, epochID ake.SignedPreKeyID, id ake.OneTimePreKeyID) (*ake.OneTimePreKeyPair, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	pair, _, err := b.restoreOneTimePreKeyLocked(identity, epochID, id)
	return pair, err
}

// restoreOneTimePreKeyLocked rebuilds the pair and reports its place in the
// stored epoch. RestoreParams gathers the epoch and record fields; the
// returned value holds its own secret copies, which are cleared once the
// pair exists. The caller holds b.mu.
func (b *memoryBackend) restoreOneTimePreKeyLocked(identity *ake.Identity, epochID ake.SignedPreKeyID, id ake.OneTimePreKeyID) (*ake.OneTimePreKeyPair, int, error) {
	key, i, stored := b.entry(epochID, id)
	if !stored {
		return nil, 0, errNoOneTimePreKey
	}
	epoch := b.staged[epochID]
	restore := key.RestoreParams(epoch.SignParams, epoch.SignedPreKeyPublic)
	defer clear(restore.X25519Private[:])
	defer clear(restore.MLKEMSeed)
	pair, err := identity.OneTimePreKeyFromPrivate(restore)
	if err != nil {
		// The entry is there and does not restore: the stored bytes are
		// not the ones that were staged. That is no absent prekey.
		return nil, 0, fmt.Errorf("prekey example: stored one-time prekey %q does not restore: %v", id, err)
	}
	return pair, i, nil
}

// absentOneTimePreKey stands in for the entry of an id the backend does not
// hold, so that a lookup of such an id reads and copies one entry as a
// lookup of a stored id does. Its record has a signature of the length every
// stored record has.
var absentOneTimePreKey = prekey.PrivateOneTimePreKey{
	Record: ake.OneTimePreKey{Signature: make([]byte, ake.SignatureSize)},
}

// entry finds one stored one-time prekey by the index: one access of the
// epoch's index, one of the served epochs, one read of an entry and two
// accesses of the tombstones, for the id asked for and for the id of the
// entry read, wherever in the epoch the entry is and however many the epoch
// holds. For an id the backend holds no entry for, in an epoch it stores or
// in one it does not, and for one of an epoch it does not serve, it returns
// the placeholder and false, having done the same five steps.
//
// A tombstoned id is absent, also when an entry for it is stored: the
// tombstone decides, and the index does not. A restore that puts back a
// stored epoch as it was before a prekey was consumed, and keeps the
// tombstones recorded since, as a restore has to, brings the entry of that
// prekey back; the tombstone is what refuses it then, in Lookup and in
// TakeAndTombstone alike
// (TestExampleStoreRefusesATombstonedPreKeyThatARestorePutBack).
//
// The entry read is absent too when its own id is tombstoned, whatever id
// was asked for. The two ids differ where the index was not written again
// with the epoch. Consuming a prekey moves the entries after it down one
// place, and an index written after that, over an epoch put back as it was
// before, names for the id of the entry that moved the place where the
// consumed prekey is again. Without the second check Lookup returns the
// consumed prekey's record for that id and TakeAndTombstone its pair. This
// backend writes the index whenever it writes an epoch and never holds the
// two apart; a port that stores them separately can
// (TestExampleStoreRefusesATombstonedEntryThatAStaleIndexNames). The caller
// holds b.mu.
func (b *memoryBackend) entry(epochID ake.SignedPreKeyID, id ake.OneTimePreKeyID) (key *prekey.PrivateOneTimePreKey, place int, stored bool) {
	place, stored = b.index[epochID][id]
	if _, served := b.served[epochID]; !served {
		stored = false
	}
	if _, tombstoned := b.tombstones[id]; tombstoned {
		stored = false
	}
	key = &absentOneTimePreKey
	if stored {
		key = &b.staged[epochID].OneTimePreKeys[place]
	}
	b.reads++
	if _, tombstoned := b.tombstones[key.Record.ID]; tombstoned {
		key, stored = &absentOneTimePreKey, false
	}
	return key, place, stored
}

// errNoOneTimePreKey is the backend's answer for a one-time prekey it holds
// no entry for, holds a tombstone for or does not serve: one that was
// consumed, one whose epoch was retired or discarded, one whose epoch is
// staged and not published, or one that was never staged. It is the one
// answer a OneTimePreKeyStore reports as ake.ErrOneTimePreKeyUnavailable. An
// entry that is there and cannot be used is another error, which the store
// passes on as it is.
var errNoOneTimePreKey = errors.New("prekey example: no such one-time prekey")

// lookupOneTimePreKey returns the public record of one stored one-time
// prekey, as a durable OneTimePreKeyStore does inside Lookup: it finds the
// entry by its id and returns a copy of the record that was staged.
//
// It finds the entry through the index and never by going through the
// entries: a search that stops at the entry it wants takes a time that
// grows with the entry's place, and takes longest for an id that is not
// stored, and the sender of a forged message can measure it. Here a stored
// id, an absent one, a tombstoned one and one of an epoch that is not
// served cost the same steps, one access of the index, one of the served
// epochs, two of the tombstones, one entry read and one record copied,
// which for an id that is absent, tombstoned or not served is the
// placeholder's, with a signature of the same length
// (TestExampleBackendLooksUpAStoredAndAnAbsentPreKeyInTheSameSteps, which
// counts the entries read and the records copied, and exchanges the ids two
// entries hold to see that the index decides which entry is read).
// The error for an absent id is one value, with nothing formatted into it.
//
// It does nothing else, and nothing whose cost depends on what the record
// holds: it verifies no signature, parses no key and touches no private
// key. Lookup serves a sender that nothing has authenticated yet. For
// same-shape inputs, Accept builds the same transcript shape and calls both
// signature-component verifiers whether the named prekey is stored or absent,
// but it does not promise equal work or timing. A lookup that verified the
// stored record would
// spend two signature verifications, under the lock every other operation
// of the backend waits for, on any message that names a stored prekey, and
// the time Accept took would tell whoever sent it which prekeys are stored.
// Accept verifies the record itself once the sender's signature has
// verified; a backend that wants to detect damage to what it stores does
// that with integrity protection of its own at rest, and not per message.
func (b *memoryBackend) lookupOneTimePreKey(epochID ake.SignedPreKeyID, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key, _, stored := b.entry(epochID, id)
	// The copy is made before the answer is chosen, so that an absent id
	// costs it too.
	record := b.copyRecord(key)
	if !stored {
		return ake.OneTimePreKey{}, errNoOneTimePreKey
	}
	return record, nil
}

// copyRecord returns the caller's copy of an entry's record and counts it.
// The copy has a signature of its own: the stored one is cleared when the
// prekey is consumed. The caller holds b.mu.
func (b *memoryBackend) copyRecord(key *prekey.PrivateOneTimePreKey) ake.OneTimePreKey {
	record := key.Record
	record.Signature = append([]byte(nil), key.Record.Signature...)
	b.copies++
	return record
}

// errOneTimePreKeyChanged is the backend's own error for a stored record
// that is not the one the caller authenticated. It wraps no error of ake,
// so Accept reports it as a failure of the store.
var errOneTimePreKeyChanged = errors.New("prekey example: one-time prekey changed before consumption")

// takeOneTimePreKey consumes one one-time prekey, as a durable
// OneTimePreKeyStore does inside TakeAndTombstone: in one step under the
// backend's lock it rebuilds the pair, checks that its record is the one
// the caller authenticated, records the tombstone, and removes the prekey's
// private half from the stored epoch and its record from the published
// list, so the directory stops handing it out. From then on nothing the
// backend keeps holds the prekey's X25519 private key or its ML-KEM seed:
// the stored epoch keeps the signed prekey and the one-time prekeys not
// consumed, the slot the entry left in the epoch's array is zero, and the arrays the epoch
// was stored in before a replenishment were cleared when it moved
// (Replenish). The returned pair holds the private half, and so does
// whatever the staging caller kept of it. That is what a backend in memory
// can state: Go may have copied a value that passed through a variable, and
// memory the process has freed is not cleared.
func (b *memoryBackend) takeOneTimePreKey(identity *ake.Identity, epochID ake.SignedPreKeyID, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	pair, i, err := b.restoreOneTimePreKeyLocked(identity, epochID, id)
	if err != nil {
		return nil, err
	}
	if public := pair.Public(); public.Digest() != expected {
		pair.Zero()
		return nil, errOneTimePreKeyChanged
	}
	if b.tombstones == nil {
		b.tombstones = make(map[ake.OneTimePreKeyID]struct{})
	}
	b.tombstones[id] = struct{}{}
	stored := b.staged[epochID]
	key := &stored.OneTimePreKeys[i]
	clear(key.X25519Private[:])
	clear(key.MLKEMSeed)
	clear(key.Record.Signature)
	// slices.Delete moves the later entries down and zeroes the slot they
	// leave, so no second copy of a private half stays in the backing array.
	// An append of the two parts would leave the last entry there twice, the
	// second time past the slice's length, where consuming it later does not
	// reach.
	stored.OneTimePreKeys = slices.Delete(stored.OneTimePreKeys, i, i+1)
	// The entries after the one removed have moved: the index is written
	// again. This step goes through the epoch's entries, and it runs for a
	// message whose sender Accept has authenticated, never for a lookup.
	b.indexEpoch(epochID)
	if b.published.ID == epochID {
		b.published.OneTimePreKeys = slices.DeleteFunc(b.published.OneTimePreKeys, func(record ake.OneTimePreKey) bool {
			return record.ID == id
		})
	}
	return pair, nil
}

// exampleAttempts is how many times the example's helpers make a call that
// may be made again before they stop and report.
const exampleAttempts = 3

// finishRotation stages and publishes a prepared rotation under the rules
// "After an error" in the package documentation states:
//
//   - a failed Stage permits Stage again or Abort;
//   - a Publish that fails with ErrNotPublished, with no other Publish
//     failure before it, permits Publish again or Abort;
//   - a Publish that called the backend and failed in another way permits
//     only Publish again, and Abort is refused, since the epoch may already
//     be public;
//   - a Publish or an Abort that returned the error of a context already
//     done, without calling the backend, changed nothing: what was
//     permitted before it still is.
//
// The error of a context done before the call and that of a backend that
// reported the context look the same, so the helper takes every failed
// Publish but ErrNotPublished as one that may have made the epoch public,
// and does not try Abort after it.
//
// It makes each call a few times, with the context it was given, so a
// context that has ended fails each Stage and Publish, and the Abort after
// a Stage that reached the backend; an Abort after none did makes no
// backend call and succeeds. Where Stage still fails, or
// every Publish failure was a definite ErrNotPublished, it aborts, and it
// returns the failure with the error of the Abort, if any; an Abort that
// failed in the backend leaves the rotation pending, and only Abort again,
// until it succeeds, may settle it. Where a Publish failed in another way
// it returns that failure with the rotation still pending:
// Manager.PendingRotation returns it, and another Publish of it, as soon as
// the backend can answer, settles it.
func finishRotation(ctx context.Context, rotation *prekey.Rotation) error {
	var err error
	for range exampleAttempts {
		if err = rotation.Stage(ctx); err == nil {
			break
		}
	}
	if err != nil {
		return errors.Join(err, rotation.Abort(ctx))
	}
	ambiguous := false
	for range exampleAttempts {
		err = rotation.Publish(ctx)
		switch {
		case err == nil:
			return nil
		case !ambiguous && errors.Is(err, prekey.ErrNotPublished):
			// Nothing became public: Publish again, or Abort.
		default:
			// The epoch may be public: only Publish again.
			ambiguous = true
		}
	}
	if ambiguous {
		return err
	}
	return errors.Join(err, rotation.Abort(ctx))
}

// finishReplenishment commits a prepared replenishment. A failed Commit
// permits Commit again, which the BatchID makes safe where an earlier one
// committed, or Abort, which is local and allowed after every failed
// Commit: it does not undo a batch that committed, whose records stay
// public.
func finishReplenishment(ctx context.Context, replenishment *prekey.Replenishment) error {
	var err error
	for range exampleAttempts {
		if err = replenishment.Commit(ctx); err == nil {
			return nil
		}
	}
	return errors.Join(err, replenishment.Abort())
}

// closeManager closes m. Where Close is refused with ErrRotationPending,
// for a Rotation that finishRotation returned with still pending, it
// settles that Rotation and closes again: with Publish, which is valid
// after every failed Publish, or, where Publish returns ErrInvalidState,
// as before a Stage has succeeded or once an Abort has called the backend,
// with Abort. It tries a few times, and returns what still fails, joined
// with the errors of the calls that did not settle the Rotation. A nil
// PendingRotation means a PrepareRotation is still running, which this
// example never leaves.
func closeManager(ctx context.Context, m *prekey.Manager) error {
	err := m.Close()
	for attempt := 0; attempt < exampleAttempts && errors.Is(err, prekey.ErrRotationPending); attempt++ {
		rotation := m.PendingRotation()
		if rotation == nil {
			return err
		}
		settle := rotation.Publish(ctx)
		if errors.Is(settle, prekey.ErrInvalidState) {
			settle = rotation.Abort(ctx)
		}
		if settle != nil {
			err = errors.Join(err, settle)
			continue
		}
		err = m.Close()
	}
	return err
}

func ExampleManager() {
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer identity.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		panic(err)
	}
	// The Manager holds its own copies of the signed prekeys until Close.
	// The deferred closeManager reaches the Manager held when it runs, the
	// restored one included, so a path that stops early closes it too, and
	// settles first a rotation that a helper left pending; a Close repeated
	// after one that succeeded returns nil. What it cannot close it prints,
	// which no run of this example does.
	defer func() {
		if err := closeManager(ctx, manager); err != nil {
			fmt.Println("manager not closed:", err)
		}
	}()

	// Each operation goes to its helper, which makes the calls the rules
	// permit after an error and returns an error where they did not settle
	// the operation, as with a rotation that only another Publish may
	// settle. The example stops on an error a helper returns: none occurs
	// here.
	params := ake.SignParams{
		Context: "rotation-example-v1", PartyID: "bob",
		Timestamp: time.Now().UTC().Truncate(time.Second),
	}
	first, err := manager.PrepareRotation(params, 2)
	if err != nil {
		panic(err)
	}
	firstPublic := first.Public()
	if err := finishRotation(ctx, first); err != nil {
		panic(err)
	}
	fmt.Println("first published:", manager.CurrentID() == firstPublic.ID)
	more, err := manager.PrepareReplenishment(2)
	if err != nil {
		panic(err)
	}
	if err := finishReplenishment(ctx, more); err != nil {
		panic(err)
	}
	fmt.Println("inventory replenished:", len(more.Public()) == 2 && more.EpochID() == firstPublic.ID)

	params.Timestamp = params.Timestamp.Add(time.Second)
	second, err := manager.PrepareRotation(params, 2)
	if err != nil {
		panic(err)
	}
	secondPublic := second.Public()
	if err := finishRotation(ctx, second); err != nil {
		panic(err)
	}
	fmt.Println("grace retained:", manager.PreviousID() == firstPublic.ID)
	if err := manager.Close(); err != nil {
		panic(err)
	}

	// A restart. Everything the new Manager starts from is read from the
	// backend, which committed it: the floor, the context and the party,
	// the published epoch and the grace epoch. No variable of the process
	// that published is used for it.
	state, err := backend.restoreState(identity)
	if err != nil {
		panic(err)
	}
	manager, err = prekey.RestoreManager(identity, backend, state)
	if err != nil {
		state.Current.Zero()
		state.Previous.Zero()
		panic(err)
	}
	fmt.Println("restored grace:", manager.CurrentID() == secondPublic.ID && manager.PreviousID() == firstPublic.ID)

	// The store serving Accept restores a private one-time prekey the same
	// way, from the epoch it was staged in, and refuses one whose tombstone
	// it holds, whatever its stored epochs hold (entry). The id is one the
	// directory serves, as an incoming message would name it.
	wantOTK := backend.publishedEpoch().OneTimePreKeys[0].ID
	restoredOTK, err := backend.restoreOneTimePreKey(identity, manager.CurrentID(), wantOTK)
	if err != nil {
		panic(err)
	}
	fmt.Println("one-time prekey restored:", restoredOTK.ID() == wantOTK)
	restoredOTK.Zero()

	// An incoming first message names its signed-prekey epoch. The callback
	// keeps the grace key alive until Accept has returned.
	err = manager.WithSignedPreKey(firstPublic.ID, func(spk *ake.SignedPreKeyPair) error {
		fmt.Println("selected grace:", spk.ID() == firstPublic.ID)
		return nil
	})
	if err != nil {
		panic(err)
	}
	if err := manager.RetirePrevious(ctx); err != nil {
		panic(err)
	}
	fmt.Println("retired grace:", manager.PreviousID() == (ake.SignedPreKeyID{}) && manager.CurrentID() == secondPublic.ID)
	if err := manager.Close(); err != nil {
		panic(err)
	}

	// Output:
	// first published: true
	// inventory replenished: true
	// grace retained: true
	// restored grace: true
	// one-time prekey restored: true
	// selected grace: true
	// retired grace: true
}
