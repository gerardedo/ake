// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"container/list"
	"errors"
	"fmt"
	"maps"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// PartyState is a copy of what a Party keeps durable, as values that hold
// no key object of the Party: the stored form of its identity, the pins
// Trust configured, the floors of the peers' bundles it verified, its
// one-time prekey tombstones and its prekey store. A deployment keeps the
// equivalent of each in durable storage apart from its process, and a
// process that restarts builds itself from them; here Party.Export makes one
// in the process and RestoreParty builds a new Party from it. The handshakes
// a Party has seen and those it
// retains are not in it, and neither are the group keys of a Cluster
// member. It holds private keys, which Zero clears, and it is not for a log.
//
// It is a value of the process, which no encoder round trips: the stored
// form of the identity and the prekey records are held in fields that are
// not exported. encoding/json writes neither, and RestoreParty refuses the
// state it reads back, which holds no identity; encoding/gob refuses to
// encode a PartyState. A copy of a PartyState shares its private keys with
// the original, and Zero of either clears them for both, so two copies are
// not used concurrently.
type PartyState struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// ID is the party's name.
	ID string
	// PublicIdentity is the identity's public key, which
	// ake.IdentityFromPrivate checks the stored form of the identity
	// against.
	PublicIdentity ake.PublicIdentity
	// Peers are the identities Trust configured, by peer name.
	Peers map[string]ake.PublicIdentity
	// PeerFloors are the floors of the bundles the party verified, one for
	// each peer name, the identity pinned for it and the signing context.
	PeerFloors []PeerFloor
	// Tombstones are the ids of the one-time prekeys the party consumed or
	// retired. RestoreParty restores no private one-time prekey whose id is
	// among them, wherever its record comes from.
	Tombstones []ake.OneTimePreKeyID
	// Prekeys is the party's prekey store.
	Prekeys PrekeyRecords

	// identity is the identity's private key as ake.Identity.Private
	// returns it, two pointers away from these fields (identityHolder).
	identity *identityHolder
}

// identityHolder puts the stored form of a PartyState's identity two
// pointers away from the PartyState, as partyKeyHolder does a Party's group
// keys: fmt prints an address in place of it wherever it prints the fields
// of a PartyState itself. Zero clears it through these pointers, which
// stay, so a copy of the PartyState finds it cleared too.
type identityHolder struct{ *identityRecord }

type identityRecord struct{ private ake.IdentityPrivateKey }

// Format writes "identityRecord(…)" for every verb that fmt passes to it,
// and nothing of the key, so that a print of the record in this package
// shows no private key. identityRecord, prekeyRecords and epochRecord each
// have it, on the value receiver, so that a record held by value prints its
// name too, and the holders print it through the pointer they embed. fmt
// passes it every verb but %p, %w and %T, and calls it for no record in a
// field that is not exported, nor anywhere in the operand of %w or of %p
// of a struct: there fmt prints the fields itself, and can print a
// record's private keys.
func (r identityRecord) Format(f fmt.State, _ rune) { writeName(f, "identityRecord(…)", false) }

// PeerFloor is the newest bundle timestamp a party verified for one peer
// name, the identity pinned for that peer and the signing context.
type PeerFloor struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	Peer      string
	Identity  ake.PublicIdentity
	Context   string
	Timestamp time.Time
}

// PrekeyRecords is a party's prekey store as a deployment persists it:
// each signed-prekey epoch the party holds, with the private key of its
// signed prekey and those of its unused one-time prekeys, which epoch is
// published and which is the grace epoch, the timestamp floor with the
// context and party of the epochs it published, and the replenishments
// that completed. Its fields are this package's own, two pointers away from
// the PrekeyRecords (prekeyRecordHolder). A copy shares them with the
// original.
type PrekeyRecords struct {
	records *prekeyRecordHolder
}

// prekeyRecordHolder puts the records of a PrekeyRecords two pointers away
// from it, as identityHolder does the identity of a PartyState.
type prekeyRecordHolder struct{ *prekeyRecords }

type prekeyRecords struct {
	epochs         []epochRecord
	currentID      ake.SignedPreKeyID
	previousID     ake.SignedPreKeyID
	timestampFloor time.Time
	floorContext   string
	floorPartyID   string
	completed      map[prekey.BatchID]ake.SignedPreKeyID
}

// get returns the records r holds, or nil for a PrekeyRecords that holds
// none, such as the zero value or one an encoder read back.
func (r PrekeyRecords) get() *prekeyRecords {
	if r.records == nil {
		return nil
	}
	return r.records.prekeyRecords
}

// Format writes "PrekeyRecords(…)" for every verb that fmt passes to it,
// and nothing of the records, as PartyState.Format writes its name. %p of a
// *PrekeyRecords prints the pointer's address. With %w, with %p of a
// PrekeyRecords held by value, and in a field that is not exported, fmt
// prints its field itself, and an address in place of the records.
func (r PrekeyRecords) Format(f fmt.State, _ rune) { writeName(f, "PrekeyRecords(…)", false) }

// Format writes "prekeyRecords(…)", as identityRecord.Format writes its
// name.
func (r prekeyRecords) Format(f fmt.State, _ rune) { writeName(f, "prekeyRecords(…)", false) }

// privateIdentity returns the stored form of the identity s holds, or nil
// where it holds none.
func (s *PartyState) privateIdentity() ake.IdentityPrivateKey {
	if s.identity == nil || s.identity.identityRecord == nil {
		return nil
	}
	return s.identity.private
}

// epochRecord is one signed-prekey epoch as it is stored: the restore
// parameters of its signed prekey and of each of its unused one-time
// prekeys.
type epochRecord struct {
	signedPreKey   ake.SignedPreKeyRestoreParams
	oneTimePreKeys []ake.OneTimePreKeyRestoreParams
}

// Format writes "epochRecord(…)", as identityRecord.Format writes its name.
func (r epochRecord) Format(f fmt.State, _ rune) { writeName(f, "epochRecord(…)", false) }

// Export returns a copy of what the party keeps durable (PartyState). It
// first settles a held replenishment or rotation, as Restart does, and
// refuses while either remains unsettled: a restart loses the Rotation, so
// a copy to restart from is taken with none held. The copy owns independent
// private key buffers. The caller owns it and clears it with PartyState.Zero.
// The state of a Party that has not published is one RestoreParty refuses.
func (p *Party) Export() (*PartyState, error) {
	if err := p.checkOpen(); err != nil {
		return nil, err
	}
	if err := p.settleReplenishment(); err != nil {
		return nil, err
	}
	if _, err := p.settleRotation(); err != nil {
		return nil, err
	}
	private, err := p.identity.Private()
	if err != nil {
		return nil, err
	}
	state := &PartyState{
		ID:             p.ID,
		PublicIdentity: p.identity.Public(),
		Peers:          maps.Clone(p.peers),
		identity:       &identityHolder{&identityRecord{private: private}},
	}
	if err := p.backend.export(state); err != nil {
		state.Zero()
		return nil, err
	}
	return state, nil
}

// RestoreParty builds a new Party from state, as a process that restarts
// builds itself from what it stored. It makes a new identity from the
// stored form, which must give PublicIdentity, and a new backend that holds
// the epochs, the unused one-time prekeys no tombstone names, the
// tombstones and the floors, and prekey.RestoreManager rebuilds the
// prekey.Manager from that backend. The pins in state are the new Party's
// trusted peers. The Party shares nothing with state, which stays the
// caller's to clear, or with the Party that state was exported from. The
// handshakes that Party had seen and retained are lost, as a process loses
// its memory. dir is the untrusted public directory, as for NewParty, and
// RestoreParty reads nothing from it.
//
// It refuses state that holds no identity, as a state that Zero cleared or
// that an encoder read back does; that holds no prekey records, or no
// published epoch, as the state of a Party that had not published does;
// whose identity does not match its public key; whose records do not
// restore under that identity; that holds an epoch signed for a party
// other than state.ID; that names a published or grace epoch it does not
// hold; or that prekey.RestoreManager rejects. It cannot tell that the
// record of an unused one-time prekey is missing, for the state lists no
// one-time prekey of an epoch but the records it holds: the epoch restores
// without that key, and a first message that names it is refused as one
// that names a consumed key is.
func RestoreParty(dir *Directory, state *PartyState) (*Party, error) {
	if state == nil {
		return nil, errors.New("reference: party state is required")
	}
	if state.ID == "" {
		return nil, errors.New("reference: party id must not be empty")
	}
	if dir == nil {
		return nil, errors.New("reference: directory is required")
	}
	private := state.privateIdentity()
	if private == nil {
		return nil, errors.New("reference: party state holds no identity")
	}
	records := state.Prekeys.get()
	if records == nil {
		return nil, errors.New("reference: party state holds no prekey records")
	}
	if records.currentID == (ake.SignedPreKeyID{}) {
		return nil, errors.New("reference: party state holds no published epoch")
	}
	// The name is checked before anything is derived from the private keys.
	// Each epoch's signature, which the restore verifies, covers the name.
	for i := range records.epochs {
		spk := &records.epochs[i].signedPreKey
		if party := spk.SignParams.PartyID; party != state.ID {
			return nil, fmt.Errorf("reference: restored state of party %q holds epoch %q, whose record names party %q", state.ID, spk.ExpectedID, party)
		}
	}
	identity, err := ake.IdentityFromPrivate(private, state.PublicIdentity)
	if err != nil {
		return nil, err
	}
	backend := newPartyBackend(state.ID, dir, identity)
	fail := func(err error) (*Party, error) {
		backend.destroy()
		identity.Zero()
		return nil, err
	}
	if err := backend.restore(identity, state, records); err != nil {
		return fail(err)
	}
	restore, err := backend.restoreState(identity)
	if err != nil {
		return fail(err)
	}
	manager, err := prekey.RestoreManager(identity, backend, restore)
	if err != nil {
		zeroRestoreState(restore)
		return fail(err)
	}
	peers := maps.Clone(state.Peers)
	if peers == nil {
		peers = make(map[string]ake.PublicIdentity)
	}
	return &Party{
		ID:             state.ID,
		dir:            dir,
		identity:       identity,
		prekeys:        manager,
		backend:        backend,
		otks:           backend.otks,
		peers:          peers,
		seen:           make(map[string]*list.Element),
		pending:        make(map[string]*pendingHandshake),
		consumed:       backend.tombstones,
		groupSeen:      make(map[string]struct{}),
		partyKeyHolder: &partyKeyHolder{new(partyKeys)},
	}, nil
}

// Format writes "PartyState(…)" for every verb that fmt passes to it, and
// nothing of the state, as Party.Format writes its name. fmt passes it every
// verb but three: %p prints the address of a *PartyState, %T the type, and
// with %w, and with %p of a PartyState held by value, fmt prints the fields
// itself. It may do that too where it meets a PartyState in a field that is
// not exported, where it calls no Format. Wherever it prints the fields, it
// prints an address in place of the stored form of the identity and of the
// prekey records, which are two pointers away from them (identityHolder,
// PrekeyRecords), and the pins, the floors and the tombstones as they are.
func (s PartyState) Format(f fmt.State, _ rune) { writeName(f, "PartyState(…)", false) }

// Zero clears the private keys state holds and drops them, through the
// pointers that hold them, so a copy of state holds none either. It is
// safe on a nil state and more than once.
func (s *PartyState) Zero() {
	if s == nil {
		return
	}
	if s.identity != nil && s.identity.identityRecord != nil {
		clear(s.identity.private)
		s.identity.private = nil
	}
	if records := s.Prekeys.get(); records != nil {
		for i := range records.epochs {
			records.epochs[i].zero()
		}
		records.epochs = nil
	}
}

func (r *epochRecord) zero() {
	clear(r.signedPreKey.X25519Private[:])
	for i := range r.oneTimePreKeys {
		clear(r.oneTimePreKeys[i].X25519Private[:])
		clear(r.oneTimePreKeys[i].MLKEMSeed)
	}
	r.oneTimePreKeys = nil
}

// export copies the backend's durable state into state. Each slice of
// private records is made at its final length and filled in place, so no
// append moves one and leaves its private keys in an array that Zero
// cannot reach. On an error the caller zeroes state, which clears what
// export put in it.
func (b *partyBackend) export(state *PartyState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	state.PeerFloors = make([]PeerFloor, 0, len(b.peerFloors))
	for key, timestamp := range b.peerFloors {
		state.PeerFloors = append(state.PeerFloors, PeerFloor{
			Peer: key.party, Identity: key.identity, Context: key.context, Timestamp: timestamp,
		})
	}
	state.Tombstones = make([]ake.OneTimePreKeyID, 0, len(b.tombstones))
	for id := range b.tombstones {
		state.Tombstones = append(state.Tombstones, id)
	}
	records := &prekeyRecords{
		epochs:         make([]epochRecord, len(b.epochs)),
		currentID:      b.currentID,
		previousID:     b.previousID,
		timestampFloor: b.timestampFloor,
		floorContext:   b.floorContext,
		floorPartyID:   b.floorPartyID,
		completed:      maps.Clone(b.completed),
	}
	state.Prekeys = PrekeyRecords{records: &prekeyRecordHolder{records}}
	i := 0
	for _, epoch := range b.epochs {
		if err := exportEpoch(epoch, &records.epochs[i]); err != nil {
			return err
		}
		i++
	}
	return nil
}

// exportEpoch writes into record the restore parameters of an epoch's
// signed prekey and of each of its unused one-time prekeys. On an error
// what it wrote stays in record, for the caller to clear.
func exportEpoch(epoch *storedEpoch, record *epochRecord) error {
	private, err := epoch.spk.Private()
	if err != nil {
		return err
	}
	public, signature := epoch.spk.Public()
	params := epoch.spk.Params()
	record.signedPreKey = ake.SignedPreKeyRestoreParams{
		SignParams:           params,
		ExpectedX25519Public: public,
		X25519Private:        private,
		Signature:            signature,
		ExpectedID:           epoch.spk.ID(),
	}
	clear(private[:])
	record.oneTimePreKeys = make([]ake.OneTimePreKeyRestoreParams, len(epoch.otks))
	i := 0
	for _, key := range epoch.otks {
		x25519, seed, err := key.Private()
		if err != nil {
			return err
		}
		otk := key.Public()
		record.oneTimePreKeys[i] = ake.OneTimePreKeyRestoreParams{
			SignParams:           params,
			SignedPreKeyPublic:   epoch.bundle.SignedPreKey,
			ID:                   otk.ID,
			ExpectedX25519Public: otk.X25519,
			ExpectedMLKEMPublic:  otk.MLKEM,
			X25519Private:        x25519,
			MLKEMSeed:            seed,
			Signature:            otk.Signature,
		}
		clear(x25519[:])
		i++
	}
	return nil
}

// restore fills a new backend from state and its records. The tombstones
// go in first, so that no private one-time prekey they name is restored.
// On an error the caller destroys the backend, which clears what restore
// put in it.
func (b *partyBackend) restore(identity *ake.Identity, state *PartyState, records *prekeyRecords) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, id := range state.Tombstones {
		b.tombstones[id] = struct{}{}
	}
	for _, floor := range state.PeerFloors {
		key := peerFloorKey{party: floor.Peer, identity: floor.Identity, context: floor.Context}
		if current, ok := b.peerFloors[key]; !ok || timestampBefore(current, floor.Timestamp) {
			b.peerFloors[key] = floor.Timestamp
		}
	}
	for i := range records.epochs {
		epoch, err := restoreEpochRecord(identity, &records.epochs[i], b.tombstones)
		if err != nil {
			return err
		}
		id := epoch.spk.ID()
		if _, ok := b.epochs[id]; ok {
			epoch.clear()
			return fmt.Errorf("reference: restored state holds epoch %q twice", id)
		}
		for keyID := range epoch.otks {
			if _, ok := b.otks[keyID]; ok {
				epoch.clear()
				return fmt.Errorf("reference: restored state holds one-time prekey %q twice", keyID)
			}
		}
		b.epochs[id] = epoch
		for keyID, key := range epoch.otks {
			b.otks[keyID] = key
		}
	}
	for _, id := range []ake.SignedPreKeyID{records.currentID, records.previousID} {
		if id != (ake.SignedPreKeyID{}) && b.epochs[id] == nil {
			return fmt.Errorf("reference: restored state names epoch %q, which it does not hold", id)
		}
	}
	b.currentID, b.previousID = records.currentID, records.previousID
	b.timestampFloor = records.timestampFloor
	b.floorContext, b.floorPartyID = records.floorContext, records.floorPartyID
	maps.Copy(b.completed, records.completed)
	return nil
}

// restoreEpochRecord restores one stored epoch under identity, leaving out
// every one-time prekey that tombstones names: the tombstone wins over a
// private record, as it must where the record comes from a backup older
// than the tombstone.
func restoreEpochRecord(identity *ake.Identity, record *epochRecord, tombstones map[ake.OneTimePreKeyID]struct{}) (*storedEpoch, error) {
	spk, err := identity.SignedPreKeyFromPrivate(record.signedPreKey)
	if err != nil {
		return nil, err
	}
	bundle, err := ake.NewBundle(identity, spk)
	if err != nil {
		spk.Zero()
		return nil, err
	}
	epoch := &storedEpoch{spk: spk, bundle: *bundle, otks: make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair, len(record.oneTimePreKeys))}
	for i := range record.oneTimePreKeys {
		if _, dead := tombstones[record.oneTimePreKeys[i].ID]; dead {
			continue
		}
		key, err := identity.OneTimePreKeyFromPrivate(record.oneTimePreKeys[i])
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
