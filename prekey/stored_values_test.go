// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// storageEncoding is one way a Backend stores what the Manager hands it: the
// two general encodings of the standard library.
type storageEncoding struct {
	name   string
	encode func(any) ([]byte, error)
	decode func([]byte, any) error
}

var storageEncodings = []storageEncoding{
	{
		name: "gob",
		encode: func(v any) ([]byte, error) {
			var b bytes.Buffer
			err := gob.NewEncoder(&b).Encode(v)
			return b.Bytes(), err
		},
		decode: func(data []byte, v any) error { return gob.NewDecoder(bytes.NewReader(data)).Decode(v) },
	},
	{name: "json", encode: json.Marshal, decode: json.Unmarshal},
}

// storingBackend keeps nothing but bytes: each value the Manager passes is
// encoded during the call, before the Manager scrubs it, as a durable backend
// would write it.
type storingBackend struct {
	*memoryBackend
	t        *testing.T
	encoding storageEncoding

	epoch         []byte
	firstKey      []byte
	public        []byte
	replenishment []byte
}

func (b *storingBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	var err error
	if b.epoch, err = b.encoding.encode(p); err != nil {
		b.t.Errorf("%s: encoding the PrivateEpoch: %v", b.encoding.name, err)
		return err
	}
	if b.firstKey, err = b.encoding.encode(&p.OneTimePreKeys[0]); err != nil {
		b.t.Errorf("%s: encoding a PrivateOneTimePreKey: %v", b.encoding.name, err)
		return err
	}
	return b.memoryBackend.Stage(ctx, p)
}

func (b *storingBackend) Publish(ctx context.Context, p PublicEpoch) error {
	var err error
	if b.public, err = b.encoding.encode(p); err != nil {
		b.t.Errorf("%s: encoding the PublicEpoch: %v", b.encoding.name, err)
		return err
	}
	return b.memoryBackend.Publish(ctx, p)
}

func (b *storingBackend) Replenish(ctx context.Context, batch *PrivateReplenishment) error {
	var err error
	if b.replenishment, err = b.encoding.encode(batch); err != nil {
		b.t.Errorf("%s: encoding the PrivateReplenishment: %v", b.encoding.name, err)
		return err
	}
	return b.memoryBackend.Replenish(ctx, batch)
}

// storedRestoreState is what a backend keeps to rebuild a RestoreState: the
// values that are not keys, the published id, the floor and the context and
// party kept beside it. The keys come from the stored PrivateEpoch.
type storedRestoreState struct {
	PublishedID    ake.SignedPreKeyID
	TimestampFloor time.Time
	Context        string
	PartyID        string
}

// Everything the Manager tells a Backend to keep survives both encodings:
// after a restart from the stored bytes alone, the signed prekey and every
// one-time prekey restore, the public epoch verifies, the Manager starts
// from the restored state, and a handshake against the restored keys
// completes.
func TestStoredBackendValuesRestoreAfterRestart(t *testing.T) {
	ctx := context.Background()
	for _, e := range storageEncodings {
		t.Run(e.name, func(t *testing.T) {
			identity, memory, m := newTestManager(t)
			backend := &storingBackend{memoryBackend: memory, t: t, encoding: e}
			m.backend = newManagerBackend(backend)
			params := testParams(0)
			_, published := stageAndPublish(t, m, params, 2)
			batch, err := m.PrepareReplenishment(2)
			if err != nil {
				t.Fatal(err)
			}
			if err := batch.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			state, err := e.encode(storedRestoreState{
				PublishedID: published.ID, TimestampFloor: published.Bundle.Timestamp, Context: params.Context, PartyID: params.PartyID,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}

			// From here on only the stored bytes are read.
			var epoch PrivateEpoch
			if err := e.decode(backend.epoch, &epoch); err != nil {
				t.Fatalf("reading back the PrivateEpoch: %v", err)
			}
			if epoch.ID != published.ID || !epoch.SignParams.Timestamp.Equal(published.Bundle.Timestamp) ||
				epoch.SignParams.Context != params.Context || epoch.SignParams.PartyID != params.PartyID {
				t.Fatalf("the PrivateEpoch read back names epoch %q with params %+v", epoch.ID, epoch.SignParams)
			}
			spk, err := identity.SignedPreKeyFromPrivate(epoch.RestoreParams())
			if err != nil {
				t.Fatalf("the signed prekey read back does not restore: %v", err)
			}
			if len(epoch.OneTimePreKeys) != 2 {
				t.Fatalf("the PrivateEpoch read back holds %d one-time prekeys, want 2", len(epoch.OneTimePreKeys))
			}
			pairs := make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair)
			restore := func(what string, key *PrivateOneTimePreKey) {
				t.Helper()
				pair, err := identity.OneTimePreKeyFromPrivate(key.RestoreParams(epoch.SignParams, epoch.SignedPreKeyPublic))
				if err != nil {
					t.Fatalf("%s read back does not restore: %v", what, err)
				}
				if pair.ID() != key.Record.ID {
					t.Fatalf("%s read back restores under another id", what)
				}
				if previous := pairs[pair.ID()]; previous != nil {
					previous.Zero()
				}
				pairs[pair.ID()] = pair
			}
			for i := range epoch.OneTimePreKeys {
				restore("a one-time prekey of the PrivateEpoch", &epoch.OneTimePreKeys[i])
			}
			var firstKey PrivateOneTimePreKey
			if err := e.decode(backend.firstKey, &firstKey); err != nil {
				t.Fatalf("reading back a PrivateOneTimePreKey: %v", err)
			}
			restore("a PrivateOneTimePreKey stored alone", &firstKey)
			var replenishment PrivateReplenishment
			if err := e.decode(backend.replenishment, &replenishment); err != nil {
				t.Fatalf("reading back the PrivateReplenishment: %v", err)
			}
			if replenishment.EpochID != published.ID || len(replenishment.OneTimePreKeys) != 2 {
				t.Fatalf("the PrivateReplenishment read back names epoch %q with %d keys", replenishment.EpochID, len(replenishment.OneTimePreKeys))
			}
			records := make([]ake.OneTimePreKey, len(replenishment.OneTimePreKeys))
			for i := range replenishment.OneTimePreKeys {
				restore("a one-time prekey of the PrivateReplenishment", &replenishment.OneTimePreKeys[i])
				records[i] = replenishment.OneTimePreKeys[i].Record
			}
			if replenishment.BatchID != replenishmentBatchID(replenishment.EpochID, records) {
				t.Fatal("the PrivateReplenishment read back has a batch id that is not its content's")
			}
			defer func() {
				for _, pair := range pairs {
					pair.Zero()
				}
			}()

			var public PublicEpoch
			if err := e.decode(backend.public, &public); err != nil {
				t.Fatalf("reading back the PublicEpoch: %v", err)
			}
			if public.ID != published.ID || len(public.OneTimePreKeys) != 2 {
				t.Fatalf("the PublicEpoch read back names epoch %q with %d keys", public.ID, len(public.OneTimePreKeys))
			}
			peer, err := public.Bundle.Verify(ake.VerifyOptions{
				Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: identity.Public(),
				Now: public.Bundle.Timestamp.Add(time.Second), MaxAge: time.Hour,
			})
			if err != nil {
				t.Fatalf("the bundle of the PublicEpoch read back does not verify: %v", err)
			}
			if peer.SignedPreKeyID() != public.ID {
				t.Fatal("the bundle of the PublicEpoch read back is another epoch's")
			}
			verified := make([]*ake.VerifiedOneTimePreKey, len(public.OneTimePreKeys))
			for i := range public.OneTimePreKeys {
				if verified[i], err = public.OneTimePreKeys[i].Verify(peer); err != nil {
					t.Fatalf("one-time prekey %d of the PublicEpoch read back does not verify: %v", i, err)
				}
				if pairs[public.OneTimePreKeys[i].ID] == nil {
					t.Fatalf("one-time prekey %d of the PublicEpoch read back has no private half", i)
				}
			}

			var restoreState storedRestoreState
			if err := e.decode(state, &restoreState); err != nil {
				t.Fatalf("reading back the published id, the timestamp floor, the context and the party: %v", err)
			}
			if restoreState.Context != params.Context || restoreState.PartyID != params.PartyID {
				t.Fatalf("the context and party read back are %q and %q, want %q and %q", restoreState.Context, restoreState.PartyID, params.Context, params.PartyID)
			}
			// The floor with the context and party read back, as the
			// recovery from a backup older than the floor restores it,
			// refuses an epoch for another party.
			floorOnly, err := RestoreManager(identity, new(memoryBackend), RestoreState{
				TimestampFloor: restoreState.TimestampFloor, Context: restoreState.Context, PartyID: restoreState.PartyID,
			})
			if err != nil {
				t.Fatalf("RestoreManager from the floor, the context and the party read back: %v", err)
			}
			other := testParams(1)
			other.PartyID = "carol"
			if _, err := floorOnly.PrepareRotation(other, 1); !errors.Is(err, ErrEpochRollback) {
				t.Fatalf("PrepareRotation for another party after a restore from the values read back = %v, want ErrEpochRollback", err)
			}
			if err := floorOnly.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, err := RestoreManager(identity, new(memoryBackend), RestoreState{
				Current:        spk,
				PublishedID:    restoreState.PublishedID,
				TimestampFloor: restoreState.TimestampFloor,
				Context:        restoreState.Context,
				PartyID:        restoreState.PartyID,
			})
			if err != nil {
				t.Fatalf("RestoreManager from the values read back: %v", err)
			}
			defer restarted.Close()
			if restarted.CurrentID() != published.ID {
				t.Fatal("the restored Manager serves another epoch")
			}
			if _, err := restarted.PrepareRotation(params, 1); !errors.Is(err, ErrEpochRollback) {
				t.Fatalf("PrepareRotation at the stored epoch's own timestamp = %v, want ErrEpochRollback", err)
			}

			// A handshake against the restored keys.
			initiator, err := ake.NewIdentity()
			if err != nil {
				t.Fatal(err)
			}
			defer initiator.Zero()
			session, message, err := ake.Initiate(initiator, peer, verified[0], ake.InitiateOptions{InitiatorID: "alice", AppInfo: "stored-values-v1"})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Zero()
			store := &backendStore{pairs: pairs}
			err = restarted.WithSignedPreKey(message.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
				pending, err := ake.Accept(ctx, identity, spk, store, message, ake.AcceptOptions{
					ExpectedInitiatorID: "alice", ExpectedIdentity: initiator.Public(), ExpectedAppInfo: "stored-values-v1",
				})
				if err != nil {
					return err
				}
				pending.Zero()
				return nil
			})
			if err != nil {
				t.Fatalf("a handshake against the restored keys: %v", err)
			}
		})
	}
}

// backendStore serves Accept from restored one-time prekey pairs.
type backendStore struct {
	pairs map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
}

func (s *backendStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	pair := s.pairs[id]
	if pair == nil {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return pair.Public(), nil
}

func (s *backendStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	pair := s.pairs[id]
	if pair == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	if public := pair.Public(); public.Digest() != expected {
		return nil, errors.New("one-time prekey changed before consumption")
	}
	delete(s.pairs, id)
	return pair, nil
}

// A RestoreState holds live key pairs, which no encoding stores: gob refuses
// the value, and what JSON makes of it is refused by RestoreManager. A
// backend stores the parts, as the test above does.
func TestRestoreStateItselfIsNotAStoredValue(t *testing.T) {
	identity, memory, m := newTestManager(t)
	_, published := stageAndPublish(t, m, testParams(0), 1)
	state := RestoreState{
		Current:        restoreSignedPreKey(t, identity, memory, published.ID),
		PublishedID:    published.ID,
		TimestampFloor: published.Bundle.Timestamp,
	}
	defer state.Current.Zero()
	if _, err := RestoreManager(identity, new(memoryBackend), state); err != nil {
		t.Fatalf("the state before it is encoded: %v", err)
	}

	if err := gob.NewEncoder(new(bytes.Buffer)).Encode(state); err == nil {
		t.Fatal("gob encoded a RestoreState, whose key pairs it cannot carry")
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var readBack RestoreState
	if err := json.Unmarshal(data, &readBack); err != nil {
		t.Fatal(err)
	}
	if readBack.PublishedID != published.ID || !readBack.TimestampFloor.Equal(published.Bundle.Timestamp) {
		t.Fatal("the published id and the timestamp floor were not read back")
	}
	// JSON reads a key pair back as one that no constructor returned, which
	// is the caller's mistake to RestoreManager.
	if _, err := RestoreManager(identity, new(memoryBackend), readBack); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) {
		t.Fatalf("RestoreManager from a RestoreState read back from JSON = %v, want ake.ErrUsage", err)
	}
}

// The package documentation and that of RestoreState say which RestoreState
// read back from JSON RestoreManager refuses: one that holds a key pair, as
// the test above shows. One that holds the floor alone, the state the
// recovery from a backup older than the floor restores with the context and
// party kept beside it, has no key pair to lose: gob still refuses it, and
// what JSON reads back from it restores a Manager that keeps the floor, the
// context and the party.
func TestRestoreStateHoldingOnlyTheFloorIsAcceptedReadBackFromJSON(t *testing.T) {
	const sentence = "encoding/gob refuses it, and RestoreManager refuses what encoding/json reads back from one that holds a key pair."
	for _, path := range []string{"doc.go", "manager.go"} {
		if !strings.Contains(foldedComments(t, path), sentence) {
			t.Errorf("%s does not say which RestoreState read back from JSON RestoreManager refuses in the form this test reads", path)
		}
	}

	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	state := RestoreState{TimestampFloor: testParams(5).Timestamp, Context: testParams(5).Context, PartyID: testParams(5).PartyID}
	if err := gob.NewEncoder(new(bytes.Buffer)).Encode(state); err == nil {
		t.Error("gob encoded a RestoreState that holds the floor alone")
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var readBack RestoreState
	if err := json.Unmarshal(data, &readBack); err != nil {
		t.Fatal(err)
	}
	if readBack.Context != state.Context || readBack.PartyID != state.PartyID {
		t.Fatalf("the context and party read back from JSON are %q and %q, want %q and %q", readBack.Context, readBack.PartyID, state.Context, state.PartyID)
	}
	m, err := RestoreManager(identity, new(memoryBackend), readBack)
	if err != nil {
		t.Fatalf("RestoreManager from a RestoreState that holds the floor alone, read back from JSON = %v, want it accepted", err)
	}
	defer m.Close()
	if _, err := m.PrepareRotation(testParams(5), 1); !errors.Is(err, ErrEpochRollback) {
		t.Errorf("PrepareRotation at the floor read back from JSON = %v, want ErrEpochRollback", err)
	}
	other := testParams(6)
	other.Context = "prekey-manager-other"
	if _, err := m.PrepareRotation(other, 1); !errors.Is(err, ErrEpochRollback) {
		t.Errorf("PrepareRotation for another context after the floor read back from JSON = %v, want ErrEpochRollback", err)
	}
	r, err := m.PrepareRotation(testParams(6), 1)
	if err != nil {
		t.Fatalf("PrepareRotation after the floor read back from JSON = %v, want it prepared", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}
