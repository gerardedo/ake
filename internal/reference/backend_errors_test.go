// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// exportedPackageErrors is every exported error value of package prekey and
// of package ake, by its qualified name. A caller of a prekey.Manager
// matches what it receives against these, so they are the errors a method of
// the reference backend must not return unless its contract assigns one to
// that method. TestPartyBackendErrorListIsComplete compares the names with
// the source of the two packages.
var exportedPackageErrors = map[string]error{
	"ake.ErrAuthentication":           ake.ErrAuthentication,
	"ake.ErrInvalidKey":               ake.ErrInvalidKey,
	"ake.ErrInvalidMessage":           ake.ErrInvalidMessage,
	"ake.ErrInvalidSignature":         ake.ErrInvalidSignature,
	"ake.ErrKeyMismatch":              ake.ErrKeyMismatch,
	"ake.ErrOneTimePreKeySpent":       ake.ErrOneTimePreKeySpent,
	"ake.ErrOneTimePreKeyUnavailable": ake.ErrOneTimePreKeyUnavailable,
	"ake.ErrSessionClosed":            ake.ErrSessionClosed,
	"ake.ErrSessionExhausted":         ake.ErrSessionExhausted,
	"ake.ErrSmallOrderKey":            ake.ErrSmallOrderKey,
	"ake.ErrStaleBundle":              ake.ErrStaleBundle,
	"ake.ErrStatementBusy":            ake.ErrStatementBusy,
	"ake.ErrStatementClosed":          ake.ErrStatementClosed,
	"ake.ErrStatementConflict":        ake.ErrStatementConflict,
	"ake.ErrStatementExhausted":       ake.ErrStatementExhausted,
	"ake.ErrStatementState":           ake.ErrStatementState,
	"ake.ErrStatementUnavailable":     ake.ErrStatementUnavailable,
	"ake.ErrStore":                    ake.ErrStore,
	"ake.ErrUsage":                    ake.ErrUsage,
	"ake.ErrWire":                     ake.ErrWire,
	"ake.ErrZeroed":                   ake.ErrZeroed,

	"prekey.ErrBusy":                 prekey.ErrBusy,
	"prekey.ErrClosed":               prekey.ErrClosed,
	"prekey.ErrEpochFuture":          prekey.ErrEpochFuture,
	"prekey.ErrEpochInUse":           prekey.ErrEpochInUse,
	"prekey.ErrEpochRollback":        prekey.ErrEpochRollback,
	"prekey.ErrEpochUnavailable":     prekey.ErrEpochUnavailable,
	"prekey.ErrGraceActive":          prekey.ErrGraceActive,
	"prekey.ErrInvalidState":         prekey.ErrInvalidState,
	"prekey.ErrNotPublished":         prekey.ErrNotPublished,
	"prekey.ErrNotReplenished":       prekey.ErrNotReplenished,
	"prekey.ErrReplenishmentPending": prekey.ErrReplenishmentPending,
	"prekey.ErrRestoreState":         prekey.ErrRestoreState,
	"prekey.ErrRotationPending":      prekey.ErrRotationPending,
}

// partyBackendAssignedErrors names, for each exported method of
// partyBackend, the exported errors its contract lets it return. The first
// five are the methods of prekey.Backend, whose documentation assigns
// ErrNotPublished to Publish, ErrNotReplenished to Replenish and nothing to
// the others. The last two are the methods of ake.OneTimePreKeyStore, which
// wrap ErrOneTimePreKeyUnavailable for a prekey that is not there to take.
var partyBackendAssignedErrors = map[string][]string{
	"Stage":            nil,
	"Publish":          {"prekey.ErrNotPublished"},
	"Discard":          nil,
	"Retire":           nil,
	"Replenish":        {"prekey.ErrNotReplenished"},
	"Lookup":           {"ake.ErrOneTimePreKeyUnavailable"},
	"TakeAndTombstone": {"ake.ErrOneTimePreKeyUnavailable"},
}

// partyBackendErrorOutsideContract returns the qualified names of the
// exported errors of prekey and ake that err matches and that the contract
// does not assign to the named method of partyBackend.
func partyBackendErrorOutsideContract(method string, err error) []string {
	assigned, known := partyBackendAssignedErrors[method]
	if !known {
		panic("reference: partyBackend has no method named " + method)
	}
	var matched []string
	for _, name := range slices.Sorted(maps.Keys(exportedPackageErrors)) {
		if errors.Is(err, exportedPackageErrors[name]) && !slices.Contains(assigned, name) {
			matched = append(matched, name)
		}
	}
	return matched
}

// The list of exported errors that the reference backend is examined
// against is exactly what the two packages declare: every exported
// package-level variable whose name begins with Err, in the source of
// package prekey and of package ake. An error added to either package
// without being added to the list fails here. The methods that are assigned
// errors are exactly the exported methods of partyBackend.
func TestPartyBackendErrorListIsComplete(t *testing.T) {
	var declared []string
	for qualifier, dir := range map[string]string{"prekey": filepath.Join("..", "..", "prekey"), "ake": filepath.Join("..", "..")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if file.Name.Name != qualifier {
				t.Fatalf("%s declares package %s, want %s", filepath.Join(dir, name), file.Name.Name, qualifier)
			}
			for _, decl := range file.Decls {
				general, isGeneral := decl.(*ast.GenDecl)
				if !isGeneral || general.Tok != token.VAR {
					continue
				}
				for _, spec := range general.Specs {
					for _, ident := range spec.(*ast.ValueSpec).Names {
						if ident.IsExported() && strings.HasPrefix(ident.Name, "Err") {
							declared = append(declared, qualifier+"."+ident.Name)
						}
					}
				}
			}
		}
	}
	slices.Sort(declared)
	listed := slices.Sorted(maps.Keys(exportedPackageErrors))
	if !slices.Equal(declared, listed) {
		t.Errorf("the packages declare the exported errors\n%v\nand the list examined for the reference backend holds\n%v", declared, listed)
	}
	for name, err := range exportedPackageErrors {
		if err == nil {
			t.Errorf("%s is nil in the list", name)
		}
	}
	for method, names := range partyBackendAssignedErrors {
		for _, name := range names {
			if exportedPackageErrors[name] == nil {
				t.Errorf("%s is assigned %s, which the list does not hold", method, name)
			}
		}
	}
	var methods []string
	backend := reflect.TypeFor[*partyBackend]()
	for i := range backend.NumMethod() {
		methods = append(methods, backend.Method(i).Name)
	}
	slices.Sort(methods)
	if assigned := slices.Sorted(maps.Keys(partyBackendAssignedErrors)); !slices.Equal(methods, assigned) {
		t.Errorf("partyBackend has the exported methods %v, and errors are assigned for %v", methods, assigned)
	}
}

// partyBackendFixture is a party that has published one epoch with two
// one-time prekeys, and a second epoch of the same identity that is staged
// in its backend and not published.
type partyBackendFixture struct {
	party  *Party
	b      *partyBackend
	dir    *Directory
	staged prekey.PrivateEpoch
}

func newPartyBackendFixture(t *testing.T) *partyBackendFixture {
	t.Helper()
	dir := NewDirectory()
	party := newTestParty(t, "receiver", dir)
	if err := party.Publish(2); err != nil {
		t.Fatal(err)
	}
	f := &partyBackendFixture{party: party, b: party.backend, dir: dir, staged: makePrivateEpoch(t, party.identity, "receiver")}
	t.Cleanup(func() { clearTestPrivateEpoch(&f.staged) })
	staged := f.epoch(t)
	if err := f.b.Stage(context.Background(), &staged); err != nil {
		t.Fatal(err)
	}
	return f
}

// epoch returns a copy of the staged epoch that shares no memory with it.
func (f *partyBackendFixture) epoch(t *testing.T) prekey.PrivateEpoch {
	t.Helper()
	return clonePrivateEpoch(f.staged)
}

func clonePrivateEpoch(p prekey.PrivateEpoch) prekey.PrivateEpoch {
	p.SignedPreKeySignature = slices.Clone(p.SignedPreKeySignature)
	p.OneTimePreKeys = slices.Clone(p.OneTimePreKeys)
	for i := range p.OneTimePreKeys {
		key := &p.OneTimePreKeys[i]
		key.MLKEMSeed = slices.Clone(key.MLKEMSeed)
		key.Record.Signature = slices.Clone(key.Record.Signature)
	}
	return p
}

// fresh returns one more one-time prekey of the published epoch, which the
// backend does not hold.
func (f *partyBackendFixture) fresh(t *testing.T) prekey.PrivateOneTimePreKey {
	t.Helper()
	f.b.mu.Lock()
	spk := f.b.epochs[f.b.currentID].spk
	f.b.mu.Unlock()
	keys, err := f.party.identity.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	private := privateOneTimePreKey(t, keys[0])
	keys[0].Zero()
	return private
}

// active returns the record of a one-time prekey of the published epoch
// that the backend serves. The record shares no memory with the backend.
func (f *partyBackendFixture) active(t *testing.T) ake.OneTimePreKey {
	t.Helper()
	f.b.mu.Lock()
	defer f.b.mu.Unlock()
	for _, key := range f.b.epochs[f.b.currentID].otks {
		record := key.Public()
		record.Signature = slices.Clone(record.Signature)
		return record
	}
	t.Fatal("the published epoch holds no one-time prekey")
	return ake.OneTimePreKey{}
}

func (f *partyBackendFixture) batch(batchID byte, epochID ake.SignedPreKeyID, keys ...prekey.PrivateOneTimePreKey) *prekey.PrivateReplenishment {
	return &prekey.PrivateReplenishment{EpochID: epochID, BatchID: prekey.BatchID{batchID}, OneTimePreKeys: keys}
}

// No method of the reference backend returns an error that matches an
// exported error of package prekey or of package ake other than the ones
// its contract assigns to that method. Each method is driven to every
// failure it has that a test can reach: Stage to an epoch another identity
// signed, a damaged signature of the signed prekey and of a one-time
// prekey, an id that is not the epoch's, a one-time prekey twice, an id
// that is active and one that is tombstoned, an identity that was scrubbed
// and a backend that was destroyed; Publish to an epoch that is not staged,
// a bundle and a one-time prekey that do not encode, and a directory whose
// stored bundle or one-time prekey is corrupt; Discard to the published
// epoch and to the grace epoch; Retire to the published epoch; Replenish to
// an epoch that is not published, a completed batch named for another
// epoch, an id twice, an active id, a tombstoned id, a damaged signature, a
// scrubbed identity, a directory that lists a one-time prekey the epoch
// does not hold and one whose stored bundle is corrupt; Lookup and
// TakeAndTombstone to an id that is absent, tombstoned or of an epoch that
// is not published, and TakeAndTombstone to a digest that is not the
// record's.
func TestPartyBackendReturnsNoPackageErrorOutsideItsContract(t *testing.T) {
	ctx := context.Background()
	failures := map[string]int{}
	check := func(name, method string, err error) {
		t.Helper()
		if err == nil {
			t.Errorf("%s: %s returned nil, and the test means to drive it to a failure", name, method)
			return
		}
		failures[method]++
		if outside := partyBackendErrorOutsideContract(method, err); len(outside) != 0 {
			t.Errorf("%s: %s returned %q, which matches %v: the contract assigns the method no such error", name, method, err, outside)
		}
	}
	// wrapped requires that a refusal the contract assigns an error to
	// does match it, so that a method which lost its assigned error is
	// noticed as well.
	wrapped := func(name string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: returned %v, want an error that matches %v", name, err, want)
		}
	}
	newIdentity := func() *ake.Identity {
		t.Helper()
		identity, err := ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(identity.Zero)
		return identity
	}
	flip := func(signature []byte) {
		t.Helper()
		if len(signature) == 0 {
			t.Fatal("no signature to damage")
		}
		signature[0] ^= 1
	}

	// Stage.
	{
		identity := newIdentity()
		b := newPartyBackend("receiver", NewDirectory(), identity)
		stage := func(name string, p prekey.PrivateEpoch) {
			t.Helper()
			check(name, "Stage", b.Stage(ctx, &p))
			clearTestPrivateEpoch(&p)
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.epochs[p.ID] != nil {
				t.Errorf("%s: the refused epoch is staged", name)
			}
		}
		stage("an epoch another identity signed", makePrivateEpoch(t, newIdentity(), "receiver"))

		damaged := makePrivateEpoch(t, identity, "receiver")
		flip(damaged.SignedPreKeySignature)
		stage("a damaged signature of the signed prekey", damaged)

		other := makePrivateEpoch(t, identity, "receiver")
		mismatched := makePrivateEpoch(t, identity, "receiver")
		mismatched.ID = other.ID
		clearTestPrivateEpoch(&other)
		stage("an id that is not the epoch's", mismatched)

		key := makePrivateEpoch(t, identity, "receiver")
		flip(key.OneTimePreKeys[0].Record.Signature)
		stage("a damaged signature of a one-time prekey", key)

		twice := makePrivateEpoch(t, identity, "receiver")
		twice.OneTimePreKeys = append(twice.OneTimePreKeys, clonePrivateEpoch(twice).OneTimePreKeys[0])
		stage("a one-time prekey twice", twice)

		tombstoned := makePrivateEpoch(t, identity, "receiver")
		b.tombstones[tombstoned.OneTimePreKeys[0].Record.ID] = struct{}{}
		stage("a tombstoned one-time prekey", tombstoned)

		held := makePrivateEpoch(t, identity, "receiver")
		heldCopy := clonePrivateEpoch(held)
		if err := b.Stage(ctx, &heldCopy); err != nil {
			t.Fatal(err)
		}
		clearTestPrivateEpoch(&heldCopy)
		active := makePrivateEpoch(t, identity, "receiver")
		b.otks[active.OneTimePreKeys[0].Record.ID] = b.otks[held.OneTimePreKeys[0].Record.ID]
		stage("an active one-time prekey", active)
		delete(b.otks, active.OneTimePreKeys[0].Record.ID)
		clearTestPrivateEpoch(&held)

		scrubbed := newIdentity()
		late := makePrivateEpoch(t, scrubbed, "receiver")
		zeroed := newPartyBackend("receiver", NewDirectory(), scrubbed)
		scrubbed.Zero()
		check("an identity that was scrubbed", "Stage", zeroed.Stage(ctx, &late))

		b.destroy()
		after := makePrivateEpoch(t, identity, "receiver")
		check("a backend that was destroyed", "Stage", b.Stage(ctx, &after))
		clearTestPrivateEpoch(&late)
		clearTestPrivateEpoch(&after)
	}

	// Publish.
	{
		f := newPartyBackendFixture(t)
		f.b.mu.Lock()
		bundle := f.b.epochs[f.staged.ID].bundle
		f.b.mu.Unlock()
		good := prekey.PublicEpoch{ID: f.staged.ID, Bundle: bundle}

		absent := makePrivateEpoch(t, f.party.identity, "receiver")
		err := f.b.Publish(ctx, prekey.PublicEpoch{ID: absent.ID})
		clearTestPrivateEpoch(&absent)
		check("an epoch that is not staged", "Publish", err)
		wrapped("Publish of an epoch that is not staged", err, prekey.ErrNotPublished)

		check("a bundle that does not encode", "Publish", f.b.Publish(ctx, prekey.PublicEpoch{ID: f.staged.ID}))

		unencodable := good
		unencodable.OneTimePreKeys = []ake.OneTimePreKey{{}}
		check("a one-time prekey that does not encode", "Publish", f.b.Publish(ctx, unencodable))

		f.dir.mu.Lock()
		keptBundle, keptKeys := f.dir.bundles["receiver"], f.dir.otks["receiver"]
		f.dir.bundles["receiver"] = []byte("not a bundle")
		f.dir.mu.Unlock()
		check("a directory whose stored bundle is corrupt", "Publish", f.b.Publish(ctx, good))

		f.dir.mu.Lock()
		f.dir.bundles["receiver"] = keptBundle
		f.dir.otks["receiver"] = [][]byte{[]byte("not a one-time prekey")}
		f.dir.mu.Unlock()
		check("a directory whose stored one-time prekey is corrupt", "Publish", f.b.Publish(ctx, good))

		f.dir.mu.Lock()
		f.dir.otks["receiver"] = keptKeys
		f.dir.mu.Unlock()
		if f.b.currentID == f.staged.ID {
			t.Error("a refused Publish made its epoch the published one")
		}
		if err := f.b.Publish(ctx, good); err != nil {
			t.Errorf("Publish of the staged epoch with its bundle, after the refusals: %v", err)
		}

		// The epoch that was published is the grace epoch from here.
		check("the published epoch", "Discard", f.b.Discard(ctx, f.b.currentID))
		check("the grace epoch", "Discard", f.b.Discard(ctx, f.b.previousID))
		check("the published epoch", "Retire", f.b.Retire(ctx, f.b.currentID))
	}

	// Replenish.
	{
		f := newPartyBackendFixture(t)
		current := f.b.currentID
		replenish := func(name string, batch *prekey.PrivateReplenishment) {
			t.Helper()
			err := f.b.Replenish(ctx, batch)
			check(name, "Replenish", err)
			wrapped("Replenish of "+name, err, prekey.ErrNotReplenished)
			for i := range batch.OneTimePreKeys {
				clearTestPrivateOneTimePreKey(&batch.OneTimePreKeys[i])
			}
			f.b.mu.Lock()
			defer f.b.mu.Unlock()
			if _, completed := f.b.completed[batch.BatchID]; completed && name != "a completed batch named for another epoch" {
				t.Errorf("%s: the refused batch is recorded as completed", name)
			}
		}
		replenish("an epoch that is not published", f.batch(1, f.staged.ID, f.fresh(t)))

		f.b.mu.Lock()
		f.b.completed[prekey.BatchID{2}] = current
		f.b.mu.Unlock()
		replenish("a completed batch named for another epoch", f.batch(2, f.staged.ID, f.fresh(t)))

		twice := f.fresh(t)
		replenish("an id twice", f.batch(3, current, twice, twice))

		replenish("an active id", f.batch(4, current, prekey.PrivateOneTimePreKey{Record: f.active(t)}))

		tombstoned := f.fresh(t)
		f.b.mu.Lock()
		f.b.tombstones[tombstoned.Record.ID] = struct{}{}
		f.b.mu.Unlock()
		replenish("a tombstoned id", f.batch(5, current, tombstoned))

		damaged := f.fresh(t)
		flip(damaged.Record.Signature)
		replenish("a damaged signature", f.batch(6, current, damaged))

		unknown := f.fresh(t)
		wire, err := unknown.Record.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		clearTestPrivateOneTimePreKey(&unknown)
		f.dir.mu.Lock()
		keptKeys := f.dir.otks["receiver"]
		f.dir.otks["receiver"] = append(slices.Clone(keptKeys), wire)
		f.dir.mu.Unlock()
		replenish("a directory that lists a one-time prekey the epoch does not hold", f.batch(7, current, f.fresh(t)))

		f.dir.mu.Lock()
		f.dir.otks["receiver"] = keptKeys
		keptBundle := f.dir.bundles["receiver"]
		f.dir.bundles["receiver"] = []byte("not a bundle")
		f.dir.mu.Unlock()
		replenish("a directory whose stored bundle is corrupt", f.batch(8, current, f.fresh(t)))
		f.dir.mu.Lock()
		f.dir.bundles["receiver"] = keptBundle
		f.dir.mu.Unlock()

		// A batch for the identity's own epoch is restored under the
		// identity the backend holds: one that was scrubbed restores none.
		last := f.fresh(t)
		scrubbed := newIdentity()
		scrubbed.Zero()
		f.b.rebindIdentity(scrubbed)
		replenish("an identity that was scrubbed", f.batch(9, current, last))
		f.b.rebindIdentity(f.party.identity)
		if err := f.b.Replenish(ctx, f.batch(10, current, f.fresh(t))); err != nil {
			t.Errorf("Replenish of a new one-time prekey, after the refusals: %v", err)
		}
	}

	// Lookup and TakeAndTombstone.
	{
		f := newPartyBackendFixture(t)
		record := f.active(t)
		take := func(name string, id ake.OneTimePreKeyID, digest ake.OneTimePreKeyDigest) error {
			t.Helper()
			pair, err := f.b.TakeAndTombstone(ctx, id, digest)
			if pair != nil {
				pair.Zero()
				t.Errorf("%s: TakeAndTombstone returned a one-time prekey", name)
			}
			check(name, "TakeAndTombstone", err)
			return err
		}
		both := func(name string, id ake.OneTimePreKeyID, digest ake.OneTimePreKeyDigest) {
			t.Helper()
			_, err := f.b.Lookup(ctx, id)
			check(name, "Lookup", err)
			wrapped("Lookup of "+name, err, ake.ErrOneTimePreKeyUnavailable)
			wrapped("TakeAndTombstone of "+name, take(name, id, digest), ake.ErrOneTimePreKeyUnavailable)
		}

		wrong := record.Digest()
		wrong[0] ^= 0xff
		take("a digest that is not the record's", record.ID, wrong)

		absent := f.fresh(t)
		both("an id that is absent", absent.Record.ID, absent.Record.Digest())
		clearTestPrivateOneTimePreKey(&absent)

		unpublished := f.staged.OneTimePreKeys[0].Record
		both("an id of an epoch that is not published", unpublished.ID, unpublished.Digest())

		pair, err := f.b.TakeAndTombstone(ctx, record.ID, record.Digest())
		if err != nil {
			t.Fatal(err)
		}
		pair.Zero()
		both("an id that is tombstoned", record.ID, record.Digest())
	}

	for method, least := range map[string]int{"Stage": 9, "Publish": 5, "Discard": 2, "Retire": 1, "Replenish": 9, "Lookup": 3, "TakeAndTombstone": 4} {
		if failures[method] < least {
			t.Errorf("%s was driven to %d failures, and the test means to drive it to %d", method, failures[method], least)
		}
	}
	if len(failures) != len(partyBackendAssignedErrors) {
		t.Errorf("failures of %d methods were examined, and partyBackend has %d", len(failures), len(partyBackendAssignedErrors))
	}
}
