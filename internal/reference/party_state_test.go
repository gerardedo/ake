// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"edo.dev/ake"
)

// restoreTestParty builds a Party from state and closes it when the test
// ends.
func restoreTestParty(t *testing.T, dir *Directory, state *PartyState) *Party {
	t.Helper()
	p, err := RestoreParty(dir, state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// A Party restored from an exported state works after the Party it was
// exported from is closed, with its identity, its pins, its prekeys and the
// floors of its peers' bundles, and holds none of that Party's memory.
func TestRestorePartyNeedsNothingOfTheExportedParty(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := alice.Publish(4); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	first, err := alice.Send("bob", []byte("before"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(first); err != nil {
		t.Fatal(err)
	}
	state, err := bob.Export()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(state.Zero)
	public, identity, backend := bob.PublicIdentity(), bob.identity, bob.backend
	if err := bob.Close(); err != nil {
		t.Fatal(err)
	}

	restored := restoreTestParty(t, dir, state)
	if restored.PublicIdentity() != public || restored.identity == identity || restored.backend == backend {
		t.Fatal("the restored Party is not a new Party with the exported identity")
	}
	if _, err := restored.Receive(first); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a copy of a consumed first message after the restore = %v, want ake.ErrAuthentication", err)
	}
	second, err := alice.Send("bob", []byte("after"))
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := restored.Receive(second); err != nil || string(plaintext) != "after" {
		t.Fatalf("the restored Party received %q, %v", plaintext, err)
	}
	reply, err := restored.Send("alice", []byte("reply"))
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := alice.Receive(reply); err != nil || string(plaintext) != "reply" {
		t.Fatalf("alice received %q, %v from the restored Party", plaintext, err)
	}
}

// The tombstones and the private records are stored apart. Where the
// private records come from a backup older than a consumption, the
// tombstone stored since wins: the consumed one-time prekey is not restored,
// and a copy of the first message that consumed it is refused. Restored from
// that backup alone, the copy would open.
func TestRestorePartyLetsATombstoneWinOverAnOlderPrivateRecord(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	backup, err := bob.Export()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(backup.Zero)
	envelope, err := alice.Send("bob", []byte("once"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(envelope); err != nil {
		t.Fatal(err)
	}
	later, err := bob.Export()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(later.Zero)
	if err := bob.Close(); err != nil {
		t.Fatal(err)
	}
	msg, err := ake.UnmarshalInitialMessage(envelope.InitialMessage)
	if err != nil {
		t.Fatal(err)
	}

	combined := *backup
	combined.Tombstones = later.Tombstones
	restored := restoreTestParty(t, dir, &combined)
	if restored.otks[msg.OneTimePreKeyID] != nil {
		t.Fatal("the restore brought back a one-time prekey its tombstone names")
	}
	if plaintext, err := restored.Receive(envelope); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a copy of the first message after a restore with the later tombstones = %q, %v; want ake.ErrAuthentication", plaintext, err)
	}

	stale := restoreTestParty(t, dir, backup)
	if plaintext, err := stale.Receive(envelope); err != nil || string(plaintext) != "once" {
		t.Fatalf("the copy after a restore from the backup alone = %q, %v; want it to open, which the tombstone prevents", plaintext, err)
	}
}

// exportTestState exports the state of a party named name that published
// count one-time prekeys and rotated rotations times, and zeroes the state
// when the test ends.
func exportTestState(t *testing.T, dir *Directory, name string, count, rotations int) *PartyState {
	t.Helper()
	p := newTestParty(t, name, dir)
	if err := p.Publish(count); err != nil {
		t.Fatal(err)
	}
	for range rotations {
		if err := p.RotateSignedPreKey(); err != nil {
			t.Fatal(err)
		}
	}
	state, err := p.Export()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(state.Zero)
	return state
}

// stateSecrets returns copies of the private keys state holds, by name.
func stateSecrets(t *testing.T, state *PartyState) map[string][]byte {
	t.Helper()
	secrets := map[string][]byte{"identity": bytes.Clone(state.privateIdentity())}
	records := state.Prekeys.get()
	if records == nil || len(records.epochs) == 0 {
		t.Fatal("the state holds no prekey records")
	}
	for i, record := range records.epochs {
		secrets[fmt.Sprintf("signed prekey %d", i)] = bytes.Clone(record.signedPreKey.X25519Private[:])
		for j, otk := range record.oneTimePreKeys {
			secrets[fmt.Sprintf("one-time prekey %d.%d", i, j)] = bytes.Clone(otk.X25519Private[:])
			secrets[fmt.Sprintf("one-time seed %d.%d", i, j)] = bytes.Clone(otk.MLKEMSeed)
		}
	}
	return secrets
}

// everyVerb is every verb of fmt, the three it applies without calling
// Format, %p, %w and %T, among them.
var everyVerb = []string{
	"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%b", "%c", "%o", "%O", "%U",
	"%e", "%E", "%f", "%F", "%g", "%G", "%p", "%w", "%T",
}

// secretShown returns a function that reports the name of a secret of
// which what it is given shows eight bytes in a row, as raw bytes,
// hexadecimal in either case, or as any verb of everyVerb that formats the
// bytes prints them, and "" when it shows none.
func secretShown(secrets map[string][]byte) func(printed string) string {
	type form struct{ name, text string }
	var forms []form
	for name, secret := range secrets {
		for i := 0; i+8 <= len(secret); i++ {
			window := secret[i : i+8]
			texts := []string{string(window), hex.EncodeToString(window), strings.ToUpper(hex.EncodeToString(window))}
			for _, verb := range everyVerb {
				switch verb {
				case "%p", "%w", "%T":
					continue
				}
				text := strings.Trim(fmt.Sprintf(verb, window), "[]")
				text = strings.TrimSuffix(strings.TrimPrefix(text, "byte{"), "}")
				texts = append(texts, strings.Trim(text, `"`))
			}
			for _, text := range texts {
				forms = append(forms, form{name, text})
			}
		}
	}
	return func(printed string) string {
		for _, f := range forms {
			if strings.Contains(printed, f.text) {
				return f.name
			}
		}
		return ""
	}
}

// fmt prints a PartyState, and the PrekeyRecords it holds, as their names
// alone with every verb that calls Format, by pointer and by value, also in
// a slice, a map and an exported field of a struct. With every verb of fmt,
// %p, %w and %T included, also through fmt.Errorf, in those shapes and in a
// field that is not exported of a caller's struct, where fmt calls no
// Format, neither shows a byte of the identity's private key, of a signed
// prekey's private key or of a one-time prekey's private key or seed.
func TestFmtPrintsAPartyStateAsItsNameAlone(t *testing.T) {
	state := exportTestState(t, NewDirectory(), "bob", 2, 1)
	secrets := stateSecrets(t, state)
	checkNameAlone(t, "PartyState(…)", state, secrets)
	checkNameAlone(t, "PrekeyRecords(…)", &state.Prekeys, secrets)

	shown := secretShown(secrets)
	shapes := func(value any) []any {
		return []any{value, []any{value}, map[string]any{"held": value}, struct{ Held any }{value}}
	}
	values := map[string][]any{
		"a *PartyState":     append(shapes(state), hiddenShapes(state)...),
		"a PartyState":      shapes(*state),
		"a *PrekeyRecords":  append(shapes(&state.Prekeys), hiddenShapes(&state.Prekeys)...),
		"a PrekeyRecords":   shapes(state.Prekeys),
		"a nil *PartyState": {(*PartyState)(nil)},
	}
	for what, held := range values {
		for _, shape := range held {
			for _, verb := range everyVerb {
				for _, printed := range []string{fmt.Sprintf(verb, shape), fmt.Errorf(verb, shape).Error()} {
					if name := shown(printed); name != "" {
						t.Errorf("%s of %T, holding %s, shows the %s", verb, shape, what, name)
					}
				}
			}
		}
	}
	for _, verb := range everyVerb {
		switch verb {
		case "%p", "%w", "%T":
			continue
		}
		if got := fmt.Sprintf(verb, *state); got != "PartyState(…)" {
			t.Errorf("%s of a PartyState printed %q, want PartyState(…)", verb, got)
		}
		if got := fmt.Sprintf(verb, state.Prekeys); got != "PrekeyRecords(…)" {
			t.Errorf("%s of a PrekeyRecords printed %q, want PrekeyRecords(…)", verb, got)
		}
	}
	if got := fmt.Sprintf("%v", (*PartyState)(nil)); got != "<nil>" {
		t.Errorf("a nil PartyState printed %q, want <nil>", got)
	}

	// The records a PartyState holds, and the holders that point to them, as
	// code of this package may print them, print as their names with every
	// verb that calls Format, by value and by pointer, also in a slice, a map
	// and an exported field of a struct, and so does a slice of epochs.
	records := state.Prekeys.get()
	epoch := &records.epochs[0]
	for name, held := range map[string][]any{
		"identityRecord(…)": {*state.identity.identityRecord, state.identity.identityRecord, *state.identity, state.identity},
		"prekeyRecords(…)":  {*records, records, *state.Prekeys.records, state.Prekeys.records},
		"epochRecord(…)":    {*epoch, epoch},
	} {
		for _, value := range held {
			for _, verb := range everyVerb {
				switch verb {
				case "%p", "%w", "%T":
					continue
				}
				if got := fmt.Sprintf(verb, value); got != name {
					t.Errorf("%s of a %T printed something other than %s", verb, value, name)
				}
				for _, shape := range shapes(value) {
					if printed := fmt.Sprintf(verb, shape); !strings.Contains(printed, name) || shown(printed) != "" {
						t.Errorf("%s of a %T, holding a %T, shows a secret or not %s", verb, shape, value, name)
					}
				}
			}
		}
	}
	for _, verb := range everyVerb {
		switch verb {
		case "%p", "%w", "%T":
			continue
		}
		if printed := fmt.Sprintf(verb, records.epochs); strings.Count(printed, "epochRecord(…)") != len(records.epochs) || shown(printed) != "" {
			t.Errorf("%s of the epochs shows a secret or not each epoch's name", verb)
		}
	}
}

// A state that names a published epoch it does not hold is refused.
func TestRestorePartyRefusesAStateWithoutItsPublishedEpoch(t *testing.T) {
	dir := NewDirectory()
	state := exportTestState(t, dir, "bob", 2, 0)
	records := state.Prekeys.get()
	held := records.epochs
	records.epochs = nil
	defer func() { records.epochs = held }()
	if p, err := RestoreParty(dir, state); err == nil {
		_ = p.Close()
		t.Fatal("RestoreParty accepted a state that names a published epoch it does not hold")
	}
}

// The state of a party that had not published, a state without its prekey
// records and one that Zero cleared, through a copy of it, are refused.
func TestRestorePartyRefusesAStateWithNoIdentityOrNoPublishedEpoch(t *testing.T) {
	dir := NewDirectory()
	unpublished, err := newTestParty(t, "carol", dir).Export()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unpublished.Zero)
	withoutRecords := *exportTestState(t, dir, "bob", 2, 0)
	withoutRecords.Prekeys = PrekeyRecords{}
	original := exportTestState(t, dir, "dave", 2, 0)
	cleared := *original
	original.Zero()
	for what, state := range map[string]*PartyState{
		"the state of a party that had not published": unpublished,
		"a state without its prekey records":          &withoutRecords,
		"a copy of a state that Zero cleared":         &cleared,
	} {
		if p, err := RestoreParty(dir, state); err == nil {
			_ = p.Close()
			t.Errorf("RestoreParty accepted %s", what)
		}
	}
}

// encoding/json writes no private key of a PartyState, and RestoreParty
// refuses the state it reads back; encoding/gob refuses to encode one.
func TestNoEncoderRoundTripsAPartyState(t *testing.T) {
	dir := NewDirectory()
	state := exportTestState(t, dir, "bob", 2, 1)
	secrets := stateSecrets(t, state)
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if name := secretShown(secrets)(string(data)); name != "" {
		t.Errorf("encoding/json writes the %s of a PartyState", name)
	}
	for name, secret := range secrets {
		if bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(secret))) {
			t.Errorf("encoding/json writes the %s of a PartyState in base64", name)
		}
	}
	var read PartyState
	if err := json.Unmarshal(data, &read); err != nil {
		t.Fatal(err)
	}
	if read.ID != state.ID || read.PublicIdentity != state.PublicIdentity || len(read.Tombstones) != len(state.Tombstones) {
		t.Fatalf("encoding/json read back %q, %v and %d tombstones, want %q, %v and %d", read.ID, read.PublicIdentity, len(read.Tombstones), state.ID, state.PublicIdentity, len(state.Tombstones))
	}
	if p, err := RestoreParty(dir, &read); err == nil {
		_ = p.Close()
		t.Error("RestoreParty accepted a PartyState that encoding/json read back")
	}
	if err := gob.NewEncoder(io.Discard).Encode(state); err == nil {
		t.Error("encoding/gob encoded a PartyState")
	}
}

// A state whose name was changed, and nothing else, is refused: its epochs
// are signed for the name it was exported under.
func TestRestorePartyRefusesAStateUnderAnotherName(t *testing.T) {
	dir := NewDirectory()
	renamed := *exportTestState(t, dir, "bob", 2, 1)
	renamed.ID = "mallory"
	if p, err := RestoreParty(dir, &renamed); err == nil {
		_ = p.Close()
		t.Fatal("RestoreParty accepted a state under another name than its epochs are signed for")
	}
	renamed.ID = "bob"
	restoreTestParty(t, dir, &renamed)
}

// Export makes each slice of private records at its final length, so no
// append moved one and left a copy of its private keys in an earlier array
// that Zero cannot reach. Five one-time prekeys, which append would grow
// to a capacity of eight, show it for the one-time prekeys, and three
// epochs, which append would grow to a capacity of four, for the epochs. A
// party holds two epochs at most, so for the export its backend also holds
// the epoch of another party.
func TestExportMakesEachSliceOfPrivateRecordsAtItsLength(t *testing.T) {
	dir := NewDirectory()
	bob := newTestParty(t, "bob", dir)
	if err := bob.Publish(5); err != nil {
		t.Fatal(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		t.Fatal(err)
	}
	carol := newTestParty(t, "carol", dir)
	if err := carol.Publish(1); err != nil {
		t.Fatal(err)
	}
	carol.backend.mu.Lock()
	third := carol.backend.currentID
	epoch := carol.backend.epochs[third]
	carol.backend.mu.Unlock()
	bob.backend.mu.Lock()
	bob.backend.epochs[third] = epoch
	bob.backend.mu.Unlock()
	state, err := bob.Export()
	bob.backend.mu.Lock()
	delete(bob.backend.epochs, third)
	bob.backend.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(state.Zero)
	records := state.Prekeys.get()
	if len(records.epochs) != 3 || cap(records.epochs) != len(records.epochs) {
		t.Errorf("the epochs are %d in a slice of capacity %d, want 3 in one of capacity 3", len(records.epochs), cap(records.epochs))
	}
	five := false
	for i, record := range records.epochs {
		if n := len(record.oneTimePreKeys); cap(record.oneTimePreKeys) != n {
			t.Errorf("epoch %d: %d one-time prekeys in a slice of capacity %d", i, n, cap(record.oneTimePreKeys))
		}
		five = five || len(record.oneTimePreKeys) == 5
	}
	if !five {
		t.Error("no epoch holds the five one-time prekeys published")
	}
}
