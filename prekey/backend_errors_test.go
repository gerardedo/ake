// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
)

// exportedErrors is every exported error value of this package and of
// package ake, by its qualified name. A caller of the Manager matches what
// it receives against these, so they are the errors a Backend method must
// not return unless the Backend contract assigns one to that method.
// TestExportedErrorListIsComplete compares the names with the source.
var exportedErrors = map[string]error{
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

	"prekey.ErrBusy":                 ErrBusy,
	"prekey.ErrClosed":               ErrClosed,
	"prekey.ErrEpochFuture":          ErrEpochFuture,
	"prekey.ErrEpochInUse":           ErrEpochInUse,
	"prekey.ErrEpochRollback":        ErrEpochRollback,
	"prekey.ErrEpochUnavailable":     ErrEpochUnavailable,
	"prekey.ErrGraceActive":          ErrGraceActive,
	"prekey.ErrInvalidState":         ErrInvalidState,
	"prekey.ErrNotPublished":         ErrNotPublished,
	"prekey.ErrNotReplenished":       ErrNotReplenished,
	"prekey.ErrReplenishmentPending": ErrReplenishmentPending,
	"prekey.ErrRestoreState":         ErrRestoreState,
	"prekey.ErrRotationPending":      ErrRotationPending,
}

// assignedBackendErrors names, for each Backend method, the exported errors
// that the Backend contract lets the method return.
var assignedBackendErrors = map[string][]string{
	"Stage":     nil,
	"Publish":   {"prekey.ErrNotPublished"},
	"Discard":   nil,
	"Retire":    nil,
	"Replenish": {"prekey.ErrNotReplenished"},
}

// BackendErrorOutsideContract returns the qualified names of the exported
// errors of this package and of package ake that err matches and that the
// Backend contract does not assign to the named Backend method. The tests of
// the example backend, in package prekey_test, use it as well.
func BackendErrorOutsideContract(method string, err error) []string {
	assigned, known := assignedBackendErrors[method]
	if !known {
		panic("prekey: no Backend method is named " + method)
	}
	var matched []string
	for _, name := range slices.Sorted(maps.Keys(exportedErrors)) {
		if errors.Is(err, exportedErrors[name]) && !slices.Contains(assigned, name) {
			matched = append(matched, name)
		}
	}
	return matched
}

// The list of exported errors that the Backend tests examine is exactly
// what the two packages declare: every exported package-level variable
// whose name begins with Err, in the source of this package and of package
// ake. An error added to either package without being added to the list
// fails here.
func TestExportedErrorListIsComplete(t *testing.T) {
	var declared []string
	for qualifier, dir := range map[string]string{"prekey": ".", "ake": ".."} {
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
	listed := slices.Sorted(maps.Keys(exportedErrors))
	if !slices.Equal(declared, listed) {
		t.Errorf("the packages declare the exported errors\n%v\nand the list examined for Backends holds\n%v", declared, listed)
	}
	for name, err := range exportedErrors {
		if err == nil {
			t.Errorf("%s is nil in the list", name)
		}
	}
	for method, names := range assignedBackendErrors {
		for _, name := range names {
			if exportedErrors[name] == nil {
				t.Errorf("Backend.%s is assigned %s, which the list does not hold", method, name)
			}
		}
	}
	if _, isMethod := assignedBackendErrors["Stage"]; len(assignedBackendErrors) != 5 || !isMethod {
		t.Errorf("the assignments cover %d methods, and Backend has five", len(assignedBackendErrors))
	}
}

// The Backend documentation forbids a method to return an error that
// matches an error of this package or of package ake unless the contract
// assigns it, names the assignments, and says what a caller is led to do by
// a Backend that breaks the rule. The package documentation repeats the
// rule where it describes the Backend.
func TestDocumentsForbidBackendErrorsThatMatchPackageErrors(t *testing.T) {
	comments := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var comment []string
		for _, line := range strings.Split(string(raw), "\n") {
			if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
				comment = append(comment, rest)
			}
		}
		return strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
	}

	_, contract, found := strings.Cut(comments("manager.go"), "Backend is the atomic persistence and publication boundary")
	contract, _, foundEnd := strings.Cut(contract, "PrivateEpoch is the complete secret state")
	if !found || !foundEnd {
		t.Fatal("manager.go does not hold the Backend contract where this test looks for it")
	}
	for _, want := range []string{
		"The Manager returns a method's error to its caller as it is: it neither strips it nor wraps it again.",
		"A Backend method therefore returns no error that matches an error value of this package or of package ake, other than the ones this contract assigns to it:",
		"- Publish: ErrNotPublished, under the conditions above;",
		"- Replenish: ErrNotReplenished, when it can prove that the batch did not commit;",
		"- every method: an error that wraps ctx.Err().",
		"Stage, Discard and Retire are assigned none of this package's errors and none of package ake's.",
		"A Backend that breaks the rule misleads the code that calls the Manager, which the Manager cannot detect.",
		"A Retire whose error matches ErrEpochUnavailable reads as a RetirePrevious that found no grace epoch and changed nothing",
		"A Publish whose error matches ErrInvalidState reads as a Rotation that is finished",
		"A Stage whose error matches ErrBusy reads as another call in progress on the Rotation",
	} {
		if !strings.Contains(contract, want) {
			t.Errorf("the Backend documentation does not say %q", want)
		}
	}

	_, backends, found := strings.Cut(comments("doc.go"), "# The backend")
	backends, _, foundEnd = strings.Cut(backends, "# Restart and durability")
	if !found || !foundEnd {
		t.Fatal("doc.go has no section on the backend")
	}
	const rule = "The Manager returns a Backend's error as it is, so a Backend method returns no error that matches an error value of this package or of package ake, other than ErrNotPublished from Publish, ErrNotReplenished from Replenish and an error that wraps ctx.Err() from any method"
	if !strings.Contains(backends, rule) {
		t.Errorf("the section of doc.go on the backend does not say %q", rule)
	}
}

// No backend of this package's tests returns, from any method, an error
// that matches an exported error of this package or of package ake other
// than the ones the Backend contract assigns to that method. Each backend
// type is driven to every failure it has of its own and to the failure of
// each of its methods that a test can set, with a live context and with
// one that has ended.
func TestTestBackendsReturnNoPackageErrorOutsideTheContract(t *testing.T) {
	live := context.Background()
	ended, cancel := context.WithCancel(context.Background())
	cancel()

	epochID, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := ake.ParseSignedPreKeyID("22222222222222222222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := ake.ParseOneTimePreKeyID("00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	epoch := func() *PrivateEpoch {
		return &PrivateEpoch{ID: epochID, OneTimePreKeys: []PrivateOneTimePreKey{{Record: ake.OneTimePreKey{ID: keyID}}}}
	}
	batch := func(id ake.SignedPreKeyID, batchID byte) *PrivateReplenishment {
		return &PrivateReplenishment{
			EpochID:        id,
			BatchID:        [48]byte{batchID},
			OneTimePreKeys: []PrivateOneTimePreKey{{Record: ake.OneTimePreKey{ID: keyID}}},
		}
	}
	// published returns a memory backend that holds one staged and
	// published epoch with one one-time prekey.
	published := func() *memoryBackend {
		b := new(memoryBackend)
		if err := b.Stage(live, epoch()); err != nil {
			t.Fatal(err)
		}
		if err := b.Publish(live, PublicEpoch{ID: epochID}); err != nil {
			t.Fatal(err)
		}
		return b
	}

	failures := 0
	// every calls each of the five methods of one backend and requires
	// that each fails within the contract; wantFail names the methods that
	// must fail, so that a backend driven to no failure is noticed.
	every := func(name string, ctx context.Context, b Backend, wantFail ...string) {
		t.Helper()
		calls := []struct {
			method string
			call   func() error
		}{
			{"Stage", func() error { return b.Stage(ctx, epoch()) }},
			{"Publish", func() error { return b.Publish(ctx, PublicEpoch{ID: epochID}) }},
			{"Discard", func() error { return b.Discard(ctx, otherID) }},
			{"Retire", func() error { return b.Retire(ctx, otherID) }},
			{"Replenish", func() error { return b.Replenish(ctx, batch(otherID, 9)) }},
		}
		for _, c := range calls {
			err := c.call()
			if failed := err != nil; failed != slices.Contains(wantFail, c.method) {
				t.Errorf("%s: %s = %v, and the test expects failure of %v only", name, c.method, err, wantFail)
			}
			if err == nil {
				continue
			}
			failures++
			if outside := BackendErrorOutsideContract(c.method, err); len(outside) != 0 {
				t.Errorf("%s: %s returned %q, which matches %v: the Backend contract assigns the method no such error", name, c.method, err, outside)
			}
		}
	}

	// The memory backend's own failures are those of Replenish: an epoch
	// that is not the published one, and an id the epoch already holds.
	every("memoryBackend", live, published(), "Replenish")
	if err := published().Replenish(live, batch(epochID, 1)); err == nil {
		t.Error("memoryBackend: Replenish accepted an id the epoch holds")
	} else if outside := BackendErrorOutsideContract("Replenish", err); len(outside) != 0 {
		t.Errorf("memoryBackend: Replenish of an id the epoch holds returned %q, which matches %v", err, outside)
	} else {
		failures++
	}

	// The failure a test sets on each method.
	set := published()
	set.stageErr, set.publishErr, set.discardErr, set.retireErr, set.replenishErr = errBackend, errBackend, errBackend, errBackend, errBackend
	every("memoryBackend with set errors", live, set, "Stage", "Publish", "Discard", "Retire", "Replenish")

	// The backends that fail after the memory backend committed.
	every("commitErrorBackend", live, &commitErrorBackend{memoryBackend: published(), fail: true}, "Publish", "Replenish")
	every("commitStageErrorBackend", live, &commitStageErrorBackend{memoryBackend: published()}, "Stage", "Replenish")
	every("commitDiscardErrorBackend", live, &commitDiscardErrorBackend{memoryBackend: published(), fail: true}, "Discard", "Replenish")
	every("commitRetireErrorBackend", live, &commitRetireErrorBackend{memoryBackend: published(), fail: true}, "Retire", "Replenish")
	commitReplenish := &commitReplenishErrorBackend{memoryBackend: published(), fail: true}
	every("commitReplenishErrorBackend", live, commitReplenish, "Replenish")
	fresh, err := ake.ParseOneTimePreKeyID("0000000000000000000000000000000f")
	if err != nil {
		t.Fatal(err)
	}
	committed := batch(epochID, 2)
	committed.OneTimePreKeys[0].Record.ID = fresh
	if err := commitReplenish.Replenish(live, committed); err == nil {
		t.Error("commitReplenishErrorBackend: Replenish of a batch that commits did not fail")
	} else if outside := BackendErrorOutsideContract("Replenish", err); len(outside) != 0 {
		t.Errorf("commitReplenishErrorBackend: Replenish returned %q, which matches %v", err, outside)
	} else {
		failures++
	}

	// The backend whose first Publish commits and fails, whose second
	// refuses definitely and whose third succeeds.
	retry := &commitThenRejectRetryBackend{memoryBackend: published()}
	for attempt, wantFail := range []bool{true, true, false} {
		err := retry.Publish(live, PublicEpoch{ID: epochID})
		if (err != nil) != wantFail {
			t.Errorf("commitThenRejectRetryBackend: Publish %d = %v", attempt+1, err)
		}
		if err == nil {
			continue
		}
		failures++
		if outside := BackendErrorOutsideContract("Publish", err); len(outside) != 0 {
			t.Errorf("commitThenRejectRetryBackend: Publish %d returned %q, which matches %v", attempt+1, err, outside)
		}
	}

	// The backend that lets one retirement in: the first is released at
	// once here, and the second fails.
	released := make(chan struct{})
	close(released)
	retire := &concurrentRetireBackend{memoryBackend: published(), entered: make(chan struct{}), release: released}
	if err := retire.Retire(live, otherID); err != nil {
		t.Errorf("concurrentRetireBackend: first Retire = %v", err)
	}
	if err := retire.Retire(live, otherID); err == nil {
		t.Error("concurrentRetireBackend: second Retire did not fail")
	} else if outside := BackendErrorOutsideContract("Retire", err); len(outside) != 0 {
		t.Errorf("concurrentRetireBackend: second Retire returned %q, which matches %v", err, outside)
	} else {
		failures++
	}

	// The backend that holds one call: while it holds none, every call is
	// one that reached the backend beside it.
	held := &heldBackend{memoryBackend: published(), method: "none", entered: make(chan struct{}), release: make(chan struct{})}
	every("heldBackend", live, held, "Stage", "Publish", "Discard", "Retire", "Replenish")

	// The backends that report a context that has ended.
	every("contextUsingBackend", ended, contextUsingBackend{memoryBackend: published()}, "Stage", "Publish", "Discard", "Retire", "Replenish")
	every("contextUsingBackend", live, contextUsingBackend{memoryBackend: published()}, "Replenish")
	every("contextBackend", ended, &contextBackend{memoryBackend: published()}, "Publish", "Replenish")
	every("contextBackend", live, &contextBackend{memoryBackend: published()}, "Replenish")

	// The backend that encodes what it is handed. A failure of its
	// encoding is an error of encoding/gob or encoding/json, which it
	// also reports as a failure of the test it was given, so it is driven
	// here to the failure of the memory backend inside it.
	for _, encoding := range storageEncodings {
		every("storingBackend "+encoding.name, live, &storingBackend{memoryBackend: published(), t: t, encoding: encoding}, "Replenish")
	}

	if failures < 30 {
		t.Errorf("the backends were driven to %d failures; the test examines fewer than it means to", failures)
	}
}
