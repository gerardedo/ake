// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// recordSentinels is every error value this package exports, by name.
// TestRecordSentinelsAreEveryExportedError holds the list to the package's
// declarations.
var recordSentinels = map[string]error{
	"ErrAttemptPending": ErrAttemptPending, "ErrAuthentication": ErrAuthentication,
	"ErrClosed": ErrClosed, "ErrDriverRecord": ErrDriverRecord, "ErrEpoch": ErrEpoch,
	"ErrExhausted": ErrExhausted, "ErrInbandEncapsulated": ErrInbandEncapsulated,
	"ErrInbandSignature": ErrInbandSignature, "ErrKeyAge": ErrKeyAge,
	"ErrLinkState": ErrLinkState, "ErrMalformed": ErrMalformed,
	"ErrNoChannel": ErrNoChannel, "ErrNotAdmitted": ErrNotAdmitted, "ErrNotSeeking": ErrNotSeeking,
	"ErrOptionsMismatch": ErrOptionsMismatch, "ErrOutOfOrder": ErrOutOfOrder,
	"ErrProbeLimited": ErrProbeLimited, "ErrProbeSpent": ErrProbeSpent,
	"ErrRebuildRequired": ErrRebuildRequired, "ErrRekeyCommitted": ErrRekeyCommitted,
	"ErrRekeyConfirmation": ErrRekeyConfirmation, "ErrRekeyStalled": ErrRekeyStalled,
	"ErrRekeyState": ErrRekeyState, "ErrRekeyUnmatched": ErrRekeyUnmatched, "ErrReplay": ErrReplay,
	"ErrSessionBinding": ErrSessionBinding, "ErrStartEarly": ErrStartEarly, "ErrTagInUse": ErrTagInUse,
	"ErrTooFarAhead": ErrTooFarAhead, "ErrTooOld": ErrTooOld, "ErrWrongDirection": ErrWrongDirection,
}

// matchesOnly returns the names of the package's errors that err matches,
// sorted, so that a caller can require exactly the ones it names.
func matchesOnly(err error) []string {
	var names []string
	for name, sentinel := range recordSentinels {
		if errors.Is(err, sentinel) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// The list of the package's errors that the tests check a refusal against
// is every exported variable of the package whose name begins with Err.
func TestRecordSentinelsAreEveryExportedError(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				for _, name := range spec.(*ast.ValueSpec).Names {
					if name.IsExported() && strings.HasPrefix(name.Name, "Err") {
						declared = append(declared, name.Name)
					}
				}
			}
		}
	}
	var listed []string
	for name := range recordSentinels {
		listed = append(listed, name)
	}
	sort.Strings(declared)
	sort.Strings(listed)
	if !slices.Equal(declared, listed) {
		t.Fatalf("the package declares the errors %q, and the tests list %q", declared, listed)
	}
}
