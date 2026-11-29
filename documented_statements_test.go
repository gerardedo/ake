// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Both documents distinguish the secrets the library owns from expanded
// or cached keys retained by Go's cryptographic module.
func TestDocumentsSayWhichCopiesOfAGeneratedIdentityKeyAreCleared(t *testing.T) {
	for _, document := range []string{"doc.go", "SPEC.md"} {
		folded := foldDocument(t, document)
		for _, sentence := range []string{
			"For Ed25519, the package clears its owned seed and its 64-byte seed-and-public-key encoding.",
			"For ML-DSA-87, it clears its owned seed and overwrites the opaque expanded-key value it owns.",
			"The package cannot erase private copies held inside Go's cryptographic module.",
		} {
			readSentence(t, document, folded, regexp.QuoteMeta(sentence))
		}
	}
}

// The README's table says that a Link builds a new channel and that what
// the lost one had not delivered is gone: a Link resends nothing, and the
// application seals again what the peer has not acknowledged. The README
// names the two members that give each record's position, and they are a
// method of a Link that returns a RecordPosition and a field of LinkOutput
// that holds one.
func TestReadmeSaysWhatALinkKeepsOfALostChannel(t *testing.T) {
	readme := foldDocument(t, "README.md")
	readSentence(t, "README.md", readme, regexp.QuoteMeta("| A managed live connection that replaces lost channels | `record.Link` | "+
		"It builds a new channel; undelivered records from the lost channel are gone |"))
	names := readSentence(t, "README.md", readme,
		`the application seals again what the peer has not acknowledged \((\w+) and (\w+) give each record's position\)\.`)

	sealed, opened := false, false
	for _, file := range parseSourceFiles(t, token.NewFileSet(), "record", 0) {
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Name.Name != names[0] || n.Recv == nil || n.Type.Results == nil {
					return false
				}
				receiver, isPointer := n.Recv.List[0].Type.(*ast.StarExpr)
				if !isPointer || !isIdent(receiver.X, "Link") {
					return false
				}
				for _, result := range n.Type.Results.List {
					sealed = sealed || isIdent(result.Type, "RecordPosition")
				}
				return false
			case *ast.TypeSpec:
				fields, isStruct := n.Type.(*ast.StructType)
				if n.Name.Name != "LinkOutput" || !isStruct {
					return true
				}
				for _, field := range fields.Fields.List {
					for _, name := range field.Names {
						opened = opened || name.Name == names[1] && isIdent(field.Type, "RecordPosition")
					}
				}
			}
			return true
		})
	}
	if !sealed {
		t.Errorf("README.md names %s, and no method of a Link of that name returns a RecordPosition", names[0])
	}
	if !opened {
		t.Errorf("README.md names %s, and LinkOutput has no RecordPosition of that name", names[1])
	}
}

// isIdent reports whether expr is the identifier name.
func isIdent(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}

// The README tells an application that keeps envelopes in a queue to keep
// them for less than the grace period of the previous signed prekey: an
// envelope opens only while the receiver holds the signed prekey it names.
func TestReadmeBoundsAQueuesRetentionByTheGracePeriod(t *testing.T) {
	says := readSentence(t, "README.md", foldDocument(t, "README.md"),
		`Keep a queue's retention (shorter|longer) than the grace period for the previous signed prekey, less the age of bundles senders use\.`)[0]
	if says != "shorter" {
		t.Errorf("README.md says to keep a queue's retention %s than the grace period, after which an envelope does not open", says)
	}
}

// The README says what disables rollback detection as section 4 of the
// specification does: an unset MinTimestamp, the zero time.Time, which is
// the second section 4 names, and not a floor at zero, such as the first
// second of 1970, which is a floor like any other.
// TestSpecificationStatesTheOrderAndErrorOfEachBundleRefusal holds that
// Verify does so.
func TestReadmeSaysAnUnsetMinTimestampDisablesRollbackDetection(t *testing.T) {
	readSentence(t, "README.md", foldDocument(t, "README.md"), regexp.QuoteMeta(
		"Persist `VerifiedBundle.Timestamp()` and pass the floor back as `VerifyOptions.MinTimestamp`. "+
			"An unset `MinTimestamp` (the zero `time.Time`) disables rollback detection."))
	second := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		"The rollback floor is disabled by an unset `MinTimestamp`, the instant whose number of seconds is (-?\\d+) "+
			"and whose fraction of a second is zero, in whatever time zone it is written\\. "+
			"It is not disabled by that second with a fraction, nor by the time 1970-01-01T00:00:00Z: each is a floor like any other\\.")[0]
	if unset := (time.Time{}); second != strconv.FormatInt(unset.Unix(), 10) || unset.Nanosecond() != 0 {
		t.Errorf("section 4 says the unset MinTimestamp is the second %s, and the zero time.Time is %d and %d nanoseconds", second, unset.Unix(), unset.Nanosecond())
	}
}

// The README tells a responder to keep a failed PendingSession in a cache
// bounded by time and by number of entries, as section 9 of the
// specification requires of that cache, and to route a retransmission of an
// InitialMessage to it by a digest through the ML-KEM ciphertext, as
// section 9 requires of the key of that cache: one that binds the complete
// signed content, not only the one-time prekey it names.
func TestReadmeKeysARetransmissionByADigestOfInitialMessageContent(t *testing.T) {
	bounds := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), `The cache MUST be bounded by (\w+) and (\w+)\.`)
	// The README words the capacity of the cache as its number of entries.
	words := map[string]string{"time": "time", "capacity": "number of entries"}
	stated := readSentence(t, "README.md", foldDocument(t, "README.md"),
		"Retain a failed `PendingSession` in a cache bounded by ([^,;]+), and route a retransmission of the same "+
			"authenticated initial-message content to that entry\\. Use `InitialMessage\\.Digest`, which hashes through the ML-KEM ciphertext "+
			"and excludes the randomized signature witness\\.")[0]
	if want := words[bounds[0]] + " and by " + words[bounds[1]]; stated != want {
		t.Errorf("the README bounds the cache of failed PendingSessions by %q, and section 9 of the specification by %s and %s: want %q", stated, bounds[0], bounds[1], want)
	}
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), regexp.QuoteMeta(
		"The cache key MUST bind the complete canonical wire prefix through `KEM_CT`, not only `OTKID`, "+
			"and MUST exclude the final randomized composite signature witness."))
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := msg.Digest(); err != nil || digest != InitialMessageDigest(sha512.Sum384(wire[:len(wire)-SignatureSize])) {
		t.Errorf("InitialMessage.Digest = %s, %v; want SHA-384 of the signed-content prefix", digest, err)
	}
}

// AGENTS.md lists the types that print as their name alone, and they are
// the types of the four packages whose Format, on the pointer receiver,
// writes the type's name followed by "(…)": none is missing from the list
// and none is listed that has no such Format.
func TestAgentsListsTheTypesThatPrintAsTheirNameAlone(t *testing.T) {
	list := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"),
		`Keep every type that holds a private key, or a key derived from one, printing as its name alone\. (.+?), `+
			`have a Format on the pointer receiver that writes "Name\(…\)", or "<nil>", for every verb but %p and %w,`)[0]
	listed := map[string]bool{}
	dir := "."
	for _, item := range strings.Split(strings.NewReplacer(", and ", ", ", " and ", ", ").Replace(list), ", ") {
		if rest, found := strings.CutPrefix(item, "internal/reference's "); found {
			dir, item = "internal/reference", rest
		}
		if pkg, name, found := strings.Cut(item, "."); found {
			listed[pkg+"/"+name] = true
		} else {
			listed[dir+"/"+item] = true
		}
	}

	formats := map[string]bool{}
	for _, dir := range []string{".", "record", "prekey", filepath.Join("internal", "reference")} {
		for _, file := range parseSourceFiles(t, token.NewFileSet(), dir, 0) {
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name.Name != "Format" || fn.Recv == nil {
					continue
				}
				receiver, isPointer := fn.Recv.List[0].Type.(*ast.StarExpr)
				if !isPointer {
					continue
				}
				ident, isNamed := receiver.X.(*ast.Ident)
				if !isNamed {
					continue
				}
				written := false
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					literal, ok := n.(*ast.BasicLit)
					written = written || ok && literal.Kind == token.STRING && literal.Value == strconv.Quote(ident.Name+"(…)")
					return true
				})
				if !written {
					t.Errorf("the Format of *%s in %s does not write %q", ident.Name, dir, ident.Name+"(…)")
				}
				formats[filepath.ToSlash(dir)+"/"+ident.Name] = true
			}
		}
	}
	if got, want := slices.Sorted(maps.Keys(listed)), slices.Sorted(maps.Keys(formats)); !slices.Equal(got, want) {
		t.Errorf("AGENTS.md lists the types %q as printing their name alone, and the source has such a Format for %q", got, want)
	}
}

// AGENTS.md names each vector file with the test files that read it: each
// of those test files exists and names its vector file, and every JSON file
// under a testdata directory but the stored forms is one of the vector
// files AGENTS.md names.
func TestAgentsNamesTheTestsThatReadEachVectorFile(t *testing.T) {
	agents := foldDocument(t, "AGENTS.md")
	_, item, found := strings.Cut(agents, "- Do not move the vectors.")
	item, _, ended := strings.Cut(item, "Never regenerate them")
	if !found || !ended {
		t.Fatal("AGENTS.md does not list the vector files in the form this test reads")
	}
	const vector = `((?:[\w-]+/)*testdata/[\w.-]+\.json)`
	entries := regexp.MustCompile(`- `+vector+`(?: and `+vector+`)? \(([^)]*)\)`).FindAllStringSubmatch(item, -1)
	listed := map[string]bool{}
	for _, entry := range entries {
		files := []string{entry[1]}
		if entry[2] != "" {
			files = append(files, entry[2])
		}
		for _, file := range files {
			listed[file] = true
		}
		for _, test := range regexp.MustCompile(`[\w/-]+_test\.go`).FindAllString(entry[3], -1) {
			source, err := os.ReadFile(filepath.FromSlash(test))
			if err != nil {
				t.Errorf("AGENTS.md names %s as reading %v: %v", test, files, err)
				continue
			}
			for _, file := range files {
				if !strings.Contains(string(source), filepath.Base(file)) {
					t.Errorf("AGENTS.md names %s as reading %s, and it does not name that file", test, file)
				}
			}
		}
	}
	var present []string
	for _, pattern := range []string{"testdata/*.json", "*/testdata/*.json", "internal/*/testdata/*.json"} {
		matches, err := filepath.Glob(filepath.FromSlash(pattern))
		if err != nil {
			t.Fatal(err)
		}
		present = append(present, matches...)
	}
	for _, file := range present {
		file = filepath.ToSlash(file)
		if !strings.HasPrefix(filepath.Base(file), "stored-") && !listed[file] {
			t.Errorf("%s is not among the vector files AGENTS.md names", file)
		}
	}
	if len(listed) == 0 {
		t.Error("AGENTS.md names no vector file in the form this test reads")
	}
}

// AGENTS.md says that the secrets handed out for use at once, the exports,
// are listed by name in a variable of a test file: the file declares that
// variable, and what it lists are the exports.
func TestAgentsNamesTheListOfBareFixedSizeSecrets(t *testing.T) {
	says := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"),
		`The secrets handed out for use at once, the exports, stay bare arrays, and (\S+) lists them \((\w+)\)\.`)
	source, err := os.ReadFile(says[0])
	if err != nil {
		t.Fatalf("AGENTS.md names %s: %v", says[0], err)
	}
	if !regexp.MustCompile(`(?m)^var ` + regexp.QuoteMeta(says[1]) + ` = `).Match(source) {
		t.Errorf("AGENTS.md says %s lists the exports as %s, which it does not declare", says[0], says[1])
	}
	if says[1] != "fixedSizeSecrets" {
		t.Fatalf("AGENTS.md names %s, and the list this test reads is fixedSizeSecrets", says[1])
	}
	for _, method := range fixedSizeSecrets {
		if !strings.Contains(method, "Export") {
			t.Errorf("fixedSizeSecrets lists %s, which is not an export", method)
		}
	}
}

// AGENTS.md says over how many seeds the figures of a Delivery's
// reordering are measured, and names the variable that holds them: the
// variable holds that many.
func TestAgentsCountsTheSeedsOfTheReorderingFigures(t *testing.T) {
	says := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"), `the (\w+) seeds of (\w+) in set 0`)
	stated, ok := statedCount(says[0])
	if !ok {
		t.Fatalf("AGENTS.md states the number of seeds as %q, which this test does not read", says[0])
	}
	path := filepath.Join("internal", "reference", "delivery_figures_test.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seeds := -1
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != says[1] || len(spec.Values) != 1 {
			return true
		}
		if literal, ok := spec.Values[0].(*ast.CompositeLit); ok {
			seeds = len(literal.Elts)
		}
		return false
	})
	if seeds != stated {
		t.Errorf("AGENTS.md says the reordering figures are over the %s seeds of %s, and %s holds %d", says[0], says[1], path, seeds)
	}
}

// The package documentation's advice on errors names the errors of each
// kind of failure: those of unauthenticated input, which are dropped; the
// one-time prekey lost to another Accept, which the responder sees, and the
// one already spent, which the initiator sees; the failure of the store; and
// those that need the caller's correction or a fresh Session.
func TestPackageDocumentationNamesTheErrorsOfEachKindOfFailure(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	for _, s := range []struct {
		pattern string
		want    []string
	}{
		{`Drop unauthenticated input reported as (\w+), (\w+), or (\w+) without reflecting the exact error to the peer\.`,
			[]string{"ErrAuthentication", "ErrInvalidMessage", "ErrWire"}},
		{`(\w+) from Accept belongs with them:`, []string{"ErrKeyMismatch"}},
		{`(\w+) is retryable within the request policy but may mean that OTK consumption committed; if the same message then returns (\w+), restart with a fresh OTK\.`,
			[]string{"ErrStore", "ErrAuthentication"}},
		{`(\w+), which the (\w+) sees, means another Accept of the same message won the one-time prekey,`,
			[]string{"ErrOneTimePreKeyUnavailable", "responder"}},
		{`(\w+), which the (\w+) sees, means this verified one-time prekey already started a handshake:`,
			[]string{"ErrOneTimePreKeySpent", "initiator"}},
		{`(\w+) and (\w+) require local caller correction, as does (\w+) from a call that takes only local key material, ` +
			`such as IdentityFromPrivate or a restore function; (\w+) and (\w+) require a fresh Session\.`,
			[]string{"ErrUsage", "ErrZeroed", "ErrInvalidKey", "ErrSessionClosed", "ErrSessionExhausted"}},
	} {
		if got := readSentence(t, "doc.go", doc, s.pattern); !slices.Equal(got, s.want) {
			t.Errorf("doc.go names %v in the sentence of the form %s, want %v", got, s.pattern, s.want)
		}
	}
}

// formal/proverif/README.md says how many models the directory holds, as many as
// there are.
func TestFormalReadmeCountsTheModels(t *testing.T) {
	says := readSentence(t, "formal/proverif/README.md", foldDocument(t, filepath.Join("formal", "proverif", "README.md")),
		`This directory contains (\S+) \[ProVerif\]\([^)]*\) models of`)[0]
	if n, ok := statedCount(says); !ok || n != len(formalExpectations(t)) {
		t.Errorf("formal/proverif/README.md says the directory contains %s models, and it holds %d", says, len(formalExpectations(t)))
	}
}

// SPEC.md section 18 names the release of the Python cryptography package
// with which the record vectors' generator gives the checked-in file, and
// the generator names the same one.
func TestSpecificationNamesTheCryptographyReleaseTheGeneratorNames(t *testing.T) {
	spec := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		"Run with `cryptography` (\\d+\\.\\d+\\.\\d+) and run with that fallback, it gives the checked-in file byte for byte")[0]
	generator := readSentence(t, "record/testdata/generate.py", foldDocument(t, filepath.Join("record", "testdata", "generate.py")),
		`Run with cryptography (\d+\.\d+\.\d+) and run with the fallback, the script gives the file byte for byte\.`)[0]
	if spec != generator {
		t.Errorf("SPEC.md names cryptography %s, and the generator %s", spec, generator)
	}
}

// CONTRIBUTING.md gives the full test runs of the two modules the time
// limit the full test step of the workflow gives them.
func TestContributingGivesTheFullRunsTheWorkflowsTimeLimit(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, step, found := strings.Cut(string(workflow), "- name: test (full)\n")
	step, _, _ = strings.Cut(step, "- name: ")
	limits := regexp.MustCompile(`go test -count=1 -timeout (\w+) \./\.\.\.`).FindAllStringSubmatch(step, -1)
	if !found || len(limits) != 2 || limits[0][1] != limits[1][1] {
		t.Fatalf("the full test step of the workflow does not give its two runs one time limit in the form this test reads: %q", step)
	}
	contributing, err := os.ReadFile("CONTRIBUTING.md")
	if err != nil {
		t.Fatal(err)
	}
	runs := regexp.MustCompile(`(?m)^(?:\(cd conformance && )?go test (?:-timeout (\w+) )?\./\.\.\.\)?$`).FindAllStringSubmatch(string(contributing), -1)
	if len(runs) != 2 {
		t.Fatalf("CONTRIBUTING.md gives %d full test runs, want the two of the root and conformance modules", len(runs))
	}
	for _, run := range runs {
		if run[1] != limits[0][1] {
			t.Errorf("CONTRIBUTING.md runs %q, and the workflow gives the full run -timeout %s", run[0], limits[0][1])
		}
	}
}

// Section 18 of the specification and conformance/README.md say which
// implementation of ML-KEM-1024 decapsulates what the other encapsulated in
// each direction the conformance module checks: CIRCL encapsulates for the
// bridge case's key and crypto/mlkem decapsulates, and in the other
// direction crypto/mlkem encapsulates, at random and in a handshake, and
// CIRCL decapsulates, the handshake's ciphertext to the secret crypto/mlkem
// decapsulates it to. The tests of the conformance module do as the
// sentences say: in TestKEMBridge every encapsulation is a call on a value
// that comes from CIRCL's package and every decapsulation one on a value
// that comes from crypto/mlkem, and in
// TestCIRCLDecapsulatesTheLibrarysEncapsulation every encapsulation is a
// call on a value from crypto/mlkem, and the decapsulations are calls on
// values from both. A value comes from a package when it is the package's
// name, a call of something that comes from it, or a variable assigned
// such a call. The zip of this module leaves the conformance module out,
// and there the test reads SPEC.md alone.
func TestDocumentsSayWhichImplementationDecapsulatesInEachConformanceDirection(t *testing.T) {
	const circl, stdlib = "CIRCL", "`crypto/mlkem`"
	spec := foldDocument(t, "SPEC.md")
	type stated struct {
		document, text, pattern string
		want                    []string
	}
	sentences := []stated{
		{"SPEC.md", spec, "In the isolated conformance module, (\\S+) is checked against one NIST ACVP encapsulation case " +
			"and then produces a ciphertext for the key-generation case's key, which (\\S+) must decapsulate to the same secret\\.",
			[]string{circl, stdlib}},
		{"SPEC.md", spec, "The other direction is checked there as well: (\\S+) decapsulates ciphertexts that (\\S+) encapsulated " +
			"at random to a one-time prekey the library generated, to the secret each encapsulation gave, and the ciphertext " +
			"of a handshake `Initiate` made, to the secret (\\S+) decapsulates it to, from which the responder opens the " +
			"initiator's first record\\.",
			[]string{circl, stdlib, stdlib}},
	}
	// The conformance module is in the tree where its go.mod is, as
	// conformanceInTree of the external tests decides.
	_, err := os.Stat(filepath.Join("conformance", "go.mod"))
	inTree := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if inTree {
		sentences = append(sentences, stated{"conformance/README.md", foldDocument(t, filepath.Join("conformance", "README.md")),
			"- the other direction: (\\S+) decapsulating ciphertexts that (\\S+) encapsulated " +
				"at random to a one-time prekey the library generated, to the secret each encapsulation gave, and the ciphertext " +
				"of a handshake `Initiate` made, to the secret (\\S+) decapsulates it to, after which the responder opens the " +
				"initiator's first record\\.",
			[]string{circl, stdlib, stdlib}})
	}
	for _, s := range sentences {
		if got := readSentence(t, s.document, s.text, s.pattern); !slices.Equal(got, s.want) {
			t.Errorf("%s names %q in a sentence of the form %s, want %q", s.document, got, s.pattern, s.want)
		}
	}
	if !inTree {
		return
	}
	path := filepath.Join("conformance", "mlkem_crosscheck_test.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	// The name each implementation's package has in the file.
	packages := map[string]string{}
	for _, imp := range file.Imports {
		imported, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			t.Fatal(err)
		}
		name := imported[strings.LastIndex(imported, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		switch imported {
		case "crypto/mlkem":
			packages[name] = stdlib
		case "github.com/cloudflare/circl/kem/mlkem/mlkem1024":
			packages[name] = circl
		}
	}
	// origin returns the implementation expr comes from, given the
	// implementation each variable assigned so far comes from, and "" for
	// none.
	var origin func(expr ast.Expr, vars map[string]string) string
	origin = func(expr ast.Expr, vars map[string]string) string {
		switch e := expr.(type) {
		case *ast.Ident:
			if from, assigned := vars[e.Name]; assigned {
				return from
			}
			return packages[e.Name]
		case *ast.SelectorExpr:
			return origin(e.X, vars)
		case *ast.CallExpr:
			return origin(e.Fun, vars)
		}
		return ""
	}
	operations := map[string]string{
		"Encapsulate": "encapsulates", "EncapsulateTo": "encapsulates",
		"Decapsulate": "decapsulates", "DecapsulateTo": "decapsulates",
	}
	// by holds, for each test function, the implementations whose values
	// each operation is called on.
	by := map[string]map[string]map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Body == nil {
			continue
		}
		vars := map[string]string{}
		calls := map[string]map[string]bool{"encapsulates": {}, "decapsulates": {}}
		by[fn.Name.Name] = calls
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					name, isName := lhs.(*ast.Ident)
					switch {
					case !isName:
					case len(n.Rhs) == len(n.Lhs):
						vars[name.Name] = origin(n.Rhs[i], vars)
					case len(n.Rhs) == 1:
						vars[name.Name] = origin(n.Rhs[0], vars)
					}
				}
			case *ast.CallExpr:
				if selector, ok := n.Fun.(*ast.SelectorExpr); ok && operations[selector.Sel.Name] != "" {
					calls[operations[selector.Sel.Name]][origin(selector.X, vars)] = true
				}
			}
			return true
		})
	}
	for _, c := range []struct {
		test                       string
		encapsulates, decapsulates []string
	}{
		{"TestKEMBridge", []string{circl}, []string{stdlib}},
		{"TestCIRCLDecapsulatesTheLibrarysEncapsulation", []string{stdlib}, []string{circl, stdlib}},
	} {
		calls, declared := by[c.test]
		if !declared {
			t.Errorf("%s declares no %s", path, c.test)
			continue
		}
		for operation, want := range map[string][]string{"encapsulates": c.encapsulates, "decapsulates": c.decapsulates} {
			if got := slices.Sorted(maps.Keys(calls[operation])); !slices.Equal(got, want) {
				t.Errorf("%s in %s %s with values from %q, want from %q (\"\" is a value from neither)", c.test, path, operation, got, want)
			}
		}
	}
}

// Section 17 of the specification names the query of linkrollback.pv that
// shows that a responder's second life does not adopt on an echo recorded
// from the first life. The query of that number is the one that holds that
// a life adopts a key only where the initiator sealed an echo under it, and
// the model expects it to hold.
func TestSpecificationNamesTheRollbackQueryAboutRecordedEchoes(t *testing.T) {
	says := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		`What the salt keeps from the second life is the first life's keys: without them it does not adopt on an echo `+
			`recorded from the first life \(query (\d+)\)\.`)[0]
	const adoptsOnItsEcho = "l: bitstring, k: key; event(RAdopted(caseTwoLives, l, k)) ==> event(IEchoed(caseTwoLives, k))"
	if got, expected := rollbackQuery(t, says); got != adoptsOnItsEcho || expected != "true" {
		t.Errorf("SPEC.md names query %s of linkrollback.pv, which is %q, expected %s; want %q, expected true", says, got, expected, adoptsOnItsEcho)
	}
}

// Section 17 of the specification names the two queries of linkrollback.pv
// that show that two lives with distinct salts never adopt the same channel
// and seal nothing twice under one key and sequence number, and the two
// that show both failing with one salt. The first two are those two
// properties of the instance with two salts, which the model expects to
// hold, and the other two the same properties of the instance with one
// salt, which it expects to fail.
func TestSpecificationNamesTheRollbackQueriesThatRestOnTheSalt(t *testing.T) {
	says := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		"provided the two lives do not draw the same salt \\(`linkrollback\\.pv` queries (\\d+) and (\\d+), "+
			"which follow from the distinct salts alone; queries (\\d+) and (\\d+) show both failing with one salt\\)\\.")
	for i, c := range []struct{ instance, expected string }{{"caseTwoLives", "true"}, {"caseSameSalt", "false"}} {
		want := []string{
			"k: key, p: nonce, m1: bitstring, m2: bitstring; event(Sealed(" + c.instance + ", k, p, m1)) && event(Sealed(" + c.instance + ", k, p, m2)) ==> m1 = m2",
			"k: key; event(RAdopted(" + c.instance + ", lifeA, k)) && event(RAdopted(" + c.instance + ", lifeB, k)) ==> false",
		}
		var named []string
		for _, n := range says[2*i : 2*i+2] {
			query, expected := rollbackQuery(t, n)
			if expected != c.expected {
				t.Errorf("SPEC.md names query %s of linkrollback.pv for %s, and the model expects it %s", n, c.instance, expected)
			}
			named = append(named, query)
		}
		slices.Sort(named)
		slices.Sort(want)
		if !slices.Equal(named, want) {
			t.Errorf("SPEC.md names queries %s and %s of linkrollback.pv for %s, which are %q; want %q", says[2*i], says[2*i+1], c.instance, named, want)
		}
	}
}

// rollbackQuery returns query n of linkrollback.pv, its white space folded,
// and the result the model expects of it.
func rollbackQuery(t *testing.T, n string) (query, expected string) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("formal", "proverif", "linkrollback.pv"))
	if err != nil {
		t.Fatal(err)
	}
	queries := regexp.MustCompile(`(?m)^query ([^.]*)\.`).FindAllStringSubmatch(string(source), -1)
	results := formalExpectations(t)["linkrollback.pv"]
	if len(queries) != len(results) {
		t.Fatalf("linkrollback.pv has %d queries in the form this test reads and %d expected results", len(queries), len(results))
	}
	i, err := strconv.Atoi(n)
	if err != nil || i < 1 || i > len(queries) {
		t.Fatalf("SPEC.md names query %s of linkrollback.pv, which has %d", n, len(queries))
	}
	return strings.Join(strings.Fields(queries[i-1][1]), " "), results[i-1]
}

// Section 17 of the specification says which verifier accepts the keys of
// the signature vectors that are not canonically encoded, once it refuses
// the small-order key: one that does not require the canonical encoding and
// compares the key's bytes with the canonical encodings of the points it
// refuses. TestEd25519EncodingsThatAreNotCanonical and the signature vector
// tests hold what the sentence rests on; this test holds the sentence as it
// is written, however it is wrapped.
func TestSpecificationSaysWhichVerifierAcceptsTheKeysThatAreNotCanonical(t *testing.T) {
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), regexp.QuoteMeta(
		"A verifier that decodes any encoding and then tests the order of the point therefore refuses every key that "+
			"is not canonically encoded, for its order: among the verifiers that refuse `small_order_key`, `sign_bit_key` "+
			"and `high_y_key` are accepted only by a verifier that does not require the canonical encoding and refuses "+
			"the identity point (or the small-order points) by comparing the key's bytes with their canonical encodings "+
			"rather than the decoded point."))
}
