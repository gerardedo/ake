// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fipsOnlyGODEBUG is the environment entry that sets FIPS 140-only mode for
// a copy of a test binary.
const fipsOnlyGODEBUG = "GODEBUG=fips140=only"

// fipsOnlyPackages are the packages of the module that have tests, by
// folder and import path, in the order the ci steps check them. Each has
// one FIPS 140-only test.
var fipsOnlyPackages = []struct{ dir, path string }{
	{".", "edo.dev/ake"},
	{"prekey", "edo.dev/ake/prekey"},
	{"record", "edo.dev/ake/record"},
	{"internal/reference", "edo.dev/ake/internal/reference"},
	{"internal/xmss", "edo.dev/ake/internal/xmss"},
}

// fipsOnlyHeldLine returns the text the FIPS 140-only test of the package
// pkg logs once its copies held, as the test file of that package declares
// it and as the ci steps count it.
func fipsOnlyHeldLine(pkg string) string {
	return "FIPS 140-only mode held in " + pkg + ": enforced in one copy, refused in a copy with fips140=on"
}

// The ci step "test (FIPS 140-only)" runs every test of the module that
// runs a copy of itself with GODEBUG=fips140=only, and fails unless each
// package logged exactly once that its test held. The test reads every job
// and every step of the workflow: the step is the only one of its name, in
// a job with no condition, no error that does not fail it and no setting of
// its own, and it holds its name, the bash shell and a run of go test with
// one -run pattern over ./..., verbose, followed by a loop over the import
// paths of fipsOnlyPackages that requires, for each, exactly one line that
// holds fipsOnlyHeldLine of that package. The step "test (FIPS 140-only,
// GOFIPS140)" is held the same way and runs the same with GOFIPS140=v1.26.0
// before go test. The packages of the module that have tests are those of
// fipsOnlyPackages, and each has one such test. Each file in which a
// function runs a copy with GODEBUG=fips140=only declares a test that the
// step's pattern matches and holds fipsOnlyHeldLine of its own package, and
// no such file is in another module, which the step does not run. Each
// such test calls require on its exercises, as a statement of its own body,
// before it logs fipsOnlyEnforced as its last statement. AGENTS.md gives
// both go test commands, each on a line of its own.
func TestTheWorkflowRunsEveryFIPS140OnlyTest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	top, jobs := readCIWorkflow(t, string(raw))
	// A top-level key such as env or defaults changes how every step runs.
	for _, key := range top {
		if !slices.Contains([]string{"name", "on", "permissions", "jobs"}, key) {
			t.Errorf("the ci workflow holds the top-level key %q", key)
		}
	}
	// step returns the one step of the workflow named name. A condition, an
	// error that does not fail the job, an environment, another folder or
	// another shell, of the job or of the step, could each let the step pass
	// without running the tests as written.
	step := func(name string) map[string]string {
		t.Helper()
		var found []map[string]string
		var in []ciJob
		for _, job := range jobs {
			for _, s := range job.steps {
				if s["name"] == name {
					found, in = append(found, s), append(in, job)
				}
			}
		}
		if len(found) != 1 {
			t.Fatalf("the ci workflow has %d steps named %q, want one", len(found), name)
		}
		for key := range in[0].keys {
			if !slices.Contains([]string{"runs-on", "strategy"}, key) {
				t.Errorf("the job %q of the step %q holds the key %q", in[0].name, name, key)
			}
		}
		for key := range found[0] {
			if !slices.Contains([]string{"name", "shell", "run"}, key) {
				t.Errorf("the step %q holds the key %q", name, key)
			}
		}
		// The bash shell of a step fails a pipeline when go test fails
		// before tee.
		if found[0]["shell"] != "bash" {
			t.Errorf("the step %q runs in the shell %q, want bash", name, found[0]["shell"])
		}
		return found[0]
	}
	const name, buildName = "test (FIPS 140-only)", "test (FIPS 140-only, GOFIPS140)"
	run := strings.Split(step(name)["run"], "\n")
	if len(run) < 2 || run[0] != "|" {
		t.Fatalf("the step %q does not run a block: %q", name, run)
	}
	command := regexp.MustCompile(`^(go test -count=1 -timeout \d+m -v -run '([^']+)' \./\.\.\.) \| tee "\$RUNNER_TEMP/fips\.txt"$`).FindStringSubmatch(run[1])
	if command == nil {
		t.Fatalf("the step %q does not run go test, verbose, with one -run pattern over ./... into a file: %q", name, run[1])
	}
	// One line for each package, each with that package's text, so a
	// package whose test logs twice cannot stand in for one that logs
	// nothing.
	var paths []string
	for _, p := range fipsOnlyPackages {
		paths = append(paths, p.path)
	}
	count := []string{
		"for pkg in " + strings.Join(paths, " ") + "; do",
		`  n=$(grep -c -F -e ": ` + fipsOnlyHeldLine("$pkg") + `" "$RUNNER_TEMP/fips.txt" || true)`,
		`  test "$n" -eq 1 || { echo "$pkg: $n lines say that FIPS 140-only mode held, want one"; exit 1; }`,
		"done",
	}
	if got, want := strings.Join(run[2:], "\n"), strings.Join(count, "\n"); got != want {
		t.Errorf("the step %q checks its output with\n%s\nwant\n%s", name, got, want)
	}
	pattern, err := regexp.Compile(command[2])
	if err != nil {
		t.Fatalf("the step %q runs the pattern %q: %v", name, command[2], err)
	}
	if got, want := step(buildName)["run"], strings.Join(append([]string{run[0], "GOFIPS140=v1.26.0 " + run[1]}, run[2:]...), "\n"); got != want {
		t.Errorf("the step %q runs %q, want %q", buildName, got, want)
	}
	buildCommand := "GOFIPS140=v1.26.0 " + command[1]
	const refusalName = "test (frozen FIPS module refuses hybrid authentication)"
	const refusalCommand = "AKE_EXPECT_MLDSA_UNAVAILABLE=1 GOFIPS140=v1.0.0 GODEBUG=fips140=only go test -count=1 -v -run '^TestFrozenFIPSModuleRefusesHybridAuthentication$' ."
	const refusalMarker = "v1.0.0 refused hybrid identity generation, restoration and bundle verification"
	wantRefusal := "|\n" + refusalCommand + ` | tee "$RUNNER_TEMP/fips-refusal.txt"` +
		"\n" + `grep -Fq ": ` + refusalMarker + `" "$RUNNER_TEMP/fips-refusal.txt"`
	if got := step(refusalName)["run"]; got != wantRefusal {
		t.Errorf("the step %q runs %q, want %q", refusalName, got, wantRefusal)
	}
	for _, document := range []string{"AGENTS.md"} {
		text, err := os.ReadFile(document)
		if err != nil {
			t.Fatal(err)
		}
		lines := map[string]bool{}
		for _, line := range strings.Split(string(text), "\n") {
			lines[strings.TrimSpace(line)] = true
		}
		for _, line := range []string{command[1], buildCommand, refusalCommand} {
			if !lines[line] {
				t.Errorf("%s has no line %q, which is what the ci workflow runs", document, line)
			}
		}
	}
	fipsTests := map[string][]string{}
	tested := map[string]bool{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if file != "." && (entry.Name() == "testdata" || strings.HasPrefix(entry.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(file))
		module := moduleOf(t, dir)
		if module == "." {
			tested[dir] = true
		}
		held := ""
		for _, p := range fipsOnlyPackages {
			if p.dir == dir {
				held = fipsOnlyHeldLine(p.path)
			}
		}
		// What the file declares: the tests the step selects by their
		// names, whether one of its functions runs a copy of the test
		// binary in FIPS 140-only mode, and whether it logs the line the
		// step counts.
		var named []string
		sets := false
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") && strings.HasSuffix(fn.Name.Name, "FIPS140OnlyMode") {
				named = append(named, fn.Name.Name)
				if !requiresBeforeHeldLine(fn.Body) {
					t.Errorf("%s: %s does not call require on its exercises, as a statement of its own body, before it logs fipsOnlyEnforced as its last statement",
						file, fn.Name.Name)
				}
			}
			sets = sets || holdsString(fn.Body, fipsOnlyGODEBUG)
		}
		switch {
		case !sets && len(named) > 0:
			t.Errorf("%s declares %v, and no function of it runs a copy of the test binary with %s", file, named, fipsOnlyGODEBUG)
		case !sets:
			return nil
		case module != ".":
			t.Errorf("%s runs a copy in FIPS 140-only mode in the module %s, which the step %q does not run", file, module, name)
		case len(named) == 0:
			t.Errorf("%s runs a copy in FIPS 140-only mode and declares no test whose name ends in FIPS140OnlyMode", file)
		case held == "":
			t.Errorf("%s runs a copy in FIPS 140-only mode in %s, which the step %q does not check", file, dir, name)
		case !holdsString(parsed, held):
			t.Errorf("%s runs a copy in FIPS 140-only mode and does not log %q, which the step %q counts", file, held, name)
		}
		for _, test := range named {
			if !pattern.MatchString(test) {
				t.Errorf("%s in %s runs in FIPS 140-only mode, and the step %q runs %q, which does not match it", test, dir, name, command[2])
			}
		}
		if module == "." {
			fipsTests[dir] = append(fipsTests[dir], named...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, p := range fipsOnlyPackages {
		listed[p.dir] = true
		if !tested[p.dir] {
			t.Errorf("%s has no tests", p.dir)
		}
	}
	for dir := range tested {
		switch {
		case !listed[dir]:
			t.Errorf("%s has tests, and the step %q does not check it", dir, name)
		case len(fipsTests[dir]) != 1:
			t.Errorf("%s has %d tests that run in FIPS 140-only mode, want one: %v", dir, len(fipsTests[dir]), fipsTests[dir])
		}
	}
	t.Logf("the tests that run in FIPS 140-only mode: %v", fipsTests)
}

// requiresBeforeHeldLine reports whether the last statement of body is
// t.Log(fipsOnlyEnforced) and an earlier statement of body itself is a call
// of a method named require, the check that each exercise of the copy
// reached its end as often as the test asks: without it, a copy whose
// exercises stop early logs the line all the same.
func requiresBeforeHeldLine(body *ast.BlockStmt) bool {
	calls := func(stmt ast.Stmt, method string) *ast.CallExpr {
		expr, ok := stmt.(*ast.ExprStmt)
		if !ok {
			return nil
		}
		call, ok := expr.X.(*ast.CallExpr)
		if !ok {
			return nil
		}
		if selector, ok := call.Fun.(*ast.SelectorExpr); !ok || selector.Sel.Name != method {
			return nil
		}
		return call
	}
	n := len(body.List)
	if n < 2 {
		return false
	}
	logged := calls(body.List[n-1], "Log")
	if logged == nil || len(logged.Args) != 1 {
		return false
	}
	if arg, ok := logged.Args[0].(*ast.Ident); !ok || arg.Name != "fipsOnlyEnforced" {
		return false
	}
	for _, stmt := range body.List[:n-1] {
		if calls(stmt, "require") != nil {
			return true
		}
	}
	return false
}

// holdsString reports whether node holds the string literal value.
func holdsString(node ast.Node, value string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(lit.Value); err == nil && unquoted == value {
				found = true
			}
		}
		return !found
	})
	return found
}

// Each package of fipsOnlyPackages declares its own runFIPSOnlyCopies, the
// function its FIPS 140-only test runs its two copies with, since a test
// cannot call a function of another package's tests, and
// TestFIPSOnlyCopiesThatSkipEndEarlyOrAreNotEnforcedFail holds the root
// package's alone. Every package therefore declares it once, in a test
// file, with the words of the root package's documentation and the syntax
// of its declaration, however each is laid out and whatever comments the
// body holds, and gives fipsOnlyRefused and fipsOnlyEnforced, the lines it
// looks for, the root package's text: what that test holds of the root
// package's function then holds of each. Each package declares as well the
// type fipsExercises, with which its FIPS 140-only test requires each
// exercise to have reached its end as often as the test asks, and the same
// methods of it, each with the words and the syntax of the root package's,
// so that no package's copy requires less than the root package's does.
func TestEveryPackageRunsItsFIPS140OnlyCopiesAsTheRootPackageDoes(t *testing.T) {
	const helper, exercises = "runFIPSOnlyCopies", "fipsExercises"
	lines := []string{"fipsOnlyRefused", "fipsOnlyEnforced"}
	// A declaration as the test compares it: the words of its documentation
	// followed by syntaxOf it, and its source.
	type declaration struct{ described, source string }
	// declared returns the declarations of the helper in the test files of
	// dir, those of the type exercises and of each method of it, by name,
	// and the text of each declaration of the two lines.
	declared := func(dir string) (helpers []declaration, counted map[string][]declaration, texts map[string][]string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		counted, texts = map[string][]declaration{}, map[string][]string{}
		fset := token.NewFileSet()
		describe := func(doc *ast.CommentGroup, node, printed ast.Node) declaration {
			var source strings.Builder
			if err := printer.Fprint(&source, fset, printed); err != nil {
				t.Fatal(err)
			}
			return declaration{strings.Join(strings.Fields(doc.Text()), " ") + "\n" + syntaxOf(node), source.String()}
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
				continue
			}
			// Without object resolution no identifier points back into the
			// tree, which syntaxOf walks.
			file, err := parser.ParseFile(fset, filepath.Join(dir, entry.Name()), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					switch {
					case decl.Recv == nil && decl.Name.Name == helper:
						helpers = append(helpers, describe(decl.Doc, decl, decl))
					case decl.Recv != nil && isIdent(decl.Recv.List[0].Type, exercises):
						name := exercises + "." + decl.Name.Name
						counted[name] = append(counted[name], describe(decl.Doc, decl, decl))
					}
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						switch spec := spec.(type) {
						case *ast.TypeSpec:
							if spec.Name.Name != exercises {
								continue
							}
							doc := spec.Doc
							if doc == nil {
								doc = decl.Doc
							}
							counted[exercises] = append(counted[exercises], describe(doc, spec, decl))
						case *ast.ValueSpec:
							for i, name := range spec.Names {
								if !slices.Contains(lines, name.Name) {
									continue
								}
								text := "a value that is not a string literal"
								if i < len(spec.Values) {
									if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
										text, _ = strconv.Unquote(lit.Value)
									}
								}
								texts[name.Name] = append(texts[name.Name], text)
							}
						}
					}
				}
			}
		}
		return helpers, counted, texts
	}
	rootHelpers, rootCounted, rootTexts := declared(".")
	if len(rootHelpers) != 1 {
		t.Fatalf("the root package declares %s %d times in its tests, want once", helper, len(rootHelpers))
	}
	if len(rootCounted[exercises]) != 1 || len(rootCounted) < 2 {
		t.Fatalf("the root package declares %s %d times in its tests, with %d methods; want once, with its methods",
			exercises, len(rootCounted[exercises]), len(rootCounted)-1)
	}
	for _, line := range lines {
		if len(rootTexts[line]) != 1 {
			t.Fatalf("the root package declares %s %d times in its tests, want once", line, len(rootTexts[line]))
		}
	}
	for _, p := range fipsOnlyPackages {
		if p.dir == "." {
			continue
		}
		helpers, counted, texts := declared(p.dir)
		switch {
		case len(helpers) != 1:
			t.Errorf("%s declares %s %d times in its tests, want once", p.dir, helper, len(helpers))
		case helpers[0].described != rootHelpers[0].described:
			t.Errorf("%s declares %s otherwise than the root package does, in its documentation or its syntax:\n%s\nwant\n%s",
				p.dir, helper, helpers[0].source, rootHelpers[0].source)
		}
		names := map[string]bool{}
		for name := range counted {
			names[name] = true
		}
		for name := range rootCounted {
			names[name] = true
		}
		for _, name := range slices.Sorted(maps.Keys(names)) {
			got, want := counted[name], rootCounted[name]
			switch {
			case len(want) == 0:
				t.Errorf("%s declares %s in its tests, which the root package does not", p.dir, name)
			case len(got) != 1:
				t.Errorf("%s declares %s %d times in its tests, want once", p.dir, name, len(got))
			case got[0].described != want[0].described:
				t.Errorf("%s declares %s otherwise than the root package does, in its documentation or its syntax:\n%s\nwant\n%s",
					p.dir, name, got[0].source, want[0].source)
			}
		}
		for _, line := range lines {
			if !slices.Equal(texts[line], rootTexts[line]) {
				t.Errorf("%s gives %s the text %q, and the root package %q", p.dir, line, texts[line], rootTexts[line][0])
			}
		}
	}
}

// syntaxOf writes out the syntax tree under node without its comments and
// its layout: every field of every node in order, no comment group, and
// each position only as whether it is given, which is what tells a call
// with ... from one without.
func syntaxOf(node ast.Node) string {
	var out strings.Builder
	positionType, commentType := reflect.TypeFor[token.Pos](), reflect.TypeFor[*ast.CommentGroup]()
	var write func(v reflect.Value)
	write = func(v reflect.Value) {
		switch {
		case v.Type() == commentType:
		case v.Type() == positionType:
			fmt.Fprintf(&out, "%t ", v.Interface().(token.Pos).IsValid())
		case v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface:
			if v.IsNil() {
				out.WriteString("nil ")
				return
			}
			write(v.Elem())
		case v.Kind() == reflect.Struct:
			out.WriteString(v.Type().Name() + "{ ")
			for i := range v.NumField() {
				write(v.Field(i))
			}
			out.WriteString("} ")
		case v.Kind() == reflect.Slice:
			out.WriteString("[ ")
			for i := range v.Len() {
				write(v.Index(i))
			}
			out.WriteString("] ")
		default:
			fmt.Fprintf(&out, "%q ", fmt.Sprint(v.Interface()))
		}
	}
	write(reflect.ValueOf(node))
	return out.String()
}

// ciJob is one job of the ci workflow as readCIWorkflow reads it: its name,
// its keys but steps, each with its value, and its steps, each a map from
// its keys to their values.
type ciJob struct {
	name  string
	keys  map[string]string
	steps []map[string]string
}

// readCIWorkflow reads the ci workflow in the form it is written in:
// top-level keys without indentation, the jobs two spaces in under jobs,
// their keys four spaces in, their steps as items six spaces in, and the
// keys of a step eight spaces in. A value is the text after its key and,
// on lines of their own, the lines below it indented deeper than the key,
// without the indentation of the first of them. A comment or a blank line
// outside a value is skipped, a key that is given twice fails the test, and
// so does any other line, so that no job or step is written in a form the
// test does not see.
func readCIWorkflow(t *testing.T, raw string) (top []string, jobs []ciJob) {
	t.Helper()
	keyValue := regexp.MustCompile(`^([A-Za-z0-9_-]+):(?: (.*))?$`)
	var (
		section, key, value string
		into                map[string]string
		reading, inSteps    bool
		deeperThan, strip   int
	)
	finish := func() {
		if reading && into != nil {
			into[key] = strings.TrimRight(value, "\n")
		}
		reading = false
	}
	start := func(n int, m map[string]string, k, v string, at int) {
		if _, given := m[k]; m != nil && given {
			t.Fatalf("line %d of the ci workflow gives the key %q again", n, k)
		}
		into, key, value, reading, deeperThan, strip = m, k, v, true, at, -1
	}
	for i, line := range strings.Split(raw, "\n") {
		n := i + 1
		text := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if reading && (text == "" || indent > deeperThan) {
			if text != "" && strip < 0 {
				strip = indent
			}
			value += "\n" + line[min(max(strip, 0), indent):]
			continue
		}
		finish()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		item := strings.HasPrefix(text, "- ")
		m := keyValue.FindStringSubmatch(strings.TrimPrefix(text, "- "))
		switch {
		case m == nil:
		case indent == 0 && !item:
			top = append(top, m[1])
			section, inSteps = m[1], false
			if m[1] != "jobs" {
				start(n, nil, m[1], m[2], 0)
			}
			continue
		case section != "jobs":
		case indent == 2 && !item && m[2] == "":
			jobs = append(jobs, ciJob{name: m[1], keys: map[string]string{}})
			inSteps = false
			continue
		case len(jobs) == 0:
		case indent == 4 && !item:
			job := &jobs[len(jobs)-1]
			if inSteps = m[1] == "steps" && m[2] == ""; !inSteps {
				start(n, job.keys, m[1], m[2], 4)
			}
			continue
		case !inSteps:
		case indent == 6 && item:
			job := &jobs[len(jobs)-1]
			job.steps = append(job.steps, map[string]string{})
			start(n, job.steps[len(job.steps)-1], m[1], m[2], 8)
			continue
		case indent == 8 && !item && len(jobs[len(jobs)-1].steps) > 0:
			steps := jobs[len(jobs)-1].steps
			start(n, steps[len(steps)-1], m[1], m[2], 8)
			continue
		}
		t.Fatalf("line %d of the ci workflow is not in a form the test reads: %q", n, line)
	}
	finish()
	return top, jobs
}

// moduleOf returns the folder of the module that holds dir: the nearest
// folder at or above dir with a go.mod.
func moduleOf(t *testing.T, dir string) string {
	t.Helper()
	for at := dir; ; at = filepath.ToSlash(filepath.Dir(at)) {
		if _, err := os.Stat(filepath.Join(at, "go.mod")); err == nil {
			return at
		}
		if at == "." {
			t.Fatalf("no go.mod at or above %s", dir)
		}
	}
}

// fipsSuiteAlgorithms names each algorithm of Suite as the FIPS 140-3
// paragraph of the package documentation names it.
var fipsSuiteAlgorithms = map[string]string{
	"ML-DSA-87+Ed25519-SHA512-Signed": "ML-DSA-87", "X25519-4DH": "X25519", "ML-KEM-1024-OTK": "ML-KEM-1024",
	"HKDF-SHA384": "HKDF-SHA-384", "AES-256-GCM": "AES-256-GCM",
}

// The FIPS 140-3 section of the package documentation names every
// algorithm of Suite, X25519 as the one that is not approved and each other
// as approved, and says that each X25519 operation, and nothing else, runs
// inside crypto/fips140.WithoutEnforcement, and that a Session's AES-GCM is
// that of cipher.NewGCMWithRandomNonce. The source holds the last two
// claims: in the module's code, WithoutEnforcement is called once, by
// x25519Operation; every call of x25519Operation is given a function that
// returns one call of an X25519 method of crypto/ecdh and does nothing
// else; every such call in the package goes through x25519Operation; and
// the package makes no AES-GCM but that of cipher.NewGCMWithRandomNonce.
// SPEC.md section 7 says the same of X25519, and the package documentation
// says what crypto/ed25519 may keep of an identity key.
func TestFIPSDocumentsStateWhatIsApprovedAndWhatRunsWithoutEnforcement(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	said := readSentence(t, "doc.go", doc, `A handshake, Session and Envelope use (ML-DSA-87) \(FIPS 204\), (ML-KEM-1024) `+
		`\(FIPS 203\), (Ed25519) \(FIPS 186-5\), (SHA-384), (SHA-512), (HKDF-SHA-384) and `+
		`(AES-256-GCM), and (X25519), which is not FIPS-approved\.`)
	readSentence(t, "doc.go", doc, `Only X25519 operations run inside crypto/fips140\.WithoutEnforcement\.`)
	readSentence(t, "doc.go", doc, `The frozen GOFIPS140=v1\.0\.0 module has no ML-DSA\.`)
	readSentence(t, "doc.go", doc, `The package fails closed there and has no Ed25519-only fallback\.`)
	readSentence(t, "doc.go", doc, `This package and protocol are not FIPS 140-3 validated\.`)
	readSentence(t, "doc.go", doc, `For ML-DSA-87, it clears its owned seed and overwrites the opaque expanded-key value it owns\.`)
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), `The implementation runs each X25519 operation, the generation of an X25519 key among them, `+
		`and nothing else, outside the enforcement of Go's FIPS 140-only mode `+
		"\\(`crypto/fips140\\.WithoutEnforcement`\\), so a handshake completes in a process run with `GODEBUG=fips140=only` when the selected module provides ML-DSA\\.")

	// SHA-384 covers the transcript and digests. The signature suite field
	// also covers Ed25519 and the representative's SHA-512.
	approved, notApproved := said[:len(said)-1], said[len(said)-1]
	if notApproved != "X25519" {
		t.Errorf("the package documentation names %s as the algorithm that is not approved, want X25519", notApproved)
	}
	components := strings.Split(Suite, "/")[1:]
	want := []string{"Ed25519", "SHA-384", "SHA-512"}
	for _, component := range components {
		algorithm, known := fipsSuiteAlgorithms[component]
		switch {
		case !known:
			t.Errorf("Suite names %s, which the FIPS 140-3 section of the package documentation does not name", component)
		case algorithm == "X25519":
		case !slices.Contains(approved, algorithm):
			t.Errorf("Suite names %s, and the package documentation does not name %s among the approved algorithms %v", component, algorithm, approved)
		default:
			want = append(want, algorithm)
		}
	}
	if len(approved) != len(want) {
		t.Errorf("the package documentation names %v as approved, want %v", approved, want)
	}

	fset := token.NewFileSet()
	x25519Methods := []string{"NewPrivateKey", "NewPublicKey", "ECDH", "GenerateKey"}
	var withoutEnforcement, wrapped int
	for _, file := range parseSourceFiles(t, fset, ".", 0) {
		walkWithParents(file, func(n ast.Node, parents []ast.Node) {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return
			}
			position := fset.Position(call.Pos())
			switch name := calleeName(call); {
			case name == "WithoutEnforcement":
				withoutEnforcement++
				if enclosingFunc(parents) != "x25519Operation" {
					t.Errorf("%s: WithoutEnforcement is called outside x25519Operation", position)
				}
			case name == "x25519Operation":
				wrapped++
				if len(call.Args) != 1 {
					t.Errorf("%s: x25519Operation is given %d arguments", position, len(call.Args))
					return
				}
				lit, ok := call.Args[0].(*ast.FuncLit)
				if !ok || len(lit.Body.List) != 1 {
					t.Errorf("%s: x25519Operation is given something other than a function of one statement", position)
					return
				}
				ret, ok := lit.Body.List[0].(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					t.Errorf("%s: the function given to x25519Operation does not return one call", position)
					return
				}
				inner, ok := ret.Results[0].(*ast.CallExpr)
				if !ok || !slices.Contains(x25519Methods, calleeName(inner)) || calledInPackage(inner, "mldsa") || calledInPackage(inner, "ed25519") {
					t.Errorf("%s: the function given to x25519Operation returns something other than one X25519 call of crypto/ecdh", position)
				}
			case slices.Contains(x25519Methods, name) && !calledInPackage(call, "ed25519") && !calledInPackage(call, "mldsa"):
				// The call is the result of the return statement that is the
				// one statement of a function literal given to
				// x25519Operation. ed25519.GenerateKey is Ed25519's key
				// generation, which runs under the enforcement.
				if len(parents) < 4 {
					t.Errorf("%s: %s is called outside x25519Operation", position, name)
					return
				}
				outer, ok := parents[len(parents)-4].(*ast.CallExpr)
				if !ok || calleeName(outer) != "x25519Operation" {
					t.Errorf("%s: %s is called outside x25519Operation", position, name)
				}
			case name == "NewGCM" || name == "NewGCMWithNonceSize" || name == "NewGCMWithTagSize":
				t.Errorf("%s: the package makes an AES-GCM with %s, whose nonce the caller gives", position, name)
			}
		})
	}
	if withoutEnforcement != 1 || wrapped == 0 {
		t.Errorf("the package calls WithoutEnforcement %d times and x25519Operation %d times, want once and at least once", withoutEnforcement, wrapped)
	}
	// The other packages of the module make no X25519 call and run nothing
	// outside the enforcement.
	for _, dir := range []string{"prekey", "record", "internal/reference"} {
		for path, file := range parseSourceFiles(t, fset, dir, parser.ImportsOnly) {
			for _, spec := range file.Imports {
				if imported, _ := strconv.Unquote(spec.Path.Value); imported == "crypto/ecdh" || imported == "crypto/fips140" {
					t.Errorf("%s imports %s", path, imported)
				}
			}
		}
	}
}

// The documents say which security claims rest on algorithms FIPS 140-3
// approves and which do not. The identity's independent X25519 scalar enters
// DH1 and DH2 as section 7 writes them.
func TestFIPSDocumentsSayWhichClaimsRestOnApprovedAlgorithms(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	readSentence(t, "SPEC.md", spec, `DH1 = X25519\(IK_A\.x25519_private, SPK_B\.public\)`)
	readSentence(t, "SPEC.md", spec, `DH2 = X25519\(IK_B\.x25519_private, EK_A\.public\)`)
	readSentence(t, "SPEC.md", spec, `The frozen `+"`GOFIPS140=v1.0.0`"+` module has no ML-DSA and the construction MUST fail closed there, with no Ed25519-only fallback\.`)
	for _, p := range fipsParagraphs {
		if got := fipsParagraph(t, p.document, p.start, p.next); got != p.want {
			t.Errorf("the paragraph of %s beginning %q reads\n%q\nwant\n%q", p.document, p.start, got, p.want)
		}
	}
	readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"), fipsClaimsRule)
}

// fipsClaimsRule is the sentence of AGENTS.md that says where the FIPS 140-3
// claims are made, as a pattern.
const fipsClaimsRule = `The package's FIPS 140-3 claims are made only in the paragraphs that TestFIPSDocumentsSayWhichClaimsRestOnApprovedAlgorithms holds word for word: ` +
	`the "FIPS 140-3" section of doc\.go, the FIPS 140-3 paragraph of README\.md, and the paragraphs of SPEC\.md sections 7, 9 and 17 that the test names; ` +
	`any other document, and any code comment, refers to them and does not restate them, and a change to one of them changes the test with it, deliberately\. ` +
	`Saying where a nonce, an IV or a secret is drawn is not such a claim: a code comment or another document may say it\.`

// fipsParagraph returns the folded text of document from the one place
// start occurs up to the first next after it, without next: next is what
// follows the paragraph, the next heading or the beginning of the next
// paragraph, so a sentence added at the paragraph's end is part of what
// is returned.
func fipsParagraph(t *testing.T, document, start, next string) string {
	t.Helper()
	text := foldDocument(t, document)
	if n := strings.Count(text, start); n != 1 {
		t.Fatalf("%s holds %q %d times, want once", document, start, n)
	}
	from := strings.Index(text, start)
	to := strings.Index(text[from:], next)
	if to < 0 {
		t.Fatalf("%s holds no %q after %q", document, next, start)
	}
	return strings.TrimSpace(text[from : from+to])
}

// fipsParagraphs are the paragraphs that say what FIPS 140-3 approves and
// which claims rest on it, each as the documents read it, folded: the whole
// "FIPS 140-3" section of doc.go up to the next heading, README.md's
// paragraph up to its next heading, and SPEC.md's paragraphs each up to
// what follows it.
var fipsParagraphs = []struct{ document, start, next, want string }{
	{"doc.go", "# FIPS 140-3 ", "# Concurrency ",
		"# FIPS 140-3 A handshake, Session and Envelope use ML-DSA-87 (FIPS 204), ML-KEM-1024 (FIPS 203), Ed25519 (FIPS 186-5), SHA-384, SHA-512, HKDF-SHA-384 and AES-256-GCM, and X25519, which is not FIPS-approved. " +
			"The package assembles its composite signature, hybrid KDF and record derivations outside the module's validated-service boundary. " +
			"The hybrid key derivation follows NIST SP 800-227 section 4.6.2. " +
			"The package implements its HKDF and HMAC layouts over the module's SHA-384. " +
			"Only X25519 operations run inside crypto/fips140.WithoutEnforcement. " +
			"The frozen GOFIPS140=v1.0.0 module has no ML-DSA. " +
			"The package fails closed there and has no Ed25519-only fallback. " +
			"An ML-DSA-capable module such as v1.26.0 can execute the suite under GODEBUG=fips140=only. " +
			"The tests cover both that positive path and the v1.0.0 refusal. " +
			"Successful execution does not establish that the selected module revision is validated; a deployment making a validation claim must pin a Go patch release and module revision covered by the applicable certificate. " +
			"Through Go 1.27.4, GOFIPS140=certified selects v1.0.0, so the package fails closed there as well. " +
			"CMVP certificate #5581 covers the Go Cryptographic Module v1.26.0 built from lib/fips140/v1.26.0-cd900eea.zip, which the released toolchains through Go 1.27.4 do not ship: their v1.26.0 is a different archive. " +
			"A build that relies on that certificate must report GOFIPS140=v1.26.0-cd900eea in go version -m. " +
			"This package and protocol are not FIPS 140-3 validated. " +
			"Do not combine GODEBUG=cryptocustomrand=1 with fips140=only. " +
			"It explicitly asks Go to use the mutable crypto/rand.Reader for key generation where supported and is outside this package's FIPS randomness assumptions. " +
			"SPEC.md sections 7 and 17 give the exact algorithm boundary and the security claim attached to each component."},
	{"README.md", "## FIPS 140-3 ", "## Security model ",
		"## FIPS 140-3 ML-DSA-87, ML-KEM-1024, Ed25519, SHA-384, SHA-512, HKDF-SHA384 and AES-256-GCM are standardized algorithms available through Go's cryptographic module; X25519 is not FIPS-approved. " +
			"`ake` assembles its composite signature, hybrid KDF and record derivations outside the module's validated service boundary; it computes its HMAC and HKDF layouts itself over the module's SHA-384, outside the module's validated HMAC and HKDF services. " +
			"It runs only X25519 operations outside FIPS 140-only enforcement. " +
			"The ake-specific key exchange combines four X25519 shared secrets and one ML-KEM-1024 shared secret with HKDF-SHA384 in the form described by NIST SP 800-227 §4.6.2. " +
			"The resulting protocol is not itself FIPS validated. " +
			"The frozen `GOFIPS140=v1.0.0` module does not implement ML-DSA, so `ake` fails closed there and never falls back to Ed25519-only authentication. " +
			"An ML-DSA-capable module such as `v1.26.0` can execute the suite under `GODEBUG=fips140=only`; the tests cover both that positive path and the v1.0.0 refusal. " +
			"Successful execution is not evidence that the selected module revision is validated. " +
			"A deployment making a validation claim must pin a Go patch release and module revision covered by the applicable certificate. " +
			"Through Go 1.27.4, `GOFIPS140=certified` selects v1.0.0, so `ake` fails closed there as well. " +
			"CMVP certificate #5581 covers the Go Cryptographic Module v1.26.0 built from `lib/fips140/v1.26.0-cd900eea.zip`, which the released toolchains through Go 1.27.4 do not ship: their `v1.26.0` is a different archive. " +
			"A build that relies on that certificate must report `GOFIPS140=v1.26.0-cd900eea` in `go version -m`. " +
			"Do not combine `GODEBUG=cryptocustomrand=1` with FIPS 140-only mode. " +
			"It asks Go to use the mutable `crypto/rand.Reader` for key generation where supported and is outside this project's FIPS randomness assumptions. " +
			"SPEC §17 gives the algorithm-boundary and randomness details."},
	{"SPEC.md", "The derivation has the form of the key combiner of NIST SP 800-227", "An X25519 public value is canonical ",
		"The derivation has the form of the key combiner of NIST SP 800-227 [SP800-227] section 4.6.2, `K ← KDM((S1, …, St), other input)`. " +
			"The sentence that follows that section's equation (14) approves the use of that combiner for any `t > 1` when at least one `S_j`, for some `j`, is the shared secret of an approved KEM, so the approved one need not come first. " +
			"Here the shared secrets are `DH1` to `DH4` and `KEM_SS`, and `KEM_SS`, the last, is that of ML-KEM-1024 (FIPS 203); the combiner is the two-step one, whose extraction takes every shared secret as its input: HKDF-Extract over `IKM`, with `Info` as the other input of HKDF-Expand. " +
			"HKDF-SHA384 is approved; X25519 is not, and is the combiner's non-approved component. " +
			"The session key is not the output of an approved service of Go's validated cryptographic module: the FIPS 140-3 Implementation Guidance on key encapsulation mechanisms counts a hybrid scheme as an approved service only when the validated module itself implements the combiner, a predefined set of hybrid schemes and the order of their shared secrets, and for this handshake the implementation, not the module, concatenates the shared secrets and computes the fixed-output HKDF layout over the module's SHA-384, outside its validated HMAC and HKDF services. " +
			"ML-DSA-87 (FIPS 204), Ed25519 and SHA-512 are used by the composite signature. " +
			"The implementation runs each X25519 operation, the generation of an X25519 key among them, and nothing else, outside the enforcement of Go's FIPS 140-only mode (`crypto/fips140.WithoutEnforcement`), so a handshake completes in a process run with `GODEBUG=fips140=only` when the selected module provides ML-DSA. " +
			"Unless `GODEBUG=cryptocustomrand=1` is set, every key it generates draws its randomness from the generator of Go's cryptographic module, its SP 800-90A DRBG in FIPS mode; section 17 says where each value is drawn. " +
			"A process run with `GODEBUG=fips140=only` MUST NOT also set `cryptocustomrand=1` (section 17). " +
			"The frozen `GOFIPS140=v1.0.0` module has no ML-DSA and the construction MUST fail closed there, with no Ed25519-only fallback. " +
			"An ML-DSA-capable module such as `v1.26.0` can execute the construction in FIPS 140-only mode. " +
			"Successful execution establishes functionality, not that the particular module revision or this protocol is validated; a deployment making a validation claim MUST pin a Go patch release and module revision covered by the applicable certificate. " +
			"Through Go 1.27.4, `GOFIPS140=certified` selects v1.0.0, so the construction fails closed there as well. " +
			"CMVP certificate #5581 covers the Go Cryptographic Module v1.26.0 built from `lib/fips140/v1.26.0-cd900eea.zip`, which the released toolchains through Go 1.27.4 do not ship: their `v1.26.0` is a different archive. " +
			"A build that relies on that certificate MUST report `GOFIPS140=v1.26.0-cd900eea` in `go version -m`."},
	{"SPEC.md", "The nonce of a Session record is drawn by", "## 10. Record layer: Channel ",
		"The nonce of a Session record is drawn by Go's cryptographic module (its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise), never from `crypto/rand.Reader`: a Session seals with the AES-256-GCM of `cipher.NewGCMWithRandomNonce`, which generates the nonce and puts it before the ciphertext, and `Seal` returns the two apart, as the record carries them; `Open` joins them again. " +
			"The record on the wire is the one a GCM given that nonce by its caller makes. " +
			"FIPS 140-3 approves AES-GCM with IVs that the module generates inside itself from its approved DRBG, which it does in FIPS mode; an IV drawn from the operating system's generator, outside FIPS mode, has no such approval. " +
			"Go's FIPS 140-only mode refuses a GCM whose nonce the caller supplies. " +
			"This is not a FIPS 140-3 validation of this construction (section 7)."},
	{"SPEC.md", "- ML-DSA-87, Ed25519 and SHA-512 authenticate", "- Explicit initiator signatures remove deniability.",
		"- ML-DSA-87, Ed25519 and SHA-512 authenticate the prekeys and handshake. " +
			"ML-KEM-1024 and HKDF-SHA384 provide the post-quantum confidentiality route, with AES-256-GCM protecting the first record. " +
			"The classical route, forward secrecy from `DH4`, and the responder possession check from `DH2` use X25519, which is outside FIPS approval. " +
			"The implementation assembles the composite signature, concatenates the five shared secrets, and computes its HKDF and HMAC layouts over the module's SHA-384 outside the module's validated services. " +
			"The record layer computes its own ratchet and rekey derivations. " +
			"Sections 7 and 9 give the enforcement boundary and the conditions on the source of AES-GCM IVs. " +
			"Operating with FIPS 140-only enforcement does not validate the protocol."},
}

// parseSourceFiles parses the Go files of dir that are not tests, by path.
func parseSourceFiles(t *testing.T, fset *token.FileSet, dir string, mode parser.Mode) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		file, err := parser.ParseFile(fset, path, nil, mode)
		if err != nil {
			t.Fatal(err)
		}
		files[path] = file
	}
	return files
}

// calledInPackage reports whether call is a call of a function of the
// package imported under the name pkg, such as ed25519.GenerateKey.
func calledInPackage(call *ast.CallExpr, pkg string) bool {
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	return ok && ident.Name == pkg
}

// enclosingFunc returns the name of the declared function among parents, or
// "" when there is none.
func enclosingFunc(parents []ast.Node) string {
	for _, parent := range slices.Backward(parents) {
		if fn, ok := parent.(*ast.FuncDecl); ok {
			return fn.Name.Name
		}
	}
	return ""
}

// The code comments and the sentences of SPEC.md that say where a nonce, an
// IV, a seed or a secret is drawn read as written here, word for word: they
// say where it comes from in each mode and claim nothing of FIPS 140-3,
// which only the paragraphs fipsParagraphs holds do.
func TestDocumentsSayWhereNoncesAndSecretsAreDrawnWithoutAClaim(t *testing.T) {
	for _, s := range []struct{ document, pattern string }{
		{"session.go", `The nonce is drawn by Go's cryptographic module, as cipher\.NewGCMWithRandomNonce draws it ` +
			`\(from its SP 800-90A DRBG in FIPS mode, from the operating system's generator otherwise\), ` +
			`and not from crypto/rand\.Reader or another source this package or its caller supplies\.`},
		{"kem.go", `crypto/mlkem draws the seed from the generator of Go's cryptographic module ` +
			`\(its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise\); ` +
			`an assignment to crypto/rand\.Reader does not change where it comes from\.`},
		{"random.go", `systemRandom is the system's random source as crypto/rand\.Reader held it when the package was initialised: ` +
			`the operating system's generator, passed through Go's SP 800-90A DRBG in FIPS mode, unless something replaced it before then\.`},
		{"random.go", `A Session\.Seal nonce, and so an Envelope's, does not come from here: the AES-GCM of cipher\.NewGCMWithRandomNonce ` +
			`draws it inside Go's cryptographic module, from the module's own generator ` +
			`\(its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise\), which does not consult crypto/rand\.Reader\.`},
		{"SPEC.md", regexp.QuoteMeta("Go's cryptographic module draws every key, each production ML-DSA signature's hedging randomness, " +
			"each ML-KEM encapsulation's randomness and each AES-GCM record's nonce from its own generator " +
			"(its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise).")},
		{"SPEC.md", regexp.QuoteMeta("Under `GODEBUG=cryptocustomrand=1`, `crypto/ed25519` and `crypto/ecdh` read the current " +
			"`crypto/rand.Reader` for key generation subject to FIPS enforcement.")},
		{"SPEC.md", "A Link's timer jitter comes from `LinkOptions\\.Rand` when it is given and supplies the eight bytes a draw takes " +
			"with no error, or with `io\\.EOF` itself on the final read; otherwise it comes from that captured reader\\. " +
			"FIPS 140-only mode checks none of these public values\\."},
		{"SPEC.md", regexp.QuoteMeta("A process run with `GODEBUG=fips140=only` MUST NOT also run with `cryptocustomrand=1`. " +
			"In this combination X25519 key generation uses `crypto/rand.Reader` outside enforcement and Go 1.27 refuses Ed25519 key generation with a replacement reader.")},
		{"random.go", `The package draws two kinds of public transaction metadata from it: the 16 bytes of each one-time prekey identifier and the 32 bytes of each statement-key creation identifier\. Neither value keys anything\.`},
		{"SPEC.md", "The IV is generated inside the cryptographic module that performs the encryption: " +
			"the Go package seals with `cipher\\.NewGCMWithRandomNonce`, whose IV is drawn by Go's cryptographic module " +
			"\\(its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise\\), never from `crypto/rand\\.Reader`, " +
			"as a Session record's nonce is drawn; section 9 says which IVs are approved\\. Open takes the IV"},
	} {
		readSentence(t, s.document, foldDocument(t, s.document), s.pattern)
	}
}
