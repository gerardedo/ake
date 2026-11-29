// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// skipInShortMode skips t when go test runs with -short, for the reason
// why behind shortSkipPrefix. It is the one way a test of this package
// skips under -short, as TestTestsUseShortModeAsDocumented requires.
func skipInShortMode(t testing.TB, why string) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipped under -short: " + why)
	}
}

// shortSkipHelper is the name of the one function of a package's tests that
// skips a test under -short.
const shortSkipHelper = "skipInShortMode"

// shortSkipPrefix begins the reason of every skip under -short: the helper
// of each package puts it before the reason it is given, and the ci
// workflow counts the skips of a verbose short run by it.
const shortSkipPrefix = "skipped under -short: "

// calleeName returns the name a call is made by: the function's, or the
// method's after the selector.
func calleeName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

// walkWithParents calls visit for every node under root with the nodes
// that hold it, outermost first.
func walkWithParents(root ast.Node, visit func(n ast.Node, parents []ast.Node)) {
	var stack []ast.Node
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		visit(n, stack)
		stack = append(stack, n)
		return true
	})
}

// shortRule checks the helper of one folder and counts the tests it skips.
type shortRule struct {
	fset *token.FileSet
	// files are the Go files of the folder, by path.
	files map[string]*ast.File
	// broken is what breaks the rule, each with its place.
	broken []string
	// skipped are the tests that call the helper.
	skipped []skippedTest
	// helper is the helper, by the file that declares it.
	helper map[string]*ast.FuncDecl
}

// skippedTest is a test that the helper skips under -short, with the
// build constraint of its file, nil for a file built everywhere.
type skippedTest struct {
	name       string
	constraint constraint.Expr
}

// buildConstraint returns the //go:build constraint of file, nil where it
// has none.
func buildConstraint(file *ast.File) (constraint.Expr, error) {
	for _, group := range file.Comments {
		if group.Pos() >= file.Package {
			break
		}
		for _, comment := range group.List {
			if constraint.IsGoBuild(comment.Text) {
				return constraint.Parse(comment.Text)
			}
		}
	}
	return nil, nil
}

// newShortRule returns a rule with nothing read yet.
func newShortRule(fset *token.FileSet) *shortRule {
	return &shortRule{fset: fset, files: map[string]*ast.File{}, helper: map[string]*ast.FuncDecl{}}
}

// refuse records what breaks the rule at pos.
func (r *shortRule) refuse(pos token.Pos, format string, args ...any) {
	r.broken = append(r.broken, r.fset.Position(pos).String()+": "+fmt.Sprintf(format, args...))
}

// check applies the rule to the folder.
func (r *shortRule) check() {
	for path, file := range r.files {
		test := strings.HasSuffix(path, "_test.go")
		built, err := buildConstraint(file)
		if err != nil {
			r.refuse(file.Package, "%v", err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if fn.Name.Name == shortSkipHelper && fn.Recv == nil {
				r.checkHelper(path, fn)
				continue
			}
			// A test is counted by the calls of the helper in its own body,
			// so a call anywhere else, which skips whatever test reaches it,
			// is refused.
			isTest := test && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test")
			walkWithParents(fn.Body, func(n ast.Node, parents []ast.Node) {
				call, ok := n.(*ast.CallExpr)
				if !ok || calleeName(call) != shortSkipHelper || len(parents) == 0 {
					return
				}
				stmt, ok := parents[len(parents)-1].(*ast.ExprStmt)
				if !isTest || !ok || len(parents) != 2 || !slices.Contains(fn.Body.List, ast.Stmt(stmt)) {
					r.refuse(call.Pos(), "%s is called other than as a statement of a test's own body", shortSkipHelper)
					return
				}
				r.skipped = append(r.skipped, skippedTest{name: fn.Name.Name, constraint: built})
			})
		}
	}
	if len(r.skipped) > 0 && len(r.helper) != 1 {
		r.refuse(token.NoPos, "the folder declares %s %d times, want once", shortSkipHelper, len(r.helper))
	}
}

// shortSkipHelperSource is the helper as each package declares it, without
// its documentation: the reason of every skip it makes begins with
// shortSkipPrefix.
const shortSkipHelperSource = `func skipInShortMode(t testing.TB, why string) {
	t.Helper()
	if testing.Short() {
		t.Skip(` + "\"" + shortSkipPrefix + "\"" + ` + why)
	}
}`

// checkHelper requires the helper to be declared in a test file as
// shortSkipHelperSource.
func (r *shortRule) checkHelper(path string, fn *ast.FuncDecl) {
	r.helper[path] = fn
	declared := *fn
	declared.Doc = nil
	var source strings.Builder
	if err := printer.Fprint(&source, r.fset, &declared); err != nil {
		r.refuse(fn.Pos(), "%v", err)
		return
	}
	if !strings.HasSuffix(path, "_test.go") || source.String() != shortSkipHelperSource {
		r.refuse(fn.Pos(), "%s is not declared in a test file as\n%s", shortSkipHelper, shortSkipHelperSource)
	}
}

// shortSkippers applies the rule AGENTS.md states for -short to every
// folder of the repository, the conformance module included, and
// returns the tests that the helper skips under -short, by folder, and
// what breaks the rule.
func shortSkippers(t *testing.T) (map[string][]skippedTest, []string) {
	t.Helper()
	folders := map[string]*shortRule{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if file != "." && (entry.Name() == "testdata" || strings.HasPrefix(entry.Name(), ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") {
			return nil
		}
		parsed, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(file))
		if folders[dir] == nil {
			folders[dir] = newShortRule(fset)
		}
		folders[dir].files[file] = parsed
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	skippers := map[string][]skippedTest{}
	var broken []string
	for dir, r := range folders {
		r.check()
		if len(r.skipped) > 0 {
			skippers[dir] = r.skipped
		}
		broken = append(broken, r.broken...)
	}
	slices.Sort(broken)
	return skippers, broken
}

// shortRuleDocuments are the documents that state the rule for -short and
// count the tests it skips, AGENTS.md alone, as the tests read them: their
// words with every run of white space folded into one space, and without
// the backquotes Markdown marks code with.
func shortRuleDocuments(t *testing.T) map[string]string {
	t.Helper()
	documents := map[string]string{}
	for _, name := range []string{"AGENTS.md"} {
		documents[name] = strings.ReplaceAll(foldDocument(t, name), "`", "")
	}
	return documents
}

// shortRuleSentence is how AGENTS.md states the rule for -short.
const shortRuleSentence = "A test skips itself under -short only through the helper skipInShortMode of its package, " +
	"called as a statement of its own body, whose reason begins with \"skipped under -short: \". " +
	"A test may also cut its work under -short, with smaller sizes or a return once part of it is done: that is not a skip."

// A test skips itself under -short only through the helper skipInShortMode
// of its package, which every package that skips declares once, in a test
// file, in the one form shortSkipHelperSource gives, and which is called
// only as a statement of a test's own body, so that the tests it skips are
// counted by its callers. Whether a test skips in some other way is not
// read from the source: the step of the ci workflow that
// TestDocumentsCountTheTestsThatShortSkips reads counts the skips of a
// verbose short run and their reasons. AGENTS.md states the rule.
func TestTestsUseShortModeAsDocumented(t *testing.T) {
	_, broken := shortSkippers(t)
	for _, b := range broken {
		t.Error(b)
	}
	for name, text := range shortRuleDocuments(t) {
		if !strings.Contains(text, shortRuleSentence) {
			t.Errorf("%s does not state the rule for -short in the form this test reads: %s", name, shortRuleSentence)
		}
	}
}

// AGENTS.md says how many tests -short skips, and in which
// packages, as one count for every release go.mod allows: each of those
// tests is built on the oldest of them. The ci workflow runs the short
// suite verbosely on one release line and requires as many skips, each
// with the reason of the helper, as the callers of the helper built on
// that line. Those tests run only in the full run, which is not under the
// race detector and not in the step that sets GOEXPERIMENT=jsonv2. A test
// that comes to skip under -short, or stops, fails here until the
// documents and the step say so.
func TestDocumentsCountTheTestsThatShortSkips(t *testing.T) {
	skippers, _ := shortSkippers(t)
	for dir, skipped := range skippers {
		for _, s := range skipped {
			built := "everywhere"
			if s.constraint != nil {
				built = "with " + s.constraint.String()
			}
			t.Logf("-short skips %s in %s, built %s", s.name, dir, built)
		}
	}
	release, _ := goVersions(t)
	oldest, err := strconv.Atoi(strings.TrimPrefix(release, "1."))
	if err != nil {
		t.Fatalf("go.mod requires Go %s, which is not of the form 1.N", release)
	}
	// builtOn returns how many of the skipped tests are built with Go
	// 1.minor; a constraint of anything but releases is not counted here.
	builtOn := func(minor int) int {
		n := 0
		for _, skipped := range skippers {
			for _, s := range skipped {
				if s.constraint == nil || s.constraint.Eval(func(tag string) bool {
					version, isRelease := strings.CutPrefix(tag, "go1.")
					release, err := strconv.Atoi(version)
					if !isRelease || err != nil {
						t.Fatalf("%s is skipped in a file built with the tag %s, and this test counts files constrained by releases alone", s.name, tag)
					}
					return release <= minor
				}) {
					n++
				}
			}
		}
		return n
	}
	words := map[int]string{0: "no", 1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine", 10: "ten"}
	word := func(n int) string {
		w, found := words[n]
		if !found {
			t.Fatalf("-short skips %d tests, and this test has no word for that number", n)
		}
		return w
	}
	count := func(dirs ...string) string {
		n := 0
		for _, dir := range dirs {
			n += len(skippers[dir])
		}
		return word(n)
	}
	for dir, skipped := range skippers {
		if !slices.Contains([]string{".", "prekey", "internal/reference"}, dir) {
			t.Errorf("-short skips %v in %s, a package AGENTS.md does not name among those it skips tests in", skipped, dir)
		}
	}
	all := count(".", "prekey", "internal/reference")
	if onOldest := builtOn(oldest); word(onOldest) != all {
		t.Errorf("-short skips %s tests, and %s of them are built on Go %s, the oldest release go.mod allows: the documents give one count for every release", all, word(onOldest), release)
	}
	for name, text := range shortRuleDocuments(t) {
		said := regexp.MustCompile(`-short skips (\w+) tests, which run only in the full run: (\w+) in the root package and (\w+) in package prekey, ` +
			`which write dumps of the heap, and (\w+) in internal/reference, which measure a Delivery over long traffic\. ` +
			`A test skips`).FindStringSubmatch(text)
		if said == nil {
			t.Errorf("%s does not say which tests -short skips in the form this test reads", name)
			continue
		}
		for i, want := range []string{all, count("."), count("prekey"), count("internal/reference")} {
			if said[i+1] != want {
				t.Errorf("%s says %q where the tests give %q, in %q", name, said[i+1], want, said[0])
			}
		}
	}
	workflow, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const name = "test (short skips)"
	_, body, found := strings.Cut(string(workflow), "- name: "+name+"\n")
	if !found {
		t.Fatalf("the ci workflow has no step %q", name)
	}
	body, _, _ = strings.Cut(body, "- name: ")
	// The step counts the lines of a verbose short run of the whole module
	// that report a skip, and the lines that give the helper's reason, and
	// requires the same number of both. It turns the Python cross-check on,
	// which skips without it. The run's output reaches the log through tee,
	// and the bash shell fails the step when go test fails before tee.
	step := regexp.MustCompile(`^\s+if: matrix\.go == '1\.(\d+)'\n\s+env:\n\s+AKE_CROSSCHECK: "1"\n\s+shell: bash\n\s+run: \|\n` +
		`\s+go test -short -count=1 -v \./\.\.\. \| tee "\$RUNNER_TEMP/short\.txt"\n` +
		`\s+skips=\$\(grep -c -e '--- SKIP: ' "\$RUNNER_TEMP/short\.txt" \|\| true\)\n` +
		`\s+reasons=\$\(grep -c -e ': ` + regexp.QuoteMeta(shortSkipPrefix) + `' "\$RUNNER_TEMP/short\.txt" \|\| true\)\n` +
		`\s+echo "[^"\n]*"\n` +
		`\s+test "\$skips" -eq (\d+) && test "\$reasons" -eq (\d+)\n`).FindStringSubmatch(body)
	if step == nil {
		t.Fatalf("the step %q of the ci workflow does not count the skips of a verbose short run in the form this test reads: %q", name, body)
	}
	minor, _ := strconv.Atoi(step[1])
	want := strconv.Itoa(builtOn(minor))
	if step[2] != want || step[3] != want {
		t.Errorf("the step %q requires %s skips and %s reasons on Go 1.%d, where -short skips %s tests", name, step[2], step[3], minor, want)
	}
}
