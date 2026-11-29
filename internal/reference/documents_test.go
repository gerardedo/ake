// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// The documents tell a port of Delivery what it takes besides delivery.go,
// and what they name is what the package has: of the names this package
// declares at the top level of its other files, delivery.go refers to one,
// readSystemRandom in random.go; of the methods of Delivery, one is
// declared outside delivery.go, Format, which calls writeName and no other
// function of the package, declared in the same file. doc.go and the README
// name each with its file.
func TestDeliveryPortTakesWhatTheDocumentsName(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// declaredIn maps each name declared at the top level of a file other
	// than delivery.go to that file; methodIn maps each method of Delivery
	// declared there to that file, and calls to the functions its body calls
	// by a name alone.
	declaredIn, methodIn, calls := map[string]string{}, map[string]string{}, map[string][]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "delivery.go" {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					declaredIn[d.Name.Name] = name
					continue
				}
				receiver := d.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				if id, ok := receiver.(*ast.Ident); !ok || id.Name != "Delivery" {
					continue
				}
				methodIn[d.Name.Name] = name
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if call, ok := n.(*ast.CallExpr); ok {
						if fn, ok := call.Fun.(*ast.Ident); ok {
							calls[d.Name.Name] = append(calls[d.Name.Name], fn.Name)
						}
					}
					return true
				})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						declaredIn[s.Name.Name] = name
					case *ast.ValueSpec:
						for _, n := range s.Names {
							declaredIn[n.Name] = name
						}
					}
				}
			}
		}
	}
	f, err := parser.ParseFile(fset, "delivery.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	// A name delivery.go declares itself, at any level, is its own where it
	// is used; a selected name or the key of a composite literal names a
	// field or a method, not a declaration of the package.
	own, notReferences, used := map[string]bool{}, map[*ast.Ident]bool{}, map[string]bool{}
	declare := func(ids ...*ast.Ident) {
		for _, id := range ids {
			own[id.Name] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			notReferences[n.Sel] = true
		case *ast.CompositeLit:
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						notReferences[id] = true
					}
				}
			}
		case *ast.FuncDecl:
			declare(n.Name)
		case *ast.TypeSpec:
			declare(n.Name)
		case *ast.ValueSpec:
			declare(n.Names...)
		case *ast.Field:
			declare(n.Names...)
		case *ast.LabeledStmt:
			declare(n.Label)
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, e := range n.Lhs {
					if id, ok := e.(*ast.Ident); ok {
						declare(id)
					}
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				for _, e := range []ast.Expr{n.Key, n.Value} {
					if id, ok := e.(*ast.Ident); ok {
						declare(id)
					}
				}
			}
		case *ast.Ident:
			if !notReferences[n] {
				used[n.Name] = true
			}
		}
		return true
	})
	var helpers []string
	for name := range used {
		if _, ok := declaredIn[name]; ok && !own[name] {
			helpers = append(helpers, name)
		}
	}
	slices.Sort(helpers)
	if !slices.Equal(helpers, []string{"readSystemRandom"}) {
		t.Fatalf("delivery.go refers to %v of the package's other files, want readSystemRandom alone", helpers)
	}
	methods := slices.Sorted(maps.Keys(methodIn))
	if !slices.Equal(methods, []string{"Format"}) {
		t.Fatalf("the methods of Delivery declared outside delivery.go are %v, want Format alone", methods)
	}
	var called []string
	for _, name := range calls["Format"] {
		if _, ok := declaredIn[name]; ok && !slices.Contains(called, name) {
			called = append(called, name)
		}
	}
	if !slices.Equal(called, []string{"writeName"}) || declaredIn["writeName"] != methodIn["Format"] {
		t.Fatalf("Delivery's Format, in %s, calls %v of the package, want writeName alone, in the same file (it is in %s)", methodIn["Format"], called, declaredIn["writeName"])
	}
	file, text := declaredIn["readSystemRandom"], methodIn["Format"]
	for _, c := range []struct{ document, sentence string }{
		{"doc.go", "A port takes delivery.go and two things from outside it: readSystemRandom (" + file + "), with which each new Delivery draws its stream identifier from crypto/rand.Reader as the package found it when it was initialised, " +
			"and Delivery's Format method with the writeName it calls (" + text + "), with which fmt prints a Delivery as its name alone. " +
			"A port without the second prints, with fmt, the fields of a Delivery, its stream identifiers, counters and timers among them, though not its messages."},
		{"README.md", "A port takes `delivery.go` and two things from outside it: `readSystemRandom` (`" + file + "`), with which each new `Delivery` draws its stream identifier from `crypto/rand.Reader` as the package found it when it was initialised, " +
			"and `Delivery`'s `Format` method with the `writeName` it calls (`" + text + "`), with which `fmt` prints a `Delivery` as its name alone. " +
			"A port without the second prints, with `fmt`, the fields of a `Delivery`, its stream identifiers, counters and timers among them, though not its messages."},
	} {
		if !strings.Contains(foldedDocument(t, c.document), c.sentence) {
			t.Errorf("%s does not state: %s", c.document, c.sentence)
		}
	}
}

// The README names the call with which a DriverLink rekeys, StartRekey, and
// the mark and the function with which the responder tells a rekey from a
// rebuild.
func TestReadmeNamesTheCallThatRekeysADriverLink(t *testing.T) {
	const sentence = "- `StartRekey` performs a handshake marked `record.PurposeRekey`. The responder reads the mark with `record.OpenHandshakePurpose` and either adds the handshake to its Driver or builds a new Driver, so it never mistakes a rebuild for a rekey."
	if !strings.Contains(foldedDocument(t, "README.md"), sentence) {
		t.Errorf("README.md does not state: %s", sentence)
	}
	if _, ok := reflect.TypeFor[*DriverLink]().MethodByName("StartRekey"); !ok {
		t.Error("DriverLink has no method StartRekey, which the README names")
	}
	// The README's mark and function are the record package's.
	_, _ = record.PurposeRekey, record.OpenHandshakePurpose
}

// The README states how long Party retains a PendingSession, how many it
// retains, and how many of them one trusted identity may hold, with the
// figures Party uses.
func TestReadmeStatesTheLimitsOfTheRetainedPendingSessions(t *testing.T) {
	words := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}
	minutes := int(pendingHandshakeTTL / time.Minute)
	if pendingHandshakeTTL%time.Minute != 0 || minutes >= len(words) || pendingHandshakePerPeerLimit >= len(words) {
		t.Fatalf("a lifetime of %v and %d entries for one identity: want whole minutes and figures the README writes as words up to ten",
			pendingHandshakeTTL, pendingHandshakePerPeerLimit)
	}
	sentence := "The reference retains the resulting `PendingSession` for " + words[minutes] + " minutes in a " +
		strconv.Itoa(pendingHandshakeLimit) + "-entry cache keyed by the initial message's authenticated content digest, " +
		"which excludes the randomized composite-signature witness, with at most " +
		words[pendingHandshakePerPeerLimit] + " entries for one trusted identity."
	if !strings.Contains(foldedDocument(t, "README.md"), sentence) {
		t.Errorf("README.md does not state: %s", sentence)
	}
}
