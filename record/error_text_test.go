// SPDX-License-Identifier: Apache-2.0

package record

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every error text this package builds has one of two shapes, wherever it
// is built, the same two as in the ake package and the prekey package. An
// error that adds context to an error of the module reads sentinel first:
// its format is "%w: " and the context, and the wrapped value is a sentinel
// of this package or of ake, or an error on its way up, so the package
// prefix stands once, at the head. Every other text starts with the package
// prefix itself, and when it wraps an error from outside the module it does
// so last. A text that puts context before a sentinel, or that carries no
// prefix, fails here in whichever function it is written.
func TestEveryErrorTextReadsSentinelOrPrefixFirst(t *testing.T) {
	const prefix = "ake/record: "
	isSentinel := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.Ident:
			return strings.HasPrefix(e.Name, "Err")
		case *ast.SelectorExpr:
			qualifier, ok := e.X.(*ast.Ident)
			return ok && qualifier.Name == "ake" && strings.HasPrefix(e.Sel.Name, "Err")
		}
		return false
	}
	isCall := func(call *ast.CallExpr, pkg, name string) bool {
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != name {
			return false
		}
		qualifier, ok := selector.X.(*ast.Ident)
		return ok && qualifier.Name == pkg
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 || (!isCall(call, "fmt", "Errorf") && !isCall(call, "errors", "New")) {
				return true
			}
			at := fset.Position(call.Pos())
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Errorf("%s: the error text is not a string literal, so its shape cannot be held", at)
				return true
			}
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			wraps := strings.Count(text, "%w")
			switch {
			case strings.HasPrefix(text, "%w: "):
				if wraps != 1 || strings.Contains(text, "ake:") || strings.Contains(text, "ake/record:") {
					t.Errorf("%s: %q wraps more than its sentinel or repeats the package prefix", at, text)
				}
				if _, onItsWayUp := call.Args[1].(*ast.Ident); !isSentinel(call.Args[1]) && !onItsWayUp {
					t.Errorf("%s: %q does not begin with a sentinel or an error being returned", at, text)
				}
			case strings.HasPrefix(text, prefix):
				if wraps > 1 || (wraps == 1 && !strings.HasSuffix(text, ": %w")) {
					t.Errorf("%s: %q does not wrap its cause last", at, text)
				}
				if wraps == 1 && isSentinel(call.Args[len(call.Args)-1]) {
					t.Errorf("%s: %q puts context before a sentinel of the module; write the sentinel first, as \"%%w: context\"", at, text)
				}
			default:
				t.Errorf("%s: %q begins neither with its sentinel (\"%%w: \") nor with the package prefix %q", at, text, prefix)
			}
			return true
		})
	}
	if checked < 50 {
		t.Fatalf("only %d error texts were found: the search does not read the package", checked)
	}
}
