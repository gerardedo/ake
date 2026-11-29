// SPDX-License-Identifier: Apache-2.0

package record

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The options refusal that route makes erases the refusal secret and the
// root of the refused handshake's channel: the material it takes from the
// Session for the refusal goes to refusalFrame and to nothing else, and
// refusalFrame erases it however it returns
// (TestLinkErasesTheChannelItGivesUpAndTheRefusalSecret). A refusal built
// in route from that material, or another use of it there, leaves the
// secrets in route's own copy, which nothing then clears.
func TestLinkOptionsRefusalHandsItsMaterialOnlyToRefusalFrame(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "link.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var route *ast.FuncDecl
	for _, decl := range file.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Name.Name == "route" && f.Recv != nil {
			route = f
		}
	}
	if route == nil {
		t.Fatal("link.go declares no method route")
	}
	// consumed reports the name of the material an if statement's
	// initialization has linkseam.Consume write, through its second
	// argument, &name, if it does, and that argument.
	consumed := func(s *ast.IfStmt) (string, *ast.Ident) {
		assign, ok := s.Init.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 {
			return "", nil
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return "", nil
		}
		fun, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return "", nil
		}
		if x, ok := fun.X.(*ast.Ident); !ok || x.Name != "linkseam" || fun.Sel.Name != "Consume" {
			return "", nil
		}
		if u, ok := call.Args[1].(*ast.UnaryExpr); ok && u.Op == token.AND {
			if name, ok := u.X.(*ast.Ident); ok {
				return name.Name, name
			}
		}
		return "", nil
	}
	// declared reports whether id is a name a var declaration in route
	// declares.
	declared := func(id *ast.Ident) bool {
		found := false
		ast.Inspect(route.Body, func(n ast.Node) bool {
			if spec, ok := n.(*ast.ValueSpec); ok {
				for _, name := range spec.Names {
					found = found || name == id
				}
			}
			return true
		})
		return found
	}
	refusals := 0
	ast.Inspect(route.Body, func(n ast.Node) bool {
		s, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		name, written := consumed(s)
		if name == "" {
			return true
		}
		// Every use of the material in route, its declaration and the
		// argument through which linkseam.Consume writes it aside, is &name
		// as an argument of refusalFrame in the statement's body.
		handed := map[*ast.Ident]bool{written: true}
		ast.Inspect(s.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if fun, ok := call.Fun.(*ast.Ident); !ok || fun.Name != "refusalFrame" {
				return true
			}
			for _, arg := range call.Args {
				if u, ok := arg.(*ast.UnaryExpr); ok && u.Op == token.AND {
					if id, ok := u.X.(*ast.Ident); ok && id.Name == name {
						handed[id] = true
						refusals++
					}
				}
			}
			return true
		})
		if len(handed) == 1 {
			// Not the refusal: this material is handed to no refusalFrame,
			// and makes the channel of a candidate.
			return true
		}
		ast.Inspect(route.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == name && !handed[id] && !declared(id) {
				t.Errorf("route uses the material of an options refusal, %s, other than by handing it to refusalFrame, at offset %d of link.go", name, id.Pos())
			}
			return true
		})
		return true
	})
	if refusals != 1 {
		t.Errorf("route hands the material of an options refusal to refusalFrame %d times, want once", refusals)
	}
}
