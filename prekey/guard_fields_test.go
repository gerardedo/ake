// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Every exported struct of this package that has an exported field begins
// with a blank field of no size. A composite literal of one therefore
// compiles in another package only with its fields named, and a field can
// be added without breaking a caller. The structs are found in the source
// of the package, so one declared without the field fails here; the
// package documentation lists exactly them, and the documentation of each
// that is stored says that a literal names its fields.
func TestExportedStructsBeginWithABlankField(t *testing.T) {
	fold := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.HasSuffix(path, ".go") {
			var comment []string
			for _, line := range strings.Split(text, "\n") {
				if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
					comment = append(comment, rest)
				}
			}
			text = strings.Join(comment, "\n")
		}
		return strings.Join(strings.Fields(text), " ")
	}

	var names []string
	source := fold("manager.go")
	for _, value := range []any{
		PrivateEpoch{}, PrivateOneTimePreKey{}, PrivateReplenishment{}, PublicEpoch{}, RestoreState{},
	} {
		typ := reflect.TypeOf(value)
		names = append(names, typ.Name())
		if typ.NumField() < 2 {
			t.Errorf("%s has no field behind a blank one", typ.Name())
			continue
		}
		first := typ.Field(0)
		if first.Name != "_" || first.Type != reflect.TypeOf(struct{}{}) {
			t.Errorf("%s begins with the field %s %s, want _ struct{}: without it an unkeyed literal of the type compiles in another package", typ.Name(), first.Name, first.Type)
		}
		if typ.Field(1).Offset != 0 {
			t.Errorf("the first field of %s takes room", typ.Name())
		}
		for i := 1; i < typ.NumField(); i++ {
			if field := typ.Field(i); !field.IsExported() {
				t.Errorf("%s.%s is not exported: the type is one a caller builds field by field", typ.Name(), field.Name)
			}
		}
		if typ.Name() == "RestoreState" {
			// A RestoreState is not a stored value and is built once, at
			// start-up; its documentation is about what it holds.
			continue
		}
		if !strings.Contains(source, "A composite literal of "+typ.Name()+" must name its fields") {
			t.Errorf("the documentation of %s does not say that a composite literal of it must name its fields", typ.Name())
		}
	}

	slices.Sort(names)
	if declared := structsWithExportedFields(t); !slices.Equal(declared, names) {
		t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, names)
	}

	_, rest, found := strings.Cut(fold("doc.go"), "exported struct that has an exported field begins with a blank field")
	_, rest, foundList := strings.Cut(rest, "Those structs are ")
	list, _, foundEnd := strings.Cut(rest, ". The blank field")
	if !found || !foundList || !foundEnd {
		t.Fatal("doc.go does not state the rule of the blank field and the structs it covers")
	}
	listed := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
	listed = slices.DeleteFunc(listed, func(word string) bool { return word == "and" })
	slices.Sort(listed)
	if !slices.Equal(listed, names) {
		t.Errorf("doc.go lists %v as beginning with a blank field, and the package declares %v", listed, names)
	}
}

// structsWithExportedFields returns, sorted, the names of the exported
// struct types with at least one exported field that the source of this
// package declares, test files aside. It reports each of them that does not
// begin with the field _ struct{}.
func structsWithExportedFields(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// A field can be named from another package when one of its names is
	// exported or it embeds an exported type.
	exported := func(field *ast.Field) bool {
		if len(field.Names) > 0 {
			return slices.ContainsFunc(field.Names, (*ast.Ident).IsExported)
		}
		embedded := field.Type
		for {
			switch inner := embedded.(type) {
			case *ast.StarExpr:
				embedded = inner.X
			case *ast.IndexExpr:
				embedded = inner.X
			case *ast.IndexListExpr:
				embedded = inner.X
			case *ast.SelectorExpr:
				return inner.Sel.IsExported()
			case *ast.Ident:
				return inner.IsExported()
			default:
				return false
			}
		}
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			general, isGeneral := decl.(*ast.GenDecl)
			if !isGeneral || general.Tok != token.TYPE {
				continue
			}
			for _, spec := range general.Specs {
				declared := spec.(*ast.TypeSpec)
				structure, isStruct := declared.Type.(*ast.StructType)
				if !isStruct || !declared.Name.IsExported() {
					continue
				}
				fields := structure.Fields.List
				if !slices.ContainsFunc(fields, exported) {
					continue
				}
				names = append(names, declared.Name.Name)
				blank, isEmptyStruct := fields[0].Type.(*ast.StructType)
				if len(fields[0].Names) != 1 || fields[0].Names[0].Name != "_" || !isEmptyStruct || len(blank.Fields.List) != 0 {
					t.Errorf("%s in %s has an exported field and does not begin with _ struct{}: an unkeyed literal of it compiles in another package", declared.Name.Name, name)
				}
			}
		}
	}
	slices.Sort(names)
	return names
}
