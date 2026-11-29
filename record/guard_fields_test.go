// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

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

// Every exported struct of this package that has an exported field begins
// with a blank field of no size. A composite literal of one therefore
// compiles in another package only with its fields named, and a field can
// be added without breaking a caller. The structs are found in the source
// of the package, so one declared without the field fails here.
func TestExportedStructsBeginWithABlankField(t *testing.T) {
	var names []string
	defer func() {
		slices.Sort(names)
		if declared := structsWithExportedFields(t); !slices.Equal(declared, names) {
			t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, names)
		}
	}()
	for _, value := range []any{
		ChannelOptions{}, RekeyConfirmation{}, DriverOptions{}, DriverOutput{},
		LinkOptions{}, LinkOutput{}, LinkStatus{}, RecordPosition{},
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
	}
}

// The blank first field of a RekeyConfirmation changes nothing a caller
// stores or sends: the value takes the room of its three fields, compares
// with ==, and passes through Marshal, encoding/json and encoding/gob with
// the encodings its three fields alone give.
func TestRekeyConfirmationBlankFieldIsNotEncoded(t *testing.T) {
	want := RekeyConfirmation{Epoch: 0x01020304, Attempt: 0x05060708}
	for i := range want.Tag {
		want.Tag[i] = byte(0xa0 + i)
	}
	if size := reflect.TypeOf(want).Size(); size != RekeyConfirmationSize {
		t.Errorf("a RekeyConfirmation takes %d bytes, want the %d of its fields", size, RekeyConfirmationSize)
	}
	if want != (RekeyConfirmation{Epoch: want.Epoch, Attempt: want.Attempt, Tag: want.Tag}) {
		t.Error("two RekeyConfirmations with the same fields are not equal")
	}

	// The same three fields without the blank one, which every encoding
	// writes alike.
	type plain struct {
		Epoch   uint32
		Attempt uint32
		Tag     ConfirmationTag
	}
	bare := plain{Epoch: want.Epoch, Attempt: want.Attempt, Tag: want.Tag}

	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if bareRaw, err := json.Marshal(bare); err != nil || !bytes.Equal(raw, bareRaw) {
		t.Errorf("encoding/json writes a RekeyConfirmation as %s, and its three fields alone as %s (%v)", raw, bareRaw, err)
	}
	var fromJSON RekeyConfirmation
	if err := json.Unmarshal(raw, &fromJSON); err != nil || fromJSON != want {
		t.Errorf("a RekeyConfirmation read back from %s: %+v, %v", raw, fromJSON, err)
	}

	// A gob stream names the type it carries, so the two are compared by
	// what each decodes into the other.
	var stream bytes.Buffer
	if err := gob.NewEncoder(&stream).Encode(want); err != nil {
		t.Fatal(err)
	}
	var fromGob RekeyConfirmation
	if err := gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&fromGob); err != nil || fromGob != want {
		t.Errorf("a RekeyConfirmation read back from gob: %+v, %v", fromGob, err)
	}
	var asBare plain
	if err := gob.NewDecoder(bytes.NewReader(stream.Bytes())).Decode(&asBare); err != nil || asBare != bare {
		t.Errorf("the gob encoding of a RekeyConfirmation read as its three fields alone: %+v, %v", asBare, err)
	}
	stream.Reset()
	if err := gob.NewEncoder(&stream).Encode(bare); err != nil {
		t.Fatal(err)
	}
	fromGob = RekeyConfirmation{}
	if err := gob.NewDecoder(&stream).Decode(&fromGob); err != nil || fromGob != want {
		t.Errorf("the gob encoding of the three fields alone read as a RekeyConfirmation: %+v, %v", fromGob, err)
	}
}
