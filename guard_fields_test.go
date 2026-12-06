// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// structsWithExportedFields returns, sorted, the names of the exported
// struct types with at least one exported field that the source of the
// package in dir declares, test files aside. It reports each of them that
// does not begin with the field _ struct{}.
func structsWithExportedFields(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.SkipObjectResolution)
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
				if !slices.ContainsFunc(fields, fieldIsExported) {
					continue
				}
				names = append(names, declared.Name.Name)
				blank, isEmptyStruct := fields[0].Type.(*ast.StructType)
				if len(fields[0].Names) != 1 || fields[0].Names[0].Name != "_" || !isEmptyStruct || len(blank.Fields.List) != 0 {
					t.Errorf("%s in %s has an exported field and does not begin with _ struct{}: an unkeyed literal of it compiles in another package", declared.Name.Name, filepath.Join(dir, name))
				}
			}
		}
	}
	slices.Sort(names)
	return names
}

// fieldIsExported reports whether a field of a struct declaration can be
// named from another package: one of its names is exported, or it embeds an
// exported type.
func fieldIsExported(field *ast.Field) bool {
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

// byteArraysWithoutText parses the source of the package in dir, test files
// aside, and returns, sorted, the names of the types it declares as a byte
// array of fixed size, or as an exported struct whose one field, not
// exported, is such an array, written in place or as a type the package
// declares (a wire value whose bytes encoding/json would otherwise not
// write at all), and a description of each fixed-size byte
// array that has no text form. Such a type has one when it has a
// MarshalText method on its value and an UnmarshalText method on its
// pointer.
//
// It looks for a fixed-size byte array without one where encoding/json
// writes it or the API hands it over:
//
//   - a field of an exported struct, exported or embedded, by itself or
//     through a pointer, a slice, an array, a map, a struct written in the
//     field, a struct type of the package, exported or not, whose exported
//     and embedded fields encoding/json writes in turn, or an instance of a
//     generic type of the package;
//   - an array whose element is a type parameter, which an instance may
//     make a byte;
//   - a parameter or a result of an exported function, of an exported
//     method of an exported type, and of a method of an exported interface.
//
// The results that secret names, as "Type.Method", may be bare arrays: they
// are secrets the API hands out for use at once.
func byteArraysWithoutText(t *testing.T, dir string, secret []string) (arrays, problems []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]bool{}
	// wrappers are the exported structs whose one field is not exported, by
	// name, with the type of that field.
	wrappers := map[string]ast.Expr{}
	marshal, unmarshal := map[string]bool{}, map[string]bool{}
	structs := map[string]*ast.TypeSpec{}
	type place struct {
		where string
		typ   ast.Expr
		// params are the type parameters in scope.
		params map[string]bool
		// result: a result of the function where.
		result bool
	}
	var places []place
	typeParams := func(list *ast.FieldList) map[string]bool {
		params := map[string]bool{}
		if list != nil {
			for _, field := range list.List {
				for _, name := range field.Names {
					params[name.Name] = true
				}
			}
		}
		return params
	}
	signature := func(where string, fn *ast.FuncType, params map[string]bool) {
		for _, list := range []*ast.FieldList{fn.Params, fn.Results} {
			if list == nil {
				continue
			}
			for _, field := range list.List {
				places = append(places, place{where, field.Type, params, list == fn.Results})
			}
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil {
					if decl.Name.IsExported() {
						signature(decl.Name.Name+" in "+path, decl.Type, typeParams(decl.Type.TypeParams))
					}
					continue
				}
				if len(decl.Recv.List) != 1 {
					continue
				}
				receiver, pointer := decl.Recv.List[0].Type, false
				if star, isStar := receiver.(*ast.StarExpr); isStar {
					receiver, pointer = star.X, true
				}
				switch generic := receiver.(type) {
				case *ast.IndexExpr:
					receiver = generic.X
				case *ast.IndexListExpr:
					receiver = generic.X
				}
				ident, isIdent := receiver.(*ast.Ident)
				switch {
				case !isIdent:
				case decl.Name.Name == "MarshalText" && !pointer:
					marshal[ident.Name] = true
				case decl.Name.Name == "UnmarshalText" && pointer:
					unmarshal[ident.Name] = true
				}
				if isIdent && ident.IsExported() && decl.Name.IsExported() {
					signature(ident.Name+"."+decl.Name.Name+" in "+path, decl.Type, nil)
				}
			case *ast.GenDecl:
				if decl.Tok != token.TYPE {
					continue
				}
				for _, spec := range decl.Specs {
					typeSpec := spec.(*ast.TypeSpec)
					params := typeParams(typeSpec.TypeParams)
					if isFixedByteArray(typeSpec.Type) {
						declared[typeSpec.Name.Name] = true
					} else if field, isWrapper := wrappedField(typeSpec); isWrapper {
						wrappers[typeSpec.Name.Name] = field
					}
					switch typ := typeSpec.Type.(type) {
					case *ast.StructType:
						structs[typeSpec.Name.Name] = typeSpec
						if typeSpec.Name.IsExported() {
							places = append(places, place{typeSpec.Name.Name + " in " + path, typ, params, false})
						}
					case *ast.InterfaceType:
						if !typeSpec.Name.IsExported() {
							continue
						}
						for _, method := range typ.Methods.List {
							if fn, isFunc := method.Type.(*ast.FuncType); isFunc && len(method.Names) == 1 && method.Names[0].IsExported() {
								signature(typeSpec.Name.Name+"."+method.Names[0].Name+" in "+path, fn, nil)
							}
						}
					case *ast.ArrayType:
						// A generic array type: an instance may be of bytes.
						if len(params) > 0 {
							places = append(places, place{typeSpec.Name.Name + " in " + path, typ, params, false})
						}
					}
				}
			}
		}
	}
	// A wrapper counts once every type is known: its field may be of an
	// array type declared later in the source.
	for name, field := range wrappers {
		if ident, isIdent := field.(*ast.Ident); isFixedByteArray(field) || (isIdent && declared[ident.Name]) {
			declared[name] = true
		}
	}
	for name := range declared {
		arrays = append(arrays, name)
		if !marshal[name] || !unmarshal[name] {
			problems = append(problems, fmt.Sprintf("%s in %s is a fixed-size byte array without MarshalText on its value and UnmarshalText on its pointer", name, dir))
		}
	}
	// without returns why expr holds a fixed-size byte array that has no
	// text form, or "" when it holds none. params are the type parameters
	// in scope, and visited the struct types of the package already looked
	// into on the way.
	var without func(expr ast.Expr, params map[string]bool, visited map[string]bool) string
	fieldsWithout := func(structure *ast.StructType, params map[string]bool, visited map[string]bool) string {
		for _, field := range structure.Fields.List {
			// encoding/json writes the exported fields, and those of an
			// embedded struct whatever its name.
			if len(field.Names) > 0 && !slices.ContainsFunc(field.Names, (*ast.Ident).IsExported) {
				continue
			}
			if why := without(field.Type, params, visited); why != "" {
				name := "an embedded field"
				if len(field.Names) > 0 {
					name = "the field " + field.Names[0].Name
				}
				return name + " that holds " + why
			}
		}
		return ""
	}
	without = func(expr ast.Expr, params map[string]bool, visited map[string]bool) string {
		switch expr := expr.(type) {
		case *ast.ParenExpr:
			return without(expr.X, params, visited)
		case *ast.StarExpr:
			return without(expr.X, params, visited)
		case *ast.Ellipsis:
			return without(expr.Elt, params, visited)
		case *ast.ArrayType:
			if isFixedByteArray(expr) {
				return "a bare fixed-size byte array"
			}
			if element, isIdent := expr.Elt.(*ast.Ident); isIdent && expr.Len != nil && params[element.Name] {
				return "a fixed-size array of the type parameter " + element.Name + ", which an instance may make a byte"
			}
			return without(expr.Elt, params, visited)
		case *ast.MapType:
			if why := without(expr.Key, params, visited); why != "" {
				return why
			}
			return without(expr.Value, params, visited)
		case *ast.StructType:
			return fieldsWithout(expr, params, visited)
		case *ast.IndexExpr:
			return without(expr.X, params, visited)
		case *ast.IndexListExpr:
			return without(expr.X, params, visited)
		case *ast.Ident:
			if declared[expr.Name] && (!marshal[expr.Name] || !unmarshal[expr.Name]) {
				return expr.Name + ", which has no text form"
			}
			spec, isStruct := structs[expr.Name]
			if !isStruct || visited[expr.Name] {
				return ""
			}
			visited[expr.Name] = true
			if why := fieldsWithout(spec.Type.(*ast.StructType), typeParams(spec.TypeParams), visited); why != "" {
				return expr.Name + ", which has " + why
			}
		}
		return ""
	}
	for _, p := range places {
		function, _, _ := strings.Cut(p.where, " in ")
		if p.result && slices.Contains(secret, function) {
			continue
		}
		if why := without(p.typ, p.params, map[string]bool{}); why != "" {
			problems = append(problems, fmt.Sprintf("%s holds %s: give it a named type with String, MarshalText and UnmarshalText", p.where, why))
		}
	}
	slices.Sort(arrays)
	problems = slices.Compact(slices.Sorted(slices.Values(problems)))
	return arrays, problems
}

// isFixedByteArray reports whether expr is written as an array of byte or
// uint8 with a length.
func isFixedByteArray(expr ast.Expr) bool {
	array, isArray := expr.(*ast.ArrayType)
	if !isArray || array.Len == nil {
		return false
	}
	if _, isEllipsis := array.Len.(*ast.Ellipsis); isEllipsis {
		return false
	}
	element, isIdent := array.Elt.(*ast.Ident)
	return isIdent && (element.Name == "byte" || element.Name == "uint8")
}

// wrappedField returns the type of the one field of spec, when spec declares
// an exported struct with one field and that field is not exported.
func wrappedField(spec *ast.TypeSpec) (ast.Expr, bool) {
	structure, isStruct := spec.Type.(*ast.StructType)
	if !isStruct || !spec.Name.IsExported() || len(structure.Fields.List) != 1 {
		return nil, false
	}
	field := structure.Fields.List[0]
	if len(field.Names) != 1 || field.Names[0].IsExported() {
		return nil, false
	}
	return field.Type, true
}

// The text-form guard finds an exported struct that wraps one field that is
// not exported, of a fixed-size byte array written in place or of an array
// type the package declares, in either order of declaration: one without a
// text form is reported, one with a text form is not, and a struct wrapping
// anything else is no byte value.
func TestTextFormGuardFindsWrappedByteArrays(t *testing.T) {
	dir := t.TempDir()
	const source = `package synthetic

// Named comes before the array type it wraps and has no text form.
type Named struct{ digest Digest }

type Digest [48]byte

func (d Digest) MarshalText() ([]byte, error) { return nil, nil }

func (d *Digest) UnmarshalText([]byte) error { return nil }

// Literal wraps an array written in place and has no text form.
type Literal struct{ frame [8]byte }

// Texted wraps the array type and has a text form.
type Texted struct{ digest Digest }

func (w Texted) MarshalText() ([]byte, error) { return nil, nil }

func (w *Texted) UnmarshalText([]byte) error { return nil }

// Other wraps a string.
type Other struct{ value string }
`
	if err := os.WriteFile(filepath.Join(dir, "synthetic.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	arrays, problems := byteArraysWithoutText(t, dir, nil)
	if want := []string{"Digest", "Literal", "Named", "Texted"}; !slices.Equal(arrays, want) {
		t.Errorf("the guard finds the byte values %v, want %v", arrays, want)
	}
	reported := strings.Join(problems, "\n")
	for _, name := range []string{"Named", "Literal"} {
		if !strings.Contains(reported, name+" in ") {
			t.Errorf("the guard does not report %s, which has no text form: %v", name, problems)
		}
	}
	for _, name := range []string{"Texted", "Digest", "Other"} {
		if strings.Contains(reported, name+" in ") {
			t.Errorf("the guard reports %s: %v", name, problems)
		}
	}
}

// fixedSizeSecrets are the methods whose results may be bare fixed-size
// byte arrays: secrets handed out for use at once, which no wire, restore
// or stored form holds as they are returned.
var fixedSizeSecrets = []string{
	"Session.Export", "Session.ConsumeExport", "PendingSession.ExportUnconfirmed",
}

// Every fixed-size byte value that the three packages declare as a type,
// every one an exported struct of theirs holds, and every one their API
// takes or returns, the secrets of fixedSizeSecrets aside, has a text
// form, so that encoding/json and encoding/json/v2 write it as one string
// and not as an array of numbers, and fmt prints it as that string. The
// types, structs and functions are found by parsing the source, so a type,
// a field or a function added later without a text form fails here: a
// field written as a struct in place, an embedded struct whose name is not
// exported, and an array of a type parameter included.
func TestFixedSizeByteValuesHaveATextForm(t *testing.T) {
	want := map[string][]string{
		".": {
			"EnvelopeDigest", "InitialMessageDigest", "MLKEMCiphertext", "MLKEMEncapsulationKey",
			"OneTimePreKeyDigest", "PublicIdentity", "SessionBinding", "StatementCreationID", "StatementDigest",
			"StatementKeyID", "StatementOperationID", "StatementPublicKey", "X25519PrivateKey", "X25519PublicKey",
		},
		"record": {"ChannelTag", "ConfirmationTag", "InbandAnswer", "InbandOffer", "LinkOptionsDigest"},
		"prekey": {"BatchID"},
	}
	for dir, known := range want {
		var secret []string
		if dir == "." {
			secret = fixedSizeSecrets
		}
		arrays, problems := byteArraysWithoutText(t, dir, secret)
		for _, problem := range problems {
			t.Error(problem)
		}
		// The parse finds the types it is meant to find.
		for _, name := range known {
			if !slices.Contains(arrays, name) {
				t.Errorf("the source of %s declares %s as a fixed-size byte array, and the parse finds %v", dir, name, arrays)
			}
		}
	}
}

// namesListed returns, sorted, the names a document lists between two of
// its phrases, written with commas and a final "and", in backticks or not.
func namesListed(t *testing.T, path, text, before, after string) []string {
	t.Helper()
	_, rest, found := strings.Cut(text, before)
	list, _, foundEnd := strings.Cut(rest, after)
	if !found || !foundEnd {
		t.Errorf("%s has no list of structs between %q and %q", path, before, after)
		return nil
	}
	listed := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '`' })
	listed = slices.DeleteFunc(listed, func(word string) bool { return word == "and" })
	slices.Sort(listed)
	return listed
}

// Every exported struct of this package that has an exported field begins
// with a blank field of no size. A composite literal of one therefore
// compiles in another package only with its fields named, and a field can
// be added without breaking a caller. The structs are found in the source
// of the package, so one declared without the field fails here, and the
// package documentation lists exactly them.
func TestExportedStructsBeginWithABlankField(t *testing.T) {
	var names []string
	for _, value := range []any{
		Bundle{}, OneTimePreKey{}, InitialMessage{}, Envelope{},
		SignParams{}, VerifyOptions{}, InitiateOptions{}, AcceptOptions{},
		SignedPreKeyRestoreParams{}, OneTimePreKeyRestoreParams{},
		StatementKeyParams{}, StatementKeyPin{}, StatementKeyCertificate{},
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
	}

	slices.Sort(names)
	if declared := structsWithExportedFields(t, "."); !slices.Equal(declared, names) {
		t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, names)
	}
}

// guardRule is the sentence every document that tells of the blank field
// states the rule with.
const guardRule = "exported struct that has an exported field begins with a blank field"

// The documents that say which structs begin with a blank field state one
// rule and list, for each of the three packages, exactly the structs the
// rule covers in that package's source: the package documentation of each,
// which the root package's also gives for the other two, and AGENTS.md.
func TestDocumentsListTheStructsThatBeginWithABlankField(t *testing.T) {
	root := structsWithExportedFields(t, ".")
	record := structsWithExportedFields(t, "record")
	prekey := structsWithExportedFields(t, "prekey")

	lists := []struct {
		path, before, after string
		want                []string
	}{
		{"doc.go", "Those structs are ", ". In package record they are ", root},
		{"doc.go", ". In package record they are ", ", and in package prekey ", record},
		{"doc.go", ", and in package prekey ", ". The blank field", prekey},
		{"record/doc.go", "Those structs are ", ". The blank field", record},
		{"prekey/doc.go", "Those structs are ", ". The blank field", prekey},
		{"AGENTS.md", "In the root package those structs are ", " (guard_fields_test.go)", root},
		{"AGENTS.md", "in `record`, ", " (record/guard_fields_test.go)", record},
		{"AGENTS.md", "in `prekey`, ", " (prekey/guard_fields_test.go)", prekey},
	}
	for _, list := range lists {
		text := foldDocument(t, list.path)
		// The list is the one that follows the rule.
		_, text, found := strings.Cut(text, guardRule)
		if !found {
			t.Errorf("%s does not state that every %s", list.path, guardRule)
			continue
		}
		listed := namesListed(t, list.path, text, list.before, list.after)
		if listed != nil && !slices.Equal(listed, list.want) {
			t.Errorf("%s lists %v between %q and %q, and the source declares %v", list.path, listed, list.before, list.after, list.want)
		}
	}

	for _, path := range []string{"guard_fields_test.go", "record/guard_fields_test.go", "prekey/guard_fields_test.go"} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the test the documents refer to: %v", err)
		}
	}
}

// comparisonRule is the two sentences with which every document that
// promises that a field can be added says that comparing is not promised.
const comparisonRule = "Whether one of those structs can be compared is not part of that promise: the field that is added may be one that is not comparable. A caller does not compare such a struct with ==, use it as a map key, or embed it in a type that is compared or used as a map key."

// The documents that promise that a field can be added to an exported
// struct say, after that promise, that whether such a struct can be
// compared is not promised, and name the structs the compiler lets a
// caller compare as they are declared: this package's are found by
// reflection, and those the package documentation gives for record and
// prekey are the ones the documentation of each of those packages gives,
// which a test of each holds to its own source. RekeyConfirmation and
// RecordPosition, both of package record, are the structs promised to stay
// comparable.
func TestDocumentsDoNotPromiseThatGuardedStructsCompare(t *testing.T) {
	var compared, examined []string
	for _, value := range []any{
		Bundle{}, OneTimePreKey{}, InitialMessage{}, Envelope{},
		SignParams{}, VerifyOptions{}, InitiateOptions{}, AcceptOptions{},
		SignedPreKeyRestoreParams{}, OneTimePreKeyRestoreParams{},
		StatementKeyParams{}, StatementKeyPin{}, StatementKeyCertificate{},
	} {
		typ := reflect.TypeOf(value)
		examined = append(examined, typ.Name())
		if typ.Comparable() {
			compared = append(compared, typ.Name())
		}
	}
	slices.Sort(examined)
	slices.Sort(compared)
	if declared := structsWithExportedFields(t, "."); !slices.Equal(declared, examined) {
		t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, examined)
	}

	// after returns what a document says after the rule, or "" when the
	// document does not state the rule after the promise of the blank
	// field.
	after := func(path string) string {
		t.Helper()
		text := strings.ReplaceAll(foldDocument(t, path), "`", "")
		_, text, found := strings.Cut(text, guardRule)
		_, text, foundRule := strings.Cut(text, comparisonRule)
		if !found || !foundRule {
			t.Errorf("%s does not say, after the rule of the blank field: %s", path, comparisonRule)
			return ""
		}
		return text
	}

	const (
		lead     = "the structs the compiler lets a caller compare are "
		inRecord = "; in package record, "
		inPrekey = "; in package prekey, "
		end      = ". Code that compares"
	)
	// What each document says of the structs promised to stay comparable.
	promised := map[string]string{
		"doc.go": "Two of them, both in package record, are promised to stay comparable, and any field added to them will be comparable too: " +
			"RekeyConfirmation, whose fields are its wire form, and RecordPosition, whose fields are what a record's authenticated header and its channel tag say.",
		"record/doc.go": "Two of them are promised to stay comparable, and any field added to them will be comparable too: " +
			"RekeyConfirmation, whose fields are its wire form, and RecordPosition, whose fields are what a record's authenticated header and its channel tag say,",
	}
	root := after("doc.go")
	if listed := namesListed(t, "doc.go", root, lead, inRecord); listed != nil && !slices.Equal(listed, compared) {
		t.Errorf("doc.go names %v as the structs of this package a caller can compare, and they are %v", listed, compared)
	}
	record := after("record/doc.go")
	recordListed := namesListed(t, "record/doc.go", record, lead, end)
	if listed := namesListed(t, "doc.go", root, inRecord, inPrekey); !slices.Equal(listed, recordListed) {
		t.Errorf("doc.go names %v as the structs of package record a caller can compare, and record/doc.go names %v", listed, recordListed)
	}
	prekey := after("prekey/doc.go")
	prekeyListed := namesListed(t, "prekey/doc.go", prekey, "the one struct the compiler lets a caller compare is ", end)
	if listed := namesListed(t, "doc.go", root, inPrekey, end); !slices.Equal(listed, prekeyListed) {
		t.Errorf("doc.go names %v as the structs of package prekey a caller can compare, and prekey/doc.go names %v", listed, prekeyListed)
	}
	for path, text := range map[string]string{"doc.go": root, "record/doc.go": record} {
		if !strings.Contains(text, promised[path]) {
			t.Errorf("%s does not say: %s", path, promised[path])
		}
	}
	for _, name := range []string{"RekeyConfirmation", "RecordPosition"} {
		if !slices.Contains(recordListed, name) {
			t.Errorf("record/doc.go names %v as comparable, without the %s it promises to keep so", recordListed, name)
		}
	}
	const agentsPromise = "Only RekeyConfirmation and RecordPosition, and the identifiers SignedPreKeyID and OneTimePreKeyID, " +
		"which have no exported field, are promised to stay comparable"
	if agents := after("AGENTS.md"); !strings.Contains(agents, agentsPromise) {
		t.Error("AGENTS.md does not say: " + agentsPromise)
	}
}
