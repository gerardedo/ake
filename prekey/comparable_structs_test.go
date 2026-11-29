// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The package documentation says that whether an exported struct with an
// exported field can be compared is not promised, and names the struct the
// compiler lets a caller compare as the structs are declared. The name is
// held to the types: a struct that gains or loses comparability without
// the documentation following fails here.
func TestDocumentationNamesTheStructsACallerCanCompare(t *testing.T) {
	var compared, examined []string
	for _, value := range []any{
		PrivateEpoch{}, PrivateOneTimePreKey{}, PrivateReplenishment{}, PublicEpoch{}, RestoreState{},
	} {
		typ := reflect.TypeOf(value)
		examined = append(examined, typ.Name())
		if typ.Comparable() {
			compared = append(compared, typ.Name())
		}
	}
	slices.Sort(examined)
	slices.Sort(compared)
	if declared := structsWithExportedFields(t); !slices.Equal(declared, examined) {
		t.Errorf("the package declares the exported structs with an exported field %v, and this test examines %v", declared, examined)
	}

	raw, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	text := strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")

	const rule = "Whether one of those structs can be compared is not part of that promise: the field that is added may be one that is not comparable. A caller does not compare such a struct with ==, use it as a map key, or embed it in a type that is compared or used as a map key."
	_, text, found := strings.Cut(text, "A field can be added to an exported struct of this package.")
	_, text, foundRule := strings.Cut(text, rule)
	_, text, foundList := strings.Cut(text, "the one struct the compiler lets a caller compare is ")
	list, _, foundEnd := strings.Cut(text, ". Code that compares")
	if !found || !foundRule || !foundList || !foundEnd {
		t.Fatalf("doc.go does not say, after the promise that a field can be added: %s", rule)
	}
	if listed := strings.Fields(list); !slices.Equal(listed, compared) {
		t.Errorf("doc.go names %v as the struct a caller can compare, and the comparable ones are %v", listed, compared)
	}
}
