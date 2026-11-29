// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
)

// printedWith prints value with verb. The verb is not a constant, so that
// go vet's printf check, which reports several calls below, leaves this
// test to show what fmt does.
func printedWith(verb string, value any) string { return fmt.Sprintf(verb, value) }

// The package documentation names the two verbs fmt applies without calling
// a method, with which a stored form shows its private bytes, and with
// every other verb a stored form printed whole shows none. Then a pointer
// to a stored form, or to a caller's struct that holds one, that fmt
// reaches inside the value it prints, shows them with a verb that does not
// apply to a pointer, such as the one it names, and so does a caller's
// struct that holds a stored form, a key or a seed in a field that is not
// exported.
func TestFmtPrintsAStoredFormRawOnlyWhereTheDocumentationSays(t *testing.T) {
	doc := foldedComments(t, "doc.go")
	found := regexp.MustCompile(`with every verb but (%\w) and (%\w), so a PrivateEpoch, a PrivateOneTimePreKey or a PrivateReplenishment printed whole shows no byte of a private scalar or of an ML-KEM seed\. ` +
		`fmt applies (%\w) and (%\w) without calling a method, and both print the stored forms' private bytes; ` +
		`so does a pointer to one, or to a caller's struct that holds one, that fmt reaches inside the value it prints, with a verb that does not apply to a pointer, such as (%\w), ` +
		`and so does a caller's struct that holds a stored form, a key or a seed in a field that is not exported, where fmt calls no method`).FindStringSubmatch(doc)
	if found == nil {
		t.Fatal("doc.go does not say where fmt prints a stored form's private bytes in the form this test reads")
	}
	if found[1] != found[3] || found[2] != found[4] {
		t.Errorf("doc.go excepts %s and %s, and names %s and %s as the verbs fmt applies without calling a method", found[1], found[2], found[3], found[4])
	}
	excepted := found[3:5]

	k := loadStoredFormKeys(t)
	secrets := map[string][]byte{
		"signed prekey scalar": bytes.Clone(k.spkPrivate[:]), "one-time prekey scalar": bytes.Clone(k.otkPrivate[:]), "ML-KEM seed": bytes.Clone(k.mlkemSeed),
	}
	epoch, otk, batch := k.privateEpoch(), k.privateOneTimePreKey(), k.privateReplenishment()
	verbs := append(slices.Clone(nameAloneVerbs), "%X", "%p", "%w")
	for what, value := range map[string]any{"a PrivateEpoch": epoch, "a PrivateOneTimePreKey": otk, "a PrivateReplenishment": batch} {
		for _, verb := range verbs {
			printed := printedWith(verb, value)
			if shows := printedSecret(printed, secrets) != ""; shows != slices.Contains(excepted, verb) {
				t.Errorf("%s of %s shows a private value: %v, and the documentation says %v: %.100s", verb, what, shows, !shows, printed)
			}
		}
	}

	type row struct {
		Name  string
		Epoch PrivateEpoch
	}
	for what, value := range map[string]any{
		"a []*PrivateEpoch": []*PrivateEpoch{&epoch}, "a map of *PrivateOneTimePreKey": map[string]*PrivateOneTimePreKey{"otk": &otk},
		"an []any of a *PrivateReplenishment": []any{&batch}, "a []*row of a caller": []*row{{"epoch", epoch}},
		"a caller's struct with a *row in an exported field": struct{ Row *row }{&row{"epoch", epoch}},
	} {
		if printed := printedWith(found[5], value); printedSecret(printed, secrets) == "" {
			t.Errorf("%s of %s shows no private value: %.100s", found[5], what, printed)
		}
		if printed := printedWith("%v", value); printedSecret(printed, secrets) != "" {
			t.Errorf("%%v of %s shows a private value: %.100s", what, printed)
		}
	}
	for what, value := range map[string]any{
		"a stored form": struct{ held PrivateEpoch }{epoch}, "a key": struct{ held ake.X25519PrivateKey }{k.spkPrivate},
		"a seed": struct{ held ake.MLKEMSeed }{k.mlkemSeed},
	} {
		if printed := printedWith("%v", value); printedSecret(printed, secrets) == "" || strings.Contains(printed, "(…)") {
			t.Errorf("%%v of a caller's struct that holds %s in a field that is not exported shows no private value: %.100s", what, printed)
		}
	}
}
