// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// printedEachByte returns how fmt prints the first eight bytes of secret
// with verb where it prints an array or a slice of bytes one element at a
// time: each byte formatted with verb, separated by spaces, such as
// "%!t(uint8=160) %!t(uint8=161)" for %t or "U+00A0 U+00A1" for %U, which
// printedSecret does not read as a run of bytes.
func printedEachByte(verb string, secret []byte) string {
	parts := make([]string, 8)
	for i, b := range secret[:8] {
		parts[i] = printedWith(verb, b)
	}
	return strings.Join(parts, " ")
}

// showsRaw reports whether printed, what fmt printed with verb, shows
// secret in any form fmt writes bytes in.
func showsRaw(printed, verb string, secret []byte) bool {
	return printedSecret(printed, map[string][]byte{"secret": secret}) != "" || strings.Contains(printed, printedEachByte(verb, secret))
}

// allVerbs are the verbs these tests print a value with: those of
// nameAloneVerbs, the other verbs fmt knows for a number or a byte, and %p
// and %w.
var allVerbs = append(slices.Clone(nameAloneVerbs), "%X", "%b", "%o", "%c", "%U", "%e", "%f", "%g", "%p", "%w")

// The package documentation names the two verbs with which fmt prints an
// X25519PrivateKey's bytes. With each of them the key, by itself and in an
// exported field of a struct, shows its bytes; with every other verb it
// prints as "X25519PrivateKey(…)" by itself, and as that within the struct,
// and its String returns the same.
func TestFmtMasksAPrivateKeyWithEveryVerbButTheTwoTheDocumentationNames(t *testing.T) {
	says := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`An X25519PrivateKey prints as "X25519PrivateKey\(…\)" with every verb but (%\w) and (%\w), `+
			`by itself and in an exported field of a struct that holds it, and its String returns the same\.`)
	key := loadStoredFormKeys(t).signedPreKeyRestore().X25519Private
	secret := bytes.Clone(key[:])
	type holder struct{ Key X25519PrivateKey }
	for _, verb := range allVerbs {
		excepted := verb == says[0] || verb == says[1]
		alone := printedWith(verb, key)
		if shows := showsRaw(alone, verb, secret); shows != excepted {
			t.Errorf("%s of an X25519PrivateKey shows its bytes: %v, and the documentation says %v: %.80s", verb, shows, excepted, alone)
		}
		if !excepted && alone != privateKeyShown {
			t.Errorf("%s of an X25519PrivateKey prints %q, want %q", verb, alone, privateKeyShown)
		}
		held := printedWith(verb, holder{key})
		if shows := showsRaw(held, verb, secret); shows != excepted {
			t.Errorf("%s of a struct with an X25519PrivateKey in an exported field shows its bytes: %v, and the documentation says %v: %.80s", verb, shows, excepted, held)
		}
		if !excepted && !strings.Contains(held, privateKeyShown) {
			t.Errorf("%s of a struct with an X25519PrivateKey in an exported field prints %q, without the mask", verb, held)
		}
	}
	if got := key.String(); got != privateKeyShown {
		t.Errorf("X25519PrivateKey.String = %q, want %q", got, privateKeyShown)
	}
}

// An X25519PrivateKey, an MLKEMSeed and a StatementPrivateState print raw in a field that is not
// exported of a caller's struct, where fmt calls no method of them: held by
// value with every verb, the struct printed by itself, and with every verb
// but the one the documentation names, the struct printed through a pointer
// to it; held by pointer with the verbs it names, for which fmt follows the
// pointer. slog.TextHandler, which formats such a struct with fmt, shows
// them, and slog.JSONHandler, which uses encoding/json, leaves the field
// out. The documentation lists the key and the seed with the restore and
// stored forms.
func TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported(t *testing.T) {
	says := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`The keys, the seeds and the restore and stored forms print raw there: (.+?), held by value in such a field, `+
			`print their private bytes byte for byte with every verb, and with every verb but (%\w) when the struct is printed through a pointer to it, `+
			`and held by pointer with (%\w), (%\w), (%\w) and every other verb that does not apply to a pointer, .*? `+
			`slog\.TextHandler, which formats such a struct with fmt, prints them the same way\.`)
	listed := regexp.MustCompile(`[\w.]+`).FindAllString(says[0], -1)
	listed = slices.DeleteFunc(listed, func(word string) bool { return word == "and" })
	slices.Sort(listed)
	want := []string{"MLKEMSeed", "OneTimePreKeyRestoreParams", "SignedPreKeyRestoreParams", "StatementPrivateState", "X25519PrivateKey",
		"prekey.PrivateEpoch", "prekey.PrivateOneTimePreKey", "prekey.PrivateReplenishment"}
	if !slices.Equal(listed, want) {
		t.Errorf("doc.go lists %v as what prints raw in a field that is not exported, want %v", listed, want)
	}
	agents := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"),
		`What still prints raw there are the keys, the seeds and the restore and stored forms: (.+?), held by value with every verb`)[0]
	agentsListed := slices.DeleteFunc(regexp.MustCompile(`[\w.]+`).FindAllString(agents, -1), func(word string) bool { return word == "and" })
	slices.Sort(agentsListed)
	if !slices.Equal(agentsListed, want) {
		t.Errorf("AGENTS.md lists %v as what prints raw in a field that is not exported, want %v", agentsListed, want)
	}
	if followed := says[2:5]; !slices.Equal(followed, []string{"%s", "%q", "%t"}) {
		t.Errorf("doc.go names %v as the verbs with which fmt follows a pointer there; checkRawInHiddenField holds %%s, %%q and %%t", followed)
	}

	otk := loadStoredFormKeys(t).oneTimePreKeyRestore()
	key, seed := otk.X25519Private, otk.MLKEMSeed
	checkRawInHiddenField(t, &key, map[string][]byte{"private scalar": bytes.Clone(key[:])})
	checkRawInHiddenField(t, &seed, map[string][]byte{"ML-KEM seed": bytes.Clone(seed)})
	state := StatementPrivateState{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab}
	checkRawInHiddenField(t, &state, map[string][]byte{"statement state": bytes.Clone(state)})
	for _, c := range []struct {
		what                    string
		byValue, throughPointer any
		secret                  []byte
	}{
		{"an X25519PrivateKey", struct{ held X25519PrivateKey }{key}, &struct{ held X25519PrivateKey }{key}, bytes.Clone(key[:])},
		{"an MLKEMSeed", struct{ held MLKEMSeed }{seed}, &struct{ held MLKEMSeed }{seed}, bytes.Clone(seed)},
		{"a StatementPrivateState", struct{ held StatementPrivateState }{state}, &struct{ held StatementPrivateState }{state}, bytes.Clone(state)},
	} {
		for _, verb := range allVerbs {
			if printed := printedWith(verb, c.byValue); !showsRaw(printed, verb, c.secret) {
				t.Errorf("%s of a struct that holds %s by value in a field that is not exported does not show it: %.80s", verb, c.what, printed)
			}
			if shows := showsRaw(printedWith(verb, c.throughPointer), verb, c.secret); shows != (verb != says[1]) {
				t.Errorf("%s of a pointer to a struct that holds %s by value in a field that is not exported shows it: %v, want %v", verb, c.what, shows, verb != says[1])
			}
		}
		for _, value := range []any{c.byValue, c.throughPointer} {
			lines := slogged(value)
			if !showsRaw(lines["TextHandler"], "%+v", c.secret) {
				t.Errorf("slog.TextHandler, given a %T, does not show %s: %s", value, c.what, lines["TextHandler"])
			}
			if loggedSecret(lines["JSONHandler"], map[string][]byte{"secret": c.secret}) != "" {
				t.Errorf("slog.JSONHandler, given a %T, shows %s: %s", value, c.what, lines["JSONHandler"])
			}
		}
	}
}

// A pointer to a struct that holds an X25519PrivateKey or an MLKEMSeed, the
// caller's own as well as a restore form, that fmt reaches inside the value
// it prints, as an element of a slice or an array, a key or a value of a
// map, an element of an []any or an exported field of a struct, is printed with the
// verbs the documentation names in fmt's wrong-verb notation, where fmt
// calls no method: the key and the seed show byte for byte. With the verbs
// it lists as the ones that apply to a pointer, fmt prints the address and
// neither of them, and those are all the verbs of allVerbs but %p and %w
// that do: with every other verb the key and the seed show. A pointer to an
// X25519PrivateKey or an MLKEMSeed itself shows the mask in every one of
// those places, since fmt calls the Format of the pointer there.
func TestFmtPrintsACallerStructRawThroughAPointerItReachesWithAVerbForNoPointer(t *testing.T) {
	says := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`A pointer to a restore or stored form, or to any other struct that holds an X25519PrivateKey or an MLKEMSeed, the caller's own included, `+
			`that fmt reaches inside the value it prints, as an element of a slice or an array, a key or a value of a map, an element of an \[\]any or an exported field of a struct, `+
			`fmt prints with (%\w), (%\w), (%\w) and every other verb that does not apply to a pointer in its wrong-verb notation, where it calls no method: `+
			`the private scalars and ML-KEM seeds show byte for byte\. With ((?:%\w, )+%\w or %\w), the verbs other than %p that apply to a pointer, it prints the address\. `+
			`A pointer to an X25519PrivateKey or an MLKEMSeed itself (shows the mask|shows its bytes) there, since fmt calls its Format\.`)
	raw, address := says[0:3], regexp.MustCompile(`%\w`).FindAllString(says[3], -1)
	for _, verb := range raw {
		if slices.Contains(address, verb) {
			t.Errorf("doc.go names %s both as a verb that shows the bytes and as one that prints the address", verb)
		}
	}
	// pointerVerb reports whether the documentation lists verb, by its
	// letter, among those that print the address: %+v and %#v are %v with a
	// flag.
	pointerVerb := func(verb string) bool { return slices.Contains(address, "%"+verb[len(verb)-1:]) }

	otk := loadStoredFormKeys(t).oneTimePreKeyRestore()
	key, seed := otk.X25519Private, otk.MLKEMSeed
	secrets := map[string][]byte{"private scalar": bytes.Clone(key[:]), "ML-KEM seed": bytes.Clone(seed)}
	type row struct {
		Name string
		Key  X25519PrivateKey
		Seed MLKEMSeed
	}
	r := &row{Name: "stored", Key: key, Seed: seed}
	shapes := func(p any) map[string]any {
		return map[string]any{
			"a slice": []any{p}, "an array": [1]any{p}, "a value of a map": map[string]any{"held": p},
			"a key of a map": map[any]bool{p: true}, "an exported field": struct{ Held any }{p},
		}
	}
	type reached struct {
		value   any
		pointer uintptr // the address of the pointer the value holds
	}
	rowAt, otkAt := reflect.ValueOf(r).Pointer(), reflect.ValueOf(&otk).Pointer()
	for what, c := range map[string]reached{
		"a []*row": {[]*row{r}, rowAt}, "a [1]*row": {[1]*row{r}, rowAt}, "a map[string]*row": {map[string]*row{"row": r}, rowAt},
		"a map[*row]bool": {map[*row]bool{r: true}, rowAt}, "a map[*OneTimePreKeyRestoreParams]int": {map[*OneTimePreKeyRestoreParams]int{&otk: 1}, otkAt},
		"an []any of a *row": {[]any{r}, rowAt}, "a caller's struct with a *row in an exported field": {struct{ Row *row }{r}, rowAt},
		"a []*OneTimePreKeyRestoreParams": {[]*OneTimePreKeyRestoreParams{&otk}, otkAt},
	} {
		for _, verb := range allVerbs {
			if verb == "%p" || verb == "%w" {
				continue
			}
			printed := printedWith(verb, c.value)
			// fmt writes the address with %v as 0x and hexadecimal digits,
			// and with the verbs for an integer as it writes that number.
			form := verb
			if strings.HasSuffix(verb, "v") {
				form = "%#x"
			}
			atAddress := strings.Contains(printed, printedWith(form, uint64(c.pointer)))
			for name, secret := range secrets {
				shows := printedSecret(printed, map[string][]byte{name: secret}) != ""
				if pointerVerb(verb) && (shows || !atAddress) {
					t.Errorf("%s of %s shows the %s: %v, and the address: %v; the documentation lists it among the verbs that print the address: %.120s", verb, what, name, shows, atAddress, printed)
				}
				if !pointerVerb(verb) && !shows {
					t.Errorf("%s of %s does not show the %s, and the documentation lists it with none of the verbs that print the address: %.120s", verb, what, name, printed)
				}
			}
		}
	}
	for what, pointer := range map[string]any{"an *X25519PrivateKey": &key, "an *MLKEMSeed": &seed} {
		for shape, value := range shapes(pointer) {
			for _, verb := range append(slices.Clone(raw), address...) {
				printed := printedWith(verb, value)
				masked := printedSecret(printed, secrets) == "" && strings.Contains(printed, "(…)")
				if masked != (says[4] == "shows the mask") {
					t.Errorf("%s of %s in %s shows the mask: %v, and the documentation says it %s: %.120s", verb, what, shape, masked, says[4], printed)
				}
			}
		}
	}
}

// The sentences that repeat, in the type documentation, the package
// documentation's summary and AGENTS.md, where fmt and slog show private
// bytes and what a caller logs, say what the tests named beside each hold:
// each is read here word for word, so that a change to one fails until the
// test that holds it is looked at again.
func TestDocumentsRepeatWhereTheMasksDoNotHold(t *testing.T) {
	for _, s := range []struct{ document, sentence, heldBy string }{
		{"doc.go", "so no restore or stored form printed whole with a verb other than %p and %w shows a byte of a private value, " +
			"except where a caller holds the form, a key or a seed in a field that is not exported, or a caller holds a private state there, or fmt reaches a pointer to a struct that holds a key or a seed (all below).",
			"TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported, TestFmtPrintsACallerStructRawThroughAPointerItReachesWithAVerbForNoPointer"},
		{"text.go", "Neither mask holds where fmt calls no method: in a field that is not exported of a caller's struct, " +
			"where an X25519PrivateKey and an MLKEMSeed print their bytes with every verb, slog.TextHandler's included, " +
			"and in fmt's wrong-verb notation, which shows them when fmt reaches a pointer to a struct that holds one with a verb that does not apply to a pointer (see the package documentation).",
			"TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported, TestFmtPrintsACallerStructRawThroughAPointerItReachesWithAVerbForNoPointer"},
		{"text.go", "String, log/slog and fmt with every verb but %p and %w show none of it, except where fmt calls no method: " +
			"in a field that is not exported of a caller's struct, and inside a value fmt prints in its wrong-verb notation (see the package documentation).",
			"TestFmtMasksAPrivateKeyWithEveryVerbButTheTwoTheDocumentationNames, TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported"},
		{"text.go", "String, GoString, log/slog and fmt with every verb but %w show none of it; %p prints its address. " +
			"fmt prints its bytes where it calls no method: in a field that is not exported of a caller's struct, and inside a value it prints in its wrong-verb notation (see the package documentation).",
			"TestFmtPrintsPrivateBytesWithPAndWAlone, TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported"},
		{"log_value.go", "Log a pointer to the parameters, for the reason given there.",
			"TestLoggingAValueLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot"},
		{"prekey/log_value.go", "PrivateEpoch.LogValue does for an epoch. Log a pointer to it, for the reason given there. func (k PrivateOneTimePreKey) LogValue",
			"prekey's TestLoggingAStoredFormLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot"},
		{"prekey/log_value.go", "PrivateEpoch.LogValue does for an epoch. Log a pointer to it, for the reason given there. func (r PrivateReplenishment) LogValue",
			"prekey's TestLoggingAStoredFormLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot"},
		{"AGENTS.md", "except where a caller holds the form, a key or a seed in a field that is not exported, a private state there, or fmt reaches a pointer to a struct that holds a key or a seed, " +
			"a form or the caller's own, with a verb that does not apply to a pointer (print_raw_shapes_test.go).",
			"TestFmtPrintsAKeyOrASeedRawInAFieldThatIsNotExported, TestFmtPrintsACallerStructRawThroughAPointerItReachesWithAVerbForNoPointer"},
		{"AGENTS.md", "The documents tell a caller to log a pointer to these values: a value given to slog is copied into its attribute on the heap, where nobody can clear it, " +
			"and fmt copies a form's scalar even through a pointer; a nil pointer makes slog write \"LogValue panicked\" and a stack.",
			"TestLoggingAValueLeavesCopiesOfTheScalarAndLoggingAPointerDoesNot, TestSlogWritesThatLogValuePanickedForANilPointer"},
		{"AGENTS.md", "encoding/json/v2 names the key of a map value it refuses in its error, for an UnmarshalText refusal as well, " +
			"and encoding/json built with GOEXPERIMENT=jsonv2, as Go 1.27 builds it, names it for a value the Go type cannot hold, so a private key is never a map key; " +
			"the package documentation has the exact cases (json_map_key_test.go, which holds each of them in each build).",
			"TestJSONNamesThePrivateKeyOfAMapValueAsTheDocumentationSays"},
	} {
		text := foldDocument(t, s.document)
		if strings.HasSuffix(s.document, ".go") {
			// The code after a comment is kept, folded, so that a sentence
			// is read on the declaration it documents.
			raw, err := os.ReadFile(s.document)
			if err != nil {
				t.Fatal(err)
			}
			text = strings.Join(strings.Fields(strings.ReplaceAll(string(raw), "//", "")), " ")
		}
		if !strings.Contains(text, s.sentence) {
			t.Errorf("%s does not say what %s holds: %s", s.document, s.heldBy, s.sentence)
		}
	}
}
