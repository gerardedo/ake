// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// printedWith prints value with verb. The verb is not a constant, so that
// go vet's printf check, which reports every call below, leaves this test
// to show what fmt does.
func printedWith(verb string, value any) string { return fmt.Sprintf(verb, value) }

// fmt applies %p and %w without calling a method of the value: %p prints
// the address of a pointer, a slice, a map, a channel or a function, and
// any other value in fmt's wrong-verb notation, and %w does the same for a
// value that is not an error. Neither calls Format, so the masks do not
// hold there: an X25519PrivateKey, an array that holds an MLKEMSeed and a
// restore form show their private bytes with both, an MLKEMSeed with %w,
// and fmt.Errorf wraps nothing and writes the same. An MLKEMSeed with %p
// prints its address. A type that holds a private key shows none with
// either: %p prints its address, and %w its fields one pointer deep, which
// hold addresses in place of keys.
func TestFmtPrintsPrivateBytesWithPAndWAlone(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	otk := k.oneTimePreKeyRestore()
	scalar := map[string][]byte{"scalar": bytes.Clone(spk.X25519Private[:])}
	seed := map[string][]byte{"seed": bytes.Clone(otk.MLKEMSeed)}
	for _, c := range []struct {
		what    string
		value   any
		secret  map[string][]byte
		p, w    bool // whether %p and %w show the secret
		maskedV bool // whether %v shows the mask
	}{
		{"an X25519PrivateKey", spk.X25519Private, scalar, true, true, true},
		{"a SignedPreKeyRestoreParams", spk, scalar, true, true, true},
		{"a *SignedPreKeyRestoreParams", &spk, scalar, false, true, true},
		{"an MLKEMSeed", otk.MLKEMSeed, seed, false, true, true},
		{"an array of an MLKEMSeed", [1]MLKEMSeed{otk.MLKEMSeed}, seed, true, true, true},
		{"a OneTimePreKeyRestoreParams", otk, seed, true, true, true},
	} {
		for verb, want := range map[string]bool{"%p": c.p, "%w": c.w} {
			if shows := printedSecret(printedWith(verb, c.value), c.secret) != ""; shows != want {
				t.Errorf("%s of %s shows its private bytes: %v, want %v", verb, c.what, shows, want)
			}
		}
		if printed := printedWith("%v", c.value); printedSecret(printed, c.secret) != "" || !strings.Contains(printed, "(…)") {
			t.Errorf("%%v of %s does not show the mask alone: %.120s", c.what, printed)
		}
	}
	wrapped := fmt.Errorf(strings.Repeat("%w", 1), spk.X25519Private)
	if printedSecret(wrapped.Error(), scalar) == "" {
		t.Errorf("fmt.Errorf with %%w of an X25519PrivateKey writes %q, which does not show the scalar", wrapped)
	}

	f := newProtocolFixture(t)
	identity := map[string][]byte{"ML-DSA seed": bytes.Clone(f.a.state.mlDSASeed[:]), "Ed25519 seed": bytes.Clone(f.a.state.edSeed[:])}
	for _, verb := range []string{"%p", "%w"} {
		if printed := printedWith(verb, f.a); printedSecret(printed, identity) != "" {
			t.Errorf("%s of an Identity shows its private key: %s", verb, printed)
		}
	}
}

// A pointer to a restore form that fmt reaches inside the value it prints,
// as an element of a slice, the value of a map, an element of an []any or
// an exported field of a caller's struct, is printed with %s, %q and %t,
// which do not apply to a pointer, in fmt's wrong-verb notation, where fmt
// calls no method: the private scalar shows byte for byte. With %v, %d or
// %x fmt prints the address, and the form by itself, or through a pointer
// passed to fmt, shows the mask with every verb but %p and %w.
func TestFmtPrintsARestoreFormRawThroughAPointerItReachesWithAVerbForNoPointer(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	scalar := map[string][]byte{"scalar": bytes.Clone(spk.X25519Private[:])}
	type exported struct{ Params *SignedPreKeyRestoreParams }
	for what, value := range map[string]any{
		"a []*SignedPreKeyRestoreParams":                          []*SignedPreKeyRestoreParams{&spk},
		"a map[string]*SignedPreKeyRestoreParams":                 map[string]*SignedPreKeyRestoreParams{"params": &spk},
		"an []any of a *SignedPreKeyRestoreParams":                []any{&spk},
		"a caller's struct with the pointer in an exported field": exported{&spk},
	} {
		for verb, want := range map[string]bool{"%s": true, "%q": true, "%t": true, "%v": false, "%d": false, "%x": false} {
			if shows := printedSecret(printedWith(verb, value), scalar) != ""; shows != want {
				t.Errorf("%s of %s shows the scalar: %v, want %v", verb, what, shows, want)
			}
		}
	}
	for _, verb := range nameAloneVerbs {
		for what, value := range map[string]any{"the parameters": spk, "a pointer to them": &spk} {
			if printedSecret(printedWith(verb, value), scalar) != "" {
				t.Errorf("%s of %s shows the scalar", verb, what)
			}
		}
	}
}
