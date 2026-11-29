// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"fmt"
	"strings"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
	"edo.dev/ake/record"
)

// The names the package documentation gives for what fmt prints of the types
// that hold a private key are the ones fmt prints, of each package, and a nil
// one prints as the documentation says. A value that no constructor
// returned prints as its name like any other, since Format reads no field.
func TestDocumentsGiveTheNamesKeyHoldersPrintAs(t *testing.T) {
	doc := foldedPackageDocumentation(t)
	name := func(v any) string { return fmt.Sprint(v) }
	for _, sentence := range []string{
		fmt.Sprintf("Identity, SignedPreKeyPair, OneTimePreKeyPair, PendingSession and Session print as %q, %q and so on;",
			name(new(ake.Identity)), name(new(ake.SignedPreKeyPair))),
		fmt.Sprintf("record.Channel, record.Driver and record.Link as %q, %q and %q;",
			name(new(record.Channel)), name(new(record.Driver)), name(new(record.Link))),
		fmt.Sprintf("prekey.Manager, prekey.Rotation and prekey.Replenishment as %q, %q and %q.",
			name(new(prekey.Manager)), name(new(prekey.Rotation)), name(new(prekey.Replenishment))),
		fmt.Sprintf("A nil one prints as %q.", name((*prekey.Manager)(nil))),
	} {
		if !strings.Contains(doc, sentence) {
			t.Errorf("doc.go does not say: %s", sentence)
		}
	}
	// The three types the sentence of the root package leaves to "and so on".
	for _, v := range []any{new(ake.OneTimePreKeyPair), new(ake.PendingSession), new(ake.Session)} {
		if got, want := name(v), strings.TrimPrefix(fmt.Sprintf("%T", v), "*ake.")+"(…)"; got != want {
			t.Errorf("a %T prints as %q, and doc.go gives the name of each followed by (…), %q", v, got, want)
		}
	}
}
