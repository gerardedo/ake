// SPDX-License-Identifier: Apache-2.0

package ake

import "testing"

// A signed prekey's identifier is immutable. Generation and restoration cache
// it so manager lookups do not repeatedly frame the signed statement and
// validate the composite public identity.
func TestSignedPreKeyIDIsCachedAfterGenerationAndRestore(t *testing.T) {
	f := newProtocolFixture(t)
	restore, _ := restoreFixture(t, f)
	restored, err := f.b.SignedPreKeyFromPrivate(restore)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Zero()

	want := f.spk.ID()
	for name, pair := range map[string]*SignedPreKeyPair{
		"generated": f.spk,
		"restored":  restored,
	} {
		var got SignedPreKeyID
		allocs := testing.AllocsPerRun(100, func() {
			got = pair.ID()
		})
		if got != want {
			t.Errorf("%s ID = %q, want %q", name, got, want)
		}
		if allocs != 0 {
			t.Errorf("%s ID allocated %v times per call, want 0", name, allocs)
		}
	}
}
