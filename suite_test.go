// SPDX-License-Identifier: Apache-2.0

package ake

import "testing"

// TestSuiteConstant pins the suite identifier literal. Any change here is a
// wire-format-relevant change and must be treated as such.
func TestSuiteConstant(t *testing.T) {
	t.Parallel()
	const want = "ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM"
	if Suite != want {
		t.Fatalf("Suite = %q, want %q", Suite, want)
	}
}

// TestSuiteLabelsDistinct checks that the new domain-separation labels are
// non-empty and pairwise distinct from each other and from the existing
// directional/export labels, so no two derivations can collide.
func TestSuiteLabelsDistinct(t *testing.T) {
	t.Parallel()
	labels := map[string]string{
		"kdfInfoLabel":                 kdfInfoLabel,
		"transcriptLabel":              transcriptLabel,
		"handshakeLabel":               handshakeLabel,
		"dirLabelInitiatorToResponder": dirLabelInitiatorToResponder,
		"dirLabelResponderToInitiator": dirLabelResponderToInitiator,
		"exportLabelPrefix":            exportLabelPrefix,
		"signedPreKeyIDPrefix":         signedPreKeyIDPrefix,
		"oneTimePreKeyLabel":           oneTimePreKeyLabel,
	}
	seen := make(map[string]string, len(labels))
	for name, val := range labels {
		if val == "" {
			t.Fatalf("%s is empty", name)
		}
		if other, ok := seen[val]; ok {
			t.Fatalf("%s and %s share the same label %q", name, other, val)
		}
		seen[val] = name
	}
}

// TestMaxAppInfoLen pins the new bound and confirms it does not collide
// with, or silently renumber, the existing bounds.
func TestMaxAppInfoLen(t *testing.T) {
	t.Parallel()
	if MaxAppInfoLen != 255 {
		t.Fatalf("MaxAppInfoLen = %d, want 255", MaxAppInfoLen)
	}
	if MaxContextLen != 255 {
		t.Fatalf("MaxContextLen = %d, want 255 (must not be renumbered)", MaxContextLen)
	}
	if MaxPartyIDLen != 255 {
		t.Fatalf("MaxPartyIDLen = %d, want 255 (must not be renumbered)", MaxPartyIDLen)
	}
	if oneTimePreKeyIDLen != 32 {
		t.Fatalf("oneTimePreKeyIDLen = %d, want 32 (canonical lowercase-hex identifier)", oneTimePreKeyIDLen)
	}
	if signedPreKeyIDLen != 32 {
		t.Fatalf("signedPreKeyIDLen = %d, want 32 (canonical lowercase-hex identifier)", signedPreKeyIDLen)
	}
}
