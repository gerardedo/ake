// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The package documentation and SPEC describe the owned-state KDF and its
// measured erasure properties. These are deliberately narrower claims than
// complete physical erasure by the Go compiler or runtime.
func TestDocumentsDescribeOwnedStateHKDF(t *testing.T) {
	for _, c := range []struct {
		document string
		words    []string
	}{
		{"doc.go", []string{
			"The handshake KDF, directional-key derivations and exports use this package's own fixed-output HKDF-SHA384 implementation, whose outputs are HKDF-SHA384 as RFC 5869 defines it; its tests compare them with crypto/hkdf.",
			"It returns no secret-bearing working slice, clears the HMAC pads, inner hashes, pseudorandom key and input-keying-material buffer it owns, and reuses its SHA-384 object for an all-public computation before dropping it.",
			"Heap tests with positive controls find no eight consecutive bytes of any of the four DH values, the ML-KEM shared secret, the extracted pseudorandom key or session secret after derivation, and none of the session secret, directional keys or an export after Session.Zero.",
		}},
		{"SPEC.md", []string{
			"The handshake KDF, directional-key derivations and exports use the implementation's own fixed-output HKDF-SHA384, whose outputs are HKDF-SHA384 as RFC 5869 defines it (its tests compare them with `crypto/hkdf`); the record layer's chain keys of every epoch, rekey confirmations, first rekey secret and Link-salted root use zero-salt Extract on a 32-byte root followed by a one-block Expand.",
			"The core implementation returns no secret-bearing working slice, clears the HMAC pads, inner hashes, pseudorandom key and input-keying-material buffer it owns, and reuses its SHA-384 object for an all-public computation before dropping it.",
			"Heap tests with positive controls find no eight consecutive bytes of any of the four DH values, `KEM_SS`, the extracted pseudorandom key or `SK` after section 7, and none of `SK`, either directional key or an export after `Zero`.",
		}},
	} {
		text := foldDocument(t, c.document)
		for _, words := range c.words {
			if !strings.Contains(text, words) {
				t.Errorf("%s does not say: %s", c.document, words)
			}
		}
	}
}

// No production package uses crypto/hmac or crypto/hkdf. The fixed-output
// forms in internal/hkdf32 and record keep their intermediate state in memory
// their own package owns and can clear or publicly overwrite. Tests may
// import the standard packages as independent references.
func TestProductionSourceUsesNoCryptoHMACOrHKDF(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == ".git" || strings.HasPrefix(path, ".git"+string(filepath.Separator)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if importPath == "crypto/hmac" || importPath == "crypto/hkdf" {
				t.Errorf("%s imports %s", fset.Position(spec.Pos()), importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
