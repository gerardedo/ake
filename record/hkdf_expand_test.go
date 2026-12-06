// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/hex"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
)

// The inner digest pins the truncation between the two compression passes.
// The PRK also checks recordHMAC under the zero salt that record Extract uses.
func TestRecordExtract32IntermediateVector(t *testing.T) {
	var root [32]byte
	for i := range root {
		root[i] = byte(i)
	}
	const wantInner = "bc00cb1a8e44a3c61ea9cb00bf1eac542a31e7d93e018a8bc88a2f8a936ab3183a939995655dd2ee46f265ea8d888044"
	const wantPRK = "79faab675751f724f82634db3212fedb20fc76151305be0d12c946a7f62a9aac22af76ea232f604fb4a30c23e291fb53"

	inner := sha512.Sum384(append(bytes.Repeat([]byte{0x36}, sha512.BlockSize), root[:]...))
	if hex.EncodeToString(inner[:]) != wantInner {
		t.Fatalf("inner digest = %x, want %s", inner, wantInner)
	}
	outer := sha512.Sum384(append(bytes.Repeat([]byte{0x5c}, sha512.BlockSize), inner[:]...))
	if hex.EncodeToString(outer[:]) != wantPRK {
		t.Fatalf("outer digest = %x, want %s", outer, wantPRK)
	}
	var salt, prk [sha512.Size384]byte
	recordHMAC(salt[:], root[:], &prk)
	if prk != outer {
		t.Fatalf("record Extract = %x, want %x", prk, outer)
	}
}

func TestHMACSHA384ExpandMatchesHKDF(t *testing.T) {
	rng := rand.New(rand.NewPCG(0x48504b44, 0x45585041))
	var key [32]byte
	var info [hkdfExpandMaxInfo]byte
	for trial := range 32 {
		for i := range key {
			key[i] = byte(rng.Uint32())
		}
		for i := range info {
			info[i] = byte(rng.Uint32())
		}
		for n := range hkdfExpandMaxInfo + 1 {
			want, err := hkdf.Key(sha512.New384, key[:], nil, string(info[:n]), 32)
			if err != nil {
				t.Fatalf("trial %d, info length %d: reference: %v", trial, n, err)
			}
			var got [32]byte
			hkdfSHA384(&key, info[:n], &got)
			if !bytes.Equal(got[:], want) {
				t.Fatalf("trial %d, info length %d: got %x, want %x", trial, n, got, want)
			}
		}
	}
}

func TestHMACSHA384ExpandAllocatesNothing(t *testing.T) {
	var key, out [32]byte
	var info [88]byte
	if got := testing.AllocsPerRun(1000, func() {
		hkdfSHA384(&key, info[:], &out)
	}); got != 0 {
		t.Fatalf("allocations = %v, want 0", got)
	}
}

// An info longer than hkdfExpandMaxInfo does not fit the pass's fixed input
// array: the pass panics with the package's prefix before it writes any
// output, and an info of exactly that length is expanded.
func TestHMACSHA384ExpandPanicsOnAnInfoLongerThanThePackageMaximum(t *testing.T) {
	var key, out [32]byte
	key[0] = 1
	var info [hkdfExpandMaxInfo + 1]byte
	hkdfSHA384(&key, info[:hkdfExpandMaxInfo], &out)
	if out == ([32]byte{}) {
		t.Fatal("an info of the package maximum gave no output")
	}
	want := out
	defer func() {
		const text = "ake/record: HKDF info is longer than the package maximum"
		if got := recover(); got != text {
			t.Fatalf("panic = %v, want %q", got, text)
		}
		if out != want {
			t.Fatal("the refused expansion wrote its output")
		}
	}()
	hkdfSHA384(&key, info[:], &out)
}

// packageCryptoImports returns imports of crypto/hkdf and crypto/hmac in
// non-test files. The record layer's expansions and ratchets use fixed stack
// arrays so the package can clear their pads and intermediate values.
func packageCryptoImports(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == "crypto/hkdf" || path == "crypto/hmac" {
				found = append(found, fset.Position(spec.Pos()).String()+" ("+path+")")
			}
		}
	}
	return found
}

func TestRecordSourceUsesNoCryptoHMACOrHKDF(t *testing.T) {
	for _, reference := range packageCryptoImports(t) {
		t.Errorf("%s imports a heap-backed HMAC or HKDF implementation", reference)
	}
}

// The same-callee public pass clears the expansion's own frames. These nine
// calls in its callers repeat the last derivation under a public zero root
// through each outer frame that handles an epoch root: in newFromRoot, the
// first rekey secret, the admission key and the chains; in stageRekey, the
// admission key, the responder's chains and the initiator's confirmation; in
// AcceptRekeyConfirmation, the expected confirmation of an unmatched value
// and the reply; and in newSaltedChannel, the salted root. The dead-stack
// survey measures why they exist, all but the unmatched value's, which no
// scan reaches and which is kept as the twin of the reply's, and the
// admission key's two, kept as the twins of the derivations beside them;
// this source check prevents a cleanup from silently removing one.
func TestExpansionCallersKeepTheirPublicOverwrite(t *testing.T) {
	tests := []struct {
		file  string
		call  string
		count int
	}{
		{"record.go", "deriveInitialRekeySecret(&zeroRoot", 1},
		{"record.go", "deriveAdmitKey(&zeroRoot", 2},
		{"record.go", "deriveChains(&zeroRoot", 2},
		{"record.go", "deriveRekeyConfirmation(&zeroRoot", 3},
		{"link_root.go", "hkdfSHA384(&zero", 1},
	}
	for _, test := range tests {
		source, err := os.ReadFile(test.file)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Count(source, []byte(test.call)); got != test.count {
			t.Errorf("%s has %d calls containing %q, want %d", test.file, got, test.call, test.count)
		}
	}
}
