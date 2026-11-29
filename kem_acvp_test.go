// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// nistMLKEM1024KeyGenVector is the shape of testdata/nist-acvp-mlkem1024-keygen.json:
// a single NIST ACVP ML-KEM-1024 keyGen test case, plus provenance for the
// externally sourced (d, z, ek). See the file's own "_immutable" field and
// AGENTS.md — it is never regenerated or hand-edited.
type nistMLKEM1024KeyGenVector struct {
	Algorithm    string `json:"algorithm"`
	Mode         string `json:"mode"`
	Revision     string `json:"revision"`
	ParameterSet string `json:"parameterSet"`
	TgID         int    `json:"tgId"`
	TcID         int    `json:"tcId"`
	D            string `json:"d"`
	Z            string `json:"z"`
	Ek           string `json:"ek"`
}

func loadJSONFixture(t *testing.T, path string, v interface{}) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func decodeHexField(t *testing.T, name, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return b
}

// TestNISTMLKEM1024KeyGen anchors ake's ML-KEM-1024 usage to a NIST ACVP keyGen
// test vector: expanding the (d, z) seed with the standard library must
// reproduce the ACVP-published encapsulation key exactly. This uses only
// crypto/mlkem — no independent implementation is available to Go for this
// case (NIST publishes no importable expanded decapsulation key), so the
// independent cross-check lives in the conformance module (see
// kat-kem-bridge.json and conformance/mlkem_crosscheck_test.go), which links
// this same (d, z) into a deterministic (ct, ss) via Cloudflare's CIRCL.
func TestNISTMLKEM1024KeyGen(t *testing.T) {
	var vec nistMLKEM1024KeyGenVector
	loadJSONFixture(t, "testdata/nist-acvp-mlkem1024-keygen.json", &vec)

	if vec.Algorithm != "ML-KEM" || vec.Mode != "keyGen" || vec.Revision != "FIPS203" || vec.ParameterSet != "ML-KEM-1024" {
		t.Fatalf("unexpected vector metadata: %+v", vec)
	}

	d := decodeHexField(t, "d", vec.D)
	z := decodeHexField(t, "z", vec.Z)
	wantEk := decodeHexField(t, "ek", vec.Ek)

	seed := append(append([]byte{}, d...), z...)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024(d||z): %v", err)
	}
	gotEk := dk.EncapsulationKey().Bytes()

	if !bytes.Equal(gotEk, wantEk) {
		t.Fatalf("encapsulation key mismatch for NIST ACVP tgId=%d tcId=%d:\ngot  %x\nwant %x", vec.TgID, vec.TcID, gotEk, wantEk)
	}
}

// kemBridgeVector is the shape of testdata/kat-kem-bridge.json: the linked
// tuple {d, z, ek, m, ct, ss} produced by the conformance module's independent
// CIRCL implementation (see conformance/mlkem_crosscheck_test.go and README.md).
// This file is immutable.
type kemBridgeVector struct {
	D  string `json:"d"`
	Z  string `json:"z"`
	Ek string `json:"ek"`
	M  string `json:"m"`
	Ct string `json:"ct"`
	Ss string `json:"ss"`

	KeygenSource    acvpSource `json:"keygenSource"`
	EncapSourceForM acvpSource `json:"encapSourceForM"`
}

// acvpSource says where a NIST ACVP value was taken from: a file of the
// ACVP-Server repository at one commit. SHA256 is the digest of that whole
// file as the repository holds it at that commit. The tree holds one test
// case of the file and not the file, so the digest cannot be recomputed
// here: it is what a reader who fetches the file compares it with.
type acvpSource struct {
	Repo   string `json:"repo"`
	Commit string `json:"commit"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// acvpExcerpt is what the two NIST ACVP excerpts under testdata have in
// common with the bridge: the values of one test case and their source.
type acvpExcerpt struct {
	Source acvpSource `json:"source"`
	D      string     `json:"d"`
	Z      string     `json:"z"`
	Ek     string     `json:"ek"`
	M      string     `json:"m"`
}

// The bridge's inputs are the NIST values it says they are. Its d, z and
// ek are those of the key-generation case in
// testdata/nist-acvp-mlkem1024-keygen.json, and its m, the randomness the
// ciphertext was encapsulated with, is that of the encapsulation case in
// testdata/nist-acvp-mlkem1024-encap.json. Each of the bridge's two source
// records is the one the excerpt itself gives, field for field.
//
// The digests in the source records are of the upstream files, which are
// not in the tree, so the test cannot recompute them. It holds that each
// is a SHA-256 in lowercase hexadecimal, that the bridge and the excerpt
// state the same one, and that the two files have different ones.
func TestKEMBridgeVectorInputsAreTheNISTCases(t *testing.T) {
	var bridge kemBridgeVector
	loadJSONFixture(t, "testdata/kat-kem-bridge.json", &bridge)
	var keygen, encap acvpExcerpt
	loadJSONFixture(t, "testdata/nist-acvp-mlkem1024-keygen.json", &keygen)
	loadJSONFixture(t, "testdata/nist-acvp-mlkem1024-encap.json", &encap)

	if len(decodeHexField(t, "m", bridge.M)) != 32 {
		t.Fatalf("the bridge's m is %d hexadecimal characters, want 32 bytes", len(bridge.M))
	}
	if bridge.M != encap.M {
		t.Errorf("the bridge's m is %s, and the NIST encapsulation case's is %s", bridge.M, encap.M)
	}
	if bridge.D != keygen.D || bridge.Z != keygen.Z || bridge.Ek != keygen.Ek {
		t.Error("the bridge's d, z and ek are not those of the NIST key-generation case")
	}
	if bridge.KeygenSource != keygen.Source {
		t.Errorf("the bridge's keygenSource is %+v, and the key-generation excerpt's source is %+v", bridge.KeygenSource, keygen.Source)
	}
	if bridge.EncapSourceForM != encap.Source {
		t.Errorf("the bridge's encapSourceForM is %+v, and the encapsulation excerpt's source is %+v", bridge.EncapSourceForM, encap.Source)
	}
	for name, source := range map[string]acvpSource{"keygenSource": bridge.KeygenSource, "encapSourceForM": bridge.EncapSourceForM} {
		digest, err := hex.DecodeString(source.SHA256)
		if err != nil || len(digest) != 32 || source.SHA256 != hex.EncodeToString(digest) {
			t.Errorf("%s.sha256 is %q, not a SHA-256 in lowercase hexadecimal", name, source.SHA256)
		}
		if source.Repo == "" || len(source.Commit) != 40 || source.Path == "" {
			t.Errorf("%s does not name a file of a repository at a commit: %+v", name, source)
		}
	}
	if bridge.KeygenSource.SHA256 == bridge.EncapSourceForM.SHA256 || bridge.KeygenSource.Path == bridge.EncapSourceForM.Path {
		t.Error("the bridge gives one file as the source of both the key-generation case and the encapsulation case")
	}
}

// TestKEMBridgeVector re-verifies, using only the standard library, the two
// production-Go-facing halves of the linked bridge recorded in
// kat-kem-bridge.json: that (d, z) expands to the recorded ek (already
// covered by TestNISTMLKEM1024KeyGen, restated here against the bridge file
// itself), and that decapsulating the bridge ciphertext with (d, z) yields
// the bridge shared secret. The bridge's ct/ss were produced by CIRCL (an
// independent implementation, conformance/mlkem_crosscheck_test.go); this test is
// the production-Go side of that cross-implementation agreement, and is
// exactly the seam the protocol-level known-answer test relies on (it
// injects this ct as the initiator's encapsulation output and lets
// production Accept decapsulate it).
func TestKEMBridgeVector(t *testing.T) {
	var vec kemBridgeVector
	loadJSONFixture(t, "testdata/kat-kem-bridge.json", &vec)

	d := decodeHexField(t, "d", vec.D)
	z := decodeHexField(t, "z", vec.Z)
	wantEk := decodeHexField(t, "ek", vec.Ek)
	ct := decodeHexField(t, "ct", vec.Ct)
	wantSs := decodeHexField(t, "ss", vec.Ss)

	seed := append(append([]byte{}, d...), z...)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024(d||z): %v", err)
	}
	if gotEk := dk.EncapsulationKey().Bytes(); !bytes.Equal(gotEk, wantEk) {
		t.Fatalf("bridge encapsulation key mismatch:\ngot  %x\nwant %x", gotEk, wantEk)
	}

	gotSs, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate(bridge ct): %v", err)
	}
	if !bytes.Equal(gotSs, wantSs) {
		t.Fatalf("bridge shared secret mismatch:\ngot  %x\nwant %x", gotSs, wantSs)
	}
}
