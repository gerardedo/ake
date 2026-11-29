// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"edo.dev/ake"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
)

// This file contains the cloudflare/circl ML-KEM use: an independent
// (non-stdlib) ML-KEM-1024 implementation, confined with the ML-DSA cross-check
// to this isolated conformance module so it can never become a dependency of
// the library (go
// list -deps of the root package does not include it; see README.md). It exists to
// cross-check crypto/mlkem's ML-KEM-1024 against NIST ACVP vectors that Go's
// own API cannot consume directly, and to produce the deterministic (ct, ss)
// bridge that testdata/kat-kem-bridge.json records and that the
// protocol-level known-answer test (kem_acvp_test.go, TestKEMBridgeVector)
// injects as the initiator's encapsulation output, and to decapsulate the
// ciphertexts this implementation's encapsulation makes at random.
//
// crypto/mlkem/mlkemtest.Encapsulate1024 is Go's OWN implementation exposed as
// a deterministic seam — it is deliberately not used here, because it proves
// nothing about cross-implementation agreement.

// nistMLKEM1024EncapVector mirrors testdata/nist-acvp-mlkem1024-encap.json.
type nistMLKEM1024EncapVector struct {
	Algorithm    string `json:"algorithm"`
	Mode         string `json:"mode"`
	Revision     string `json:"revision"`
	ParameterSet string `json:"parameterSet"`
	Function     string `json:"function"`
	TgID         int    `json:"tgId"`
	TcID         int    `json:"tcId"`
	Ek           string `json:"ek"`
	M            string `json:"m"`
	C            string `json:"c"`
	K            string `json:"k"`
}

// kemBridgeVector mirrors testdata/kat-kem-bridge.json — the linked tuple
// {d, z, ek, m, ct, ss}. This file is immutable; see its own "_immutable"
// field.
type kemBridgeVector struct {
	D  string `json:"d"`
	Z  string `json:"z"`
	Ek string `json:"ek"`
	M  string `json:"m"`
	Ct string `json:"ct"`
	Ss string `json:"ss"`
}

func loadCrosscheckFixture(t *testing.T, path string, v interface{}) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func decodeCrosscheckHex(t *testing.T, name, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return b
}

// TestCIRCLReproducesNISTEncap establishes CIRCL's independence and
// correctness: given the NIST ACVP encapsulation case's (ek, m), CIRCL's
// deterministic EncapsulateTo must reproduce NIST's published (ct, ss)
// exactly. This is the cross-implementation check that a keygen-only anchor
// plus a Go-generated ciphertext cannot provide.
func TestCIRCLReproducesNISTEncap(t *testing.T) {
	var vec nistMLKEM1024EncapVector
	loadCrosscheckFixture(t, "../testdata/nist-acvp-mlkem1024-encap.json", &vec)

	if vec.Algorithm != "ML-KEM" || vec.Mode != "encapDecap" || vec.Revision != "FIPS203" ||
		vec.ParameterSet != "ML-KEM-1024" || vec.Function != "encapsulation" {
		t.Fatalf("unexpected vector metadata: %+v", vec)
	}

	ek := decodeCrosscheckHex(t, "ek", vec.Ek)
	m := decodeCrosscheckHex(t, "m", vec.M)
	wantCt := decodeCrosscheckHex(t, "c", vec.C)
	wantSs := decodeCrosscheckHex(t, "k", vec.K)

	var pk mlkem1024.PublicKey
	if err := pk.Unpack(ek); err != nil {
		t.Fatalf("CIRCL Unpack(ek): %v", err)
	}

	ct := make([]byte, mlkem1024.CiphertextSize)
	ss := make([]byte, mlkem1024.SharedKeySize)
	pk.EncapsulateTo(ct, ss, m)

	if !bytes.Equal(ct, wantCt) {
		t.Fatalf("CIRCL ciphertext mismatch for NIST ACVP tgId=%d tcId=%d:\ngot  %x\nwant %x", vec.TgID, vec.TcID, ct, wantCt)
	}
	if !bytes.Equal(ss, wantSs) {
		t.Fatalf("CIRCL shared secret mismatch for NIST ACVP tgId=%d tcId=%d:\ngot  %x\nwant %x", vec.TgID, vec.TcID, ss, wantSs)
	}
}

// TestKEMBridge reproduces the full linked bridge recorded in
// testdata/kat-kem-bridge.json:
//
//  1. CIRCL derives a key pair from the NIST ACVP keyGen (d, z) and must
//     reproduce the recorded ek — the same claim TestNISTMLKEM1024KeyGen makes
//     with crypto/mlkem in the root module, now independently confirmed.
//  2. CIRCL deterministically encapsulates the recorded (NIST-sourced,
//     documented) m against that key and must reproduce the recorded (ct, ss).
//  3. Production Go (crypto/mlkem, not CIRCL) decapsulates that ct with
//     (d, z) and must obtain the same ss.
//
// Step 3 uses no CIRCL: it is the same stdlib-only claim
// TestKEMBridgeVector makes in the root module, restated here so this test
// carries the bridge end to end in one place. CIRCL never touches the root
// package: `go list -deps .` for edo.dev/ake does not mention it.
func TestKEMBridge(t *testing.T) {
	var vec kemBridgeVector
	loadCrosscheckFixture(t, "../testdata/kat-kem-bridge.json", &vec)

	d := decodeCrosscheckHex(t, "d", vec.D)
	z := decodeCrosscheckHex(t, "z", vec.Z)
	wantEk := decodeCrosscheckHex(t, "ek", vec.Ek)
	m := decodeCrosscheckHex(t, "m", vec.M)
	wantCt := decodeCrosscheckHex(t, "ct", vec.Ct)
	wantSs := decodeCrosscheckHex(t, "ss", vec.Ss)

	seed := append(append([]byte{}, d...), z...)

	circlPub, _ := mlkem1024.NewKeyFromSeed(seed)
	circlEk, err := circlPub.MarshalBinary()
	if err != nil {
		t.Fatalf("CIRCL MarshalBinary: %v", err)
	}
	if !bytes.Equal(circlEk, wantEk) {
		t.Fatalf("CIRCL-derived ek from d||z does not match bridge ek:\ngot  %x\nwant %x", circlEk, wantEk)
	}

	ct := make([]byte, mlkem1024.CiphertextSize)
	ss := make([]byte, mlkem1024.SharedKeySize)
	circlPub.EncapsulateTo(ct, ss, m)
	if !bytes.Equal(ct, wantCt) {
		t.Fatalf("CIRCL bridge ciphertext mismatch:\ngot  %x\nwant %x", ct, wantCt)
	}
	if !bytes.Equal(ss, wantSs) {
		t.Fatalf("CIRCL bridge shared secret mismatch:\ngot  %x\nwant %x", ss, wantSs)
	}

	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatalf("NewDecapsulationKey1024(d||z): %v", err)
	}
	goSs, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate(bridge ct): %v", err)
	}
	if !bytes.Equal(goSs, wantSs) {
		t.Fatalf("production Go decapsulation does not match bridge ss:\ngot  %x\nwant %x", goSs, wantSs)
	}
}

// TestCIRCLDecapsulatesTheLibrarysEncapsulation is the other direction of
// the bridge: CIRCL decapsulates ciphertexts that this implementation's
// production encapsulation made, at random, to a one-time prekey that
// ake.NewOneTimePreKeys generated, and obtains the shared secret the
// encapsulation gave. The encapsulation crypto/mlkem's Encapsulate makes
// returns its secret, which CIRCL's must equal. The one Initiate makes keeps
// its secret inside the handshake: CIRCL's must equal crypto/mlkem's
// decapsulation of that ciphertext, and Accept, which derives the session
// from that decapsulation, must open the initiator's first record, which
// it does only when the initiator encapsulated the same secret.
func TestCIRCLDecapsulatesTheLibrarysEncapsulation(t *testing.T) {
	a := newEndpoint(t, "alice", 0)
	b := newEndpoint(t, "bob", 1)
	_, seed, err := b.otks[0].Private()
	if err != nil {
		t.Fatal(err)
	}
	_, circlKey := mlkem1024.NewKeyFromSeed(seed)
	circlDecapsulate := func(ct []byte) []byte {
		ss := make([]byte, mlkem1024.SharedKeySize)
		circlKey.DecapsulateTo(ss, ct)
		return ss
	}

	public := b.otks[0].Public()
	ek, err := mlkem.NewEncapsulationKey1024(public.MLKEM[:])
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		ss, ct := ek.Encapsulate()
		if got := circlDecapsulate(ct); !bytes.Equal(got, ss) {
			t.Fatalf("encapsulation %d: CIRCL decapsulates %x, and crypto/mlkem encapsulated %x", i, got, ss)
		}
	}

	peer, otk := verifiedPeer(t, b, 0)
	session, msg, err := ake.Initiate(a.id, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Zero)
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatal(err)
	}
	goSs, err := dk.Decapsulate(msg.MLKEMCiphertext[:])
	if err != nil {
		t.Fatal(err)
	}
	if got := circlDecapsulate(msg.MLKEMCiphertext[:]); !bytes.Equal(got, goSs) {
		t.Fatalf("CIRCL decapsulates the handshake's ciphertext to %x, and crypto/mlkem to %x", got, goSs)
	}
	pending, err := ake.Accept(context.Background(), b.id, b.spk, b.store, msg, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: a.id.Public(), ExpectedAppInfo: testSessionInfo,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := session.Seal([]byte("first record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "first record" {
		t.Fatalf("the responder opens the first record as %q, %v: the two ends did not derive one secret", plaintext, err)
	}
	opened.Zero()
}
