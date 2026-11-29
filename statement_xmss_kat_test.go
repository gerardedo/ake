// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"edo.dev/ake/internal/xmss"
)

type statementXMSSVector struct {
	Profile       string                    `json:"profile"`
	InitialState  string                    `json:"initial_state"`
	RandomizerKey string                    `json:"randomizer_key"`
	PublicSeed    string                    `json:"public_seed"`
	PublicKey     string                    `json:"public_key"`
	TreeSHA384    string                    `json:"tree_sha384"`
	Message       string                    `json:"message"`
	Framing       statementXMSSFraming      `json:"framing"`
	Cases         []statementXMSSVectorCase `json:"cases"`
}

type statementXMSSFraming struct {
	KeyID               string `json:"key_id"`
	Index               uint32 `json:"index"`
	Kind                byte   `json:"kind"`
	StatementInput      string `json:"statement_input"`
	SignatureWireSHA384 string `json:"signature_wire_sha384"`
}

type statementXMSSVectorCase struct {
	Index     uint32 `json:"index"`
	State     string `json:"state"`
	Signature string `json:"signature"`
	NextState string `json:"next_state"`
}

func vectorBytes(t *testing.T, encoded string, size int) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) != size {
		t.Fatalf("vector value has %d bytes, want %d: %v", len(decoded), size, err)
	}
	return decoded
}

func TestStatementXMSSMatchesIndependentPythonVector(t *testing.T) {
	encoded, err := os.ReadFile("testdata/statement-xmss-kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector statementXMSSVector
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatal(err)
	}
	if vector.Profile != "XMSS-SHA2_10_256 with forward-evolving FsGen" {
		t.Fatalf("unknown profile %q", vector.Profile)
	}
	var initial, randomizer, publicSeed [xmss.N]byte
	copy(initial[:], vectorBytes(t, vector.InitialState, xmss.N))
	copy(randomizer[:], vectorBytes(t, vector.RandomizerKey, xmss.N))
	copy(publicSeed[:], vectorBytes(t, vector.PublicSeed, xmss.N))
	publicKey, tree, err := xmss.Generate(&initial, &publicSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tree)
	if got := hex.EncodeToString(publicKey[:]); got != vector.PublicKey {
		t.Fatalf("public key = %s, want %s", got, vector.PublicKey)
	}
	treeDigest := sha512.Sum384(tree)
	if got := hex.EncodeToString(treeDigest[:]); got != vector.TreeSHA384 {
		t.Fatalf("tree SHA-384 = %s, want %s", got, vector.TreeSHA384)
	}
	message := vectorBytes(t, vector.Message, len("ake statement XMSS conformance v1"))
	var keyID StatementKeyID
	copy(keyID[:], vectorBytes(t, vector.Framing.KeyID, len(keyID)))
	input := statementInput(keyID, vector.Framing.Index, vector.Framing.Kind, message)
	if got := hex.EncodeToString(input); got != vector.Framing.StatementInput {
		t.Fatalf("statement input = %s, want %s", got, vector.Framing.StatementInput)
	}
	static := make([]byte, SignatureSize)
	for i := range static {
		static[i] = byte(i * 3)
	}
	dummyXMSS := make([]byte, StatementXMSSSignatureSize)
	for i := range dummyXMSS {
		dummyXMSS[i] = byte(i*5 + 7)
	}
	copy(dummyXMSS[:4], []byte{byte(vector.Framing.Index >> 24), byte(vector.Framing.Index >> 16), byte(vector.Framing.Index >> 8), byte(vector.Framing.Index)})
	wire := marshalStatementSignature(keyID, vector.Framing.Index, vector.Framing.Kind, static, dummyXMSS)
	wireDigest := sha512.Sum384(wire)
	if got := hex.EncodeToString(wireDigest[:]); got != vector.Framing.SignatureWireSHA384 {
		t.Fatalf("statement signature wire SHA-384 = %s, want %s", got, vector.Framing.SignatureWireSHA384)
	}
	if _, err := parseStatementSignature(wire); err != nil {
		t.Fatalf("independently framed statement signature was not canonical: %v", err)
	}
	seen := make(map[uint32]bool)
	for _, test := range vector.Cases {
		if seen[test.Index] {
			t.Fatalf("duplicate vector case for index %d", test.Index)
		}
		seen[test.Index] = true
		var state [xmss.N]byte
		copy(state[:], vectorBytes(t, test.State, xmss.N))
		var signature xmss.Signature
		var next [xmss.N]byte
		if err := xmss.Sign(&state, &randomizer, &publicKey, tree, test.Index, message, &signature, &next); err != nil {
			t.Fatalf("index %d: %v", test.Index, err)
		}
		if got := hex.EncodeToString(signature[:]); got != test.Signature {
			t.Fatalf("index %d signature differs from Python vector", test.Index)
		}
		if got := hex.EncodeToString(next[:]); got != test.NextState {
			t.Fatalf("index %d next state = %s, want %s", test.Index, got, test.NextState)
		}
		if !xmss.Verify(publicKey[:], message, signature[:]) {
			t.Fatalf("index %d vector signature did not verify", test.Index)
		}
	}
	for _, required := range []uint32{0, 1, xmss.LeafCount - 1} {
		if !seen[required] {
			t.Fatalf("vector has no case for index %d", required)
		}
	}
}
