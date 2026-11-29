// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// zeroRandomReader stands for the weakest reader a program could install in
// crypto/rand.Reader: it fills every request with zero bytes.
type zeroRandomReader struct{}

func (zeroRandomReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// The package takes the system's random source once, at initialisation. A
// reader assigned to crypto/rand.Reader afterwards is not followed: with a
// zero-filled one installed, group keys, their derived identifiers and the
// nonces of group messages are still fresh.
func TestAssignedRandReaderIsNotFollowed(t *testing.T) {
	previous := rand.Reader
	rand.Reader = zeroRandomReader{}
	defer func() { rand.Reader = previous }()

	firstID, firstKey, err := newGroupKey()
	if err != nil {
		t.Fatal(err)
	}
	secondID, secondKey, err := newGroupKey()
	if err != nil {
		t.Fatal(err)
	}
	if firstID == secondID {
		t.Fatal("two generated group keys have the same identifier")
	}
	if bytes.Equal(firstKey, secondKey) {
		t.Fatal("two generated group keys are the same key")
	}
	firstDigest := sha512.Sum384(firstKey)
	if want := "gk-" + hex.EncodeToString(firstDigest[:]); firstID != want {
		t.Fatalf("group key identifier = %q, want SHA-384-derived %q", firstID, want)
	}
	if bytes.Equal(firstKey, make([]byte, GroupKeyLen)) || bytes.Equal(secondKey, make([]byte, GroupKeyLen)) {
		t.Fatal("a group key came from the assigned reader's bytes")
	}

	// Two clusters do not share the initial key derived from their secret.
	one, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	two, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one.initialKey, two.initialKey) {
		t.Fatal("two clusters derived the same initial key")
	}

	// Two messages under one sender key: a repeated nonce here gives up the
	// plaintexts and the authentication key.
	party, err := NewParty("sender", NewDirectory())
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	first, err := party.groupSeal(firstKey, firstID, []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := party.groupSeal(firstKey, firstID, []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatal("two group-message nonces under one sender key are equal")
	}
	if bytes.Equal(first.Nonce, make([]byte, len(first.Nonce))) || bytes.Equal(second.Nonce, make([]byte, len(second.Nonce))) {
		t.Fatal("a group-message nonce came from the assigned reader's bytes")
	}
}
