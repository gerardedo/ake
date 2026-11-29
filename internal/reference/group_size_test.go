// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"math"
	"testing"
)

func TestGroupRecordBoundsAreCheckedBeforeCryptographicWork(t *testing.T) {
	sealLimit := min(groupGCMMaxPlaintext, uint64(math.MaxInt-groupNonceSize-groupTagSize))
	if !groupSealable(int(sealLimit)) {
		t.Fatalf("GroupSeal refuses its boundary, %d bytes", sealLimit)
	}
	if sealLimit < math.MaxInt && groupSealable(int(sealLimit+1)) {
		t.Fatalf("GroupSeal accepts %d bytes, beyond its boundary", sealLimit+1)
	}

	cipherLimit := min(groupGCMMaxPlaintext+groupTagSize, uint64(math.MaxInt-groupNonceSize))
	if !groupCiphertextAllowed(int(cipherLimit)) {
		t.Fatalf("GroupOpen refuses its ciphertext boundary, %d bytes", cipherLimit)
	}
	if cipherLimit < math.MaxInt && groupCiphertextAllowed(int(cipherLimit+1)) {
		t.Fatalf("GroupOpen accepts %d bytes, beyond its ciphertext boundary", cipherLimit+1)
	}
	if groupCiphertextAllowed(groupTagSize - 1) {
		t.Fatal("GroupOpen accepts a ciphertext shorter than its GCM tag")
	}

	members := groupMembers(t, "alice", "bob")
	if _, err := members[0].GroupSeal(fakeLength(t, int(sealLimit+1))); err == nil {
		t.Fatal("GroupSeal accepted a plaintext beyond its bound")
	}
	message := &GroupMessage{
		KeyID:      members[0].GroupKeyID(),
		Sender:     "alice",
		Nonce:      make([]byte, groupNonceSize),
		Ciphertext: fakeLength(t, int(cipherLimit+1)),
	}
	if _, err := members[1].GroupOpen(message); err == nil {
		t.Fatal("GroupOpen accepted a ciphertext beyond its bound")
	}
}
