// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"testing"
)

// groupMembers joins the given members to a new Cluster and returns them in
// that order.
func groupMembers(t *testing.T, ids ...string) []*Party {
	t.Helper()
	c := newTestCluster(t)
	for _, id := range ids {
		if _, err := c.Join(id); err != nil {
			t.Fatalf("join %s: %v", id, err)
		}
	}
	members := make([]*Party, len(ids))
	for i, id := range ids {
		m, ok := c.Member(id)
		if !ok {
			t.Fatalf("member %s is not in the cluster", id)
		}
		members[i] = m
	}
	return members
}

// The Nonce of a sealed group message ends where its Ciphertext begins, and
// has no room past its twelve bytes: an append to it makes a new array and
// leaves the Ciphertext as it was. Seal writes the nonce and the ciphertext
// into one buffer, so a Nonce that shared the buffer's capacity would have
// the append write over the first bytes of the ciphertext, and the message
// would not open.
func TestGroupMessageNonceAppendLeavesTheCiphertext(t *testing.T) {
	members := groupMembers(t, "a", "b")
	sealed, err := members[0].GroupSeal([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := bytes.Clone(sealed.Ciphertext)
	if len(sealed.Nonce) != groupNonceSize || cap(sealed.Nonce) != groupNonceSize {
		t.Errorf("the Nonce has length %d and capacity %d, want %d and %d", len(sealed.Nonce), cap(sealed.Nonce), groupNonceSize, groupNonceSize)
	}
	_ = append(sealed.Nonce, bytes.Repeat([]byte{0xAA}, 16)...)
	if !bytes.Equal(sealed.Ciphertext, ciphertext) {
		t.Fatalf("an append to the Nonce changed the Ciphertext:\n got %x\nwant %x", sealed.Ciphertext, ciphertext)
	}
	if pt, err := members[1].GroupOpen(sealed); err != nil || !bytes.Equal(pt, []byte("payload")) {
		t.Fatalf("after an append to its Nonce the message opened as %q, %v: want %q", pt, err, "payload")
	}
}

// A group message whose Nonce is not twelve bytes does not open, even where
// its Nonce and Ciphertext together are the bytes Seal wrote: a byte moved
// from the end of the Nonce to the front of the Ciphertext, or from the
// front of the Ciphertext to the end of the Nonce. Such a copy is a message
// of other fields, with a replay fingerprint of its own, so a member that
// opened the message as sealed would open the copy as a second message, and
// one that did not would open it in place of the original.
func TestGroupOpenRefusesAMessageWithAByteMovedAcrossTheNonce(t *testing.T) {
	members := groupMembers(t, "a", "b", "c")
	sealed, err := members[0].GroupSeal([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	moved := map[string]*GroupMessage{
		"the Nonce's last byte moved into the Ciphertext": {
			KeyID:      sealed.KeyID,
			Sender:     sealed.Sender,
			Nonce:      bytes.Clone(sealed.Nonce[:groupNonceSize-1]),
			Ciphertext: append([]byte{sealed.Nonce[groupNonceSize-1]}, sealed.Ciphertext...),
		},
		"the Ciphertext's first byte moved into the Nonce": {
			KeyID:      sealed.KeyID,
			Sender:     sealed.Sender,
			Nonce:      append(bytes.Clone(sealed.Nonce), sealed.Ciphertext[0]),
			Ciphertext: bytes.Clone(sealed.Ciphertext[1:]),
		},
	}
	fresh, opened := members[1], members[2]
	if pt, err := opened.GroupOpen(sealed); err != nil || !bytes.Equal(pt, []byte("payload")) {
		t.Fatalf("the message as sealed opened as %q, %v: want %q", pt, err, "payload")
	}
	for name, m := range moved {
		if pt, err := fresh.GroupOpen(m); err == nil {
			t.Errorf("%s: a member that had not opened the message opened the copy as %q", name, pt)
		}
		if pt, err := opened.GroupOpen(m); err == nil {
			t.Errorf("%s: a member that had opened the message opened the copy as a second message, %q", name, pt)
		}
	}
	if pt, err := fresh.GroupOpen(sealed); err != nil || !bytes.Equal(pt, []byte("payload")) {
		t.Fatalf("after the copies were refused, the message as sealed opened as %q, %v: want %q", pt, err, "payload")
	}
}
