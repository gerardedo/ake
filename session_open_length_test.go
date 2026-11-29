// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"math"
	"testing"
)

// A ciphertext longer than AES-GCM opens, or than an int holds once the
// nonce is joined to it, comes from the peer. Session.Open and
// PendingSession.Open refuse it with ErrAuthentication by its length, before
// they copy any of it: where an int has 32 bits the joined length would
// overflow it, and elsewhere the copy would cost as much as the ciphertext.
// On a PendingSession the refusal is a failed Open, which ends the
// unconfirmed export, and the genuine record still opens afterwards. A
// ciphertext of the bound itself goes on to the cipher. Open's documentation
// states the bounds, and that Open refuses by the length before it copies.
func TestOpenRefusesACiphertextLongerThanTheCipherOpensByItsLength(t *testing.T) {
	// The longest ciphertext AES-GCM opens: 2^32 - 2 blocks of plaintext and
	// the 16-byte tag. Where an int has 32 bits, the longest that fits it
	// with the 12-byte nonce before it.
	const gcm = uint64(1<<32-2)*16 + 16
	const narrow = uint64(math.MaxInt32 - sessionNonceSize)
	want := gcm
	if math.MaxInt == math.MaxInt32 {
		want = narrow
	}
	if maxSessionCiphertextLen != want {
		t.Errorf("Open refuses a ciphertext longer than %d bytes, want %d", uint64(maxSessionCiphertextLen), want)
	}
	stated := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`So does a ciphertext longer than AES-GCM opens, more than 2\^36 - (\d+) bytes, `+
			`or more than 2\^31 - (\d+) bytes on a platform whose int has 32 bits, which Open refuses by its length ([^.]+)\.`)
	for i, w := range []uint64{1<<36 - gcm, 1<<31 - narrow} {
		if stated[i] != decimal(int(w)) {
			t.Errorf("Open's documentation says %s where the implementation has %d", stated[i], w)
		}
	}
	// The ciphertexts below are of a fake length, of which only the first
	// byte is memory of their own: Open refuses them before it copies any.
	if want := "before it copies any of it"; stated[2] != want {
		t.Errorf("Open's documentation says it refuses such a ciphertext by its length %s; want %s", stated[2], want)
	}
	// The bound itself is tried: the length check passes a ciphertext of
	// the bound and one byte shorter on to the cipher, and refuses one byte
	// more.
	for _, c := range []struct {
		n       int
		refused bool
	}{{maxSessionCiphertextLen - 1, false}, {maxSessionCiphertextLen, false}, {maxSessionCiphertextLen + 1, true}} {
		if got := sessionCiphertextTooLong(c.n); got != c.refused {
			t.Errorf("a ciphertext of %d bytes, the bound %+d: refused by its length %v, want %v", c.n, c.n-maxSessionCiphertextLen, got, c.refused)
		}
	}

	for _, n := range []uint64{maxSessionCiphertextLen + 1, math.MaxInt} {
		ciphertext := fakeLength(int(n))
		if ciphertext == nil {
			t.Logf("a ciphertext of %d bytes: no slice of that length fits this platform's address space", n)
			continue
		}
		_, receiver := testSessions(t)
		if _, err := receiver.Open(make([]byte, sessionNonceSize), ciphertext, nil); !matchesOnly(t, err, "ErrAuthentication") {
			t.Errorf("Session.Open with a ciphertext of %d bytes: %v; want ErrAuthentication alone", n, err)
		}
		sessA, pending := pendingReceiver(t)
		if s, _, err := pending.Open(make([]byte, sessionNonceSize), ciphertext, nil); s != nil || !matchesOnly(t, err, "ErrAuthentication") {
			t.Errorf("PendingSession.Open with a ciphertext of %d bytes: a Session %v, %v; want ErrAuthentication alone", n, s != nil, err)
		}
		if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrUsage) {
			t.Errorf("ExportUnconfirmed after a ciphertext of %d bytes: %v; want ErrUsage", n, err)
		}
		nonce, ct, err := sessA.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		s, pt, err := pending.Open(nonce, ct, nil)
		if err != nil || string(pt) != "first" {
			t.Errorf("the genuine record after a ciphertext of %d bytes: %q, %v", n, pt, err)
		} else {
			s.Zero()
		}
		sessA.Zero()
	}
}
