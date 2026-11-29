// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"math"
	"math/bits"
	"strings"
	"testing"
)

// sessionPlaintextBounds returns the longest plaintext a Session seals where
// an int has 64 bits, the longest AES-GCM seals, 2^32 - 2 blocks of 16
// bytes, and where an int has 32 bits, the longest that fits one with the
// 12-byte nonce and the 16-byte tag joined to it.
func sessionPlaintextBounds() (wide, narrow uint64) {
	return uint64(1<<32-2) * 16, uint64(math.MaxInt32 - sessionNonceSize - 16)
}

// A plaintext longer than AES-GCM seals, or than an int holds once the
// nonce and the tag are joined to it, is the caller's own. Session.Seal
// refuses it by its length with an error matching ErrUsage alone that names
// the length and the bound, before it claims a seal from the budget: the
// budget is as it was, the last seal the budget allows still seals, and the
// peer opens it. The length check passes a plaintext of the bound on to the
// cipher. Seal's documentation states the bounds and that the Session seals
// on as before; SPEC.md's bounds and the error it names are held by
// TestSpecificationNumbersAreTheImplementation.
func TestSealRefusesAPlaintextLongerThanTheCipherSealsByItsLength(t *testing.T) {
	wide, narrow := sessionPlaintextBounds()
	want := wide
	if math.MaxInt == math.MaxInt32 {
		want = narrow
	}
	if maxSessionPlaintextLen != want {
		t.Errorf("Seal refuses a plaintext longer than %d bytes, want %d", uint64(maxSessionPlaintextLen), want)
	}
	stated := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`Seal refuses a plaintext longer than AES-GCM seals, more than 2\^36 - (\d+) bytes, `+
			`or more than 2\^31 - (\d+) bytes on a platform whose int has 32 bits, with an error matching ErrUsage\. `+
			`It refuses it by its length, before it counts the seal against the budget, and the Session seals on as before\.`)
	for i, w := range []uint64{1<<36 - wide, 1<<31 - narrow} {
		if stated[i] != decimal(int(w)) {
			t.Errorf("Seal's documentation says %s where the implementation has %d", stated[i], w)
		}
	}
	for _, c := range []struct {
		n       int
		refused bool
	}{{maxSessionPlaintextLen - 1, false}, {maxSessionPlaintextLen, false}, {maxSessionPlaintextLen + 1, true}} {
		if got := sessionPlaintextTooLong(c.n); got != c.refused {
			t.Errorf("a plaintext of %d bytes, the bound %+d: refused by its length %v, want %v", c.n, c.n-maxSessionPlaintextLen, got, c.refused)
		}
	}

	for _, n := range []uint64{maxSessionPlaintextLen + 1, math.MaxInt} {
		plaintext := fakeLength(int(n))
		if plaintext == nil {
			t.Logf("a plaintext of %d bytes: no slice of that length fits this platform's address space", n)
			continue
		}
		sender, receiver := testSessions(t)
		sender.state.seals.Store(maxSessionSeals - 1)
		nonce, ciphertext, err := sender.Seal(plaintext, nil)
		if nonce != nil || ciphertext != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("Seal with a plaintext of %d bytes: a record %v, %v; want ErrUsage alone", n, nonce != nil || ciphertext != nil, err)
		} else if text := err.Error(); !strings.Contains(text, decimal(int(n))) || !strings.Contains(text, decimal(maxSessionPlaintextLen)) {
			t.Errorf("Seal's refusal of a plaintext of %d bytes, %q, does not name the length and the bound %d", n, text, maxSessionPlaintextLen)
		}
		if seals := sender.state.seals.Load(); seals != maxSessionSeals-1 {
			t.Errorf("after refusing a plaintext of %d bytes the Session has sealed %d records, want %d", n, seals, uint64(maxSessionSeals-1))
		}
		nonce, ciphertext, err = sender.Seal([]byte("after"), nil)
		if err != nil {
			t.Fatalf("the last seal the budget allows, after a plaintext of %d bytes: %v", n, err)
		}
		if opened, err := receiver.Open(nonce, ciphertext, nil); err != nil || string(opened) != "after" {
			t.Errorf("the record sealed after a plaintext of %d bytes: %q, %v", n, opened, err)
		}
		sender.Zero()
		receiver.Zero()
	}
}

// shortestRefusedAAD returns the length of the shortest aad that BuildAAD
// refuses as the field after Seal's transcript hash: one byte more than a
// field holds, or, where an int is too short for that, the shortest aad
// whose encoding beside the transcript hash's is longer than an int holds.
func shortestRefusedAAD() uint64 {
	prefix := uint64(len(buildAAD(nil)))
	return min(maxAADFieldLength+1, uint64(math.MaxInt)-2*prefix-sha512.Size384+1)
}

// sessionAADBoundWords returns the numbers that the documentation of Seal,
// Open and PendingSession.Open states of the longest aad, in the order it
// states them: the length of the transcript hash the aad is framed after,
// the bound where an int has 64 bits as 2^32 less a number, the bound where
// an int has 32 bits as 2^31 less a number, and the bits of that int. The
// first bound is the longest field BuildAAD frames, and the second is the
// longest aad that leaves it and its framing beside the transcript hash a
// length, which is what that framing adds to an empty aad and one byte.
func sessionAADBoundWords() []string {
	var held sessionState
	lengthBits, narrowBits := decimal(bits.Len64(math.MaxUint32)), decimal(bits.Len64(math.MaxInt32+1)-1)
	return []string{
		decimal(len(held.transcript())),
		lengthBits, decimal(int(uint64(math.MaxUint32) + 1 - maxAADFieldLength)),
		narrowBits, decimal(len(held.transcriptAAD) + 1),
		lengthBits,
	}
}

// An aad longer than BuildAAD accepts is the caller's own as well.
// Session.Seal refuses it with an error matching ErrUsage alone, as BuildAAD
// refuses it, before it claims a seal from the budget: the budget is as it
// was, the last seal the budget allows still seals, and the peer opens it.
// The aads tried are the shortest that BuildAAD refuses there and the
// longest a slice can be; Seal reads neither. Seal's documentation states
// the bounds and says so beside the bound on the plaintext.
func TestSealRefusesAnAADThatBuildAADRefusesBeforeItCountsTheSeal(t *testing.T) {
	for _, n := range []uint64{shortestRefusedAAD(), math.MaxInt} {
		if n > math.MaxInt {
			t.Logf("an aad of %d bytes: no slice of that length fits this platform's int", n)
			continue
		}
		aad := fakeLength(int(n))
		if aad == nil {
			t.Logf("an aad of %d bytes: no slice of that length fits this platform's address space", n)
			continue
		}
		sender, receiver := testSessions(t)
		if _, err := BuildAAD(sender.state.transcript(), aad); !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("BuildAAD with the transcript hash and an aad of %d bytes: %v, want ErrUsage alone", n, err)
		}
		sender.state.seals.Store(maxSessionSeals - 1)
		nonce, ciphertext, err := sender.Seal([]byte("refused"), aad)
		if nonce != nil || ciphertext != nil || !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("Seal with an aad of %d bytes: a record %v, %v; want ErrUsage alone", n, nonce != nil || ciphertext != nil, err)
		}
		if seals := sender.state.seals.Load(); seals != maxSessionSeals-1 {
			t.Errorf("after refusing an aad of %d bytes the Session has sealed %d records, want %d", n, seals, uint64(maxSessionSeals-1))
		}
		nonce, ciphertext, err = sender.Seal([]byte("after"), []byte("aad"))
		if err != nil {
			t.Fatalf("the last seal the budget allows, after an aad of %d bytes: %v", n, err)
		}
		if opened, err := receiver.Open(nonce, ciphertext, []byte("aad")); err != nil || string(opened) != "after" {
			t.Errorf("the record sealed after an aad of %d bytes: %q, %v", n, opened, err)
		}
		sender.Zero()
		receiver.Zero()
	}
	stated := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`An aad longer than BuildAAD accepts as the field after the (\d+)-byte transcript hash, 2\^(\d+) - (\d+) bytes, `+
			`or 2\^(\d+) - (\d+) bytes on a platform whose int has (\d+) bits, returns an error matching (\w+), also before the seal is counted against the budget\.`)
	for i, want := range append(sessionAADBoundWords(), "ErrUsage") {
		if stated[i] != want {
			t.Errorf("Seal's documentation of an aad longer than BuildAAD accepts says %s where the implementation has %s", stated[i], want)
		}
	}
}

// An aad longer than BuildAAD accepts comes from the caller, not with the
// record. Session.Open and PendingSession.Open refuse it with an error
// matching ErrUsage alone, not ErrAuthentication, before they try the
// record, and the record then opens under its own aad. On a PendingSession
// the refusal is a failed Open, after which ExportUnconfirmed reports
// ErrUsage, and the record still promotes it. The aads tried are the
// shortest that BuildAAD refuses there and the longest a slice can be; Open
// reads neither. The documentation of both states the bounds and the error.
func TestOpenRefusesAnAADThatBuildAADRefusesAndTheRecordStillOpens(t *testing.T) {
	doc := foldDocument(t, "session.go")
	bound := `aad longer than BuildAAD accepts as the field after the (\d+)-byte transcript hash, 2\^(\d+) - (\d+) bytes, ` +
		`or 2\^(\d+) - (\d+) bytes on a platform whose int has (\d+) bits`
	open := readSentence(t, "session.go", doc,
		`An `+bound+`, returns an error matching (\w+)\. On a PendingSession each of the two, like ErrAuthentication, is a failed Open`)
	pending := readSentence(t, "session.go", doc,
		`and one matching (\w+) for an `+bound+`\. Each of them ends the unconfirmed export\.`)
	words := sessionAADBoundWords()
	for i, want := range append(words, "ErrUsage") {
		if open[i] != want {
			t.Errorf("Open's documentation of an aad longer than BuildAAD accepts says %s where the implementation has %s", open[i], want)
		}
	}
	for i, want := range append([]string{"ErrUsage"}, words...) {
		if pending[i] != want {
			t.Errorf("PendingSession.Open's documentation of an aad longer than BuildAAD accepts says %s where the implementation has %s", pending[i], want)
		}
	}
	refusal := open[len(words)]

	for _, n := range []uint64{shortestRefusedAAD(), math.MaxInt} {
		if n > math.MaxInt {
			t.Logf("an aad of %d bytes: no slice of that length fits this platform's int", n)
			continue
		}
		aad := fakeLength(int(n))
		if aad == nil {
			t.Logf("an aad of %d bytes: no slice of that length fits this platform's address space", n)
			continue
		}
		sender, receiver := testSessions(t)
		nonce, ciphertext, err := sender.Seal([]byte("kept"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := receiver.Open(nonce, ciphertext, aad); pt != nil || !matchesOnly(t, err, refusal) {
			t.Errorf("Session.Open with an aad of %d bytes: a plaintext %v, %v; want %s alone", n, pt != nil, err, refusal)
		}
		if pt, err := receiver.Open(nonce, ciphertext, []byte("aad")); err != nil || string(pt) != "kept" {
			t.Errorf("Session.Open of the record under its own aad, after an aad of %d bytes: %q, %v", n, pt, err)
		}
		sender.Zero()
		receiver.Zero()

		initiator, held := pendingReceiver(t)
		nonce, ciphertext, err = initiator.Seal([]byte("first"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		if s, pt, err := held.Open(nonce, ciphertext, aad); s != nil || pt != nil || !matchesOnly(t, err, refusal) {
			t.Errorf("PendingSession.Open with an aad of %d bytes: a Session %v, a plaintext %v, %v; want %s alone", n, s != nil, pt != nil, err, refusal)
		}
		if _, err := held.ExportUnconfirmed("external-root-v1"); !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("ExportUnconfirmed after PendingSession.Open with an aad of %d bytes: %v; want ErrUsage alone", n, err)
		}
		s, pt, err := held.Open(nonce, ciphertext, []byte("aad"))
		if err != nil || string(pt) != "first" {
			t.Errorf("PendingSession.Open of the record under its own aad, after an aad of %d bytes: %q, %v", n, pt, err)
		} else {
			s.Zero()
		}
		initiator.Zero()
	}
}

// Open checks the record before the aad. With an aad longer than BuildAAD
// accepts, Session.Open and PendingSession.Open return an error matching
// ErrWire alone for a nonce that is not 12 bytes, ErrAuthentication alone
// for a ciphertext longer than AES-GCM opens, and ErrUsage alone for one
// shorter than the tag, which is not longer than that; the record then opens
// under its own aad, and on a PendingSession each refusal is a failed Open,
// after which ExportUnconfirmed reports ErrUsage. Open's documentation and
// SPEC section 9 state the order, and SPEC the ciphertext's bounds with it.
func TestOpenChecksTheRecordBeforeTheAAD(t *testing.T) {
	spec := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		"`Open` checks the record before the `CallerAAD`: it reports the `CallerAAD` only for a record whose nonce is (\\d+) bytes and whose ciphertext is at most "+
			`2\^36 - (\d+) bytes, the longest AES-GCM opens, or 2\^31 - (\d+) bytes on a platform whose lengths are signed 32-bit integers, and the record's error otherwise\.`)
	// The longest ciphertext AES-GCM opens, 2^32 - 2 blocks of plaintext and
	// the 16-byte tag, and where an int has 32 bits the longest that fits it
	// with the nonce before it: the two bounds Open's length check has.
	const gcm = uint64(1<<32-2)*16 + 16
	const narrow = uint64(math.MaxInt32 - sessionNonceSize)
	bound := gcm
	if math.MaxInt == math.MaxInt32 {
		bound = narrow
	}
	if maxSessionCiphertextLen != bound {
		t.Errorf("Open refuses a ciphertext longer than %d bytes, and the bounds SPEC.md states are %d and %d", uint64(maxSessionCiphertextLen), gcm, narrow)
	}
	for i, want := range []string{decimal(sessionNonceSize), decimal(int(1<<36 - gcm)), decimal(int(1<<31 - narrow))} {
		if spec[i] != want {
			t.Errorf("SPEC.md's sentence on the order of Open's checks says %s where the implementation has %s", spec[i], want)
		}
	}
	stated := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`Open checks the record before the aad: it returns the error for an aad only when the nonce is (\d+) bytes and the ciphertext is not longer than AES-GCM opens, and otherwise the error for the record, whatever the aad\.`)
	if stated[0] != decimal(sessionNonceSize) {
		t.Errorf("Open's documentation says a nonce of %s bytes, and the implementation takes %d", stated[0], sessionNonceSize)
	}
	aad := fakeLength(int(shortestRefusedAAD()))
	long := fakeLength(maxSessionCiphertextLen + 1)
	if aad == nil || long == nil {
		t.Logf("an aad of %d bytes or a ciphertext of %d bytes: no slice of that length fits this platform's address space", shortestRefusedAAD(), maxSessionCiphertextLen+1)
		return
	}
	for _, c := range []struct {
		record, want string
		alter        func(nonce, ciphertext []byte) ([]byte, []byte)
	}{
		{"a nonce of 11 bytes", "ErrWire", func(nonce, ciphertext []byte) ([]byte, []byte) { return nonce[:sessionNonceSize-1], ciphertext }},
		{"a ciphertext longer than AES-GCM opens", "ErrAuthentication", func(nonce, _ []byte) ([]byte, []byte) { return nonce, long }},
		// Shorter than the tag, it is not longer than AES-GCM opens, so the
		// aad is refused first.
		{"a ciphertext of 15 bytes", "ErrUsage", func(nonce, ciphertext []byte) ([]byte, []byte) { return nonce, ciphertext[:15] }},
	} {
		sender, receiver := testSessions(t)
		nonce, ciphertext, err := sender.Seal([]byte("kept"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		altered, alteredCiphertext := c.alter(nonce, ciphertext)
		if pt, err := receiver.Open(altered, alteredCiphertext, aad); pt != nil || !matchesOnly(t, err, c.want) {
			t.Errorf("Session.Open of %s with an aad of %d bytes: a plaintext %v, %v; want %s alone", c.record, len(aad), pt != nil, err, c.want)
		}
		if pt, err := receiver.Open(nonce, ciphertext, []byte("aad")); err != nil || string(pt) != "kept" {
			t.Errorf("Session.Open of the record under its own aad, after %s: %q, %v", c.record, pt, err)
		}
		sender.Zero()
		receiver.Zero()

		initiator, held := pendingReceiver(t)
		nonce, ciphertext, err = initiator.Seal([]byte("first"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		altered, alteredCiphertext = c.alter(nonce, ciphertext)
		if s, pt, err := held.Open(altered, alteredCiphertext, aad); s != nil || pt != nil || !matchesOnly(t, err, c.want) {
			t.Errorf("PendingSession.Open of %s with an aad of %d bytes: a Session %v, a plaintext %v, %v; want %s alone", c.record, len(aad), s != nil, pt != nil, err, c.want)
		}
		if _, err := held.ExportUnconfirmed("external-root-v1"); !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("ExportUnconfirmed after PendingSession.Open of %s: %v; want ErrUsage alone", c.record, err)
		}
		s, pt, err := held.Open(nonce, ciphertext, []byte("aad"))
		if err != nil || string(pt) != "first" {
			t.Errorf("PendingSession.Open of the record under its own aad, after %s: %q, %v", c.record, pt, err)
		} else {
			s.Zero()
		}
		initiator.Zero()
	}
}
