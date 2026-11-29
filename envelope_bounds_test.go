// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"crypto/sha512"
	"math"
	"math/bits"
	"regexp"
	"strings"
	"testing"
	"unsafe"
)

// lengthOnly returns a slice of n bytes of which only the first is memory
// of its own, or nil on a platform whose addresses are not 64 bits, where
// such a slice could reach past the end of the address space. It is for a
// call that must refuse the slice by its length before it reads any of it:
// a call that read past the first byte would read memory that is not the
// slice's.
//
//go:nocheckptr
func lengthOnly(n uint64) []byte {
	if bits.UintSize < 64 || n > math.MaxInt {
		return nil
	}
	return unsafe.Slice(new(byte), int(n))
}

// The largest plaintext of an Envelope is the one whose ciphertext, with
// its tag, still has a 32-bit length on the wire, and the largest
// associated data the one that, under the envelope's label, is still a
// field of the associated data the record is sealed under. Where an int
// has 32 bits both are lower: the encoding of the Envelope, which is the
// ciphertext with the longest handshake and the rest of the framing, and
// the associated data the record is sealed under, the transcript hash
// framed with the envelope's, are then the longest an int holds. This
// platform's bounds are those of its int, so on a 32-bit platform
// associated data of 2^31 - 79 bytes, which the record could not be sealed
// under, is refused before the handshake. One byte more of either is the
// caller's mistake, and the documentation of SealEnvelope and OpenEnvelope
// states the bounds.
func TestEnvelopeBoundsAreThoseOfItsFraming(t *testing.T) {
	framing := uint64(len(buildAAD([]byte(envelopeAADLabel), nil)))
	sealedUnder := uint64(len(buildAAD(make([]byte, sha512.Size384), nil)))
	encoding := longestEnvelopeFraming(t)
	if encoding != maxEnvelopeFraming {
		t.Errorf("the longest Envelope encodes %d bytes besides its ciphertext, and maxEnvelopeFraming is %d", encoding, maxEnvelopeFraming)
	}
	for _, c := range []struct {
		bits           int
		maxInt         uint64
		plaintext, aad uint64
	}{
		{64, math.MaxInt64, math.MaxUint32 - envelopeTagSize, maxAADFieldLength - framing},
		{32, math.MaxInt32, math.MaxInt32 - envelopeTagSize - encoding, math.MaxInt32 - sealedUnder - framing},
	} {
		if plaintext, aad := envelopeBounds(c.maxInt); plaintext != c.plaintext || aad != c.aad {
			t.Errorf("with a %d-bit int the bounds are %d and %d bytes, want %d and %d", c.bits, plaintext, aad, c.plaintext, c.aad)
		}
	}
	if plaintext, aad := envelopeBounds(math.MaxInt); maxEnvelopePlaintextLen != plaintext || maxEnvelopeAADLen != aad {
		t.Errorf("this platform's bounds are %d and %d bytes, and those of its int %d and %d", maxEnvelopePlaintextLen, maxEnvelopeAADLen, plaintext, aad)
	}
	if math.MaxInt == math.MaxInt32 {
		if err := envelopeLengthError(0, 1<<31-79); !matchesOnly(t, err, "ErrUsage") {
			t.Errorf("associated data of 2^31 - 79 bytes on a 32-bit platform: %v; want ErrUsage alone", err)
		}
	}
	for _, c := range []struct {
		name           string
		plaintext, aad uint64
		refused        bool
	}{
		{"the largest plaintext and associated data", maxEnvelopePlaintextLen, maxEnvelopeAADLen, false},
		{"a plaintext one byte longer", maxEnvelopePlaintextLen + 1, 0, true},
		{"associated data one byte longer", 0, maxEnvelopeAADLen + 1, true},
	} {
		err := envelopeLengthError(c.plaintext, c.aad)
		if refused := err != nil; refused != c.refused || (refused && !matchesOnly(t, err, "ErrUsage")) {
			t.Errorf("%s: %v; want refused %v, with ErrUsage alone", c.name, err, c.refused)
		}
	}
	wide, wideAAD := envelopeBounds(math.MaxInt64)
	narrow, narrowAAD := envelopeBounds(math.MaxInt32)
	stated := readSentence(t, "envelope.go", foldDocument(t, "envelope.go"),
		`plaintext is at most 2\^32 - (\d+) bytes, so that the ciphertext, (\d+) bytes longer, fits the 32-bit length the wire gives it, `+
			`and aad at most 2\^32 - (\d+) bytes, so that aad under the envelope's label, (\d+) bytes longer, fits a field of BuildAAD `+
			`as the session that seals the record frames it\. On a platform whose int has 32 bits the bounds are lower, `+
			`2\^31 - (\d+) and 2\^31 - (\d+) bytes,`)
	for i, want := range []uint64{
		math.MaxUint32 + 1 - wide, envelopeTagSize, math.MaxUint32 + 1 - wideAAD, framing,
		math.MaxInt32 + 1 - narrow, math.MaxInt32 + 1 - narrowAAD,
	} {
		if stated[i] != decimal(int(want)) {
			t.Errorf("SealEnvelope's documentation says %s where the implementation has %d", stated[i], want)
		}
	}
	if !regexp.MustCompile(`does an aad longer than 2\^32 - ` + decimal(int(math.MaxUint32+1-wideAAD)) +
		` bytes, or 2\^31 - ` + decimal(int(math.MaxInt32+1-narrowAAD)) + ` bytes on a platform whose int has 32 bits, which SealEnvelope refuses as well`).
		MatchString(foldDocument(t, "envelope.go")) {
		t.Error("OpenEnvelope's documentation does not state the bounds of its associated data")
	}
}

// SealEnvelope refuses a plaintext or associated data one byte over its
// bound before it does any part of the handshake: with the random source
// ended, which the handshake's first step reads, the refusal is the
// caller's mistake and not the source's end, and the one-time prekey seals
// an Envelope afterwards. OpenEnvelope refuses associated data one byte
// over the bound before it calls the store.
func TestEnvelopeRefusesWhatItsFramingCannotCarryBeforeTheHandshake(t *testing.T) {
	plaintext, aad := lengthOnly(maxEnvelopePlaintextLen+1), lengthOnly(maxEnvelopeAADLen+1)
	if plaintext == nil || aad == nil {
		t.Log("this platform's addresses are not 64 bits: TestEnvelopeBoundsAreThoseOfItsFraming holds the bounds")
		return
	}
	f := newProtocolFixture(t)
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	for _, c := range []struct {
		name           string
		plaintext, aad []byte
	}{
		{"a plaintext one byte over its bound", plaintext, nil},
		{"associated data one byte over its bound", nil, aad},
	} {
		t.Run(c.name, func(t *testing.T) {
			endSystemRandomAfter(t, 0)
			env, err := SealEnvelope(f.a, f.peer, f.peerOTK, opts, c.plaintext, c.aad)
			if env != nil || !matchesOnly(t, err, "ErrUsage") {
				t.Errorf("SealEnvelope with %s: an envelope %v, %v; want ErrUsage alone", c.name, env != nil, err)
			}
		})
	}
	env := sealTestEnvelope(t, f, []byte("message"), nil)
	store := &callCountingStore{inner: f.store}
	opened, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), aad)
	if opened != nil || !matchesOnly(t, err, "ErrUsage") || store.calls != 0 {
		t.Errorf("OpenEnvelope with associated data one byte over its bound: %q, %v, %d store calls; want ErrUsage alone and no call", opened, err, store.calls)
	}
	if opened, err := openTestEnvelope(f, env, nil); err != nil || string(opened) != "message" {
		t.Errorf("the envelope with its own associated data afterwards: %q, %v", opened, err)
	}
}

// OpenEnvelope accepts an in-memory Envelope as well as one decoded from its
// wire. It refuses a ciphertext whose 32-bit wire length cannot represent it,
// or whose complete encoding does not fit an int, before asking the store for
// the named one-time prekey.
func TestOpenEnvelopeRefusesUnencodableCiphertextBeforeLookup(t *testing.T) {
	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("message"), nil)
	ciphertextLen := uint64(math.MaxUint32) + 1
	if bits.UintSize == 32 {
		framing := uint64(2+4+4+envelopeNonceSize) + initialMessageWireLength(env.Message)
		ciphertextLen = uint64(math.MaxInt) - framing + 1
	}
	ciphertext := fakeLength(int(ciphertextLen))
	if ciphertext == nil {
		t.Skip("no address range for a length-only ciphertext")
	}
	env.Ciphertext = ciphertext
	store := &callCountingStore{inner: f.store}
	opened, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), nil)
	if opened != nil || !matchesOnly(t, err, "ErrAuthentication") || store.calls != 0 {
		t.Fatalf("OpenEnvelope with an unencodable ciphertext: %q, %v, %d store calls; want ErrAuthentication alone and no call", opened, err, store.calls)
	}
}

func TestEnvelopeEncodingFitUsesTheLocalIntBound(t *testing.T) {
	messageLen := uint64(maxInitialMessageLen)
	framing := uint64(2+4+4+envelopeNonceSize) + messageLen
	for _, c := range []struct {
		name       string
		maxInt     uint64
		ciphertext uint64
		want       bool
	}{
		{"32-bit maximum", math.MaxInt32, math.MaxInt32 - framing, true},
		{"one byte beyond 32-bit maximum", math.MaxInt32, math.MaxInt32 - framing + 1, false},
		{"64-bit wire maximum", math.MaxInt64, math.MaxUint32, true},
		{"one byte beyond wire maximum", math.MaxInt64, uint64(math.MaxUint32) + 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := envelopeEncodingFits(messageLen, envelopeNonceSize, c.ciphertext, c.maxInt); got != c.want {
				t.Fatalf("envelopeEncodingFits = %v, want %v", got, c.want)
			}
		})
	}
}

func TestInitialMessageWireLengthMatchesMarshal(t *testing.T) {
	f := newProtocolFixture(t)
	for name, message := range map[string]*InitialMessage{
		"ordinary": sealTestEnvelope(t, f, []byte("message"), nil).Message,
		"longest":  longestEnvelopeMessage(),
	} {
		t.Run(name, func(t *testing.T) {
			wire, err := message.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if got := initialMessageWireLength(message); got != uint64(len(wire)) {
				t.Fatalf("initialMessageWireLength = %d, Marshal = %d", got, len(wire))
			}
		})
	}
}

// longestEnvelopeMessage returns an envelope's handshake message whose
// party ids and application info are at their longest. Its keys and
// signature are not those of any party: only its encoding is used.
func longestEnvelopeMessage() *InitialMessage {
	id := strings.Repeat("0", oneTimePreKeyIDLen)
	return &InitialMessage{
		InitiatorID:        strings.Repeat("a", MaxPartyIDLen),
		ResponderID:        strings.Repeat("b", MaxPartyIDLen),
		AppInfo:            envelopeAppInfoPrefix + strings.Repeat("c", MaxAppInfoLen-len(envelopeAppInfoPrefix)),
		OneTimePreKeyID:    OneTimePreKeyID{value: id},
		SignedPreKeyID:     SignedPreKeyID{value: id},
		InitiatorSignature: make([]byte, SignatureSize),
	}
}

// longestEnvelopeFraming returns how many bytes the encoding of an Envelope
// with the longest handshake holds besides its ciphertext.
func longestEnvelopeFraming(t *testing.T) uint64 {
	t.Helper()
	wire, err := (&Envelope{Message: longestEnvelopeMessage(), Nonce: make([]byte, envelopeNonceSize), Ciphertext: make([]byte, envelopeTagSize)}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return uint64(len(wire) - envelopeTagSize)
}

// fakeLength returns a slice of n bytes of which only the first is memory
// of its own, on any platform, or nil where the slice would reach past the
// end of the address space. It is for a call that must refuse the slice by
// its length before it reads any of it.
//
//go:nocheckptr
func fakeLength(n int) []byte {
	first := new(byte)
	if uintptr(unsafe.Pointer(first)) > math.MaxUint-uintptr(n) {
		return nil
	}
	return unsafe.Slice(first, n)
}

// Marshal and Digest count the length of an Envelope's encoding in 64 bits
// and refuse, with ErrUsage alone, a ciphertext whose encoding is longer
// than an int holds, which only a platform whose int has 32 bits can be
// given: there one byte of ciphertext less than such a length still fits
// an int, and the encoding would not. The largest Envelope SealEnvelope
// returns encodes in exactly as many bytes as an int holds, wherever an
// int holds fewer than the wire's lengths allow.
func TestEnvelopeEncodingLongerThanAnIntIsRefused(t *testing.T) {
	message := longestEnvelopeMessage()
	if wide, _ := envelopeBounds(math.MaxInt64); wide+envelopeTagSize+maxEnvelopeFraming > math.MaxInt64 {
		t.Errorf("with a 64-bit int the largest Envelope encodes in %d bytes, more than an int holds", wide+envelopeTagSize+maxEnvelopeFraming)
	}
	if narrow, _ := envelopeBounds(math.MaxInt32); narrow+envelopeTagSize+maxEnvelopeFraming != math.MaxInt32 {
		t.Errorf("with a 32-bit int the largest Envelope encodes in %d bytes, want %d", narrow+envelopeTagSize+maxEnvelopeFraming, math.MaxInt32)
	}
	over := uint64(math.MaxInt) - longestEnvelopeFraming(t) + 1
	if over > math.MaxUint32 {
		t.Logf("an int here holds every encoding the wire's lengths allow: Marshal refuses a ciphertext of %d bytes by its 32-bit length", over)
		return
	}
	ciphertext := fakeLength(int(over))
	if ciphertext == nil {
		t.Skip("no slice of that length fits this platform's address space")
	}
	env := &Envelope{Message: message, Nonce: make([]byte, envelopeNonceSize), Ciphertext: ciphertext}
	if wire, err := env.Marshal(); wire != nil || !matchesOnly(t, err, "ErrUsage") {
		t.Errorf("Marshal with an encoding one byte longer than an int holds: %d bytes, %v; want ErrUsage alone", len(wire), err)
	}
	if _, err := env.Digest(); !matchesOnly(t, err, "ErrUsage") {
		t.Errorf("Digest with an encoding one byte longer than an int holds: %v; want ErrUsage alone", err)
	}
}
