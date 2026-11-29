// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
)

// The three decoders below take bytes from a directory or a peer. Each fails
// only with an error matching ErrWire, and whatever it accepts re-encodes to
// exactly the bytes it was given: the encodings are canonical, and the
// digests of a one-time prekey and of an initial message are taken over
// them.

// wireWithByte returns a copy of wire with one byte replaced.
func wireWithByte(wire []byte, index int, value byte) []byte {
	out := bytes.Clone(wire)
	out[index] = value
	return out
}

// malformedIdentifiers are strings of an identifier's length, or near it,
// that are not the 32 lowercase hexadecimal characters of one: an upper-case
// digit, a character beside the hexadecimal ones on either side, a path, one
// character short and none at all.
func malformedIdentifiers(id string) []string {
	return []string{
		strings.ToUpper(id[:1]) + "A" + id[2:],
		id[:31] + "g",
		id[:31] + "/",
		"../" + id[3:],
		id[:31],
		"",
	}
}

func FuzzUnmarshalBundle(f *testing.F) {
	fixture := newProtocolFixture(f)
	seed, _ := fixture.bundle.Marshal()
	f.Add(seed)
	f.Add(seed[:len(seed)-1])
	f.Add(append(bytes.Clone(seed), 0))
	// A party id at its limit of 255 bytes, and one byte over it.
	f.Add(replaceWireString(f, seed, "bob", strings.Repeat("b", MaxPartyIDLen)))
	f.Add(replaceWireString(f, seed, "bob", strings.Repeat("b", MaxPartyIDLen+1)))
	// Inputs a decoder must refuse because the encoder never writes them: a
	// party id of no bytes, another version and another record's kind.
	f.Add(replaceWireString(f, seed, "bob", ""))
	f.Add(wireWithByte(seed, 0, wireVersion+1))
	f.Add(wireWithByte(seed, 1, kindOneTimePreKey))
	// A party id that is not valid UTF-8, of each kind, which the decoder
	// refuses, and one of several code points, which it accepts.
	for _, bad := range notText {
		f.Add(replaceWireString(f, seed, "bob", bad.text))
	}
	f.Add(replaceWireString(f, seed, "bob", "böb ✓"))
	// Two timestamps with the highest bit set, which the decoder accepts:
	// the field is eight bytes read as a signed number of seconds, so each
	// is a time before 1970 that encodes again to the same bytes. The
	// decoder does not judge a timestamp; Bundle.Verify does.
	f.Add(wireWithByte(seed, len(seed)-8, 0x80))
	f.Add(append(bytes.Clone(seed[:len(seed)-8]), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))
	f.Fuzz(func(t *testing.T, data []byte) {
		bundle, err := UnmarshalBundle(data)
		if err != nil {
			if !errors.Is(err, ErrWire) {
				t.Fatalf("decoder failed with %v, want an error matching ErrWire", err)
			}
			return
		}
		encoded, err := bundle.Marshal()
		if err != nil {
			t.Fatalf("decoded bundle did not marshal: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatal("an accepted bundle does not re-encode to its input")
		}
	})
}

func FuzzUnmarshalOneTimePreKey(f *testing.F) {
	fixture := newProtocolFixture(f)
	record := fixture.otk.Public()
	seed, _ := record.Marshal()
	f.Add(seed)
	f.Add(seed[:len(seed)-1])
	f.Add(append(bytes.Clone(seed), 0))
	// Identifiers longer than their 32 characters.
	longID := strings.Repeat("0123456789abcdef", 16)
	f.Add(replaceWireString(f, seed, record.ID.String(), longID))
	f.Add(replaceWireString(f, seed, record.SignedPreKeyID.String(), longID))
	// Identifiers that are not canonical, which the encoder refuses, and
	// another version and kind.
	for _, id := range []string{record.ID.String(), record.SignedPreKeyID.String()} {
		for _, malformed := range malformedIdentifiers(id) {
			f.Add(replaceWireString(f, seed, id, malformed))
		}
	}
	f.Add(wireWithByte(seed, 0, wireVersion+1))
	f.Add(wireWithByte(seed, 1, kindBundle))
	f.Fuzz(func(t *testing.T, data []byte) {
		record, err := UnmarshalOneTimePreKey(data)
		if err != nil {
			if !errors.Is(err, ErrWire) {
				t.Fatalf("decoder failed with %v, want an error matching ErrWire", err)
			}
			return
		}
		encoded, err := record.Marshal()
		if err != nil {
			t.Fatalf("decoded record did not marshal: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatal("an accepted one-time prekey does not re-encode to its input")
		}
	})
}

func FuzzUnmarshalInitialMessage(f *testing.F) {
	fixture := newProtocolFixture(f)
	_, msg, _ := Initiate(fixture.a, fixture.peer, fixture.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "fuzz-v1"})
	seed, _ := msg.Marshal()
	f.Add(seed)
	f.Add(seed[:len(seed)-1])
	f.Add(append(bytes.Clone(seed), 0))
	// Each string at its limit of 255 bytes, and one byte over it.
	for _, field := range []string{"alice", "bob", "fuzz-v1"} {
		f.Add(replaceWireString(f, seed, field, strings.Repeat("x", 255)))
		f.Add(replaceWireString(f, seed, field, strings.Repeat("x", 256)))
		// A string of no bytes, which the encoder refuses.
		f.Add(replaceWireString(f, seed, field, ""))
		// Strings that are not valid UTF-8, which the encoder refuses too.
		for _, bad := range notText {
			f.Add(replaceWireString(f, seed, field, bad.text))
		}
	}
	// Prekey identifiers that are not canonical, which the encoder refuses,
	// and another version and kind.
	for _, id := range []string{msg.OneTimePreKeyID.String(), msg.SignedPreKeyID.String()} {
		for _, malformed := range malformedIdentifiers(id) {
			f.Add(replaceWireString(f, seed, id, malformed))
		}
	}
	f.Add(wireWithByte(seed, 0, wireVersion+1))
	f.Add(wireWithByte(seed, 1, kindEnvelope))
	f.Fuzz(func(t *testing.T, data []byte) {
		message, err := UnmarshalInitialMessage(data)
		if err != nil {
			if !errors.Is(err, ErrWire) {
				t.Fatalf("decoder failed with %v, want an error matching ErrWire", err)
			}
			return
		}
		encoded, err := message.Marshal()
		if err != nil {
			t.Fatalf("decoded message did not marshal: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatal("an accepted initial message does not re-encode to its input")
		}
		digest, err := message.Digest()
		if err != nil || digest != InitialMessageDigest(sha512.Sum384(data[:len(data)-SignatureSize])) {
			t.Fatalf("the digest of an accepted message is not SHA-384 of its signed-content prefix: %v", err)
		}
	})
}

// FuzzUnmarshalEnvelope checks that the envelope decoder fails only with
// ErrWire, for bytes that are not the encoding, or ErrInvalidMessage, for a
// well-formed encoding whose handshake is not an envelope's; that whatever
// it accepts re-encodes to exactly the bytes it was given, since the
// encoding is canonical and its digest identifies a delivery; that the
// application info it then reports is one OpenEnvelope takes; and that the
// decoded value does not alias its input.
func FuzzUnmarshalEnvelope(f *testing.F) {
	fixture := newProtocolFixture(f)
	env, err := SealEnvelope(fixture.a, fixture.peer, fixture.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "fuzz-v1"}, []byte("payload"), []byte("aad"))
	if err != nil {
		f.Fatal(err)
	}
	seed, err := env.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add(seed[:len(seed)-1])
	f.Add([]byte{wireVersion, kindEnvelope, 0xff, 0xff, 0xff, 0xff})
	// A ciphertext one byte shorter than its tag, and one that is the tag
	// alone.
	f.Add(envelopeWireAround(f, &Envelope{Message: env.Message, Nonce: env.Nonce, Ciphertext: env.Ciphertext[:envelopeTagSize-1]}))
	f.Add(envelopeWireAround(f, &Envelope{Message: env.Message, Nonce: env.Nonce, Ciphertext: env.Ciphertext[:envelopeTagSize]}))
	// Well-formed encodings around a handshake that is not an envelope's.
	for _, appInfo := range []string{"fuzz-v1", envelopeAppInfoPrefix, envelopeAppInfoPrefix + envelopeAppInfoPrefix + "fuzz-v1"} {
		message := *env.Message
		message.AppInfo = appInfo
		f.Add(envelopeWireAround(f, &Envelope{Message: &message, Nonce: env.Nonce, Ciphertext: env.Ciphertext}))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// The fuzzing engine may hand over a seed's own backing array:
		// work on a copy, so that overwriting it below cannot reach it.
		input := bytes.Clone(data)
		envelope, err := UnmarshalEnvelope(input)
		if err != nil {
			if !errors.Is(err, ErrWire) && !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("decoder failed with %v, want an error matching ErrWire or ErrInvalidMessage", err)
			}
			return
		}
		if _, ok := envelopeAppInfo(envelope.AppInfo()); !ok {
			t.Fatalf("an accepted envelope reports the application info %q, which OpenEnvelope refuses", envelope.AppInfo())
		}
		encoded, err := envelope.Marshal()
		if err != nil {
			t.Fatalf("decoded envelope did not marshal: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatal("an accepted envelope does not re-encode to its input")
		}
		for i := range input {
			input[i] ^= 0xff
		}
		if again, err := envelope.Marshal(); err != nil || !bytes.Equal(again, data) {
			t.Fatalf("the decoded envelope aliases its input: %v", err)
		}
	})
}

// FuzzAcceptFailsClosed changes bytes of a genuine handshake and gives the
// result to Accept. A handshake that differs from the genuine one anywhere
// is refused, with nothing consumed: every field of an InitialMessage is
// either compared with what the responder expects or covered by the
// initiator's signature, and the wire encoding is canonical. A randomized
// composite signature can have several valid witnesses for one content, but
// changing arbitrary witness bytes does not construct another valid witness.
// The unchanged handshake is accepted.
func FuzzAcceptFailsClosed(f *testing.F) {
	f.Add(uint16(0), byte(1), []byte{})
	f.Add(uint16(1024), byte(0xff), []byte{0, 1, 0xff, 17})
	f.Add(^uint16(0), byte(1), []byte{})
	f.Add(uint16(0), byte(0), []byte{})
	// One bit in the ephemeral key, in the ML-KEM ciphertext and in the
	// signature, behind the 2-byte header and the three strings "alice",
	// "bob" and "fuzz-v1" with their lengths.
	f.Add(uint16(2+7+5+9+publicIdentitySize), byte(0x10), []byte{})
	f.Add(uint16(2+7+5+9+publicIdentitySize+32+34+34+500), byte(1), []byte{})
	f.Add(uint16(2+7+5+9+publicIdentitySize+32+34+34+MLKEMCiphertextSize+40), byte(0x80), []byte{})
	// One bit in the first and in the last byte of every field of the
	// message, the two header bytes and each length among them: a field
	// that is covered only in part shows at one of its ends. The widths are
	// those of the wire format for the three strings above.
	end := 0
	for _, width := range []int{
		1, 1, // version, kind
		2, len("alice"), 2, len("bob"), 2, len("fuzz-v1"),
		publicIdentitySize, 32, // identity key, ephemeral key
		2, 32, 2, 32, // one-time prekey id, signed-prekey id
		MLKEMCiphertextSize, SignatureSize,
	} {
		start := end
		end += width
		f.Add(uint16(start), byte(0x01), []byte{})
		f.Add(uint16(end-1), byte(0x01), []byte{})
		f.Add(uint16(end-1), byte(0x80), []byte{})
	}
	// Two changes that undo nothing: the same bit in the last byte of the
	// ML-KEM ciphertext and in the first byte of the signature.
	f.Add(uint16(end-SignatureSize-1), byte(0x01), []byte{0x01})
	f.Fuzz(func(t *testing.T, rawOffset uint16, first byte, data []byte) {
		fixture := newProtocolFixture(t)
		initiator, message, err := Initiate(fixture.a, fixture.peer, fixture.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "fuzz-v1"})
		if err != nil {
			t.Fatal(err)
		}
		defer initiator.Zero()
		genuineDigest, err := message.Digest()
		if err != nil {
			t.Fatal(err)
		}
		spkPublic, _ := fixture.spk.Public()
		genuineInput, err := handshakeCommitment(
			fixture.spk.params.Context, message.AppInfo,
			message.InitiatorID, message.ResponderID,
			message.IdentityKey, fixture.b.Public(),
			message.SignedPreKeyID, spkPublic, fixture.otk.Public(),
			message.EphemeralKey, message.MLKEMCiphertext,
		)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		genuine := bytes.Clone(wire)
		offset := int(rawOffset) % len(wire)
		wire[offset] ^= first
		for index, value := range data {
			wire[(offset+index+1)%len(wire)] ^= value
		}
		changed := !bytes.Equal(wire, genuine)
		message, err = UnmarshalInitialMessage(wire)
		if err != nil {
			if !changed {
				t.Fatalf("the genuine handshake did not decode: %v", err)
			}
			return
		}
		candidateDigest, err := message.Digest()
		if err != nil {
			t.Fatal(err)
		}
		wantAccepted := candidateDigest == genuineDigest &&
			verifyCompositeSignature(fixture.a.Public(), genuineInput, message.InitiatorSignature)
		pending, err := Accept(context.Background(), fixture.b, fixture.spk, fixture.store, message, AcceptOptions{
			ExpectedInitiatorID: "alice",
			ExpectedIdentity:    fixture.a.Public(),
			ExpectedAppInfo:     "fuzz-v1",
		})
		consumed := fixture.store.wasConsumed(fixture.otk.ID())
		if err != nil {
			if pending != nil {
				t.Fatal("Accept returned both a pending session and an error")
			}
			if consumed {
				t.Fatalf("rejected message consumed OTK: %v", err)
			}
			if wantAccepted {
				t.Fatalf("an authenticated handshake was refused: %v", err)
			}
			return
		}
		if !wantAccepted {
			t.Fatal("Accept took content or a signature witness that did not authenticate")
		}
		if pending == nil || !consumed {
			t.Fatalf("successful Accept: pending=%v consumed=%v", pending != nil, consumed)
		}
		pending.Zero()
		if candidateDigest != genuineDigest {
			t.Fatalf("Accept took changed authenticated content from byte %d on", offset)
		}
	})
}

// FuzzAcceptResignedMaliciousInput reaches validation after the initiator
// signature by re-signing attacker-selected ephemeral and ML-KEM inputs with
// the trusted initiator identity. FuzzAcceptFailsClosed intentionally cannot
// reach these paths because its byte mutations invalidate the signature.
func FuzzAcceptResignedMaliciousInput(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add(make([]byte, 32), []byte(nil))
	f.Add(append([]byte{1}, make([]byte, 31)...), []byte(nil))
	f.Add([]byte(nil), []byte{1})
	// Every small-order point, each of which is signed and must still be
	// refused before the one-time prekey is taken; an encoding with the
	// unused top bit set and one of a value above the field prime; and
	// another valid point with another ciphertext, which is accepted and
	// consumes the prekey.
	for i := range lowOrderPoints {
		f.Add(bytes.Clone(lowOrderPoints[i][:]), []byte(nil))
	}
	f.Add(wireWithByte(basepoint(), 31, 0x80), []byte(nil))
	f.Add(append([]byte{0xf0}, bytes.Repeat([]byte{0xff}, 30)...), []byte{0x7f})
	f.Add(append(bytes.Repeat([]byte{0xff}, 31), 0x7f), []byte(nil))
	f.Add(basepoint(), bytes.Repeat([]byte{0x5a}, MLKEMCiphertextSize))
	f.Fuzz(func(t *testing.T, ephemeral, kemCiphertext []byte) {
		fixture := newProtocolFixture(t)
		initiator, message, err := Initiate(fixture.a, fixture.peer, fixture.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "fuzz-resigned-v1"})
		if err != nil {
			t.Fatal(err)
		}
		defer initiator.Zero()
		if len(ephemeral) != 0 {
			clear(message.EphemeralKey[:])
			copy(message.EphemeralKey[:], ephemeral)
		}
		if len(kemCiphertext) != 0 {
			clear(message.MLKEMCiphertext[:])
			copy(message.MLKEMCiphertext[:], kemCiphertext)
		}
		spkPublic, _ := fixture.spk.Public()
		record := fixture.otk.Public()
		commitment, err := handshakeCommitment(
			fixture.peer.params.Context, message.AppInfo,
			message.InitiatorID, message.ResponderID,
			message.IdentityKey, fixture.b.Public(),
			message.SignedPreKeyID, spkPublic, record,
			message.EphemeralKey, message.MLKEMCiphertext,
		)
		if err != nil {
			t.Fatal(err)
		}
		message.InitiatorSignature, err = fixture.a.sign(commitment)
		if err != nil {
			t.Fatal(err)
		}

		pending, err := Accept(context.Background(), fixture.b, fixture.spk, fixture.store, message, AcceptOptions{
			ExpectedInitiatorID: "alice",
			ExpectedIdentity:    fixture.a.Public(),
			ExpectedAppInfo:     "fuzz-resigned-v1",
		})
		consumed := fixture.store.wasConsumed(fixture.otk.ID())
		if err != nil {
			if pending != nil {
				t.Fatal("Accept returned both a pending session and an error")
			}
			if keyErr := rejectSmallOrderCanonical(message.EphemeralKey[:]); keyErr != nil && consumed {
				t.Fatalf("invalid signed ephemeral consumed OTK: %v", err)
			}
			return
		}
		if pending == nil || !consumed {
			t.Fatalf("successful Accept: pending=%v consumed=%v", pending != nil, consumed)
		}
		pending.Zero()
	})
}

// FuzzVerifyPublicRecords passes directly constructed public records through
// Verify, including states that no wire decoder would produce. This keeps the
// exported struct API fail-closed independently of Unmarshal fuzzing.
func FuzzVerifyPublicRecords(f *testing.F) {
	f.Add(byte(5), []byte(nil))
	f.Add(byte(0x85), []byte(nil))
	f.Add(byte(0), []byte{0xff})
	f.Add(byte(0x80), []byte{0xff})
	// Another well-formed public key, and a timestamp one second later,
	// under the genuine signature: only the signature check refuses these.
	// The key is the curve's base point.
	f.Add(byte(2), basepoint())
	f.Add(byte(0x85), basepoint())
	f.Add(byte(4), []byte{0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x01})
	// The selector's low part is taken modulo 6, so for a one-time prekey,
	// whose selectors begin at 0x80, the cases 0 to 5 are 0x84, 0x85, 0x80,
	// 0x81, 0x82 and 0x83. The unchanged record, which verifies:
	f.Add(byte(0x83), []byte(nil))
	// A record without its id, and one without its signed-prekey id.
	f.Add(byte(0x84), []byte(nil))
	f.Add(byte(0x82), []byte(nil))
	// Signatures just below, at and just above the composite size,
	// for a record and for a bundle.
	for _, selector := range []byte{0x81, 3} {
		for _, length := range []int{0, SignatureSize - 1, SignatureSize, SignatureSize + 1} {
			f.Add(selector, bytes.Repeat([]byte{0x01}, length))
		}
	}
	// An ML-KEM key of zeros, and one of 0xff bytes, which is not a
	// canonical encoding.
	f.Add(byte(0x80), []byte(nil))
	f.Add(byte(0x80), bytes.Repeat([]byte{0xff}, MLKEMEncapsulationKeySize))
	// A bundle with its own party id and its own timestamp written back,
	// which verifies; a party id that only begins like it; another valid
	// malformed identity key; a signed prekey of zeros; and a timestamp too
	// far ahead.
	f.Add(byte(0), []byte("bob"))
	f.Add(byte(0), []byte("bob\x00"))
	f.Add(byte(4), []byte{0, 0, 0, 0, 0x6b, 0x49, 0xd2, 0x00})
	f.Add(byte(1), bytes.Repeat([]byte{0x01}, publicIdentitySize))
	f.Add(byte(2), []byte(nil))
	f.Add(byte(4), []byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, selector byte, data []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		fixture := newProtocolFixture(t)
		if selector&0x80 == 0 {
			bundle := *fixture.bundle
			bundle.Signature = append([]byte(nil), fixture.bundle.Signature...)
			switch selector % 6 {
			case 0:
				bundle.PartyID = string(data)
			case 1:
				clear(bundle.IdentityKey[:])
				copy(bundle.IdentityKey[:], data)
			case 2:
				clear(bundle.SignedPreKey[:])
				copy(bundle.SignedPreKey[:], data)
			case 3:
				bundle.Signature = append(bundle.Signature[:0], data...)
			case 4:
				var encoded [8]byte
				copy(encoded[:], data)
				bundle.Timestamp = time.Unix(int64(binary.BigEndian.Uint64(encoded[:])), 0).UTC()
			case 5:
				// The unmodified seed proves the direct-struct success path.
			}
			verified, err := bundle.Verify(VerifyOptions{
				Context: fixture.spk.params.Context, ExpectedPartyID: "bob",
				ExpectedIdentity: fixture.b.Public(), Now: fixture.now.Add(time.Second),
				MaxAge: time.Hour, MaxFutureSkew: time.Minute,
			})
			if (verified == nil) == (err == nil) {
				t.Fatalf("Bundle.Verify returned verified=%v, err=%v", verified != nil, err)
			}
			// Every content field is compared with what the caller expects or
			// covered by the signature, and the timestamp counts in whole
			// seconds. Composite signatures are randomized, so another valid
			// witness over the same content is also accepted.
			genuineContent := bundle.PartyID == fixture.bundle.PartyID && bundle.IdentityKey == fixture.bundle.IdentityKey &&
				bundle.SignedPreKey == fixture.bundle.SignedPreKey &&
				bundle.Timestamp.Unix() == fixture.bundle.Timestamp.Unix()
			input, inputErr := signedPreKeyInput(SignParams{
				Context: fixture.spk.params.Context, PartyID: bundle.PartyID, Timestamp: bundle.Timestamp,
			}, bundle.IdentityKey, bundle.SignedPreKey)
			validSignature := inputErr == nil && verifyCompositeSignature(bundle.IdentityKey, input, bundle.Signature)
			wantVerified := genuineContent && validSignature
			if wantVerified != (err == nil) {
				t.Fatalf("Bundle.Verify of genuine content=%v, valid signature=%v, changed by selector %d: %v", genuineContent, validSignature, selector%6, err)
			}
			return
		}

		record := fixture.otk.Public()
		record.Signature = append([]byte(nil), record.Signature...)
		switch selector % 6 {
		case 0:
			record.ID = OneTimePreKeyID{}
		case 1:
			clear(record.X25519[:])
			copy(record.X25519[:], data)
		case 2:
			clear(record.MLKEM[:])
			copy(record.MLKEM[:], data)
		case 3:
			record.Signature = append(record.Signature[:0], data...)
		case 4:
			record.SignedPreKeyID = SignedPreKeyID{}
		case 5:
			// The unmodified seed proves the direct-struct success path.
		}
		verified, err := record.Verify(fixture.peer)
		if (verified == nil) == (err == nil) {
			t.Fatalf("OneTimePreKey.Verify returned verified=%v, err=%v", verified != nil, err)
		}
		// The signature covers both identifiers and both public keys.
		// Composite signatures are randomized, so another valid witness over
		// the same content is also accepted.
		original := fixture.otk.Public()
		genuineContent := record.ID == original.ID && record.SignedPreKeyID == original.SignedPreKeyID &&
			record.X25519 == original.X25519 && record.MLKEM == original.MLKEM
		input, inputErr := oneTimePreKeyInput(fixture.spk.params, fixture.b.Public(), fixture.spk.x25519Pub, &record)
		validSignature := inputErr == nil && verifyCompositeSignature(fixture.b.Public(), input, record.Signature)
		wantVerified := genuineContent && validSignature
		if wantVerified != (err == nil) {
			t.Fatalf("OneTimePreKey.Verify of genuine content=%v, valid signature=%v, changed by selector %d: %v", genuineContent, validSignature, selector%6, err)
		}
	})
}
