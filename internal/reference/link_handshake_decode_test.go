// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// The byte after the InitialMessage states the length of the nonce, and it
// too is its sender's claim. A handshake message with a valid
// InitialMessage is decoded when the nonce it states is all that follows,
// with an empty ciphertext after it, and refused with an error when it
// states one byte more than follows, or 255 with twelve bytes there: a
// decoder that sliced by the stated length would panic.
func TestDecodeLinkHandshakeRefusesANonceItDoesNotHold(t *testing.T) {
	dir := NewDirectory()
	alice, bob := newTestParty(t, "alice", dir), newTestParty(t, "bob", dir)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(1); err != nil {
		t.Fatal(err)
	}
	appInfo, _, err := channelContext("alice", "bob", "decode")
	if err != nil {
		t.Fatal(err)
	}
	session, initial, err := alice.initiateSession("bob", appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	nonce := []byte("twelve bytes")
	data, err := encodeLinkHandshake(initial, nonce, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The length of the nonce is the byte after the InitialMessage, whose
	// own length is the first four bytes.
	at := 4 + int(binary.BigEndian.Uint32(data))
	if at >= len(data) || int(data[at]) != len(nonce) || len(data) != at+1+len(nonce) {
		t.Fatalf("the encoding has %d bytes with the length of the nonce at %d: want that byte to say %d and the nonce to end the message", len(data), at, len(nonce))
	}
	if got, gotNonce, ciphertext, err := decodeLinkHandshake(data); err != nil || got == nil || !bytes.Equal(gotNonce, nonce) || len(ciphertext) != 0 {
		t.Fatalf("a nonce that is all that follows: decoded %v, nonce %q, ciphertext %x, %v: want the message, the nonce and an empty ciphertext", got != nil, gotNonce, ciphertext, err)
	}
	for _, stated := range []int{len(nonce) + 1, 255} {
		forged := bytes.Clone(data)
		forged[at] = byte(stated)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("a nonce of %d bytes stated with %d there: decodeLinkHandshake panicked: %v", stated, len(nonce), r)
				}
			}()
			if got, gotNonce, ciphertext, err := decodeLinkHandshake(forged); err == nil || got != nil || gotNonce != nil || ciphertext != nil {
				t.Errorf("a nonce of %d bytes stated with %d there: decoded %v, nonce %x, ciphertext %x, %v: want an error and nothing", stated, len(nonce), got != nil, gotNonce, ciphertext, err)
			}
		}()
	}
}

// A handshake message is decoded before anything in it is authenticated, so
// the length it states for its InitialMessage is whatever its sender wrote.
// One that states more than the message holds is refused with an error, on
// every target: a length of 1<<31 or more does not fit an int of 32 bits,
// and a decoder that converted it before comparing would slice with a
// negative number there.
func TestDecodeLinkHandshakeRefusesALengthItDoesNotHold(t *testing.T) {
	for _, in := range []string{
		"",
		"00",
		"00000000",
		"ffffffff",
		"80000000",
		"ffffffff00",
		"80000000000102",
		"7fffffff00",
		"0000000200",
		"000000010000",
	} {
		data, err := hex.DecodeString(in)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("decodeLinkHandshake(%s) panicked: %v", in, r)
				}
			}()
			if initial, _, _, err := decodeLinkHandshake(data); err == nil || initial != nil {
				t.Errorf("decodeLinkHandshake(%s) = %v, %v: want an error and no message", in, initial, err)
			}
		}()
	}
}
