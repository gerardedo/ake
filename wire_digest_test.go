// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"errors"
	"testing"
)

// The digest of an initial message is SHA-384 of its canonical signed-content
// wire prefix. It survives a decode, covers every signed-content field, does
// not depend on the randomized signature witness, and is refused for a
// message that cannot be encoded.
func TestInitialMessageDigest(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := msg.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != InitialMessageDigest(sha512.Sum384(wire[:len(wire)-SignatureSize])) {
		t.Fatal("the digest is not SHA-384 of the signed-content wire prefix")
	}
	decoded, err := UnmarshalInitialMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := decoded.Digest(); err != nil || again != digest {
		t.Fatalf("the digest of the decoded message = %s, %v; want the digest of the received bytes", again, err)
	}

	// Every field is covered, including the ones a look-alike message that
	// names the same one-time prekey could differ in.
	for name, mutate := range map[string]func(*InitialMessage){
		"initiator id":   func(m *InitialMessage) { m.InitiatorID += "x" },
		"responder id":   func(m *InitialMessage) { m.ResponderID += "x" },
		"app info":       func(m *InitialMessage) { m.AppInfo += "x" },
		"identity key":   func(m *InitialMessage) { m.IdentityKey[0] ^= 1 },
		"ephemeral key":  func(m *InitialMessage) { m.EphemeralKey[0] ^= 1 },
		"kem ciphertext": func(m *InitialMessage) { m.MLKEMCiphertext[len(m.MLKEMCiphertext)-1] ^= 1 },
		"signed prekey id": func(m *InitialMessage) {
			m.SignedPreKeyID = SignedPreKeyID{value: "ffffffffffffffffffffffffffffffff"}
		},
		"one-time prekey id": func(m *InitialMessage) {
			m.OneTimePreKeyID = OneTimePreKeyID{value: "ffffffffffffffffffffffffffffffff"}
		},
	} {
		changed, err := UnmarshalInitialMessage(wire)
		if err != nil {
			t.Fatal(err)
		}
		mutate(changed)
		other, err := changed.Digest()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other == digest {
			t.Errorf("changing the %s left the digest unchanged", name)
		}
	}
	changed, err := UnmarshalInitialMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	changed.InitiatorSignature[0] ^= 1
	if other, err := changed.Digest(); err != nil || other != digest {
		t.Errorf("changing only the signature witness changed the content digest: %s, %v", other, err)
	}

	var absent *InitialMessage
	if _, err := absent.Digest(); !errors.Is(err, ErrUsage) {
		t.Errorf("Digest of a nil message = %v, want ErrUsage", err)
	}
	if got, err := new(InitialMessage).Digest(); !errors.Is(err, ErrUsage) || got != (InitialMessageDigest{}) {
		t.Errorf("Digest of an empty message = %s, %v; want ErrUsage and the zero value", got, err)
	}
}
