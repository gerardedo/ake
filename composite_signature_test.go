// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"
	"testing"
)

func TestCompositeSignatureRequiresBothComponents(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("composite signature"))
	defer id.Zero()
	message := []byte("authenticated statement")
	signature := testSignDeterministic(t, id, message)
	if len(signature) != SignatureSize || !verifyCompositeSignature(id.Public(), message, signature) {
		t.Fatal("the deterministic composite signature does not verify")
	}
	for _, offset := range []int{0, mldsa.MLDSA87SignatureSize} {
		changed := bytes.Clone(signature)
		changed[offset] ^= 1
		if verifyCompositeSignature(id.Public(), message, changed) {
			t.Fatalf("signature with component byte %d changed verifies", offset)
		}
	}
	if verifyCompositeSignature(id.Public(), append(bytes.Clone(message), 0), signature) {
		t.Fatal("signature verifies another statement")
	}
}

func TestCompositeVerifierDoesNotShortCircuitComponents(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("composite verifier calls"))
	defer id.Zero()
	message := []byte("statement")
	signature := testSignDeterministic(t, id, message)
	for _, firstValid := range []bool{false, true} {
		mlCalls, edCalls := 0, 0
		ok := verifyCompositeSignatureWith(id.Public(), message, signature,
			func(*mldsa.PublicKey, []byte, []byte, *mldsa.Options) error {
				mlCalls++
				if firstValid {
					return nil
				}
				return errors.New("invalid")
			},
			func(ed25519.PublicKey, []byte, []byte) bool {
				edCalls++
				return !firstValid
			},
		)
		if ok || mlCalls != 1 || edCalls != 1 {
			t.Fatalf("first valid %v: ok=%v, ML calls=%d, Ed calls=%d", firstValid, ok, mlCalls, edCalls)
		}
	}
}

func TestInitialMessageDigestIdentifiesSignedContentNotSignatureWitness(t *testing.T) {
	f := newProtocolFixture(t)
	session, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "composite-witness-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	first, err := message.Digest()
	if err != nil {
		t.Fatal(err)
	}
	spk, _ := f.spk.Public()
	hc, err := handshakeCommitment(f.spk.params.Context, message.AppInfo, message.InitiatorID, message.ResponderID,
		message.IdentityKey, f.b.Public(), message.SignedPreKeyID, spk, f.otk.Public(), message.EphemeralKey, message.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	alternate := *message
	alternate.InitiatorSignature = testSignDeterministic(t, f.a, hc)
	if bytes.Equal(message.InitiatorSignature, alternate.InitiatorSignature) {
		t.Fatal("the alternate signature witness is not distinct")
	}
	if !verifyCompositeSignature(alternate.IdentityKey, hc, alternate.InitiatorSignature) {
		t.Fatal("alternate signature witness does not verify")
	}
	second, err := alternate.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("another valid signature witness changed the signed-content digest")
	}
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, &alternate, AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    f.a.Public(),
		ExpectedAppInfo:     "composite-witness-v1",
	})
	if err != nil {
		t.Fatalf("Accept of another valid witness: %v", err)
	}
	nonce, ciphertext, err := session.Seal([]byte("same session"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, []byte("aad"))
	if err != nil {
		t.Fatalf("the responder derived another session from the alternate witness: %v", err)
	}
	defer responder.Zero()
	if !bytes.Equal(plaintext, []byte("same session")) {
		t.Fatalf("opened %q, want the initiator's record", plaintext)
	}
}

func TestCompositeRepresentativeUsesPrivateSuiteLabel(t *testing.T) {
	message := []byte("M")
	representative := compositeRepresentative(message)
	digest := sha512.Sum512(message)
	want := append([]byte("CompositeAlgorithmSignatures2025AKE-COMPSIG-MLDSA87-Ed25519-SHA512"), 0)
	want = append(want, digest[:]...)
	if !bytes.Equal(representative, want) || len(representative) != 131 {
		t.Fatalf("representative is %x, want %x", representative, want)
	}
}
