// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"strings"
	"testing"

	"edo.dev/ake"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// The Go and Python KATs derive the statements independently. A third
// implementation here reconstructs them from the public wire objects, then
// uses CIRCL to reproduce the deterministic FIPS 204 component byte for byte.
func TestCIRCLReproducesHybridAuthentication(t *testing.T) {
	var file struct {
		Cases []struct {
			Name          string `json:"name"`
			Context       string `json:"context"`
			InitiatorSeed string `json:"initiator_seed"`
			ResponderSeed string `json:"receiver_seed"`
			Bundle        string `json:"bundle_wire"`
			OTK           string `json:"otk_wire"`
			Message       string `json:"initial_message_wire"`
			Envelope      string `json:"envelope_wire"`
			CallerAAD     string `json:"envelope_caller_aad"`
			SPKRep        string `json:"spk_representative"`
			OTKRep        string `json:"otk_representative"`
			InitiatorRep  string `json:"initiator_representative"`
		} `json:"cases"`
	}
	loadCrosscheckFixture(t, "../testdata/kat.json", &file)
	if len(file.Cases) != 7 {
		t.Fatalf("got %d cases, want seven", len(file.Cases))
	}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			decode := func(s string) []byte { return decodeCrosscheckHex(t, c.Name, s) }
			b, err := ake.UnmarshalBundle(decode(c.Bundle))
			if err != nil {
				t.Fatal(err)
			}
			otk, err := ake.UnmarshalOneTimePreKey(decode(c.OTK))
			if err != nil {
				t.Fatal(err)
			}
			m, err := ake.UnmarshalInitialMessage(decode(c.Message))
			if err != nil {
				t.Fatal(err)
			}
			prekeyStatement := func(label string, fields ...[]byte) []byte {
				var out []byte
				for _, field := range [][]byte{[]byte(label), []byte(ake.Suite), []byte(c.Context), []byte(b.PartyID), b.IdentityKey[:]} {
					out = binary.BigEndian.AppendUint16(out, uint16(len(field)))
					out = append(out, field...)
				}
				out = binary.BigEndian.AppendUint64(out, uint64(b.Timestamp.Unix()))
				for _, field := range fields {
					out = binary.BigEndian.AppendUint16(out, uint16(len(field)))
					out = append(out, field...)
				}
				return out
			}
			spkInput := prekeyStatement("ake-spk-v1", b.SignedPreKey[:])
			spkID, otkID := []byte(otk.SignedPreKeyID.String()), []byte(otk.ID.String())
			otkInput := prekeyStatement("ake-otk-v1", spkID, b.SignedPreKey[:], otkID, otk.X25519[:], otk.MLKEM[:])
			frame := func(fields ...[]byte) []byte {
				var out []byte
				for _, field := range fields {
					out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
					out = append(out, field...)
				}
				return out
			}
			hc := frame([]byte("ake-handshake-v1"), []byte(ake.Suite), []byte(c.Context), []byte(m.AppInfo),
				[]byte(m.InitiatorID), []byte(m.ResponderID), m.IdentityKey[:], b.IdentityKey[:], spkID, b.SignedPreKey[:],
				otkID, otk.X25519[:], otk.MLKEM[:], m.EphemeralKey[:], m.MLKEMCiphertext[:])
			initiatorInput := hc
			if isEnvelope := strings.HasPrefix(m.AppInfo, "ake-envelope-v1/"); isEnvelope != (c.Envelope != "") {
				t.Fatal("envelope case and application info disagree")
			}
			if c.Envelope != "" {
				env, err := ake.UnmarshalEnvelope(decode(c.Envelope))
				if err != nil {
					t.Fatal(err)
				}
				envMessage, err := env.Message.Marshal()
				if err != nil || !bytes.Equal(envMessage, decode(c.Message)) {
					t.Fatal("envelope contains a different handshake")
				}
				aadHash := sha512.Sum384(frame([]byte("ake-envelope-v1"), decode(c.CallerAAD)))
				ciphertextHash := sha512.Sum384(env.Ciphertext)
				initiatorInput = frame([]byte("ake-envelope-signature-v1"), hc, env.Nonce, aadHash[:], ciphertextHash[:])
			}
			check := func(site, seed string, public ake.PublicIdentity, statement, signature []byte, heldRep string) {
				t.Helper()
				const label = "AKE-COMPSIG-MLDSA87-Ed25519-SHA512"
				hash := sha512.Sum512(statement)
				rep := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), hash[:]...)
				if !bytes.Equal(rep, decode(heldRep)) {
					t.Fatalf("%s: ake-specific RFC 10073-style representative differs", site)
				}
				mlSeed := sha256.Sum256(append([]byte("ake-test-mldsa-v1"), decode(seed)...))
				pk, sk := mldsa87.NewKeyFromSeed(&mlSeed)
				if !bytes.Equal(pk.Bytes(), public[:mldsa87.PublicKeySize]) {
					t.Fatalf("%s: CIRCL public key differs", site)
				}
				if len(signature) != mldsa87.SignatureSize+ed25519.SignatureSize {
					t.Fatalf("%s: composite length %d", site, len(signature))
				}
				mlSig := signature[:mldsa87.SignatureSize]
				edPub := ed25519.PublicKey(public[mldsa87.PublicKeySize : mldsa87.PublicKeySize+ed25519.PublicKeySize])
				if !ed25519.Verify(edPub, rep, signature[mldsa87.SignatureSize:]) {
					t.Fatalf("%s: invalid Ed25519 component", site)
				}
				if !mldsa87.Verify(pk, rep, []byte(label), mlSig) {
					t.Fatalf("%s: CIRCL refused ML-DSA signature", site)
				}
				reproduced := make([]byte, mldsa87.SignatureSize)
				if err := mldsa87.SignTo(sk, rep, []byte(label), false, reproduced); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(reproduced, mlSig) {
					t.Fatalf("%s: CIRCL deterministic signature differs", site)
				}
				changed := bytes.Clone(mlSig)
				changed[0] ^= 1
				if mldsa87.Verify(pk, rep, []byte(label), changed) ||
					mldsa87.Verify(pk, rep, nil, mlSig) || mldsa87.Verify(pk, statement, []byte(label), mlSig) {
					t.Fatalf("%s: CIRCL accepted a changed signature, empty context, or raw statement", site)
				}
			}
			check("bundle", c.ResponderSeed, b.IdentityKey, spkInput, b.Signature, c.SPKRep)
			check("one-time prekey", c.ResponderSeed, b.IdentityKey, otkInput, otk.Signature, c.OTKRep)
			check("initiator", c.InitiatorSeed, m.IdentityKey, initiatorInput, m.InitiatorSignature, c.InitiatorRep)
		})
	}
}
