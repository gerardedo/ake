// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// inbandKATCase is one case of the "inband" block of testdata/kat.json: one
// in-band rekey from Epoch to Epoch+1 of the channel whose epoch-0 root is
// ChannelRoot, with every value the derivations of the in-band rekey give
// for it. The two signatures are inputs: deterministic composite signatures
// of the two identities over the two messages, which the script cannot
// compute and package ake's tests reproduce.
type inbandKATCase struct {
	Name              string `json:"name"`
	ChannelRoot       string `json:"channel_root"`
	ChannelInstance   string `json:"channel_instance"`
	Root              string `json:"root"`
	RekeySecret       string `json:"rekey_secret"`
	Epoch             uint32 `json:"epoch"`
	Attempt           uint32 `json:"attempt"`
	OfferCore         string `json:"offer_core"`
	AnswerCore        string `json:"answer_core"`
	InitiatorIdentity string `json:"initiator_identity"`
	ResponderIdentity string `json:"responder_identity"`
	OfferMessage      string `json:"offer_message"`
	AnswerMessage     string `json:"answer_message"`
	OfferSignature    string `json:"offer_signature"`
	AnswerSignature   string `json:"answer_signature"`
	SSK               string `json:"ss_k"`
	SSX               string `json:"ss_x"`
	AdmitKey          string `json:"admit_key"`
	OfferTag          string `json:"offer_tag"`
	AnswerTag         string `json:"answer_tag"`
	Transcript        string `json:"transcript"`
	RekeyInput        string `json:"rekey_input"`
	NextEpochRoot     string `json:"next_epoch_root"`
	NextRekeySecret   string `json:"next_rekey_secret"`
	NextAdmitKey      string `json:"next_admit_key"`
}

func loadInbandKAT(t *testing.T) (binding [48]byte, cases []inbandKATCase) {
	t.Helper()
	raw, err := os.ReadFile("testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Binding string          `json:"binding"`
		Inband  []inbandKATCase `json:"inband"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Inband) < 2 {
		t.Fatalf("the vector has %d in-band cases, want at least 2", len(file.Inband))
	}
	return decodeKATArray48(t, file.Binding), file.Inband
}

// The channel instance identifier, the admission key of an epoch, both tags
// over a core and its signature, the transcript, the rekey input and the
// epoch root and rekey secret that the rekey derivation gives from it are
// the vector's, byte for byte.
func TestInbandKAT(t *testing.T) {
	binding, cases := loadInbandKAT(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			channelRoot := decodeKATArray32(t, c.ChannelRoot)
			root := decodeKATArray32(t, c.Root)
			carried := decodeKATArray32(t, c.RekeySecret)
			offer := decodeKATBytes(t, c.OfferCore)
			answer := decodeKATBytes(t, c.AnswerCore)
			if len(offer) != inbandCoreSize || len(answer) != inbandCoreSize {
				t.Fatalf("cores of %d and %d bytes, want %d", len(offer), len(answer), inbandCoreSize)
			}
			sigO := decodeKATBytes(t, c.OfferSignature)
			sigA := decodeKATBytes(t, c.AnswerSignature)
			if len(sigO) != ake.SignatureSize || len(sigA) != ake.SignatureSize {
				t.Fatalf("signatures of %d and %d bytes, want %d", len(sigO), len(sigA), ake.SignatureSize)
			}

			var instance [32]byte
			if err := deriveChannelInstanceID(&channelRoot, binding, &instance); err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "channel instance identifier", instance[:], c.ChannelInstance)

			var admit [32]byte
			if err := deriveAdmitKey(&root, binding, c.Epoch, &admit); err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "admission key", admit[:], c.AdmitKey)

			offerBody := append(append([]byte(nil), offer...), sigO...)
			answerBody := append(append([]byte(nil), answer...), sigA...)
			if len(offerBody) != inbandSignedBodySize || len(answerBody) != inbandSignedBodySize {
				t.Fatalf("bodies of %d and %d bytes, want %d", len(offerBody), len(answerBody), inbandSignedBodySize)
			}
			offerTag := inbandTag(&admit, inbandOfferLabel, offerBody)
			assertKATBytes(t, "offer tag", offerTag[:], c.OfferTag)
			answerTag := inbandTag(&admit, inbandAnswerLabel, answerBody)
			assertKATBytes(t, "answer tag", answerTag[:], c.AnswerTag)
			if offerTag == answerTag {
				t.Fatal("the offer and answer tags are equal")
			}

			transcript := inbandTranscript(binding, &instance, c.Epoch+1, c.Attempt, offer, answer)
			assertKATBytes(t, "transcript", transcript[:], c.Transcript)

			var input [32]byte
			if err := deriveInbandInput(decodeKATBytes(t, c.SSK), decodeKATBytes(t, c.SSX), &transcript, &input); err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "rekey input", input[:], c.RekeyInput)

			var nextRoot, nextSecret, nextAdmit [32]byte
			if err := deriveRekeyMaterial(&carried, &input, binding, c.Epoch+1, &nextRoot, &nextSecret); err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "next epoch root", nextRoot[:], c.NextEpochRoot)
			assertKATBytes(t, "next rekey secret", nextSecret[:], c.NextRekeySecret)
			if err := deriveAdmitKey(&nextRoot, binding, c.Epoch+1, &nextAdmit); err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "next admission key", nextAdmit[:], c.NextAdmitKey)
		})
	}
}

// A shared secret that is not 32 bytes is refused as a usage error, and out
// is left clear whatever it held.
func TestInbandInputRefusesSecretsOfAnotherLength(t *testing.T) {
	transcript := [48]byte{1}
	for _, c := range []struct {
		name     string
		ssK, ssX int
	}{
		{"ss_K short", 31, 32},
		{"ss_K long", 33, 32},
		{"ss_X short", 32, 31},
		{"ss_X long", 32, 33},
		{"both empty", 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := [32]byte{0xff, 0xee}
			err := deriveInbandInput(make([]byte, c.ssK), make([]byte, c.ssX), &transcript, &out)
			if !errors.Is(err, ake.ErrUsage) {
				t.Fatalf("error = %v, want ake.ErrUsage", err)
			}
			if out != [32]byte{} {
				t.Fatalf("out = %x after an error, want clear", out)
			}
		})
	}
}

// inbandPrimitiveInputs are the fixed inputs from which a vector case's
// public values and shared secrets come: the two X25519 scalars, the ML-KEM
// key seed and the encapsulation randomness.
type inbandPrimitiveInputs struct {
	scalarI, scalarR byte
	seedStart        byte
	randomness       byte
}

// inbandPrimitiveCases are the inputs of the vector's cases, in order.
var inbandPrimitiveCases = []inbandPrimitiveInputs{
	{scalarI: 0x11, scalarR: 0x22, seedStart: 0, randomness: 0x5a},
	{scalarI: 0x33, scalarR: 0x44, seedStart: 64, randomness: 0x6b},
}

// inbandPrimitives is what the primitives give for a case's inputs.
type inbandPrimitives struct {
	xpubI, xpubR, ssX []byte
	ek, ct, ssK       []byte
	encapErr          error
}

func runInbandPrimitives(t *testing.T, in inbandPrimitiveInputs) inbandPrimitives {
	t.Helper()
	var out inbandPrimitives
	scalarI := bytes.Repeat([]byte{in.scalarI}, 32)
	scalarR := bytes.Repeat([]byte{in.scalarR}, 32)
	basepoint := append([]byte{9}, make([]byte, 31)...)
	var err error
	if out.xpubI, err = linkseam.X25519(bytes.Clone(scalarI), basepoint); err != nil {
		t.Fatal(err)
	}
	if out.xpubR, err = linkseam.X25519(bytes.Clone(scalarR), basepoint); err != nil {
		t.Fatal(err)
	}
	atR, err := linkseam.X25519(bytes.Clone(scalarI), out.xpubR)
	if err != nil {
		t.Fatal(err)
	}
	atI, err := linkseam.X25519(bytes.Clone(scalarR), out.xpubI)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(atR, atI) {
		t.Fatalf("the two X25519 shared secrets differ: %x, %x", atR, atI)
	}
	out.ssX = atR

	seed := make([]byte, mlkem.SeedSize)
	for i := range seed {
		seed[i] = in.seedStart + byte(i)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		t.Fatal(err)
	}
	out.ek = dk.EncapsulationKey().Bytes()
	randomness := bytes.Repeat([]byte{in.randomness}, mlkem.SharedKeySize)
	ss, ct, err := mlkemtest.Encapsulate1024(dk.EncapsulationKey(), randomness)
	if err != nil {
		out.encapErr = err
		return out
	}
	back, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, ss) {
		t.Fatalf("decapsulation gives %x, encapsulation gave %x", back, ss)
	}
	out.ssK, out.ct = ss, ct
	return out
}

// Every case of the vector is a valid exchange built from the primitives:
// the offer's XPub and EK and the answer's XPub and CT are, byte for byte,
// what X25519 of the case's scalars and the ML-KEM-1024 key of its seed and
// encapsulation under its randomness give, at the offsets of the frame
// bodies; both XPubs pass the public-value check, the EK parses, and the
// shared secrets are those of the primitives.
func TestInbandKATFromPrimitives(t *testing.T) {
	_, cases := loadInbandKAT(t)
	if len(cases) != len(inbandPrimitiveCases) {
		t.Fatalf("the vector has %d in-band cases, the test has inputs for %d", len(cases), len(inbandPrimitiveCases))
	}
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			p := runInbandPrimitives(t, inbandPrimitiveCases[i])
			offer := decodeKATBytes(t, c.OfferCore)
			answer := decodeKATBytes(t, c.AnswerCore)
			for _, field := range []struct {
				name string
				body []byte
				want []byte
				at   int
			}{
				{"offer XPub", offer, p.xpubI, 8},
				{"offer EK", offer, p.ek, 40},
				{"answer XPub", answer, p.xpubR, 8},
			} {
				if !bytes.Equal(field.body[field.at:field.at+len(field.want)], field.want) {
					t.Errorf("the %s of the vector is not the primitives'", field.name)
				}
			}
			if got := binary.BigEndian.Uint32(offer[0:4]); got != c.Epoch+1 {
				t.Errorf("the offer's Epoch is %d, want %d", got, c.Epoch+1)
			}
			if got := binary.BigEndian.Uint32(offer[4:8]); got != c.Attempt {
				t.Errorf("the offer's Attempt is %d, want %d", got, c.Attempt)
			}
			if !bytes.Equal(offer[:8], answer[:8]) {
				t.Error("the offer and the answer name different epochs or attempts")
			}
			for _, xpub := range [][]byte{p.xpubI, p.xpubR} {
				if err := linkseam.X25519CheckPublic(xpub); err != nil {
					t.Errorf("X25519CheckPublic refuses %x: %v", xpub, err)
				}
			}
			if _, err := mlkem.NewEncapsulationKey1024(p.ek); err != nil {
				t.Errorf("the EK does not parse: %v", err)
			}
			assertKATBytes(t, "ss_X", p.ssX, c.SSX)
			if p.encapErr != nil {
				t.Skipf("the standard library does not encapsulate with given randomness here: %v", p.encapErr)
			}
			if !bytes.Equal(answer[40:], p.ct) {
				t.Error("the CT of the vector is not the primitives'")
			}
			assertKATBytes(t, "ss_K", p.ssK, c.SSK)
		})
	}
}
