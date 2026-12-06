// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// The layout of a signed offer or answer: a 1608-byte core, its 4691-byte
// composite signature and the 32-byte admission tag, 6331 bytes; a Driver
// frame adds the frame kind, 6332, and a Link frame the channel tag as
// well, 6340. The admission tag is computed over the whole body, and one
// byte more is a fault of the package.
func TestInbandSignedFrameLayout(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"core", inbandCoreSize, 1608},
		{"signed body", inbandSignedBodySize, 6299},
		{"signed frame", inbandSignedFrameSize, 6331},
		{"Driver frame", inbandDriverFrameSize, 6332},
		{"Link frame", inbandLinkFrameSize, 6340},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d bytes, want %d", c.name, c.got, c.want)
		}
	}
	key := [32]byte{7}
	body := bytes.Repeat([]byte{0x3c}, inbandSignedBodySize)
	whole := inbandTag(&key, inbandOfferLabel, body)
	body[inbandSignedBodySize-1] ^= 1
	if inbandTag(&key, inbandOfferLabel, body) == whole {
		t.Fatal("the admission tag does not cover the last byte of a signed body")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("inbandTag took a body longer than a signed body")
		}
	}()
	inbandTag(&key, inbandOfferLabel, append(body, 0))
}

// The vector's signatures verify through the seam package record uses, each
// against the identity of its signer in its role, and fail with one bit
// flipped, in the ML-DSA-87 component or in the last byte, of the Ed25519
// component, checked as the other kind, under another channel instance
// identifier or against the other identity.
func TestInbandSignatureVectorThroughTheSeam(t *testing.T) {
	binding, cases := loadInbandKAT(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			initiator := decodeKATBytes(t, c.InitiatorIdentity)
			responder := decodeKATBytes(t, c.ResponderIdentity)
			if len(initiator) != len(ake.PublicIdentity{}) || len(responder) != len(initiator) || bytes.Equal(initiator, responder) {
				t.Fatal("the vector does not hold two identities")
			}
			instance := decodeKATArray32(t, c.ChannelInstance)
			offer, answer := decodeKATBytes(t, c.OfferCore), decodeKATBytes(t, c.AnswerCore)
			sigO, sigA := decodeKATBytes(t, c.OfferSignature), decodeKATBytes(t, c.AnswerSignature)
			if !linkseam.VerifyInbandOffer(initiator, binding, instance, offer, sigO) {
				t.Fatal("the vector's offer signature does not verify")
			}
			if !linkseam.VerifyInbandAnswer(responder, binding, instance, offer, answer, sigA) {
				t.Fatal("the vector's answer signature does not verify")
			}
			flipped := func(b []byte) []byte {
				c := bytes.Clone(b)
				c[len(c)/2] ^= 1
				return c
			}
			lastFlipped := func(b []byte) []byte {
				c := bytes.Clone(b)
				c[len(c)-1] ^= 1
				return c
			}
			otherInstance := instance
			otherInstance[31] ^= 1
			for name, ok := range map[string]bool{
				"offer: one bit flipped":         linkseam.VerifyInbandOffer(initiator, binding, instance, offer, flipped(sigO)),
				"offer: checked as an answer":    linkseam.VerifyInbandAnswer(initiator, binding, instance, offer, answer, sigO),
				"offer: another instance":        linkseam.VerifyInbandOffer(initiator, binding, otherInstance, offer, sigO),
				"offer: the other identity":      linkseam.VerifyInbandOffer(responder, binding, instance, offer, sigO),
				"answer: one bit flipped":        linkseam.VerifyInbandAnswer(responder, binding, instance, offer, answer, flipped(sigA)),
				"offer: its last byte flipped":   linkseam.VerifyInbandOffer(initiator, binding, instance, offer, lastFlipped(sigO)),
				"answer: its last byte flipped":  linkseam.VerifyInbandAnswer(responder, binding, instance, offer, answer, lastFlipped(sigA)),
				"answer: checked as an offer":    linkseam.VerifyInbandOffer(responder, binding, instance, offer, sigA),
				"answer: another instance":       linkseam.VerifyInbandAnswer(responder, binding, otherInstance, offer, answer, sigA),
				"answer: the other identity":     linkseam.VerifyInbandAnswer(initiator, binding, instance, offer, answer, sigA),
				"answer: another offer it names": linkseam.VerifyInbandAnswer(responder, binding, instance, flipped(offer), answer, sigA),
			} {
				if ok {
					t.Errorf("verification accepts %s", name)
				}
			}
		})
	}
}
