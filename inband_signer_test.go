// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"

	"edo.dev/ake/internal/linkseam"
)

// inbandTestInputs are a binding, a channel instance identifier and an offer
// and an answer core, each filled with its own byte, the two cores after one
// Epoch and Attempt.
func inbandTestInputs() (binding SessionBinding, instance, offer, answer []byte) {
	for i := range binding {
		binding[i] = 0xb0 ^ byte(i)
	}
	head := []byte{0, 0, 0, 1, 0, 0, 0, 7}
	offer = append(bytes.Clone(head), bytes.Repeat([]byte{0x0f}, inbandCoreSize-len(head))...)
	answer = append(bytes.Clone(head), bytes.Repeat([]byte{0xa5}, inbandCoreSize-len(head))...)
	return binding, bytes.Repeat([]byte{0x1d}, inbandInstanceSize), offer, answer
}

// The two composite labels are the in-band rekey's own: distinct from each
// other, from the label of the handshake, prekey and envelope signatures and
// from the two statement labels, and short enough to be an ML-DSA context.
// The two message labels are distinct from each other and from the label
// that begins an envelope's signed input.
func TestInbandSignatureLabelsAreDedicated(t *testing.T) {
	composite := []string{inbandOfferCompositeLabel, inbandAnswerCompositeLabel, compositeLabel, statementCertificateLabel, statementSignatureLabel}
	for i, a := range composite {
		if len(a) > 255 {
			t.Errorf("composite label %q is %d bytes, longer than an ML-DSA context", a, len(a))
		}
		for _, b := range composite[i+1:] {
			if a == b {
				t.Errorf("composite label %q is used twice", a)
			}
		}
	}
	messages := []string{inbandOfferMessageLabel, inbandAnswerMessageLabel, envelopeSignatureLabel, signedPreKeyInputLabel, oneTimePreKeyLabel, statementInputLabel}
	for i, a := range messages {
		for _, b := range messages[i+1:] {
			if a == b {
				t.Errorf("message label %q is used twice", a)
			}
		}
	}
}

// An Identity signs an offer and an answer with fresh randomness: the same
// message signed twice gives two signatures, each of which verifies, both
// directly and through the seam package record uses.
func TestIdentitySignsInbandMessages(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("inband signer"))
	defer id.Zero()
	public := id.Public()
	binding, instance, offer, answer := inbandTestInputs()
	ctx := context.Background()

	first, err := id.SignInbandOffer(ctx, binding, instance, offer)
	if err != nil {
		t.Fatal(err)
	}
	second, err := id.SignInbandOffer(ctx, binding, instance, offer)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != SignatureSize || len(second) != SignatureSize {
		t.Fatalf("offer signatures of %d and %d bytes, want %d", len(first), len(second), SignatureSize)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two offer signatures of one message are equal: the signer is not hedged")
	}
	for _, signature := range [][]byte{first, second} {
		if !verifyInbandOffer(public[:], binding, [32]byte(instance), offer, signature) {
			t.Fatal("an offer signature does not verify")
		}
		if !linkseam.VerifyInbandOffer(public[:], binding, [32]byte(instance), offer, signature) {
			t.Fatal("an offer signature does not verify through the seam")
		}
	}

	signature, err := id.SignInbandAnswer(ctx, binding, instance, offer, answer)
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != SignatureSize {
		t.Fatalf("answer signature of %d bytes, want %d", len(signature), SignatureSize)
	}
	if !verifyInbandAnswer(public[:], binding, [32]byte(instance), offer, answer, signature) {
		t.Fatal("the answer signature does not verify")
	}
	if !linkseam.VerifyInbandAnswer(public[:], binding, [32]byte(instance), offer, answer, signature) {
		t.Fatal("the answer signature does not verify through the seam")
	}
}

// A signature of one domain is valid in no other: an offer signature is not
// an answer's and an answer signature not an offer's, a signature over the
// offer's message under the answer's composite label or the handshake's is
// not an offer signature, and an offer signature is not a handshake
// signature over the same message. Every input it covers is bound: another
// binding, instance identifier, core byte, signer or signature byte, a
// signature of another length and a peer identity of another length are
// refused.
func TestInbandSignaturesStayInTheirDomain(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("inband domain"))
	defer id.Zero()
	other := testIdentityFromSeed(t, []byte("inband domain other"))
	defer other.Zero()
	public, otherPublic := id.Public(), other.Public()
	binding, instance, offer, answer := inbandTestInputs()
	ctx := context.Background()
	sigO, err := id.SignInbandOffer(ctx, binding, instance, offer)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := id.SignInbandAnswer(ctx, binding, instance, offer, answer)
	if err != nil {
		t.Fatal(err)
	}
	offerMessage, err := inbandOfferMessage(binding, instance, offer)
	if err != nil {
		t.Fatal(err)
	}
	state, err := id.lockPrivate()
	if err != nil {
		t.Fatal(err)
	}
	underAnswerLabel, err := signCompositeFor(state, inbandAnswerCompositeLabel, offerMessage, true)
	state.mu.RUnlock()
	if err != nil {
		t.Fatal(err)
	}
	underBaseLabel, err := id.sign(offerMessage)
	if err != nil {
		t.Fatal(err)
	}
	inst := [32]byte(instance)
	if verifyInbandAnswer(public[:], binding, inst, offer, answer, sigO) {
		t.Error("an offer signature verifies as an answer's")
	}
	if verifyInbandOffer(public[:], binding, inst, offer, sigA) {
		t.Error("an answer signature verifies as an offer's")
	}
	if verifyInbandOffer(public[:], binding, inst, offer, underAnswerLabel) {
		t.Error("the offer's message signed under the answer's composite label verifies as an offer")
	}
	if verifyInbandOffer(public[:], binding, inst, offer, underBaseLabel) {
		t.Error("the offer's message signed under the handshake's composite label verifies as an offer")
	}
	if verifyCompositeSignature(public, offerMessage, sigO) {
		t.Error("an offer signature verifies as a handshake signature over the same message")
	}

	changed := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1
		return c
	}
	otherBinding := binding
	otherBinding[47] ^= 1
	otherInstance := inst
	otherInstance[0] ^= 1
	for name, ok := range map[string]bool{
		"another binding":                verifyInbandOffer(public[:], otherBinding, inst, offer, sigO),
		"another instance":               verifyInbandOffer(public[:], binding, otherInstance, offer, sigO),
		"another offer byte":             verifyInbandOffer(public[:], binding, inst, changed(offer, inbandCoreSize-1), sigO),
		"another signer":                 verifyInbandOffer(otherPublic[:], binding, inst, offer, sigO),
		"an ML-DSA byte":                 verifyInbandOffer(public[:], binding, inst, offer, changed(sigO, 0)),
		"an Ed25519 byte":                verifyInbandOffer(public[:], binding, inst, offer, changed(sigO, mldsa.MLDSA87SignatureSize)),
		"a short signature":              verifyInbandOffer(public[:], binding, inst, offer, sigO[:SignatureSize-1]),
		"a long signature":               verifyInbandOffer(public[:], binding, inst, offer, append(bytes.Clone(sigO), 0)),
		"a short peer":                   verifyInbandOffer(public[:len(public)-1], binding, inst, offer, sigO),
		"a short offer":                  verifyInbandOffer(public[:], binding, inst, offer[:inbandCoreSize-1], sigO),
		"answer: another binding":        verifyInbandAnswer(public[:], otherBinding, inst, offer, answer, sigA),
		"answer: another instance":       verifyInbandAnswer(public[:], binding, otherInstance, offer, answer, sigA),
		"answer: another offer byte":     verifyInbandAnswer(public[:], binding, inst, changed(offer, 0), answer, sigA),
		"answer: another answer byte":    verifyInbandAnswer(public[:], binding, inst, offer, changed(answer, 7), sigA),
		"answer: another signer":         verifyInbandAnswer(otherPublic[:], binding, inst, offer, answer, sigA),
		"answer: a changed signature":    verifyInbandAnswer(public[:], binding, inst, offer, answer, changed(sigA, 100)),
		"answer: an Ed25519 byte":        verifyInbandAnswer(public[:], binding, inst, offer, answer, changed(sigA, mldsa.MLDSA87SignatureSize)),
		"answer: a short answer":         verifyInbandAnswer(public[:], binding, inst, offer, answer[:inbandCoreSize-1], sigA),
		"answer: the cores swapped":      verifyInbandAnswer(public[:], binding, inst, answer, offer, sigA),
		"answer: a zero peer identity":   verifyInbandAnswer(make([]byte, len(public)), binding, inst, offer, answer, sigA),
		"answer: a zero binding":         verifyInbandAnswer(public[:], SessionBinding{}, inst, offer, answer, sigA),
		"answer: a zero instance":        verifyInbandAnswer(public[:], binding, [32]byte{}, offer, answer, sigA),
		"offer: a zero instance":         verifyInbandOffer(public[:], binding, [32]byte{}, offer, sigO),
		"offer: the answer's core":       verifyInbandOffer(public[:], binding, inst, answer, sigO),
		"offer: a signature of nothing":  verifyInbandOffer(public[:], binding, inst, offer, nil),
		"answer: a signature of nothing": verifyInbandAnswer(public[:], binding, inst, offer, answer, nil),
	} {
		if ok {
			t.Errorf("verification accepts %s", name)
		}
	}
}

// The signer refuses, with no signature, a nil or zeroed Identity, a nil or
// ended context, inputs of another length and a zero binding or instance
// identifier.
func TestInbandSignerRefusals(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("inband refusals"))
	defer id.Zero()
	binding, instance, offer, answer := inbandTestInputs()
	ctx := context.Background()
	ended, cancel := context.WithCancel(ctx)
	cancel()
	zeroed := testIdentityFromSeed(t, []byte("inband refusals zeroed"))
	zeroed.Zero()
	var nilIdentity *Identity
	var nilContext context.Context
	for _, c := range []struct {
		name string
		want error
		call func() ([]byte, error)
	}{
		{"nil Identity offer", ErrUsage, func() ([]byte, error) { return nilIdentity.SignInbandOffer(ctx, binding, instance, offer) }},
		{"nil Identity answer", ErrUsage, func() ([]byte, error) { return nilIdentity.SignInbandAnswer(ctx, binding, instance, offer, answer) }},
		{"zeroed offer", ErrZeroed, func() ([]byte, error) { return zeroed.SignInbandOffer(ctx, binding, instance, offer) }},
		{"zeroed answer", ErrZeroed, func() ([]byte, error) { return zeroed.SignInbandAnswer(ctx, binding, instance, offer, answer) }},
		{"nil context offer", ErrUsage, func() ([]byte, error) { return id.SignInbandOffer(nilContext, binding, instance, offer) }},
		{"nil context answer", ErrUsage, func() ([]byte, error) { return id.SignInbandAnswer(nilContext, binding, instance, offer, answer) }},
		{"ended context offer", context.Canceled, func() ([]byte, error) { return id.SignInbandOffer(ended, binding, instance, offer) }},
		{"ended context answer", context.Canceled, func() ([]byte, error) { return id.SignInbandAnswer(ended, binding, instance, offer, answer) }},
		{"short instance", ErrUsage, func() ([]byte, error) { return id.SignInbandOffer(ctx, binding, instance[1:], offer) }},
		{"long instance", ErrUsage, func() ([]byte, error) {
			return id.SignInbandOffer(ctx, binding, append(bytes.Clone(instance), 0), offer)
		}},
		{"zero instance", ErrUsage, func() ([]byte, error) {
			return id.SignInbandOffer(ctx, binding, make([]byte, inbandInstanceSize), offer)
		}},
		{"zero binding", ErrUsage, func() ([]byte, error) { return id.SignInbandOffer(ctx, SessionBinding{}, instance, offer) }},
		{"short offer", ErrUsage, func() ([]byte, error) { return id.SignInbandOffer(ctx, binding, instance, offer[1:]) }},
		{"long offer", ErrUsage, func() ([]byte, error) {
			return id.SignInbandOffer(ctx, binding, instance, append(bytes.Clone(offer), 0))
		}},
		{"answer: short offer", ErrUsage, func() ([]byte, error) { return id.SignInbandAnswer(ctx, binding, instance, offer[1:], answer) }},
		{"answer: short answer", ErrUsage, func() ([]byte, error) { return id.SignInbandAnswer(ctx, binding, instance, offer, answer[1:]) }},
		{"answer: long answer", ErrUsage, func() ([]byte, error) {
			return id.SignInbandAnswer(ctx, binding, instance, offer, append(bytes.Clone(answer), 0))
		}},
		{"answer: zero instance", ErrUsage, func() ([]byte, error) {
			return id.SignInbandAnswer(ctx, binding, make([]byte, inbandInstanceSize), offer, answer)
		}},
		{"answer: zero binding", ErrUsage, func() ([]byte, error) { return id.SignInbandAnswer(ctx, SessionBinding{}, instance, offer, answer) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			signature, err := c.call()
			if !errors.Is(err, c.want) {
				t.Fatalf("error = %v, want %v", err, c.want)
			}
			if signature != nil {
				t.Fatal("a refused call returned a signature")
			}
		})
	}
}

var updateInband = flag.Bool("update-inband", false, "regenerate record/testdata/inband-mldsa.json from record/testdata/kat.json")

// setInbandSigningStep sets the signer's test hook for the rest of the test.
func setInbandSigningStep(t *testing.T, hook func(step inbandStep, signature []byte)) {
	t.Helper()
	inbandSigningStep = hook
	t.Cleanup(func() { inbandSigningStep = nil })
}

// A context that ends while the signer waits for the identity's lock, or
// while it signs, ends the call with ctx.Err() and no signature, and the
// signature made before the end is cleared.
func TestInbandSignerStopsWhenItsContextEnds(t *testing.T) {
	binding, instance, offer, answer := inbandTestInputs()
	type result struct {
		signature []byte
		err       error
	}
	t.Run("while it waits for the lock", func(t *testing.T) {
		id := testIdentityFromSeed(t, []byte("inband context lock"))
		defer id.Zero()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		locking := make(chan struct{})
		var signed atomic.Bool
		setInbandSigningStep(t, func(step inbandStep, _ []byte) {
			switch step {
			case inbandStepLocking:
				close(locking)
			case inbandStepSigned:
				signed.Store(true)
			}
		})
		id.state.mu.Lock()
		done := make(chan result, 1)
		go func() {
			signature, err := id.SignInbandAnswer(ctx, binding, instance, offer, answer)
			done <- result{signature, err}
		}()
		<-locking
		cancel()
		id.state.mu.Unlock()
		got := <-done
		if !errors.Is(got.err, context.Canceled) || got.signature != nil {
			t.Fatalf("SignInbandAnswer = %d bytes, %v; want no signature and context.Canceled", len(got.signature), got.err)
		}
		// The check once the lock is held ends the call: it signs nothing.
		if signed.Load() {
			t.Fatal("the signer signed after its context ended while it waited for the lock")
		}
	})
	t.Run("while it signs", func(t *testing.T) {
		id := testIdentityFromSeed(t, []byte("inband context signing"))
		defer id.Zero()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var made []byte
		setInbandSigningStep(t, func(step inbandStep, signature []byte) {
			if step == inbandStepSigned {
				made = signature
				cancel()
			}
		})
		signature, err := id.SignInbandOffer(ctx, binding, instance, offer)
		if !errors.Is(err, context.Canceled) || signature != nil {
			t.Fatalf("SignInbandOffer = %d bytes, %v; want no signature and context.Canceled", len(signature), err)
		}
		if len(made) != SignatureSize || !isAllZero(made) {
			t.Fatal("the signature made before the context ended is not cleared")
		}
	})
}

// An answer core names the offer's epoch and attempt: an answer whose first
// eight bytes differ from the offer core's is neither signed nor verified.
func TestInbandAnswerNamesTheOffersEpochAndAttempt(t *testing.T) {
	id := testIdentityFromSeed(t, []byte("inband answer head"))
	defer id.Zero()
	public := id.Public()
	binding, instance, offer, answer := inbandTestInputs()
	signature, err := id.SignInbandAnswer(context.Background(), binding, instance, offer, answer)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		other := bytes.Clone(answer)
		other[i] ^= 1
		if got, err := id.SignInbandAnswer(context.Background(), binding, instance, offer, other); !errors.Is(err, ErrUsage) || got != nil {
			t.Errorf("an answer core with byte %d of its head changed: %d bytes, %v; want ErrUsage", i, len(got), err)
		}
		if verifyInbandAnswer(public[:], binding, [32]byte(instance), offer, other, signature) {
			t.Errorf("an answer core with byte %d of its head changed verifies", i)
		}
		// A signature over exactly the message of the mismatched cores,
		// made past the signer's refusal, is still refused: the rule, not
		// the signed bytes, refuses it.
		message := buildAAD([]byte(inbandAnswerMessageLabel), binding[:], instance, offer, other)
		state, err := id.lockPrivate()
		if err != nil {
			t.Fatal(err)
		}
		forged, err := signCompositeFor(state, inbandAnswerCompositeLabel, message, true)
		state.mu.RUnlock()
		if err != nil {
			t.Fatal(err)
		}
		mlEncoding, edPublic, _ := identityPublicParts(public)
		if !verifyCompositeParts(mlEncoding, edPublic, inbandAnswerCompositeLabel, message, forged) {
			t.Fatal("the signature over the mismatched cores is not a valid composite signature")
		}
		if verifyInbandAnswer(public[:], binding, [32]byte(instance), offer, other, forged) {
			t.Errorf("a signature over an answer core with byte %d of its head changed verifies", i)
		}
	}
}

// inbandSignatureCase is the part of one case of the "inband" block of
// record/testdata/kat.json that the signatures cover.
type inbandSignatureCase struct {
	Name              string `json:"name"`
	InitiatorSeed     string `json:"initiator_seed"`
	ResponderSeed     string `json:"responder_seed"`
	InitiatorIdentity string `json:"initiator_identity"`
	ResponderIdentity string `json:"responder_identity"`
	ChannelInstance   string `json:"channel_instance"`
	OfferCore         string `json:"offer_core"`
	AnswerCore        string `json:"answer_core"`
	OfferMessage      string `json:"offer_message"`
	AnswerMessage     string `json:"answer_message"`
	OfferSignature    string `json:"offer_signature"`
	AnswerSignature   string `json:"answer_signature"`
}

// The identity seeds of the in-band vectors: the channel initiator signs the
// offers and the channel responder the answers.
const (
	inbandVectorInitiatorSeed = "record inband vector initiator"
	inbandVectorResponderSeed = "record inband vector responder"
)

// inbandMLDSAFile is record/testdata/inband-mldsa.json: the ML-DSA-87
// components of the in-band vectors' identities and signatures, which the
// record vectors' generator takes as fixed inputs and cannot compute.
type inbandMLDSAFile struct {
	Comment         string                 `json:"_comment"`
	InitiatorPublic string                 `json:"initiator_mldsa_public"`
	ResponderPublic string                 `json:"responder_mldsa_public"`
	Signatures      []inbandMLDSASignature `json:"signatures"`
}

type inbandMLDSASignature struct {
	Name   string `json:"name"`
	Offer  string `json:"offer"`
	Answer string `json:"answer"`
}

const inbandMLDSAComment = "The ML-DSA-87 components of the identities and signatures of the in-band cases of kat.json, which generate.py takes as fixed inputs. " +
	"Each identity's three private components are SHA-256 of each of the ASCII labels ake-test-mldsa-v1, ake-test-ed25519-v1 and ake-test-x25519-v1 followed by the case's seed, with the X25519 scalar clamped. " +
	"Each signature is the deterministic ML-DSA-87 component of the composite signature over the case's message, under its in-band composite label as label and context. " +
	"Package ake's tests reproduce them with go test -run TestInbandSignatureVector -update-inband."

// The identities of the record layer's in-band vectors are those of their
// seeds, the messages they sign are what the package builds from the
// binding, the channel instance identifier and the cores, and deterministic
// signing gives the vector's signatures byte for byte, which verify: their
// ML-DSA components are the fixed inputs of the record vectors' generator,
// and their Ed25519 components and the identities' Ed25519 and X25519 keys
// are what that generator computes on its own.
func TestInbandSignatureVector(t *testing.T) {
	var file struct {
		Binding string                `json:"binding"`
		Inband  []inbandSignatureCase `json:"inband"`
	}
	loadJSONFixture(t, filepath.Join("record", "testdata", "kat.json"), &file)
	if len(file.Inband) < 2 {
		t.Fatalf("the vector has %d in-band cases, want at least 2", len(file.Inband))
	}
	var binding SessionBinding
	if copy(binding[:], mustHex(t, file.Binding)) != len(binding) {
		t.Fatal("the vector's binding is short")
	}
	initiator := testIdentityFromSeed(t, []byte(inbandVectorInitiatorSeed))
	defer initiator.Zero()
	responder := testIdentityFromSeed(t, []byte(inbandVectorResponderSeed))
	defer responder.Zero()
	initiatorPublic, responderPublic := initiator.Public(), responder.Public()
	sign := func(id *Identity, label string, message []byte) []byte {
		state, err := id.lockPrivate()
		if err != nil {
			t.Fatal(err)
		}
		defer state.mu.RUnlock()
		signature, err := signCompositeFor(state, label, message, true)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	messages := func(t *testing.T, c inbandSignatureCase) (offerMessage, answerMessage []byte) {
		instance, offer, answer := mustHex(t, c.ChannelInstance), mustHex(t, c.OfferCore), mustHex(t, c.AnswerCore)
		offerMessage, err := inbandOfferMessage(binding, instance, offer)
		if err != nil {
			t.Fatal(err)
		}
		answerMessage, err = inbandAnswerMessage(binding, instance, offer, answer)
		if err != nil {
			t.Fatal(err)
		}
		return offerMessage, answerMessage
	}

	pinnedPath := filepath.Join("record", "testdata", "inband-mldsa.json")
	pinned := inbandMLDSAFile{
		Comment:         inbandMLDSAComment,
		InitiatorPublic: hex.EncodeToString(initiatorPublic[:mlDSAPublicKeySize]),
		ResponderPublic: hex.EncodeToString(responderPublic[:mlDSAPublicKeySize]),
	}
	for _, c := range file.Inband {
		// The messages the package builds are held to the generator's, which
		// it builds on its own, before anything is signed or written.
		offerMessage, answerMessage := messages(t, c)
		if hex.EncodeToString(offerMessage) != c.OfferMessage || hex.EncodeToString(answerMessage) != c.AnswerMessage {
			t.Fatalf("%s: the messages the package builds differ from the vector's; nothing is signed or written", c.Name)
		}
		pinned.Signatures = append(pinned.Signatures, inbandMLDSASignature{
			Name:   c.Name,
			Offer:  hex.EncodeToString(sign(initiator, inbandOfferCompositeLabel, offerMessage)[:mldsa.MLDSA87SignatureSize]),
			Answer: hex.EncodeToString(sign(responder, inbandAnswerCompositeLabel, answerMessage)[:mldsa.MLDSA87SignatureSize]),
		})
	}
	if *updateInband {
		out, err := json.MarshalIndent(pinned, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pinnedPath, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var held inbandMLDSAFile
	loadJSONFixture(t, pinnedPath, &held)
	if !reflect.DeepEqual(held, pinned) {
		t.Errorf("%s is not what deterministic signing gives from the seeds and record/testdata/kat.json", pinnedPath)
	}

	for _, c := range file.Inband {
		t.Run(c.Name, func(t *testing.T) {
			hexEqual := func(what string, got []byte, want string) {
				t.Helper()
				if hex.EncodeToString(got) != want {
					t.Errorf("%s differs from the vector", what)
				}
			}
			hexEqual("initiator seed", []byte(inbandVectorInitiatorSeed), c.InitiatorSeed)
			hexEqual("responder seed", []byte(inbandVectorResponderSeed), c.ResponderSeed)
			hexEqual("initiator identity", initiatorPublic[:], c.InitiatorIdentity)
			hexEqual("responder identity", responderPublic[:], c.ResponderIdentity)
			instance, offer, answer := mustHex(t, c.ChannelInstance), mustHex(t, c.OfferCore), mustHex(t, c.AnswerCore)
			offerMessage, answerMessage := messages(t, c)
			hexEqual("offer message", offerMessage, c.OfferMessage)
			hexEqual("answer message", answerMessage, c.AnswerMessage)
			sigO := sign(initiator, inbandOfferCompositeLabel, offerMessage)
			sigA := sign(responder, inbandAnswerCompositeLabel, answerMessage)
			hexEqual("offer signature", sigO, c.OfferSignature)
			hexEqual("answer signature", sigA, c.AnswerSignature)
			pinnedO, pinnedA := mustHex(t, c.OfferSignature), mustHex(t, c.AnswerSignature)
			if !verifyInbandOffer(initiatorPublic[:], binding, [32]byte(instance), offer, pinnedO) {
				t.Error("the vector's offer signature does not verify")
			}
			if !verifyInbandAnswer(responderPublic[:], binding, [32]byte(instance), offer, answer, pinnedA) {
				t.Error("the vector's answer signature does not verify")
			}
			pinnedO[len(pinnedO)/2] ^= 1
			if verifyInbandOffer(initiatorPublic[:], binding, [32]byte(instance), offer, pinnedO) {
				t.Error("the vector's offer signature with one bit flipped verifies")
			}
		})
	}
}
