// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// inbandSeams counts the calls the package makes of the hybrid seams and
// keeps the secret slices they hand it: the X25519 scalars, and the shared
// secrets of X25519, of an encapsulation and of a decapsulation. The package
// clears each of them in place, so a test reads them afterwards to see that
// it did.
type inbandSeams struct {
	// mu guards the counts and slices against calls made at once; a test
	// reads them once the calls have returned or have signalled it.
	mu                                                                          sync.Mutex
	generateX, x25519, generateKEM, encapsulate, decapsulate, zero, checkPublic int
	scalars, secrets                                                            [][]byte
	// verifyOffer and verifyAnswer count the verifications of the peer's
	// signature on an offer and on an answer.
	verifyOffer, verifyAnswer atomic.Int32
	// onZero, when set, runs at each Zero of a watched KEM key, before the
	// key is zeroed.
	onZero func()
}

// publicKeyWork is the number of X25519 and ML-KEM operations counted, the
// checks of X25519 public keys included.
func (s *inbandSeams) publicKeyWork() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generateX + s.x25519 + s.generateKEM + s.encapsulate + s.decapsulate + s.checkPublic
}

// verifications is the number of signature verifications counted.
func (s *inbandSeams) verifications() int {
	return int(s.verifyOffer.Load() + s.verifyAnswer.Load())
}

// reset forgets what was counted so far.
func (s *inbandSeams) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generateX, s.x25519, s.generateKEM, s.encapsulate, s.decapsulate, s.zero, s.checkPublic = 0, 0, 0, 0, 0, 0, 0
	s.scalars, s.secrets = nil, nil
	s.verifyOffer.Store(0)
	s.verifyAnswer.Store(0)
	s.onZero = nil
}

// requireReleased fails the test for each scalar or shared secret the
// package was handed and did not clear.
func (s *inbandSeams) requireReleased(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, scalar := range s.scalars {
		if !isZero(scalar) {
			t.Errorf("X25519 scalar %d of %d is not cleared", i+1, len(s.scalars))
		}
	}
	for i, secret := range s.secrets {
		if !isZero(secret) {
			t.Errorf("shared secret %d of %d is not cleared", i+1, len(s.secrets))
		}
	}
}

func isZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// watchInbandSeams replaces the hybrid seams, for the rest of the test, by
// wrappers that count each call and keep what it returns.
func watchInbandSeams(t *testing.T) *inbandSeams {
	t.Helper()
	s := &inbandSeams{}
	generateX, x25519, generateKEM, encapsulate := linkseam.X25519Generate, linkseam.X25519, linkseam.KEMGenerate, linkseam.KEMEncapsulate
	verifyOffer, verifyAnswer, checkPublic := linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer, linkseam.X25519CheckPublic
	t.Cleanup(func() {
		linkseam.X25519Generate, linkseam.X25519, linkseam.KEMGenerate, linkseam.KEMEncapsulate = generateX, x25519, generateKEM, encapsulate
		linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer, linkseam.X25519CheckPublic = verifyOffer, verifyAnswer, checkPublic
	})
	linkseam.X25519CheckPublic = func(point []byte) error {
		s.mu.Lock()
		s.checkPublic++
		s.mu.Unlock()
		return checkPublic(point)
	}
	linkseam.VerifyInbandOffer = func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
		s.verifyOffer.Add(1)
		return verifyOffer(peer, binding, instance, offer, signature)
	}
	linkseam.VerifyInbandAnswer = func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
		s.verifyAnswer.Add(1)
		return verifyAnswer(peer, binding, instance, offer, answer, signature)
	}
	linkseam.X25519Generate = func() ([32]byte, []byte, error) {
		pub, priv, err := generateX()
		s.mu.Lock()
		s.generateX++
		s.scalars = append(s.scalars, priv)
		s.mu.Unlock()
		return pub, priv, err
	}
	linkseam.X25519 = func(scalar, point []byte) ([]byte, error) {
		out, err := x25519(scalar, point)
		s.mu.Lock()
		s.x25519++
		s.secrets = append(s.secrets, out)
		s.mu.Unlock()
		return out, err
	}
	linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
		s.mu.Lock()
		s.generateKEM++
		s.mu.Unlock()
		key, err := generateKEM()
		if err != nil {
			return nil, err
		}
		return &watchedKEMKey{KEMKey: key, seams: s}, nil
	}
	linkseam.KEMEncapsulate = func(ek []byte) ([]byte, [1568]byte, error) {
		ss, ct, err := encapsulate(ek)
		s.mu.Lock()
		s.encapsulate++
		s.secrets = append(s.secrets, ss)
		s.mu.Unlock()
		return ss, ct, err
	}
	return s
}

// watchedKEMKey counts the decapsulations and the Zero calls of a KEM key.
type watchedKEMKey struct {
	linkseam.KEMKey
	seams *inbandSeams
}

func (k *watchedKEMKey) Decapsulate(ct []byte) ([]byte, error) {
	ss, err := k.KEMKey.Decapsulate(ct)
	k.seams.mu.Lock()
	k.seams.decapsulate++
	k.seams.secrets = append(k.seams.secrets, ss)
	k.seams.mu.Unlock()
	return ss, err
}

func (k *watchedKEMKey) Zero() {
	k.seams.mu.Lock()
	k.seams.zero++
	onZero := k.seams.onZero
	k.seams.mu.Unlock()
	if onZero != nil {
		onZero()
	}
	k.KEMKey.Zero()
}

// inbandExchange runs one in-band exchange between the initiator a and the
// responder b and returns the initiator's confirmation.
func inbandExchange(t testing.TB, a, b *Channel) RekeyConfirmation {
	t.Helper()
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatalf("OfferInbandRekey: %v", err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatalf("AnswerInbandRekey: %v", err)
	}
	confirmation, err := a.CompleteInbandRekey(answer)
	if err != nil {
		t.Fatalf("CompleteInbandRekey: %v", err)
	}
	return confirmation
}

// completeInbandRekey runs one whole in-band rekey by the procedure and
// returns the epoch both endpoints reached.
func completeInbandRekey(t testing.TB, a, b *Channel) uint32 {
	t.Helper()
	verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
	epoch := activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	return epoch
}

// retag writes into frame the admission tag of its body, its core and its
// signature, under key.
func retag(key *[32]byte, label string, frame *[InbandOfferSize]byte) {
	tag := inbandTag(key, label, frame[:inbandTagAt])
	copy(frame[inbandTagAt:], tag[:])
}

// testCtx is the context the tests pass where nothing ends it.
var testCtx = context.Background()

// The bytes testSessions derives its initiator's and its responder's
// identity from.
const (
	initiatorIdentityByte = 0xa1
	responderIdentityByte = 0xb2
)

// testIdentity returns the identity testIdentityFromByte derives from
// value, zeroed when the test ends.
func testIdentity(t testing.TB, value byte) *ake.Identity {
	t.Helper()
	id := testIdentityFromByte(t, value)
	t.Cleanup(id.Zero)
	return id
}

// signedChannels returns a Channel pair of a testSessions handshake, each
// with its own identity as its in-band signer.
func signedChannels(t *testing.T) (*Channel, *Channel) {
	t.Helper()
	return signedChannelsWith(t, testIdentity(t, initiatorIdentityByte), testIdentity(t, responderIdentityByte))
}

// signedChannelsWith returns a Channel pair of a testSessions handshake with
// the given in-band signers.
func signedChannelsWith(t *testing.T, initiator, responder ake.InbandSigner) (*Channel, *Channel) {
	t.Helper()
	return testChannels(t, ChannelOptions{Signer: initiator}, ChannelOptions{Signer: responder})
}

// resignOffer signs the core of frame, as an offer of the channel of c,
// with id, and writes the admission tag of c's current epoch: a frame whose
// core a test changed is then refused for what the change does, and not for
// its signature or its tag.
func resignOffer(t *testing.T, id *ake.Identity, c *Channel, frame *[InbandOfferSize]byte) {
	t.Helper()
	signature, err := id.SignInbandOffer(testCtx, c.binding, c.instanceID[:], frame[:inbandCoreSize])
	if err != nil {
		t.Fatal(err)
	}
	copy(frame[inbandSignatureAt:inbandTagAt], signature)
	retag(&c.admitKey, inbandOfferLabel, frame)
}

// resignAnswer is resignOffer for an answer to the offer core offerCore.
func resignAnswer(t *testing.T, id *ake.Identity, c *Channel, offerCore []byte, frame *[InbandOfferSize]byte) {
	t.Helper()
	signature, err := id.SignInbandAnswer(testCtx, c.binding, c.instanceID[:], offerCore, frame[:inbandCoreSize])
	if err != nil {
		t.Fatal(err)
	}
	copy(frame[inbandSignatureAt:inbandTagAt], signature)
	retag(&c.admitKey, inbandAnswerLabel, frame)
}

// The in-band exchange supplies the rekey input of the unchanged procedure:
// offer, answer and completion, then the confirmation, its reply and the
// activation at both ends, after which records of epoch 1 open both ways. A
// second in-band rekey runs under the admission key of epoch 1, and a
// full-handshake rekey after it takes the next attempt number.
func TestChannelInbandRekeyRoundTrip(t *testing.T) {
	a, b := signedChannels(t)
	confirmation := inbandExchange(t, a, b)
	if confirmation.Epoch != 1 || confirmation.Attempt != 1 {
		t.Fatalf("confirmation for epoch %d attempt %d, want 1 and 1", confirmation.Epoch, confirmation.Attempt)
	}
	if b.inband == nil || a.pendingAdmitKey != b.inband.admitKey {
		t.Fatal("the two ends staged different transitions")
	}
	verifyRekeyPair(t, a, b, confirmation)
	if epoch := activateRekeyPair(t, a, b); epoch != 1 {
		t.Fatalf("activated epoch %d, want 1", epoch)
	}
	exchangeCurrentEpochRecords(t, a, b)
	for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
		if epoch, err := c.Epoch(); err != nil || epoch != 1 {
			t.Fatalf("%s Epoch = %d, %v; want 1", name, epoch, err)
		}
		if c.offer != nil || c.inband != nil {
			t.Fatalf("%s keeps in-band state after the rekey", name)
		}
	}
	requireConverged(t, a, b, 1)

	if epoch := completeInbandRekey(t, a, b); epoch != 2 {
		t.Fatalf("second in-band rekey reached epoch %d, want 2", epoch)
	}
	if a.attempt != 2 {
		t.Fatalf("attempt counter %d after two in-band rekeys", a.attempt)
	}
	if epoch := completeRekey(t, a, b); epoch != 3 || a.attempt != 3 {
		t.Fatalf("full-handshake rekey after them reached epoch %d with attempt %d, want 3 and 3", epoch, a.attempt)
	}
	requireConverged(t, a, b, 3)
}

// A frame whose admission tag does not verify is refused with
// ErrAuthentication before any signature verification or public-key work,
// and changes nothing.
func TestChannelInbandForgedTagNoKEM(t *testing.T) {
	a, b := signedChannels(t)
	seams := watchInbandSeams(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	for name, forge := range map[string]func(*[InbandOfferSize]byte){
		"tag byte":       func(f *[InbandOfferSize]byte) { f[InbandOfferSize-1] ^= 1 },
		"EK byte":        func(f *[InbandOfferSize]byte) { f[inbandKeyAt+7] ^= 1 },
		"epoch byte":     func(f *[InbandOfferSize]byte) { f[3] ^= 1 },
		"signature byte": func(f *[InbandOfferSize]byte) { f[inbandSignatureAt+9] ^= 1 },
		"zero frame":     func(f *[InbandOfferSize]byte) { *f = [InbandOfferSize]byte{} },
	} {
		forged := offer
		forge(&forged.frame)
		if _, err := b.AnswerInbandRekey(testCtx, forged); !errors.Is(err, ErrAuthentication) || errors.Is(err, ErrInbandSignature) {
			t.Errorf("offer with a flipped %s: AnswerInbandRekey = %v, want ErrAuthentication from the tag", name, err)
		}
	}
	if seams.publicKeyWork() != 0 || seams.verifications() != 0 || b.inband != nil {
		t.Fatalf("forged offers cost %d public-key operations and %d verifications and left candidate %v", seams.publicKeyWork(), seams.verifications(), b.inband)
	}

	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	forged := answer
	forged.frame[InbandAnswerSize-1] ^= 1
	if _, err := a.CompleteInbandRekey(forged); !errors.Is(err, ErrAuthentication) || errors.Is(err, ErrInbandSignature) {
		t.Fatalf("answer with a flipped tag byte: CompleteInbandRekey = %v, want ErrAuthentication from the tag", err)
	}
	forged = answer
	forged.frame[inbandKeyAt] ^= 1
	if _, err := a.CompleteInbandRekey(forged); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("answer with a flipped CT byte: CompleteInbandRekey = %v, want ErrAuthentication", err)
	}
	forged = answer
	forged.frame[inbandTagAt-1] ^= 1
	if _, err := a.CompleteInbandRekey(forged); !errors.Is(err, ErrAuthentication) || errors.Is(err, ErrInbandSignature) {
		t.Fatalf("answer with a flipped signature byte: CompleteInbandRekey = %v, want ErrAuthentication from the tag", err)
	}
	if seams.publicKeyWork() != 0 || seams.verifications() != 0 || a.offer == nil || !rekeyIdle(a) {
		t.Fatalf("forged answers cost %d public-key operations and %d verifications or changed the initiator", seams.publicKeyWork(), seams.verifications())
	}
	if _, err := a.CompleteInbandRekey(answer); err != nil {
		t.Fatalf("the genuine answer after forged ones: %v", err)
	}
}

// The tags of an offer and an answer are under different labels, so the
// bytes of one are refused as the other.
func TestChannelInbandReflectedOffer(t *testing.T) {
	a, b := signedChannels(t)
	seams := watchInbandSeams(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	reflected, err := UnmarshalInbandAnswer(offer.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	if _, err := a.CompleteInbandRekey(reflected); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("an offer's bytes as an answer: CompleteInbandRekey = %v, want ErrAuthentication", err)
	}
	if seams.publicKeyWork() != 0 || a.offer == nil {
		t.Fatal("the reflected offer cost public-key work or withdrew the offer")
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	asOffer, err := UnmarshalInbandOffer(answer.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	if _, err := b.AnswerInbandRekey(testCtx, asOffer); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("an answer's bytes as an offer: AnswerInbandRekey = %v, want ErrAuthentication", err)
	}
	if seams.publicKeyWork() != 0 {
		t.Fatal("the reflected answer cost public-key work")
	}
}

// A repeated offer, while its exchange is pending, gets the cached answer
// bytes without a new encapsulation. Once the responder has committed to
// it, a repeat is stale, and once it has entered the new epoch a repeat
// fails the admission tag of the epoch it holds.
func TestChannelInbandRepeatedOfferSameAnswer(t *testing.T) {
	a, b := signedChannels(t)
	seams := watchInbandSeams(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	first, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Marshal(), second.Marshal()) {
		t.Fatal("a repeated offer got a different answer")
	}
	if seams.encapsulate != 1 || seams.generateX != 2 || seams.x25519 != 1 || seams.verifyOffer.Load() != 1 {
		t.Fatalf("two copies of one offer: %d encapsulations, %d X25519 key pairs, %d X25519 operations and %d verifications, want 1, 2, 1 and 1",
			seams.encapsulate, seams.generateX, seams.x25519, seams.verifyOffer.Load())
	}
	confirmation, err := a.CompleteInbandRekey(second)
	if err != nil {
		t.Fatal(err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	seams.reset()
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("a repeat after the commitment: AnswerInbandRekey = %v, want ErrRekeyConfirmation", err)
	}
	activateRekeyPair(t, a, b)
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("a repeat after the new epoch: AnswerInbandRekey = %v, want ErrAuthentication", err)
	}
	if seams.publicKeyWork() != 0 || b.inband != nil {
		t.Fatal("late repeats cost public-key work or added a candidate")
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// The responder holds one in-band candidate. An offer with a higher attempt
// number replaces it and one with a lower number is dropped; a
// confirmation of the replaced attempt matches nothing, and after the
// commitment it is stale.
func TestChannelInbandHigherAttemptReplaces(t *testing.T) {
	a, b := signedChannels(t)
	offer1, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer1, err := b.AnswerInbandRekey(testCtx, offer1)
	if err != nil {
		t.Fatal(err)
	}
	confirmation1, err := a.CompleteInbandRekey(answer1)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	replaced := b.inband
	confirmation2 := inbandExchange(t, a, b)
	if confirmation1.Attempt != 1 || confirmation2.Attempt != 2 {
		t.Fatalf("attempts %d and %d, want 1 and 2", confirmation1.Attempt, confirmation2.Attempt)
	}
	if b.inband == replaced || b.inband.attempt != 2 || replaced.root != ([32]byte{}) || replaced.admitKey != ([32]byte{}) {
		t.Fatal("the higher attempt did not replace the in-band candidate, or the replaced one was not erased")
	}
	seams := watchInbandSeams(t)
	if _, err := b.AnswerInbandRekey(testCtx, offer1); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("the lower attempt's offer again: AnswerInbandRekey = %v, want ErrRekeyConfirmation", err)
	}
	if seams.publicKeyWork() != 0 || b.inband.attempt != 2 {
		t.Fatal("the lower attempt's offer cost public-key work or replaced the candidate")
	}
	if _, err := b.AcceptRekeyConfirmation(confirmation1); !errors.Is(err, ErrRekeyUnmatched) {
		t.Fatalf("the replaced attempt's confirmation: AcceptRekeyConfirmation = %v, want ErrRekeyUnmatched", err)
	}
	verifyRekeyPair(t, a, b, confirmation2)
	if _, err := b.AcceptRekeyConfirmation(confirmation1); !errors.Is(err, ErrRekeyConfirmation) || b.peerConfirmation.Attempt != 2 {
		t.Fatalf("the replaced attempt's confirmation after the commitment: AcceptRekeyConfirmation = %v, want ErrRekeyConfirmation and the commitment kept", err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// An in-band candidate and full-handshake candidates are held side by side,
// under one order of attempt numbers. The confirmation that names one
// commits it, and the other handshake candidates stay until the responder
// enters the new epoch; the in-band candidate stays only with a higher
// attempt number than the one committed. A confirmation at or below the
// committed attempt number is stale, whatever kind of rekey it names, and
// a candidate of either kind with a higher number supersedes the
// commitment, so an in-band offer above a handshake commitment is answered.
func TestChannelInbandBesideHandshakeCandidate(t *testing.T) {
	t.Run("the in-band candidate named", func(t *testing.T) {
		a, b := signedChannels(t)
		fa, fb := testSessions(t)
		handshake, err := a.StageRekey(fa)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		inband := inbandExchange(t, a, b)
		if len(b.candidates) != 1 || b.inband == nil {
			t.Fatal("the responder does not hold both candidates")
		}
		other := b.candidates[0]
		verifyRekeyPair(t, a, b, inband)
		// The handshake candidate survives the commitment, as every other
		// candidate does, but its confirmation, of the lower attempt 1, is
		// stale. The responder's entry into the new epoch erases it.
		if len(b.candidates) != 1 || b.candidates[0] != other || other.root == ([32]byte{}) || b.inband != nil {
			t.Fatal("the commitment to the in-band candidate did not keep the handshake candidate alone")
		}
		pendingAdmitKey := b.pendingAdmitKey
		if _, err := b.AcceptRekeyConfirmation(handshake); !errors.Is(err, ErrRekeyConfirmation) || b.peerConfirmation.Attempt != 2 || b.pendingAdmitKey != pendingAdmitKey {
			t.Fatalf("the withdrawn handshake's confirmation beside the in-band commitment = %v, want ErrRekeyConfirmation and the commitment kept", err)
		}
		activateRekeyPair(t, a, b)
		if len(b.candidates) != 0 || *other != (rekeyCandidate{}) {
			t.Fatal("the handshake candidate outlived the responder's entry into the new epoch")
		}
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("the handshake candidate named", func(t *testing.T) {
		a, b := signedChannels(t)
		inband := inbandExchange(t, a, b)
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		fa, fb := testSessions(t)
		handshake, err := a.StageRekey(fa)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		held := b.inband
		verifyRekeyPair(t, a, b, handshake)
		// The commitment to attempt 2 destroys the in-band candidate of
		// attempt 1, which no confirmation can name from then on.
		if len(b.candidates) != 0 || b.inband != nil || held.rekeyCandidate != (rekeyCandidate{}) {
			t.Fatal("the commitment to the handshake candidate kept or did not erase the in-band candidate")
		}
		if _, err := b.AcceptRekeyConfirmation(inband); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("the earlier in-band confirmation: AcceptRekeyConfirmation = %v, want ErrRekeyConfirmation", err)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("an in-band attempt supersedes a handshake commitment", func(t *testing.T) {
		a, b := signedChannels(t)
		// An in-band offer of attempt 1 is delayed; the handshake of attempt
		// 2 commits the responder, and its reply is lost.
		seams := watchInbandSeams(t)
		delayed, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		fa, fb := testSessions(t)
		stageRekeyPair(t, a, b, fa, fb)
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		superseded := b.pendingRecv
		pendingAdmitKey, pendingRekeySecret := b.pendingAdmitKey, b.pendingRekeySecret
		seams.reset()
		if _, err := b.AnswerInbandRekey(testCtx, delayed); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("an in-band offer of attempt 1 beside a commitment to attempt 2: AnswerInbandRekey = %v, want ErrRekeyConfirmation", err)
		}
		if seams.publicKeyWork() != 0 || seams.verifications() != 0 || b.inband != nil || b.peerConfirmation.Attempt != 2 ||
			b.pendingAdmitKey != pendingAdmitKey || b.pendingRekeySecret != pendingRekeySecret {
			t.Fatal("the stale offer cost work, added a candidate or changed the commitment")
		}
		// The initiator's next attempt, in-band, is answered beside the
		// commitment and supersedes it.
		verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
		if b.peerConfirmation.Attempt != 3 || b.pendingRecv == superseded || superseded.chain != ([32]byte{}) {
			t.Fatalf("the responder is committed to attempt %d, want 3, or the superseded commitment's receiving state was kept", b.peerConfirmation.Attempt)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("a handshake commitment keeps a higher in-band candidate", func(t *testing.T) {
		a, b := signedChannels(t)
		fa, fb := testSessions(t)
		handshake, err := a.StageRekey(fa)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		// The in-band attempt 2 is answered while nothing is committed; the
		// handshake attempt's confirmation, delayed, then commits the
		// responder to attempt 1. The in-band candidate, of the higher
		// attempt, stays, and its confirmation supersedes the commitment.
		inband := inbandExchange(t, a, b)
		held := b.inband
		if _, err := b.AcceptRekeyConfirmation(handshake); err != nil {
			t.Fatal(err)
		}
		if b.inband != held || held.root == ([32]byte{}) {
			t.Fatal("the handshake commitment did not keep the in-band candidate of the higher attempt")
		}
		superseded := b.pendingRecv
		verifyRekeyPair(t, a, b, inband)
		if b.peerConfirmation.Attempt != 2 || b.inband != nil || held.rekeyCandidate != (rekeyCandidate{}) ||
			b.pendingRecv == superseded || superseded.chain != ([32]byte{}) {
			t.Fatal("the in-band confirmation did not supersede the handshake commitment")
		}
		if _, err := b.AcceptRekeyConfirmation(handshake); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("the superseded handshake's confirmation = %v, want ErrRekeyConfirmation", err)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("an in-band attempt supersedes an in-band commitment", func(t *testing.T) {
		a, b := signedChannels(t)
		committed := inbandExchange(t, a, b)
		verifyRekeyPair(t, a, b, committed)
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		if b.inband != nil || !b.peerConfirmationLive {
			t.Fatal("the responder is not committed to the in-band candidate alone")
		}
		superseded := b.pendingRecv
		verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
		if b.peerConfirmation.Attempt != 2 {
			t.Fatalf("the responder is committed to attempt %d, want 2", b.peerConfirmation.Attempt)
		}
		if b.pendingRecv == superseded || superseded.chain != ([32]byte{}) {
			t.Fatal("the superseded commitment's receiving state was kept or not erased")
		}
		if _, err := b.AcceptRekeyConfirmation(committed); !errors.Is(err, ErrRekeyConfirmation) || b.peerConfirmation.Attempt != 2 {
			t.Fatalf("the superseded confirmation: AcceptRekeyConfirmation = %v, want ErrRekeyConfirmation and the commitment kept", err)
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})

	t.Run("a handshake attempt supersedes an in-band commitment", func(t *testing.T) {
		a, b := signedChannels(t)
		verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		superseded := b.pendingRecv
		fa, fb := testSessions(t)
		stageRekeyPair(t, a, b, fa, fb)
		if b.peerConfirmation.Attempt != 2 || len(b.candidates) != 0 {
			t.Fatalf("the responder is committed to attempt %d, want the handshake's attempt 2", b.peerConfirmation.Attempt)
		}
		if b.pendingRecv == superseded || superseded.chain != ([32]byte{}) {
			t.Fatal("the superseded commitment's receiving state was kept or not erased")
		}
		activateRekeyPair(t, a, b)
		exchangeCurrentEpochRecords(t, a, b)
		requireConverged(t, a, b, 1)
	})
}

// A responder committed to an in-band attempt whose reply was lost, and that
// then answered the initiator's next attempt, whose answer was lost too,
// holds a candidate beside its commitment that nothing will name, and
// AbortRekey is refused while it is committed. DiscardRekeyCandidates
// destroys that candidate and keeps the commitment, and the initiator's
// next attempt supersedes the commitment and completes. An offer re-numbered
// to the last attempt number by a holder of the admission key, which would
// make every later offer stale, is refused at its signature and plants
// nothing.
func TestChannelInbandDiscardBesideACommitment(t *testing.T) {
	a, b := signedChannels(t)
	offer1, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer1, err := b.AnswerInbandRekey(testCtx, offer1)
	if err != nil {
		t.Fatal(err)
	}
	confirmation1 := mustComplete(t, a, answer1)
	if _, err := b.AcceptRekeyConfirmation(confirmation1); err != nil {
		t.Fatal(err)
	}
	// The reply is lost: the initiator withdraws attempt 1.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	forged := offer1
	binary.BigEndian.PutUint32(forged.frame[4:8], math.MaxUint32)
	retag(&b.admitKey, inbandOfferLabel, &forged.frame)
	if _, err := b.AnswerInbandRekey(testCtx, forged); !errors.Is(err, ErrInbandSignature) || b.inband != nil {
		t.Fatalf("the re-numbered offer at the last attempt number = %v, want the signature refused and no candidate", err)
	}
	// Attempt 2 is answered, and its answer is lost: the initiator
	// withdraws it too.
	offer2, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AnswerInbandRekey(testCtx, offer2); err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	unnamed := b.inband
	if unnamed == nil || unnamed.attempt != 2 {
		t.Fatal("the responder holds no candidate of attempt 2 beside its commitment")
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("AbortRekey on the committed responder = %v, want ErrRekeyCommitted", err)
	}
	pendingAdmitKey, pendingRekeySecret := b.pendingAdmitKey, b.pendingRekeySecret
	pendingSend, pendingRecv, pendingReceive := b.pendingSend, b.pendingRecv, b.pendingRecv.chain
	peerConfirmation, localConfirmation := b.peerConfirmation, b.localConfirmation
	if err := b.DiscardRekeyCandidates(); err != nil {
		t.Fatal(err)
	}
	if b.inband != nil || unnamed.root != ([32]byte{}) || unnamed.admitKey != ([32]byte{}) {
		t.Fatal("DiscardRekeyCandidates kept the unnamed candidate or did not erase it")
	}
	if !b.peerConfirmationLive || !b.peerConfirmationVerified || !b.pendingSendLive ||
		b.pendingAdmitKey != pendingAdmitKey || b.pendingRekeySecret != pendingRekeySecret ||
		b.pendingSend != pendingSend || b.pendingRecv != pendingRecv || b.pendingRecv.chain != pendingReceive ||
		b.peerConfirmation != peerConfirmation || b.localConfirmation != localConfirmation {
		t.Fatal("DiscardRekeyCandidates changed the commitment")
	}
	// The committed confirmation still returns the stored reply.
	if reply, err := b.AcceptRekeyConfirmation(confirmation1); err != nil || reply != localConfirmation {
		t.Fatalf("the committed confirmation after the discard = %v, %v; want the stored reply", reply, err)
	}
	verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
	if b.peerConfirmation.Attempt != 3 {
		t.Fatalf("the responder is committed to attempt %d, want 3", b.peerConfirmation.Attempt)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// DiscardRekeyCandidates is the responder's: on the initiator it returns an
// error wrapping ake.ErrUsage and changes nothing. On the responder it
// destroys every candidate it has not committed to, the handshake ones and
// the in-band one, erasing their keys, whether or not it is committed, and
// with no candidate it returns nil.
func TestDiscardRekeyCandidates(t *testing.T) {
	a, b := signedChannels(t)
	if _, err := a.OfferInbandRekey(testCtx); err != nil {
		t.Fatal(err)
	}
	if err := a.DiscardRekeyCandidates(); !errors.Is(err, ake.ErrUsage) || a.offer == nil {
		t.Fatalf("DiscardRekeyCandidates on the initiator = %v, want ake.ErrUsage and the offer kept", err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if err := b.DiscardRekeyCandidates(); err != nil {
		t.Fatalf("DiscardRekeyCandidates with no candidate = %v", err)
	}
	var held []*rekeyCandidate
	for range 2 {
		fa, fb := testSessions(t)
		if _, err := a.StageRekey(fa); err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
	}
	held = append(held, b.candidates...)
	inbandExchange(t, a, b)
	held = append(held, &b.inband.rekeyCandidate)
	if len(held) != 3 {
		t.Fatalf("the responder holds %d candidates, want 3", len(held))
	}
	for i, candidate := range held {
		if candidate.root == ([32]byte{}) || candidate.admitKey == ([32]byte{}) {
			t.Fatalf("candidate %d holds no keys before the discard", i)
		}
	}
	if err := b.DiscardRekeyCandidates(); err != nil {
		t.Fatal(err)
	}
	if len(b.candidates) != 0 || b.inband != nil || b.peerConfirmationLive {
		t.Fatal("DiscardRekeyCandidates kept a candidate or made a commitment")
	}
	for i, candidate := range held {
		if *candidate != (rekeyCandidate{}) {
			t.Errorf("discarded candidate %d is not erased", i)
		}
	}
	// The confirmation of the initiator's staged attempt 3 finds nothing to
	// name; the initiator aborts, and its next attempt completes.
	if _, err := b.AcceptRekeyConfirmation(a.localConfirmation); !errors.Is(err, ErrRekeyUnmatched) {
		t.Fatalf("a confirmation after the discard = %v, want ErrRekeyUnmatched", err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if epoch := completeInbandRekey(t, a, b); epoch != 1 {
		t.Fatalf("the rekey after the discard reached epoch %d", epoch)
	}
}

// The last attempt number is usable for an offer. After it, and at the epoch
// ceiling, an offer is refused with ErrExhausted before any key is drawn, and
// the Channel is unchanged; a responder at the ceiling refuses to answer.
func TestChannelInbandAttemptExhausted(t *testing.T) {
	a, b := signedChannels(t)
	a.attempt = math.MaxUint32 - 1
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(offer.frame[4:8]); got != math.MaxUint32 {
		t.Fatalf("the last offer carries attempt %d", got)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	seams := watchInbandSeams(t)
	for range 2 {
		if got, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrExhausted) || got != (InbandOffer{}) {
			t.Fatalf("OfferInbandRekey after the last attempt number = %v; want ErrExhausted and no offer", err)
		}
		if seams.publicKeyWork() != 0 || a.offer != nil || a.attempt != math.MaxUint32 || !rekeyIdle(a) {
			t.Fatal("an exhausted OfferInbandRekey drew keys or changed the Channel")
		}
	}
	exchangeCurrentEpochRecords(t, a, b)

	c, d := signedChannels(t)
	offer, err = c.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	seams.reset()
	c.sendEpoch, c.recv.epoch = maxEpoch, maxEpoch
	d.sendEpoch, d.recv.epoch = maxEpoch, maxEpoch
	if _, err := c.OfferInbandRekey(testCtx); !errors.Is(err, ErrExhausted) {
		t.Fatalf("OfferInbandRekey at the epoch ceiling = %v, want ErrExhausted", err)
	}
	if _, err := d.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrExhausted) {
		t.Fatalf("AnswerInbandRekey at the epoch ceiling = %v, want ErrExhausted", err)
	}
	if seams.publicKeyWork() != 0 || c.offer != nil || c.attempt != 1 || d.inband != nil {
		t.Fatal("a refusal at the epoch ceiling drew keys or changed a Channel")
	}
}

// Each in-band step is for one role. On the other it returns an error
// wrapping ake.ErrUsage and changes nothing.
func TestChannelInbandWrongRole(t *testing.T) {
	a, b := signedChannels(t)
	seams := watchInbandSeams(t)
	if _, err := b.OfferInbandRekey(testCtx); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("OfferInbandRekey on the responder = %v, want ake.ErrUsage", err)
	}
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	seams.reset()
	if _, err := a.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("AnswerInbandRekey on the initiator = %v, want ake.ErrUsage", err)
	}
	if _, err := b.CompleteInbandRekey(InbandAnswer{}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("CompleteInbandRekey on the responder = %v, want ake.ErrUsage", err)
	}
	if seams.publicKeyWork() != 0 || b.offer != nil || a.inband != nil || b.inband != nil || a.attempt != 1 || b.attempt != 0 {
		t.Fatal("a call on the wrong role drew keys or changed a Channel")
	}
}

// Public values with valid tags and signatures are checked before the
// secret work: an XPub of small order or not canonical, and an EK that does
// not parse, are refused with nothing derived and nothing held. A CT has one
// length and no other check (FIPS 203 decapsulation is total over it): a CT
// that is no encapsulation stages a transition no candidate of the
// responder matches, and the initiator aborts it. The frames are signed
// again by the identity of their sender, so that the signature, checked
// before the public values, passes.
func TestChannelInbandBadPublics(t *testing.T) {
	smallOrder := [32]byte{}
	notCanonical := [32]byte{9, 31: 0x80}
	initiator, responder := testIdentity(t, initiatorIdentityByte), testIdentity(t, responderIdentityByte)
	t.Run("offer XPub", func(t *testing.T) {
		for name, c := range map[string]struct {
			point [32]byte
			want  error
		}{"small order": {smallOrder, ake.ErrSmallOrderKey}, "not canonical": {notCanonical, ake.ErrInvalidKey}} {
			a, b := signedChannels(t)
			offer, err := a.OfferInbandRekey(testCtx)
			if err != nil {
				t.Fatal(err)
			}
			copy(offer.frame[inbandXPubAt:inbandKeyAt], c.point[:])
			resignOffer(t, initiator, b, &offer.frame)
			seams := watchInbandSeams(t)
			if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, c.want) {
				t.Fatalf("%s: AnswerInbandRekey = %v, want %v", name, err, c.want)
			}
			if seams.checkPublic != 1 || seams.publicKeyWork() != 1 || b.inband != nil || b.answering != nil {
				t.Fatalf("%s: the offer cost %d public-key operations besides its check or added a candidate", name, seams.publicKeyWork()-1)
			}
		}
	})
	t.Run("offer EK", func(t *testing.T) {
		a, b := signedChannels(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		for i := inbandKeyAt; i < inbandCoreSize; i++ {
			offer.frame[i] = 0xff
		}
		resignOffer(t, initiator, b, &offer.frame)
		seams := watchInbandSeams(t)
		if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ake.ErrInvalidKey) {
			t.Fatalf("AnswerInbandRekey = %v, want ake.ErrInvalidKey", err)
		}
		if seams.generateX != 0 || seams.x25519 != 0 || b.inband != nil {
			t.Fatal("an EK that does not parse led to X25519 work or a candidate")
		}
	})
	t.Run("answer XPub", func(t *testing.T) {
		a, b := signedChannels(t)
		// Watched from before the offer, so that the initiator's KEM key
		// counts its decapsulations.
		seams := watchInbandSeams(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			t.Fatal(err)
		}
		forged := answer
		copy(forged.frame[inbandXPubAt:inbandKeyAt], smallOrder[:])
		resignAnswer(t, responder, a, offer.frame[:inbandCoreSize], &forged.frame)
		seams.reset()
		if _, err := a.CompleteInbandRekey(forged); !errors.Is(err, ake.ErrSmallOrderKey) {
			t.Fatalf("CompleteInbandRekey = %v, want ake.ErrSmallOrderKey", err)
		}
		if seams.checkPublic != 1 || seams.publicKeyWork() != 1 || a.offer == nil || !rekeyIdle(a) {
			t.Fatal("an answer with a small-order XPub was decapsulated or changed the initiator")
		}
		verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	})
	t.Run("answer CT", func(t *testing.T) {
		a, b := signedChannels(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			t.Fatal(err)
		}
		for i := inbandKeyAt; i < inbandCoreSize; i++ {
			answer.frame[i] ^= 0x5a
		}
		resignAnswer(t, responder, a, offer.frame[:inbandCoreSize], &answer.frame)
		confirmation := mustComplete(t, a, answer)
		if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyUnmatched) {
			t.Fatalf("the confirmation of a CT that is no encapsulation: AcceptRekeyConfirmation = %v, want ErrRekeyUnmatched", err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
		completeInbandRekey(t, a, b)
		requireConverged(t, a, b, 1)
	})
}

// observeReleaseAtDerivation sets, for the rest of the test, the hook that
// runs as a derivation of a rekey input begins, and returns what it saw at
// the initiator a's next such derivation: whether a's offer was withdrawn
// and its KEM key zeroed by then.
func observeReleaseAtDerivation(t *testing.T, a *Channel, seams *inbandSeams) *bool {
	t.Helper()
	released := new(bool)
	t.Cleanup(func() { inbandDerivationStarts = nil })
	inbandDerivationStarts = func() {
		*released = a.offer == nil && seams.zero == 1
		inbandDerivationStarts = nil
	}
	return released
}

func mustComplete(t *testing.T, a *Channel, answer InbandAnswer) RekeyConfirmation {
	t.Helper()
	confirmation, err := a.CompleteInbandRekey(answer)
	if err != nil {
		t.Fatalf("CompleteInbandRekey: %v", err)
	}
	return confirmation
}

// The initiator's ephemeral secrets are released as soon as the
// decapsulation and the X25519 step have used them, before the rekey input
// is derived: its ML-KEM key is zeroed once, and every X25519 scalar and
// shared secret handed to the package is cleared, after a completion. A
// derivation that fails after that point finds the offer already
// withdrawn. An offer withdrawn by AbortRekey, by StageRekey or by Zero
// releases them too.
func TestChannelInbandReleasesEphemerals(t *testing.T) {
	t.Run("derivation fault after the release", func(t *testing.T) {
		a, b := signedChannels(t)
		seams := watchInbandSeams(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			t.Fatal(err)
		}
		// The initiator's X25519 step hands back a 31-byte secret and no
		// error, which the derivation of the rekey input refuses.
		x25519 := linkseam.X25519
		t.Cleanup(func() { linkseam.X25519 = x25519 })
		linkseam.X25519 = func(scalar, point []byte) ([]byte, error) {
			out, err := x25519(scalar, point)
			return out[:31], err
		}
		releasedAtDerivation := observeReleaseAtDerivation(t, a, seams)
		if _, err := a.CompleteInbandRekey(answer); !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("CompleteInbandRekey with a 31-byte secret = %v, want an error matching ake.ErrUsage", err)
		}
		if !*releasedAtDerivation {
			t.Fatal("the offer was not withdrawn and released when the derivation began")
		}
		if a.offer != nil || seams.zero != 1 || !rekeyIdle(a) {
			t.Fatal("the offer was not withdrawn and released, or something was staged")
		}
		linkseam.X25519 = x25519
		if _, err := a.CompleteInbandRekey(answer); !errors.Is(err, ErrRekeyState) {
			t.Fatalf("CompleteInbandRekey after the withdrawn offer = %v, want ErrRekeyState", err)
		}
	})
	t.Run("completion", func(t *testing.T) {
		a, b := signedChannels(t)
		seams := watchInbandSeams(t)
		offer, err := a.OfferInbandRekey(testCtx)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := b.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			t.Fatal(err)
		}
		// The KEM key is zeroed once its decapsulation and the X25519 step
		// are done, after the scalar is cleared, and before the derivation
		// of the rekey input begins.
		zeroedAfterUse := false
		seams.onZero = func() {
			zeroedAfterUse = seams.decapsulate == 1 && seams.x25519 == 2 && a.offer != nil && a.offer.scalar == nil
		}
		releasedAtDerivation := observeReleaseAtDerivation(t, a, seams)
		mustComplete(t, a, answer)
		if !zeroedAfterUse || !*releasedAtDerivation {
			t.Fatal("the initiator's secrets were not released between the X25519 step and the derivation")
		}
		if seams.zero != 1 || seams.decapsulate != 1 || seams.encapsulate != 1 || seams.x25519 != 2 || len(seams.scalars) != 2 {
			t.Fatalf("one exchange: %d Zero calls, %d decapsulations, %d encapsulations, %d X25519 operations and %d scalars",
				seams.zero, seams.decapsulate, seams.encapsulate, seams.x25519, len(seams.scalars))
		}
		if a.offer != nil {
			t.Fatal("the initiator keeps its offer after completing it")
		}
		seams.requireReleased(t)
		a.Zero()
		if seams.zero != 1 {
			t.Fatalf("the KEM key was zeroed %d times", seams.zero)
		}
	})
	for name, withdraw := range map[string]func(t *testing.T, a *Channel){
		"AbortRekey": func(t *testing.T, a *Channel) {
			if err := a.AbortRekey(); err != nil {
				t.Fatal(err)
			}
		},
		"StageRekey": func(t *testing.T, a *Channel) {
			fa, _ := testSessions(t)
			confirmation, err := a.StageRekey(fa)
			if err != nil {
				t.Fatal(err)
			}
			if confirmation.Attempt != 2 {
				t.Fatalf("the handshake took attempt %d, want 2", confirmation.Attempt)
			}
		},
		"Zero": func(t *testing.T, a *Channel) { a.Zero() },
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := signedChannels(t)
			seams := watchInbandSeams(t)
			if _, err := a.OfferInbandRekey(testCtx); err != nil {
				t.Fatal(err)
			}
			withdraw(t, a)
			if seams.zero != 1 || a.offer != nil {
				t.Fatalf("withdrawing the offer: %d Zero calls, offer held %v", seams.zero, a.offer != nil)
			}
			seams.requireReleased(t)
			if err := a.AbortRekey(); name == "AbortRekey" && !errors.Is(err, ErrRekeyState) {
				t.Fatalf("AbortRekey with the offer withdrawn = %v, want ErrRekeyState", err)
			}
			if seams.zero != 1 {
				t.Fatalf("the KEM key was zeroed %d times", seams.zero)
			}
		})
	}
}

// The initiator has one in-band offer at a time and none beside a staged
// transition; an answer is taken only for the outstanding offer, and one for
// a withdrawn attempt is refused before any public-key work. The responder's
// AbortRekey destroys its in-band candidate, and the in-band state counts as
// a rekey under way.
func TestChannelInbandStates(t *testing.T) {
	a, b := signedChannels(t)
	if _, err := a.CompleteInbandRekey(InbandAnswer{}); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("CompleteInbandRekey with no offer = %v, want ErrRekeyState", err)
	}
	offer1, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.untouchedByRekey(); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("untouchedByRekey with an offer outstanding = %v", err)
	}
	if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrRekeyState) || a.attempt != 1 {
		t.Fatalf("a second offer = %v with attempt counter %d, want ErrRekeyState and 1", err, a.attempt)
	}
	answer1, err := b.AnswerInbandRekey(testCtx, offer1)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.untouchedByRekey(); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("untouchedByRekey with an in-band candidate = %v", err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	// Watched from before the offer, so that the initiator's KEM key counts
	// its decapsulations.
	seams := watchInbandSeams(t)
	if _, err := a.OfferInbandRekey(testCtx); err != nil {
		t.Fatal(err)
	}
	seams.reset()
	if _, err := a.CompleteInbandRekey(answer1); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("the withdrawn attempt's answer = %v, want ErrRekeyConfirmation", err)
	}
	if seams.publicKeyWork() != 0 || a.offer == nil {
		t.Fatal("the withdrawn attempt's answer cost public-key work or withdrew the offer")
	}
	if err := b.AbortRekey(); err != nil {
		t.Fatalf("the responder's AbortRekey with an in-band candidate = %v", err)
	}
	if b.inband != nil {
		t.Fatal("the responder's AbortRekey kept its in-band candidate")
	}
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("the responder's AbortRekey with no candidate = %v, want ErrRekeyState", err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}

	confirmation := inbandExchange(t, a, b)
	if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("an offer beside a staged transition = %v, want ErrRekeyState", err)
	}
	verifyRekeyPair(t, a, b, confirmation)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.OfferInbandRekey(testCtx); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("an offer before the responder followed = %v, want ErrRekeyState", err)
	}
	first, err := a.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatal(err)
	}
	offer, err := UnmarshalInbandOffer(make([]byte, InbandOfferSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("an offer to a responder that has not activated = %v, want ErrRekeyState", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// An offer and an answer are 6331 bytes: a core of 1608, a composite
// signature and a tag of 32. Unmarshal takes exactly that many and returns
// ErrMalformed otherwise; Marshal returns a copy the caller owns.
func TestInbandFramesMarshal(t *testing.T) {
	if InbandOfferSize != 6331 || InbandAnswerSize != 6331 {
		t.Fatalf("sizes %d and %d, want 6331", InbandOfferSize, InbandAnswerSize)
	}
	for _, n := range []int{0, InbandOfferSize - 1, InbandOfferSize + 1} {
		if _, err := UnmarshalInbandOffer(make([]byte, n)); !errors.Is(err, ErrMalformed) {
			t.Errorf("UnmarshalInbandOffer of %d bytes = %v, want ErrMalformed", n, err)
		}
		if _, err := UnmarshalInbandAnswer(make([]byte, n)); !errors.Is(err, ErrMalformed) {
			t.Errorf("UnmarshalInbandAnswer of %d bytes = %v, want ErrMalformed", n, err)
		}
	}
	raw := make([]byte, InbandOfferSize)
	for i := range raw {
		raw[i] = byte(i * 7)
	}
	offer, err := UnmarshalInbandOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := UnmarshalInbandAnswer(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 1
	for name, marshal := range map[string]func() []byte{"offer": offer.Marshal, "answer": answer.Marshal} {
		out := marshal()
		if out[0] == raw[0] || !bytes.Equal(out[1:], raw[1:]) {
			t.Fatalf("%s: Unmarshal kept the caller's bytes or Marshal changed them", name)
		}
		out[1] ^= 1
		if bytes.Equal(marshal(), out) {
			t.Fatalf("%s: Marshal returned bytes the value shares", name)
		}
	}
}

// An offer and an answer have a text form, their bytes in order as
// lower-case hexadecimal, which String returns: encoding/json writes each
// as that string and reads it back, and encoding/gob carries it too, so a
// frame logged or stored as JSON completes the exchange as the original
// does. Text of another length or with an upper-case letter is refused with
// ErrMalformed and leaves the value as it was.
func TestInbandFramesTextForm(t *testing.T) {
	a, b := signedChannels(t)
	offer, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, offer)
	if err != nil {
		t.Fatal(err)
	}
	offerText, answerText := hex.EncodeToString(offer.Marshal()), hex.EncodeToString(answer.Marshal())
	if offer.String() != offerText || answer.String() != answerText || len(offerText) != 2*InbandOfferSize {
		t.Fatal("String does not give the frame's bytes as lower-case hexadecimal")
	}
	type carried struct {
		Offer  InbandOffer
		Answer InbandAnswer
	}
	raw, err := json.Marshal(carried{Offer: offer, Answer: answer})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"Offer":"` + offerText + `","Answer":"` + answerText + `"}`; string(raw) != want {
		t.Fatalf("encoding/json writes %.200s, want the two text forms", raw)
	}
	var fromJSON carried
	if err := json.Unmarshal(raw, &fromJSON); err != nil {
		t.Fatal(err)
	}
	var stored bytes.Buffer
	if err := gob.NewEncoder(&stored).Encode(carried{Offer: offer, Answer: answer}); err != nil {
		t.Fatal(err)
	}
	var fromGob carried
	if err := gob.NewDecoder(&stored).Decode(&fromGob); err != nil {
		t.Fatal(err)
	}
	if fromJSON.Offer != offer || fromJSON.Answer != answer || fromGob.Offer != offer || fromGob.Answer != answer {
		t.Fatal("a frame did not read back as written")
	}
	for _, n := range []int{0, InbandOfferSize - 1, InbandOfferSize + 1} {
		got, gotAnswer := offer, answer
		if err := got.UnmarshalBinary(make([]byte, n)); !errors.Is(err, ErrMalformed) || got != offer {
			t.Errorf("InbandOffer.UnmarshalBinary of %d bytes = %v, or changed the offer; want ErrMalformed", n, err)
		}
		if err := gotAnswer.UnmarshalBinary(make([]byte, n)); !errors.Is(err, ErrMalformed) || gotAnswer != answer {
			t.Errorf("InbandAnswer.UnmarshalBinary of %d bytes = %v, or changed the answer; want ErrMalformed", n, err)
		}
	}
	if err := (*InbandOffer)(nil).UnmarshalBinary(offer.Marshal()); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("UnmarshalBinary on a nil offer = %v, want ake.ErrUsage", err)
	}
	if err := (*InbandAnswer)(nil).UnmarshalBinary(answer.Marshal()); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("UnmarshalBinary on a nil answer = %v, want ake.ErrUsage", err)
	}
	// Malformed texts made from another frame than the one the receiver
	// holds, so that a decoder that wrote part of the receiver before it
	// refused would leave it changed. "Last character" is a valid text but
	// for its last character.
	malformed := func(other string) map[string]string {
		return map[string]string{
			"short":          other[:len(other)-2],
			"long":           other + "00",
			"upper case":     strings.ToUpper(other),
			"last character": other[:len(other)-1] + "g",
			"empty":          "",
		}
	}
	for name, text := range malformed(answerText) {
		got := offer
		if err := got.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || got != offer {
			t.Errorf("InbandOffer.UnmarshalText of %s text = %v, or changed the offer; want ErrMalformed", name, err)
		}
		if err := json.Unmarshal([]byte(`{"Offer":"`+text+`"}`), &fromJSON); err == nil || fromJSON.Offer != offer {
			t.Errorf("encoding/json read %s text as an offer: %v", name, err)
		}
	}
	for name, text := range malformed(offerText) {
		gotAnswer := answer
		if err := gotAnswer.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || gotAnswer != answer {
			t.Errorf("InbandAnswer.UnmarshalText of %s text = %v, or changed the answer; want ErrMalformed", name, err)
		}
	}
	confirmation := mustComplete(t, a, fromJSON.Answer)
	verifyRekeyPair(t, a, b, confirmation)
}

// seededKEMKey is an ML-KEM-1024 key from a given seed, as the vector's
// cases draw theirs.
type seededKEMKey struct {
	dk *mlkem.DecapsulationKey1024
}

func (k *seededKEMKey) Public() ([1568]byte, error) {
	var out [1568]byte
	if k.dk == nil {
		return out, ake.ErrZeroed
	}
	copy(out[:], k.dk.EncapsulationKey().Bytes())
	return out, nil
}

func (k *seededKEMKey) Decapsulate(ct []byte) ([]byte, error) {
	if k.dk == nil {
		return nil, ake.ErrZeroed
	}
	return k.dk.Decapsulate(ct)
}

func (k *seededKEMKey) Zero() { k.dk = nil }

// vectorSigner is the in-band signer of one identity of a vector case: it
// returns the case's signature for the one message of the case it signs,
// the offer for the initiator and the answer for the responder, and
// refuses every other. The vector's signatures are deterministic, which an
// Identity's are not.
type vectorSigner struct {
	public              ake.PublicIdentity
	binding             ake.SessionBinding
	instance            []byte
	offer, answer, sign []byte
}

func (s *vectorSigner) Public() ake.PublicIdentity { return s.public }

func (s *vectorSigner) SignInbandOffer(_ context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if s.answer != nil || binding != s.binding || !bytes.Equal(instance, s.instance) || !bytes.Equal(offer, s.offer) {
		return nil, errors.New("vector signer: not the vector's offer")
	}
	return bytes.Clone(s.sign), nil
}

func (s *vectorSigner) SignInbandAnswer(_ context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	if s.answer == nil || binding != s.binding || !bytes.Equal(instance, s.instance) || !bytes.Equal(offer, s.offer) || !bytes.Equal(answer, s.answer) {
		return nil, errors.New("vector signer: not the vector's answer")
	}
	return bytes.Clone(s.sign), nil
}

// katChannel builds a Channel of role at the vector case's epoch, holding
// its admission key and carried rekey secret, and the instance identifier of
// the channel whose epoch-0 root the case names. A case at epoch 0 is that
// channel, and the Channel derives the identifier itself. Its signer gives
// the case's signature of its role, and it verifies the peer's against the
// case's other identity.
func katChannel(t *testing.T, role ake.SessionRole, binding [48]byte, c inbandKATCase) *Channel {
	t.Helper()
	root := decodeKATArray32(t, c.Root)
	ch, err := newFromRoot(role, binding, ChannelOptions{}, func(out *[32]byte) error {
		*out = root
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ch.Zero)
	if c.Root == c.ChannelRoot {
		assertKATBytes(t, "the Channel's instance identifier", ch.instanceID[:], c.ChannelInstance)
	}
	ch.instanceID = decodeKATArray32(t, c.ChannelInstance)
	ch.sendEpoch, ch.recv.epoch = c.Epoch, c.Epoch
	ch.admitKey = decodeKATArray32(t, c.AdmitKey)
	ch.rekeySecret = decodeKATArray32(t, c.RekeySecret)
	signer := &vectorSigner{binding: binding, instance: ch.instanceID[:], offer: decodeKATBytes(t, c.OfferCore)}
	local, peer := decodeKATBytes(t, c.InitiatorIdentity), decodeKATBytes(t, c.ResponderIdentity)
	signer.sign = decodeKATBytes(t, c.OfferSignature)
	if role == ake.RoleInitiator {
		ch.attempt = c.Attempt - 1
	} else {
		local, peer = peer, local
		signer.answer = decodeKATBytes(t, c.AnswerCore)
		signer.sign = decodeKATBytes(t, c.AnswerSignature)
	}
	copy(signer.public[:], local)
	if ch.signing, err = newInbandSigning(signer, local, peer); err != nil {
		t.Fatal(err)
	}
	return ch
}

// useVectorPrimitives has the in-band rekeys of the rest of the test draw
// what a vector case's inputs give: its initiator's X25519 key at the first
// draw and its responder's at the second, the ML-KEM-1024 key of its seed,
// and the encapsulation under its randomness. It skips the test where the
// standard library does not encapsulate with given randomness.
func useVectorPrimitives(t *testing.T, in inbandPrimitiveInputs) {
	t.Helper()
	if p := runInbandPrimitives(t, in); p.encapErr != nil {
		t.Skipf("the standard library does not encapsulate with given randomness here: %v", p.encapErr)
	}
	generateX, generateKEM, encapsulate := linkseam.X25519Generate, linkseam.KEMGenerate, linkseam.KEMEncapsulate
	t.Cleanup(func() {
		linkseam.X25519Generate, linkseam.KEMGenerate, linkseam.KEMEncapsulate = generateX, generateKEM, encapsulate
	})
	scalars := []byte{in.scalarI, in.scalarR}
	linkseam.X25519Generate = func() ([32]byte, []byte, error) {
		var pub [32]byte
		scalar := bytes.Repeat([]byte{scalars[0]}, 32)
		scalars = scalars[1:]
		basepoint := append([]byte{9}, make([]byte, 31)...)
		out, err := linkseam.X25519(bytes.Clone(scalar), basepoint)
		copy(pub[:], out)
		return pub, scalar, err
	}
	linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
		seed := make([]byte, mlkem.SeedSize)
		for j := range seed {
			seed[j] = in.seedStart + byte(j)
		}
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		return &seededKEMKey{dk: dk}, err
	}
	linkseam.KEMEncapsulate = func(ek []byte) ([]byte, [1568]byte, error) {
		var ct [1568]byte
		key, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, ct, err
		}
		ss, encapsulated, err := mlkemtest.Encapsulate1024(key, bytes.Repeat([]byte{in.randomness}, mlkem.SharedKeySize))
		copy(ct[:], encapsulated)
		return ss, ct, err
	}
}

// Channels given the vector's ephemerals and signatures send the vector's
// frames, byte for byte: core, signature and tag. They verify each other's
// signatures against the vector's identities, and stage the epoch root,
// rekey secret and admission key the vector gives for the next epoch; the
// confirmation and its reply then match. The vector is built by an
// implementation of its own, so the frames' layout and the order of the
// derivations are held to it at both ends.
func TestChannelInbandFramesAreTheVector(t *testing.T) {
	binding, cases := loadInbandKAT(t)
	if len(cases) != len(inbandPrimitiveCases) {
		t.Fatalf("the vector has %d in-band cases, the test has inputs for %d", len(cases), len(inbandPrimitiveCases))
	}
	for i, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			useVectorPrimitives(t, inbandPrimitiveCases[i])
			a := katChannel(t, ake.RoleInitiator, binding, c)
			b := katChannel(t, ake.RoleResponder, binding, c)
			offer, err := a.OfferInbandRekey(testCtx)
			if err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "offer", offer.Marshal(), c.OfferCore+c.OfferSignature+c.OfferTag)
			answer, err := b.AnswerInbandRekey(testCtx, offer)
			if err != nil {
				t.Fatal(err)
			}
			assertKATBytes(t, "answer", answer.Marshal(), c.AnswerCore+c.AnswerSignature+c.AnswerTag)
			assertKATBytes(t, "the candidate's epoch root", b.inband.root[:], c.NextEpochRoot)
			assertKATBytes(t, "the candidate's rekey secret", b.inband.rekeySecret[:], c.NextRekeySecret)
			assertKATBytes(t, "the candidate's admission key", b.inband.admitKey[:], c.NextAdmitKey)
			confirmation, err := a.CompleteInbandRekey(answer)
			if err != nil {
				t.Fatal(err)
			}
			if confirmation.Epoch != c.Epoch+1 || confirmation.Attempt != c.Attempt {
				t.Fatalf("confirmation for epoch %d attempt %d, want %d and %d", confirmation.Epoch, confirmation.Attempt, c.Epoch+1, c.Attempt)
			}
			assertKATBytes(t, "the staged rekey secret", a.pendingRekeySecret[:], c.NextRekeySecret)
			assertKATBytes(t, "the staged admission key", a.pendingAdmitKey[:], c.NextAdmitKey)
			reply, err := b.AcceptRekeyConfirmation(confirmation)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.VerifyRekeyConfirmation(reply); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// inbandInputOf computes the rekey input of the exchange of offer and
// answer, and the PRK it is expanded from, as the responder derived them,
// from the ephemerals the initiator a holds for its outstanding offer. It
// runs on the stack, with the package's own HMAC; the shared secrets are
// cleared before it returns.
//
//go:noinline
func inbandInputOf(t *testing.T, a *Channel, offer InbandOffer, answer InbandAnswer) (input [32]byte, prk [48]byte) {
	t.Helper()
	ssK, err := a.offer.kem.Decapsulate(answer.frame[inbandKeyAt:inbandCoreSize])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ssK)
	scalar := bytes.Clone(a.offer.scalar)
	defer clear(scalar)
	ssX, err := linkseam.X25519(scalar, answer.frame[inbandXPubAt:inbandKeyAt])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(ssX)
	epoch := binary.BigEndian.Uint32(offer.frame[0:4])
	attempt := binary.BigEndian.Uint32(offer.frame[4:8])
	transcript := inbandTranscript(a.binding, &a.instanceID, epoch, attempt, offer.frame[:inbandCoreSize], answer.frame[:inbandCoreSize])
	var ikm [64]byte
	defer clear(ikm[:])
	copy(ikm[:32], ssK)
	copy(ikm[32:], ssX)
	recordHMAC(transcript[:], ikm[:], &prk)
	if err := deriveInbandInput(ssK, ssX, &transcript, &input); err != nil {
		t.Fatal(err)
	}
	return input, prk
}

// BenchmarkInbandRekey is one in-band rekey between two Channels, from the
// offer to the responder's activation and a record back, with its two
// signatures and their verifications.
func BenchmarkInbandRekey(b *testing.B) {
	aSession, bSession := testSessions(b)
	initiator, err := NewChannel(aSession, ChannelOptions{Signer: testIdentity(b, initiatorIdentityByte)})
	if err != nil {
		b.Fatal(err)
	}
	defer initiator.Zero()
	responder, err := NewChannel(bSession, ChannelOptions{Signer: testIdentity(b, responderIdentityByte)})
	if err != nil {
		b.Fatal(err)
	}
	defer responder.Zero()
	b.ReportAllocs()
	for b.Loop() {
		offer, err := initiator.OfferInbandRekey(testCtx)
		if err != nil {
			b.Fatal(err)
		}
		answer, err := responder.AnswerInbandRekey(testCtx, offer)
		if err != nil {
			b.Fatal(err)
		}
		confirmation, err := initiator.CompleteInbandRekey(answer)
		if err != nil {
			b.Fatal(err)
		}
		reply, err := responder.AcceptRekeyConfirmation(confirmation)
		if err != nil {
			b.Fatal(err)
		}
		if err := initiator.VerifyRekeyConfirmation(reply); err != nil {
			b.Fatal(err)
		}
		if _, err := initiator.ActivateRekey(); err != nil {
			b.Fatal(err)
		}
		first, err := initiator.Seal(nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := responder.Open(first, nil); err != nil {
			b.Fatal(err)
		}
		if _, err := responder.ActivateRekey(); err != nil {
			b.Fatal(err)
		}
		back, err := responder.Seal(nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := initiator.Open(back, nil); err != nil {
			b.Fatal(err)
		}
	}
}
