// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// holderOf returns a Channel that holds a copy of every key and counter of
// c, as a party that stole c's state holds them: the chains, the rekey
// secret, the admission key and the channel instance identifier, with no
// identity key and so no in-band signer. It has locks, maps and a replay
// window of its own. c must have no rekey under way.
func holderOf(t *testing.T, c *Channel) *Channel {
	t.Helper()
	c.sendMu.Lock()
	c.recvMu.Lock()
	c.rekeyMu.Lock()
	defer c.sendMu.Unlock()
	defer c.recvMu.Unlock()
	defer c.rekeyMu.Unlock()
	if c.pendingSendLive || c.pendingRecv != nil || c.pendingRekeyLive || c.offer != nil || c.inband != nil || c.answering != nil || len(c.candidates) != 0 {
		t.Fatal("holderOf takes a Channel with no rekey under way")
	}
	keys := new(channelKeys)
	*keys = *c.channelKeys
	keys.recv.replaySeen.bits = slices.Clone(c.recv.replaySeen.bits)
	keys.recv.skipped, keys.recv.ahead = nil, nil
	if c.recv.skipped != nil {
		keys.recv.skipped = map[uint64]*[32]byte{}
		for sequence, key := range c.recv.skipped {
			kept := *key
			keys.recv.skipped[sequence] = &kept
		}
	}
	if c.recv.ahead != nil {
		keys.recv.ahead = map[uint64]*derivedKey{}
		for sequence, key := range c.recv.ahead {
			kept := *key
			keys.recv.ahead[sequence] = &kept
		}
	}
	holder := &Channel{channelState: &channelState{
		channelKeys: keys,
		sendLive:    c.sendLive,
		sendDir:     c.sendDir,
		sendSeq:     c.sendSeq,
		sendEpoch:   c.sendEpoch,
		recvLive:    c.recvLive,
		recvDir:     c.recvDir,
		strict:      c.strict,
		maxSkip:     c.maxSkip,
		rekeyGrace:  c.rekeyGrace,
		role:        c.role,
		instanceID:  c.instanceID,
		rekeyLive:   c.rekeyLive,
		attempt:     c.attempt,
	}}
	t.Cleanup(holder.Zero)
	return holder
}

// holderIdentityByte derives an identity of the holder's own, which the
// Session of the channel did not authenticate.
const holderIdentityByte = 0xc3

// forgedCore returns the core of an offer that a holder of the initiator's
// state h makes on its own, for h's next epoch at attempt, with an X25519
// key and an ML-KEM-1024 key it draws.
func forgedCore(t *testing.T, h *Channel, attempt uint32) [inbandCoreSize]byte {
	t.Helper()
	var core [inbandCoreSize]byte
	binary.BigEndian.PutUint32(core[0:4], h.sendEpoch+1)
	binary.BigEndian.PutUint32(core[4:8], attempt)
	xpub, scalar, err := linkseam.X25519Generate()
	clear(scalar)
	if err != nil {
		t.Fatal(err)
	}
	key, err := linkseam.KEMGenerate()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	ek, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	copy(core[inbandXPubAt:inbandKeyAt], xpub[:])
	copy(core[inbandKeyAt:], ek[:])
	return core
}

// forgedFrame returns the frame of core under signature, with the admission
// tag of label that the holder h, which holds the current admission key,
// computes.
func forgedFrame(h *Channel, label string, core []byte, signature []byte) [InbandOfferSize]byte {
	var frame [InbandOfferSize]byte
	copy(frame[:inbandCoreSize], core)
	copy(frame[inbandSignatureAt:inbandTagAt], signature)
	retag(&h.admitKey, label, &frame)
	return frame
}

// forgedOffers returns the offers at attempt that a holder of the
// initiator's state h can make without the initiator's identity key: one
// with no signature, one signed by an identity of the holder's own for this
// channel, and one that carries the initiator's genuine signature of the
// offer genuine, a frame the initiator sent, with the holder's core or with
// genuine's core re-numbered to attempt.
func forgedOffers(t *testing.T, h *Channel, attempt uint32, genuine InbandOffer) map[string]InbandOffer {
	t.Helper()
	core := forgedCore(t, h, attempt)
	own, err := testIdentity(t, holderIdentityByte).SignInbandOffer(testCtx, h.binding, h.instanceID[:], core[:])
	if err != nil {
		t.Fatal(err)
	}
	renumbered := genuine.frame
	binary.BigEndian.PutUint32(renumbered[4:8], attempt)
	retag(&h.admitKey, inbandOfferLabel, &renumbered)
	return map[string]InbandOffer{
		"unsigned":                        {frame: forgedFrame(h, inbandOfferLabel, core[:], make([]byte, ake.SignatureSize))},
		"signed by the holder's identity": {frame: forgedFrame(h, inbandOfferLabel, core[:], own)},
		"under the initiator's signature of another offer": {
			frame: forgedFrame(h, inbandOfferLabel, core[:], genuine.frame[inbandSignatureAt:inbandTagAt]),
		},
		"the initiator's offer re-numbered": {frame: renumbered},
	}
}

// rekeyState is what a rekey step can change in a Channel, compared before
// and after a refused frame.
type rekeyState struct {
	sendEpoch, recvEpoch                   uint32
	attempt                                uint32
	inband                                 *inbandCandidate
	answering                              *inbandCandidate
	offer                                  *outstandingOffer
	candidates                             int
	peerConfirmation, localConfirmation    RekeyConfirmation
	confirmationLive, confirmationVerified bool
	pendingSendLive, pendingRekeyLive      bool
	pendingRecv                            *receiveState
	admitKey, rekeySecret                  [32]byte
	pendingAdmitKey, pendingRekeySecret    [32]byte
	pendingSend                            [32]byte
	sendChain, receiveChain                [32]byte
	sendSequence, receiveNext              uint64
}

func rekeyStateOf(c *Channel) rekeyState {
	return rekeyState{
		sendEpoch: c.sendEpoch, recvEpoch: c.recv.epoch, attempt: c.attempt,
		inband: c.inband, answering: c.answering, offer: c.offer, candidates: len(c.candidates),
		peerConfirmation: c.peerConfirmation, localConfirmation: c.localConfirmation,
		confirmationLive: c.peerConfirmationLive, confirmationVerified: c.peerConfirmationVerified,
		pendingSendLive: c.pendingSendLive, pendingRekeyLive: c.pendingRekeyLive, pendingRecv: c.pendingRecv,
		admitKey: c.admitKey, rekeySecret: c.rekeySecret,
		pendingAdmitKey: c.pendingAdmitKey, pendingRekeySecret: c.pendingRekeySecret, pendingSend: c.pendingSend,
		sendChain: c.sendChain, receiveChain: c.recv.chain, sendSequence: c.sendSeq, receiveNext: c.recv.next,
	}
}

// requireOfferRefusedAtSignature passes offer to the responder b and
// requires it refused at the initiator's signature, after one verification
// and before any public-key work, with nothing changed.
func requireOfferRefusedAtSignature(t *testing.T, name string, b *Channel, offer InbandOffer) {
	t.Helper()
	seams := watchInbandSeams(t)
	before := rekeyStateOf(b)
	if _, err := b.AnswerInbandRekey(testCtx, offer); !errors.Is(err, ErrInbandSignature) || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("%s: AnswerInbandRekey = %v, want the signature refused", name, err)
	}
	if seams.verifyOffer.Load() != 1 || seams.publicKeyWork() != 0 {
		t.Fatalf("%s: %d verifications and %d public-key operations, want 1 and none", name, seams.verifyOffer.Load(), seams.publicKeyWork())
	}
	if rekeyStateOf(b) != before {
		t.Fatalf("%s: the refused offer changed the responder", name)
	}
}

// A holder of the initiator's state, which has no identity key, cannot run
// an in-band exchange at the last attempt number to pin the responder there:
// it has no signer, and every offer it can make, unsigned, signed by an
// identity of its own, under the initiator's signature of another offer, or
// the initiator's offer re-numbered, is refused at the signature with no
// public-key work and nothing changed. The initiator's genuine offer of
// attempt 1 is then answered and the rekey completes.
func TestChannelInbandHolderCannotPinTheResponder(t *testing.T) {
	a, b := signedChannels(t)
	holder := holderOf(t, a)
	if _, err := holder.OfferInbandRekey(testCtx); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("the holder's OfferInbandRekey = %v, want ake.ErrUsage: it has no signer", err)
	}
	genuine, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	for name, forged := range forgedOffers(t, holder, math.MaxUint32, genuine) {
		requireOfferRefusedAtSignature(t, name, b, forged)
	}
	answer, err := b.AnswerInbandRekey(testCtx, genuine)
	if err != nil {
		t.Fatalf("the initiator's offer after the forged ones: %v", err)
	}
	if confirmation := verifyRekeyPair(t, a, b, mustComplete(t, a, answer)); confirmation.Attempt != 1 {
		t.Fatalf("the rekey completed at attempt %d, want 1", confirmation.Attempt)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Once the initiator has activated an in-band transition, a holder of the
// state it had before cannot supersede the responder's commitment by an
// in-band exchange of a higher attempt number: each of its offers is
// refused at the signature, the commitment stays, and the initiator's first
// record of the new epoch opens at the responder.
func TestChannelInbandHolderCannotSupersedeAnInbandCommitment(t *testing.T) {
	a, b := signedChannels(t)
	holder := holderOf(t, a)
	genuine, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AnswerInbandRekey(testCtx, genuine)
	if err != nil {
		t.Fatal(err)
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	for name, forged := range forgedOffers(t, holder, 2, genuine) {
		requireOfferRefusedAtSignature(t, name, b, forged)
	}
	first, err := a.Seal([]byte("first record of the new epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("the initiator's first record of the new epoch: %v", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A holder cannot make either end enter an epoch of its own. Of the
// initiator's state, its offers are refused at the responder; of the
// responder's state, its answers to the initiator's genuine offer, unsigned,
// signed by an identity of its own, or under the responder's genuine
// signature of another answer, are refused at the initiator before any
// decapsulation, and the offer stays outstanding. Neither end stages
// anything, so no record of the holder's can make either receiving
// direction follow; the genuine answer then completes the rekey.
func TestChannelInbandHolderCannotMoveEitherEnd(t *testing.T) {
	a, b := signedChannels(t)
	ofInitiator, ofResponder := holderOf(t, a), holderOf(t, b)
	// Watched from before the offer, so that the initiator's KEM key counts
	// its decapsulations.
	seams := watchInbandSeams(t)
	genuine, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	for name, forged := range forgedOffers(t, ofInitiator, 2, genuine) {
		requireOfferRefusedAtSignature(t, name, b, forged)
	}
	answer, err := b.AnswerInbandRekey(testCtx, genuine)
	if err != nil {
		t.Fatal(err)
	}

	var core [inbandCoreSize]byte
	copy(core[:inbandXPubAt], genuine.frame[:inbandXPubAt])
	xpub, scalar, err := linkseam.X25519Generate()
	clear(scalar)
	if err != nil {
		t.Fatal(err)
	}
	ssK, ct, err := linkseam.KEMEncapsulate(genuine.frame[inbandKeyAt:inbandCoreSize])
	clear(ssK)
	if err != nil {
		t.Fatal(err)
	}
	copy(core[inbandXPubAt:inbandKeyAt], xpub[:])
	copy(core[inbandKeyAt:], ct[:])
	own, err := testIdentity(t, holderIdentityByte).SignInbandAnswer(testCtx, ofResponder.binding, ofResponder.instanceID[:], genuine.frame[:inbandCoreSize], core[:])
	if err != nil {
		t.Fatal(err)
	}
	for name, signature := range map[string][]byte{
		"unsigned":                        make([]byte, ake.SignatureSize),
		"signed by the holder's identity": own,
		"under the responder's signature of another answer": answer.frame[inbandSignatureAt:inbandTagAt],
	} {
		forged := InbandAnswer{frame: forgedFrame(ofResponder, inbandAnswerLabel, core[:], signature)}
		seams.reset()
		before := rekeyStateOf(a)
		if _, err := a.CompleteInbandRekey(forged); !errors.Is(err, ErrInbandSignature) {
			t.Fatalf("%s: CompleteInbandRekey = %v, want the signature refused", name, err)
		}
		if seams.verifyAnswer.Load() != 1 || seams.publicKeyWork() != 0 || rekeyStateOf(a) != before || a.offer == nil {
			t.Fatalf("%s: the forged answer cost public-key work or changed the initiator", name)
		}
	}
	for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
		if c.pendingRecv != nil || c.pendingSendLive || c.recv.epoch != 0 || c.sendEpoch != 0 {
			t.Fatalf("the %s staged or entered an epoch", name)
		}
	}
	verifyRekeyPair(t, a, b, mustComplete(t, a, answer))
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A holder of the initiator's state cannot cancel an honest handshake rekey
// in flight, between its AddRekeyCandidate and its confirmation, by
// committing the responder in-band at a higher attempt number: its offer is
// refused at the signature, and the honest confirmation commits and the
// rekey completes.
func TestChannelInbandHolderCannotCancelAHandshakeInFlight(t *testing.T) {
	a, b := signedChannels(t)
	holder := holderOf(t, a)
	genuine, err := a.OfferInbandRekey(testCtx)
	if err != nil {
		t.Fatal(err)
	}
	fa, fb := testSessions(t)
	confirmation, err := a.StageRekey(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(fb); err != nil {
		t.Fatal(err)
	}
	for name, forged := range forgedOffers(t, holder, math.MaxUint32, genuine) {
		requireOfferRefusedAtSignature(t, name, b, forged)
	}
	if b.inband != nil || len(b.candidates) != 1 {
		t.Fatal("the responder holds an in-band candidate, or lost the honest handshake candidate")
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatalf("the honest confirmation: %v", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// Committing to the in-band candidate keeps every handshake candidate the
// responder holds, as any commitment keeps the other candidates. Their
// confirmations, of lower attempt numbers, are stale; the initiator's next
// handshake supersedes the commitment, and the responder's entry into the
// new epoch erases the candidates that remain.
func TestChannelInbandCommitmentKeepsHandshakeCandidates(t *testing.T) {
	a, b := signedChannels(t)
	var confirmations []RekeyConfirmation
	for range 2 {
		fa, fb := testSessions(t)
		confirmation, err := a.StageRekey(fa)
		if err != nil {
			t.Fatal(err)
		}
		confirmations = append(confirmations, confirmation)
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		if err := a.AbortRekey(); err != nil {
			t.Fatal(err)
		}
	}
	held := slices.Clone(b.candidates)
	if _, err := b.AcceptRekeyConfirmation(inbandExchange(t, a, b)); err != nil {
		t.Fatal(err)
	}
	if b.peerConfirmation.Attempt != 3 || len(b.candidates) != 2 || held[0].root == ([32]byte{}) || held[1].root == ([32]byte{}) {
		t.Fatalf("after the in-band commitment the responder holds %d handshake candidates, want both, with their keys", len(b.candidates))
	}
	before := rekeyStateOf(b)
	for i, confirmation := range confirmations {
		if _, err := b.AcceptRekeyConfirmation(confirmation); !errors.Is(err, ErrRekeyConfirmation) {
			t.Fatalf("the confirmation of the withdrawn handshake of attempt %d = %v, want ErrRekeyConfirmation", i+1, err)
		}
	}
	if rekeyStateOf(b) != before {
		t.Fatal("a stale handshake confirmation changed the in-band commitment")
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	ga, gb := testSessions(t)
	stageRekeyPair(t, a, b, ga, gb)
	if b.peerConfirmation.Attempt != 4 {
		t.Fatalf("the responder is committed to attempt %d, want 4", b.peerConfirmation.Attempt)
	}
	activateRekeyPair(t, a, b)
	if len(b.candidates) != 0 || *held[0] != (rekeyCandidate{}) || *held[1] != (rekeyCandidate{}) {
		t.Fatal("a handshake candidate outlived the responder's entry into the new epoch")
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A delayed confirmation of a withdrawn in-band attempt commits the
// responder in-band but does not erase a live honest handshake candidate of
// a higher attempt, whose confirmation then supersedes it, and the rekey
// completes.
func TestChannelInbandDelayedConfirmationKeepsALiveHandshake(t *testing.T) {
	a, b := signedChannels(t)
	delayed := inbandExchange(t, a, b)
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	fa, fb := testSessions(t)
	confirmation, err := a.StageRekey(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(fb); err != nil {
		t.Fatal(err)
	}
	if _, err := b.AcceptRekeyConfirmation(delayed); err != nil {
		t.Fatal(err)
	}
	if len(b.candidates) != 1 || b.candidates[0].root == ([32]byte{}) {
		t.Fatal("the delayed in-band confirmation erased the live handshake candidate")
	}
	reply, err := b.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatalf("the live handshake's confirmation: %v", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	activateRekeyPair(t, a, b)
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}

// A party on the path that only delays frames holds back a withdrawn
// handshake and its confirmation, lets a later in-band attempt complete and
// the initiator activate it, and then delivers them. One order of attempt
// numbers covers both kinds: the handshake's confirmation names a lower
// attempt than the commitment, so it is stale and the commitment stays, as
// for a delayed confirmation of a withdrawn attempt in SPEC.md section 11.
// The initiator's first record of the new epoch opens and the pair stays
// converged.
func TestChannelInbandWithdrawnHandshakeIsStale(t *testing.T) {
	a, b := signedChannels(t)
	fa, fb := testSessions(t)
	withdrawn, err := a.StageRekey(fa)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	// The in-band attempt completes and the initiator activates it.
	verifyRekeyPair(t, a, b, inbandExchange(t, a, b))
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	// The delayed handshake and its confirmation arrive.
	if err := b.AddRekeyCandidate(fb); err != nil {
		t.Fatal(err)
	}
	before := rekeyStateOf(b)
	if _, err := b.AcceptRekeyConfirmation(withdrawn); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("the withdrawn handshake's confirmation = %v, want ErrRekeyConfirmation", err)
	}
	if rekeyStateOf(b) != before || b.peerConfirmation.Attempt != 2 {
		t.Fatal("the withdrawn handshake moved the in-band commitment")
	}
	first, err := a.Seal([]byte("first record of the in-band epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("the initiator's first record of the in-band epoch: %v", err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	exchangeCurrentEpochRecords(t, a, b)
	requireConverged(t, a, b, 1)
}
