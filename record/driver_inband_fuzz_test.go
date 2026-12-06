// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"sync/atomic"
	"testing"

	"edo.dev/ake/internal/linkseam"
)

// inbandWork counts the signature verifications and, apart, the X25519 and
// ML-KEM operations of the package, decapsulations included.
type inbandWork struct {
	verifications, publicKey atomic.Int64
}

// countedKEMKey counts the decapsulations of a KEM key.
type countedKEMKey struct {
	linkseam.KEMKey
	work *inbandWork
}

func (k countedKEMKey) Decapsulate(ct []byte) ([]byte, error) {
	k.work.publicKey.Add(1)
	return k.KEMKey.Decapsulate(ct)
}

// countInbandWork replaces the hybrid and signature seams, until the fuzz
// target or the test ends, by wrappers that count each call.
func countInbandWork(f testing.TB) *inbandWork {
	work := new(inbandWork)
	generateX, x25519, generateKEM, encapsulate := linkseam.X25519Generate, linkseam.X25519, linkseam.KEMGenerate, linkseam.KEMEncapsulate
	verifyOffer, verifyAnswer := linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer
	f.Cleanup(func() {
		linkseam.X25519Generate, linkseam.X25519, linkseam.KEMGenerate, linkseam.KEMEncapsulate = generateX, x25519, generateKEM, encapsulate
		linkseam.VerifyInbandOffer, linkseam.VerifyInbandAnswer = verifyOffer, verifyAnswer
	})
	linkseam.VerifyInbandOffer = func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
		work.verifications.Add(1)
		return verifyOffer(peer, binding, instance, offer, signature)
	}
	linkseam.VerifyInbandAnswer = func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
		work.verifications.Add(1)
		return verifyAnswer(peer, binding, instance, offer, answer, signature)
	}
	linkseam.X25519Generate = func() ([32]byte, []byte, error) {
		work.publicKey.Add(1)
		return generateX()
	}
	linkseam.X25519 = func(scalar, point []byte) ([]byte, error) {
		work.publicKey.Add(1)
		return x25519(scalar, point)
	}
	linkseam.KEMGenerate = func() (linkseam.KEMKey, error) {
		work.publicKey.Add(1)
		key, err := generateKEM()
		if err != nil {
			return nil, err
		}
		return countedKEMKey{KEMKey: key, work: work}, nil
	}
	linkseam.KEMEncapsulate = func(ek []byte) ([]byte, [1568]byte, error) {
		work.publicKey.Add(1)
		return encapsulate(ek)
	}
	return work
}

// tagVerifies reports whether body, a Channel frame of an in-band kind,
// carries the admission tag of c's current epoch under label.
func tagVerifies(c *Channel, label string, body []byte) bool {
	if len(body) != InbandOfferSize {
		return false
	}
	frame := [InbandOfferSize]byte(body)
	c.rekeyMu.Lock()
	defer c.rekeyMu.Unlock()
	return c.inbandTagMatches(label, &frame)
}

// holderFrame is what a party that holds the channel state and no signing
// key makes of genuine, the Driver frame of this run's genuine offer or
// answer: the same epoch and attempt, the rest of the core and the
// signature changed by data, the signature then surely not the peer's, and
// the admission tag of c's current epoch under label.
func holderFrame(genuine []byte, data []byte, c *Channel, label string) []byte {
	body := inbandBody(genuine)
	if len(data) > 0 {
		for i := inbandXPubAt; i < inbandTagAt; i++ {
			body[i] ^= data[(i-inbandXPubAt)%len(data)]
		}
	}
	if bytes.Equal(body[:inbandTagAt], genuine[1:1+inbandTagAt]) {
		body[inbandSignatureAt] ^= 1
	}
	c.rekeyMu.Lock()
	retag(&c.admitKey, label, &body)
	c.rekeyMu.Unlock()
	return asDriverFrame(genuine[0], &body)
}

// FuzzDriverInbandFrames gives in-band frames made from fuzz data to fresh
// Drivers of a signed pair at each run: an offer to the responder before it
// has answered, then, after it answered the genuine offer, an answer to the
// initiator, whose offer is outstanding. In the raw mode the frame is the
// kind and the data; it never costs a signature verification or any X25519
// or ML-KEM work unless its admission tag verifies. In the holder mode the
// frame is the run's genuine one with its epoch and attempt kept and the
// rest changed by the data, re-tagged as a holder of the channel state can:
// it costs exactly one verification and no public-key work, is refused for
// its signature, sends nothing and changes no state. In both modes the
// genuine answer then completes the exchange, so that neither frame can
// have changed the offer the initiator keeps. Nothing panics, every call
// returns without an error, and no in-band frame is delivered.
func FuzzDriverInbandFrames(f *testing.F) {
	work := countInbandWork(f)
	f.Add(false, []byte{})
	f.Add(false, make([]byte, InbandOfferSize))
	f.Add(true, []byte{})
	f.Add(true, []byte{1})
	f.Add(true, bytes.Repeat([]byte{0xa5}, 64))
	f.Add(true, make([]byte, 32))

	f.Fuzz(func(t *testing.T, holder bool, data []byte) {
		a, b := inbandDrivers(t)
		offer, now := dueOffer(t, a, b)
		deliver := func(to *Driver, frame []byte, label string) DriverOutput {
			t.Helper()
			tagged := tagVerifies(to.ch, label, frame[1:])
			verifications, publicKey := work.verifications.Load(), work.publicKey.Load()
			out, err := to.Receive(now, frame)
			if err != nil {
				t.Fatalf("kind %#x: Receive = %v", frame[0], err)
			}
			if out.Delivered || out.Opened {
				t.Fatalf("kind %#x: an in-band frame was delivered or opened", frame[0])
			}
			verified, worked := work.verifications.Load()-verifications, work.publicKey.Load()-publicKey
			if !tagged && (verified != 0 || worked != 0) {
				t.Fatalf("kind %#x: %d verifications and %d public-key operations for a frame whose tag does not verify", frame[0], verified, worked)
			}
			if holder && (verified != 1 || worked != 0 || !errors.Is(out.Dropped, ErrInbandSignature) || len(out.Send) != 0) {
				t.Fatalf("kind %#x, holder: %d verifications, %d public-key operations, dropped for %v, %d frames; want 1, 0, the signature and none",
					frame[0], verified, worked, out.Dropped, len(out.Send))
			}
			return out
		}

		frame := append([]byte{frameInbandOffer}, data...)
		if holder {
			frame = holderFrame(offer, data, b.ch, inbandOfferLabel)
		}
		deliver(b, frame, inbandOfferLabel)
		if holder && (b.ch.inband != nil || b.ch.answering != nil || b.Rekeying()) {
			t.Fatal("the responder changed state for a frame it refused")
		}
		answer := one(t, "the genuine offer", receive(t, "the genuine offer", b, now, offer))

		held := a.ch.offer
		frame = append([]byte{frameInbandAnswer}, data...)
		if holder {
			frame = holderFrame(answer, data, a.ch, inbandAnswerLabel)
		}
		deliver(a, frame, inbandAnswerLabel)
		if holder && (a.phase != driverAwaitingAnswer || !bytes.Equal(a.offerFrame, offer) || a.ch.offer != held || a.ch.pendingSendLive) {
			t.Fatal("the initiator changed state for a frame it refused")
		}
		requireDriverEpochs(t, a, 0)
		requireDriverEpochs(t, b, 0)
		// The genuine exchange still completes: the refused frames left the
		// offer the initiator keeps, and the responder's candidate, intact.
		confirmed := receive(t, "the genuine answer", a, now, answer)
		if confirmation := one(t, "the genuine answer", confirmed); confirmation[0] != frameControl {
			t.Fatalf("the genuine answer led to a frame of kind %#x, want the confirmation", confirmation[0])
		}
		reply := one(t, "the confirmation", receive(t, "the confirmation", b, now, confirmed.Send[0]))
		first := one(t, "the reply", receive(t, "the reply", a, now, reply))
		followed := receive(t, "the first record", b, now, first)
		done := receive(t, "the responder's first record", a, now, one(t, "the responder's first record", followed))
		if followed.Event != DriverInbandRekeyCompleted || done.Event != DriverInbandRekeyCompleted {
			t.Fatalf("the genuine exchange ended with %v and %v", followed.Event, done.Event)
		}
	})
}
