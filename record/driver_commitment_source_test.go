// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// sealOnChain returns the Driver frame of the first application record of
// epoch that the peer of b seals on the chain whose receiving side b holds as
// chain: the record anyone who holds that chain can make.
func sealOnChain(t *testing.T, b *Driver, epoch uint32, chain [32]byte) []byte {
	t.Helper()
	var message, next [32]byte
	ratchetStep(&chain, &message, &next)
	h := header(b.ch.recvDir, epoch, 0)
	effective, err := effectiveAAD(h[:], b.aad)
	if err != nil {
		t.Fatal(err)
	}
	g, err := makeAEAD(message[:])
	if err != nil {
		t.Fatal(err)
	}
	return g.Seal(append([]byte{frameRecord}, h[:]...), nil, []byte{driverData, 'x'}, effective)
}

// A confirmation that names a handshake candidate commits the responder to
// that handshake, whatever attempt number it carries. A retained candidate
// root gives the tags of every attempt number, so whoever holds the
// channel's state can name the candidate at the attempt number of the
// in-band offer the responder answered. The responder then commits to the
// handshake and destroys its in-band candidate, and the rekey that completes
// is reported as one from a handshake, not as an in-band rekey.
func TestDriverReportsAHandshakeNamedAtTheInbandAttemptAsAHandshakeRekey(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	requireInbandFrame(t, "the answer", one(t, "the offer", receive(t, "the offer", b, now, offer)), frameInbandAnswer)
	sessionA, sessionB := testSessions(t)
	sessionA.Zero()
	if _, err := b.AddHandshake(now, sessionB); err != nil {
		t.Fatal(err)
	}
	if len(b.ch.candidates) != 1 || b.ch.inband == nil {
		t.Fatalf("the responder holds %d handshake candidates and an in-band one %v, want one of each", len(b.ch.candidates), b.ch.inband != nil)
	}
	handshake := b.ch.candidates[0]
	chain := handshake.receive
	epoch, attempt := inbandEpochAttempt(&b.ch.inband.offer)
	if handshake.epoch != epoch {
		t.Fatalf("the handshake candidate is for epoch %d, the in-band one for %d", handshake.epoch, epoch)
	}
	named := candidateConfirmation(t, b.ch, handshake, attempt)
	one(t, "the confirmation", receive(t, "the confirmation", b, now, controlFrame(controlConfirmation, named)))
	kept, recorded := b.ch.inband != nil, b.commitmentInband
	followed := receive(t, "the first record of the epoch", b, now, sealOnChain(t, b, epoch, chain))
	if kept || recorded || followed.Event != DriverRekeyCompleted || followed.inband != driverInbandNone {
		t.Fatalf("a handshake named at the in-band attempt: in-band candidate kept %v, commitment recorded as in-band %v, completion event %v and signal %d; want a rekey from a handshake",
			kept, recorded, followed.Event, followed.inband)
	}
	requireDriverEpochs(t, b, epoch)
}

// A Driver used by itself installs the answer it signed in its Channel before
// it holds its lock again. A confirmation that names that in-band candidate
// and is taken in between commits to it, and the rekey that completes is
// reported as an in-band rekey, as for a confirmation taken after the answer.
func TestDriverReportsAnInbandCommitmentTakenBeforeItsAnswerAsInband(t *testing.T) {
	a, b := inbandDrivers(t)
	offer, now := dueOffer(t, a, b)
	body := inbandBody(offer)
	b.mu.Lock()
	first, err := b.answerOffer(now, &body)
	if err != nil || first.job == nil {
		b.mu.Unlock()
		t.Fatalf("the offer = dropped %v, %v; want an answer to sign", first.Dropped, err)
	}
	j := first.job
	j.sign()
	// The second phase of the step runs as a call of its own does, while
	// this goroutine holds the Driver's lock: it installs the answer in the
	// Channel and then waits for the lock.
	type finished struct {
		out DriverOutput
		err error
	}
	result := make(chan finished, 1)
	go func() {
		out, err := b.finishStep(j)
		result <- finished{out, err}
	}()
	var installed *inbandCandidate
	for deadline := time.Now().Add(10 * time.Second); installed == nil; {
		b.ch.rekeyMu.Lock()
		installed = b.ch.inband
		b.ch.rekeyMu.Unlock()
		if installed == nil {
			if time.Now().After(deadline) {
				b.mu.Unlock()
				t.Fatal("the answer was not installed in the Channel")
			}
			time.Sleep(time.Millisecond)
		}
	}
	epoch, chain := installed.epoch, installed.receive
	confirmation := candidateConfirmation(t, b.ch, &installed.rekeyCandidate, installed.attempt)
	var reply DriverOutput
	err = b.offer(now, confirmation, &reply)
	recorded := b.commitmentInband
	b.mu.Unlock()
	if err != nil || len(reply.Send) != 1 {
		t.Fatalf("the confirmation = %d frames, %v; want the reply", len(reply.Send), err)
	}
	var r finished
	select {
	case r = <-result:
	case <-time.After(10 * time.Second):
		t.Fatal("the second phase of the answer's step did not return")
	}
	if r.err != nil || r.out.Dropped != nil {
		t.Fatalf("the second phase of the answer's step = dropped %v, %v", r.out.Dropped, r.err)
	}
	requireInbandFrame(t, "the answer", one(t, "the answer's step", r.out), frameInbandAnswer)
	followed := receive(t, "the first record of the epoch", b, now, sealOnChain(t, b, epoch, chain))
	if !recorded || followed.Event != DriverInbandRekeyCompleted || followed.inband != driverInbandCompleted {
		t.Fatalf("an in-band candidate committed before its answer was taken: commitment recorded as in-band %v, completion event %v and signal %d; want an in-band rekey",
			recorded, followed.Event, followed.inband)
	}
	requireDriverEpochs(t, b, epoch)
}
