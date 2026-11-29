// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// withdrawnLoss says what is lost on the way in the tests of this file:
// every handshake, every reply of the responder to a rekey confirmation, or
// every frame toward the responder.
type withdrawnLoss struct{ handshakes, replies, towardResponder bool }

// withdrawnRekeys returns a strict simulation of a settled pair, the end
// that started its channel and the other one, and the losses of its paths,
// for the test to set.
func withdrawnRekeys(t *testing.T) (n *linkSim, initiator, responder *simEnd, lose *withdrawnLoss) {
	t.Helper()
	n = newLinkSim(t)
	n.strict = true
	n.start()
	n.settleWithin("first channel", linkTimeout)
	n.run(linkTimeout)
	initiator, responder = n.a, n.b
	if !initiator.l.Status().Initiator {
		initiator, responder = n.b, n.a
	}
	lose = &withdrawnLoss{}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		control := f.kind == pathRecord && len(f.data) > ChannelTagSize && f.data[ChannelTagSize] == frameControl
		switch {
		case lose.handshakes && f.kind == pathHandshake:
			return true, 0
		case lose.replies && control && f.from == responder:
			return true, 0
		case lose.towardResponder && f.to == responder:
			return true, 0
		}
		return false, 0
	}
	return n, initiator, responder, lose
}

// Every rekey that its initiator withdraws is reported with
// LinkRekeyAborted, the second and the third on a channel like the first:
// an application that waits for a rekey to end waits for that event. Each
// attempt is withdrawn one rekey timeout after it was started, when no
// reply to it has verified, and the Link reports no rekey after it.
func TestLinkReportsEveryRekeyItsInitiatorWithdraws(t *testing.T) {
	n, initiator, responder, lose := withdrawnRekeys(t)
	lose.towardResponder = true
	for attempt := 1; attempt <= 4; attempt++ {
		if err := n.rekey(); err != nil {
			t.Fatalf("rekey %d: %v", attempt, err)
		}
		n.run(linkTimeout - linkResend)
		if got := initiator.count(LinkRekeyAborted); got != attempt-1 || !initiator.l.Status().Rekeying {
			t.Fatalf("rekey %d, one resend interval before its rekey timeout: %d withdrawals reported and the status %+v", attempt, got, initiator.l.Status())
		}
		n.run(2 * linkResend)
		if got := initiator.count(LinkRekeyAborted); got != attempt || initiator.l.Status().Rekeying {
			t.Fatalf("rekey %d, one resend interval after its rekey timeout: %d withdrawals reported, want %d, and the status %+v; events %v",
				attempt, got, attempt, initiator.l.Status(), initiator.events)
		}
	}
	if responder.l.Status().Rekeying || responder.count(LinkRekeyCompleted) != 0 {
		t.Fatalf("the responder, which no frame reached: status %+v, events %v", responder.l.Status(), responder.events)
	}
	lose.towardResponder = false
	n.exchange("after four rekeys withdrawn")
	n.requireSettled("after four rekeys withdrawn")
}

// The end that did not start a channel reports a rekey while it is committed
// to an attempt it has not followed, and at no other time. A confirmation
// that matches no handshake it holds is kept and commits it to nothing: it
// reports no rekey, and the pair is at rest when the initiator has withdrawn
// that attempt. A confirmation it has answered commits it, and it goes on
// reporting the rekey after the initiator withdrew that attempt, which is
// the one state in which a pair at rest reports a rekey; a further attempt
// that never reaches it changes nothing in that.
func TestLinkResponderReportsARekeyOnlyWhileItIsCommitted(t *testing.T) {
	n, initiator, responder, lose := withdrawnRekeys(t)

	// The confirmation arrives and its handshake does not.
	lose.handshakes = true
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(3 * linkResend)
	if responder.l.Status().Rekeying || responder.rekeyCommitted {
		t.Fatalf("the responder holds a confirmation that matches no handshake and reports a rekey: %v; it sent a reply: %v", responder.l.Status().Rekeying, responder.rekeyCommitted)
	}
	n.run(linkTimeout)
	if initiator.count(LinkRekeyAborted) != 1 || responder.l.Status().Rekeying {
		t.Fatalf("after the first rekey timeout: initiator's events %v, responder reports a rekey: %v", initiator.events, responder.l.Status().Rekeying)
	}
	n.requireSettled("after a rekey whose handshake never arrived was withdrawn")

	// The handshake and the confirmation arrive, and no reply gets back.
	lose.handshakes, lose.replies = false, true
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(3 * linkResend)
	if !responder.l.Status().Rekeying || !responder.rekeyCommitted {
		t.Fatalf("the responder answered a confirmation and reports no rekey: status %+v; it sent a reply: %v", responder.l.Status(), responder.rekeyCommitted)
	}
	if n.settled() {
		t.Fatal("the pair counts as settled while a rekey is in flight at both ends")
	}
	n.run(linkTimeout)
	if initiator.count(LinkRekeyAborted) != 2 || initiator.l.Status().Rekeying {
		t.Fatalf("after the second rekey timeout: initiator's events %v, status %+v", initiator.events, initiator.l.Status())
	}
	if !responder.l.Status().Rekeying || !responder.keepsWithdrawnRekey() {
		t.Fatalf("the responder is committed to the attempt the initiator withdrew: it reports a rekey: %v; the simulation's record says it keeps a withdrawn one: %v", responder.l.Status().Rekeying, responder.keepsWithdrawnRekey())
	}
	n.requireSettled("with the responder committed to a rekey the initiator withdrew")

	// A third attempt of which nothing arrives leaves the responder
	// committed to the second.
	lose.towardResponder = true
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(linkTimeout + linkResend)
	lose.towardResponder = false
	if initiator.count(LinkRekeyAborted) != 3 || !responder.l.Status().Rekeying || !responder.keepsWithdrawnRekey() {
		t.Fatalf("after a third rekey that never arrived: initiator's events %v, responder reports a rekey: %v, keeps a withdrawn one: %v",
			initiator.events, responder.l.Status().Rekeying, responder.keepsWithdrawnRekey())
	}
	n.requireSettled("after a third rekey that never arrived")

	// The next rekey that completes releases the commitment.
	lose.replies = false
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	n.run(3 * linkResend)
	if initiator.count(LinkRekeyCompleted) != 1 || responder.count(LinkRekeyCompleted) != 1 || responder.l.Status().Rekeying || responder.rekeyCommitted {
		t.Fatalf("after a rekey that completed: initiator's events %v, responder's %v, responder reports a rekey: %v", initiator.events, responder.events, responder.l.Status().Rekeying)
	}
	n.exchange("after the rekey that completed")
	n.requireSettled("after the rekey that completed")
}
