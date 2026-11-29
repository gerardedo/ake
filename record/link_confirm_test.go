// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
	"time"
)

// confirmationsFailing runs a pair against a party on the path that holds no
// key and only drops frames, chosen by their position on each channel tag,
// and returns the new-channel handshakes the first end started in d. The
// second end's own handshakes never arrive.
//
// Plainly, the party lets the first ready through and drops everything the
// initiator seals after its attempt's echo, so that the responder's
// confirmation fails.
//
// Selectively, it drops the responder's first record after the answer, the
// ready that returns the initiator's nonce, so that the initiator adopts on
// the responder's confirmation echo and confirms for itself. It lets that
// confirmation through and then drops everything the initiator seals: the
// responder's confirmation fails, and its abandoned record, let through,
// ends the channel at the initiator.
func confirmationsFailing(t *testing.T, selective bool, d time.Duration) (handshakes int) {
	t.Helper()
	n := newLinkSim(t)
	type sent struct{ fromA, fromB int }
	tags := map[ChannelTag]*sent{}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch f.kind {
		case pathHint:
			return true, 0
		case pathHandshake:
			return f.from == n.b, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		st := tags[tag]
		if st == nil {
			st = &sent{}
			tags[tag] = st
		}
		if f.from == n.b {
			if f.isAnswer() {
				return false, 0
			}
			st.fromB++
			return selective && st.fromB == 1, 0
		}
		st.fromA++
		if selective {
			// 1: the attempt's echo. 2: the ready for the responder's
			// confirmation. 3: the initiator's own confirmation echo.
			return st.fromA != 1 && st.fromA != 3, 0
		}
		return st.fromA != 1, 0
	}
	n.start()
	n.run(d)
	return n.a.handshakes
}

// Each channel given up on a failed confirmation is charged to a delay that
// doubles, whichever end's confirmation failed. A party on the path that
// lets the initiator's confirmation pass and makes the responder's fail
// draws no more handshakes than one that makes every confirmation fail.
func TestLinkConfirmationThatPassesAtOneEndDoesNotUnchargeTheOther(t *testing.T) {
	const d = 80 * linkTimeout
	plain := confirmationsFailing(t, false, d)
	selective := confirmationsFailing(t, true, d)
	if plain < 5 {
		t.Fatalf("only %d handshakes with every confirmation failing", plain)
	}
	if selective > plain+plain/2 {
		t.Fatalf("%d handshakes drawn with the initiator's confirmation passing, %d with every confirmation failing", selective, plain)
	}
}

// The same holds for a party that holds the responder's abandoned record
// back until the initiator has held the channel for a rekey timeout: how
// long a channel was held does not bring the delay back.
func TestLinkAbandonedRecordHeldBackDoesNotUnchargeTheFailure(t *testing.T) {
	const d = 80 * linkTimeout
	plain := confirmationsFailing(t, false, d)
	n := newLinkSim(t)
	type sent struct {
		fromA int
		first time.Time
	}
	tags := map[ChannelTag]*sent{}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		switch f.kind {
		case pathHint:
			return true, 0
		case pathHandshake:
			return f.from == n.b, 0
		}
		var tag ChannelTag
		copy(tag[:], f.data)
		st := tags[tag]
		if st == nil {
			st = &sent{first: n.now}
			tags[tag] = st
		}
		if f.from == n.b {
			// What the responder sends half a rekey timeout after the answer
			// is the abandoned record.
			if !n.now.Before(st.first.Add(linkTimeout / 2)) {
				return false, linkTimeout/2 + linkResend
			}
			return false, 0
		}
		st.fromA++
		return st.fromA != 1, 0
	}
	n.start()
	n.run(d)
	if n.a.handshakes > plain+plain/2 {
		t.Fatalf("%d handshakes drawn with the abandoned record held back, %d without", n.a.handshakes, plain)
	}
}
