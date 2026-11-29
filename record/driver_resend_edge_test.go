// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"testing"
	"time"
)

// The responder answers the initiator's retransmitted first record with its
// own kept record at most once per ResendInterval, and the interval is
// exact: a retransmission that arrives one nanosecond short of it draws
// nothing, and one that arrives at it draws the kept record. The interval
// runs from the last time the record was sent, first from the follow and
// then from each answer.
func TestDriverAnswersARetransmissionAtExactlyOneResendInterval(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	// The initiator retransmits its first record unchanged, so the bytes it
	// sent first stand for every retransmission.
	retransmission := one(t, "reply", activated)
	responderFirst := one(t, "follow", receive(t, "initiator's first record", b, now, retransmission))

	for i := 1; i <= 2; i++ {
		due := now.Add(testResend)
		early := dropped(t, "retransmission short of the interval", b, due.Add(-time.Nanosecond), retransmission, ErrReplay)
		if len(early.Send) != 0 {
			t.Fatalf("interval %d: a retransmission one nanosecond short of the interval drew %d records", i, len(early.Send))
		}
		answer := dropped(t, "retransmission at the interval", b, due, retransmission, ErrReplay)
		if !bytes.Equal(one(t, "retransmission at the interval", answer), responderFirst) {
			t.Fatalf("interval %d: the answer is not the kept first record", i)
		}
		now = due
	}
}
