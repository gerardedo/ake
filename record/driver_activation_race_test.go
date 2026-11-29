// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
)

// A Seal that runs while Receive activates a rekey at the initiator, as
// Driver.Seal may run concurrently with Receive, never takes the first
// sequence number of the new epoch: the record that opens the epoch is the
// first of it, every data record of the epoch follows it, and the count it
// states of the data records sealed before it is the number the peer opened
// in the epoch before, so the peer reports no loss. Run under -race, the
// test also finds an access to that count that the activation does not
// order with a Seal.
func TestDriverSealConcurrentWithActivationLeavesTheOpenerFirst(t *testing.T) {
	rekeys := 40
	if testing.Short() {
		rekeys = 10
	}
	for rekey := range rekeys {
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
		reply := one(t, "confirmation", replied)

		var sealed [][]byte
		running := make(chan struct{})
		stop := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			for i := 0; ; i++ {
				frame, err := a.Seal([]byte("data"))
				if err != nil {
					done <- err
					return
				}
				sealed = append(sealed, frame)
				if i == 0 {
					close(running)
				}
				select {
				case <-stop:
					done <- nil
					return
				default:
				}
			}
		}()
		<-running
		activated := receive(t, "reply", a, now, reply)
		close(stop)
		if err := <-done; err != nil {
			t.Fatalf("rekey %d: Seal during the activation: %v", rekey, err)
		}

		opener := one(t, "reply", activated)
		if pos := recordPosition(ChannelTag{}, opener); pos.Epoch != 1 || pos.Sequence != 0 {
			t.Fatalf("rekey %d: the record that opens epoch 1 is at epoch %d, sequence %d", rekey, pos.Epoch, pos.Sequence)
		}
		var later [][]byte
		for _, frame := range sealed {
			pos := recordPosition(ChannelTag{}, frame)
			switch {
			case pos.Epoch == 0:
				requireDelivered(t, b, frame)
			case pos.Epoch == 1 && pos.Sequence > 0:
				later = append(later, frame)
			default:
				t.Fatalf("rekey %d: a data record sealed during the activation is at epoch %d, sequence %d", rekey, pos.Epoch, pos.Sequence)
			}
		}
		followed := receive(t, "the record that opens epoch 1", b, now, opener)
		if followed.Event != DriverRekeyCompleted || followed.Lost != 0 || followed.LossAnomaly {
			t.Fatalf("rekey %d: the opener after %d data records of epoch 0: event %v, lost %d, anomaly %v", rekey, len(sealed)-len(later), followed.Event, followed.Lost, followed.LossAnomaly)
		}
		for _, frame := range later {
			requireDelivered(t, b, frame)
		}
	}
}

// requireDelivered passes a data frame to d and requires it to be
// delivered.
func requireDelivered(t *testing.T, d *Driver, frame []byte) {
	t.Helper()
	out := receive(t, "a data record", d, driverEpochStart, frame)
	if !out.Delivered || string(out.Plaintext) != "data" {
		t.Fatalf("a data record: delivered %v, %q", out.Delivered, out.Plaintext)
	}
}
