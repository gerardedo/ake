// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
)

// A terminal Tick is ordered with Seal. If Seal already owns the sealing
// lock, it finishes before the event; if it was queued, it sees the terminal
// state and does not consume a record number after the event.
func TestDriverTerminalTickOrdersQueuedSeal(t *testing.T) {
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
	replied := receive(t, "confirmation", b, now, one(t, "start", started))
	receive(t, "reply", a, now, one(t, "confirmation", replied))

	before, err := a.NextSequence()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		which string
		event DriverEvent
		err   error
	}
	results := make(chan result, 2)
	sealDone := make(chan struct{})
	tickDone := make(chan struct{})

	a.sealMu.Lock()
	go func() {
		_, err := a.Seal([]byte("message"))
		results <- result{which: "seal", err: err}
		close(sealDone)
	}()
	if !waitForDriverCallOrDone("Seal", sealDone) {
		a.sealMu.Unlock()
		t.Fatal("Seal returned instead of waiting for sealMu")
	}
	go func() {
		out, err := a.Tick(now.Add(testTimeout))
		results <- result{which: "tick", event: out.Event, err: err}
		close(tickDone)
	}()
	if !waitForDriverCallOrDone("Tick", tickDone) {
		a.sealMu.Unlock()
		t.Fatal("terminal Tick returned while a seal could still run")
	}
	a.sealMu.Unlock()

	first, second := <-results, <-results
	var seal, tick result
	if first.which == "seal" {
		seal, tick = first, second
	} else {
		tick, seal = first, second
	}
	if tick.which != "tick" || tick.err != nil || tick.event != DriverRebuildRequired {
		t.Fatalf("Tick = %v, %v; want DriverRebuildRequired", tick.event, tick.err)
	}
	after, err := a.NextSequence()
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case seal.err == nil && after == before+1:
		// Seal won sealMu and completed before the terminal transition.
	case errors.Is(seal.err, ErrRebuildRequired) && after == before:
		// Tick won sealMu and the queued Seal observed the transition.
	default:
		t.Fatalf("Seal around terminal event = %v, sequence %d to %d", seal.err, before, after)
	}
}

// The second usability check belongs after sealMu. Hold the lock until a
// sealing call is queued, make the same terminal state transition Tick makes,
// and then release it: neither public application sealing nor the Link's
// internal sealing path may enter the Channel or consume a sequence number.
func TestDriverQueuedSealsObserveTerminalState(t *testing.T) {
	for _, test := range []struct {
		name string
		seal func(*Driver) error
	}{
		{"Seal", func(d *Driver) error { _, err := d.Seal([]byte("message")); return err }},
		{"sealInner", func(d *Driver) error { _, err := d.sealInner(driverEcho, []byte("echo")); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _ := testDrivers(t)
			before, err := a.NextSequence()
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			done := make(chan struct{})
			a.sealMu.Lock()
			go func() {
				result <- test.seal(a)
				close(done)
			}()
			if !waitForDriverCallOrDone(test.name, done) {
				a.sealMu.Unlock()
				t.Fatalf("%s returned instead of waiting for sealMu", test.name)
			}
			a.failed.Store(true)
			a.sealMu.Unlock()
			if err := <-result; !errors.Is(err, ErrRebuildRequired) {
				t.Fatalf("queued %s = %v; want ErrRebuildRequired", test.name, err)
			}
			after, err := a.NextSequence()
			if err != nil {
				t.Fatal(err)
			}
			if after != before {
				t.Fatalf("queued %s advanced the sequence from %d to %d", test.name, before, after)
			}
		})
	}
}
