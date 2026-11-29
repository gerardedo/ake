// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// waitForDriverCall returns once a goroutine is inside the named Driver
// method and waiting for a mutex. The runtime's own account of its
// goroutines is the only place that shows it. It reports false if none came
// to wait; it does not fail the test itself, because its caller holds the
// Driver's lock, which the test's cleanup needs.
func waitForDriverCall(method string) bool {
	return waitForDriverCallOrDone(method, nil)
}

// waitForDriverCallOrDone is waitForDriverCall with a result signal for a
// mutant or regression that returns instead of waiting. A nil done has the
// original behaviour.
func waitForDriverCallOrDone(method string, done <-chan struct{}) bool {
	frame := "record.(*Driver)." + method + "("
	buf := make([]byte, 1<<20)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); runtime.Gosched() {
		if done != nil {
			select {
			case <-done:
				return false
			default:
			}
		}
		stacks := string(buf[:runtime.Stack(buf, true)])
		for _, goroutine := range strings.Split(stacks, "\n\n") {
			header, _, _ := strings.Cut(goroutine, "\n")
			if strings.Contains(goroutine, frame) &&
				(strings.Contains(header, "[sync.Mutex.Lock") || strings.Contains(header, "[semacquire")) {
				return true
			}
		}
	}
	return false
}

// A call that was waiting for the Driver when Zero closed it returns
// ErrClosed as its error, with an empty output, like a call made after Zero.
// It does not go on to the zeroed Channel and report what that says in its
// output or as another error.
//
// The test holds the Driver's lock itself, so that the call under test gets
// past its first look at the Driver and then waits. Zero marks the Driver
// closed before it waits for the same lock, so once that mark is set the lock
// is released, and the call finds the Driver closed whichever of the two
// takes the lock first.
func TestDriverCallWaitingAcrossZeroReturnsErrClosed(t *testing.T) {
	now := driverEpochStart
	for _, tc := range []struct {
		method    string
		initiator bool
		// frame is whether the call takes a data record the peer sealed.
		frame bool
		call  func(d *Driver, frame []byte) (DriverOutput, error)
	}{
		{"Receive", false, true, func(d *Driver, frame []byte) (DriverOutput, error) { return d.Receive(now, frame) }},
		{"Receive", true, true, func(d *Driver, frame []byte) (DriverOutput, error) { return d.Receive(now, frame) }},
		{"Tick", false, false, func(d *Driver, _ []byte) (DriverOutput, error) { return d.Tick(now) }},
		{"Tick", true, false, func(d *Driver, _ []byte) (DriverOutput, error) { return d.Tick(now) }},
		// A nil Session: a call that reached the Channel would be refused for
		// that, with an error that is not ErrClosed.
		{"StartRekey", true, false, func(d *Driver, _ []byte) (DriverOutput, error) { return d.StartRekey(now, nil) }},
		{"AddHandshake", false, false, func(d *Driver, _ []byte) (DriverOutput, error) { return d.AddHandshake(now, nil) }},
	} {
		name := tc.method + " on the responder"
		if tc.initiator {
			name = tc.method + " on the initiator"
		}
		t.Run(name, func(t *testing.T) {
			a, b := testDrivers(t)
			d, peer := b, a
			if tc.initiator {
				d, peer = a, b
			}
			var frame []byte
			if tc.frame {
				var err error
				if frame, err = peer.Seal([]byte("in flight")); err != nil {
					t.Fatal(err)
				}
			}
			type result struct {
				out DriverOutput
				err error
			}
			done := make(chan result, 1)
			zeroed := make(chan struct{})

			d.mu.Lock()
			go func() {
				out, err := tc.call(d, frame)
				done <- result{out, err}
			}()
			if !waitForDriverCall(tc.method) {
				d.mu.Unlock()
				t.Fatalf("no goroutine came to wait for the lock in Driver.%s", tc.method)
			}
			go func() {
				d.Zero()
				close(zeroed)
			}()
			for !d.closed.Load() {
				runtime.Gosched()
			}
			d.mu.Unlock()

			got := <-done
			<-zeroed
			if !errors.Is(got.err, ErrClosed) {
				t.Fatalf("%s that waited across Zero = %+v, %v; want ErrClosed as the error", tc.method, got.out, got.err)
			}
			out := got.out
			if out.Plaintext != nil || out.Delivered || out.Send != nil || out.Event != DriverNoEvent ||
				out.Dropped != nil || out.Opened || out.Lost != 0 || out.LossUnknown || out.LossAnomaly {
				t.Fatalf("%s that waited across Zero returned an output with ErrClosed: %+v", tc.method, out)
			}
		})
	}
}
