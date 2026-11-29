// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// callConcurrently runs call from n goroutines released together and returns
// their errors.
func callConcurrently(n int, call func() error) []error {
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = call()
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

// requireOneWinner requires exactly one nil among errs and every other error
// to match one of refused.
func requireOneWinner(t *testing.T, what string, errs []error, refused ...error) {
	t.Helper()
	winners := 0
	for _, err := range errs {
		if err == nil {
			winners++
			continue
		}
		documented := false
		for _, want := range refused {
			documented = documented || errors.Is(err, want)
		}
		if !documented {
			t.Fatalf("%s: undocumented result %v", what, err)
		}
	}
	if winners != 1 {
		t.Fatalf("%s: %d calls succeeded, want exactly one (%v)", what, winners, errs)
	}
}

// Every rekey call may be made from several goroutines at once, together
// with Seal and Open. Each call is atomic: of several identical concurrent
// calls that can only happen once, exactly one succeeds and the others get a
// documented refusal; repeatable calls all return the same answer; and the
// pair converges on every epoch.
func TestRekeyCallsAreSafeAndAtomicUnderConcurrency(t *testing.T) {
	const (
		callers = 6
		rounds  = 12
	)
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})

	// Ordinary traffic in both directions for the whole test. A record sealed
	// under an epoch its receiver has since left is refused with ErrEpoch.
	//
	// Each direction is a transport that delivers in order: sealing a record
	// and opening it happen under that direction's lock, here and for the
	// records of the procedure below. Without it the traffic could open more
	// than a replay window of later records between the sealing and the
	// opening of one of those, which would then be refused as too old. The
	// rekey calls take no such lock and run beside the traffic.
	var toB, toA sync.Mutex
	deliver := func(order *sync.Mutex, from, to *Channel, plaintext string) error {
		order.Lock()
		defer order.Unlock()
		wire, err := from.Seal([]byte(plaintext), nil)
		if err != nil {
			return err
		}
		_, err = to.Open(wire, nil)
		return err
	}
	var stop atomic.Bool
	var traffic sync.WaitGroup
	trafficErr := make(chan error, 2)
	for _, direction := range []struct {
		order    *sync.Mutex
		from, to *Channel
	}{{&toB, a, b}, {&toA, b, a}} {
		traffic.Add(1)
		go func() {
			defer traffic.Done()
			for !stop.Load() {
				if err := deliver(direction.order, direction.from, direction.to, "traffic"); err != nil && !errors.Is(err, ErrEpoch) {
					trafficErr <- err
					return
				}
			}
		}()
	}
	defer func() {
		stop.Store(true)
		traffic.Wait()
		select {
		case err := <-trafficErr:
			t.Errorf("traffic beside the rekey calls: %v", err)
		default:
		}
	}()

	for round := range rounds {
		epoch := uint32(round + 1)
		freshA, freshB := testSessions(t)

		// One Session stages once: the other callers find the transition
		// staged or the Session consumed.
		var confirmation RekeyConfirmation
		var staged sync.Mutex
		requireOneWinner(t, "StageRekey", callConcurrently(callers, func() error {
			value, err := a.StageRekey(freshA)
			if err == nil {
				staged.Lock()
				confirmation = value
				staged.Unlock()
			}
			return err
		}), ErrRekeyState, ake.ErrSessionClosed)
		requireOneWinner(t, "AddRekeyCandidate", callConcurrently(callers, func() error {
			return b.AddRekeyCandidate(freshB)
		}), ake.ErrSessionClosed)
		if got := len(b.candidates); got != 1 {
			t.Fatalf("round %d: %d candidates after one handshake", round, got)
		}

		// Accepting and verifying are repeatable: every caller gets the same
		// answer.
		replies := make([]RekeyConfirmation, callers)
		var next atomic.Int32
		for _, err := range callConcurrently(callers, func() error {
			reply, err := b.AcceptRekeyConfirmation(confirmation)
			replies[next.Add(1)-1] = reply
			return err
		}) {
			if err != nil {
				t.Fatalf("round %d: concurrent AcceptRekeyConfirmation = %v", round, err)
			}
		}
		for _, reply := range replies {
			if reply != replies[0] || reply == (RekeyConfirmation{}) {
				t.Fatalf("round %d: concurrent AcceptRekeyConfirmation returned different replies", round)
			}
		}
		for _, err := range callConcurrently(callers, func() error {
			return a.VerifyRekeyConfirmation(replies[0])
		}) {
			if err != nil {
				t.Fatalf("round %d: concurrent VerifyRekeyConfirmation = %v", round, err)
			}
		}

		// One authorization activates once.
		requireOneWinner(t, "initiator ActivateRekey", callConcurrently(callers, func() error {
			_, err := a.ActivateRekey()
			return err
		}), ErrRekeyState)
		if err := deliver(&toB, a, b, "staged-epoch record"); err != nil {
			t.Fatalf("round %d: staged-epoch record to the responder: %v", round, err)
		}
		requireOneWinner(t, "responder ActivateRekey", callConcurrently(callers, func() error {
			_, err := b.ActivateRekey()
			return err
		}), ErrRekeyState)
		// Nothing is left to abort on either side.
		for _, c := range []*Channel{a, b} {
			for _, err := range callConcurrently(callers, c.AbortRekey) {
				if !errors.Is(err, ErrRekeyState) {
					t.Fatalf("round %d: AbortRekey after activation = %v, want ErrRekeyState", round, err)
				}
			}
		}

		if err := deliver(&toB, a, b, "to responder"); err != nil {
			t.Fatalf("round %d: record to the responder on the new epoch: %v", round, err)
		}
		if err := deliver(&toA, b, a, "to initiator"); err != nil {
			t.Fatalf("round %d: record to the initiator on the new epoch: %v", round, err)
		}
		for name, c := range map[string]*Channel{"initiator": a, "responder": b} {
			sendEpoch, err := c.Epoch()
			if err != nil {
				t.Fatal(err)
			}
			receiveEpoch, err := c.ReceiveEpoch()
			if err != nil {
				t.Fatal(err)
			}
			if sendEpoch != epoch || receiveEpoch != epoch {
				t.Fatalf("round %d: %s on send epoch %d, receive epoch %d; want %d", round, name, sendEpoch, receiveEpoch, epoch)
			}
		}
	}
}

// Competing AbortRekey and ActivateRekey calls on the initiator resolve to
// exactly one outcome: the attempt is either withdrawn or activated, never
// both and never neither.
func TestConcurrentAbortAndActivateResolveToOneOutcome(t *testing.T) {
	for range 40 {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		stageRekeyPair(t, a, b, freshA, freshB)

		var activateErr, abortErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, activateErr = a.ActivateRekey()
		}()
		go func() {
			defer wg.Done()
			<-start
			abortErr = a.AbortRekey()
		}()
		close(start)
		wg.Wait()

		epoch, err := a.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case activateErr == nil && errors.Is(abortErr, ErrRekeyState):
			if epoch != 1 {
				t.Fatalf("activation won but the sending epoch is %d", epoch)
			}
		case abortErr == nil && errors.Is(activateErr, ErrRekeyState):
			if epoch != 0 || a.pendingSendLive || a.pendingRecv != nil {
				t.Fatalf("abort won but the initiator is on epoch %d with a transition staged", epoch)
			}
		default:
			t.Fatalf("ActivateRekey = %v and AbortRekey = %v; want exactly one to succeed", activateErr, abortErr)
		}
	}
}

// VerifyRekeyConfirmation and AbortRekey on the initiator, called at once,
// take effect one after the other: the reply is verified against the staged
// transition before it is withdrawn, or finds nothing staged after it, and
// the withdrawal succeeds either way and leaves no authorization behind.
func TestConcurrentVerifyAndAbortTakeEffectInOneOrder(t *testing.T) {
	for range 40 {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		freshA, freshB := testSessions(t)
		confirmation, err := a.StageRekey(freshA)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.AddRekeyCandidate(freshB); err != nil {
			t.Fatal(err)
		}
		reply, err := b.AcceptRekeyConfirmation(confirmation)
		if err != nil {
			t.Fatal(err)
		}

		var verifyErr, abortErr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			verifyErr = a.VerifyRekeyConfirmation(reply)
		}()
		go func() {
			defer wg.Done()
			<-start
			abortErr = a.AbortRekey()
		}()
		close(start)
		wg.Wait()

		if abortErr != nil {
			t.Fatalf("AbortRekey beside VerifyRekeyConfirmation = %v, want nil", abortErr)
		}
		if verifyErr != nil && !errors.Is(verifyErr, ErrRekeyState) {
			t.Fatalf("VerifyRekeyConfirmation beside AbortRekey = %v, want nil or ErrRekeyState", verifyErr)
		}
		if a.pendingSendLive || a.pendingRecv != nil || a.peerConfirmationVerified {
			t.Fatal("the initiator holds a staged transition or an authorization after AbortRekey")
		}
	}
}
