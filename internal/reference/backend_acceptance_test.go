// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// This file is the checklist an integrator runs against a storage adapter
// of their own, shown here run against the reference's in-memory backends.
// Each check goes through the interface the library calls,
// ake.OneTimePreKeyStore or ake.StatementBackend, and through the few
// operations of the adapter that the interface does not have, which the
// adapter under test supplies as functions. A port runs the two checks
// with a constructor of its own adapter, in place of the ones
// TestBackendAcceptanceChecklist passes, each returning an adapter over a
// fresh database. The checks cover what one process can observe, and no
// more. Whether the guarantees also hold across a crash, a replica, a
// snapshot and a backup is a property of the storage system, which these
// checks do not test; it is checked against the storage system itself.

// oneTimePreKeyAdapter is what the one-time prekey checks need of an
// adapter.
type oneTimePreKeyAdapter struct {
	// store is the adapter as Accept calls it.
	store ake.OneTimePreKeyStore
	// keys are four or more stored one-time prekeys of one signed-prekey
	// epoch, as Lookup returns them.
	keys []ake.OneTimePreKey
	// retireEpoch retires the epoch of keys, as the adapter's
	// prekey.Backend.Retire does when prekey.Manager.RetirePrevious calls it.
	retireEpoch func() error
	// snapshot copies the adapter's private one-time prekey records as a
	// backup would. The function it returns writes that copy back, as a
	// restore of the backup does, and leaves the tombstones as they are.
	snapshot func() (restore func())
	// takeLosingReply makes one take of key that commits and whose reply
	// is then lost, through the adapter's own fault injection, such as a
	// connection that closes after the commit, and returns the error the
	// caller sees in place of the pair. Whatever pair the take made is the
	// adapter's to clear.
	takeLosingReply func(key ake.OneTimePreKey) error
	// takeHeld makes one take of key and calls held once the take has
	// committed, before the adapter hands its pair to the caller, as a
	// reply in transit is held, and returns what the take returns once
	// held has returned. The checks retire the epoch while held waits, so
	// the adapter calls it where the take holds nothing that a retirement
	// waits for, such as a lock or an open transaction. The check fails
	// where the take or the retirement has not finished a minute after the
	// take began.
	takeHeld func(ctx context.Context, key ake.OneTimePreKey, held func()) (*ake.OneTimePreKeyPair, error)
}

// statementBackendAdapter is what the statement checks need of an adapter.
type statementBackendAdapter struct {
	// backend is the adapter as the statement service calls it, over an
	// empty database.
	backend ake.StatementBackend
	// held returns the buffer in which the adapter keeps the current
	// private state of key in the process, the very slice and not a copy,
	// so that a check can see a superseded state cleared. An adapter that
	// keeps the state only in its database, and no buffer of it in the
	// process, leaves held nil or has it return nil. The checks then want
	// the copy of the state it lent to an update, and the outputs of an
	// update that failed, cleared, and check nothing it keeps: that the
	// database leaves no readable copy of a superseded row is a property
	// of the storage system, which these checks do not test.
	held func(key ake.StatementKeyID) ake.StatementPrivateState
}

func TestBackendAcceptanceChecklist(t *testing.T) {
	t.Run("one-time prekeys", func(t *testing.T) {
		checkOneTimePreKeyAdapter(t, newReferenceOneTimePreKeyAdapter)
	})
	t.Run("statements", func(t *testing.T) {
		checkStatementBackendAdapter(t, newReferenceStatementBackendAdapter)
	})
	t.Run("statements, with no buffer in the process", func(t *testing.T) {
		// The same backend is checked here as an adapter that keeps no
		// buffer of the state in the process.
		checkStatementBackendAdapter(t, func(t *testing.T) statementBackendAdapter {
			a := newReferenceStatementBackendAdapter(t)
			a.held = nil
			return a
		})
	})
}

func checkOneTimePreKeyAdapter(t *testing.T, newAdapter func(t *testing.T) oneTimePreKeyAdapter) {
	ctx := context.Background()
	take := func(t *testing.T, a oneTimePreKeyAdapter, ctx context.Context, key ake.OneTimePreKey) (*ake.OneTimePreKeyPair, error) {
		t.Helper()
		pair, err := a.store.TakeAndTombstone(ctx, key.ID, key.Digest())
		if err == nil && pair == nil {
			t.Fatal("TakeAndTombstone returned neither a pair nor an error")
		}
		if err != nil && pair != nil {
			pair.Zero()
			t.Fatalf("TakeAndTombstone returned a pair together with %v", err)
		}
		return pair, err
	}
	unavailable := func(t *testing.T, a oneTimePreKeyAdapter, key ake.OneTimePreKey, after string) {
		t.Helper()
		if _, err := a.store.Lookup(ctx, key.ID); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Fatalf("Lookup %s = %v, want ake.ErrOneTimePreKeyUnavailable", after, err)
		}
		if pair, err := take(t, a, ctx, key); !errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			if pair != nil {
				pair.Zero()
			}
			t.Fatalf("TakeAndTombstone %s = %v, want ake.ErrOneTimePreKeyUnavailable", after, err)
		}
	}

	t.Run("one take of a key wins", func(t *testing.T) {
		a := newAdapter(t)
		const callers = 32
		pairs := make([]*ake.OneTimePreKeyPair, callers)
		errs := make([]error, callers)
		start := make(chan struct{})
		var takers sync.WaitGroup
		for i := range callers {
			takers.Add(1)
			go func() {
				defer takers.Done()
				<-start
				pairs[i], errs[i] = a.store.TakeAndTombstone(ctx, a.keys[0].ID, a.keys[0].Digest())
			}()
		}
		close(start)
		takers.Wait()
		won := 0
		for i := range callers {
			switch {
			case errs[i] == nil && pairs[i] != nil:
				won++
				if pairs[i].ID() != a.keys[0].ID {
					t.Errorf("the winning take returned the pair of %s", pairs[i].ID())
				}
				pairs[i].Zero()
			case pairs[i] != nil:
				pairs[i].Zero()
				t.Errorf("a take returned a pair together with %v", errs[i])
			case !errors.Is(errs[i], ake.ErrOneTimePreKeyUnavailable):
				t.Errorf("a take that lost = %v, want ake.ErrOneTimePreKeyUnavailable", errs[i])
			}
		}
		if won != 1 {
			t.Fatalf("%d of %d concurrent takes of one key returned the pair, want 1", won, callers)
		}
		unavailable(t, a, a.keys[0], "after the winning take")
	})

	t.Run("a take whose reply was lost has committed", func(t *testing.T) {
		// The caller sees an error where the take committed. It cannot tell
		// that from a take that failed before it committed, and its retry
		// of the same take must find the key gone, not get the pair again.
		// The error it saw must not say that the key was unavailable to
		// it: the key was there, and this take consumed it.
		a := newAdapter(t)
		err := a.takeLosingReply(a.keys[1])
		if err == nil || errors.Is(err, ake.ErrOneTimePreKeyUnavailable) {
			t.Fatalf("a take whose reply was lost reports %v to its caller, want an error that does not wrap ake.ErrOneTimePreKeyUnavailable", err)
		}
		unavailable(t, a, a.keys[1], "retried after a lost reply")
	})

	t.Run("retirement is ordered with consumption", func(t *testing.T) {
		a := newAdapter(t)
		pair, err := take(t, a, ctx, a.keys[2])
		if err != nil {
			t.Fatalf("a take before retirement = %v", err)
		}
		pair.Zero()
		if err := a.retireEpoch(); err != nil {
			t.Fatal(err)
		}
		unavailable(t, a, a.keys[3], "of a key whose epoch retired")
		unavailable(t, a, a.keys[2], "of a key taken before retirement")
	})

	t.Run("a take that overlaps retirement", func(t *testing.T) {
		// One take commits and is held (takeHeld) before it hands its pair
		// to the caller, and the epoch retires while it is held, so in every
		// run a take that committed has not yet handed its pair to the
		// caller for the whole retirement. That is the overlap this check
		// makes certain. It holds no take inside the adapter's storage
		// operation: the takes of the other keys start with the retirement,
		// through one gate, and whether one of them runs its operation while
		// the retirement runs is left to the run, which logs how many
		// returned a pair. Each either commits first and returns its pair
		// or finds the key unavailable. Every pair returned must keep its
		// private keys, for the caller owns it, and the held take must
		// return one: a run in which it did not was no overlap, and fails.
		// After all of them, no key is available.
		a := newAdapter(t)
		committed, release := make(chan struct{}), make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(release) })
		type result struct {
			pair *ake.OneTimePreKeyPair
			err  error
		}
		heldTake := make(chan result, 1)
		retired := make(chan error, 1)
		retiring := false
		var takers sync.WaitGroup
		// settle releases held and waits, for at most a minute, for the
		// held take, the retirement and the other takes to return, so that
		// a failure does not leave them running into the cleanup that
		// closes the party; one still blocked after that minute can.
		settle := func(heldReturned bool) {
			releaseOnce()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if !heldReturned {
					if r := <-heldTake; r.pair != nil {
						r.pair.Zero()
					}
				}
				if retiring {
					<-retired
				}
				takers.Wait()
			}()
			select {
			case <-done:
			case <-time.After(time.Minute):
			}
		}
		go func() {
			pair, err := a.takeHeld(ctx, a.keys[0], func() {
				close(committed)
				<-release
			})
			heldTake <- result{pair, err}
		}()
		// The held take waits for the retirement through held alone, so a
		// run that takes longer than this waits on something else, such as
		// a retirement that waits for the held take.
		timeout := time.After(time.Minute)
		select {
		case <-committed:
		case r := <-heldTake:
			if r.pair != nil {
				r.pair.Zero()
			}
			t.Fatalf("the held take returned (%v) without calling held, so no take was in flight while the epoch retired", r.err)
		case <-timeout:
			settle(false)
			t.Fatal("takeHeld neither called held nor returned within a minute: the take waits on something that does not come")
		}

		gate := make(chan struct{})
		retiring = true
		go func() {
			<-gate
			retired <- a.retireEpoch()
		}()
		others := a.keys[1:]
		pairs := make([]*ake.OneTimePreKeyPair, len(others))
		errs := make([]error, len(others))
		for i, key := range others {
			takers.Go(func() {
				<-gate
				pairs[i], errs[i] = a.store.TakeAndTombstone(ctx, key.ID, key.Digest())
			})
		}
		close(gate)
		var retireErr error
		select {
		case retireErr = <-retired:
			retiring = false
		case <-timeout:
			settle(false)
			t.Fatal("the epoch had not retired a minute after the held take began, while held waited: takeHeld likely calls held under a lock or in an open transaction that the retirement waits for")
		}
		releaseOnce()
		var held result
		select {
		case held = <-heldTake:
		case <-timeout:
			settle(false)
			t.Fatal("takeHeld had not returned a minute after it began, though held had been released")
		}
		takers.Wait()

		// intact checks that a pair a take returned keeps its private keys,
		// and clears and zeroes it.
		intact := func(pair *ake.OneTimePreKeyPair, which string) {
			x25519, seed, err := pair.Private()
			clear(x25519[:])
			clear(seed)
			pair.Zero()
			if err != nil {
				t.Errorf("the pair returned by %s does not keep its private keys after the retirement: %v", which, err)
			}
		}
		switch {
		case held.err == nil && held.pair != nil:
			if held.pair.ID() != a.keys[0].ID {
				t.Errorf("the held take returned the pair of %s", held.pair.ID())
			}
			intact(held.pair, "the take held while the epoch retired")
		case held.pair != nil:
			held.pair.Zero()
			t.Errorf("the held take returned a pair together with %v", held.err)
		default:
			t.Errorf("the take held while the epoch retired = %v, want its pair: it committed before the retirement began", held.err)
		}
		returned := 0
		for i := range others {
			switch {
			case errs[i] == nil && pairs[i] != nil:
				returned++
				intact(pairs[i], "a take that started with the retirement")
			case pairs[i] != nil:
				pairs[i].Zero()
				t.Errorf("a take returned a pair together with %v", errs[i])
			case !errors.Is(errs[i], ake.ErrOneTimePreKeyUnavailable):
				t.Errorf("a take that overlapped retirement = %v, want the pair or ake.ErrOneTimePreKeyUnavailable", errs[i])
			}
		}
		t.Logf("%d of the %d takes that started with the retirement returned a pair", returned, len(others))
		if retireErr != nil {
			t.Fatal(retireErr)
		}
		for _, key := range a.keys {
			unavailable(t, a, key, "after a retirement that takes overlapped")
		}
	})

	t.Run("a stale restore does not bring a taken key back", func(t *testing.T) {
		a := newAdapter(t)
		restore := a.snapshot()
		pair, err := take(t, a, ctx, a.keys[0])
		if err != nil {
			t.Fatal(err)
		}
		pair.Zero()
		restore()
		unavailable(t, a, a.keys[0], "after a restore from before the take")
	})

	t.Run("a take with a context already done", func(t *testing.T) {
		a := newAdapter(t)
		done, cancel := context.WithCancel(ctx)
		cancel()
		// Either it stops before it commits, returns the context's error and
		// leaves the key to a later take, or it commits and returns the pair.
		pair, err := take(t, a, done, a.keys[0])
		switch {
		case err == nil:
			pair.Zero()
			unavailable(t, a, a.keys[0], "after a take that committed with a done context")
		case errors.Is(err, context.Canceled):
			later, err := take(t, a, ctx, a.keys[0])
			if err != nil {
				t.Fatalf("a take after one refused for its done context = %v, want the pair", err)
			}
			later.Zero()
		default:
			t.Fatalf("a take with a done context = %v, want the pair or an error that wraps context.Canceled", err)
		}
	})
}

func checkStatementBackendAdapter(t *testing.T, newAdapter func(t *testing.T) statementBackendAdapter) {
	ctx := context.Background()
	key := statementTestKey(40)
	creation := statementTestCreation(40)
	active := func(t *testing.T, state string) statementBackendAdapter {
		t.Helper()
		a := newAdapter(t)
		if err := a.backend.Stage(ctx, key, creation, ake.StatementPrivateState(state)); err != nil {
			t.Fatal(err)
		}
		if err := a.backend.Activate(ctx, key, creation); err != nil {
			t.Fatal(err)
		}
		return a
	}
	// current returns the state the backend lends to the next update,
	// through a Transact whose update fails and so commits nothing.
	current := func(t *testing.T, b ake.StatementBackend) string {
		t.Helper()
		var seen string
		read := errors.New("checklist: read only")
		if _, err := b.Transact(ctx, key, statementTestOperation(99), ake.StatementDigest{99}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			seen = string(state)
			return nil, nil, read
		}); !errors.Is(err, read) {
			t.Fatalf("reading the current state through a failed update = %v", err)
		}
		return seen
	}
	never := func(t *testing.T) ake.StatementStateUpdate {
		return func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			t.Error("the backend invoked update")
			return nil, nil, errors.New("checklist: update invoked")
		}
	}
	// cleared reports whether every byte of b is zero.
	cleared := func(b []byte) bool { return len(bytes.Trim(b, "\x00")) == 0 }
	// sameBuffer reports whether a and b begin at the same byte.
	sameBuffer := func(a, b []byte) bool { return len(a) > 0 && len(b) > 0 && &a[0] == &b[0] }
	// kept returns the buffer in which a keeps the state of key, or nil
	// where it keeps none in the process.
	kept := func(a statementBackendAdapter) ake.StatementPrivateState {
		if a.held == nil {
			return nil
		}
		return a.held(key)
	}

	t.Run("an exact retry returns the committed receipt", func(t *testing.T) {
		// This is also the recovery of a committed operation whose reply was
		// lost: the retry finds it committed and invokes no update.
		b := active(t, "state 0").backend
		first, err := b.Transact(ctx, key, statementTestOperation(1), ake.StatementDigest{1}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return ake.StatementPrivateState("state 1"), []byte("receipt 1"), nil
		})
		if err != nil || string(first) != "receipt 1" {
			t.Fatalf("Transact = %q, %v", first, err)
		}
		retry, err := b.Transact(ctx, key, statementTestOperation(1), ake.StatementDigest{1}, never(t))
		if err != nil || string(retry) != "receipt 1" {
			t.Fatalf("exact retry = %q, %v; want the committed receipt", retry, err)
		}
		if got := current(t, b); got != "state 1" {
			t.Fatalf("state after the retry = %q, want the committed one", got)
		}
	})

	t.Run("another request under one operation id is a conflict", func(t *testing.T) {
		b := active(t, "state 0").backend
		if _, err := b.Transact(ctx, key, statementTestOperation(2), ake.StatementDigest{2}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return ake.StatementPrivateState("state 1"), []byte("receipt 2"), nil
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Transact(ctx, key, statementTestOperation(2), ake.StatementDigest{3}, never(t)); !errors.Is(err, ake.ErrStatementConflict) {
			t.Fatalf("another request under one operation id = %v, want ake.ErrStatementConflict", err)
		}
	})

	t.Run("outputs that share storage are committed whole", func(t *testing.T) {
		b := active(t, "shared state and receipt").backend
		receipt, err := b.Transact(ctx, key, statementTestOperation(4), ake.StatementDigest{4}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return state, state, nil
		})
		if err != nil || string(receipt) != "shared state and receipt" {
			t.Fatalf("Transact with one buffer for both outputs = %q, %v", receipt, err)
		}
		if got := current(t, b); got != "shared state and receipt" {
			t.Fatalf("committed state = %q, want the callback's output", got)
		}
	})

	t.Run("a failed update changes nothing", func(t *testing.T) {
		b := active(t, "authoritative state").backend
		failed := errors.New("checklist: update failed")
		if _, err := b.Transact(ctx, key, statementTestOperation(5), ake.StatementDigest{5}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			state[0] ^= 0xff
			return state, state, failed
		}); !errors.Is(err, failed) {
			t.Fatalf("failed update = %v, want its error", err)
		}
		if got := current(t, b); got != "authoritative state" {
			t.Fatalf("state after a failed update = %q", got)
		}
		if retry, err := b.Transact(ctx, key, statementTestOperation(5), ake.StatementDigest{5}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return ake.StatementPrivateState("state 5"), []byte("receipt 5"), nil
		}); err != nil || !bytes.Equal(retry, []byte("receipt 5")) {
			t.Fatalf("the operation after its failed update = %q, %v; want it to run", retry, err)
		}
	})

	t.Run("a failed update leaves no copy of its loan or its outputs", func(t *testing.T) {
		// The outputs of a failed update are the backend's once update has
		// returned, and are secret: it clears them. The state it lent is a
		// copy it clears too, unless it lent the buffer it keeps, which
		// stays current.
		a := active(t, "authoritative state")
		failed := errors.New("checklist: update failed")
		var loan, next ake.StatementPrivateState
		var receipt []byte
		if _, err := a.backend.Transact(ctx, key, statementTestOperation(8), ake.StatementDigest{8}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			loan = state
			next, receipt = ake.StatementPrivateState("abandoned state"), []byte("abandoned receipt")
			return next, receipt, failed
		}); !errors.Is(err, failed) {
			t.Fatalf("failed update = %v, want its error", err)
		}
		if !cleared(next) || !cleared(receipt) {
			t.Error("the backend left the outputs of a failed update readable")
		}
		if !cleared(loan) && !sameBuffer(loan, kept(a)) {
			t.Error("the backend left readable the copy of the state it lent to a failed update")
		}
		if got := current(t, a.backend); got != "authoritative state" {
			t.Fatalf("state after a failed update = %q", got)
		}
	})

	t.Run("a commit leaves no copy of the loan or the superseded state", func(t *testing.T) {
		// After a commit the state the backend lent and the state it kept
		// before are both superseded: it clears every buffer that held
		// either, unless it wrote the successor into that same buffer. That
		// holds too for an update that returns the loan itself as both
		// outputs: the backend commits the bytes, and keeps no other copy
		// of the loan. The receipt it returns is the caller's and shares no
		// buffer with what it keeps: a write to it changes neither the
		// current state nor the receipt of an exact retry. The checks see a
		// receipt that starts in the kept buffer and a write through the
		// receipt's own length; a receipt that reaches the kept state only
		// through its spare capacity, or an alias that only a retry
		// returns, is outside what they observe. Where the adapter keeps no
		// buffer in the process (held), the checks of that buffer are left
		// out.
		a := active(t, "state 0")
		commit := func(operation byte, before, after, wantReceipt string, update ake.StatementStateUpdate) {
			t.Helper()
			superseded := kept(a)
			if superseded != nil && !bytes.Equal(superseded, []byte(before)) {
				t.Fatalf("held returns %q for the active state %q", superseded, before)
			}
			var loan ake.StatementPrivateState
			receipt, err := a.backend.Transact(ctx, key, statementTestOperation(operation), ake.StatementDigest{operation}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
				loan = state
				return update(state)
			})
			if err != nil || string(receipt) != wantReceipt {
				t.Fatalf("Transact = %q, %v; want %q", receipt, err, wantReceipt)
			}
			now := kept(a)
			if now != nil && !bytes.Equal(now, []byte(after)) {
				t.Fatalf("after the commit the backend keeps %q, want the committed state %q", now, after)
			}
			if superseded != nil && !cleared(superseded) && !sameBuffer(superseded, now) {
				t.Errorf("operation %d: the backend left the superseded state readable", operation)
			}
			if !cleared(loan) && !sameBuffer(loan, now) {
				t.Errorf("operation %d: the backend left readable the copy of the state it lent to an update that committed", operation)
			}
			if sameBuffer(receipt, now) {
				t.Errorf("operation %d: the receipt the backend returned is the buffer in which it keeps the state", operation)
			}
			// The receipt is the caller's: a write to it changes neither the
			// state the backend keeps nor the receipt an exact retry returns.
			for i := range receipt {
				receipt[i] ^= 0xff
			}
			if got := current(t, a.backend); got != after {
				t.Fatalf("operation %d: committed state after a write to the receipt = %q, want %q", operation, got, after)
			}
			if retry, err := a.backend.Transact(ctx, key, statementTestOperation(operation), ake.StatementDigest{operation}, never(t)); err != nil || string(retry) != wantReceipt {
				t.Fatalf("operation %d: exact retry after a write to the receipt = %q, %v; want %q", operation, retry, err, wantReceipt)
			}
		}
		commit(9, "state 0", "state 9", "receipt 9", func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return ake.StatementPrivateState("state 9"), []byte("receipt 9"), nil
		})
		commit(10, "state 9", "state 9", "state 9", func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return state, state, nil
		})
	})

	t.Run("a context done before the transaction commits nothing", func(t *testing.T) {
		b := active(t, "state 0").backend
		done, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := b.Transact(done, key, statementTestOperation(6), ake.StatementDigest{6}, never(t)); !errors.Is(err, context.Canceled) {
			t.Fatalf("Transact with a done context = %v, want context.Canceled", err)
		}
		if got := current(t, b); got != "state 0" {
			t.Fatalf("state after a canceled Transact = %q", got)
		}
	})

	t.Run("tombstones keep their creation id", func(t *testing.T) {
		other := statementTestCreation(41)
		b := newAdapter(t).backend
		if err := b.Retire(ctx, key); !errors.Is(err, ake.ErrStatementState) {
			t.Fatalf("Retire of an absent key = %v, want ake.ErrStatementState", err)
		}
		if err := b.Stage(ctx, key, creation, ake.StatementPrivateState("state")); err != nil {
			t.Fatal(err)
		}
		if err := b.Retire(ctx, key); !errors.Is(err, ake.ErrStatementState) {
			t.Fatalf("Retire of a staged key = %v, want ake.ErrStatementState", err)
		}
		if err := b.Discard(ctx, key, creation); err != nil {
			t.Fatal(err)
		}
		if err := b.Discard(ctx, key, creation); err != nil {
			t.Fatalf("exact Discard retry = %v", err)
		}
		if err := b.Discard(ctx, key, other); !errors.Is(err, ake.ErrStatementConflict) {
			t.Fatalf("Discard for another creation = %v, want ake.ErrStatementConflict", err)
		}
		if err := b.Stage(ctx, key, creation, ake.StatementPrivateState("state")); !errors.Is(err, ake.ErrStatementConflict) {
			t.Fatalf("Stage after Discard = %v, want ake.ErrStatementConflict", err)
		}

		r := active(t, "state").backend
		if err := r.Retire(ctx, key); err != nil {
			t.Fatal(err)
		}
		if err := r.Retire(ctx, key); err != nil {
			t.Fatalf("exact Retire retry = %v", err)
		}
		if _, err := r.Transact(ctx, key, statementTestOperation(7), ake.StatementDigest{7}, never(t)); !errors.Is(err, ake.ErrStatementState) {
			t.Fatalf("Transact after Retire = %v, want ake.ErrStatementState", err)
		}
		if err := r.Discard(ctx, key, creation); err != nil {
			t.Fatalf("Discard of the retired creation = %v", err)
		}
		if err := r.Discard(ctx, key, other); !errors.Is(err, ake.ErrStatementConflict) {
			t.Fatalf("Discard of another creation after Retire = %v, want ake.ErrStatementConflict", err)
		}
	})
}

// errChecklistReplyLost is the error the reference adapter gives the caller
// of a take whose reply it lost.
var errChecklistReplyLost = errors.New("checklist: the reply was lost")

// newReferenceOneTimePreKeyAdapter is the reference's own adapter: a Party's
// backend, which holds the one-time prekeys of the epoch it published.
func newReferenceOneTimePreKeyAdapter(t *testing.T) oneTimePreKeyAdapter {
	party := newTestParty(t, "receiver", NewDirectory())
	if err := party.Publish(4); err != nil {
		t.Fatal(err)
	}
	store := party.backend
	store.mu.Lock()
	ids := make([]ake.OneTimePreKeyID, 0, len(store.otks))
	for id := range store.otks {
		ids = append(ids, id)
	}
	store.mu.Unlock()
	keys := make([]ake.OneTimePreKey, 0, len(ids))
	for _, id := range ids {
		record, err := store.Lookup(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, record)
	}
	return oneTimePreKeyAdapter{
		store: store,
		keys:  keys,
		retireEpoch: func() error {
			// The published epoch becomes the grace epoch, which the
			// Manager then retires.
			if err := party.RotateSignedPreKey(); err != nil {
				return err
			}
			return party.DropPreviousSignedPreKey()
		},
		snapshot: func() func() {
			store.mu.Lock()
			defer store.mu.Unlock()
			type saved struct {
				epoch   ake.SignedPreKeyID
				private prekey.PrivateOneTimePreKey
			}
			var backup []saved
			for _, pair := range store.otks {
				x25519, seed, err := pair.Private()
				if err != nil {
					t.Fatal(err)
				}
				record := pair.Public()
				backup = append(backup, saved{record.SignedPreKeyID, prekey.PrivateOneTimePreKey{Record: record, X25519Private: x25519, MLKEMSeed: seed}})
			}
			return func() {
				store.mu.Lock()
				defer store.mu.Unlock()
				for i := range backup {
					s := &backup[i]
					epoch := store.epochs[s.epoch]
					if epoch == nil {
						continue
					}
					pair, err := restoreOneTimePreKey(store.identity, epoch.spk.Params(), epoch.bundle.SignedPreKey, &s.private)
					clear(s.private.X25519Private[:])
					clear(s.private.MLKEMSeed[:])
					if err != nil {
						t.Fatal(err)
					}
					if old := store.otks[s.private.Record.ID]; old != nil {
						old.Zero()
					}
					store.otks[s.private.Record.ID] = pair
					epoch.otks[s.private.Record.ID] = pair
				}
			}
		},
		takeLosingReply: func(key ake.OneTimePreKey) error {
			// An in-memory store has no connection to lose: the take runs
			// to its end, and the reply is lost after it, where a
			// connection would drop it. The pair it carried is cleared.
			pair, err := store.TakeAndTombstone(context.Background(), key.ID, key.Digest())
			if err != nil {
				return err
			}
			pair.Zero()
			return errChecklistReplyLost
		},
		takeHeld: func(ctx context.Context, key ake.OneTimePreKey, held func()) (*ake.OneTimePreKeyPair, error) {
			// The store commits a take and lets go of its lock before it
			// returns, so the take is held after that, with the pair in
			// hand and not yet handed to the caller.
			pair, err := store.TakeAndTombstone(ctx, key.ID, key.Digest())
			held()
			return pair, err
		},
	}
}

// newReferenceStatementBackendAdapter is the reference's statement backend,
// over an empty database.
func newReferenceStatementBackendAdapter(*testing.T) statementBackendAdapter {
	b := newStatementBackend()
	return statementBackendAdapter{
		backend: b,
		held: func(key ake.StatementKeyID) ake.StatementPrivateState {
			b.mu.Lock()
			defer b.mu.Unlock()
			if entry := b.entries[key]; entry != nil {
				return entry.state
			}
			return nil
		},
	}
}
