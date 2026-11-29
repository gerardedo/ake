// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

func newTestParty(t *testing.T, id string, dir *Directory) *Party {
	t.Helper()
	p, err := NewParty(id, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestPartyMethodsFailAfterClose(t *testing.T) {
	dir := NewDirectory()
	alice, err := NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := alice.Publish(4); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	inFlight, err := bob.Send("alice", []byte("in flight"))
	if err != nil {
		t.Fatal(err)
	}
	keyID, key, err := newGroupKey()
	if err != nil {
		t.Fatal(err)
	}
	alice.setGroupKey(keyID, key)
	alice.setInitialKey("gk-initial", key)
	zeroBytes(key)
	sealed, err := alice.GroupSeal([]byte("before close"))
	if err != nil {
		t.Fatal(err)
	}

	if err := alice.Close(); err != nil {
		t.Fatal(err)
	}
	if err := alice.Close(); err != nil {
		t.Fatalf("second Close = %v, want nil", err)
	}

	calls := []struct {
		name string
		call func() error
	}{
		{"Trust", func() error { return alice.Trust("carol", bob.PublicIdentity()) }},
		{"Restart", alice.Restart},
		{"Publish", func() error { return alice.Publish(1) }},
		{"RotateSignedPreKey", alice.RotateSignedPreKey},
		{"DropPreviousSignedPreKey", alice.DropPreviousSignedPreKey},
		{"ReplenishIfLow", func() error { _, err := alice.ReplenishIfLow(100, 1); return err }},
		{"Send", func() error { _, err := alice.Send("bob", []byte("x")); return err }},
		{"Receive", func() error { _, err := alice.Receive(inFlight); return err }},
		{"GroupSeal", func() error { _, err := alice.GroupSeal([]byte("x")); return err }},
		{"GroupSealFallback", func() error { _, err := alice.GroupSealFallback([]byte("x")); return err }},
		{"GroupOpen", func() error { _, err := alice.GroupOpen(sealed); return err }},
		{"EstablishConfirmedSessions initiator", func() error {
			_, _, _, err := EstablishConfirmedSessions(alice, bob, "closed")
			return err
		}},
		{"EstablishConfirmedSessions responder", func() error {
			_, _, _, err := EstablishConfirmedSessions(bob, alice, "closed")
			return err
		}},
		{"EstablishRecordChannels", func() error {
			_, _, _, err := EstablishRecordChannels(bob, alice, "closed")
			return err
		}},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			if err := c.call(); !errors.Is(err, ErrPartyClosed) {
				t.Fatalf("%s after Close = %v, want ErrPartyClosed", c.name, err)
			}
		})
	}
	if alice.PublicIdentity() != (ake.PublicIdentity{}) {
		t.Error("PublicIdentity after Close returned a key")
	}
	if alice.GroupKeyID() != "" {
		t.Error("GroupKeyID after Close still names an epoch")
	}
}

// TestPublishRotationFollowsPrekeyContract injects backend Publish faults and
// checks each reaction prekey documents: retry after an ambiguous error, keep
// the Rotation while it stays unsettled, and abort only after a definite
// ErrNotPublished that no ambiguous attempt preceded.
func TestPublishRotationFollowsPrekeyContract(t *testing.T) {
	errAmbiguous := errors.New("injected: publication result lost")

	t.Run("ambiguous error after commit is retried", func(t *testing.T) {
		p := newTestParty(t, "bob", NewDirectory())
		attempts := 0
		p.backend.publishHook = func(attempt func() error) error {
			attempts++
			err := attempt()
			if attempts == 1 {
				return errors.Join(err, errAmbiguous) // committed, but reported as failed
			}
			return err
		}
		if err := p.Publish(2); err != nil {
			t.Fatal(err)
		}
		if attempts != 2 || p.rotation != nil || p.prekeys.CurrentID() == (ake.SignedPreKeyID{}) {
			t.Fatalf("attempts=%d held=%v current=%q; want a retried, published epoch", attempts, p.rotation != nil, p.prekeys.CurrentID())
		}
	})

	t.Run("resumed initial publication is not published twice", func(t *testing.T) {
		dir := NewDirectory()
		p := newTestParty(t, "bob", dir)
		unreachable := true
		p.backend.publishHook = func(attempt func() error) error {
			if unreachable {
				return errAmbiguous
			}
			return attempt()
		}
		if err := p.Publish(2); !errors.Is(err, prekey.ErrRotationPending) {
			t.Fatalf("Publish with unreachable backend = %v, want ErrRotationPending", err)
		}
		unreachable = false
		// The retry finishes the held request for two keys; it must not also
		// append a second batch of two.
		if err := p.Publish(2); err != nil {
			t.Fatalf("retry of held initial publication: %v", err)
		}
		if p.rotation != nil || p.prekeys.CurrentID() == (ake.SignedPreKeyID{}) {
			t.Fatal("retry did not publish the held epoch")
		}
		if n, err := dir.OneTimeKeyCount("bob"); err != nil || n != 2 {
			t.Fatalf("one-time keys after resumed Publish(2) = %d, %v; want 2", n, err)
		}
	})

	t.Run("unsettled rotation is kept and resumed", func(t *testing.T) {
		dir := NewDirectory()
		p := newTestParty(t, "bob", dir)
		if err := p.Publish(2); err != nil {
			t.Fatal(err)
		}
		unreachable := true
		p.backend.publishHook = func(attempt func() error) error {
			if unreachable {
				return errAmbiguous
			}
			return attempt()
		}
		err := p.RotateSignedPreKey()
		if !errors.Is(err, prekey.ErrRotationPending) || !errors.Is(err, errAmbiguous) {
			t.Fatalf("RotateSignedPreKey with unreachable backend = %v, want ErrRotationPending", err)
		}
		if p.rotation == nil || p.prekeys.PreviousID() != (ake.SignedPreKeyID{}) {
			t.Fatal("unsettled rotation was dropped or activated")
		}
		// The manager stays busy; the caller retries later instead of preparing
		// anything new.
		if err := p.Publish(1); !errors.Is(err, prekey.ErrRotationPending) {
			t.Fatalf("Publish while held = %v, want ErrRotationPending", err)
		}
		if err := p.Close(); !errors.Is(err, prekey.ErrRotationPending) {
			t.Fatalf("Close while held = %v, want ErrRotationPending", err)
		}
		unreachable = false
		if err := p.RotateSignedPreKey(); err != nil {
			t.Fatalf("resume held rotation: %v", err)
		}
		if p.rotation != nil || p.prekeys.PreviousID() == (ake.SignedPreKeyID{}) {
			t.Fatal("resumed rotation did not publish")
		}
		// Resuming finished the earlier request instead of preparing a second
		// rotation, so the grace epoch is the only one.
		if err := p.RotateSignedPreKey(); !errors.Is(err, prekey.ErrGraceActive) {
			t.Fatalf("rotate during grace = %v, want ErrGraceActive", err)
		}
		// The grace error remains authoritative even at the largest timestamp
		// the peer-verification policy would accept. No candidate is needed
		// while grace is active, so the skew guard must not hide it.
		p.backend.mu.Lock()
		p.backend.timestampFloor = time.Now().UTC().Truncate(time.Second).Add(verificationFutureSkew)
		p.backend.mu.Unlock()
		if err := p.RotateSignedPreKey(); !errors.Is(err, prekey.ErrGraceActive) {
			t.Fatalf("rotate during grace at the timestamp ceiling = %v, want ErrGraceActive", err)
		}
	})

	t.Run("definite ErrNotPublished aborts the candidate", func(t *testing.T) {
		p := newTestParty(t, "bob", NewDirectory())
		refused := true
		p.backend.publishHook = func(attempt func() error) error {
			if refused {
				refused = false
				return fmt.Errorf("%w: injected refusal", prekey.ErrNotPublished)
			}
			return attempt()
		}
		err := p.Publish(2)
		if !errors.Is(err, prekey.ErrNotPublished) || errors.Is(err, prekey.ErrRotationPending) {
			t.Fatalf("Publish after definite refusal = %v, want ErrNotPublished only", err)
		}
		if p.rotation != nil || p.prekeys.CurrentID() != (ake.SignedPreKeyID{}) || len(p.backend.epochs) != 0 || len(p.otks) != 0 {
			t.Fatal("aborted candidate left manager or backend state behind")
		}
		if err := p.Publish(2); err != nil {
			t.Fatalf("publish after abort: %v", err)
		}
	})

	t.Run("ErrNotPublished after an ambiguous attempt stays ambiguous", func(t *testing.T) {
		p := newTestParty(t, "bob", NewDirectory())
		attempts := 0
		p.backend.publishHook = func(attempt func() error) error {
			attempts++
			switch {
			case attempts == 1:
				return errAmbiguous
			case attempts <= rotationAttempts:
				return fmt.Errorf("%w: injected refusal", prekey.ErrNotPublished)
			}
			return attempt()
		}
		if err := p.Publish(2); !errors.Is(err, prekey.ErrRotationPending) {
			t.Fatalf("Publish = %v, want ErrRotationPending", err)
		}
		if p.rotation == nil || p.rotation.abort {
			t.Fatal("candidate was aborted after an ambiguous Publish")
		}
		if err := p.Publish(2); err != nil {
			t.Fatalf("resume held rotation: %v", err)
		}
		if p.rotation != nil || p.prekeys.CurrentID() == (ake.SignedPreKeyID{}) {
			t.Fatal("resumed rotation did not publish")
		}
	})
}

// callRecovering runs call, which must panic, and recovers the panic.
func callRecovering(t *testing.T, call func() error) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("call returned instead of panicking")
		}
	}()
	_ = call()
}

// callInGoroutine runs call, which must exit its goroutine with
// runtime.Goexit, on a separate goroutine and waits for it to end.
func callInGoroutine(t *testing.T, call func() error) {
	t.Helper()
	returned := make(chan bool, 1)
	go func() {
		ok := false
		defer func() { returned <- ok }()
		_ = call()
		ok = true
	}()
	if <-returned {
		t.Fatal("call returned instead of exiting its goroutine")
	}
}

// TestAbnormalBackendExitKeepsHeldWork makes the backend's Stage and Replenish
// commit their work and then panic or call runtime.Goexit. prekey leaves the
// Rotation or Replenishment recoverable; the Party must still hold it, and the
// next Publish must resolve it so the manager is no longer busy.
func TestAbnormalBackendExitKeepsHeldWork(t *testing.T) {
	exits := []struct {
		name string
		exit func()
		call func(*testing.T, func() error)
	}{
		{"panic", func() { panic("injected: backend panic") }, callRecovering},
		{"Goexit", runtime.Goexit, callInGoroutine},
	}
	for _, exit := range exits {
		t.Run("Stage "+exit.name, func(t *testing.T) {
			dir := NewDirectory()
			p := newTestParty(t, "bob", dir)
			p.backend.stageHook = func(attempt func() error) error {
				if err := attempt(); err != nil {
					t.Errorf("stage attempt: %v", err)
				}
				exit.exit()
				return nil
			}
			exit.call(t, func() error { return p.Publish(2) })
			if p.rotation == nil || !p.rotation.abort {
				t.Fatal("abnormal Stage dropped the rotation or left it publishable")
			}
			if p.prekeys.CurrentID() != (ake.SignedPreKeyID{}) || len(p.backend.epochs) != 1 {
				t.Fatal("abnormal Stage did not leave exactly one staged, unpublished epoch")
			}
			p.backend.stageHook = nil
			if err := p.Publish(2); err != nil {
				t.Fatalf("Publish after abnormal Stage: %v", err)
			}
			current := p.prekeys.CurrentID()
			if p.rotation != nil || current == (ake.SignedPreKeyID{}) || len(p.backend.epochs) != 1 || p.backend.epochs[current] == nil {
				t.Fatal("the interrupted candidate was not discarded before a fresh epoch published")
			}
			if n, err := dir.OneTimeKeyCount("bob"); err != nil || n != 2 {
				t.Fatalf("directory inventory = %d, %v; want 2", n, err)
			}
			if err := p.Close(); err != nil {
				t.Fatalf("Close after recovery: %v", err)
			}
		})

		t.Run("Replenish "+exit.name, func(t *testing.T) {
			dir := NewDirectory()
			p := newTestParty(t, "bob", dir)
			if err := p.Publish(2); err != nil {
				t.Fatal(err)
			}
			p.backend.replenishHook = func(attempt func() error) error {
				if err := attempt(); err != nil {
					t.Errorf("replenish attempt: %v", err)
				}
				exit.exit()
				return nil
			}
			exit.call(t, func() error { return p.Publish(1) })
			if p.replenishment == nil {
				t.Fatal("abnormal Commit dropped the replenishment")
			}
			p.backend.replenishHook = nil
			if err := p.Publish(1); err != nil {
				t.Fatalf("Publish after abnormal Commit: %v", err)
			}
			if p.replenishment != nil {
				t.Fatal("held replenishment was not released")
			}
			// The interrupted batch committed before the exit, so it stays public
			// alongside the fresh one.
			if n, err := dir.OneTimeKeyCount("bob"); err != nil || n != 4 {
				t.Fatalf("directory inventory = %d, %v; want 4", n, err)
			}
			if err := p.RotateSignedPreKey(); err != nil {
				t.Fatalf("rotate after recovery: %v", err)
			}
			if err := p.Close(); err != nil {
				t.Fatalf("Close after recovery: %v", err)
			}
		})
	}
}

// TestNewPartyRejectsNilDirectory pins that a missing directory is refused at
// construction rather than failing later on first use.
func TestNewPartyRejectsNilDirectory(t *testing.T) {
	if p, err := NewParty("bob", nil); err == nil || p != nil {
		t.Fatalf("NewParty(nil directory) = %v, %v; want an error", p, err)
	}
}

// TestBusyManagerReactions covers prekey refusals that the Party API cannot
// reach on its own: a replenishment still outstanding, and candidate
// timestamps that would roll back or run ahead of the clock.
func TestBusyManagerReactions(t *testing.T) {
	p := newTestParty(t, "bob", NewDirectory())
	if err := p.Publish(2); err != nil {
		t.Fatal(err)
	}
	batch, err := p.prekeys.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	// An outstanding replenishment makes the manager busy: retry once the batch
	// commits or is abandoned with Abort.
	if err := p.RotateSignedPreKey(); !errors.Is(err, prekey.ErrReplenishmentPending) {
		t.Fatalf("rotate with pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := p.Publish(1); !errors.Is(err, prekey.ErrReplenishmentPending) {
		t.Fatalf("replenish with pending replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := batch.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.RotateSignedPreKey(); err != nil {
		t.Fatalf("rotate after replenishment committed: %v", err)
	}
	if err := p.DropPreviousSignedPreKey(); err != nil {
		t.Fatal(err)
	}

	// A candidate that does not advance past the current epoch, or that runs
	// beyond the allowed clock skew, is refused. The reaction is to fix the
	// clock, never to lower the rollback floor.
	stale := ake.SignParams{Context: SignContext, PartyID: p.ID, Timestamp: time.Now().Add(-time.Hour)}
	if _, err := p.prekeys.PrepareRotation(stale, 1); !errors.Is(err, prekey.ErrEpochRollback) {
		t.Fatalf("PrepareRotation of a stale epoch = %v, want ErrEpochRollback", err)
	}
	future := ake.SignParams{Context: SignContext, PartyID: p.ID, Timestamp: time.Now().Add(time.Hour)}
	if _, err := p.prekeys.PrepareRotation(future, 1); !errors.Is(err, prekey.ErrEpochFuture) {
		t.Fatalf("PrepareRotation of a future epoch = %v, want ErrEpochFuture", err)
	}
	if err := p.RotateSignedPreKey(); err != nil {
		t.Fatalf("refused candidates left the manager busy: %v", err)
	}
}

// TestRestartRefusesRejectedRestoreState shows that a restored state prekey
// rejects stops the restart: the process must refuse to start rather than
// adjust the durable floor until RestoreManager accepts it.
func TestRestartRefusesRejectedRestoreState(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	current := bob.prekeys.CurrentID()
	bob.backend.mu.Lock()
	floor := bob.backend.timestampFloor
	currentTimestamp := bob.backend.epochs[current].spk.Params().Timestamp
	bob.backend.mu.Unlock()
	setFloor := func(t time.Time) {
		bob.backend.mu.Lock()
		bob.backend.timestampFloor = t
		bob.backend.mu.Unlock()
	}

	// A floor beyond the allowed clock skew: the clock or the stored state is wrong.
	setFloor(time.Now().Add(time.Hour))
	if err := bob.Restart(); !errors.Is(err, prekey.ErrRestoreState) || !errors.Is(err, prekey.ErrEpochFuture) {
		t.Fatalf("restart with future floor = %v, want ErrRestoreState wrapping ErrEpochFuture", err)
	}
	// A floor newer than the restored current epoch: an older private snapshot
	// came back under newer durable state.
	setFloor(currentTimestamp.Add(time.Second))
	if err := bob.Restart(); !errors.Is(err, prekey.ErrRestoreState) || errors.Is(err, prekey.ErrEpochFuture) {
		t.Fatalf("restart with rolled-back epoch = %v, want ErrRestoreState", err)
	}

	setFloor(floor)
	if bob.prekeys.CurrentID() != current {
		t.Fatal("refused restart changed the running epoch")
	}
	if err := bob.Restart(); err != nil {
		t.Fatalf("restart with consistent state: %v", err)
	}
	env, err := alice.Send("bob", []byte("after restart"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Receive(env); err != nil {
		t.Fatal(err)
	}
}

// TestExportUnconfirmedHandsOffToExternalRecordLayer shows the narrow
// alternative to PendingSession.Open for an integration whose own record layer
// performs key confirmation. Accept has authenticated the initiator's
// signature, but that layer must still confirm possession of the key before
// releasing secrets or granting authority.
func TestExportUnconfirmedHandsOffToExternalRecordLayer(t *testing.T) {
	dir := NewDirectory()
	alice := newTestParty(t, "alice", dir)
	bob := newTestParty(t, "bob", dir)
	trustPair(t, alice, bob)
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	const (
		appInfo = "ake-reference-external-records-v1"
		label   = "ake-reference-external-root-v1"
	)

	initiatorSession, msg, err := alice.initiateSession("bob", appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer initiatorSession.Zero()
	pending, err := bob.acceptSession(msg, appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Zero()

	// The package record layer's label is reserved; refusing it does not
	// consume the pending state.
	if _, err := pending.ExportUnconfirmed("ake-record-root-v1"); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("ExportUnconfirmed(reserved) = %v, want ErrUsage", err)
	}
	responderKey, err := pending.ExportUnconfirmed(label)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(responderKey[:])
	initiatorKey, err := initiatorSession.ConsumeExport(label)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(initiatorKey[:])
	if responderKey != initiatorKey {
		t.Fatal("external record root differs between endpoints")
	}
	// The pending state is spent: no second export and no Open.
	if _, err := pending.ExportUnconfirmed(label); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("second ExportUnconfirmed = %v, want ErrSessionClosed", err)
	}
	if _, _, err := pending.Open(nil, nil, nil); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("Open after ExportUnconfirmed = %v, want ErrSessionClosed", err)
	}

	// After a failed Open the unconfirmed path is closed for good: falling back
	// to it would bypass the failed authentication.
	second, secondMsg, err := alice.initiateSession("bob", appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Zero()
	secondPending, err := bob.acceptSession(secondMsg, appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer secondPending.Zero()
	nonce, ciphertext, err := second.Seal([]byte("first record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 0x01
	if _, _, err := secondPending.Open(nonce, ciphertext, nil); err == nil {
		t.Fatal("corrupted first record opened")
	}
	if _, err := secondPending.ExportUnconfirmed(label); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("ExportUnconfirmed after failed Open = %v, want ErrUsage", err)
	}

	// Accept hides the consumed/not-issued distinction until the initiator is
	// authenticated, so this pre-signature lookup failure is opaque.
	if _, err := bob.acceptSession(secondMsg, appInfo); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("accept consumed key = %v, want ErrAuthentication", err)
	}
}
