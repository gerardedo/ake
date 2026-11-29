// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

type managerModel struct {
	current, previous               ake.SignedPreKeyID
	durableCurrent, durablePrevious ake.SignedPreKeyID
	pendingID                       ake.SignedPreKeyID
	pending                         *rotationState
	replenishment                   *replenishmentState
	stageAttempted                  bool
	retireRetry                     bool
	floorSecond                     int
	floorSet                        bool
	closed                          bool
}

func modelErrorEqual(got, want error) bool {
	if want == nil {
		return got == nil
	}
	return errors.Is(got, want)
}

func assertManagerModel(t *testing.T, m *Manager, model managerModel, rotation *Rotation, replenishment *Replenishment) {
	t.Helper()
	if got := m.CurrentID(); got != model.current {
		t.Fatalf("current = %q, want %q", got, model.current)
	}
	if got := m.PreviousID(); got != model.previous {
		t.Fatalf("previous = %q, want %q", got, model.previous)
	}
	m.mu.Lock()
	pending := m.pending != nil
	replenishing := m.replenishment != nil
	preparing := m.preparing
	active := m.active
	closed := m.closed
	m.mu.Unlock()
	if pending != (model.pending != nil) || replenishing != (model.replenishment != nil) || preparing || active != 0 || closed != model.closed {
		t.Fatalf("manager flags: pending=%v replenishment=%v preparing=%v active=%d closed=%v, want %v/%v/false/0/%v", pending, replenishing, preparing, active, closed, model.pending != nil, model.replenishment != nil, model.closed)
	}
	// The accessors hand back the pending operation itself, and nothing when
	// the model has none.
	wantRotation, wantReplenishment := rotation, replenishment
	if model.pending == nil {
		wantRotation = nil
	}
	if model.replenishment == nil {
		wantReplenishment = nil
	}
	if got := m.PendingRotation(); got != wantRotation {
		t.Fatalf("PendingRotation = %p, want %p", got, wantRotation)
	}
	if got := m.PendingReplenishment(); got != wantReplenishment {
		t.Fatalf("PendingReplenishment = %p, want %p", got, wantReplenishment)
	}
	if model.replenishment != nil {
		replenishment.mu.Lock()
		state := replenishment.state
		replenishment.mu.Unlock()
		if state != *model.replenishment {
			t.Fatalf("replenishment state = %d, want %d", state, *model.replenishment)
		}
	}
	if model.pending != nil {
		rotation.mu.Lock()
		state := rotation.state
		stageAttempted := rotation.stageAttempted
		rotation.mu.Unlock()
		if state != *model.pending {
			t.Fatalf("rotation state = %d, want %d", state, *model.pending)
		}
		if stageAttempted != model.stageAttempted {
			t.Fatalf("stage attempted = %v, want %v", stageAttempted, model.stageAttempted)
		}
	}
	if model.previous != (ake.SignedPreKeyID{}) {
		m.mu.Lock()
		got := m.previous != nil && m.previous.retireRetry
		m.mu.Unlock()
		if got != model.retireRetry {
			t.Fatalf("retire retry = %v, want %v", got, model.retireRetry)
		}
	}
}

// FuzzPrekeyManagerModel compares the manager with a small state machine over
// prepare/stage/publish/abort/retire/use/close/restart operations and injected
// backend failures. It intentionally stays sequential; lock and abnormal-exit
// behavior have separate deterministic race tests.
func FuzzPrekeyManagerModel(f *testing.F) {
	f.Add([]byte{0, 1, 2, 0, 1, 2, 4, 8, 5, 8})
	f.Add([]byte{0, 0x81, 1, 2, 0x82, 2, 3, 5})
	f.Add([]byte{0, 1, 0xc2, 3, 0})
	f.Add([]byte{0, 0x81, 0x83})
	f.Add([]byte{0x39, 0, 0, 0, 0})
	f.Add([]byte("980"))
	f.Add([]byte{0, 1, 2, 10, 11})
	f.Add([]byte{0, 1, 2, 10, 0xcb, 11})
	// An operation is its low four bits; 0x80 makes the backend fail it and
	// 0x40 makes that failure a definite one, except on a use of an epoch,
	// where 0x80 makes the callback call Close. Two rotations leave a grace
	// epoch, which the first three seeds below then use.
	//
	// A retirement that fails closes the grace epoch to handshakes while
	// the current one stays open, a new rotation is still refused, and the
	// retry retires it.
	f.Add([]byte{0, 1, 2, 0, 1, 2, 7, 6, 0x84, 7, 6, 0, 0x84, 7, 4, 7, 6, 0, 1, 2, 7})
	// A restart after a failed retirement restores the grace epoch from
	// the backend, open again, and a restart after a retirement does not.
	f.Add([]byte{0, 1, 2, 0, 1, 2, 0x84, 7, 8, 7, 6, 4, 7, 8, 7, 6})
	// Close with a grace epoch whose retirement failed, and every use
	// after it.
	f.Add([]byte{0, 1, 2, 0, 1, 2, 0x84, 5, 7, 6, 4, 0, 10, 5})
	// A Publish that fails ambiguously refuses Abort and Stage, is retried
	// through further failures, and activates on success; one that fails
	// definitely first and ambiguously after is not abortable either.
	f.Add([]byte{0, 1, 0x82, 3, 1, 6, 0xc2, 3, 0x82, 2, 6, 7, 3, 2})
	f.Add([]byte{0, 1, 0xc2, 0xc2, 0x82, 0xc2, 3, 2, 6})
	// A Stage that fails is retried or aborted through the backend; an
	// Abort that fails closes Stage and Publish and is retried.
	f.Add([]byte{0, 0x81, 1, 0x83, 1, 2, 0x83, 3, 3, 0, 3})
	f.Add([]byte{0, 0x81, 0x83, 1, 2, 3, 0, 1, 0x83, 2, 3, 6})
	// A replenishment blocks rotation, retirement, a second batch and
	// Close until it is committed or aborted, through definite and
	// ambiguous failures.
	f.Add([]byte{0, 1, 2, 0, 1, 2, 10, 0, 4, 10, 5, 0x8b, 4, 0xcb, 12, 12, 11, 4, 10, 11, 11, 5})
	// Replenishment without a current epoch, during a pending rotation and
	// after Close.
	f.Add([]byte{10, 11, 12, 0, 10, 1, 2, 10, 12, 5, 10, 0})
	// A manager restored empty above a timestamp floor refuses an epoch at
	// or below the floor and takes the first one above it.
	f.Add([]byte{0x29, 0, 0, 0, 0, 1, 2, 6, 8, 6})
	f.Add([]byte{0, 1, 2, 5, 0x19, 0, 8, 6, 7})
	// Close inside a callback that holds the current or the grace epoch is
	// refused, behind a pending rotation or replenishment too, and Close
	// after the callback has returned succeeds.
	f.Add([]byte{0, 1, 2, 0x86, 0, 0x86, 3, 10, 0x86, 12, 0, 1, 2, 0x87, 0x86, 5})
	f.Fuzz(func(t *testing.T, operations []byte) {
		if len(operations) > 32 {
			operations = operations[:32]
		}
		identity, backend, manager := newTestManager(t)
		model := managerModel{}
		var rotation *Rotation
		var replenishment *Replenishment
		second := 0

		for step, raw := range operations {
			op := raw & 0x0f
			fail := raw&0x80 != 0
			definite := raw&0x40 != 0
			switch op {
			case 0: // PrepareRotation
				candidateSecond := second
				candidate, err := manager.PrepareRotation(testParams(candidateSecond), 1)
				second++
				var want error
				switch {
				case model.closed:
					want = ErrClosed
				case model.pending != nil:
					want = ErrRotationPending
				case model.replenishment != nil:
					want = ErrReplenishmentPending
				case model.previous != (ake.SignedPreKeyID{}):
					want = ErrGraceActive
				case model.current == (ake.SignedPreKeyID{}) && model.floorSet && candidateSecond <= model.floorSecond:
					want = ErrEpochRollback
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d PrepareRotation = %v, want %v", step, err, want)
				}
				if err == nil {
					rotation = candidate
					state := rotationPrepared
					model.pending = &state
					model.pendingID = candidate.Public().ID
					model.stageAttempted = false
				}

			case 1: // Stage
				if rotation == nil {
					continue
				}
				if fail {
					backend.stageErr = errBackend
				}
				err := rotation.Stage(context.Background())
				backend.stageErr = nil
				want := error(ErrInvalidState)
				if model.pending != nil && *model.pending == rotationPrepared {
					model.stageAttempted = true
					want = nil
					if fail {
						want = errBackend
					} else {
						*model.pending = rotationStaged
					}
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Stage = %v, want %v", step, err, want)
				}

			case 2: // Publish
				if rotation == nil {
					continue
				}
				var publishErr error
				if fail {
					publishErr = errBackend
					if definite {
						publishErr = ErrNotPublished
					}
					backend.publishErr = publishErr
				}
				err := rotation.Publish(context.Background())
				backend.publishErr = nil
				want := error(ErrInvalidState)
				if model.pending != nil && (*model.pending == rotationStaged || *model.pending == rotationPublishRetry) {
					attemptState := *model.pending
					want = nil
					if fail {
						want = publishErr
						if definite && attemptState == rotationStaged {
							*model.pending = rotationStaged
						} else {
							*model.pending = rotationPublishRetry
						}
					} else {
						model.previous = model.current
						model.current = model.pendingID
						model.durablePrevious = model.durableCurrent
						model.durableCurrent = model.pendingID
						model.pending = nil
						model.pendingID = ake.SignedPreKeyID{}
						model.stageAttempted = false
					}
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Publish = %v, want %v", step, err, want)
				}

			case 3: // Abort
				if rotation == nil {
					continue
				}
				if fail {
					backend.discardErr = errBackend
				}
				err := rotation.Abort(context.Background())
				backend.discardErr = nil
				want := error(ErrInvalidState)
				if model.pending != nil {
					switch *model.pending {
					case rotationPrepared:
						want = nil
						if model.stageAttempted && fail {
							want = errBackend
							*model.pending = rotationDiscardRetry
						} else {
							model.pending = nil
							model.pendingID = ake.SignedPreKeyID{}
							model.stageAttempted = false
						}
					case rotationStaged:
						want = nil
						if fail {
							want = errBackend
							*model.pending = rotationDiscardRetry
						} else {
							model.pending = nil
							model.pendingID = ake.SignedPreKeyID{}
							model.stageAttempted = false
						}
					case rotationDiscardRetry:
						want = nil
						if fail {
							want = errBackend
						} else {
							model.pending = nil
							model.pendingID = ake.SignedPreKeyID{}
							model.stageAttempted = false
						}
					}
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Abort = %v, want %v", step, err, want)
				}

			case 4: // Retire grace
				if fail {
					backend.retireErr = errBackend
				}
				err := manager.RetirePrevious(context.Background())
				backend.retireErr = nil
				var want error
				switch {
				case model.closed:
					want = ErrClosed
				case model.previous == (ake.SignedPreKeyID{}):
					want = ErrEpochUnavailable
				case model.replenishment != nil:
					want = ErrReplenishmentPending
				case fail:
					want = errBackend
					model.retireRetry = true
				default:
					model.previous = ake.SignedPreKeyID{}
					model.durablePrevious = ake.SignedPreKeyID{}
					model.retireRetry = false
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Retire = %v, want %v", step, err, want)
				}

			case 5: // Close
				err := manager.Close()
				var want error
				if !model.closed && model.pending != nil {
					want = ErrRotationPending
				} else if !model.closed && model.replenishment != nil {
					want = ErrReplenishmentPending
				} else {
					model.closed = true
					model.current, model.previous = ake.SignedPreKeyID{}, ake.SignedPreKeyID{}
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Close = %v, want %v", step, err, want)
				}

			case 6, 7: // Use current or grace
				id := model.current
				if op == 7 {
					id = model.previous
				}
				// With 0x80 the callback calls Close while it holds the
				// epoch: Close refuses, with the error of what else is
				// pending, or ErrEpochInUse when nothing is, and closes
				// nothing.
				var closeErr, wantClose error
				closeCalled := false
				err := manager.WithSignedPreKey(id, func(*ake.SignedPreKeyPair) error {
					if fail {
						closeCalled = true
						closeErr = manager.Close()
					}
					return nil
				})
				if closeCalled {
					switch {
					case model.pending != nil:
						wantClose = ErrRotationPending
					case model.replenishment != nil:
						wantClose = ErrReplenishmentPending
					default:
						wantClose = ErrEpochInUse
					}
					if !modelErrorEqual(closeErr, wantClose) {
						t.Fatalf("step %d Close inside WithSignedPreKey = %v, want %v", step, closeErr, wantClose)
					}
				}
				var want error
				if id == (ake.SignedPreKeyID{}) {
					want = ake.ErrUsage
				} else if model.closed {
					want = ErrClosed
				} else if op == 7 && model.retireRetry {
					want = ErrEpochUnavailable
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d WithSignedPreKey = %v, want %v", step, err, want)
				}

			case 8: // Clean process restart from durable published state.
				if model.pending != nil || model.replenishment != nil {
					continue
				}
				if err := manager.Close(); err != nil {
					t.Fatalf("step %d restart Close: %v", step, err)
				}
				state := RestoreState{PublishedID: model.durableCurrent}
				if model.floorSet {
					state.TimestampFloor = testParams(model.floorSecond).Timestamp
				}
				if model.durableCurrent != (ake.SignedPreKeyID{}) {
					state.Current = restoreSignedPreKey(t, identity, backend, model.durableCurrent)
				}
				if model.durablePrevious != (ake.SignedPreKeyID{}) {
					state.Previous = restoreSignedPreKey(t, identity, backend, model.durablePrevious)
				}
				var err error
				manager, err = RestoreManager(identity, backend, state)
				if err != nil {
					t.Fatalf("step %d RestoreManager: %v", step, err)
				}
				model.current, model.previous = model.durableCurrent, model.durablePrevious
				model.retireRetry = false
				model.closed = false

			case 9: // Restore an empty manager with a durable timestamp floor.
				if model.pending != nil || model.replenishment != nil || model.current != (ake.SignedPreKeyID{}) || model.durableCurrent != (ake.SignedPreKeyID{}) {
					continue
				}
				if err := manager.Close(); err != nil {
					t.Fatalf("step %d floor restart Close: %v", step, err)
				}
				model.floorSecond = int(raw >> 4)
				model.floorSet = true
				var err error
				manager, err = RestoreManager(identity, backend, RestoreState{
					TimestampFloor: testParams(model.floorSecond).Timestamp,
				})
				if err != nil {
					t.Fatalf("step %d floor RestoreManager: %v", step, err)
				}
				model.closed = false
			case 10: // Prepare replenishment.
				candidate, err := manager.PrepareReplenishment(1)
				var want error
				switch {
				case model.closed:
					want = ErrClosed
				case model.pending != nil:
					want = ErrRotationPending
				case model.replenishment != nil:
					want = ErrReplenishmentPending
				case model.current == (ake.SignedPreKeyID{}):
					want = ErrEpochUnavailable
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d PrepareReplenishment = %v, want %v", step, err, want)
				}
				if err == nil {
					replenishment = candidate
					state := replenishmentPrepared
					model.replenishment = &state
				}

			case 11: // Commit replenishment.
				if replenishment == nil {
					continue
				}
				var replenishErr error
				if fail {
					replenishErr = errBackend
					if definite {
						replenishErr = ErrNotReplenished
					}
					backend.replenishErr = replenishErr
				}
				err := replenishment.Commit(context.Background())
				backend.replenishErr = nil
				want := error(ErrInvalidState)
				if model.replenishment != nil && (*model.replenishment == replenishmentPrepared || *model.replenishment == replenishmentRetry) {
					want = nil
					if fail {
						want = replenishErr
						*model.replenishment = replenishmentRetry
					} else {
						model.replenishment = nil
					}
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Commit replenishment = %v, want %v", step, err, want)
				}

			case 12: // Abort replenishment.
				if replenishment == nil {
					continue
				}
				err := replenishment.Abort()
				want := error(ErrInvalidState)
				if model.replenishment != nil && (*model.replenishment == replenishmentPrepared || *model.replenishment == replenishmentRetry) {
					want = nil
					model.replenishment = nil
				}
				if !modelErrorEqual(err, want) {
					t.Fatalf("step %d Abort replenishment = %v, want %v", step, err, want)
				}
			}
			assertManagerModel(t, manager, model, rotation, replenishment)
		}
	})
}
