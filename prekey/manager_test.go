// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
)

var errBackend = errors.New("backend failed")

type memoryBackend struct {
	mu sync.Mutex

	events        []string
	stageErr      error
	publishErr    error
	discardErr    error
	retireErr     error
	replenishErr  error
	stageHook     func()
	publishHook   func()
	discardHook   func()
	retireHook    func()
	replenishHook func()

	seenStage         *PrivateEpoch
	seenReplenishment *PrivateReplenishment
	replenished       map[BatchID]struct{}
	replenishmentSeed [][]byte
	staged            map[ake.SignedPreKeyID]PrivateEpoch
	published         PublicEpoch
	discarded         []ake.SignedPreKeyID
	retired           []ake.SignedPreKeyID
}

func (b *memoryBackend) Stage(_ context.Context, p *PrivateEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "stage:"+p.ID.String())
	b.seenStage = p
	if b.stageHook != nil {
		b.stageHook()
	}
	if b.stageErr != nil {
		return b.stageErr
	}
	if b.staged == nil {
		b.staged = make(map[ake.SignedPreKeyID]PrivateEpoch)
	}
	b.staged[p.ID] = clonePrivate(*p)
	return nil
}

func (b *memoryBackend) Publish(_ context.Context, p PublicEpoch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "publish:"+p.ID.String())
	if b.publishHook != nil {
		b.publishHook()
	}
	if b.publishErr != nil {
		return b.publishErr
	}
	b.published = clonePublic(p)
	return nil
}

func (b *memoryBackend) Discard(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "discard:"+id.String())
	if b.discardHook != nil {
		b.discardHook()
	}
	if b.discardErr != nil {
		return b.discardErr
	}
	if p, ok := b.staged[id]; ok {
		p.clear()
		delete(b.staged, id)
	}
	b.discarded = append(b.discarded, id)
	return nil
}

func (b *memoryBackend) Retire(_ context.Context, id ake.SignedPreKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "retire:"+id.String())
	if b.retireHook != nil {
		b.retireHook()
	}
	if b.retireErr != nil {
		return b.retireErr
	}
	if p, ok := b.staged[id]; ok {
		p.clear()
		delete(b.staged, id)
	}
	b.retired = append(b.retired, id)
	return nil
}

func (b *memoryBackend) Replenish(_ context.Context, batch *PrivateReplenishment) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, "replenish:"+batch.EpochID.String())
	b.seenReplenishment = batch
	b.replenishmentSeed = b.replenishmentSeed[:0]
	for i := range batch.OneTimePreKeys {
		b.replenishmentSeed = append(b.replenishmentSeed, batch.OneTimePreKeys[i].MLKEMSeed)
	}
	if b.replenishHook != nil {
		b.replenishHook()
	}
	if b.replenishErr != nil {
		return b.replenishErr
	}
	if _, ok := b.replenished[batch.BatchID]; ok {
		return nil
	}
	stored, ok := b.staged[batch.EpochID]
	if !ok || b.published.ID != batch.EpochID {
		return ErrNotReplenished
	}
	existing := make(map[ake.OneTimePreKeyID]struct{}, len(stored.OneTimePreKeys))
	for _, key := range stored.OneTimePreKeys {
		existing[key.Record.ID] = struct{}{}
	}
	for _, key := range batch.OneTimePreKeys {
		if _, ok := existing[key.Record.ID]; ok {
			return fmt.Errorf("duplicate replenishment id %q: %w", key.Record.ID, ErrNotReplenished)
		}
	}
	copy := clonePrivateReplenishment(*batch)
	stored.OneTimePreKeys = append(stored.OneTimePreKeys, copy.OneTimePreKeys...)
	b.staged[batch.EpochID] = stored
	for _, key := range batch.OneTimePreKeys {
		b.published.OneTimePreKeys = append(b.published.OneTimePreKeys, cloneRecord(key.Record))
	}
	if b.replenished == nil {
		b.replenished = make(map[BatchID]struct{})
	}
	b.replenished[batch.BatchID] = struct{}{}
	return nil
}

func clonePrivate(p PrivateEpoch) PrivateEpoch {
	out := p
	out.SignedPreKeySignature = append([]byte(nil), p.SignedPreKeySignature...)
	out.OneTimePreKeys = make([]PrivateOneTimePreKey, len(p.OneTimePreKeys))
	for i, key := range p.OneTimePreKeys {
		out.OneTimePreKeys[i] = key
		out.OneTimePreKeys[i].Record = cloneRecord(key.Record)
		out.OneTimePreKeys[i].MLKEMSeed = append([]byte(nil), key.MLKEMSeed...)
	}
	return out
}

func clonePrivateReplenishment(p PrivateReplenishment) PrivateReplenishment {
	out := PrivateReplenishment{EpochID: p.EpochID, BatchID: p.BatchID, OneTimePreKeys: make([]PrivateOneTimePreKey, len(p.OneTimePreKeys))}
	for i, key := range p.OneTimePreKeys {
		out.OneTimePreKeys[i] = key
		out.OneTimePreKeys[i].Record = cloneRecord(key.Record)
		out.OneTimePreKeys[i].MLKEMSeed = append([]byte(nil), key.MLKEMSeed...)
	}
	return out
}

func restoreSignedPreKey(t *testing.T, identity *ake.Identity, backend *memoryBackend, id ake.SignedPreKeyID) *ake.SignedPreKeyPair {
	t.Helper()
	backend.mu.Lock()
	p, ok := backend.staged[id]
	if ok {
		p = clonePrivate(p)
	}
	backend.mu.Unlock()
	if !ok {
		t.Fatalf("backend has no private epoch %q", id)
	}
	defer p.clear()
	restore := p.RestoreParams()
	defer clear(restore.X25519Private[:])
	spk, err := identity.SignedPreKeyFromPrivate(restore)
	if err != nil {
		t.Fatal(err)
	}
	return spk
}

var testEpochBase = time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Second)

func testParams(second int) ake.SignParams {
	return ake.SignParams{
		Context:   "prekey-manager-test",
		PartyID:   "bob",
		Timestamp: testEpochBase.Add(time.Duration(second)*time.Second + 999*time.Nanosecond),
	}
}

func newTestManager(t *testing.T) (*ake.Identity, *memoryBackend, *Manager) {
	t.Helper()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Zero)
	backend := new(memoryBackend)
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id, backend, m
}

func stageAndPublish(t *testing.T, m *Manager, params ake.SignParams, n int) (*Rotation, PublicEpoch) {
	t.Helper()
	r, err := m.PrepareRotation(params, n)
	if err != nil {
		t.Fatal(err)
	}
	p := r.Public()
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r, p
}

func TestRotationLifecycleAndGrace(t *testing.T) {
	id, backend, m := newTestManager(t)
	r1, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := r1.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Publish before Stage = %v, want ErrInvalidState", err)
	}
	public1 := r1.Public()
	verified, err := public1.Bundle.Verify(ake.VerifyOptions{
		Context:          testParams(0).Context,
		ExpectedPartyID:  testParams(0).PartyID,
		ExpectedIdentity: id.Public(),
		Now:              testParams(0).Timestamp,
		MaxAge:           time.Minute,
		MaxFutureSkew:    0,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range public1.OneTimePreKeys {
		if _, err := record.Verify(verified); err != nil {
			t.Fatalf("verify published one-time prekey: %v", err)
		}
	}
	if err := r1.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := m.CurrentID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("current before publication = %q", got)
	}
	if err := r1.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := m.CurrentID(); got != public1.ID {
		t.Fatalf("current = %q, want %q", got, public1.ID)
	}
	if got := m.PreviousID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("previous after first publication = %q", got)
	}
	if err := m.WithSignedPreKey(public1.ID, func(spk *ake.SignedPreKeyPair) error {
		if spk.ID() != public1.ID {
			return fmt.Errorf("selected %q", spk.ID())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	for name, params := range map[string]ake.SignParams{
		"same timestamp":  testParams(0),
		"same UTC second": {Context: testParams(0).Context, PartyID: testParams(0).PartyID, Timestamp: testParams(0).Timestamp.Add(500 * time.Millisecond)},
		"older timestamp": testParams(-1),
		"changed context": {Context: "other", PartyID: "bob", Timestamp: testParams(1).Timestamp},
		"changed party":   {Context: testParams(1).Context, PartyID: "mallory", Timestamp: testParams(1).Timestamp},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := m.PrepareRotation(params, 1); !errors.Is(err, ErrEpochRollback) {
				t.Fatalf("PrepareRotation = %v, want ErrEpochRollback", err)
			}
		})
	}

	_, public2 := stageAndPublish(t, m, testParams(1), 1)
	if got := m.PreviousID(); got != public1.ID {
		t.Fatalf("previous = %q, want %q", got, public1.ID)
	}
	if got := m.CurrentID(); got != public2.ID {
		t.Fatalf("current = %q, want %q", got, public2.ID)
	}
	if _, err := m.PrepareRotation(testParams(2), 1); !errors.Is(err, ErrGraceActive) {
		t.Fatalf("PrepareRotation during grace = %v, want ErrGraceActive", err)
	}
	if err := m.WithSignedPreKey(public1.ID, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
		t.Fatalf("use grace epoch: %v", err)
	}
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.WithSignedPreKey(public1.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("use retired epoch = %v, want ErrEpochUnavailable", err)
	}
	r3, err := m.PrepareRotation(testParams(2), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r3.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(backend.retired) != 1 || backend.retired[0] != public1.ID {
		t.Fatalf("retired = %v", backend.retired)
	}
}

func TestExportedZeroValueLifecycleHandlesFailClosed(t *testing.T) {
	id, err := ake.ParseSignedPreKeyID("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	var manager Manager
	if _, err := manager.PrepareRotation(testParams(0), 1); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Manager.PrepareRotation = %v, want ErrUsage", err)
	} else if strings.Contains(err.Error(), "ake/prekey: ake:") {
		t.Fatalf("zero Manager.PrepareRotation has duplicate package prefixes: %q", err)
	}
	if _, err := manager.PrepareReplenishment(1); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Manager.PrepareReplenishment = %v, want ErrUsage", err)
	}
	if err := manager.WithSignedPreKey(id, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Manager.WithSignedPreKey = %v, want ErrUsage", err)
	}
	if err := manager.RetirePrevious(context.Background()); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Manager.RetirePrevious = %v, want ErrUsage", err)
	}
	if err := manager.Close(); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Manager.Close = %v, want ErrUsage", err)
	}
	if manager.CurrentID() != (ake.SignedPreKeyID{}) || manager.PreviousID() != (ake.SignedPreKeyID{}) {
		t.Fatal("zero Manager accessors returned ids")
	}

	var rotation Rotation
	if got := rotation.Public(); got.ID != (ake.SignedPreKeyID{}) || len(got.OneTimePreKeys) != 0 {
		t.Fatalf("zero Rotation.Public = %#v", got)
	}
	if err := rotation.Stage(context.Background()); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Rotation.Stage = %v, want ErrUsage", err)
	}
	if err := rotation.Publish(context.Background()); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Rotation.Publish = %v, want ErrUsage", err)
	}
	if err := rotation.Abort(context.Background()); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Rotation.Abort = %v, want ErrUsage", err)
	}

	var replenishment Replenishment
	if replenishment.EpochID() != (ake.SignedPreKeyID{}) || replenishment.Public() != nil {
		t.Fatal("zero Replenishment accessors returned state")
	}
	if err := replenishment.Commit(context.Background()); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Replenishment.Commit = %v, want ErrUsage", err)
	}
	if err := replenishment.Abort(); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("zero Replenishment.Abort = %v, want ErrUsage", err)
	}
}

func TestPrepareRotationDoesNotHoldManagerLockDuringKeyGeneration(t *testing.T) {
	_, _, m := newTestManager(t)
	type result struct {
		rotation *Rotation
		err      error
	}
	// The hook holds PrepareRotation where it has marked the preparation and
	// is about to generate keys, so everything below runs while that
	// PrepareRotation is under way, however the goroutines are scheduled.
	entered := make(chan struct{})
	release := make(chan struct{})
	m.prepareStarted = func() {
		close(entered)
		<-release
	}
	done := make(chan result, 1)
	go func() {
		r, err := m.PrepareRotation(testParams(0), 2)
		done <- result{rotation: r, err: err}
	}()
	select {
	case <-entered:
	case got := <-done:
		t.Fatalf("PrepareRotation returned before it began generating keys: %v", got.err)
	}
	finish := func() result {
		close(release)
		return <-done
	}

	if !m.mu.TryLock() {
		finish()
		t.Fatal("PrepareRotation holds the Manager's lock while it generates keys")
	}
	preparing := m.preparing
	m.mu.Unlock()
	if !preparing {
		finish()
		t.Fatal("PrepareRotation generates keys without marking the preparation")
	}
	if got := m.CurrentID(); got != (ake.SignedPreKeyID{}) {
		finish()
		t.Fatalf("CurrentID during first PrepareRotation = %q", got)
	}
	if got := m.PendingRotation(); got != nil {
		finish()
		t.Fatal("PendingRotation returned a Rotation that PrepareRotation has not returned")
	}
	if err := m.Close(); !errors.Is(err, ErrRotationPending) {
		finish()
		t.Fatalf("Close during PrepareRotation = %v, want ErrRotationPending", err)
	}
	if _, err := m.PrepareRotation(testParams(1), 1); !errors.Is(err, ErrRotationPending) {
		finish()
		t.Fatalf("PrepareRotation during PrepareRotation = %v, want ErrRotationPending", err)
	}
	if _, err := m.PrepareReplenishment(1); !errors.Is(err, ErrRotationPending) {
		finish()
		t.Fatalf("PrepareReplenishment during PrepareRotation = %v, want ErrRotationPending", err)
	}
	got := finish()
	if got.err != nil {
		t.Fatal(got.err)
	}
	if pending := m.PendingRotation(); pending != got.rotation {
		t.Fatal("PendingRotation does not return the Rotation that PrepareRotation returned")
	}
	if err := got.rotation.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRotationFailuresAreRetryableAndFailClosed(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	originalOTKs := append([]*ake.OneTimePreKeyPair(nil), r.otks...)
	backend.stageErr = errBackend
	if err := r.Stage(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Stage = %v", err)
	}
	assertPrivateCleared(t, backend.seenStage)
	for _, key := range originalOTKs {
		if _, _, err := key.Private(); err != nil {
			t.Fatalf("failed Stage consumed candidate key: %v", err)
		}
	}
	backend.stageErr = nil
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertPrivateCleared(t, backend.seenStage)
	for _, key := range originalOTKs {
		if _, _, err := key.Private(); !errors.Is(err, ake.ErrZeroed) {
			t.Fatalf("successful Stage left candidate key live: %v", err)
		}
	}

	backend.publishErr = errBackend
	if err := r.Publish(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Publish = %v", err)
	}
	if m.CurrentID() != (ake.SignedPreKeyID{}) {
		t.Fatal("failed Publish activated candidate")
	}
	backend.publishErr = nil
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}

	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("RetirePrevious without grace = %v", err)
	}
	r2, err := m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.discardErr = errBackend
	if err := r2.Abort(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Abort = %v", err)
	}
	if _, err := m.PrepareRotation(testParams(1), 1); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("PrepareRotation after failed discard = %v", err)
	}
	backend.discardErr = nil
	if err := r2.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.spk.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("aborted signed prekey remains live: %v", err)
	}

	r3, err := m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	preparedOTKs := append([]*ake.OneTimePreKeyPair(nil), r3.otks...)
	if err := r3.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := r3.spk.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("prepared abort left signed prekey live: %v", err)
	}
	for _, key := range preparedOTKs {
		if _, _, err := key.Private(); !errors.Is(err, ake.ErrZeroed) {
			t.Fatalf("prepared abort left one-time prekey live: %v", err)
		}
	}
	if len(backend.discarded) != 1 {
		t.Fatalf("prepared abort called Discard: %v", backend.discarded)
	}
}

func TestPrivateEpochClearScrubsMLKEMSeedBackingBytes(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.Abort(context.Background()); err != nil {
			t.Errorf("Abort: %v", err)
		}
	}()

	var seeds [][]byte
	backend.stageHook = func() {
		for i := range backend.seenStage.OneTimePreKeys {
			seeds = append(seeds, backend.seenStage.OneTimePreKeys[i].MLKEMSeed)
		}
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 2 {
		t.Fatalf("captured ML-KEM seeds = %d, want 2", len(seeds))
	}
	for i, seed := range seeds {
		if !allZero(seed) {
			t.Fatalf("Stage retained ML-KEM seed backing bytes %d", i)
		}
	}
}

type commitErrorBackend struct {
	*memoryBackend
	fail bool
}

type commitStageErrorBackend struct {
	*memoryBackend
}

type commitDiscardErrorBackend struct {
	*memoryBackend
	fail bool
}

type commitRetireErrorBackend struct {
	*memoryBackend
	fail bool
}

type commitReplenishErrorBackend struct {
	*memoryBackend
	fail bool
}

func (b *commitDiscardErrorBackend) Discard(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := b.memoryBackend.Discard(ctx, id); err != nil {
		return err
	}
	if b.fail {
		return errBackend
	}
	return nil
}

func (b *commitRetireErrorBackend) Retire(ctx context.Context, id ake.SignedPreKeyID) error {
	if err := b.memoryBackend.Retire(ctx, id); err != nil {
		return err
	}
	if b.fail {
		return errBackend
	}
	return nil
}

func (b *commitReplenishErrorBackend) Replenish(ctx context.Context, batch *PrivateReplenishment) error {
	if err := b.memoryBackend.Replenish(ctx, batch); err != nil {
		return err
	}
	if b.fail {
		return errBackend
	}
	return nil
}

func (b *commitStageErrorBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	if err := b.memoryBackend.Stage(ctx, p); err != nil {
		return err
	}
	return errBackend
}

func TestCommittedStageErrorIsDiscardedOnAbort(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := &commitStageErrorBackend{memoryBackend: new(memoryBackend)}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(testParams(0), 3)
	if err != nil {
		t.Fatal(err)
	}
	public := r.Public()
	if err := r.Stage(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Stage = %v, want committed error", err)
	}
	backend.mu.Lock()
	_, staged := backend.staged[public.ID]
	backend.mu.Unlock()
	if !staged {
		t.Fatal("probe backend did not commit private epoch")
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	_, staged = backend.staged[public.ID]
	discarded := append([]ake.SignedPreKeyID(nil), backend.discarded...)
	backend.mu.Unlock()
	if staged || len(discarded) != 1 || discarded[0] != public.ID {
		t.Fatalf("Abort after ambiguous Stage: staged=%v discarded=%v", staged, discarded)
	}
	if _, err := r.spk.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("Abort left candidate SPK live: %v", err)
	}
}

func TestAbnormalStageIsDiscardedOnAbort(t *testing.T) {
	for _, exit := range []struct {
		name string
		fn   func()
	}{
		{name: "panic", fn: func() { panic("backend stopped") }},
		{name: "Goexit", fn: runtime.Goexit},
	} {
		t.Run(exit.name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			r, err := m.PrepareRotation(testParams(0), 1)
			if err != nil {
				t.Fatal(err)
			}
			backend.stageHook = exit.fn
			runAbnormal(t, func() { _ = r.Stage(context.Background()) })
			backend.stageHook = nil
			if err := r.Abort(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := backend.discarded; len(got) != 1 || got[0] != r.public.ID {
				t.Fatalf("Discard calls = %v", got)
			}
		})
	}
}

func (b *commitErrorBackend) Publish(ctx context.Context, p PublicEpoch) error {
	if err := b.memoryBackend.Publish(ctx, p); err != nil {
		return err
	}
	if b.fail {
		return errBackend
	}
	return nil
}

type commitThenRejectRetryBackend struct {
	*memoryBackend
	calls int
}

func (b *commitThenRejectRetryBackend) Publish(ctx context.Context, p PublicEpoch) error {
	b.calls++
	switch b.calls {
	case 1:
		if err := b.memoryBackend.Publish(ctx, p); err != nil {
			return err
		}
		return errBackend
	case 2:
		return fmt.Errorf("duplicate OTK id: %w", ErrNotPublished)
	default:
		return b.memoryBackend.Publish(ctx, p)
	}
}

func TestCommittedPublishErrorCannotBeAborted(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := &commitErrorBackend{memoryBackend: new(memoryBackend), fail: true}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Publish = %v", err)
	}
	if backend.published.ID != r.Public().ID {
		t.Fatal("probe backend did not commit publication")
	}
	if err := r.Abort(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Abort after ambiguous publication = %v, want ErrInvalidState", err)
	}
	if _, ok := backend.staged[backend.published.ID]; !ok {
		t.Fatal("ambiguous publication lost its staged private epoch")
	}
	backend.fail = false
	if err := r.Publish(context.Background()); err != nil {
		t.Fatalf("idempotent Publish retry: %v", err)
	}
	if m.CurrentID() != backend.published.ID {
		t.Fatal("successful retry did not activate published epoch")
	}
}

func TestDefinitelyRejectedPublishRetryRemainsAmbiguous(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := &commitThenRejectRetryBackend{memoryBackend: new(memoryBackend)}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("first Publish = %v, want ambiguous error", err)
	}
	if err := r.Publish(context.Background()); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("retry Publish = %v, want ErrNotPublished", err)
	}
	if err := r.Abort(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Abort after rejected retry = %v, want ErrInvalidState", err)
	}
	if _, ok := backend.staged[r.public.ID]; !ok {
		t.Fatal("rejected retry allowed the committed epoch's private state to be discarded")
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Fatalf("exact idempotent retry = %v", err)
	}
	if m.CurrentID() != backend.published.ID {
		t.Fatal("successful exact retry did not activate the published epoch")
	}
}

func TestDefinitelyRejectedPublishCanBeAborted(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.publishErr = fmt.Errorf("duplicate OTK id: %w", ErrNotPublished)
	if err := r.Publish(context.Background()); !errors.Is(err, ErrNotPublished) {
		t.Fatalf("Publish = %v, want ErrNotPublished", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("Abort after definite rejection = %v", err)
	}
	if len(backend.discarded) != 1 || backend.discarded[0] != r.public.ID {
		t.Fatalf("Discard calls = %v", backend.discarded)
	}
	if next, err := m.PrepareRotation(testParams(1), 1); err != nil {
		t.Fatalf("definite rejection wedged manager: %v", err)
	} else if err := next.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestFailedStageAndFailedDiscardRequireAbortRetry(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	backend.stageErr = errBackend
	if err := r.Stage(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Stage = %v, want backend error", err)
	}
	backend.stageErr = nil
	backend.discardErr = errBackend
	if err := r.Abort(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Abort = %v, want backend error", err)
	}
	r.mu.Lock()
	state := r.state
	r.mu.Unlock()
	if state != rotationDiscardRetry {
		t.Fatalf("rotation state = %d, want discard retry", state)
	}
	if err := r.Stage(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Stage after failed Discard = %v, want ErrInvalidState", err)
	}
	if err := r.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Publish after failed Discard = %v, want ErrInvalidState", err)
	}
	backend.discardErr = nil
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("retry Abort = %v", err)
	}
	if next, err := m.PrepareRotation(testParams(1), 1); err != nil {
		t.Fatalf("PrepareRotation after retry Abort = %v", err)
	} else if err := next.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestCommittedDiscardErrorCannotBePublished(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := &commitDiscardErrorBackend{memoryBackend: new(memoryBackend), fail: true}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Abort(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Abort = %v, want committed error", err)
	}
	backend.mu.Lock()
	_, staged := backend.staged[r.public.ID]
	backend.mu.Unlock()
	if staged {
		t.Fatal("probe backend did not commit Discard")
	}
	if err := r.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("Publish after ambiguous Discard = %v, want ErrInvalidState", err)
	}
	backend.fail = false
	if err := r.Abort(context.Background()); err != nil {
		t.Fatalf("idempotent Abort retry = %v", err)
	}
}

func TestAbnormalDiscardCanOnlyRetryAbort(t *testing.T) {
	for _, exit := range []struct {
		name string
		fn   func()
	}{
		{name: "panic", fn: func() { panic("backend stopped") }},
		{name: "Goexit", fn: runtime.Goexit},
	} {
		t.Run(exit.name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			r, err := m.PrepareRotation(testParams(0), 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Stage(context.Background()); err != nil {
				t.Fatal(err)
			}
			backend.discardHook = exit.fn
			runAbnormal(t, func() { _ = r.Abort(context.Background()) })
			if err := r.Publish(context.Background()); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("Publish after abnormal Discard = %v, want ErrInvalidState", err)
			}
			backend.discardHook = nil
			if err := r.Abort(context.Background()); err != nil {
				t.Fatalf("Abort retry = %v", err)
			}
		})
	}
}

func TestCommittedRetireErrorKeepsGraceClosedUntilRetry(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	backend := &commitRetireErrorBackend{memoryBackend: new(memoryBackend), fail: true}
	m, err := NewManager(id, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("RetirePrevious = %v, want committed error", err)
	}
	if err := m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("use after ambiguous retirement = %v, want ErrEpochUnavailable", err)
	}
	backend.fail = false
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("idempotent RetirePrevious retry = %v", err)
	}
	if got := m.PreviousID(); got != (ake.SignedPreKeyID{}) {
		t.Fatalf("previous after retirement retry = %q", got)
	}
}

func TestBackendCallbacksCanInspectRotationWithoutDeadlock(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	backend.stageHook = func() { _ = r.Public() }
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.publishHook = func() { _ = r.Public() }
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	r, err = m.PrepareRotation(testParams(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.discardHook = func() { _ = r.Public() }
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentRotationTransitionReturnsBusy(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	backend.stageHook = func() { close(entered); <-release }
	done := make(chan error, 1)
	go func() { done <- r.Stage(context.Background()) }()
	<-entered
	for name, call := range map[string]func() error{
		"Stage":   func() error { return r.Stage(context.Background()) },
		"Publish": func() error { return r.Publish(context.Background()) },
		"Abort":   func() error { return r.Abort(context.Background()) },
	} {
		if err := call(); !errors.Is(err, ErrBusy) {
			t.Fatalf("%s during Stage = %v, want ErrBusy", name, err)
		}
	}
	_ = r.Public()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRetirementCutsOffWithoutWaitingForUsersAndRequiresRetryAfterFailure(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	var held *ake.SignedPreKeyPair
	go func() {
		done <- m.WithSignedPreKey(first.ID, func(spk *ake.SignedPreKeyPair) error {
			held = spk
			close(entered)
			<-release
			_, err := spk.Private()
			return err
		})
	}()
	<-entered
	backendEntered := make(chan struct{})
	backendRelease := make(chan struct{})
	backend.retireHook = func() { close(backendEntered); <-backendRelease }
	backend.retireErr = errBackend
	retired := make(chan error, 1)
	go func() { retired <- m.RetirePrevious(context.Background()) }()
	select {
	case <-backendEntered:
	case err := <-retired:
		close(release)
		if callbackErr := <-done; callbackErr != nil {
			t.Fatal(callbackErr)
		}
		t.Fatalf("RetirePrevious returned before backend cutoff while a callback was active: %v", err)
	}
	if err := m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("new use after retirement started = %v, want ErrEpochUnavailable", err)
	}
	close(backendRelease)
	if err := <-retired; !errors.Is(err, errBackend) {
		t.Fatalf("RetirePrevious = %v", err)
	}
	if err := m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("use after ambiguous retirement = %v, want ErrEpochUnavailable", err)
	}
	backend.retireHook = nil
	backend.retireErr = nil
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.PreviousID() != (ake.SignedPreKeyID{}) {
		t.Fatal("successful retirement kept the grace epoch installed")
	}
	if r, err := m.PrepareRotation(testParams(2), 1); err != nil {
		t.Fatalf("active old callback froze the next rotation: %v", err)
	} else if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := held.Private(); err != nil {
		t.Fatalf("held signed prekey was scrubbed before its callback returned: %v", err)
	}
	if err := m.Close(); !errors.Is(err, ErrEpochInUse) {
		close(release)
		if callbackErr := <-done; callbackErr != nil {
			t.Fatal(callbackErr)
		}
		t.Fatalf("Close with detached callback = %v, want ErrEpochInUse", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := held.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("retired signed prekey after callback = %v, want ErrZeroed", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close after detached callback = %v", err)
	}
}

func TestConcurrentRetirementIsRefused(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	probe := &concurrentRetireBackend{
		memoryBackend: backend,
		entered:       make(chan struct{}),
		release:       make(chan struct{}),
	}
	m.backend = newManagerBackend(probe)
	done := make(chan error, 1)
	go func() { done <- m.RetirePrevious(context.Background()) }()
	<-probe.entered
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrBusy) {
		close(probe.release)
		<-done
		t.Fatalf("concurrent RetirePrevious = %v, want ErrBusy", err)
	}
	close(probe.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type concurrentRetireBackend struct {
	*memoryBackend
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *concurrentRetireBackend) Retire(_ context.Context, _ ake.SignedPreKeyID) error {
	if b.calls.Add(1) != 1 {
		return errors.New("second retirement reached backend")
	}
	close(b.entered)
	<-b.release
	return nil
}

func TestRetirementWithoutActiveCallbackScrubsPreviousKey(t *testing.T) {
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	var previous *ake.SignedPreKeyPair
	if err := m.WithSignedPreKey(first.ID, func(spk *ake.SignedPreKeyPair) error {
		previous = spk
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := previous.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("retired signed prekey remains live: %v", err)
	}
}

func TestRetirementCancellationRequiresRetry(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	// The backend reports a context that ended while its Retire was in
	// progress, which leaves it unknown whether the retirement committed.
	backend.retireErr = context.Canceled
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("RetirePrevious = %v, want context.Canceled", err)
	}
	if err := m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("use after cancelled retirement = %v, want ErrEpochUnavailable", err)
	}
	backend.retireErr = nil
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("retry retirement: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestWithSignedPreKeyReleasesReferenceAfterPanic(t *testing.T) {
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("callback did not panic")
			}
		}()
		_ = m.WithSignedPreKey(first.ID, func(*ake.SignedPreKeyPair) error { panic("stop") })
	}()
	if err := m.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("panic leaked epoch reference: %v", err)
	}
}

func TestManagerCloseIsFailClosedAndScrubsEpochs(t *testing.T) {
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, second := stageAndPublish(t, m, testParams(1), 1)
	var firstSPK, secondSPK *ake.SignedPreKeyPair
	if err := m.WithSignedPreKey(first.ID, func(spk *ake.SignedPreKeyPair) error {
		firstSPK = spk // test-only inspection after Close
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- m.WithSignedPreKey(second.ID, func(spk *ake.SignedPreKeyPair) error {
			secondSPK = spk // test-only inspection after Close
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	if err := m.Close(); !errors.Is(err, ErrEpochInUse) {
		t.Fatalf("Close during callback = %v, want ErrEpochInUse", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := firstSPK.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("Close left grace signed prekey live: %v", err)
	}
	if _, err := secondSPK.Private(); !errors.Is(err, ake.ErrZeroed) {
		t.Fatalf("Close left current signed prekey live: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("repeated Close: %v", err)
	}
	if _, err := m.PrepareRotation(testParams(2), 1); !errors.Is(err, ErrClosed) {
		t.Fatalf("PrepareRotation after Close = %v", err)
	}
	if err := m.WithSignedPreKey(second.ID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("WithSignedPreKey after Close = %v", err)
	}
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("RetirePrevious after Close = %v", err)
	}
}

func TestManagerCloseRefusesPendingRotation(t *testing.T) {
	_, _, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("Close with pending rotation = %v, want ErrRotationPending", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReplenishmentLifecycle(t *testing.T) {
	id, backend, m := newTestManager(t)
	_, initial := stageAndPublish(t, m, testParams(0), 2)
	batch, err := m.PrepareReplenishment(3)
	if err != nil {
		t.Fatal(err)
	}
	if got := batch.EpochID(); got != initial.ID {
		t.Fatalf("EpochID = %q, want %q", got, initial.ID)
	}
	public := batch.Public()
	expectedBatchID := replenishmentBatchID(initial.ID, public)
	if batch.batchID != expectedBatchID {
		t.Fatal("prepared replenishment has the wrong content-derived BatchID")
	}
	reversed := append([]ake.OneTimePreKey(nil), public...)
	reversed[0], reversed[1] = reversed[1], reversed[0]
	if replenishmentBatchID(initial.ID, reversed) == expectedBatchID {
		t.Fatal("replenishment BatchID does not bind record order")
	}
	owned := append([]*ake.OneTimePreKeyPair(nil), batch.keys...)
	if len(public) != 3 {
		t.Fatalf("Public records = %d, want 3", len(public))
	}
	public[0].Signature[0] ^= 0xff
	if public[0].Signature[0] == batch.Public()[0].Signature[0] {
		t.Fatal("Public returned an aliased signature")
	}
	if err := batch.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	if backend.seenReplenishment == nil || backend.seenReplenishment.BatchID != expectedBatchID {
		t.Fatal("backend received the wrong replenishment BatchID")
	}
	for i, key := range owned {
		if _, _, err := key.Private(); err == nil {
			t.Fatalf("committed local key %d remains live", i)
		}
	}
	verified, err := initial.Bundle.Verify(ake.VerifyOptions{
		Context:          testParams(0).Context,
		ExpectedPartyID:  testParams(0).PartyID,
		ExpectedIdentity: id.Public(),
		Now:              testParams(0).Timestamp,
		MaxAge:           time.Minute,
		MaxFutureSkew:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	gotPublic := append([]ake.OneTimePreKey(nil), backend.published.OneTimePreKeys...)
	gotPrivate := len(backend.staged[initial.ID].OneTimePreKeys)
	backend.mu.Unlock()
	if len(gotPublic) != 5 || gotPrivate != 5 {
		t.Fatalf("replenished totals: public=%d private=%d, want 5 each", len(gotPublic), gotPrivate)
	}
	for _, record := range gotPublic[2:] {
		if _, err := record.Verify(verified); err != nil {
			t.Fatalf("verify replenished record: %v", err)
		}
	}
	next, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatalf("next replenishment after commit: %v", err)
	}
	if err := next.Abort(); err != nil {
		t.Fatal(err)
	}
}

func TestReplenishmentAmbiguousCommitCanRetryAfterConsumption(t *testing.T) {
	id, base, original := newTestManager(t)
	_ = id
	_, initial := stageAndPublish(t, original, testParams(0), 1)
	backend := &commitReplenishErrorBackend{memoryBackend: base, fail: true}
	original.backend = newManagerBackend(backend)
	batch, err := original.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("first Commit = %v, want backend error", err)
	}
	consumed := batch.Public()[0].ID
	base.mu.Lock()
	stored := base.staged[initial.ID]
	for i := range stored.OneTimePreKeys {
		if stored.OneTimePreKeys[i].Record.ID == consumed {
			stored.OneTimePreKeys = append(stored.OneTimePreKeys[:i], stored.OneTimePreKeys[i+1:]...)
			break
		}
	}
	base.staged[initial.ID] = stored
	for i := range base.published.OneTimePreKeys {
		if base.published.OneTimePreKeys[i].ID == consumed {
			base.published.OneTimePreKeys = append(base.published.OneTimePreKeys[:i], base.published.OneTimePreKeys[i+1:]...)
			break
		}
	}
	base.mu.Unlock()
	backend.fail = false
	if err := batch.Commit(context.Background()); err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	base.mu.Lock()
	got := len(base.staged[initial.ID].OneTimePreKeys)
	base.mu.Unlock()
	if got != 2 {
		t.Fatalf("idempotent retry republished consumed key: stored %d keys, want 2", got)
	}
}

func TestReplenishmentAmbiguousCommitMayAbortAndUnblockManager(t *testing.T) {
	_, base, manager := newTestManager(t)
	_, _ = stageAndPublish(t, manager, testParams(0), 1)
	backend := &commitReplenishErrorBackend{memoryBackend: base, fail: true}
	manager.backend = newManagerBackend(backend)
	batch, err := manager.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	owned := append([]*ake.OneTimePreKeyPair(nil), batch.keys...)
	if err := batch.Commit(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Commit = %v, want backend error", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatalf("Abort after ambiguous Commit: %v", err)
	}
	for i, key := range owned {
		if _, _, err := key.Private(); err == nil {
			t.Fatalf("aborted local key %d remains live", i)
		}
	}
	next, err := manager.PrepareReplenishment(1)
	if err != nil {
		t.Fatalf("manager remains wedged after Abort: %v", err)
	}
	if err := next.Abort(); err != nil {
		t.Fatal(err)
	}
}

func TestReplenishmentAmbiguousAbortUnblocksRetirement(t *testing.T) {
	_, base, manager := newTestManager(t)
	_, _ = stageAndPublish(t, manager, testParams(0), 1)
	_, _ = stageAndPublish(t, manager, testParams(1), 1)
	backend := &commitReplenishErrorBackend{memoryBackend: base, fail: true}
	manager.backend = newManagerBackend(backend)
	batch, err := manager.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := batch.Commit(context.Background()); !errors.Is(err, errBackend) {
		t.Fatalf("Commit = %v, want backend error", err)
	}
	if err := manager.RetirePrevious(context.Background()); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("RetirePrevious before Abort = %v, want ErrReplenishmentPending", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatalf("Abort after ambiguous Commit: %v", err)
	}
	if err := manager.RetirePrevious(context.Background()); err != nil {
		t.Fatalf("RetirePrevious after Abort: %v", err)
	}
}

func TestReplenishmentDefiniteFailureMayAbort(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	batch, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	backend.replenishErr = fmt.Errorf("refused: %w", ErrNotReplenished)
	if err := batch.Commit(context.Background()); !errors.Is(err, ErrNotReplenished) {
		t.Fatalf("Commit = %v, want ErrNotReplenished", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareReplenishment(1); err != nil {
		t.Fatalf("replenishment after abort: %v", err)
	}
}

func TestReplenishmentBlocksRotationAndClose(t *testing.T) {
	_, _, m := newTestManager(t)
	if _, err := m.PrepareReplenishment(1); !errors.Is(err, ErrEpochUnavailable) {
		t.Fatalf("before publication = %v, want ErrEpochUnavailable", err)
	}
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	batch, err := m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(testParams(1), 1); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("PrepareRotation during replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := m.Close(); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("Close during replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	batch, err = m.PrepareReplenishment(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.RetirePrevious(context.Background()); !errors.Is(err, ErrReplenishmentPending) {
		t.Fatalf("Retire during replenishment = %v, want ErrReplenishmentPending", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerCloseRefusesRetirementInFlight(t *testing.T) {
	_, backend, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	entered := make(chan struct{})
	release := make(chan struct{})
	backend.retireHook = func() {
		close(entered)
		<-release
	}
	done := make(chan error, 1)
	go func() { done <- m.RetirePrevious(context.Background()) }()
	<-entered
	if err := m.Close(); !errors.Is(err, ErrBusy) {
		t.Fatalf("Close during retirement = %v, want ErrBusy", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("RetirePrevious = %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestBackendAbnormalExitLeavesSafeRetryableState(t *testing.T) {
	for _, exit := range []struct {
		name string
		fn   func()
	}{
		{name: "panic", fn: func() { panic("backend stopped") }},
		{name: "Goexit", fn: runtime.Goexit},
	} {
		t.Run(exit.name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			r, err := m.PrepareRotation(testParams(0), 1)
			if err != nil {
				t.Fatal(err)
			}
			backend.stageHook = exit.fn
			runAbnormal(t, func() { _ = r.Stage(context.Background()) })
			assertPrivateCleared(t, backend.seenStage)
			backend.stageHook = nil
			if err := r.Stage(context.Background()); err != nil {
				t.Fatalf("retry Stage: %v", err)
			}

			backend.publishHook = exit.fn
			runAbnormal(t, func() { _ = r.Publish(context.Background()) })
			if m.CurrentID() != (ake.SignedPreKeyID{}) {
				t.Fatal("abnormal Publish activated candidate")
			}
			if err := r.Abort(context.Background()); !errors.Is(err, ErrInvalidState) {
				t.Fatalf("Abort after ambiguous Publish = %v, want ErrInvalidState", err)
			}
			backend.publishHook = nil
			if err := r.Publish(context.Background()); err != nil {
				t.Fatalf("retry Publish: %v", err)
			}

			firstID := m.CurrentID()
			_, _ = stageAndPublish(t, m, testParams(1), 1)
			backend.retireHook = exit.fn
			runAbnormal(t, func() { _ = m.RetirePrevious(context.Background()) })
			if err := m.WithSignedPreKey(firstID, func(*ake.SignedPreKeyPair) error { return nil }); !errors.Is(err, ErrEpochUnavailable) {
				t.Fatalf("use after abnormal Retire = %v, want ErrEpochUnavailable", err)
			}
			backend.retireHook = nil
			if err := m.RetirePrevious(context.Background()); err != nil {
				t.Fatalf("retry Retire: %v", err)
			}

			batch, err := m.PrepareReplenishment(1)
			if err != nil {
				t.Fatal(err)
			}
			backend.replenishHook = exit.fn
			runAbnormal(t, func() { _ = batch.Commit(context.Background()) })
			assertReplenishmentCleared(t, backend.seenReplenishment, backend.replenishmentSeed)
			if err := batch.Abort(); err != nil {
				t.Fatalf("Abort after abnormal Replenish: %v", err)
			}
			next, err := m.PrepareReplenishment(1)
			if err != nil {
				t.Fatalf("manager remains wedged after abnormal Replenish: %v", err)
			}
			if err := next.Abort(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPublicAndStageArgumentsDoNotAliasManagerState(t *testing.T) {
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	a := r.Public()
	a.Bundle.Signature[0] ^= 0xff
	a.OneTimePreKeys[0].Signature[0] ^= 0xff
	b := r.Public()
	if a.Bundle.Signature[0] == b.Bundle.Signature[0] || a.OneTimePreKeys[0].Signature[0] == b.OneTimePreKeys[0].Signature[0] {
		t.Fatal("Public returned aliased signatures")
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertPrivateCleared(t, backend.seenStage)
	if err := r.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.published.Bundle.Signature[0] ^= 0xff
	if got := r.Public(); got.Bundle.Signature[0] == backend.published.Bundle.Signature[0] {
		t.Fatal("backend publication aliases rotation state")
	}
}

func TestNewManagerValidatesInitialAndPrepareRotationCount(t *testing.T) {
	id1, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id1.Zero()
	id2, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id2.Zero()
	spk, err := id1.NewSignedPreKey(testParams(0))
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	if _, err := NewManager(id2, new(memoryBackend), spk); err == nil {
		t.Fatal("NewManager accepted another identity's signed prekey")
	}
	m, err := NewManager(id1, new(memoryBackend), spk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(testParams(1), 0); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("PrepareRotation count zero = %v", err)
	}
}

func TestRestoreManagerCurrentAndGraceAfterRestart(t *testing.T) {
	identity, backend, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, second := stageAndPublish(t, m, testParams(1), 1)
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	current := restoreSignedPreKey(t, identity, backend, second.ID)
	previous := restoreSignedPreKey(t, identity, backend, first.ID)
	restored, err := RestoreManager(identity, backend, RestoreState{
		Current: current, Previous: previous, PublishedID: backend.published.ID,
	})
	if err != nil {
		current.Zero()
		previous.Zero()
		t.Fatal(err)
	}
	if restored.CurrentID() != second.ID || restored.PreviousID() != first.ID {
		t.Fatalf("restored current=%q previous=%q", restored.CurrentID(), restored.PreviousID())
	}
	if err := restored.WithSignedPreKey(first.ID, func(spk *ake.SignedPreKeyPair) error {
		if spk.ID() != first.ID {
			return fmt.Errorf("selected %q", spk.ID())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := restored.RetirePrevious(context.Background()); err != nil {
		t.Fatal(err)
	}
	if restored.PreviousID() != (ake.SignedPreKeyID{}) || restored.CurrentID() != second.ID {
		t.Fatal("retirement changed restored current epoch")
	}
	if err := restored.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreManagerRejectsInconsistentStateWithoutAdoptingKeys(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	other, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	backend := new(memoryBackend)
	current, err := identity.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()
	previous, err := identity.NewSignedPreKey(testParams(0))
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Zero()
	newer, err := identity.NewSignedPreKey(testParams(2))
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Zero()
	sameTimestamp, err := identity.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer sameTimestamp.Zero()
	wrongParty, err := identity.NewSignedPreKey(ake.SignParams{
		Context: testParams(0).Context, PartyID: "mallory", Timestamp: testParams(0).Timestamp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wrongParty.Zero()
	otherIdentityKey, err := other.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer otherIdentityKey.Zero()

	otherPrevious, err := other.NewSignedPreKey(testParams(0))
	if err != nil {
		t.Fatal(err)
	}
	defer otherPrevious.Zero()

	for name, state := range map[string]RestoreState{
		"previous without current":    {Previous: previous},
		"published without current":   {PublishedID: current.ID()},
		"missing published id":        {Current: current},
		"mismatched published id":     {Current: current, PublishedID: previous.ID()},
		"same epoch twice":            {Current: current, Previous: current, PublishedID: current.ID()},
		"previous is newer":           {Current: current, Previous: newer, PublishedID: current.ID()},
		"previous has same timestamp": {Current: current, Previous: sameTimestamp, PublishedID: current.ID()},
		"different party":             {Current: current, Previous: wrongParty, PublishedID: current.ID()},
		"different identity":          {Current: otherIdentityKey, PublishedID: otherIdentityKey.ID()},
		"previous different identity": {Current: current, Previous: otherPrevious, PublishedID: current.ID()},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := RestoreManager(identity, backend, state); err == nil {
				t.Fatal("RestoreManager accepted inconsistent state")
			}
		})
	}
	if _, err := current.Private(); err != nil {
		t.Fatalf("failed restore adopted or zeroed current: %v", err)
	}
	if _, err := previous.Private(); err != nil {
		t.Fatalf("failed restore adopted or zeroed previous: %v", err)
	}
}

func TestRestoreTimestampFloorAppliesWithoutCurrentEpoch(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	floor := testParams(5).Timestamp
	m, err := RestoreManager(id, new(memoryBackend), RestoreState{TimestampFloor: floor})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PrepareRotation(testParams(5), 1); !errors.Is(err, ErrEpochRollback) {
		t.Fatalf("PrepareRotation at floor = %v, want ErrEpochRollback", err)
	}
	r, err := m.PrepareRotation(testParams(6), 1)
	if err != nil {
		t.Fatalf("PrepareRotation after floor = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareRotationRejectsFarFutureTimestampAndRemainsUsable(t *testing.T) {
	_, _, m := newTestManager(t)
	params := testParams(0)
	params.Timestamp = time.Now().UTC().Add(MaxEpochFutureSkew + time.Minute)
	if _, err := m.PrepareRotation(params, 1); !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("PrepareRotation far future = %v, want ErrEpochFuture", err)
	}
	if m.pending != nil || m.preparing {
		t.Fatalf("rejected future candidate changed manager: pending=%v preparing=%v", m.pending != nil, m.preparing)
	}
	params.Timestamp = time.Now().UTC()
	r, err := m.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation current timestamp after rejection = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestFutureSkewBoundaryIsInclusive(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := WithClock(func() time.Time { return now })
	m, err := RestoreManager(id, new(memoryBackend), RestoreState{}, clock)
	if err != nil {
		t.Fatal(err)
	}
	params := ake.SignParams{
		Context: "prekey-manager-test", PartyID: "bob",
		Timestamp: now.Add(MaxEpochFutureSkew),
	}
	r, err := m.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation at future-skew boundary: %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	params.Timestamp = now.Add(MaxEpochFutureSkew + 500*time.Millisecond)
	r, err = m.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation within canonical future-skew second: %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	params.Timestamp = now.Add(MaxEpochFutureSkew + time.Second)
	if _, err := m.PrepareRotation(params, 1); !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("PrepareRotation past future-skew boundary = %v, want ErrEpochFuture", err)
	}
	if _, err := RestoreManager(id, new(memoryBackend), RestoreState{
		TimestampFloor: now.Add(MaxEpochFutureSkew),
	}, clock); err != nil {
		t.Fatalf("Restore at future-skew boundary: %v", err)
	}
	if _, err := RestoreManager(id, new(memoryBackend), RestoreState{
		TimestampFloor: now.Add(MaxEpochFutureSkew + time.Second),
	}, clock); !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("Restore past future-skew boundary = %v, want ErrEpochFuture", err)
	}
}

// A Manager given a clock reads the time from it and from nowhere else: a
// timestamp far from the system clock is accepted or refused by where the
// supplied clock stands, in NewManager, in PrepareRotation and as the clock
// moves. Without the option, and with a nil clock, the system clock decides.
func TestManagerReadsTheClockItIsGiven(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	// Ten years ahead of any system clock this test runs under.
	now := time.Now().UTC().AddDate(10, 0, 0).Truncate(time.Second)
	clock := WithClock(func() time.Time { return now })
	params := ake.SignParams{Context: "prekey-manager-test", PartyID: "bob", Timestamp: now}

	initial, err := id.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Zero()
	for name, options := range map[string][]ManagerOption{
		"no option":    nil,
		"a nil clock":  {WithClock(nil)},
		"a nil option": {nil},
	} {
		if _, err := NewManager(id, new(memoryBackend), initial, options...); !errors.Is(err, ErrEpochFuture) {
			t.Fatalf("%s: NewManager with an epoch ten years ahead = %v, want ErrEpochFuture", name, err)
		}
	}
	m, err := NewManager(id, new(memoryBackend), nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation at the supplied clock's time: %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The clock is read at each call, not once.
	params.Timestamp = now.Add(time.Hour)
	if _, err := m.PrepareRotation(params, 1); !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("PrepareRotation an hour ahead of the supplied clock = %v, want ErrEpochFuture", err)
	}
	now = now.Add(time.Hour)
	r, err = m.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation after the supplied clock moved on: %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A later option replaces an earlier one.
	if _, err := RestoreManager(id, new(memoryBackend), RestoreState{TimestampFloor: now}, clock, WithClock(nil)); !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("RestoreManager with the system clock restored = %v, want ErrEpochFuture", err)
	}
}

func TestRestoreRejectsFarFutureFloorAndCurrent(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	future := time.Now().UTC().Add(MaxEpochFutureSkew + time.Minute)
	if _, err := RestoreManager(id, new(memoryBackend), RestoreState{TimestampFloor: future}); !errors.Is(err, ErrRestoreState) || !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("RestoreManager future floor = %v, want ErrRestoreState and ErrEpochFuture", err)
	}
	spk, err := id.NewSignedPreKey(ake.SignParams{Context: "prekey-manager-test", PartyID: "bob", Timestamp: future})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	if _, err := RestoreManager(id, new(memoryBackend), RestoreState{Current: spk, PublishedID: spk.ID()}); !errors.Is(err, ErrRestoreState) || !errors.Is(err, ErrEpochFuture) {
		t.Fatalf("RestoreManager future current = %v, want ErrRestoreState and ErrEpochFuture", err)
	}
}

func TestRestoreRejectsCurrentBeforeTimestampFloor(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	current, err := id.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()
	_, err = RestoreManager(id, new(memoryBackend), RestoreState{
		Current: current, PublishedID: current.ID(), TimestampFloor: testParams(2).Timestamp,
	})
	if !errors.Is(err, ErrRestoreState) {
		t.Fatalf("RestoreManager = %v, want ErrRestoreState", err)
	}
}

func assertPrivateCleared(t *testing.T, p *PrivateEpoch) {
	t.Helper()
	if p == nil {
		t.Fatal("backend did not receive private epoch")
	}
	if !allZero(p.SignedPreKeyPrivate[:]) {
		t.Fatal("Stage retained the signed prekey's private scalar in callback argument")
	}
	if len(p.SignedPreKeySignature) != ake.SignatureSize || allZero(p.SignedPreKeySignature) {
		t.Fatal("Stage zeroed the signed prekey's public signature in callback argument")
	}
	for i, key := range p.OneTimePreKeys {
		if !allZero(key.X25519Private[:]) || !allZero(key.MLKEMSeed) {
			t.Fatalf("Stage retained one-time-prekey private material %d in callback argument", i)
		}
		assertRecordKept(t, "Stage", i, key.Record)
	}
}

func assertReplenishmentCleared(t *testing.T, p *PrivateReplenishment, seeds [][]byte) {
	t.Helper()
	if p == nil {
		t.Fatal("backend did not receive private replenishment")
	}
	for i, key := range p.OneTimePreKeys {
		if !allZero(key.X25519Private[:]) || !allZero(key.MLKEMSeed) {
			t.Fatalf("Replenish retained one-time-prekey private material %d in callback argument", i)
		}
		assertRecordKept(t, "Replenish", i, key.Record)
	}
	for i, seed := range seeds {
		if !allZero(seed) {
			t.Fatalf("Replenish retained ML-KEM seed backing bytes %d", i)
		}
	}
}

// assertRecordKept fails unless record, a public record of a value handed to
// the backend's method call, still holds its identifiers, its keys and its
// signature after the call: the Manager zeroes only the private parts.
func assertRecordKept(t *testing.T, call string, i int, record ake.OneTimePreKey) {
	t.Helper()
	if record.ID == (ake.OneTimePreKeyID{}) || record.SignedPreKeyID == (ake.SignedPreKeyID{}) ||
		allZero(record.X25519[:]) || allZero(record.MLKEM[:]) || len(record.Signature) != ake.SignatureSize || allZero(record.Signature) {
		t.Fatalf("%s zeroed the public record of one-time prekey %d in callback argument", call, i)
	}
}

func allZero(p []byte) bool {
	for _, value := range p {
		if value != 0 {
			return false
		}
	}
	return true
}

func runAbnormal(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan bool, 1)
	go func() {
		returned := false
		defer func() {
			_ = recover()
			done <- returned
		}()
		fn()
		returned = true
	}()
	if returned := <-done; returned {
		t.Fatal("operation returned normally")
	}
}
