// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"edo.dev/ake"
)

// A retired grace epoch's signed prekey stays live until the last callback
// that uses it has returned, and not until the first: two callbacks hold
// the key when RetirePrevious succeeds, one returns, and the key the other
// still holds is whole. Close refuses while that callback runs. When it has
// returned, the key is scrubbed and Close succeeds.
func TestRetiredSignedPreKeyStaysLiveUntilItsLastCallbackReturns(t *testing.T) {
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)

	type use struct {
		release chan struct{}
		done    chan error
		held    *ake.SignedPreKeyPair
	}
	start := func() *use {
		u := &use{release: make(chan struct{}), done: make(chan error, 1)}
		entered := make(chan struct{})
		go func() {
			u.done <- m.WithSignedPreKey(first.ID, func(spk *ake.SignedPreKeyPair) error {
				u.held = spk
				close(entered)
				<-u.release
				_, err := spk.Private()
				return err
			})
		}()
		<-entered
		return u
	}
	one, other := start(), start()
	finish := func(u *use) error {
		close(u.release)
		return <-u.done
	}
	if err := m.RetirePrevious(context.Background()); err != nil {
		_, _ = finish(one), finish(other)
		t.Fatalf("RetirePrevious with two callbacks running: %v", err)
	}
	if err := finish(one); err != nil {
		_ = finish(other)
		t.Fatalf("the first callback to return read its signed prekey: %v", err)
	}
	if _, err := other.held.Private(); err != nil {
		_ = finish(other)
		t.Fatalf("the signed prekey was scrubbed when one of the two callbacks using it returned: %v", err)
	}
	if err := m.Close(); !errors.Is(err, ErrEpochInUse) {
		_ = finish(other)
		t.Fatalf("Close with one callback still running = %v, want ErrEpochInUse", err)
	}
	if err := finish(other); err != nil {
		t.Fatalf("the last callback read its signed prekey: %v", err)
	}
	for name, held := range map[string]*ake.SignedPreKeyPair{"first": one.held, "last": other.held} {
		if _, err := held.Private(); !errors.Is(err, ake.ErrZeroed) {
			t.Errorf("the retired signed prekey the %s callback held, after both returned: %v, want ErrZeroed", name, err)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close after the last callback: %v", err)
	}
}

// PrepareReplenishment refuses while another PrepareReplenishment is
// generating its batch, with ErrReplenishmentPending as its documentation
// states, and it refuses before it generates a key: two batches generated
// side by side would leave one of the callers with an error that names no
// state it can wait out. PrepareReplenishment generates its keys without
// the Manager's lock and has no point at which a test can hold it, so the
// test sets the mark it leaves for that time itself. A PrepareRotation meets
// the same refusal. With the mark gone both are taken.
func TestPrepareReplenishmentIsRefusedWhileAnotherIsBeingGenerated(t *testing.T) {
	_, _, m := newTestManager(t)
	_, _ = stageAndPublish(t, m, testParams(0), 1)

	m.mu.Lock()
	m.replenishing = true
	m.mu.Unlock()
	batch, err := m.PrepareReplenishment(1)
	if !errors.Is(err, ErrReplenishmentPending) || batch != nil {
		t.Errorf("PrepareReplenishment while another is generating its batch returned a batch %v and %v; want none and ErrReplenishmentPending", batch != nil, err)
	}
	m.mu.Lock()
	marked, pending := m.replenishing, m.replenishment
	m.mu.Unlock()
	if !marked || pending != nil {
		t.Fatalf("the refused PrepareReplenishment left the mark %v and a pending batch %v: want the other call's mark kept and nothing pending", marked, pending != nil)
	}
	if rotation, err := m.PrepareRotation(testParams(1), 1); !errors.Is(err, ErrReplenishmentPending) || rotation != nil {
		t.Errorf("PrepareRotation while a replenishment is being generated returned a rotation %v and %v; want none and ErrReplenishmentPending", rotation != nil, err)
	}

	m.mu.Lock()
	m.replenishing = false
	m.mu.Unlock()
	batch, err = m.PrepareReplenishment(1)
	if err != nil {
		t.Fatalf("PrepareReplenishment once no other is generating: %v", err)
	}
	if err := batch.Abort(); err != nil {
		t.Fatal(err)
	}
}

// How far a timestamp is ahead of the clock is the difference of their Unix
// seconds, and that difference does not fit an int64 when the clock reads a
// time before 1970 and the timestamp is near the end of the range: taken
// as a signed number it wraps to a negative one, and the timestamp furthest
// in the future would pass as not ahead at all. With such a clock, a
// restored floor is refused for every second more than MaxEpochFutureSkew
// ahead, up to the last; PrepareRotation refuses such a second with
// ErrEpochFuture within the years 1 to 9999 UTC and with ake.ErrUsage after
// them, and takes the last second that is not ahead.
func TestManagerRefusesFutureTimestampsWithAClockBeforeTheUnixEpoch(t *testing.T) {
	skew := int64(MaxEpochFutureSkew / time.Second)
	for _, c := range []struct {
		timestamp, clock int64
		ahead            bool
	}{
		{math.MaxInt64, -1, true},
		{math.MaxInt64, -86400, true},
		{math.MaxInt64, math.MinInt64 + 62135596800, true},
		{math.MaxInt64 - 62135596800, -86400, true},
		{1 << 62, -(1 << 62), true},
		{-86400 + skew + 1, -86400, true},
		{-86400 + skew, -86400, false},
		{-86400, -86400, false},
		{-86400 - 1, -86400, false},
		{math.MinInt64 + 62135596800, math.MaxInt64, false},
	} {
		if got := timestampTooFarAhead(time.Unix(c.timestamp, 0), time.Unix(c.clock, 0)); got != c.ahead {
			t.Errorf("a timestamp of %d s with the clock at %d s is too far ahead: %v, want %v", c.timestamp, c.clock, got, c.ahead)
		}
	}

	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	now := time.Unix(-86400, 0)
	clock := WithClock(func() time.Time { return now })
	for _, seconds := range append([]int64{now.Unix() + skew + 1, 1_800_000_000, 1 << 62, math.MaxInt64 - 62135596800}, wrappingSeconds...) {
		manager, err := NewManager(identity, new(memoryBackend), nil, clock)
		if err != nil {
			t.Fatal(err)
		}
		params := testParams(0)
		params.Timestamp = time.Unix(seconds, 0)
		rotation, err := manager.PrepareRotation(params, 1)
		if seconds > lastSecondOfYear9999 {
			if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrEpochFuture) || rotation != nil {
				t.Errorf("PrepareRotation with timestamp %d s and the clock at %d s returned a rotation %v and %v; want none and ake.ErrUsage", seconds, now.Unix(), rotation != nil, err)
			}
		} else if !errors.Is(err, ErrEpochFuture) || rotation != nil {
			t.Errorf("PrepareRotation with timestamp %d s and the clock at %d s returned a rotation %v and %v; want none and ErrEpochFuture", seconds, now.Unix(), rotation != nil, err)
		}
		if rotation != nil {
			_ = rotation.Abort(context.Background())
		}
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		restored, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: time.Unix(seconds, 0)}, clock)
		if !errors.Is(err, ErrRestoreState) || !errors.Is(err, ErrEpochFuture) || restored != nil {
			t.Errorf("RestoreManager with floor %d s and the clock at %d s returned a manager %v and %v; want none, ErrRestoreState and ErrEpochFuture", seconds, now.Unix(), restored != nil, err)
		}
		if restored != nil {
			_ = restored.Close()
		}
	}
	manager, err := NewManager(identity, new(memoryBackend), nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	params := testParams(0)
	params.Timestamp = time.Unix(now.Unix()+skew, 0)
	if _, err := manager.PrepareRotation(params, 1); err != nil {
		t.Fatalf("PrepareRotation with a timestamp MaxEpochFutureSkew ahead of a clock before 1970: %v", err)
	}
}
