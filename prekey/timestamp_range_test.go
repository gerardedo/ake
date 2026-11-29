// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"edo.dev/ake"
)

// wrappingSeconds are Unix seconds whose time.Time orders before every real
// time: time.Unix wraps from 2^63 - 62135596800 on, which is
// 9223371974719179008.
var wrappingSeconds = []int64{
	math.MaxInt64 - 62135596800 + 1,
	math.MaxInt64 - 1000,
	math.MaxInt64,
}

// A timestamp is too far ahead by its Unix seconds, whatever time.Time makes
// of them: a restored floor is refused with ErrEpochFuture for every second
// more than MaxEpochFutureSkew after the clock, up to the last one an int64
// holds. PrepareRotation refuses such a second with ErrEpochFuture within
// the years 1 to 9999 UTC, and with ake.ErrUsage after them, where no signed
// prekey is signed.
func TestManagerRefusesFutureTimestampsUpToTheEndOfTheSecondsRange(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	now := time.Unix(1_800_000_000, 0)
	clock := WithClock(func() time.Time { return now })
	ahead := append([]int64{now.Unix() + 301, 1 << 40, 1 << 62, math.MaxInt64 - 62135596800}, wrappingSeconds...)
	for _, seconds := range ahead {
		manager, err := NewManager(identity, new(memoryBackend), nil, clock)
		if err != nil {
			t.Fatal(err)
		}
		params := testParams(0)
		params.Timestamp = time.Unix(seconds, 0)
		rotation, err := manager.PrepareRotation(params, 1)
		if seconds > lastSecondOfYear9999 {
			if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrEpochFuture) || rotation != nil {
				t.Errorf("PrepareRotation with timestamp %d s = %v, %v; want ake.ErrUsage and not ErrEpochFuture", seconds, rotation, err)
			}
		} else if !errors.Is(err, ErrEpochFuture) || rotation != nil {
			t.Errorf("PrepareRotation with timestamp %d s = %v, %v; want ErrEpochFuture", seconds, rotation, err)
		}
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		restored, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: time.Unix(seconds, 0)}, clock)
		if !errors.Is(err, ErrRestoreState) || !errors.Is(err, ErrEpochFuture) || restored != nil {
			t.Errorf("RestoreManager with floor %d s = %v, %v; want ErrRestoreState and ErrEpochFuture", seconds, restored, err)
		}
	}
	// The last second that is not too far ahead is taken.
	manager, err := NewManager(identity, new(memoryBackend), nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	params := testParams(0)
	params.Timestamp = time.Unix(now.Unix()+300, 0)
	if _, err := manager.PrepareRotation(params, 1); err != nil {
		t.Fatalf("PrepareRotation with a timestamp MaxEpochFutureSkew ahead: %v", err)
	}
}

// The order of two epoch timestamps is the order of their Unix seconds also
// where time.Time values would order them the other way. An epoch is signed
// only for a second within the years 1 to 9999 UTC, and a floor can lie
// beyond them: with a clock near the end of the seconds range, an epoch is
// refused for not following the floor, the current epoch, or a restored
// state, up to the last second of the year 9999, and a floor at a second
// whose time.Time has wrapped, which orders before every real time, refuses
// that last epoch and a restored current epoch of it.
func TestManagerOrdersTimestampsByTheirUnixSeconds(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	// Signed seconds up to the last of the year 9999: every one is later
	// than the one before it.
	last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
	rising := []int64{1_800_000_000, last - 1, last}
	at := func(i int) ake.SignParams {
		params := testParams(0)
		params.Timestamp = time.Unix(rising[i], 0)
		return params
	}
	now := time.Unix(math.MaxInt64, 0)
	clock := WithClock(func() time.Time { return now })
	for i := 1; i < len(rising); i++ {
		older, err := identity.NewSignedPreKey(at(i - 1))
		if err != nil {
			t.Fatal(err)
		}
		newer, err := identity.NewSignedPreKey(at(i))
		if err != nil {
			t.Fatal(err)
		}
		floor := time.Unix(rising[i], 0)

		// A floor refuses an epoch dated at it or before it.
		empty, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: floor}, clock)
		if err != nil {
			t.Fatalf("floor %d s: %v", rising[i], err)
		}
		for _, j := range []int{i - 1, i} {
			if rotation, err := empty.PrepareRotation(at(j), 1); !errors.Is(err, ErrEpochRollback) || rotation != nil {
				t.Errorf("floor %d s, epoch at %d s: PrepareRotation = %v, %v; want ErrEpochRollback", rising[i], rising[j], rotation, err)
			}
		}
		if err := empty.Close(); err != nil {
			t.Fatal(err)
		}

		// A current epoch older than the floor is not restored.
		if m, err := RestoreManager(identity, new(memoryBackend), RestoreState{Current: older, PublishedID: older.ID(), TimestampFloor: floor}, clock); !errors.Is(err, ErrRestoreState) || m != nil {
			t.Errorf("current at %d s under floor %d s: RestoreManager = %v, %v; want ErrRestoreState", rising[i-1], rising[i], m, err)
		}
		// A previous epoch that does not predate the current one is not
		// restored.
		if m, err := RestoreManager(identity, new(memoryBackend), RestoreState{Current: older, Previous: newer, PublishedID: older.ID()}, clock); !errors.Is(err, ErrRestoreState) || m != nil {
			t.Errorf("previous at %d s, current at %d s: RestoreManager = %v, %v; want ErrRestoreState", rising[i], rising[i-1], m, err)
		}
		// In the right order both are restored, and the next epoch has to
		// follow the current one.
		m, err := RestoreManager(identity, new(memoryBackend), RestoreState{Current: newer, Previous: older, PublishedID: newer.ID()}, clock)
		if err != nil {
			t.Fatalf("previous at %d s, current at %d s: %v", rising[i-1], rising[i], err)
		}
		if err := m.RetirePrevious(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, j := range []int{i - 1, i} {
			if rotation, err := m.PrepareRotation(at(j), 1); !errors.Is(err, ErrEpochRollback) || rotation != nil {
				t.Errorf("current at %d s, epoch at %d s: PrepareRotation = %v, %v; want ErrEpochRollback", rising[i], rising[j], rotation, err)
			}
		}
		if i+1 < len(rising) {
			rotation, err := m.PrepareRotation(at(i+1), 1)
			if err != nil {
				t.Errorf("current at %d s, epoch at %d s: PrepareRotation = %v; want it taken", rising[i], rising[i+1], err)
			} else if err := rotation.Abort(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// Floors after the last signed second, at the second before time.Unix
	// wraps and at seconds whose time.Time has wrapped.
	newest, err := identity.NewSignedPreKey(at(len(rising) - 1))
	if err != nil {
		t.Fatal(err)
	}
	defer newest.Zero()
	for _, seconds := range append([]int64{math.MaxInt64 - 62135596800 - 1}, wrappingSeconds...) {
		floor := time.Unix(seconds, 0)
		empty, err := RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: floor}, clock)
		if err != nil {
			t.Fatalf("floor %d s: %v", seconds, err)
		}
		if rotation, err := empty.PrepareRotation(at(len(rising)-1), 1); !errors.Is(err, ErrEpochRollback) || rotation != nil {
			t.Errorf("floor %d s, epoch at %d s: PrepareRotation = %v, %v; want ErrEpochRollback", seconds, last, rotation, err)
		}
		if err := empty.Close(); err != nil {
			t.Fatal(err)
		}
		if m, err := RestoreManager(identity, new(memoryBackend), RestoreState{Current: newest, PublishedID: newest.ID(), TimestampFloor: floor}, clock); !errors.Is(err, ErrRestoreState) || m != nil {
			t.Errorf("current at %d s under floor %d s: RestoreManager = %v, %v; want ErrRestoreState", last, seconds, m, err)
		}
	}
}

// PrepareRotation answers a Timestamp outside the years 1 to 9999 UTC with
// ake.ErrUsage, as its documentation says, whatever the clock reads: with
// an ordinary clock, for which a timestamp of the year 10000 is also far
// ahead, and with a clock in the last minutes of the year 9999, for which
// it is not; the last second of the year 9999 is taken there. The count of
// one-time prekeys is checked as well, and the text of its error states
// the counts PrepareRotation and PrepareReplenishment take.
func TestPrepareRotationRefusesTimestampsOutsideTheSigningYearsAsUsage(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	near := time.Date(9999, 12, 31, 23, 58, 0, 0, time.UTC)
	for _, clock := range []time.Time{time.Now(), near} {
		manager, err := NewManager(identity, new(memoryBackend), nil, WithClock(func() time.Time { return clock }))
		if err != nil {
			t.Fatal(err)
		}
		for _, at := range []time.Time{
			time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
			time.Date(10000, 1, 1, 0, 1, 0, 0, time.UTC),
			time.Date(0, 12, 31, 23, 59, 59, 0, time.UTC),
		} {
			params := testParams(0)
			params.Timestamp = at
			rotation, err := manager.PrepareRotation(params, 1)
			if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrEpochFuture) || rotation != nil {
				t.Errorf("clock %v: PrepareRotation at %v = %v, %v; want ake.ErrUsage and not ErrEpochFuture", clock, at, rotation, err)
			}
		}
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
	}

	manager, err := NewManager(identity, new(memoryBackend), nil, WithClock(func() time.Time { return near }))
	if err != nil {
		t.Fatal(err)
	}
	params := testParams(0)
	params.Timestamp = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	rotation, err := manager.PrepareRotation(params, 1)
	if err != nil {
		t.Fatalf("PrepareRotation at the last second of the year 9999 = %v", err)
	}
	if err := rotation.Stage(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := rotation.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}

	want := fmt.Sprintf("%v: one-time-prekey count %%d is outside 1 to %d", ake.ErrUsage, ake.MaxOneTimePreKeys)
	for _, count := range []int{-1, 0, ake.MaxOneTimePreKeys + 1} {
		_, prepareErr := manager.PrepareRotation(testParams(1), count)
		_, replenishErr := manager.PrepareReplenishment(count)
		for name, err := range map[string]error{"PrepareRotation": prepareErr, "PrepareReplenishment": replenishErr} {
			if !errors.Is(err, ake.ErrUsage) || err.Error() != fmt.Sprintf(want, count) {
				t.Errorf("%s with %d one-time prekeys = %v, want ake.ErrUsage with the text %q", name, count, err, fmt.Sprintf(want, count))
			}
		}
	}
}
