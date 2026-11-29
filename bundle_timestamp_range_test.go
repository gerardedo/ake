// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"math"
	"testing"
	"time"
)

// A bundle's timestamp is judged as the Unix second it carries. From
// 2^63 - 62135596800 on, time.Unix wraps and the time.Time of the second
// orders before every real time; such a bundle is still from the future,
// not stale, and a rollback floor at such a second still refuses every
// earlier bundle. This package signs no second after the year 9999, so the
// bundles are signed as a signer that applies no rule to the year would
// sign them (signedForSecond).
func TestBundleVerifyJudgesTimestampsByTheirUnixSeconds(t *testing.T) {
	f := newProtocolFixture(t)
	wrapping := []int64{math.MaxInt64 - 62135596800 + 1, math.MaxInt64 - 1000, math.MaxInt64}
	for _, seconds := range append([]int64{1 << 40, math.MaxInt64 - 62135596800}, wrapping...) {
		_, _, bundle := signedForSecond(t, f.b, seconds)
		wire, err := bundle.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := UnmarshalBundle(wire)
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Timestamp.Unix() != seconds {
			t.Fatalf("timestamp %d s reads %d s from the wire", seconds, decoded.Timestamp.Unix())
		}
		opts := fixtureVerifyOptions(f)
		opts.MaxFutureSkew = math.MaxInt64
		peer, err := decoded.Verify(opts)
		if !errors.Is(err, ErrInvalidMessage) || errors.Is(err, ErrStaleBundle) || peer != nil {
			t.Errorf("a bundle dated %d s, verified at %d s = %v, %v; want ErrInvalidMessage for a timestamp from the future", seconds, opts.Now.Unix(), peer, err)
		}
	}
	for _, seconds := range wrapping {
		opts := fixtureVerifyOptions(f)
		opts.MinTimestamp = time.Unix(seconds, 0)
		peer, err := f.bundle.Verify(opts)
		if !errors.Is(err, ErrStaleBundle) || peer != nil {
			t.Errorf("a bundle dated %d s under a rollback floor of %d s = %v, %v; want ErrStaleBundle", f.bundle.Timestamp.Unix(), seconds, peer, err)
		}
	}
}

// For timestamps and clocks that time.Time orders, the comparison of Unix
// seconds with an instant agrees with time.Time arithmetic to the
// nanosecond, on both sides of every bound.
func TestBundleTimestampBoundsAgreeWithTimeArithmetic(t *testing.T) {
	limits := []time.Duration{0, 1, time.Second - 1, time.Second, time.Second + 1, 90*time.Second + 500*time.Millisecond, time.Hour}
	for _, nanoseconds := range []int64{0, 1, 500_000_000, 999_999_999} {
		now := time.Unix(1_800_000_000, nanoseconds)
		for _, limit := range limits {
			for delta := -3700; delta <= 3700; delta++ {
				seconds := now.Unix() + int64(delta)
				ts := time.Unix(seconds, 0)
				if got, want := secondsLeadBy(seconds, now, limit), ts.After(now.Add(limit)); got != want {
					t.Fatalf("second %+d from a clock at +%d ns leads by more than %v: %v, time arithmetic says %v", delta, nanoseconds, limit, got, want)
				}
				if got, want := secondsTrailBy(seconds, now, limit), now.Sub(ts) > limit; got != want {
					t.Fatalf("second %+d from a clock at +%d ns trails by more than %v: %v, time arithmetic says %v", delta, nanoseconds, limit, got, want)
				}
			}
		}
	}
	// The ends of the range: no difference overflows.
	now := time.Unix(1_800_000_000, 1)
	for _, tc := range []struct {
		seconds      int64
		leads, trail bool
	}{
		{math.MaxInt64, true, false},
		{math.MinInt64, false, true},
	} {
		if got := secondsLeadBy(tc.seconds, now, math.MaxInt64); got != tc.leads {
			t.Errorf("second %d leads the clock by more than the longest duration: %v, want %v", tc.seconds, got, tc.leads)
		}
		if got := secondsTrailBy(tc.seconds, now, math.MaxInt64); got != tc.trail {
			t.Errorf("second %d trails the clock by more than the longest duration: %v, want %v", tc.seconds, got, tc.trail)
		}
	}
}
