// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// A restored signed prekey that another identity signed is inconsistent
// restored state. The caller branches on ErrRestoreState; the signature
// failure stays available as the cause.
func TestRestoreRejectsForeignSignedPreKeyAsRestoreState(t *testing.T) {
	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	other, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	foreignOld, err := other.NewSignedPreKey(testParams(0))
	if err != nil {
		t.Fatal(err)
	}
	defer foreignOld.Zero()
	foreign, err := other.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Zero()
	current, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()

	_, restoreCurrent := RestoreManager(owner, new(memoryBackend), RestoreState{Current: foreign, PublishedID: foreign.ID()})
	_, restorePrevious := RestoreManager(owner, new(memoryBackend), RestoreState{
		Current: current, Previous: foreignOld, PublishedID: current.ID(),
	})
	for _, tc := range []struct {
		name  string
		err   error
		epoch string
	}{
		{"RestoreManager with a foreign current key", restoreCurrent, "current"},
		{"RestoreManager with a foreign previous key", restorePrevious, "previous"},
	} {
		if !errors.Is(tc.err, ErrRestoreState) || !errors.Is(tc.err, ake.ErrInvalidSignature) {
			t.Errorf("%s = %v, want ErrRestoreState with cause ake.ErrInvalidSignature", tc.name, tc.err)
			continue
		}
		want := "ake/prekey: inconsistent restored state: " + tc.epoch + " signed prekey was signed by another identity"
		if got := tc.err.Error(); got != want {
			t.Errorf("%s: error text %q, want %q", tc.name, got, want)
		}
	}

	// A timestamp too far ahead matches both of its sentinels, and not
	// ErrEpochRollback. Its text begins with that of ErrEpochFuture, prints
	// the package prefix once and does not call the state inconsistent: the
	// clock may be the one at fault. So for a floor and for a current epoch.
	future := testParams(0)
	future.Timestamp = time.Now().Add(time.Hour)
	ahead, err := owner.NewSignedPreKey(future)
	if err != nil {
		t.Fatal(err)
	}
	defer ahead.Zero()
	_, floorErr := RestoreManager(owner, new(memoryBackend), RestoreState{TimestampFloor: future.Timestamp})
	_, currentErr := RestoreManager(owner, new(memoryBackend), RestoreState{Current: ahead, PublishedID: ahead.ID()})
	for _, c := range []struct {
		name, prefix string
		err          error
	}{
		{"a future floor", ErrEpochFuture.Error() + ": restored timestamp floor ", floorErr},
		{"a future current epoch", ErrEpochFuture.Error() + ": restored current epoch timestamp ", currentErr},
	} {
		if !errors.Is(c.err, ErrRestoreState) || !errors.Is(c.err, ErrEpochFuture) || errors.Is(c.err, ErrEpochRollback) {
			t.Errorf("RestoreManager with %s = %v, want ErrRestoreState and ErrEpochFuture, not ErrEpochRollback", c.name, c.err)
		} else if text := c.err.Error(); !strings.HasPrefix(text, c.prefix) || strings.Count(text, "prekey:") != 1 || strings.Contains(text, "inconsistent") {
			t.Errorf("RestoreManager with %s: error text %q, want it to begin %q", c.name, text, c.prefix)
		}
	}

	// A zeroed key is not a property of the restored state.
	zeroed, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	id := zeroed.ID()
	zeroed.Zero()
	_, zeroedErr := RestoreManager(owner, new(memoryBackend), RestoreState{Current: zeroed, PublishedID: id})
	if !errors.Is(zeroedErr, ake.ErrZeroed) || errors.Is(zeroedErr, ErrRestoreState) {
		t.Errorf("RestoreManager with a zeroed key = %v, want ake.ErrZeroed and not ErrRestoreState", zeroedErr)
	} else if got, want := zeroedErr.Error(), "ake: key material zeroed: restoring current signed prekey"; got != want {
		t.Errorf("zeroed-key error text %q, want %q", got, want)
	}
}

// The initial signed prekey of NewManager is the caller's own input, as the
// signed prekey handed to ake.NewBundle is: one that another identity
// signed is the caller's mistake, ake.ErrUsage, and not restored state, so
// it matches neither ErrRestoreState nor ake.ErrInvalidSignature, as
// ake.NewBundle and ake.Identity.NewOneTimePreKeys answer the same key. The
// answer is the same for such an initial that is also ahead of the clock or
// scrubbed. A scrubbed initial of the right identity answers ake.ErrZeroed.
// The errors are the ones the sentence of NewManager's documentation names:
// the one the error matches and the two it matches neither of.
func TestNewManagerRefusesAnInitialOfAnotherIdentityAsUsage(t *testing.T) {
	found := regexp.MustCompile(`An initial that identity did not sign is the caller's mistake, as it is for ake\.NewBundle, and not restored state: ` +
		`NewManager returns an error matching ((?:ake\.)?Err\w+) for it, which matches neither ((?:ake\.)?Err\w+) nor ((?:ake\.)?Err\w+)\.`).
		FindStringSubmatch(foldedComments(t, "manager.go"))
	if found == nil {
		t.Fatal("the documentation of NewManager has no sentence that names the error for an initial another identity signed")
	}
	named := map[string]error{
		"ake.ErrUsage": ake.ErrUsage, "ake.ErrInvalidSignature": ake.ErrInvalidSignature, "ake.ErrZeroed": ake.ErrZeroed,
		"ErrRestoreState": ErrRestoreState, "ErrEpochFuture": ErrEpochFuture, "ErrEpochRollback": ErrEpochRollback,
	}
	for _, name := range found[1:] {
		if named[name] == nil {
			t.Fatalf("the documentation of NewManager names %s, which is not an error of this package or of package ake", name)
		}
	}
	documented := func(err error) bool {
		return errors.Is(err, named[found[1]]) && !errors.Is(err, named[found[2]]) && !errors.Is(err, named[found[3]])
	}

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	other, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	foreign, err := other.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Zero()

	m, err := NewManager(owner, new(memoryBackend), foreign)
	if m != nil || !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) || errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("NewManager with an initial of another identity = %v, %v; want no Manager and ake.ErrUsage, not ErrRestoreState or ake.ErrInvalidSignature", m, err)
	}
	if !documented(err) {
		t.Errorf("NewManager with an initial of another identity = %v; the documentation says it matches %s and neither %s nor %s", err, found[1], found[2], found[3])
	}
	if got, want := err.Error(), ake.ErrUsage.Error()+": initial signed prekey was signed by another identity"; got != want {
		t.Errorf("error text %q, want %q", got, want)
	}
	if _, err := ake.NewBundle(owner, foreign); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("ake.NewBundle with the same key = %v, want ake.ErrUsage", err)
	}
	if _, err := owner.NewOneTimePreKeys(foreign, 1); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("NewOneTimePreKeys with the same key = %v, want ake.ErrUsage", err)
	}

	// The same answer whatever else is wrong with the initial: one an hour
	// ahead of the clock, and one that was scrubbed.
	behind := WithClock(func() time.Time { return testParams(1).Timestamp.Add(-time.Hour) })
	scrubbedForeign, err := other.NewSignedPreKey(testParams(2))
	if err != nil {
		t.Fatal(err)
	}
	scrubbedForeign.Zero()
	for name, attempt := range map[string]func() (*Manager, error){
		"an initial of another identity ahead of the clock": func() (*Manager, error) {
			return NewManager(owner, new(memoryBackend), foreign, behind)
		},
		"a scrubbed initial of another identity": func() (*Manager, error) {
			return NewManager(owner, new(memoryBackend), scrubbedForeign)
		},
	} {
		m, err := attempt()
		if m != nil || !documented(err) || !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) || errors.Is(err, ErrEpochFuture) || errors.Is(err, ake.ErrZeroed) {
			t.Errorf("NewManager with %s = %v, %v; want ake.ErrUsage alone", name, m, err)
		}
	}

	scrubbed, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	scrubbed.Zero()
	if _, err := NewManager(owner, new(memoryBackend), scrubbed); !errors.Is(err, ake.ErrZeroed) || errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) {
		t.Errorf("NewManager with a scrubbed initial of its identity = %v, want ake.ErrZeroed alone", err)
	}
}
