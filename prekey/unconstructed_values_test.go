// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// A signed prekey that no constructor returned is the caller's mistake to
// NewManager and RestoreManager, as it is to the functions of package ake:
// the error matches ake.ErrUsage and is not ErrRestoreState, which says that
// a backend restored inconsistent state.
func TestManagerConstructorsRefuseAnUnconstructedSignedPreKeyAsUsage(t *testing.T) {
	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	current, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer current.Zero()

	_, newInitial := NewManager(owner, new(memoryBackend), new(ake.SignedPreKeyPair))
	_, restoreCurrent := RestoreManager(owner, new(memoryBackend), RestoreState{Current: new(ake.SignedPreKeyPair)})
	_, restoreCurrentNamed := RestoreManager(owner, new(memoryBackend), RestoreState{Current: new(ake.SignedPreKeyPair), PublishedID: current.ID()})
	_, restorePrevious := RestoreManager(owner, new(memoryBackend), RestoreState{
		Current: current, Previous: new(ake.SignedPreKeyPair), PublishedID: current.ID(),
	})
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"NewManager with an unconstructed initial key", newInitial},
		{"RestoreManager with an unconstructed current key", restoreCurrent},
		{"RestoreManager with an unconstructed current key and a published id", restoreCurrentNamed},
		{"RestoreManager with an unconstructed previous key", restorePrevious},
	} {
		if !errors.Is(tc.err, ake.ErrUsage) || errors.Is(tc.err, ErrRestoreState) || errors.Is(tc.err, ake.ErrInvalidSignature) {
			t.Errorf("%s = %v, want ake.ErrUsage only", tc.name, tc.err)
		}
	}
	// The key the calls above were given beside the unconstructed one is
	// still the caller's, and a Manager is built from it.
	m, err := RestoreManager(owner, new(memoryBackend), RestoreState{Current: current, PublishedID: current.ID()})
	if err != nil || m == nil {
		t.Fatalf("RestoreManager with the constructed key afterwards = %v, %v", m, err)
	}
}

// An Identity that holds no key, because no constructor returned it or
// because it was scrubbed, is refused when the Manager is built, with the
// error an Identity reports everywhere, also when there is no epoch to
// restore: no Manager exists that fails at its first PrepareRotation.
func TestManagerConstructorsRefuseAnIdentityThatHoldsNoKey(t *testing.T) {
	scrubbed, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	scrubbed.Zero()
	for name, identity := range map[string]*ake.Identity{"an unconstructed": new(ake.Identity), "a scrubbed": scrubbed} {
		m, err := NewManager(identity, new(memoryBackend), nil)
		if !errors.Is(err, ake.ErrZeroed) || errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) || m != nil {
			t.Errorf("NewManager with %s Identity built a Manager (%v) or returned %v; want ake.ErrZeroed only", name, m != nil, err)
		}
		m, err = RestoreManager(identity, new(memoryBackend), RestoreState{TimestampFloor: testParams(0).Timestamp})
		if !errors.Is(err, ake.ErrZeroed) || errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrRestoreState) || m != nil {
			t.Errorf("RestoreManager with %s Identity built a Manager (%v) or returned %v; want ake.ErrZeroed only", name, m != nil, err)
		}
	}
	if _, err := NewManager(nil, new(memoryBackend), nil); !errors.Is(err, ake.ErrUsage) || errors.Is(err, ake.ErrZeroed) {
		t.Errorf("NewManager with a nil Identity = %v, want ake.ErrUsage only", err)
	}
}

// WithSignedPreKey returns four errors of its own, each without calling
// use, and otherwise the error use returned, as it is.
func TestWithSignedPreKeyErrorsThatAreNotTheCallbacks(t *testing.T) {
	_, _, m := newTestManager(t)
	_, public := stageAndPublish(t, m, testParams(1), 1)
	called := 0
	use := func(*ake.SignedPreKeyPair) error { called++; return nil }

	var none *Manager
	for name, err := range map[string]error{
		"a nil Manager":  none.WithSignedPreKey(public.ID, use),
		"a zero Manager": new(Manager).WithSignedPreKey(public.ID, use),
		"a nil callback": m.WithSignedPreKey(public.ID, nil),
		"the zero id":    m.WithSignedPreKey(ake.SignedPreKeyID{}, use),
	} {
		if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrClosed) || errors.Is(err, ErrEpochUnavailable) {
			t.Errorf("WithSignedPreKey with %s = %v, want ake.ErrUsage only", name, err)
		}
	}
	other, err := ake.ParseSignedPreKeyID(strings.Repeat("0", 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.WithSignedPreKey(other, use); err != ErrEpochUnavailable {
		t.Errorf("WithSignedPreKey with an id of no epoch = %v, want ErrEpochUnavailable itself", err)
	}
	if err := copyOf(m).WithSignedPreKey(public.ID, use); !errors.Is(err, ErrInvalidState) {
		t.Errorf("WithSignedPreKey on a copy of the Manager = %v, want ErrInvalidState", err)
	}
	own := errors.New("the callback's own error")
	if err := m.WithSignedPreKey(public.ID, func(*ake.SignedPreKeyPair) error { called++; return own }); err != own {
		t.Errorf("WithSignedPreKey = %v, want the error the callback returned, as it is", err)
	}
	if called != 1 {
		t.Fatalf("the callback ran %d times, want once, for the call that names a served epoch", called)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.WithSignedPreKey(public.ID, use); err != ErrClosed {
		t.Errorf("WithSignedPreKey after Close = %v, want ErrClosed itself", err)
	}
	if called != 1 {
		t.Fatal("the callback ran for a call that returned an error of the Manager's own")
	}

	// The documentation lists the four.
	source, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(source), "// WithSignedPreKey selects")
	end := strings.Index(string(source), "func (m *Manager) WithSignedPreKey(")
	if start < 0 || end < start {
		t.Fatal("manager.go does not document WithSignedPreKey where this test reads it")
	}
	comment := string(source[start:end])
	for _, name := range []string{"ErrEpochUnavailable", "ErrClosed", "ErrInvalidState", "ake.ErrUsage"} {
		if !strings.Contains(comment, name) {
			t.Errorf("the documentation of WithSignedPreKey does not name %s, which it returns", name)
		}
	}
}

// The package documentation says which clock a Manager reads when WithClock
// supplies none, and that is the clock it reads.
func TestManagerReadsTheSystemClockUnlessOneIsSupplied(t *testing.T) {
	system := reflect.ValueOf(time.Now).Pointer()
	if got := reflect.ValueOf(managerClock(nil)).Pointer(); got != system {
		t.Error("a Manager built without WithClock does not read time.Now")
	}
	if got := reflect.ValueOf(managerClock([]ManagerOption{WithClock(nil)})).Pointer(); got != system {
		t.Error("a Manager built with a nil clock does not read time.Now")
	}
	fixed := func() time.Time { return testEpochBase }
	if got := managerClock([]ManagerOption{WithClock(fixed)})(); !got.Equal(testEpochBase) {
		t.Error("a Manager built with WithClock does not read the clock it was given")
	}
	raw, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	text := strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
	if want := "ahead of its clock, which is the system clock unless WithClock supplies another"; !strings.Contains(text, want) {
		t.Errorf("the package documentation does not say %q", want)
	}
}
