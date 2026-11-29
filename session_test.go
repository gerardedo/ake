// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

func testSessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	fixture := newProtocolFixture(t)
	sessA, sessB, _ := fixture.sessions(t)
	return sessA, sessB
}

// TestSealFailsClosedAtBudget pins the random-nonce invocation budget: the
// last permitted Seal succeeds, the next fails closed with
// ErrSessionExhausted and encrypts nothing, and Open is unaffected because it
// derives no nonces. The counter is set directly — reaching 2^32 Seals for
// real is not a test.
func TestSealFailsClosedAtBudget(t *testing.T) {
	sA, sB := testSessions(t)

	sA.state.seals.Store(maxSessionSeals - 1)
	nonce, ct, err := sA.Seal([]byte("last permitted"), nil)
	if err != nil {
		t.Fatalf("the final permitted Seal must succeed, got %v", err)
	}
	pt, err := sB.Open(nonce, ct, nil)
	if err != nil || !bytes.Equal(pt, []byte("last permitted")) {
		t.Fatalf("final permitted message must open: %v %q", err, pt)
	}

	nonce, ct, err = sA.Seal([]byte("over budget"), nil)
	if !errors.Is(err, ErrSessionExhausted) {
		t.Fatalf("Seal past the budget: want ErrSessionExhausted, got %v", err)
	}
	if nonce != nil || ct != nil {
		t.Fatal("Seal past the budget must not produce a nonce or ciphertext")
	}

	// The budget must stay closed rather than wrap back into the safe range.
	if _, _, err := sA.Seal([]byte("still over"), nil); !errors.Is(err, ErrSessionExhausted) {
		t.Fatalf("budget must remain exhausted, got %v", err)
	}

	// Receiving is not nonce-limited: B can still seal to A, and A opens it.
	nonce, ct, err = sB.Seal([]byte("inbound still works"), nil)
	if err != nil {
		t.Fatalf("peer Seal must be unaffected: %v", err)
	}
	if _, err := sA.Open(nonce, ct, nil); err != nil {
		t.Fatalf("exhausted sender must still Open: %v", err)
	}
}

// TestZeroValueSessionFailsClosed pins that a non-nil zero-value Session
// (state == nil, distinct from a nil *Session) fails closed on every method
// rather than dereferencing its absent state and panicking.
func TestZeroValueSessionFailsClosed(t *testing.T) {
	var s Session // state is nil

	if _, _, err := s.Seal([]byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Seal on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	if _, err := s.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Open on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	if _, err := s.Export("l"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Export on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	if _, err := s.ConsumeExport("l"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("ConsumeExport on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	if _, err := s.Binding(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Binding on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	if _, err := s.Role(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Role on zero-value Session: want ErrSessionClosed, got %v", err)
	}
	s.Zero() // must be a no-op, not a panic
}

func TestSessionRoleZeroIsInvalid(t *testing.T) {
	if RoleUnknown != 0 || RoleInitiator == RoleUnknown || RoleResponder == RoleUnknown || RoleInitiator == RoleResponder {
		t.Fatalf("session role constants are not distinct with an invalid zero: unknown=%d initiator=%d responder=%d", RoleUnknown, RoleInitiator, RoleResponder)
	}
	secret := make([]byte, 48)
	if session, err := newSession(secret, RoleUnknown, make([]byte, sha512.Size384), SessionBinding{}); session != nil || !errors.Is(err, ErrUsage) {
		t.Fatalf("newSession with RoleUnknown = (%v, %v), want nil, ErrUsage", session, err)
	}
	invalid := &Session{state: &sessionState{keys: &sessionKeyMaterial{secret: make([]byte, 32)}, role: RoleUnknown}}
	if role, err := invalid.Role(); role != RoleUnknown || !errors.Is(err, ErrUsage) {
		t.Fatalf("Role with invalid internal role = (%v, %v), want RoleUnknown, ErrUsage", role, err)
	}
	invalid.Zero()
}

func TestSessionRoleString(t *testing.T) {
	for _, tc := range []struct {
		role SessionRole
		want string
	}{
		{RoleUnknown, "unknown"},
		{RoleInitiator, "initiator"},
		{RoleResponder, "responder"},
		{SessionRole(255), "SessionRole(255)"},
	} {
		if got := tc.role.String(); got != tc.want {
			t.Errorf("SessionRole(%d).String() = %q, want %q", tc.role, got, tc.want)
		}
	}
}

// A role is written as its name, by MarshalText and so by encoding/json,
// and read back from it. The names are what a stored or logged role holds,
// so each is given here in full: a name that changes fails this test. A
// value without a name is written as SessionRole(n) and read back, and
// anything else is refused as ErrWire with the role left as it was.
func TestSessionRoleNamesAreFixed(t *testing.T) {
	roles := []struct {
		role SessionRole
		name string
	}{
		{RoleUnknown, "unknown"},
		{RoleInitiator, "initiator"},
		{RoleResponder, "responder"},
	}
	if len(roles) != int(sessionRoles) {
		t.Fatalf("the table names %d SessionRoles and there are %d", len(roles), sessionRoles)
	}
	for i, c := range roles {
		if int(c.role) != i {
			t.Errorf("%q is SessionRole %d, and row %d of the table", c.name, uint8(c.role), i)
		}
		text, err := c.role.MarshalText()
		if err != nil || string(text) != c.name || c.role.String() != c.name {
			t.Errorf("SessionRole %d is written as %q (String %q), %v; its name is %q", uint8(c.role), text, c.role, err, c.name)
		}
		var got SessionRole = 0xff
		if err := got.UnmarshalText([]byte(c.name)); err != nil || got != c.role {
			t.Errorf("%q is read as SessionRole %d, %v; want %d", c.name, uint8(got), err, uint8(c.role))
		}
	}

	type stored struct {
		Role  SessionRole
		Roles []SessionRole
	}
	in := stored{Role: RoleResponder, Roles: []SessionRole{RoleUnknown, RoleInitiator, RoleResponder, SessionRole(200)}}
	encoded, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"Role":"responder","Roles":["unknown","initiator","responder","SessionRole(200)"]}`; string(encoded) != want {
		t.Fatalf("JSON is %s, want %s", encoded, want)
	}
	var out stored
	if err := json.Unmarshal(encoded, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("JSON read back as %+v, %v; want %+v", out, err, in)
	}

	for n := 0; n <= 0xff; n++ {
		text, err := SessionRole(n).MarshalText()
		if err != nil {
			t.Fatalf("SessionRole(%d): %v", n, err)
		}
		got := SessionRole(n + 1)
		if err := got.UnmarshalText(text); err != nil || got != SessionRole(n) {
			t.Fatalf("SessionRole(%d), written as %q, is read as %d, %v", n, text, uint8(got), err)
		}
		got = SessionRole(n + 1)
		numbered := []byte("SessionRole(" + strconv.Itoa(n) + ")")
		if err := got.UnmarshalText(numbered); err != nil || got != SessionRole(n) {
			t.Fatalf("%q is read as %d, %v", numbered, uint8(got), err)
		}
	}

	for _, text := range []string{
		"", "Initiator", "initiator ", " responder", "1", "SessionRole", "SessionRole()", "SessionRole(256)",
		"SessionRole(01)", "SessionRole(+1)", "SessionRole(-1)", "SessionRole(1", "SessionRole(1))", "sessionrole(1)", "LinkEvent(1)",
	} {
		got := RoleResponder
		if err := got.UnmarshalText([]byte(text)); !errors.Is(err, ErrWire) || got != RoleResponder {
			t.Errorf("%q is read as SessionRole %d, %v; want ErrWire and the role left as it was", text, uint8(got), err)
		}
	}
	// The error for a refused text quotes at most its first 32 bytes, however
	// long the text is.
	// A text of exactly 32 bytes is quoted whole, and of one of 33 bytes
	// the first 32 and not the last: the bound is 32 and no other number.
	const letters = "abcdefghijklmnopqrstuvwxyz0123456"
	long := bytes.Repeat([]byte("x"), 1<<16)
	for _, refused := range []struct {
		text []byte
		want string
	}{
		{[]byte(letters[:31]), `unknown SessionRole of 31 bytes, "abcdefghijklmnopqrstuvwxyz01234"`},
		{[]byte(letters[:32]), `unknown SessionRole of 32 bytes, "abcdefghijklmnopqrstuvwxyz012345"`},
		{[]byte(letters[:33]), `unknown SessionRole of 33 bytes, which begins "abcdefghijklmnopqrstuvwxyz012345"`},
		{long, `unknown SessionRole of 65536 bytes, which begins "` + strings.Repeat("x", 32) + `"`},
	} {
		err := new(SessionRole).UnmarshalText(refused.text)
		if want := ErrWire.Error() + ": " + refused.want; !errors.Is(err, ErrWire) || err.Error() != want {
			t.Errorf("a text of %d bytes is refused with:\n got %v\nwant %s", len(refused.text), err, want)
		}
	}
	if err := json.Unmarshal([]byte(`{"Role":1}`), &out); err == nil {
		t.Error("a JSON number is read as a SessionRole")
	}
	if err := (*SessionRole)(nil).UnmarshalText([]byte("initiator")); !errors.Is(err, ErrUsage) {
		t.Errorf("a nil SessionRole reads a name: %v, want ErrUsage", err)
	}
}

// TestSessionCopySharesState pins that a value copy of a Session aliases one
// underlying state rather than forking it: the seal budget, the keys, and
// zeroization are common to every copy. A literal `s2 := *s1` is a go vet
// error (the noCopy marker) and CI runs vet, so the primary cases build the
// alias the way a copy would — a second handle over the same state — and one
// case exercises a genuine runtime value copy via reflect, which does not trip
// the compile-time copylocks analyzer.
func TestSessionCopySharesState(t *testing.T) {
	aliasOf := func(s *Session) *Session { return &Session{state: s.state} }

	t.Run("copy shares the final budget slot", func(t *testing.T) {
		sA, _ := testSessions(t)
		alias := aliasOf(sA)
		sA.state.seals.Store(maxSessionSeals - 1)
		if _, _, err := alias.Seal([]byte("final slot, via alias"), nil); err != nil {
			t.Fatalf("alias should claim the one remaining slot: %v", err)
		}
		if _, _, err := sA.Seal([]byte("original, over budget"), nil); !errors.Is(err, ErrSessionExhausted) {
			t.Fatalf("original must be exhausted after the alias spent the slot: %v", err)
		}
	})

	t.Run("Zero through either handle closes both", func(t *testing.T) {
		sA, _ := testSessions(t)
		alias := aliasOf(sA)
		alias.Zero()
		if _, _, err := sA.Seal([]byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Seal after alias.Zero: want ErrSessionClosed, got %v", err)
		}
		if _, err := sA.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Open after alias.Zero: want ErrSessionClosed, got %v", err)
		}
		if _, err := sA.Export("l"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Export after alias.Zero: want ErrSessionClosed, got %v", err)
		}
	})

	t.Run("genuine value copy aliases state and cannot seal under a scrubbed key", func(t *testing.T) {
		sA, _ := testSessions(t)
		// A real value copy — performed at runtime by reflect, so it does not
		// trip the compile-time copylocks analyzer that `cp := *sA` would.
		var cp Session
		reflect.ValueOf(&cp).Elem().Set(reflect.ValueOf(sA).Elem())
		if cp.state != sA.state {
			t.Fatal("value copy did not alias the shared state")
		}
		sA.Zero()
		if _, _, err := (&cp).Seal([]byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("value copy sealed after the original was scrubbed: %v", err)
		}
	})

	t.Run("concurrent seals across handles cannot exceed the shared budget", func(t *testing.T) {
		sA, _ := testSessions(t)
		alias := aliasOf(sA)
		const remaining = 200
		sA.state.seals.Store(maxSessionSeals - remaining)
		var ok, bad int64
		var wg sync.WaitGroup
		for _, s := range []*Session{sA, alias} {
			for i := 0; i < remaining; i++ {
				wg.Add(1)
				go func(h *Session) {
					defer wg.Done()
					switch _, _, err := h.Seal([]byte("m"), nil); {
					case err == nil:
						atomic.AddInt64(&ok, 1)
					case errors.Is(err, ErrSessionExhausted):
						// expected once the shared budget is spent
					default:
						atomic.AddInt64(&bad, 1)
					}
				}(s)
			}
		}
		wg.Wait()
		if bad != 0 {
			t.Fatalf("%d seals failed with an error other than ErrSessionExhausted", bad)
		}
		if ok != remaining {
			t.Fatalf("shared budget exceeded: %d seals succeeded across both handles, want exactly %d", ok, remaining)
		}
	})
}

func TestSealOpenRoundTrip(t *testing.T) {
	sA, sB := testSessions(t)
	aad, err := BuildAAD([]byte("alice"), []byte("bob"))
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := sA.Seal([]byte("hello"), aad)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := sB.Open(nonce, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, []byte("hello")) {
		t.Fatal("plaintext mismatch")
	}
	// Both directions work independently.
	nonce, ct, err = sB.Seal([]byte("reply"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err = sA.Open(nonce, ct, aad); err != nil || !bytes.Equal(pt, []byte("reply")) {
		t.Fatalf("reverse direction failed: %v", err)
	}
}

// pendingReceiver runs a real handshake and returns the initiator's session
// plus the receiver's PendingSession, for exercising the Accept authentication
// state directly.
func pendingReceiver(t *testing.T) (*Session, *PendingSession) {
	t.Helper()
	fixture := newProtocolFixture(t)
	sessA, msg, err := Initiate(fixture.a, fixture.peer, fixture.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-info"})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := Accept(context.Background(), fixture.b, fixture.spk, fixture.store, msg, AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    fixture.a.Public(),
		ExpectedAppInfo:     "test-info",
	})
	if err != nil {
		t.Fatal(err)
	}
	return sessA, pending
}

// TestPendingSessionOpenPromotes pins that Open authenticates the initiator's
// first ciphertext, returns the plaintext, promotes to a working Session, and
// empties the PendingSession so it cannot be taken twice.
func TestPendingSessionOpenPromotes(t *testing.T) {
	sessA, pending := pendingReceiver(t)
	aad, err := BuildAAD([]byte("alice"), []byte("bob"))
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := sessA.Seal([]byte("first"), aad)
	if err != nil {
		t.Fatal(err)
	}
	sessB, pt, err := pending.Open(nonce, ct, aad)
	if err != nil {
		t.Fatalf("Open did not authenticate a genuine first ciphertext: %v", err)
	}
	if !bytes.Equal(pt, []byte("first")) {
		t.Fatalf("Open returned wrong plaintext: %q", pt)
	}
	// The promoted session carries the reverse direction.
	nonce, ct, err = sessB.Seal([]byte("reply"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sessA.Open(nonce, ct, aad); err != nil || !bytes.Equal(got, []byte("reply")) {
		t.Fatalf("promoted session reverse direction failed: %v", err)
	}
	// The pending is spent: neither promotion nor export can happen twice.
	if _, _, err := pending.Open(nonce, ct, aad); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("second Open: want ErrSessionClosed, got %v", err)
	}
	if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("ExportUnconfirmed after promotion: want ErrSessionClosed, got %v", err)
	}
}

func TestPendingSessionRejectsReservedRecordExportWithoutConsumption(t *testing.T) {
	_, pending := pendingReceiver(t)
	if _, err := pending.ExportUnconfirmed(labels.RecordRootExport); !errors.Is(err, ErrUsage) {
		t.Fatalf("reserved ExportUnconfirmed = %v, want ErrUsage", err)
	}
	if _, err := pending.ExportUnconfirmed(linkseam.RekeyInputExport); !errors.Is(err, ErrUsage) {
		t.Fatalf("ExportUnconfirmed of the rekey input = %v, want ErrUsage", err)
	}
	key, err := pending.ExportUnconfirmed("external-record-root-v1")
	if err != nil {
		t.Fatalf("ordinary ExportUnconfirmed after rejected label: %v", err)
	}
	clear(key[:])
}

// TestPendingSessionOpenFailureAllowsValidRetry pins that a failed Open does
// not consume the PendingSession: the sound recovery is to retry Open with
// valid input. ExportUnconfirmed is permanently disabled after the failed
// authentication attempt, so it cannot become a fallback authentication
// bypass. A tampered first ciphertext fails; the genuine one then authenticates
// and promotes.
func TestPendingSessionOpenFailureAllowsValidRetry(t *testing.T) {
	sessA, pending := pendingReceiver(t)
	nonce, ct, err := sessA.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Tampered ciphertext fails authentication and must not consume the pending.
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, _, err := pending.Open(nonce, tampered, nil); err != ErrAuthentication {
		t.Fatalf("Open tampered ciphertext = %v, want ErrAuthentication", err)
	}
	if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrUsage) {
		t.Fatalf("ExportUnconfirmed after failed Open: want ErrUsage, got %v", err)
	}
	// Retry with the genuine ciphertext: it authenticates and promotes.
	sessB, pt, err := pending.Open(nonce, ct, nil)
	if err != nil {
		t.Fatalf("retry with valid ciphertext failed: %v", err)
	}
	if !bytes.Equal(pt, []byte("first")) {
		t.Fatalf("retry returned wrong plaintext: %q", pt)
	}
	sessB.Zero()
}

// TestPendingSessionZero pins that Zero scrubs the pending session, is
// idempotent, and leaves Open failing closed.
func TestPendingSessionZero(t *testing.T) {
	_, pending := pendingReceiver(t)
	pending.Zero()
	pending.Zero() // idempotent
	if _, _, err := pending.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Open after Zero: want ErrSessionClosed, got %v", err)
	}
	if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("ExportUnconfirmed after Zero: want ErrSessionClosed, got %v", err)
	}
}

// TestPendingSessionCopySharesConsumption pins that even a genuine value copy
// aliases one consume-once slot. Copying is unsupported and go vet rejects a
// direct assignment because of the noCopy marker, so reflect performs the
// runtime copy needed to exercise the defensive shared-state invariant.
func TestPendingSessionCopySharesConsumption(t *testing.T) {
	copyPending := func(t *testing.T, p *PendingSession) *PendingSession {
		t.Helper()
		var cp PendingSession
		reflect.ValueOf(&cp).Elem().Set(reflect.ValueOf(p).Elem())
		if cp.state != p.state {
			t.Fatal("value copy did not alias the pending state")
		}
		return &cp
	}

	t.Run("Open consumes every copy", func(t *testing.T) {
		sessA, pending := pendingReceiver(t)
		defer sessA.Zero()
		defer pending.Zero()
		cp := copyPending(t, pending)
		sharedSessionState := pending.state.s.state

		nonce, ct, err := sessA.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		sessB, pt, err := pending.Open(nonce, ct, nil)
		if err != nil {
			t.Fatalf("Open through original: %v", err)
		}
		defer sessB.Zero()
		if !bytes.Equal(pt, []byte("first")) {
			t.Fatalf("Open returned wrong plaintext: %q", pt)
		}
		if sessB.state != sharedSessionState {
			t.Fatal("promotion forked the underlying Session state")
		}
		if _, _, err := cp.Open(nonce, ct, nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Open through copy after promotion: want ErrSessionClosed, got %v", err)
		}
		if _, err := cp.ExportUnconfirmed("external-root"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("copy exported after promotion: want ErrSessionClosed, got %v", err)
		}
		cp.Zero() // spent copies must not close the promoted Session
		secret, err := sessB.Export("copy-zero-check")
		if err != nil {
			t.Fatalf("copy.Zero closed the promoted Session: %v", err)
		}
		zero(secret[:])
	})

	t.Run("ExportUnconfirmed consumes and scrubs every copy", func(t *testing.T) {
		sessA, pending := pendingReceiver(t)
		defer sessA.Zero()
		defer pending.Zero()
		cp := copyPending(t, pending)
		sharedSession := pending.state.s

		if _, err := cp.ExportUnconfirmed(""); !errors.Is(err, ErrUsage) {
			t.Fatalf("empty label: want ErrUsage, got %v", err)
		}
		want, err := sessA.Export("external-root")
		if err != nil {
			t.Fatal(err)
		}
		defer zero(want[:])
		got, err := cp.ExportUnconfirmed("external-root")
		if err != nil {
			t.Fatal(err)
		}
		defer zero(got[:])
		if got != want {
			t.Fatal("unauthenticated export differs from initiator export")
		}
		if pending.state.s != nil {
			t.Fatal("ExportUnconfirmed retained the scrubbed Session")
		}
		if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("original exported after the copy consumed it: want ErrSessionClosed, got %v", err)
		}
		if _, _, err := pending.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Open through original after copy consumed it: want ErrSessionClosed, got %v", err)
		}
		if _, err := sharedSession.Export("closed-check"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("ExportUnconfirmed did not scrub the shared Session: got %v", err)
		}
	})

	t.Run("failed Open disables export through every copy", func(t *testing.T) {
		sessA, pending := pendingReceiver(t)
		defer sessA.Zero()
		defer pending.Zero()
		cp := copyPending(t, pending)
		nonce, ciphertext, err := sessA.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		tampered := append([]byte(nil), ciphertext...)
		tampered[0] ^= 1
		if _, _, err := cp.Open(nonce, tampered, nil); err == nil {
			t.Fatal("copy authenticated a tampered ciphertext")
		}
		if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrUsage) {
			t.Fatalf("original exported after copy's failed Open: want ErrUsage, got %v", err)
		}
		session, plaintext, err := pending.Open(nonce, ciphertext, nil)
		if err != nil {
			t.Fatalf("valid retry after copy's failed Open: %v", err)
		}
		defer session.Zero()
		if string(plaintext) != "first" {
			t.Fatalf("valid retry plaintext = %q", plaintext)
		}
	})

	t.Run("Zero consumes and scrubs every copy", func(t *testing.T) {
		sessA, pending := pendingReceiver(t)
		defer sessA.Zero()
		defer pending.Zero()
		cp := copyPending(t, pending)
		sharedSession := pending.state.s

		cp.Zero()
		if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("original exported after copy.Zero: want ErrSessionClosed, got %v", err)
		}
		if _, _, err := pending.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("Open through original after copy.Zero: want ErrSessionClosed, got %v", err)
		}
		if _, err := sharedSession.Export("closed-check"); !errors.Is(err, ErrSessionClosed) {
			t.Fatalf("copy.Zero did not scrub the shared Session: got %v", err)
		}
	})
}

// requireNilReceiverUsage requires the error of a method called on a nil
// receiver: caller misuse, reported as ErrUsage and never as a closed or
// zeroed value.
func requireNilReceiverUsage(t *testing.T, method string, err error) {
	t.Helper()
	if !errors.Is(err, ErrUsage) || errors.Is(err, ErrSessionClosed) || errors.Is(err, ErrZeroed) {
		t.Errorf("%s on a nil receiver = %v, want ErrUsage only", method, err)
	}
}

// requireZeroValueClosed requires the error of a method called on a value
// that no constructor returned: it holds no session and reports as closed.
func requireZeroValueClosed(t *testing.T, method string, err error) {
	t.Helper()
	if !errors.Is(err, ErrSessionClosed) || errors.Is(err, ErrUsage) {
		t.Errorf("%s on a zero value = %v, want ErrSessionClosed only", method, err)
	}
}

// A nil *PendingSession is caller misuse on every method with an error
// result and never panics; the zero value reports as closed.
func TestNilPendingSessionIsUsageAndZeroValueIsClosed(t *testing.T) {
	var p *PendingSession
	_, _, err := p.Open(make([]byte, 12), []byte("x"), nil)
	requireNilReceiverUsage(t, "PendingSession.Open", err)
	_, err = p.ExportUnconfirmed("external-root")
	requireNilReceiverUsage(t, "PendingSession.ExportUnconfirmed", err)
	p.Zero() // must not panic

	zero := new(PendingSession)
	_, _, err = zero.Open(make([]byte, 12), []byte("x"), nil)
	requireZeroValueClosed(t, "PendingSession.Open", err)
	_, err = zero.ExportUnconfirmed("external-root")
	requireZeroValueClosed(t, "PendingSession.ExportUnconfirmed", err)
	zero.Zero()
}

// A nil *Session is caller misuse on every method with an error result and
// never panics on field access; the zero value reports as closed.
func TestNilSessionIsUsageAndZeroValueIsClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		s       *Session
		require func(*testing.T, string, error)
	}{
		"nil":  {nil, requireNilReceiverUsage},
		"zero": {new(Session), requireZeroValueClosed},
	} {
		t.Run(name, func(t *testing.T) {
			s := tc.s
			_, _, err := s.Seal([]byte("x"), nil)
			tc.require(t, "Session.Seal", err)
			_, err = s.Open(make([]byte, 12), []byte("x"), nil)
			tc.require(t, "Session.Open", err)
			_, err = s.Export("x")
			tc.require(t, "Session.Export", err)
			_, err = s.ConsumeExport("x")
			tc.require(t, "Session.ConsumeExport", err)
			_, err = s.Binding()
			tc.require(t, "Session.Binding", err)
			_, err = s.Role()
			tc.require(t, "Session.Role", err)
			s.Zero() // must not panic
		})
	}
}

// The exported method sets of Session and PendingSession are closed lists.
// Key material leaves a Session only as an export bound to the transcript,
// through Export and ConsumeExport, and never as the session secret itself;
// a PendingSession yields a Session only through Open, which confirms the
// peer's key first, and a key only through ExportUnconfirmed, which consumes
// it. Format writes the type's name and nothing of its state. A method added
// to either type fails here until it is listed, which is where it is weighed
// against those two rules.
func TestSessionAndPendingSessionMethodSetsAreClosed(t *testing.T) {
	for name, tc := range map[string]struct {
		value any
		want  []string
	}{
		"Session":        {(*Session)(nil), []string{"Binding", "ConsumeExport", "Export", "Format", "Open", "Role", "Seal", "Zero"}},
		"PendingSession": {(*PendingSession)(nil), []string{"ExportUnconfirmed", "Format", "Open", "Zero"}},
	} {
		typ := reflect.TypeOf(tc.value)
		var got []string
		for i := range typ.NumMethod() {
			got = append(got, typ.Method(i).Name)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s has the exported methods %q, want %q", name, got, tc.want)
		}
	}
	// Open of a PendingSession is the one method of either type that returns
	// a Session.
	session := reflect.TypeOf((*Session)(nil))
	for _, typ := range []reflect.Type{session, reflect.TypeOf((*PendingSession)(nil))} {
		for i := range typ.NumMethod() {
			method := typ.Method(i)
			for j := range method.Type.NumOut() {
				if method.Type.Out(j) == session && (typ == session || method.Name != "Open") {
					t.Errorf("%s.%s returns a Session", typ.Elem().Name(), method.Name)
				}
			}
		}
	}
}

// A nonce of the wrong length is a malformed record, refused with ErrWire
// before the cipher sees it. On a PendingSession it is a failed Open like a
// record that does not authenticate, and ExportUnconfirmed is refused after
// it: whoever alters a record in transit cannot, by altering its nonce
// instead of its ciphertext, leave the caller with the unconfirmed path. The
// PendingSession itself stays usable, and the genuine record still opens.
func TestPendingSessionOpenOfAMalformedRecordEndsTheUnconfirmedExport(t *testing.T) {
	for _, size := range []int{0, 11, 13} {
		sessA, pending := pendingReceiver(t)
		nonce, ct, err := sessA.Seal([]byte("first"), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = pending.Open(make([]byte, size), ct, nil)
		if !errors.Is(err, ErrWire) || errors.Is(err, ErrAuthentication) {
			t.Fatalf("Open with a nonce of %d bytes = %v, want ErrWire", size, err)
		}
		if _, err := pending.ExportUnconfirmed("external-root"); !errors.Is(err, ErrUsage) {
			t.Fatalf("ExportUnconfirmed after Open with a nonce of %d bytes = %v, want ErrUsage", size, err)
		}
		sess, pt, err := pending.Open(nonce, ct, nil)
		if err != nil || string(pt) != "first" {
			t.Fatalf("Open of the genuine record after a nonce of %d bytes = %q, %v", size, pt, err)
		}
		sess.Zero()
		sessA.Zero()
	}
}

// exportInto writes the export directly into caller-owned memory and returns
// the same value as Export, without a secret-bearing working slice.
func TestExportIntoMatchesExport(t *testing.T) {
	sA, _ := testSessions(t)
	var out [32]byte
	if err := exportInto(sA.state, "ratchet-root", &out); err != nil {
		t.Fatal(err)
	}
	want, err := sA.Export("ratchet-root")
	if err != nil {
		t.Fatal(err)
	}
	if out != want || isAllZero(out[:]) {
		t.Error("the export through the recorded expansion is not the key Export returns")
	}
}

// TestSessionExport pins the transcript-bound exporter: both peers derive the
// same key for a given label, distinct labels separate, the export differs
// from the internal session secret, an empty label is rejected, and it fails
// closed after Zero.
func TestSessionExport(t *testing.T) {
	sA, sB := testSessions(t)
	ka, err := sA.Export("ratchet-root")
	if err != nil {
		t.Fatal(err)
	}
	kb, err := sB.Export("ratchet-root")
	if err != nil {
		t.Fatal(err)
	}
	if ka != kb {
		t.Fatal("peers exported different keys for the same label")
	}
	other, err := sA.Export("channel-binding")
	if err != nil {
		t.Fatal(err)
	}
	if ka == other {
		t.Fatal("different labels produced the same export")
	}
	if bytes.Equal(ka[:], sA.state.keys.secret) {
		t.Fatal("export equals the raw secret (transcript/label not bound)")
	}
	if _, err := sA.Export(""); !errors.Is(err, ErrUsage) {
		t.Fatalf("empty label: want ErrUsage, got %v", err)
	}
	if _, err := sA.Export(labels.RecordRootExport); !errors.Is(err, ErrUsage) {
		t.Fatalf("reserved record label: want ErrUsage, got %v", err)
	}
	if _, err := sA.Export(linkseam.RekeyInputExport); !errors.Is(err, ErrUsage) {
		t.Fatalf("reserved rekey-input label: want ErrUsage, got %v", err)
	}
	if _, err := sA.Export("still-live"); err != nil {
		t.Fatalf("reserved label consumed Session: %v", err)
	}
	sA.Zero()
	if _, err := sA.Export("x"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("export after Zero: want ErrSessionClosed, got %v", err)
	}
}

// TestSessionRejectsReflection pins the directional-key property: a
// message a party sealed cannot be opened by that same party (it would be
// opened with the wrong directional key), so an attacker cannot reflect a
// captured ciphertext back to its sender.
func TestSessionRejectsReflection(t *testing.T) {
	sA, sB := testSessions(t)
	nonce, ct, err := sA.Seal([]byte("outbound"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sA.Open(nonce, ct, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("initiator opening its own sealed message (reflection) = %v, want ErrAuthentication", err)
	}
	// The legitimate peer opens it fine.
	if _, err := sB.Open(nonce, ct, nil); err != nil {
		t.Fatalf("legitimate peer could not open: %v", err)
	}
}

// testTH builds a transcript hash for direct-construction session tests.
func testTH(t *testing.T, context, appInfo string, ikA, ikB, ekA byte, kemCT, mlkemPub byte) []byte {
	t.Helper()
	var a, b, e [32]byte
	a[0], b[0], e[0] = ikA, ikB, ekA
	ct := make([]byte, MLKEMCiphertextSize)
	ct[0] = kemCT
	mp := make([]byte, MLKEMEncapsulationKeySize)
	mp[0] = mlkemPub
	commitment := buildAAD([]byte(handshakeLabel), []byte(context), []byte(appInfo), a[:], b[:], e[:], ct, mp)
	return transcriptHash(commitment)
}

// TestSessionBindsIdentityTranscript pins that the transcript binding is
// active even with nil caller AAD: two sessions with the same raw secret
// but different transcripts (here, different bound identities) do not
// interoperate. Constructed directly to isolate the transcript.
func TestSessionBindsIdentityTranscript(t *testing.T) {
	secret := make([]byte, 48)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	th1 := testTH(t, "ctx", "info", 1, 2, 3, 4, 5)
	th2 := testTH(t, "ctx", "info", 9, 2, 3, 4, 5) // different initiator identity
	s1, err := newSession(append([]byte(nil), secret...), RoleInitiator, th1, SessionBinding{})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := newSession(append([]byte(nil), secret...), RoleResponder, th2, SessionBinding{})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ct, err := s1.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Open(nonce, ct, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Open under a mismatched identity transcript = %v, want ErrAuthentication", err)
	}
}

// TestTranscriptBindsMLKEMCiphertextAndKey pins that TH binds the KEM
// ciphertext and the ML-KEM public key: sessions differing only in those
// values do not interoperate, making the KEM contribution non-substitutable.
func TestTranscriptBindsMLKEMCiphertextAndKey(t *testing.T) {
	secret := make([]byte, 48)
	for i := range secret {
		secret[i] = byte(i + 7)
	}
	base := testTH(t, "ctx", "info", 1, 2, 3, 4, 5)
	diffCT := testTH(t, "ctx", "info", 1, 2, 3, 8, 5)
	diffMLKEM := testTH(t, "ctx", "info", 1, 2, 3, 4, 9)
	if bytes.Equal(base, diffCT) {
		t.Fatal("TH does not bind the KEM ciphertext")
	}
	if bytes.Equal(base, diffMLKEM) {
		t.Fatal("TH does not bind the ML-KEM public key")
	}
	s1, _ := newSession(append([]byte(nil), secret...), RoleInitiator, base, SessionBinding{})
	s2, _ := newSession(append([]byte(nil), secret...), RoleResponder, diffCT, SessionBinding{})
	nonce, ct, err := s1.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Open(nonce, ct, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Open under a swapped KEM ciphertext = %v, want ErrAuthentication", err)
	}
}

// TestSessionStoresTHNotCiphertext pins that a live handshake stores the
// 48-byte transcript hash, not the 1568-byte ciphertext.
func TestSessionStoresTHNotCiphertext(t *testing.T) {
	sA, sB := testSessions(t)
	if len(sA.state.transcript()) != sha512.Size384 || len(sB.state.transcript()) != sha512.Size384 {
		t.Fatalf("transcript is %d/%d bytes, want %d (TH)", len(sA.state.transcript()), len(sB.state.transcript()), sha512.Size384)
	}
	if !bytes.Equal(sA.state.transcript(), sB.state.transcript()) {
		t.Fatal("initiator and receiver stored different transcript hashes")
	}
	got, err := sA.effectiveAAD(nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := buildAAD(sA.state.transcript(), nil); !bytes.Equal(got, want) {
		t.Fatal("precomputed transcript AAD differs from BuildAAD")
	}
}

func TestNewSessionRejectsWrongTranscriptSize(t *testing.T) {
	if _, err := newSession(make([]byte, 48), RoleInitiator, make([]byte, sha512.Size384-1), SessionBinding{}); !errors.Is(err, ErrUsage) {
		t.Fatalf("newSession with short transcript: want ErrUsage, got %v", err)
	}
}

// TestAEADAndExportUseTH pins that both the AEAD AAD and Export bind TH:
// sessions with the same secret but different TH neither interoperate nor
// export the same key, while a matching TH reproduces both.
func TestAEADAndExportUseTH(t *testing.T) {
	secret := bytes.Repeat([]byte{0x5a}, 48)
	th := testTH(t, "ctx", "info", 1, 2, 3, 4, 5)
	other := testTH(t, "ctx", "info", 1, 2, 3, 4, 6)

	s1, _ := newSession(append([]byte(nil), secret...), RoleInitiator, th, SessionBinding{})
	s1same, _ := newSession(append([]byte(nil), secret...), RoleResponder, th, SessionBinding{})
	s2, _ := newSession(append([]byte(nil), secret...), RoleResponder, other, SessionBinding{})

	nonce, ct, err := s1.Seal([]byte("hi"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s1same.Open(nonce, ct, nil); err != nil {
		t.Fatalf("matching TH failed to open: %v", err)
	}
	if _, err := s2.Open(nonce, ct, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("Open under a different TH = %v, want ErrAuthentication", err)
	}

	k1, err := s1.Export("root")
	if err != nil {
		t.Fatal(err)
	}
	k1same, _ := s1same.Export("root")
	k2, _ := s2.Export("root")
	if k1 != k1same {
		t.Fatal("matching TH exported different keys")
	}
	if k1 == k2 {
		t.Fatal("Export does not bind TH")
	}
}

// TestDirectionalKeysUnchanged pins that the directional keys derive from the
// shared secret and direction labels only — NOT from TH: two sessions with
// the same secret but different TH share the same directional key material.
func TestDirectionalKeysUnchanged(t *testing.T) {
	secret := bytes.Repeat([]byte{0x33}, 48)
	th1 := testTH(t, "ctx", "info", 1, 2, 3, 4, 5)
	th2 := testTH(t, "other-ctx", "other-info", 9, 8, 7, 6, 5)
	s1, _ := newSession(append([]byte(nil), secret...), RoleInitiator, th1, SessionBinding{})
	s2, _ := newSession(append([]byte(nil), secret...), RoleInitiator, th2, SessionBinding{})
	if !bytes.Equal(s1.state.keys.send, s2.state.keys.send) || !bytes.Equal(s1.state.keys.recv, s2.state.keys.recv) {
		t.Fatal("directional keys changed with TH; they must depend only on the secret and direction labels")
	}
	// Sanity: an independent HKDF-Expand reproduces the send key.
	want, err := hkdf.Expand(sha512.New384, secret, dirLabelInitiatorToResponder, 32)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1.state.keys.send, want) {
		t.Fatal("directional send key is not HKDF-Expand(secret, i2r label)")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	sA, sB := testSessions(t)
	aad := []byte("ctx")
	nonce, ct, _ := sA.Seal([]byte("hello"), aad)

	bad := append([]byte(nil), ct...)
	bad[0] ^= 1
	if _, err := sB.Open(nonce, bad, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered ciphertext = %v, want ErrAuthentication", err)
	}
	if _, err := sB.Open(nonce, ct, []byte("other")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong AAD = %v, want ErrAuthentication", err)
	}
	badN := append([]byte(nil), nonce...)
	badN[0] ^= 1
	if _, err := sB.Open(badN, ct, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong nonce = %v, want ErrAuthentication", err)
	}
	// None of the refusals closed the session: the genuine record opens.
	if pt, err := sB.Open(nonce, ct, aad); err != nil || string(pt) != "hello" {
		t.Fatalf("genuine record after the refusals = %q, %v", pt, err)
	}
	// A wrong-length nonce must error, not panic.
	if _, err := sB.Open(nonce[:len(nonce)-1], ct, aad); !errors.Is(err, ErrWire) {
		t.Fatalf("short nonce: want ErrWire, got %v", err)
	}
	if _, err := sB.Open(append(append([]byte(nil), nonce...), 0), ct, aad); !errors.Is(err, ErrWire) {
		t.Fatalf("long nonce: want ErrWire, got %v", err)
	}
}

func TestSessionZero(t *testing.T) {
	sA, _ := testSessions(t)
	secret, send, recv := sA.state.keys.secret, sA.state.keys.send, sA.state.keys.recv
	sA.Zero()
	if _, _, err := sA.Seal([]byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatal("seal after zero")
	}
	if _, err := sA.Open(make([]byte, 12), []byte("x"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Fatal("open after zero")
	}
	if _, err := sA.Export("closed-check"); !errors.Is(err, ErrSessionClosed) {
		t.Fatal("secret after zero")
	}
	if !isAllZero(secret) || !isAllZero(send) || !isAllZero(recv) {
		t.Fatal("Session.Zero left key bytes in owned backing arrays")
	}
}

func TestSessionZeroWaitsForOperationsAndClosesAtomically(t *testing.T) {
	s, _ := testSessions(t)
	st := s.state
	st.mu.RLock() // stand in for an operation already using key material
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		close(started)
		s.Zero()
		close(done)
	}()
	<-started
	// RWMutex gives waiting writers priority over later readers. Once
	// TryRLock fails, Zero has reached its write-lock acquisition and cannot
	// complete until the standing operation releases its read lock.
	for st.mu.TryRLock() {
		st.mu.RUnlock()
		select {
		case <-done:
			st.mu.RUnlock()
			t.Fatal("Zero completed while an operation still held the session")
		default:
		}
		runtime.Gosched()
	}
	st.mu.RUnlock()
	<-done
	if _, err := s.Role(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Role after Zero = %v", err)
	}
	if _, err := s.Binding(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Binding after Zero = %v", err)
	}
	if _, err := s.Export("test"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Export after Zero = %v", err)
	}
}

// Seal holds the state's read lock: it seals beside another holder of the
// read lock, and it does not seal while the write lock, which Zero takes, is
// held, but waits for it and seals once it is released.
func TestSessionSealUsesStateReadLock(t *testing.T) {
	s, peer := testSessions(t)
	defer s.Zero()
	defer peer.Zero()
	st := s.state
	st.mu.RLock()
	if _, _, err := s.Seal([]byte("beside a reader"), nil); err != nil {
		st.mu.RUnlock()
		t.Fatalf("Seal beside another holder of the read lock: %v", err)
	}
	st.mu.RUnlock()

	st.mu.Lock()
	done := make(chan error, 1)
	go func() {
		_, _, err := s.Seal([]byte("after the writer"), nil)
		done <- err
	}()
	// A Seal that did not wait for the lock returns while the test still
	// holds it. The goroutine is given many chances to run first.
	for range 1000 {
		select {
		case err := <-done:
			st.mu.Unlock()
			t.Fatalf("Seal returned %v while the write lock was held", err)
		default:
		}
		runtime.Gosched()
	}
	st.mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSessionBindingCoversStableHandshakeFields(t *testing.T) {
	var ikA, ikB PublicIdentity
	ikA[0], ikB[0] = 1, 2
	base, err := makeSessionBinding("context", "application", "alice", "bob", ikA, ikB)
	if err != nil {
		t.Fatal(err)
	}
	want := sha512.Sum384(buildAAD(
		[]byte(sessionBindingLabel), []byte(Suite),
		[]byte("context"), []byte("application"),
		[]byte("alice"), []byte("bob"), ikA[:], ikB[:],
	))
	if base != want {
		t.Fatal("Session binding does not use the documented BuildAAD framing")
	}
	otherA, otherB := ikA, ikB
	otherA[0]++
	otherB[0]++
	tests := []struct {
		name                       string
		context, app, alice, bob   string
		initiatorKey, responderKey PublicIdentity
	}{
		{"context", "other-context", "application", "alice", "bob", ikA, ikB},
		{"application", "context", "other-application", "alice", "bob", ikA, ikB},
		{"initiator-id", "context", "application", "mallory", "bob", ikA, ikB},
		{"responder-id", "context", "application", "alice", "carol", ikA, ikB},
		{"initiator-key", "context", "application", "alice", "bob", otherA, ikB},
		{"responder-key", "context", "application", "alice", "bob", ikA, otherB},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := makeSessionBinding(test.context, test.app, test.alice, test.bob, test.initiatorKey, test.responderKey)
			if err != nil {
				t.Fatal(err)
			}
			if got == base {
				t.Fatal("changed authenticated field did not change Session binding")
			}
		})
	}
}

func TestConsumeExportIsAtomicAndInvalidInputDoesNotConsume(t *testing.T) {
	invalid, invalidPeer := testSessions(t)
	defer invalid.Zero()
	defer invalidPeer.Zero()
	if _, err := invalid.ConsumeExport(""); !errors.Is(err, ErrUsage) {
		t.Fatalf("ConsumeExport with empty label = %v, want ErrUsage", err)
	}
	if _, err := invalid.Export("still-live"); err != nil {
		t.Fatalf("invalid ConsumeExport consumed Session: %v", err)
	}
	if _, err := invalid.ConsumeExport(linkseam.RekeyInputExport); !errors.Is(err, ErrUsage) {
		t.Fatalf("ConsumeExport of the rekey input = %v, want ErrUsage", err)
	}
	if _, err := invalid.Export("still-live"); err != nil {
		t.Fatalf("refused ConsumeExport of the rekey input consumed Session: %v", err)
	}
	reserved, reservedPeer := testSessions(t)
	defer reservedPeer.Zero()
	if _, err := reserved.ConsumeExport(labels.RecordRootExport); err != nil {
		t.Fatalf("ConsumeExport with reserved record label = %v", err)
	}
	if _, err := reserved.Binding(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("reserved ConsumeExport left Session live: %v", err)
	}

	session, peer := testSessions(t)
	defer peer.Zero()
	want, err := session.Export("record-root")
	if err != nil {
		t.Fatal(err)
	}
	const callers = 32
	start := make(chan struct{})
	results := make(chan struct {
		key [32]byte
		err error
	}, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			key, err := session.ConsumeExport("record-root")
			results <- struct {
				key [32]byte
				err error
			}{key, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	succeeded := 0
	for result := range results {
		switch {
		case result.err == nil:
			succeeded++
			if result.key != want {
				t.Fatal("ConsumeExport and Export derived different keys")
			}
		case errors.Is(result.err, ErrSessionClosed):
		default:
			t.Fatalf("ConsumeExport loser = %v, want ErrSessionClosed", result.err)
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful concurrent ConsumeExport calls = %d, want 1", succeeded)
	}
	if _, err := session.Binding(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Session after ConsumeExport = %v, want ErrSessionClosed", err)
	}
}
