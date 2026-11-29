// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// fipsOnlyCopy names the environment variable that marks a copy of the
// test binary that TestManagerRunsInFIPS140OnlyMode runs.
const fipsOnlyCopy = "AKE_PREKEY_TEST_FIPS140_ONLY_COPY"

// The lines of the FIPS 140-only test: fipsOnlyRefused is what its copy
// fails with where fips140.Enforced() reports false, fipsOnlyEnforced what
// the copy logs as the last statement of the test function, which it
// reaches only where that check passed, no return or t.Fatal stopped the
// function before it, and fipsExercises.require found that each exercise
// reached its call of done as often as the test requires (an early return
// elsewhere, in a closure of the test function, in a helper an exercise
// calls or after done, is not seen), and fipsOnlyHeld, which names this
// package, what the test logs once both of its copies did as
// runFIPSOnlyCopies requires. The ci steps that run the FIPS 140-only tests
// require exactly one line that ends in fipsOnlyHeld for each package that
// has such a test.
const (
	fipsOnlyRefused  = "GODEBUG=fips140=only did not enforce FIPS 140-only mode"
	fipsOnlyEnforced = "fips140.Enforced() reported true in this copy, and the copy ran to its end"
	fipsOnlyHeld     = "FIPS 140-only mode held in edo.dev/ake/prekey: enforced in one copy, refused in a copy with fips140=on"
)

// runFIPSOnlyCopies runs the test name in two copies of the test binary,
// each marked by the environment variable copyVar. The copy run with
// GODEBUG=fips140=only reports no "--- SKIP: " line, so neither the test
// nor a subtest of it skipped, passes, and logs fipsOnlyEnforced, which the
// copy's test function logs as its last statement, after its check and its
// exercises: a copy whose test function returns or stops before that logs
// no such line, and the test fails. The copy run with GODEBUG=fips140=on, a
// FIPS mode that is enabled and refuses nothing, fails with fipsOnlyRefused,
// the message of the copy's Enforced check, and logs no fipsOnlyEnforced,
// so that check is what stops a copy in which the mode is not enforced. The
// test logs fipsOnlyHeld only where the control failed at that check, and
// fails otherwise: a control that is not run, or that fails at another
// check, as a copy run without FIPS mode fails at the Enabled check, leaves
// the package without the line the ci steps require.
func runFIPSOnlyCopies(t *testing.T, name, copyVar string) {
	t.Helper()
	run := func(godebug string) (string, error) {
		copied := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.v")
		copied.Env = append(os.Environ(), godebug, copyVar+"=1")
		output, err := copied.CombinedOutput()
		return string(output), err
	}
	output, err := run("GODEBUG=fips140=only")
	var skipped []string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "--- SKIP: ") {
			skipped = append(skipped, strings.TrimSpace(line))
		}
	}
	if len(skipped) > 0 {
		t.Fatalf("the copy of the test in FIPS 140-only mode skipped: %s\n%s", strings.Join(skipped, "; "), output)
	}
	if err != nil || !strings.Contains(output, "--- PASS: "+name) || !strings.Contains(output, fipsOnlyEnforced) {
		t.Fatalf("the copy of the test in FIPS 140-only mode did not pass after logging %q: %v\n%s", fipsOnlyEnforced, err, output)
	}
	output, err = run("GODEBUG=fips140=on")
	if err != nil && strings.Contains(output, fipsOnlyRefused) && !strings.Contains(output, fipsOnlyEnforced) {
		t.Log(fipsOnlyHeld)
		return
	}
	t.Fatalf("the copy of the test in FIPS 140 mode without enforcement did not fail with %q: %v\n%s", fipsOnlyRefused, err, output)
}

// In FIPS 140-only mode a Manager runs its whole life through the example
// backend: NewManager, PrepareRotation, Stage and Publish of two epochs,
// RetirePrevious, a replenishment prepared and committed, Close,
// RestoreManager from what the backend stored, and a handshake against the
// restored Manager, accepted through WithSignedPreKey with a one-time
// prekey of the replenishment and carried on to a record each way. The
// mode is set when a process starts, so the test runs a copy of itself with
// GODEBUG=fips140=only and checks the calls there. Its exercise publish
// calls done as its last statement before it returns, and the copy requires
// each call of it to have reached it; it then logs fipsOnlyEnforced as its
// last statement, after its check found the mode enforced. runFIPSOnlyCopies
// holds only that this copy skips nothing, passes and logs that line, and
// that a copy run with GODEBUG=fips140=on fails at the check.
func TestManagerRunsInFIPS140OnlyMode(t *testing.T) {
	if os.Getenv(fipsOnlyCopy) == "" {
		runFIPSOnlyCopies(t, "TestManagerRunsInFIPS140OnlyMode", fipsOnlyCopy)
		return
	}
	if !fips140.Enabled() {
		t.Fatal("GODEBUG=fips140=only did not set FIPS 140 mode")
	}
	// Enabled alone holds for fips140=on as well, which refuses nothing:
	// the copy has to run where the mode is enforced.
	if !fips140.Enforced() {
		t.Fatal(fipsOnlyRefused)
	}

	exercises := fipsExercises{}
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	defer bob.Zero()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	defer alice.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	m, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	params := ake.SignParams{Context: "fips-manager-v1", PartyID: "bob", Timestamp: now.Add(-2 * time.Minute)}
	publish := func(params ake.SignParams) prekey.PublicEpoch {
		t.Helper()
		r, err := m.PrepareRotation(params, 2)
		if err != nil {
			t.Fatalf("PrepareRotation: %v", err)
		}
		public := r.Public()
		if err := r.Stage(ctx); err != nil {
			t.Fatalf("Stage: %v", err)
		}
		if err := r.Publish(ctx); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		exercises.done("publish")
		return public
	}
	previous := publish(params)
	params.Timestamp = params.Timestamp.Add(time.Minute)
	current := publish(params)
	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatalf("RetirePrevious: %v", err)
	}
	more, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatalf("PrepareReplenishment: %v", err)
	}
	if err := more.Commit(ctx); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	added := more.Public()
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	spk, err := backend.restoreSignedPreKey(bob, current.ID)
	if err != nil {
		t.Fatalf("restoring the signed prekey: %v", err)
	}
	m, err = prekey.RestoreManager(bob, backend, prekey.RestoreState{
		Current: spk, PublishedID: current.ID, TimestampFloor: backend.timestampFloor(),
	})
	if err != nil {
		spk.Zero()
		t.Fatalf("RestoreManager: %v", err)
	}
	defer m.Close()
	if m.CurrentID() != current.ID || current.ID == previous.ID {
		t.Fatal("the restored Manager does not serve the epoch published last")
	}

	peer, err := current.Bundle.Verify(ake.VerifyOptions{
		Context: "fips-manager-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now, MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatalf("Bundle.Verify: %v", err)
	}
	otk, err := added[0].Verify(peer)
	if err != nil {
		t.Fatalf("OneTimePreKey.Verify: %v", err)
	}
	initiator, message, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "fips-manager-v1"})
	if err != nil {
		t.Fatalf("Initiate: %v", err)
	}
	defer initiator.Zero()
	var pending *ake.PendingSession
	err = m.WithSignedPreKey(message.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
		store := &backendStore{backend: backend, identity: bob, epoch: message.SignedPreKeyID}
		var err error
		pending, err = ake.Accept(ctx, bob, spk, store, message, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "fips-manager-v1",
		})
		return err
	})
	if err != nil {
		t.Fatalf("Accept through WithSignedPreKey: %v", err)
	}
	defer pending.Zero()

	nonce, ciphertext, err := initiator.Seal([]byte("from alice"), nil)
	if err != nil {
		t.Fatalf("Seal by the initiator: %v", err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || !bytes.Equal(plaintext, []byte("from alice")) {
		t.Fatalf("PendingSession.Open = %q, %v", plaintext, err)
	}
	defer responder.Zero()
	nonce, ciphertext, err = responder.Seal([]byte("from bob"), nil)
	if err != nil {
		t.Fatalf("Seal by the responder: %v", err)
	}
	if plaintext, err := initiator.Open(nonce, ciphertext, nil); err != nil || !bytes.Equal(plaintext, []byte("from bob")) {
		t.Fatalf("Session.Open by the initiator = %q, %v", plaintext, err)
	}
	exercises.require(t, map[string]int{"publish": 2})
	// Logged last, so that the line says the test function reached its end.
	t.Log(fipsOnlyEnforced)
}

// fipsExercises counts, by name, how often each exercise of a FIPS 140-only
// copy reached its call of done. An exercise is a function of this file
// that calls done, after its last cryptographic call, as its last statement
// before it returns. done records only that the exercise reached that call:
// an early return in a helper the exercise calls, or in code after done, is
// not seen.
type fipsExercises map[string]int

// done records that the exercise name reached its call of done.
func (e fipsExercises) done(name string) { e[name]++ }

// require fails the test, naming each exercise that reached its call of
// done other than as often as want gives, and each that reached it and is
// not in want.
func (e fipsExercises) require(t *testing.T, want map[string]int) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if e[name] != want[name] {
			t.Errorf("the exercise %s reached its call of done %d times, want %d", name, e[name], want[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(e)) {
		if _, ok := want[name]; !ok {
			t.Errorf("the exercise %s reached its call of done %d times and is not in want", name, e[name])
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}
