// SPDX-License-Identifier: Apache-2.0

package xmss

import (
	"crypto/fips140"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// xmssFIPSOnlyCopy names the environment variable that marks a copy of the
// test binary that TestXMSSWorksInFIPS140OnlyMode runs.
const xmssFIPSOnlyCopy = "AKE_XMSS_TEST_FIPS140_ONLY_COPY"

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
	fipsOnlyHeld     = "FIPS 140-only mode held in edo.dev/ake/internal/xmss: enforced in one copy, refused in a copy with fips140=on"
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

// In FIPS 140-only mode the internal fixed-profile XMSS implementation can
// execute its SHA-256 operations, but the root package refuses to expose it
// as a signing or verification service because XMSS is not a validated Go
// Cryptographic Module service. The test exercises key generation, signing
// and verification only to pin that separation.
func TestXMSSWorksInFIPS140OnlyMode(t *testing.T) {
	if os.Getenv(xmssFIPSOnlyCopy) == "" {
		runFIPSOnlyCopies(t, "TestXMSSWorksInFIPS140OnlyMode", xmssFIPSOnlyCopy)
		return
	}
	if !fips140.Enabled() {
		t.Fatal("GODEBUG=fips140=only did not set FIPS 140 mode")
	}
	if !fips140.Enforced() {
		t.Fatal(fipsOnlyRefused)
	}
	exercises := fipsExercises{}
	fipsOnlyXMSS(t, exercises)
	exercises.require(t, map[string]int{"fipsOnlyXMSS": 1})
	t.Log(fipsOnlyEnforced)
}

func fipsOnlyXMSS(t *testing.T, exercises fipsExercises) {
	t.Helper()
	var state, publicSeed, randomizer [N]byte
	for i := range state {
		state[i] = byte(i + 1)
		publicSeed[i] = byte(i + 33)
		randomizer[i] = byte(i + 65)
	}
	public, tree, err := Generate(&state, &publicSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(tree)
	var signature Signature
	var next [N]byte
	if err := Sign(&state, &randomizer, &public, tree, 0, []byte("fips-only xmss exercise"), &signature, &next); err != nil {
		t.Fatal(err)
	}
	if !Verify(public[:], []byte("fips-only xmss exercise"), signature[:]) {
		t.Fatal("generated XMSS signature did not verify")
	}
	clear(signature[:])
	clear(next[:])
	exercises.done("fipsOnlyXMSS")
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
