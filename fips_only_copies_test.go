// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// faultyFIPSOnlyCopy names the environment variable that gives the fault a
// copy of TestFIPSOnlyCopiesThatSkipEndEarlyOrAreNotEnforcedFail plays:
// "skips" for a copy whose subtest skips, "early" for a copy that passes
// where the mode is enforced without logging fipsOnlyEnforced, and
// "unenforced" for a copy that passes whether the mode is enforced or not.
const faultyFIPSOnlyCopy = "AKE_TEST_FAULTY_FIPS140_ONLY_COPY"

// faultyFIPSOnlyCopyMark marks the copies of the test binary that
// runFIPSOnlyCopies runs for a faulty copy.
const faultyFIPSOnlyCopyMark = "AKE_TEST_FAULTY_FIPS140_ONLY_COPY_MARK"

// runFIPSOnlyCopies fails a test whose copy in FIPS 140-only mode skips a
// subtest, although the copy passes and logs fipsOnlyEnforced, a test whose
// copy passes where the mode is enforced and returns before it logs that
// line, as a test function that stops before its end does, and a test whose
// copy passes and logs that line also where the mode is not enforced, so
// that its control copy does not fail. The test runs a copy of itself for
// each fault; that copy calls runFIPSOnlyCopies, whose own copies play the
// fault, and the test requires the copy to fail with the message of the
// check that refuses the fault.
func TestFIPSOnlyCopiesThatSkipEndEarlyOrAreNotEnforcedFail(t *testing.T) {
	const name = "TestFIPSOnlyCopiesThatSkipEndEarlyOrAreNotEnforcedFail"
	switch fault := os.Getenv(faultyFIPSOnlyCopy); {
	case fault == "":
		for _, c := range []struct{ fault, what, want string }{
			{"skips", "skips a subtest", "the copy of the test in FIPS 140-only mode skipped"},
			{"early", "passes without logging that it reached its end", "the copy of the test in FIPS 140-only mode did not pass after logging"},
			{"unenforced", "passes where the mode is not enforced", "the copy of the test in FIPS 140 mode without enforcement did not fail"},
		} {
			copied := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.v")
			copied.Env = append(os.Environ(), faultyFIPSOnlyCopy+"="+c.fault)
			output, err := copied.CombinedOutput()
			if err == nil || !strings.Contains(string(output), "--- FAIL: "+name) || !strings.Contains(string(output), c.want) {
				t.Errorf("a copy that %s passed the checks of runFIPSOnlyCopies (%v); want it refused with %q\n%s", c.what, err, c.want, output)
			}
		}
	case os.Getenv(faultyFIPSOnlyCopyMark) == "":
		runFIPSOnlyCopies(t, name, faultyFIPSOnlyCopyMark)
	case fault == "skips":
		// Enforced as a FIPS 140-only test is, so that the control copy
		// fails where it should: the skip alone is the fault.
		if !fips140.Enforced() {
			t.Fatal(fipsOnlyRefused)
		}
		t.Run("skipped", func(t *testing.T) { t.Skip("a subtest of a faulty copy") })
		t.Log(fipsOnlyEnforced)
	case fault == "early":
		// Enforced and passing, as a FIPS 140-only test is, and returning
		// before the line that says the test function reached its end.
		if !fips140.Enforced() {
			t.Fatal(fipsOnlyRefused)
		}
	case fault == "unenforced":
		t.Log(fipsOnlyEnforced)
	default:
		t.Fatalf("%s=%q names no fault", faultyFIPSOnlyCopy, fault)
	}
}
