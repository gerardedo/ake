// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"os"
	"os/exec"
	"testing"
)

// TestPythonCrossCheck re-derives the framing, classical computations, key
// schedule and records of every root KAT. The Python standard-library
// implementation takes the ML-KEM and ML-DSA components pinned by the CIRCL
// conformance tests as inputs. It also gives its own answers to the signatures of
// testdata/kat-signatures.json at the two sites whose messages it can build.
// This is the project's second implementation of the construction, so it runs
// only when
// AKE_CROSSCHECK=1 and then treats a missing interpreter as fatal. Ordinary
// consumer test runs never launch Python, and an unrelated CI environment
// variable does not change that behavior.
func TestPythonCrossCheck(t *testing.T) {
	if !pythonCrossCheckRequired() {
		t.Skip("set AKE_CROSSCHECK=1 to run the Python KAT cross-check")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 not found: AKE_CROSSCHECK=1 requires the KAT cross-check")
	}
	out, err := exec.Command(py, "testdata/crosscheck/ake_crosscheck.py", "testdata/kat.json", "testdata/kat-signatures.json").CombinedOutput()
	t.Logf("\n%s", out)
	if err != nil {
		t.Fatalf("cross-check failed: %v", err)
	}
}

func pythonCrossCheckRequired() bool {
	return os.Getenv("AKE_CROSSCHECK") == "1"
}

func TestPythonCrossCheckRequiresExplicitOptIn(t *testing.T) {
	t.Setenv("CI", "1")
	t.Setenv("AKE_CROSSCHECK", "")
	if pythonCrossCheckRequired() {
		t.Fatal("generic CI environment enabled the Python cross-check requirement")
	}
	t.Setenv("AKE_CROSSCHECK", "1")
	if !pythonCrossCheckRequired() {
		t.Fatal("AKE_CROSSCHECK=1 did not enable the Python cross-check requirement")
	}
}
