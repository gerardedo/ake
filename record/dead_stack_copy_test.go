// SPDX-License-Identifier: Apache-2.0

//go:build (amd64 || 386) && !race && !asan && !msan

package record

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// asyncPreemptOff is the GODEBUG setting under which the tests that scan the
// dead stack run. An asynchronous preemption saves the registers of the
// goroutine it stops, and on 386 with SSE2, the default, it saves the vector
// registers in a frame on that goroutine's stack. A preemption during a scan
// therefore writes, into the window the scan reads, what a register still
// holds after the call scanned below: the 32-byte copy of a key, for one,
// leaves half of the key in a vector register. The scan would report that
// half as left on the stack by the call. With the setting no asynchronous
// preemption interrupts a scan, and no register is written into the window
// it reads. What registers hold after a call is outside these tests.
const asyncPreemptOff = "asyncpreemptoff=1"

// ranInCopyWithoutAsyncPreemption runs the test t in a copy of the test
// binary with asyncPreemptOff added to GODEBUG, unless this process already
// runs with asynchronous preemption off, and reports whether it did; the
// test returns where it did. t fails unless the copy passed, and skips where
// the copy skipped.
func ranInCopyWithoutAsyncPreemption(t *testing.T) bool {
	t.Helper()
	godebug := os.Getenv("GODEBUG")
	off := false
	for _, setting := range strings.Split(godebug, ",") {
		if name, value, ok := strings.Cut(setting, "="); ok && name == "asyncpreemptoff" {
			off = value == "1"
		}
	}
	if off {
		return false
	}
	if godebug != "" {
		godebug += ","
	}
	godebug += asyncPreemptOff
	name := t.Name()
	args := []string{"-test.run=^" + name + "$", "-test.count=1", "-test.v"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	if deadline, ok := t.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("the test's deadline passed before its copy could run")
		}
		// The copy's deadline comes first, so that its report reaches the test.
		args = append(args, "-test.timeout="+(remaining-remaining/10).String())
	}
	copied := exec.Command(os.Args[0], args...)
	copied.Env = append(os.Environ(), "GODEBUG="+godebug)
	out, err := copied.CombinedOutput()
	output := string(out)
	switch {
	case err == nil && strings.Contains(output, "--- SKIP: "+name+" ("):
		t.Skipf("the copy of the test with GODEBUG=%s skipped:\n%s", godebug, output)
	case err == nil && strings.Contains(output, "--- PASS: "+name+" ("):
		if testing.Verbose() {
			t.Logf("the copy of the test with GODEBUG=%s passed:\n%s", godebug, output)
		}
	default:
		t.Fatalf("the copy of the test with GODEBUG=%s did not pass: %v\n%s", godebug, err, output)
	}
	return true
}
