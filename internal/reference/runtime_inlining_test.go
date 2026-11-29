// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// TestMain runs the package's tests, except on 386 when the Go runtime
// itself is built without inlining, as -gcflags=all='-N -l' builds it for a
// debugger. Since Go 1.22 that runtime can preempt a goroutine inside a
// write barrier: bulkBarrierPreWrite (runtime/mbitmap.go) holds its P's
// write barrier buffer while it calls readUintptr and (*mspan).base, which
// have no stack check only when they are inlined, and runtime/mwbbuf.go
// requires "no preemption points while buf is in use because it is a per-P
// resource". A goroutine preempted there resumes on another P with the first
// P's buffer, and any program that runs goroutines in parallel can crash or
// corrupt its heap (https://go.dev/issue/83357). The tests make no
// guarantees in that build and run none there, and go test reports the
// package with no tests to run; adding -gcflags=runtime=-N keeps the
// runtime's inlining, and they run. Once the go directive names a release
// whose runtime marks those helpers nosplit, TestMain can go.
func TestMain(m *testing.M) {
	if runtime.GOARCH == "386" && runtimeBuiltWithoutInlining() {
		flag.Parse()
		for name, value := range map[string]string{"test.run": "^$", "test.bench": "", "test.fuzz": ""} {
			if err := flag.Set(name, value); err != nil {
				panic(err)
			}
		}
		fmt.Fprintln(os.Stderr, "no tests run: on 386 a Go runtime built without inlining can corrupt memory (https://go.dev/issue/83357); add -gcflags=runtime=-N to run them")
	}
	os.Exit(m.Run())
}

// runtimeBuiltWithoutInlining reports whether the -gcflags the test binary
// records turn inlining off (-l) for the runtime: for all packages, for the
// standard library, or for the runtime by name. Flags without a pattern
// apply only to the packages named on the command line. The binary records
// only the last -gcflags of the command line, the one that decides for the
// runtime when the patterns overlap.
func runtimeBuiltWithoutInlining() bool {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range info.Settings {
		if s.Key != "-gcflags" || strings.HasPrefix(s.Value, "-") {
			continue
		}
		pattern, flags, _ := strings.Cut(s.Value, "=")
		switch pattern {
		case "all", "std", "runtime":
			return slices.Contains(strings.Fields(flags), "-l")
		}
	}
	return false
}
