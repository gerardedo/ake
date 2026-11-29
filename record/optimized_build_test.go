// SPDX-License-Identifier: Apache-2.0

package record

import (
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// skipUnlessOptimized skips a test of what the implementation leaves in
// memory when the test binary records -gcflags that turn off the compiler's
// optimizations (-N) or inlining (-l), for any package. SPEC section 17
// makes its erasure claims for builds with both on, as go build and go test
// make them. With either off, the compiler can keep copies of secrets in
// stack slots and heap objects of its own, in this package's code or in the
// standard library's, and such a test would fail on what the build adds, not
// on what the implementation does. Some of those builds add no copy; the
// check does not tell them apart. The binary records only the last -gcflags
// of the command line.
func skipUnlessOptimized(t *testing.T) {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	for _, s := range info.Settings {
		if s.Key != "-gcflags" {
			continue
		}
		flags := s.Value
		if !strings.HasPrefix(flags, "-") {
			_, flags, _ = strings.Cut(flags, "=")
		}
		if fields := strings.Fields(flags); slices.Contains(fields, "-N") || slices.Contains(fields, "-l") {
			t.Skipf("the build records -gcflags=%s, which turns off optimizations or inlining; SPEC section 17 makes its erasure claims for builds with both on", s.Value)
		}
	}
}
