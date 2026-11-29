// SPDX-License-Identifier: Apache-2.0

package reference

import "testing"

// skipInShortMode skips t when go test runs with -short, for the reason
// why. It is the one function of this package's tests that skips on
// testing.Short, as the root package's
// TestTestsUseShortModeAsDocumented requires.
func skipInShortMode(t testing.TB, why string) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipped under -short: " + why)
	}
}
