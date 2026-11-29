// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"
)

func BenchmarkRatchetStep(b *testing.B) {
	chain := fixtureKey("ake-record-benchmark-chain")
	b.ReportAllocs()
	for b.Loop() {
		var message, next [32]byte
		ratchetStep(&chain, &message, &next)
		chain = next
		benchmarkRecord = message[:]
	}
}
