// SPDX-License-Identifier: Apache-2.0

//go:build (amd64 || 386) && !race && !asan && !msan

package ake

import (
	"bytes"
	"crypto/sha512"
	"runtime/debug"
	"testing"

	"edo.dev/ake/internal/xmss"
)

const statementStackScans = 10

var (
	statementStackNext    StatementPrivateState
	statementStackReceipt []byte
	statementStackErr     error
)

func statementDeadStackContains(dump, value []byte) bool {
	complemented := complementedBytes(value)
	found := bytes.Contains(dump, complemented)
	clear(complemented)
	return found
}

// TestStatementUpdateLeavesNoNextStateOrWitnessOnTheDeadStack holds the
// caller-owned-output boundary between statementUpdate.call and internal
// XMSS. It searches selected stack bytes after the callback returns, not all
// process memory, and remains a best-effort optimized-build regression.
func TestStatementUpdateLeavesNoNextStateOrWitnessOnTheDeadStack(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	skipUnlessOptimized(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	backend.mu.Lock()
	current := backend.states[key.ID()].state.Clone()
	backend.mu.Unlock()
	defer current.Zero()
	digest := sha512.Sum384([]byte("statement stack erasure regression"))
	plantedScans := 0
	for range statementStackScans {
		statementStackNext.Zero()
		clear(statementStackReceipt)
		statementStackNext = nil
		statementStackReceipt = nil
		statementStackErr = nil
		update := newStatementUpdate(key, statementKindOrdinary, digest)
		dump, planted := scanAfterAccept(t, func() {
			statementStackNext, statementStackReceipt, statementStackErr = update.call(current)
		})
		update.close()
		if statementStackErr != nil {
			t.Fatal(statementStackErr)
		}
		if planted {
			plantedScans++
		}
		decoded, err := parseStatementState(statementStackNext, key)
		if err != nil {
			t.Fatal(err)
		}
		nextState := decoded.evolving
		decoded.zero()
		parsed, err := parseStatementSignature(statementStackReceipt)
		if err != nil {
			t.Fatal(err)
		}
		witness := parsed.xmss[4+xmss.N : 4+xmss.N+xmss.WOTSSignatureSize]
		if planted && statementDeadStackContains(dump, nextState[:]) {
			t.Fatal("the next evolving state remains on the dead stack below statementUpdate.call")
		}
		if planted && statementDeadStackContains(dump, witness) {
			t.Fatal("the XMSS witness remains on the dead stack below statementUpdate.call")
		}
		clear(nextState[:])
	}
	if plantedScans == 0 {
		t.Fatalf("the planted control was absent from all %d stack scans", statementStackScans)
	}
	statementStackNext.Zero()
	clear(statementStackReceipt)
	statementStackNext = nil
	statementStackReceipt = nil
	clear(digest[:])
}
