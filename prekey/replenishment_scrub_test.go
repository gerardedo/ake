// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
)

// The private parts of the PrivateReplenishment that Commit passes to
// Backend.Replenish are the backend's for the length of the call only. When
// Commit returns, whether the backend committed the batch, proved that it
// did not, or failed, the value the backend was passed holds no X25519
// private key and no ML-KEM seed, and the memory the seeds were in is zero:
// a backend that kept the pointer, or a slice of the value, kept no private
// part. The public records stay as they were, their signatures included, in
// the memory the backend was passed them in. During the call the value
// holds the private halves and the signatures, which the test reads there,
// and it keeps the signature slices themselves, so the checks after it are
// not of a value that was empty all along or of a slice the entry has let
// go of.
func TestCommitScrubsTheReplenishmentTheBackendWasPassed(t *testing.T) {
	for name, backendErr := range map[string]error{
		"the backend commits":                   nil,
		"the backend proves it did not commit":  ErrNotReplenished,
		"the backend fails without saying more": errBackend,
	} {
		t.Run(name, func(t *testing.T) {
			_, backend, m := newTestManager(t)
			_, _ = stageAndPublish(t, m, testParams(0), 1)
			batch, err := m.PrepareReplenishment(3)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = batch.Abort() }()

			// The private keys as the backend sees them during the call. The
			// hook runs inside Replenish, under the backend's lock.
			// signatures are the slices the value holds during the call, not
			// copies: the memory a backend that kept one would read later.
			var during, signatures, signed64 [][]byte
			signed := 0
			backend.replenishHook = func() {
				for i := range backend.seenReplenishment.OneTimePreKeys {
					key := &backend.seenReplenishment.OneTimePreKeys[i]
					during = append(during, append(append([]byte(nil), key.X25519Private[:]...), key.MLKEMSeed...))
					signatures = append(signatures, key.Record.Signature)
					signed64 = append(signed64, append([]byte(nil), key.Record.Signature...))
					if len(key.Record.Signature) == ake.SignatureSize && !allZero(key.Record.Signature) {
						signed++
					}
				}
			}
			backend.replenishErr = backendErr
			if err := batch.Commit(context.Background()); !errors.Is(err, backendErr) {
				t.Fatalf("Commit = %v, want %v", err, backendErr)
			}
			if len(during) != 3 {
				t.Fatalf("the backend was passed %d one-time prekeys, want 3", len(during))
			}
			for i, private := range during {
				if len(private) != 32+64 || allZero(private[:32]) || allZero(private[32:]) {
					t.Fatalf("one-time prekey %d reached the backend without its private half", i)
				}
			}
			if signed != 3 {
				t.Fatalf("%d of the 3 one-time prekeys reached the backend with a signature", signed)
			}

			backend.mu.Lock()
			defer backend.mu.Unlock()
			seen := backend.seenReplenishment
			if len(seen.OneTimePreKeys) != 3 || len(backend.replenishmentSeed) != 3 {
				t.Fatalf("the value the backend was passed has %d entries and %d seeds after Commit, want 3 and 3", len(seen.OneTimePreKeys), len(backend.replenishmentSeed))
			}
			for i := range seen.OneTimePreKeys {
				key := &seen.OneTimePreKeys[i]
				if !allZero(key.X25519Private[:]) {
					t.Errorf("one-time prekey %d: the value the backend was passed still holds the X25519 private key after Commit", i)
				}
				if !allZero(key.MLKEMSeed) {
					t.Errorf("one-time prekey %d: the value the backend was passed still holds the ML-KEM seed after Commit", i)
				}
				if !bytes.Equal(key.Record.Signature, signed64[i]) || !bytes.Equal(signatures[i], signed64[i]) {
					t.Errorf("one-time prekey %d: after Commit the record's signature, in the value or in the memory it was passed in, is not the one it was passed with", i)
				}
				if !allZero(backend.replenishmentSeed[i]) {
					t.Errorf("one-time prekey %d: the memory its ML-KEM seed was passed in is not zero after Commit", i)
				}
			}
		})
	}
}
