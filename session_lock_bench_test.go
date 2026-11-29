// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"testing"
)

var benchmarkSessionBytes []byte
var benchmarkSessionKey [32]byte

func benchmarkSessionPair(b *testing.B) (*Session, *Session) {
	b.Helper()
	secretA := make([]byte, 48)
	secretB := make([]byte, 48)
	for i := range secretA {
		secretA[i], secretB[i] = byte(i+1), byte(i+1)
	}
	th := make([]byte, 48)
	for i := range th {
		th[i] = byte(0xa0 + i)
	}
	a, err := newSession(secretA, RoleInitiator, th, SessionBinding{})
	if err != nil {
		b.Fatal(err)
	}
	bb, err := newSession(secretB, RoleResponder, th, SessionBinding{})
	if err != nil {
		b.Fatal(err)
	}
	return a, bb
}

func BenchmarkSessionLockOverhead(b *testing.B) {
	for _, size := range []int{0, 1024, 64 * 1024} {
		b.Run(fmt.Sprintf("SealOpen/bytes=%d", size), func(b *testing.B) {
			a, receiver := benchmarkSessionPair(b)
			defer a.Zero()
			defer receiver.Zero()
			plaintext := make([]byte, size)
			b.ReportAllocs()
			for b.Loop() {
				nonce, ciphertext, err := a.Seal(plaintext, nil)
				if err != nil {
					b.Fatal(err)
				}
				benchmarkSessionBytes, err = receiver.Open(nonce, ciphertext, nil)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("Export", func(b *testing.B) {
		a, receiver := benchmarkSessionPair(b)
		defer a.Zero()
		defer receiver.Zero()
		b.ReportAllocs()
		for b.Loop() {
			var err error
			benchmarkSessionKey, err = a.Export("benchmark")
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}
