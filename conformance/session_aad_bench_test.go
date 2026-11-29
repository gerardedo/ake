// SPDX-License-Identifier: Apache-2.0

package conformance

import "testing"

func BenchmarkSessionWithAAD(b *testing.B) {
	_, _, initiator, receiver, _, _ := sessions(b)
	plaintext := make([]byte, 1024)
	aad := make([]byte, 32)
	b.Run("Seal", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			nonce, ciphertext, err := initiator.Seal(plaintext, aad)
			if err != nil {
				b.Fatal(err)
			}
			benchBytes = nonce
			benchBytes = ciphertext
		}
	})
	nonce, ciphertext, err := initiator.Seal(plaintext, aad)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Open", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			opened, err := receiver.Open(nonce, ciphertext, aad)
			if err != nil {
				b.Fatal(err)
			}
			benchBytes = opened
		}
	})
}
