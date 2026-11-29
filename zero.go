// SPDX-License-Identifier: Apache-2.0

package ake

// zero overwrites b with zeros. Best-effort scrubbing of key material;
// callers must not use b afterwards.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
