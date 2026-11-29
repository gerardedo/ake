// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"fmt"
	"io"

	"edo.dev/ake"
	"edo.dev/ake/internal/hextext"
)

// writeName writes name to f, or "<nil>" for a nil value, and reads nothing
// else: the Format of a type that holds private keys shows its name alone,
// never waits for the type's lock and never races with a call that uses the
// value. A nil f writes nothing.
func writeName(f fmt.State, name string, isNil bool) {
	if f == nil {
		return
	}
	if isNil {
		name = "<nil>"
	}
	_, _ = io.WriteString(f, name)
}

// Format writes "Manager(…)" for every verb fmt calls it with, which is
// every verb but %p and %w, %s, %x, %q and %#v included,
// and nothing of the Manager's state, its identity, its epochs or its
// Backend, and no field read, so that printing a Manager never waits for
// its lock and never races with a call that uses it. A nil Manager prints
// as "<nil>".
func (m *Manager) Format(f fmt.State, _ rune) { writeName(f, "Manager(…)", m == nil) }

// Format writes "Rotation(…)" for every verb, as Manager.Format writes its
// name, and nothing of the Rotation's private keys or state; Public returns
// the epoch it prepared.
func (r *Rotation) Format(f fmt.State, _ rune) { writeName(f, "Rotation(…)", r == nil) }

// Format writes "Replenishment(…)" for every verb, as Manager.Format writes
// its name, and nothing of the batch's private keys or state; Public
// returns its one-time prekeys.
func (r *Replenishment) Format(f fmt.State, _ rune) { writeName(f, "Replenishment(…)", r == nil) }

// BatchID identifies one replenishment batch by its content: the epoch it
// extends and the digests of its one-time prekeys in order, as SPEC.md
// section 16 writes the construction. Its text form, which String returns,
// MarshalText writes and UnmarshalText reads back and nothing else, is its
// bytes in order as lower-case hexadecimal, 96 characters: encoding/json
// writes it as that string, and encoding/gob writes its bytes. The fmt
// verbs %x and %X format the text and not the bytes.
type BatchID [48]byte

// String returns the identifier as 96 lower-case hexadecimal characters,
// two for each byte in order.
func (id BatchID) String() string { return hextext.String(id[:]) }

// MarshalText returns the identifier as String gives it.
func (id BatchID) MarshalText() ([]byte, error) {
	return hextext.Append(make([]byte, 0, 2*len(id)), id[:]), nil
}

// UnmarshalText reads what MarshalText wrote: exactly 96 characters, each a
// digit or a letter from a to f in lower case. It returns an error matching
// ake.ErrWire for anything else, which includes upper-case letters, a
// prefix, spaces, the empty text and every other length, as the identifiers
// of package ake do, and one matching ake.ErrUsage for a nil receiver, and
// leaves the identifier as it was. The error states the length of the text
// it refuses and quotes its first 32 bytes at most.
func (id *BatchID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil BatchID", ake.ErrUsage)
	}
	if !hextext.Decode(id[:], text) {
		return fmt.Errorf("%w: unknown BatchID %s", ake.ErrWire, hextext.Refused(text))
	}
	return nil
}
