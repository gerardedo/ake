// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"
	"io"

	"edo.dev/ake"
	"edo.dev/ake/internal/hextext"
)

// writeName writes name to f, or "<nil>" for a nil value, and reads nothing
// else: the Format of a type that holds keys shows its name alone, never
// waits for one of the type's locks and never races with a call that uses
// the value. A nil f writes nothing.
func writeName(f fmt.State, name string, isNil bool) {
	if f == nil {
		return
	}
	if isNil {
		name = "<nil>"
	}
	_, _ = io.WriteString(f, name)
}

// Format writes "Channel(…)" for every verb fmt calls it with, which is
// every verb but %p and %w, %s, %x, %q and %#v included, and nothing of the
// Channel's state: no chain, rekey secret or binding,
// and no field read, so that printing a Channel never waits for one of its
// locks and never races with a call that uses it. A nil Channel prints as
// "<nil>".
//
// fmt calls no Format through a caller's field that is not exported, and
// prints the value's fields there. Of a *Channel in such a field it shows
// an address in place of the state, which nothing replaces, so printing it
// does not race either. A Channel held there by value, a copy that go vet
// reports, does: with %s, %q or %t fmt follows the pointer to the state
// inside the copy and reads its counters without the locks, while a call
// that uses the Channel may be changing them.
func (c *Channel) Format(f fmt.State, _ rune) { writeName(f, "Channel(…)", c == nil) }

// Format writes "Driver(…)" for every verb, as Channel.Format writes its
// name, and nothing of the Driver's state or of its Channel's. Held in a
// caller's field that is not exported, a *Driver and a Driver value print
// as Channel.Format says a *Channel and a Channel value do.
func (d *Driver) Format(f fmt.State, _ rune) { writeName(f, "Driver(…)", d == nil) }

// Format writes "Link(…)" for every verb, as Channel.Format writes its
// name, and nothing of the Link's state or of its channels'; Status
// reports the state that is not secret. Held in a caller's field that is
// not exported, a *Link and a Link value print as Channel.Format says a
// *Channel and a Channel value do.
func (l *Link) Format(f fmt.State, _ rune) { writeName(f, "Link(…)", l == nil) }

// ConfirmationTag is the 32-byte tag of a RekeyConfirmation, which
// authenticates its epoch and attempt number. It is not secret. Its text
// form, which String returns, MarshalText writes and UnmarshalText reads
// back and nothing else, is its bytes in order as lower-case hexadecimal,
// 64 characters, as a ChannelTag's is: encoding/json writes it as that
// string, and encoding/gob writes its bytes. Reading, encoding/json passes
// UnmarshalText every JSON string and refuses every other kind of value
// but null, which by its own rule it accepts without calling UnmarshalText
// and which leaves the tag as it was; encoding/json/v2 sets the tag to the
// zero tag there instead. A reader that must have a tag checks for that
// itself. The fmt verbs %x and %X format the text and not the bytes.
type ConfirmationTag [32]byte

// LinkOptionsDigest is the 48-byte digest of the options both ends of a
// Link must share, which LinkOptions.Digest returns and SealLinkPurpose
// carries in the purpose record of a handshake. It is not secret. Its text
// form, which String returns, MarshalText writes and UnmarshalText reads
// back and nothing else, is its bytes in order as lower-case hexadecimal,
// 96 characters, as a ChannelTag's is: encoding/json writes it as that
// string, and encoding/gob writes its bytes. Reading, encoding/json passes
// UnmarshalText every JSON string and refuses every other kind of value
// but null, which by its own rule it accepts without calling UnmarshalText
// and which leaves the digest as it was; encoding/json/v2 sets the digest
// to the zero digest there instead. A reader that must have a digest
// checks for that itself. The fmt verbs %x and %X format the text and not
// the bytes.
type LinkOptionsDigest [48]byte

// String returns the digest as 96 lower-case hexadecimal characters, two
// for each byte in order.
func (d LinkOptionsDigest) String() string { return hextext.String(d[:]) }

// MarshalText returns the digest as String gives it.
func (d LinkOptionsDigest) MarshalText() ([]byte, error) {
	return hextext.Append(make([]byte, 0, 2*len(d)), d[:]), nil
}

// UnmarshalText reads what MarshalText wrote, as ConfirmationTag.UnmarshalText
// reads a tag, and refuses everything else in the same way, with an error
// matching ErrMalformed, or ake.ErrUsage for a nil receiver.
func (d *LinkOptionsDigest) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil LinkOptionsDigest", ake.ErrUsage)
	}
	if !hextext.Decode(d[:], text) {
		return fmt.Errorf("%w: unknown LinkOptionsDigest %s", ErrMalformed, refusedText(text))
	}
	return nil
}

// String returns the tag as 64 lower-case hexadecimal characters, two for
// each byte in order.
func (tag ConfirmationTag) String() string { return hextext.String(tag[:]) }

// MarshalText returns the tag as String gives it.
func (tag ConfirmationTag) MarshalText() ([]byte, error) {
	return hextext.Append(make([]byte, 0, 2*len(tag)), tag[:]), nil
}

// UnmarshalText reads what MarshalText wrote: exactly 64 characters, each a
// digit or a letter from a to f in lower case. It returns an error matching
// ErrMalformed for anything else, which includes upper-case letters, a
// prefix, spaces, the empty text and every other length, and one matching
// ake.ErrUsage for a nil receiver, and leaves the tag as it was. The error
// states the length of the text it refuses and quotes its first 32 bytes at
// most.
func (tag *ConfirmationTag) UnmarshalText(text []byte) error {
	if tag == nil {
		return fmt.Errorf("%w: nil ConfirmationTag", ake.ErrUsage)
	}
	if !hextext.Decode(tag[:], text) {
		return fmt.Errorf("%w: unknown ConfirmationTag %s", ErrMalformed, refusedText(text))
	}
	return nil
}
