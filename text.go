// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"io"
	"log/slog"

	"edo.dev/ake/internal/hextext"
)

// Every fixed-size byte value of a wire, restore or stored form of this
// package, and every fixed-size public value its API returns, but the
// signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, is of a
// named type with one text form: its bytes in order as lower-case
// hexadecimal, two characters for each byte, which MarshalText writes and
// UnmarshalText reads back and nothing else, and which String returns for
// every type but X25519PrivateKey. So encoding/json and encoding/json/v2
// write each as one string, also as the key of a map, and refuse every
// other string and every value that is not a string, an array of numbers
// included. encoding/gob does not use the text form and writes the bytes.
// The nonces, Envelope.Nonce and the nonce Session.Seal returns, are byte
// slices, which both JSON packages write as base64. The fmt verbs %v and
// %s print the text; %x and %X format the text and not the bytes, so print
// the bytes as k[:]. X25519PrivateKey prints as "X25519PrivateKey(…)" for
// every verb but %p and %w, which fmt applies without calling a method and
// which print its bytes (see the package documentation), and log/slog shows
// the same mask in its place. The secrets the API hands out for use at
// once, the exports, are bare arrays, which fmt prints byte for byte.
//
// IdentityPrivateKey and the ML-KEM seed of a restore or stored form are byte
// slices without a text form. The seed has the named type MLKEMSeed.
// encoding/json and
// encoding/json/v2 write it as base64 and encoding/gob writes its bytes, as
// for any byte slice. It prints as "MLKEMSeed(…)" for every verb but %p,
// which prints its address, and %w, which prints its bytes, and log/slog
// shows the same mask in its place.
//
// Neither mask holds where fmt calls no method: in a field that is not
// exported of a caller's struct, where an X25519PrivateKey and an
// MLKEMSeed print their bytes with every verb, slog.TextHandler's included,
// and in fmt's wrong-verb notation, which shows them when fmt reaches a
// pointer to a struct that holds one with a verb that does not apply to a
// pointer (see the package documentation).

// X25519PublicKey is an X25519 public key of 32 bytes: a signed prekey, the
// X25519 half of a one-time prekey, or an initiator's ephemeral key. Its
// text form is lower-case hexadecimal, 64 characters.
type X25519PublicKey [32]byte

// X25519PrivateKey is an X25519 private scalar of 32 bytes, as a stored
// signed or one-time prekey holds it. Its text form is lower-case
// hexadecimal, 64 characters, which MarshalText writes for a store; String,
// log/slog and fmt with every verb but %p and %w show none of it, except
// where fmt calls no method: in a field that is not exported of a caller's
// struct, and inside a value fmt prints in its wrong-verb notation (see the
// package documentation). It is not a map key: encoding/json/v2 names the
// key of a map value it refuses in its error, as text, and so does
// encoding/json built with GOEXPERIMENT=jsonv2, as Go 1.27 builds it by
// default, for a value the Go type cannot hold, though not for one its
// UnmarshalText refuses (the package documentation has the cases). Give log/slog a pointer
// to the key, not the key: a value given to it is copied into an interface
// value on the heap, which nobody can clear. The value is the caller's to
// protect and clear, in every form it is kept in.
type X25519PrivateKey [32]byte

// MLKEMEncapsulationKey is an ML-KEM-1024 encapsulation key, the public half
// of a one-time prekey's ML-KEM key pair, of MLKEMEncapsulationKeySize bytes.
// Its text form is lower-case hexadecimal, 3136 characters.
type MLKEMEncapsulationKey [MLKEMEncapsulationKeySize]byte

// MLKEMCiphertext is the ML-KEM-1024 ciphertext of an InitialMessage, of
// MLKEMCiphertextSize bytes. Its text form is lower-case hexadecimal, 3136
// characters.
type MLKEMCiphertext [MLKEMCiphertextSize]byte

// String returns the statement key id as 96 lower-case hexadecimal
// characters, two for each byte in order.
func (id StatementKeyID) String() string { return hextext.String(id[:]) }

// MarshalText returns the statement key id as String gives it.
func (id StatementKeyID) MarshalText() ([]byte, error) { return appendText(id[:]), nil }

// UnmarshalText reads what MarshalText wrote and refuses everything else as
// PublicIdentity.UnmarshalText does.
func (id *StatementKeyID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil StatementKeyID", ErrUsage)
	}
	return readText(id[:], text, "StatementKeyID")
}

// String returns the statement operation id as 64 lower-case hexadecimal
// characters, two for each byte in order.
func (id StatementOperationID) String() string { return hextext.String(id[:]) }

// MarshalText returns the statement operation id as String gives it.
func (id StatementOperationID) MarshalText() ([]byte, error) { return appendText(id[:]), nil }

// UnmarshalText reads what MarshalText wrote and refuses everything else as
// PublicIdentity.UnmarshalText does.
func (id *StatementOperationID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil StatementOperationID", ErrUsage)
	}
	return readText(id[:], text, "StatementOperationID")
}

// String returns the statement creation id as 64 lower-case hexadecimal
// characters, two for each byte in order.
func (id StatementCreationID) String() string { return hextext.String(id[:]) }

// MarshalText returns the statement creation id as String gives it.
func (id StatementCreationID) MarshalText() ([]byte, error) { return appendText(id[:]), nil }

// UnmarshalText reads what MarshalText wrote and refuses everything else as
// PublicIdentity.UnmarshalText does.
func (id *StatementCreationID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil StatementCreationID", ErrUsage)
	}
	return readText(id[:], text, "StatementCreationID")
}

// String returns the statement digest as 96 lower-case hexadecimal
// characters, two for each byte in order.
func (d StatementDigest) String() string { return hextext.String(d[:]) }

// MarshalText returns the statement digest as String gives it.
func (d StatementDigest) MarshalText() ([]byte, error) { return appendText(d[:]), nil }

// UnmarshalText reads what MarshalText wrote and refuses everything else as
// PublicIdentity.UnmarshalText does.
func (d *StatementDigest) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil StatementDigest", ErrUsage)
	}
	return readText(d[:], text, "StatementDigest")
}

// String returns the statement public key as lower-case hexadecimal, two
// characters for each byte in order.
func (k StatementPublicKey) String() string { return hextext.String(k[:]) }

// MarshalText returns the statement public key as String gives it.
func (k StatementPublicKey) MarshalText() ([]byte, error) { return appendText(k[:]), nil }

// UnmarshalText reads what MarshalText wrote and refuses everything else as
// PublicIdentity.UnmarshalText does.
func (k *StatementPublicKey) UnmarshalText(text []byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil StatementPublicKey", ErrUsage)
	}
	return readText(k[:], text, "StatementPublicKey")
}

// String returns the identity key as lower-case hexadecimal characters,
// two for each byte in order.
func (k PublicIdentity) String() string { return hextext.String(k[:]) }

// MarshalText returns the identity key as String gives it.
func (k PublicIdentity) MarshalText() ([]byte, error) { return appendText(k[:]), nil }

// UnmarshalText reads what MarshalText wrote as exactly two hexadecimal
// characters per identity byte. Each character is a
// digit or a letter from a to f in lower case. It returns an error matching
// ErrWire for anything else, which includes upper-case letters, a prefix,
// spaces, the empty text and every other length, and one matching ErrUsage
// for a nil receiver, and leaves the key as it was. The error states the
// length of the text it refuses and quotes its first 32 bytes at most.
func (k *PublicIdentity) UnmarshalText(text []byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil PublicIdentity", ErrUsage)
	}
	return readText(k[:], text, "PublicIdentity")
}

// String returns the digest as 96 lower-case hexadecimal characters, two
// for each byte in order.
func (d EnvelopeDigest) String() string { return hextext.String(d[:]) }

// MarshalText returns the digest as String gives it.
func (d EnvelopeDigest) MarshalText() ([]byte, error) { return appendText(d[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (d *EnvelopeDigest) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil EnvelopeDigest", ErrUsage)
	}
	return readText(d[:], text, "EnvelopeDigest")
}

// String returns the digest as 96 lower-case hexadecimal characters, two
// for each byte in order.
func (d InitialMessageDigest) String() string { return hextext.String(d[:]) }

// MarshalText returns the digest as String gives it.
func (d InitialMessageDigest) MarshalText() ([]byte, error) { return appendText(d[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (d *InitialMessageDigest) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil InitialMessageDigest", ErrUsage)
	}
	return readText(d[:], text, "InitialMessageDigest")
}

// String returns the digest as 96 lower-case hexadecimal characters, two
// for each byte in order.
func (d OneTimePreKeyDigest) String() string { return hextext.String(d[:]) }

// MarshalText returns the digest as String gives it.
func (d OneTimePreKeyDigest) MarshalText() ([]byte, error) { return appendText(d[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (d *OneTimePreKeyDigest) UnmarshalText(text []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil OneTimePreKeyDigest", ErrUsage)
	}
	return readText(d[:], text, "OneTimePreKeyDigest")
}

// SessionBinding is the channel binding of a Session, which Session.Binding
// returns: SHA-384 over the suite, the context, the application label, both
// party ids and both identity keys, as SPEC.md section 9 defines it. It is
// a public value, the same at both endpoints and for every handshake of the
// same two parties under the same context and label. Its text form is
// lower-case hexadecimal, 96 characters.
type SessionBinding [48]byte

// String returns the binding as 96 lower-case hexadecimal characters, two
// for each byte in order.
func (b SessionBinding) String() string { return hextext.String(b[:]) }

// MarshalText returns the binding as String gives it.
func (b SessionBinding) MarshalText() ([]byte, error) { return appendText(b[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (b *SessionBinding) UnmarshalText(text []byte) error {
	if b == nil {
		return fmt.Errorf("%w: nil SessionBinding", ErrUsage)
	}
	return readText(b[:], text, "SessionBinding")
}

// String returns the key as 64 lower-case hexadecimal characters, two for
// each byte in order.
func (k X25519PublicKey) String() string { return hextext.String(k[:]) }

// MarshalText returns the key as String gives it.
func (k X25519PublicKey) MarshalText() ([]byte, error) { return appendText(k[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (k *X25519PublicKey) UnmarshalText(text []byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil X25519PublicKey", ErrUsage)
	}
	return readText(k[:], text, "X25519PublicKey")
}

// privateKeyShown is what String and the fmt verbs show of a private
// scalar.
const privateKeyShown = "X25519PrivateKey(…)"

// String returns "X25519PrivateKey(…)" and no byte of the scalar, so that a
// value written to a log by mistake shows none. MarshalText returns the
// text form.
func (k X25519PrivateKey) String() string { return privateKeyShown }

// Format writes "X25519PrivateKey(…)" for every verb fmt calls it with, %x,
// %X, %q and %#v included, and no byte of the scalar: fmt prints a struct
// that holds the key, such as SignedPreKeyRestoreParams or
// prekey.PrivateEpoch, with that in place of the key. fmt calls it for no
// %p and no %w, and those print the key's bytes. The receiver is a value
// because fmt reaches a field of a struct as a value, whose methods are
// those of the value receiver alone. fmt calls no method of a value it
// reaches through a field that is not exported, nor in its wrong-verb
// notation, so such a struct held there by a caller prints the key's bytes
// (see the package documentation).
func (k X25519PrivateKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, privateKeyShown) }

// LogValue returns "X25519PrivateKey(…)" as a string, which log/slog writes
// in place of the key: its handlers take a value's LogValue before its
// MarshalText, for the key by itself and by pointer. The receiver is a
// value for the reason Format's is.
func (k X25519PrivateKey) LogValue() slog.Value { return slog.StringValue(privateKeyShown) }

// MarshalText returns the private scalar as lower-case hexadecimal, 64
// characters, two for each byte in order, in a slice the caller owns and
// should clear. The receiver is a value because encoding/json calls a
// method of the pointer receiver only for a value it can address: a struct
// marshalled by value, and every value of a map, would be written as an
// array of numbers, which no decoder of this module reads back. Calling it
// copies the scalar, as passing the key by value does.
func (k X25519PrivateKey) MarshalText() ([]byte, error) { return appendText(k[:]), nil }

// UnmarshalText reads what MarshalText wrote, and refuses everything else,
// as PublicIdentity.UnmarshalText does, except that the error states only
// the length of the text it refuses and quotes none of it: a text close to
// the form, such as one in upper case, holds the scalar.
func (k *X25519PrivateKey) UnmarshalText(text []byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil X25519PrivateKey", ErrUsage)
	}
	if !hextext.Decode(k[:], text) {
		return fmt.Errorf("%w: unknown X25519PrivateKey of %d bytes", ErrWire, len(text))
	}
	return nil
}

// MLKEMSeed is the seed of an ML-KEM-1024 decapsulation key, the private
// half of a one-time prekey's ML-KEM key pair, as a stored or restored
// one-time prekey holds it: 64 bytes, from which the decapsulation key is
// derived. It is a byte slice with no text form of its own, so
// encoding/json and encoding/json/v2 write it as base64 and encoding/gob
// writes its bytes. String, GoString, log/slog and fmt with every verb but
// %w show none of it; %p prints its address. fmt prints its bytes where it
// calls no method: in a field that is not exported of a caller's struct,
// and inside a value it prints in its wrong-verb notation (see the package
// documentation). The value is the caller's to protect and clear, in every
// form it is kept in.
type MLKEMSeed []byte

// mlkemSeedShown is what String, GoString and the fmt verbs show of an
// ML-KEM seed.
const mlkemSeedShown = "MLKEMSeed(…)"

// String returns "MLKEMSeed(…)" and no byte of the seed, so that a value
// written to a log by mistake shows none.
func (s MLKEMSeed) String() string { return mlkemSeedShown }

// GoString returns "MLKEMSeed(…)", as String does.
func (s MLKEMSeed) GoString() string { return mlkemSeedShown }

// Format writes "MLKEMSeed(…)" for every verb fmt calls it with, %x, %X,
// %d, %q and %#v included, and no byte of the seed: fmt prints a struct
// that holds the seed, such as OneTimePreKeyRestoreParams or
// prekey.PrivateOneTimePreKey, with that in place of the seed, except where
// fmt calls no method, as for X25519PrivateKey: for %p and %w, in a field
// that is not exported and in its wrong-verb notation. A nil seed prints
// the same.
func (s MLKEMSeed) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, mlkemSeedShown) }

// LogValue returns "MLKEMSeed(…)" as a string, which log/slog writes in
// place of the seed, as X25519PrivateKey.LogValue does for a key.
func (s MLKEMSeed) LogValue() slog.Value { return slog.StringValue(mlkemSeedShown) }

// writeName writes name to f, or "<nil>" for a nil value, and reads nothing
// else: the Format of a type that holds a private key, or a key derived from
// one, shows its name alone, never waits for the type's lock and never
// races with a call that uses the value. A nil f writes nothing.
func writeName(f fmt.State, name string, isNil bool) {
	if f == nil {
		return
	}
	if isNil {
		name = "<nil>"
	}
	_, _ = io.WriteString(f, name)
}

// Format writes "Identity(…)" for every verb fmt calls it with, %s, %x, %q
// and %#v included, and nothing of the identity's state, and "<nil>" for a
// nil Identity. fmt calls it for no %p, which prints the address, and no
// %w, which prints the fields one pointer deep, an address in place of the
// key. The private key that Private returns is bytes that fmt prints in
// full.
func (id *Identity) Format(f fmt.State, _ rune) { writeName(f, "Identity(…)", id == nil) }

// Format writes "StatementProvisioning(…)" for every verb fmt calls it with
// and reads no field. The unpublished private state stays behind two pointers
// so that formatting a copied or nested handle also reaches no secret byte.
func (p *StatementProvisioning) Format(f fmt.State, _ rune) {
	writeName(f, "StatementProvisioning(…)", p == nil)
}

// Format writes "StatementSigner(…)" for every verb fmt calls it with and
// reads no field, so formatting never calls or races with its backend.
func (s *StatementSigner) Format(f fmt.State, _ rune) {
	writeName(f, "StatementSigner(…)", s == nil)
}

// Format writes "SignedPreKeyPair(…)" for every verb fmt calls it with, as
// Identity.Format writes its name, and nothing of the pair's state. The
// scalar that Private returns is an X25519PrivateKey, which prints as its
// mask.
func (k *SignedPreKeyPair) Format(f fmt.State, _ rune) {
	writeName(f, "SignedPreKeyPair(…)", k == nil)
}

// Format writes "OneTimePreKeyPair(…)" for every verb fmt calls it with, as
// Identity.Format writes its name, and nothing of the pair's state. The
// scalar and the seed that Private returns are an X25519PrivateKey and an
// MLKEMSeed, which print as their masks.
func (k *OneTimePreKeyPair) Format(f fmt.State, _ rune) {
	writeName(f, "OneTimePreKeyPair(…)", k == nil)
}

// Format writes "PendingSession(…)" for every verb fmt calls it with, as
// Identity.Format writes its name, and nothing of the session's state. The key that
// ExportUnconfirmed returns is bytes that fmt prints in full.
func (p *PendingSession) Format(f fmt.State, _ rune) { writeName(f, "PendingSession(…)", p == nil) }

// Format writes "Session(…)" for every verb fmt calls it with, as
// Identity.Format writes its name, and nothing of the session's state. The
// exports it returns are bytes that fmt prints in full; its binding is a
// SessionBinding, a public value, which prints as its text form.
func (s *Session) Format(f fmt.State, _ rune) { writeName(f, "Session(…)", s == nil) }

// String returns the encapsulation key as 3136 lower-case hexadecimal
// characters, two for each byte in order.
func (k MLKEMEncapsulationKey) String() string { return hextext.String(k[:]) }

// MarshalText returns the encapsulation key as String gives it.
func (k MLKEMEncapsulationKey) MarshalText() ([]byte, error) { return appendText(k[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (k *MLKEMEncapsulationKey) UnmarshalText(text []byte) error {
	if k == nil {
		return fmt.Errorf("%w: nil MLKEMEncapsulationKey", ErrUsage)
	}
	return readText(k[:], text, "MLKEMEncapsulationKey")
}

// String returns the ciphertext as 3136 lower-case hexadecimal characters,
// two for each byte in order.
func (c MLKEMCiphertext) String() string { return hextext.String(c[:]) }

// MarshalText returns the ciphertext as String gives it.
func (c MLKEMCiphertext) MarshalText() ([]byte, error) { return appendText(c[:]), nil }

// UnmarshalText reads what MarshalText wrote, as PublicIdentity.UnmarshalText
// reads a key, and refuses everything else in the same way.
func (c *MLKEMCiphertext) UnmarshalText(text []byte) error {
	if c == nil {
		return fmt.Errorf("%w: nil MLKEMCiphertext", ErrUsage)
	}
	return readText(c[:], text, "MLKEMCiphertext")
}

// appendText returns the text form of value in a new slice.
func appendText(value []byte) []byte {
	return hextext.Append(make([]byte, 0, 2*len(value)), value)
}

// readText decodes text into value, the bytes of a value of the named type,
// and leaves value as it was when it refuses the text.
func readText(value, text []byte, name string) error {
	if !hextext.Decode(value, text) {
		return fmt.Errorf("%w: unknown %s %s", ErrWire, name, hextext.Refused(text))
	}
	return nil
}
