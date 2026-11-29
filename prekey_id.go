// SPDX-License-Identifier: Apache-2.0

package ake

import "fmt"

const (
	oneTimePreKeyIDLen = 32
	signedPreKeyIDLen  = 32
)

// SignedPreKeyID is a canonical identifier for one signed-prekey epoch. Its
// zero value is invalid. Parse values loaded from storage with
// ParseSignedPreKeyID; values returned by this package are already valid.
//
// SignedPreKeyID is promised to stay comparable: two identifiers can be
// compared with ==, equal exactly when their text forms are, and an
// identifier can key a map, as a store that keeps each epoch under its
// identifier does.
type SignedPreKeyID struct{ value string }

// ParseSignedPreKeyID validates and returns a signed-prekey identifier. A
// malformed value is reported as ErrWire, like any other malformed encoding;
// the empty string is malformed here, although UnmarshalText accepts empty
// text as the zero value.
func ParseSignedPreKeyID(value string) (SignedPreKeyID, error) {
	if !isLowerHex32(value) {
		return SignedPreKeyID{}, fmt.Errorf("%w: invalid signed-prekey id", ErrWire)
	}
	return SignedPreKeyID{value: value}, nil
}

// String returns the canonical lowercase hexadecimal representation, or an
// empty string for the invalid zero value.
func (id SignedPreKeyID) String() string { return id.value }

// IsZero reports whether id is the invalid zero value.
func (id SignedPreKeyID) IsZero() bool { return id == SignedPreKeyID{} }

// MarshalText implements encoding.TextMarshaler.
func (id SignedPreKeyID) MarshalText() ([]byte, error) {
	if id == (SignedPreKeyID{}) {
		return []byte{}, nil
	}
	if !id.valid() {
		return nil, fmt.Errorf("%w: invalid signed-prekey id", ErrUsage)
	}
	return []byte(id.value), nil
}

// UnmarshalText implements encoding.TextUnmarshaler. Empty text gives the
// zero value. Any other text is read as ParseSignedPreKeyID reads it: text
// that is not a canonical identifier returns an error matching ErrWire. A
// nil receiver returns an error matching ErrUsage. On an error the receiver
// is left as it was.
func (id *SignedPreKeyID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil signed-prekey id", ErrUsage)
	}
	if len(text) == 0 {
		*id = SignedPreKeyID{}
		return nil
	}
	parsed, err := ParseSignedPreKeyID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// MarshalBinary implements encoding.BinaryMarshaler, which is what
// encoding/gob uses to store an identifier and any value that contains one.
// The bytes are those of MarshalText: the canonical lowercase hexadecimal
// form, or none for the zero value.
func (id SignedPreKeyID) MarshalBinary() ([]byte, error) { return id.MarshalText() }

// UnmarshalBinary implements encoding.BinaryUnmarshaler. It accepts what
// UnmarshalText accepts and refuses the rest in the same way: empty data
// gives the zero value, data that is not a canonical identifier returns an
// error matching ErrWire, and a nil receiver an error matching ErrUsage.
func (id *SignedPreKeyID) UnmarshalBinary(data []byte) error { return id.UnmarshalText(data) }

func (id SignedPreKeyID) valid() bool { return isLowerHex32(id.value) }

// OneTimePreKeyID is a canonical identifier for one hybrid one-time prekey.
// Its zero value is invalid. Parse values loaded from storage with
// ParseOneTimePreKeyID; values returned by this package are already valid.
//
// OneTimePreKeyID is promised to stay comparable: two identifiers can be
// compared with ==, equal exactly when their text forms are, and an
// identifier can key a map, as a OneTimePreKeyStore that keeps each key
// pair under its identifier does.
type OneTimePreKeyID struct{ value string }

// ParseOneTimePreKeyID validates and returns a one-time-prekey identifier. A
// malformed value is reported as ErrWire, like any other malformed encoding;
// the empty string is malformed here, although UnmarshalText accepts empty
// text as the zero value.
func ParseOneTimePreKeyID(value string) (OneTimePreKeyID, error) {
	if !isOneTimePreKeyIDString(value) {
		return OneTimePreKeyID{}, fmt.Errorf("%w: invalid one-time-prekey id", ErrWire)
	}
	return OneTimePreKeyID{value: value}, nil
}

// String returns the canonical lowercase hexadecimal representation, or an
// empty string for the invalid zero value.
func (id OneTimePreKeyID) String() string { return id.value }

// IsZero reports whether id is the invalid zero value.
func (id OneTimePreKeyID) IsZero() bool { return id == OneTimePreKeyID{} }

// MarshalText implements encoding.TextMarshaler.
func (id OneTimePreKeyID) MarshalText() ([]byte, error) {
	if id == (OneTimePreKeyID{}) {
		return []byte{}, nil
	}
	if !id.valid() {
		return nil, fmt.Errorf("%w: invalid one-time-prekey id", ErrUsage)
	}
	return []byte(id.value), nil
}

// UnmarshalText implements encoding.TextUnmarshaler. Empty text gives the
// zero value. Any other text is read as ParseOneTimePreKeyID reads it: text
// that is not a canonical identifier returns an error matching ErrWire. A
// nil receiver returns an error matching ErrUsage. On an error the receiver
// is left as it was.
func (id *OneTimePreKeyID) UnmarshalText(text []byte) error {
	if id == nil {
		return fmt.Errorf("%w: nil one-time-prekey id", ErrUsage)
	}
	if len(text) == 0 {
		*id = OneTimePreKeyID{}
		return nil
	}
	parsed, err := ParseOneTimePreKeyID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}

// MarshalBinary implements encoding.BinaryMarshaler, which is what
// encoding/gob uses to store an identifier and any value that contains one.
// The bytes are those of MarshalText: the canonical lowercase hexadecimal
// form, or none for the zero value.
func (id OneTimePreKeyID) MarshalBinary() ([]byte, error) { return id.MarshalText() }

// UnmarshalBinary implements encoding.BinaryUnmarshaler. It accepts what
// UnmarshalText accepts and refuses the rest in the same way: empty data
// gives the zero value, data that is not a canonical identifier returns an
// error matching ErrWire, and a nil receiver an error matching ErrUsage.
func (id *OneTimePreKeyID) UnmarshalBinary(data []byte) error { return id.UnmarshalText(data) }

func (id OneTimePreKeyID) valid() bool { return isOneTimePreKeyIDString(id.value) }
