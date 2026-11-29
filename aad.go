// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"encoding/binary"
	"fmt"
)

const maxAADFieldLength = uint64(1<<32 - 1)

// BuildAAD concatenates fields with a big-endian uint32 length prefix per
// field, making the encoding injective for fields shorter than 4 GiB — no
// two distinct field sequences produce the same bytes. It returns ErrUsage if
// a field cannot be represented by the uint32 prefix or the complete encoding
// cannot fit in an int on the current platform.
//
// For Seal/Open, pass only application context the library does not know —
// a routing label, a message kind. A Session already binds the authenticated
// handshake content (both party ids, both identities, both responder prekeys,
// the ephemeral key and the KEM ciphertext) into every operation, so
// re-binding that content here is redundant. The randomized composite-signature
// witness is deliberately not part of the transcript hash.
func BuildAAD(fields ...[]byte) ([]byte, error) {
	return buildAADChecked(fields, maxAADFieldLength, uint64(^uint(0)>>1))
}

// buildAAD frames package-owned fields whose lengths were already bounded by
// their containing operation. Caller-controlled fields must use BuildAAD.
func buildAAD(fields ...[]byte) []byte {
	n := 0
	for _, f := range fields {
		n += 4 + len(f)
	}
	return appendAAD(fields, n)
}

func buildAADChecked(fields [][]byte, maxFieldLength, maxEncodedLength uint64) ([]byte, error) {
	n, err := checkedAADSize(fields, maxFieldLength, maxEncodedLength)
	if err != nil {
		return nil, err
	}
	return appendAAD(fields, n), nil
}

func checkedAADSize(fields [][]byte, maxFieldLength, maxEncodedLength uint64) (int, error) {
	var total uint64
	for i, f := range fields {
		fieldLength := uint64(len(f))
		if fieldLength > maxFieldLength {
			return 0, fmt.Errorf("%w: AAD field %d is %d bytes, maximum %d", ErrUsage, i, fieldLength, maxFieldLength)
		}
		encodedLength := uint64(4) + fieldLength
		if encodedLength > maxEncodedLength-total {
			return 0, fmt.Errorf("%w: AAD encoding exceeds the platform size limit", ErrUsage)
		}
		total += encodedLength
	}
	return int(total), nil
}

func appendAAD(fields [][]byte, n int) []byte {
	out := make([]byte, 0, n)
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}
