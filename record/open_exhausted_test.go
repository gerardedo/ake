// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

// Open refuses a record whose header states the last sequence number there
// is, 2^64-1, with ErrExhausted and with no other error, in order and out of
// order: Seal never uses that number, so the record is not the peer's, and
// the documentation gives the refusal its own meaning (drop the record, and
// never rekey because of it). The header is not authenticated at that point,
// so the refusal changes nothing: the record as it was sealed still opens.
func TestOpenRefusesTheLastSequenceNumberAsExhausted(t *testing.T) {
	for name, opts := range map[string]ChannelOptions{
		"skipping": {},
		"in order": {StrictOrder: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := testChannels(t, opts, opts)
			aad := []byte("channel-7")
			record, err := a.Seal([]byte("first"), aad)
			if err != nil {
				t.Fatal(err)
			}
			last := bytes.Clone(record)
			binary.BigEndian.PutUint64(last[6:14], math.MaxUint64)
			plaintext, err := b.Open(last, aad)
			if !errors.Is(err, ErrExhausted) || plaintext != nil {
				t.Fatalf("Open of a record numbered 2^64-1 = %q, %v; want ErrExhausted", plaintext, err)
			}
			for _, other := range []error{ErrTooFarAhead, ErrOutOfOrder, ErrAuthentication, ErrReplay, ErrMalformed} {
				if errors.Is(err, other) {
					t.Fatalf("the refusal also matches %v", other)
				}
			}
			if plaintext, err := b.Open(record, aad); err != nil || string(plaintext) != "first" {
				t.Fatalf("Open of the record as sealed, after the refusal = %q, %v", plaintext, err)
			}
		})
	}
}
