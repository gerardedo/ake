// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"
)

// copiedValue returns a copy of the value v points to, as a caller that
// copies a Channel despite go vet's copylocks check makes one.
func copiedValue[T any](v *T) *T {
	c := *v
	return &c
}

// A copy of a Channel is another handle on the same state. Zero through
// either one closes both: the other's Seal and Open return ErrClosed and
// seal nothing under the keys Zero erased, whichever of the two was zeroed.
func TestChannelCopyIsClosedByZeroOfEither(t *testing.T) {
	for _, zeroCopy := range []bool{false, true} {
		name := "Zero of the original"
		if zeroCopy {
			name = "Zero of the copy"
		}
		t.Run(name, func(t *testing.T) {
			a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
			fromB, err := b.Seal([]byte("to a"), nil)
			if err != nil {
				t.Fatal(err)
			}
			copied := copiedValue(a)
			zeroed, other := a, copied
			if zeroCopy {
				zeroed, other = copied, a
			}
			zeroed.Zero()
			if wire, err := other.Seal([]byte("after Zero"), nil); !errors.Is(err, ErrClosed) || wire != nil {
				t.Errorf("Seal through the other handle = %d bytes, %v; want nothing and ErrClosed", len(wire), err)
				if wire != nil {
					if _, openErr := b.Open(wire, nil); openErr == nil {
						t.Error("the peer opened a record sealed after Zero")
					}
				}
			}
			if plaintext, err := other.Open(fromB, nil); !errors.Is(err, ErrClosed) || plaintext != nil {
				t.Errorf("Open through the other handle = %q, %v; want nothing and ErrClosed", plaintext, err)
			}
			if _, err := other.Epoch(); !errors.Is(err, ErrClosed) {
				t.Errorf("Epoch through the other handle = %v, want ErrClosed", err)
			}
		})
	}
}
