// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"testing"

	"edo.dev/ake"
)

// UnmarshalText on a nil receiver is caller misuse, as a nil receiver is
// everywhere in this package: the error matches ake.ErrUsage and not
// ErrMalformed, whatever the text, and nothing panics.
func TestUnmarshalTextOnANilReceiverIsUsage(t *testing.T) {
	calls := map[string]func(text []byte) error{
		"LinkEvent":        func(text []byte) error { return (*LinkEvent)(nil).UnmarshalText(text) },
		"DriverEvent":      func(text []byte) error { return (*DriverEvent)(nil).UnmarshalText(text) },
		"HandshakePurpose": func(text []byte) error { return (*HandshakePurpose)(nil).UnmarshalText(text) },
		"ChannelTag":       func(text []byte) error { return (*ChannelTag)(nil).UnmarshalText(text) },
		"InbandOffer":      func(text []byte) error { return (*InbandOffer)(nil).UnmarshalText(text) },
		"InbandAnswer":     func(text []byte) error { return (*InbandAnswer)(nil).UnmarshalText(text) },
	}
	frame := InbandOffer{}.String()
	texts := map[string][]string{
		"LinkEvent":        {LinkUp.String(), "LinkEvent(3)", "no such event", ""},
		"DriverEvent":      {DriverRekeyCompleted.String(), "DriverEvent(1)", "no such event", ""},
		"HandshakePurpose": {PurposeRekey.String(), "HandshakePurpose(1)", "no such purpose", ""},
		"ChannelTag":       {"0001a2b3c4d5e6ff", "0000000000000000", "no such tag", ""},
		"InbandOffer":      {frame, "no such offer", ""},
		"InbandAnswer":     {frame, "no such answer", ""},
	}
	for name, call := range calls {
		for _, text := range texts[name] {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("(*%s)(nil).UnmarshalText(%q) panicked: %v", name, text, r)
					}
				}()
				err := call([]byte(text))
				if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrMalformed) {
					t.Errorf("(*%s)(nil).UnmarshalText(%q) = %v, want an error matching ake.ErrUsage only", name, text, err)
				}
			}()
		}
	}
}
