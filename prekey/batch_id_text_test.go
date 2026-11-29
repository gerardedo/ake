// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"edo.dev/ake"
)

// BatchID.UnmarshalText refuses every text that is not its text form with an
// error that states the length of the text and quotes it whole when it is
// 32 bytes long at most, and only its first 32 bytes when it is longer: the
// wording changes between 32 and 33 bytes and nowhere else. The characters
// next to the ranges a digit is read from are refused as well. Every
// refusal leaves the identifier as it was, which a non-zero identifier
// shows.
func TestBatchIDTextErrorQuotesAtMostTheFirst32Bytes(t *testing.T) {
	var before BatchID
	for i := range before {
		before[i] = byte(0xa5 ^ i)
	}
	id := before
	for _, c := range []struct {
		text, want string
		begins     bool
	}{
		{"", `of 0 bytes, ""`, false},
		{strings.Repeat("z", 31), fmt.Sprintf("of 31 bytes, %q", strings.Repeat("z", 31)), false},
		{strings.Repeat("z", 32), fmt.Sprintf("of 32 bytes, %q", strings.Repeat("z", 32)), false},
		{strings.Repeat("z", 32) + "Q", fmt.Sprintf("of 33 bytes, which begins %q", strings.Repeat("z", 32)), true},
		{strings.Repeat("z", 32) + strings.Repeat("Q", 100), fmt.Sprintf("of 132 bytes, which begins %q", strings.Repeat("z", 32)), true},
	} {
		err := id.UnmarshalText([]byte(c.text))
		if !errors.Is(err, ake.ErrWire) || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "which begins") != c.begins {
			t.Errorf("BatchID.UnmarshalText of %d bytes: %v; want an error matching ake.ErrWire that reads %s", len(c.text), err, c.want)
			continue
		}
		if strings.Contains(err.Error(), "Q") {
			t.Errorf("BatchID.UnmarshalText of %d bytes: the error quotes a byte past the first 32: %v", len(c.text), err)
		}
		if id != before {
			t.Fatalf("BatchID.UnmarshalText of %d bytes changed the identifier to %s", len(c.text), id)
		}
	}
	valid := strings.Repeat("0", 2*len(id))
	for _, other := range []byte{'/', ':', '@', '`', 'g', 'A'} {
		text := string(other) + valid[1:]
		if err := id.UnmarshalText([]byte(text)); !errors.Is(err, ake.ErrWire) {
			t.Errorf("BatchID.UnmarshalText of %q: %v, want an error matching ake.ErrWire", text, err)
		}
		if id != before {
			t.Fatalf("BatchID.UnmarshalText of %q changed the identifier to %s", text, id)
		}
	}
}
