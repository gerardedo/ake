// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"strings"
	"testing"
)

// TestDecodeGroupKeyRejects covers the group-key payload decoder's rejection
// branches: short, truncated, trailing-byte, and well-formed inputs.
func TestDecodeGroupKeyRejects(t *testing.T) {
	good := encodeGroupKey("gk-1", make([]byte, GroupKeyLen))
	cases := []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"well-formed", good, true},
		{"empty", nil, false},
		{"one-byte", []byte{0x00}, false},
		{"truncated-key", good[:len(good)-1], false},
		{"trailing-byte", append(append([]byte(nil), good...), 0x00), false},
		{"length-overrun", []byte{0xff, 0xff}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := decodeGroupKey(c.in)
			if c.ok && err != nil {
				t.Fatalf("want decode, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("want rejection, got nil")
			}
		})
	}
}

// TestDecodeCtrlRejects covers the control-message decoder across every kind,
// plus malformed inputs: short, truncated, trailing bytes (on ACK/COMMIT/
// ABORT and PREPARE), bad prepare-key length, and unknown kinds.
func TestDecodeCtrlRejects(t *testing.T) {
	prep := encodeCtrl(ctrlPrepare, "E1", make([]byte, GroupKeyLen))
	for _, kind := range []ctrlKind{ctrlAck, ctrlCommit, ctrlAbort} {
		ctl := encodeCtrl(kind, "E1", nil)
		if _, _, _, err := decodeCtrl(ctl); err != nil {
			t.Fatalf("kind %d well-formed rejected: %v", kind, err)
		}
		// Trailing bytes on a keyless control message must be rejected.
		if _, _, _, err := decodeCtrl(append(append([]byte(nil), ctl...), 0x00)); err == nil {
			t.Fatalf("kind %d trailing byte accepted", kind)
		}
	}
	// PREPARE well-formed decodes; trailing byte and wrong key length reject.
	if _, _, _, err := decodeCtrl(prep); err != nil {
		t.Fatalf("prepare well-formed rejected: %v", err)
	}
	if _, _, _, err := decodeCtrl(append(append([]byte(nil), prep...), 0x00)); err == nil {
		t.Fatal("prepare with an extra byte accepted (wrong key length)")
	}
	if _, _, _, err := decodeCtrl(prep[:len(prep)-1]); err == nil {
		t.Fatal("prepare with a short key accepted")
	}
	// Short header and length overrun.
	if _, _, _, err := decodeCtrl([]byte{byte(ctrlAck)}); err == nil {
		t.Fatal("short control message accepted")
	}
	if _, _, _, err := decodeCtrl([]byte{byte(ctrlAck), 0xff, 0xff}); err == nil {
		t.Fatal("length-overrun control message accepted")
	}
	// Unknown kind is fail-closed.
	unknown := append([]byte(nil), encodeCtrl(ctrlAck, "E1", nil)...)
	unknown[0] = 0x09
	if _, _, _, err := decodeCtrl(unknown); err == nil || !strings.Contains(err.Error(), "unknown control kind") {
		t.Fatalf("unknown control kind not rejected: %v", err)
	}
}
