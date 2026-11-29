// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// specWireSize is the size the specification states for one encoded record:
// a fixed number of bytes and the lengths added to it, as the specification
// writes them.
type specWireSize struct {
	fixed int
	terms string
}

// specWireSizes reads the size of every encoded record from SPEC.md. Each
// is stated twice, above the record's layout in the wire-format section and
// in the wire-kinds table of the registry; the two statements must be the
// same, the lengths added must be the ones the layout has, and the kind
// byte of the table must be the one the encoder writes. The tests below
// compare the encoders with the numbers returned here, so a size that
// changes in the document without the code, or in one of its two places,
// fails.
func specWireSizes(t *testing.T) map[string]specWireSize {
	t.Helper()
	raw, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := string(raw)
	const size = "(\\d+)((?: \\+ len\\([A-Za-z_]+\\))*)"
	want := map[string]struct {
		kind  byte
		terms string
	}{
		"Bundle":         {kindBundle, " + len(ID_B)"},
		"InitialMessage": {kindInitialMessage, " + len(ID_A) + len(ID_B) + len(AppInfo)"},
		"OneTimePreKey":  {kindOneTimePreKey, ""},
		"Envelope":       {kindEnvelope, " + len(InitialMessage) + len(Plaintext)"},
	}
	sizes := map[string]specWireSize{}
	for record, w := range want {
		layout := regexp.MustCompile("(?m)^"+record+", `?"+size+"`? bytes").FindAllStringSubmatch(spec, -1)
		if len(layout) != 1 {
			t.Fatalf("SPEC.md states the size of %s above its layout %d times, want once", record, len(layout))
		}
		row := regexp.MustCompile("(?m)^\\| `0x([0-9a-f]{2})` \\| "+record+" \\| "+size+" \\|$").FindAllStringSubmatch(spec, -1)
		if len(row) != 1 {
			t.Fatalf("SPEC.md lists %s in the wire-kinds table %d times, want once", record, len(row))
		}
		if kind, err := strconv.ParseUint(row[0][1], 16, 8); err != nil || byte(kind) != w.kind {
			t.Errorf("the wire-kinds table gives %s the kind 0x%s, the encoder writes 0x%02x", record, row[0][1], w.kind)
		}
		if layout[0][1] != row[0][2] || layout[0][2] != row[0][3] {
			t.Errorf("SPEC.md states the size of %s as %s%s above its layout and as %s%s in the wire-kinds table",
				record, layout[0][1], layout[0][2], row[0][2], row[0][3])
		}
		if layout[0][2] != w.terms {
			t.Errorf("SPEC.md adds %q to the fixed size of %s, want %q", layout[0][2], record, w.terms)
		}
		fixed, err := strconv.Atoi(layout[0][1])
		if err != nil {
			t.Fatal(err)
		}
		sizes[record] = specWireSize{fixed: fixed, terms: layout[0][2]}
	}
	return sizes
}

// The number of records a Session seals is the one the specification
// states.
func TestSessionSealBudgetIsTheSpecifications(t *testing.T) {
	raw, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	stated := regexp.MustCompile(`A Session seals at most 2\^(\d+)\s+records`).FindAllStringSubmatch(string(raw), -1)
	if len(stated) != 1 {
		t.Fatalf("SPEC.md states the number of records a Session seals %d times, want once", len(stated))
	}
	exponent, err := strconv.Atoi(stated[0][1])
	if err != nil || exponent < 1 || exponent > 62 {
		t.Fatalf("SPEC.md states the seal budget as 2^%s", stated[0][1])
	}
	if uint64(1)<<exponent != maxSessionSeals {
		t.Errorf("SPEC.md says a Session seals at most 2^%d records, the implementation seals %d", exponent, uint64(maxSessionSeals))
	}
}

// The encoded sizes and the encoding of the prekey identifiers are the ones
// the specification's wire-format section states: identifiers travel as
// length-prefixed strings of 32 ASCII characters, not as fixed binary fields.
func TestWireSizesAndIdentifierEncodingMatchTheSpecification(t *testing.T) {
	f := newProtocolFixture(t)
	spec := specWireSizes(t)
	const appInfo = "test-session-v1"
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: appInfo})
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()

	bundleWire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(bundleWire), spec["Bundle"].fixed+len("bob"); got != want {
		t.Errorf("Bundle is %d bytes, want %d", got, want)
	}
	recordWire, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(recordWire), spec["OneTimePreKey"].fixed; got != want {
		t.Errorf("OneTimePreKey is %d bytes, want %d", got, want)
	}
	msgWire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(msgWire), spec["InitialMessage"].fixed+len("alice")+len("bob")+len(appInfo); got != want {
		t.Errorf("InitialMessage is %d bytes, want %d", got, want)
	}

	// 01 03 || LP(OTKID) || LP(SPKID) || ...
	lengthPrefixed := func(id string) []byte {
		if len(id) != 32 {
			t.Fatalf("identifier %q is %d characters, want 32", id, len(id))
		}
		return append([]byte{0x00, 0x20}, id...)
	}
	wantHead := append([]byte{0x01, 0x03}, lengthPrefixed(record.ID.String())...)
	wantHead = append(wantHead, lengthPrefixed(record.SignedPreKeyID.String())...)
	if !bytes.HasPrefix(recordWire, wantHead) {
		t.Errorf("OneTimePreKey does not begin with its two length-prefixed identifiers: % x", recordWire[:len(wantHead)])
	}
	// ... || EK_A(32) || LP(OTKID) || LP(SPKID) || KEM_CT(1568) || Signature(4691)
	wantTail := append(lengthPrefixed(msg.OneTimePreKeyID.String()), lengthPrefixed(msg.SignedPreKeyID.String())...)
	tailStart := len(msgWire) - SignatureSize - MLKEMCiphertextSize - len(wantTail)
	if !bytes.Equal(msgWire[tailStart:tailStart+len(wantTail)], wantTail) {
		t.Error("InitialMessage does not carry its two length-prefixed identifiers before the KEM ciphertext")
	}
}

// An Envelope is the bytes the specification states around its handshake
// message and its plaintext: the 2-byte header, two 4-byte lengths, the
// nonce and the tag. With an empty plaintext that is its minimum.
func TestEnvelopeWireSizeMatchesTheSpecification(t *testing.T) {
	spec := specWireSizes(t)
	if got, want := spec["Envelope"].fixed, 2+4+envelopeNonceSize+4+envelopeTagSize; got != want {
		t.Errorf("SPEC.md puts %d bytes around an envelope's handshake and plaintext, its fields add up to %d", got, want)
	}
	for _, plaintext := range [][]byte{nil, []byte("payload")} {
		f := newProtocolFixture(t)
		env := sealTestEnvelope(t, f, plaintext, nil)
		msgWire, err := env.Message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		// The handshake carries the application info behind the envelope
		// prefix, which is part of the InitialMessage's own size.
		if got, want := len(msgWire), spec["InitialMessage"].fixed+len("alice")+len("bob")+len(envelopeAppInfoPrefix)+len("test-session-v1"); got != want {
			t.Errorf("an envelope's InitialMessage is %d bytes, want %d", got, want)
		}
		wire, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if got, want := len(wire), spec["Envelope"].fixed+len(msgWire)+len(plaintext); got != want {
			t.Errorf("Envelope with a %d-byte plaintext is %d bytes, want %d", len(plaintext), got, want)
		}
	}
}

// A decoded string is at most 255 bytes, whatever its 2-byte length says: a
// party id or an application info of 256 bytes is refused as malformed, and
// one of 255 bytes decodes. The prekey identifiers are 32 characters, and a
// longer one is refused as well.
func TestWireRefusesStringsOverTheirLimit(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	bundleWire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	recordWire, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	msgWire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decodeBundle := func(b []byte) error { _, err := UnmarshalBundle(b); return err }
	decodeRecord := func(b []byte) error { _, err := UnmarshalOneTimePreKey(b); return err }
	decodeMessage := func(b []byte) error { _, err := UnmarshalInitialMessage(b); return err }

	for _, tc := range []struct {
		name   string
		wire   []byte
		field  string
		decode func([]byte) error
	}{
		{"Bundle party id", bundleWire, "bob", decodeBundle},
		{"InitialMessage initiator id", msgWire, "alice", decodeMessage},
		{"InitialMessage responder id", msgWire, "bob", decodeMessage},
		{"InitialMessage application info", msgWire, "test-session-v1", decodeMessage},
	} {
		atLimit := replaceWireString(t, tc.wire, tc.field, strings.Repeat("x", 255))
		if err := tc.decode(atLimit); err != nil {
			t.Errorf("%s of 255 bytes = %v, want it decoded", tc.name, err)
		}
		overLimit := replaceWireString(t, tc.wire, tc.field, strings.Repeat("x", 256))
		if err := tc.decode(overLimit); !errors.Is(err, ErrWire) {
			t.Errorf("%s of 256 bytes = %v, want ErrWire", tc.name, err)
		}
	}

	longID := strings.Repeat("0123456789abcdef", 16)
	for _, tc := range []struct {
		name   string
		wire   []byte
		field  string
		decode func([]byte) error
	}{
		{"OneTimePreKey identifier", recordWire, record.ID.String(), decodeRecord},
		{"OneTimePreKey signed-prekey identifier", recordWire, record.SignedPreKeyID.String(), decodeRecord},
		{"InitialMessage one-time prekey identifier", msgWire, msg.OneTimePreKeyID.String(), decodeMessage},
		{"InitialMessage signed-prekey identifier", msgWire, msg.SignedPreKeyID.String(), decodeMessage},
	} {
		if err := tc.decode(replaceWireString(t, tc.wire, tc.field, longID)); !errors.Is(err, ErrWire) {
			t.Errorf("%s of %d characters = %v, want ErrWire", tc.name, len(longID), err)
		}
	}
}
