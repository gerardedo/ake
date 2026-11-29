// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"maps"
	"reflect"
	"slices"
	"testing"
	"time"
)

// A decoded Bundle shares no memory with the bytes it was decoded from: a
// caller that reuses its read buffer for the next datagram does not change
// the signature of a Bundle it is still holding.
func TestUnmarshalBundleDoesNotAliasItsInput(t *testing.T) {
	f := newProtocolFixture(t)
	wire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalBundle(wire)
	if err != nil {
		t.Fatal(err)
	}
	for i := range wire {
		wire[i] ^= 0xa5
	}
	if !bytes.Equal(decoded.Signature, f.bundle.Signature) {
		t.Fatal("the decoded bundle's signature changed with the bytes it was decoded from")
	}
	if decoded.PartyID != f.bundle.PartyID || decoded.IdentityKey != f.bundle.IdentityKey || decoded.SignedPreKey != f.bundle.SignedPreKey {
		t.Fatal("the decoded bundle changed with the bytes it was decoded from")
	}
	if _, err := decoded.Verify(VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour,
	}); err != nil {
		t.Fatalf("the decoded bundle after its input was overwritten: %v", err)
	}
}

// byteSliceFields returns every []byte field of a wire value under its
// field path, through the pointers and structs it is made of. Those are the
// fields that can share memory with another slice; arrays and strings are
// held by value.
func byteSliceFields(t *testing.T, value any) map[string][]byte {
	t.Helper()
	fields := make(map[string][]byte)
	var walk func(path string, v reflect.Value)
	walk = func(path string, v reflect.Value) {
		switch v.Kind() {
		case reflect.Pointer:
			if !v.IsNil() {
				walk(path, v.Elem())
			}
		case reflect.Struct:
			if v.Type() == reflect.TypeFor[time.Time]() {
				return
			}
			for i := range v.NumField() {
				walk(path+"."+v.Type().Field(i).Name, v.Field(i))
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() != reflect.Uint8 {
				t.Fatalf("%s is a slice of %s, which this test does not follow", path, v.Type().Elem())
			}
			fields[path] = v.Bytes()
		}
	}
	walk(reflect.TypeOf(value).Elem().Name(), reflect.ValueOf(value))
	return fields
}

// wireValues returns one value of each wire type with its encoder and its
// decoder, and the []byte fields each has.
func wireValues(t *testing.T) map[string]struct {
	value  any
	encode func() ([]byte, error)
	decode func([]byte) (any, error)
	slices []string
} {
	t.Helper()
	f := newProtocolFixture(t)
	record := f.otk.Public()
	envelope := sealTestEnvelope(t, f, []byte("payload"), []byte("queue"))
	g := newProtocolFixture(t)
	session, message, err := Initiate(g.a, g.peer, g.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	return map[string]struct {
		value  any
		encode func() ([]byte, error)
		decode func([]byte) (any, error)
		slices []string
	}{
		"Bundle": {
			f.bundle, f.bundle.Marshal,
			func(data []byte) (any, error) { return UnmarshalBundle(data) },
			[]string{"Bundle.Signature"},
		},
		"OneTimePreKey": {
			&record, record.Marshal,
			func(data []byte) (any, error) { return UnmarshalOneTimePreKey(data) },
			[]string{"OneTimePreKey.Signature"},
		},
		"InitialMessage": {
			message, message.Marshal,
			func(data []byte) (any, error) { return UnmarshalInitialMessage(data) },
			[]string{"InitialMessage.InitiatorSignature"},
		},
		"Envelope": {
			envelope, envelope.Marshal,
			func(data []byte) (any, error) { return UnmarshalEnvelope(data) },
			[]string{"Envelope.Ciphertext", "Envelope.Message.InitiatorSignature", "Envelope.Nonce"},
		},
	}
}

// A decoded value of any wire type shares no memory with the bytes it was
// decoded from: a caller that reuses its read buffer does not change a
// signature, a nonce or a ciphertext of a value it is still holding. Every
// []byte field of every decoder is held, and a field added to one of the
// types fails here until it is listed.
func TestDecodedValuesDoNotAliasTheirInput(t *testing.T) {
	for name, tc := range wireValues(t) {
		t.Run(name, func(t *testing.T) {
			wire, err := tc.encode()
			if err != nil {
				t.Fatal(err)
			}
			// The reference is decoded from bytes that are never touched.
			reference, err := tc.decode(bytes.Clone(wire))
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := tc.decode(wire)
			if err != nil {
				t.Fatal(err)
			}
			for i := range wire {
				wire[i] ^= 0xa5
			}
			want, got := byteSliceFields(t, reference), byteSliceFields(t, decoded)
			if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, tc.slices) {
				t.Fatalf("the decoded value has the []byte fields %q, want %q", names, tc.slices)
			}
			for field, kept := range got {
				if len(kept) == 0 || !bytes.Equal(kept, want[field]) {
					t.Errorf("%s changed with the bytes it was decoded from", field)
				}
			}
			if !reflect.DeepEqual(decoded, reference) {
				t.Errorf("the decoded %s changed with the bytes it was decoded from", name)
			}
		})
	}
}

// An encoding shares no memory with the value it was made from, in either
// direction: making it leaves every []byte field of the value as it was,
// and a caller that overwrites or reuses the encoding does not change the
// value, which encodes to the same bytes afterwards.
func TestEncodingsDoNotAliasTheValueTheyEncode(t *testing.T) {
	for name, tc := range wireValues(t) {
		t.Run(name, func(t *testing.T) {
			before := make(map[string][]byte)
			for field, held := range byteSliceFields(t, tc.value) {
				before[field] = bytes.Clone(held)
			}
			if names := slices.Sorted(maps.Keys(before)); !slices.Equal(names, tc.slices) {
				t.Fatalf("the value has the []byte fields %q, want %q", names, tc.slices)
			}
			wire, err := tc.encode()
			if err != nil {
				t.Fatal(err)
			}
			want := bytes.Clone(wire)
			// Overwrite the encoding and everything behind it in its
			// backing array.
			wire = wire[:cap(wire)]
			for i := range wire {
				wire[i] ^= 0xa5
			}
			for field, held := range byteSliceFields(t, tc.value) {
				if len(held) == 0 || !bytes.Equal(held, before[field]) {
					t.Errorf("%s changed when the value was encoded and the encoding overwritten", field)
				}
			}
			again, err := tc.encode()
			if err != nil || !bytes.Equal(again, want) {
				t.Errorf("the %s encodes differently after its first encoding was overwritten: %v", name, err)
			}
		})
	}
}

// An Identity holds its own copy of the private key it was made from. The
// caller scrubs its copy, as it should, and the Identity still signs; the
// Identity is scrubbed, and the caller's copy is untouched.
func TestIdentityFromPrivateCopiesTheCallersKey(t *testing.T) {
	made, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer made.Zero()
	public := made.Public()
	private, err := made.Private()
	if err != nil {
		t.Fatal(err)
	}
	kept := bytes.Clone(private)

	id, err := IdentityFromPrivate(private, public)
	if err != nil {
		t.Fatal(err)
	}
	clear(private)
	if got := id.Public(); got != public {
		t.Fatal("the Identity's public key changed when the caller scrubbed its private key")
	}
	held, err := id.Private()
	if err != nil || !bytes.Equal(held, kept) {
		t.Fatalf("the Identity's private key changed when the caller scrubbed its own: %v", err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	spk, err := id.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := NewBundle(id, spk)
	if err != nil {
		t.Fatalf("the Identity does not sign after the caller scrubbed its private key: %v", err)
	}
	if _, err := bundle.Verify(VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: public, Now: now, MaxAge: time.Hour,
	}); err != nil {
		t.Fatalf("a bundle signed after the caller scrubbed its private key: %v", err)
	}

	// The other direction: Zero scrubs the Identity's copy alone.
	mine := bytes.Clone(kept)
	second, err := IdentityFromPrivate(mine, public)
	if err != nil {
		t.Fatal(err)
	}
	second.Zero()
	if !bytes.Equal(mine, kept) {
		t.Fatal("Zero of an Identity scrubbed the caller's private key")
	}
}

// SignedPreKeyFromPrivate reports an expected identifier that is not in the
// canonical form as the caller's mistake, and not as stored material that
// belongs to another key, and it returns the signed prekey with the
// timestamp NewSignedPreKey would have given it: a whole second in UTC,
// whatever fraction and zone the stored value was read back with.
func TestSignedPreKeyFromPrivateChecksTheExpectedIDAndCanonicalizesTheTimestamp(t *testing.T) {
	f := newProtocolFixture(t)
	public, signature := f.spk.Public()
	private, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	restore := func(params SignParams, id SignedPreKeyID) (*SignedPreKeyPair, error) {
		return f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
			SignParams: params, ExpectedX25519Public: public, X25519Private: private,
			Signature: signature, ExpectedID: id,
		})
	}

	for name, id := range map[string]SignedPreKeyID{
		"the zero identifier":       {},
		"an identifier of 31 chars": {value: f.spk.ID().value[:31]},
		"an uppercase identifier":   {value: "ABCDEF0123456789ABCDEF0123456789"},
	} {
		restored, err := restore(f.spk.Params(), id)
		if !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) || restored != nil {
			t.Errorf("restore expecting %s = %v, %v; want ErrUsage only", name, restored, err)
		}
	}
	// A well-formed identifier of another key is a mismatch.
	other, err := ParseSignedPreKeyID("00000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restore(f.spk.Params(), other); !errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrUsage) {
		t.Errorf("restore expecting another key's identifier = %v, want ErrKeyMismatch", err)
	}

	stored := f.spk.Params()
	stored.Timestamp = stored.Timestamp.Add(999 * time.Millisecond).In(time.FixedZone("stored", 2*60*60))
	restored, err := restore(stored, f.spk.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Zero()
	if got, want := restored.Params(), f.spk.Params(); got != want {
		t.Fatalf("the restored signed prekey has the params %+v, want %+v", got, want)
	}
	if got := restored.Params().Timestamp; got.Nanosecond() != 0 || got.Location() != time.UTC {
		t.Fatalf("the restored timestamp is %v, want a whole second in UTC", got)
	}
	bundle, err := NewBundle(f.b, restored)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Timestamp != f.bundle.Timestamp || restored.ID() != f.spk.ID() {
		t.Fatalf("the restored signed prekey gives the bundle timestamp %v and the id %v, want %v and %v",
			bundle.Timestamp, restored.ID(), f.bundle.Timestamp, f.spk.ID())
	}
}

// The nonce Session.Seal returns has no room past its 12 bytes: it and the
// ciphertext are two parts of one sealed buffer, and a caller that appends
// to the nonce gets a new array and leaves the ciphertext as it was, so
// the record still opens.
func TestAppendingToASealedNonceLeavesTheCiphertext(t *testing.T) {
	f := newProtocolFixture(t)
	sealer, opener, _ := f.sessions(t)
	defer sealer.Zero()
	defer opener.Zero()
	nonce, ciphertext, err := sealer.Seal([]byte("plaintext"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cap(nonce) != len(nonce) {
		t.Errorf("the nonce has a capacity of %d bytes and a length of %d", cap(nonce), len(nonce))
	}
	kept := bytes.Clone(ciphertext)
	grown := append(nonce, bytes.Repeat([]byte{0xff}, len(ciphertext))...)
	if len(grown) != len(nonce)+len(ciphertext) {
		t.Fatalf("appending to the nonce gave %d bytes", len(grown))
	}
	if !bytes.Equal(ciphertext, kept) {
		t.Fatal("appending to the nonce changed the ciphertext")
	}
	if opened, err := opener.Open(nonce, ciphertext, nil); err != nil || string(opened) != "plaintext" {
		t.Fatalf("Open after appending to the nonce = %q, %v", opened, err)
	}
}
