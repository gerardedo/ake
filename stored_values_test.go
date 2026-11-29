// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"encoding/gob"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// storageEncoding is one way a deployment stores a value this package hands
// it: the two general encodings of the standard library.
type storageEncoding struct {
	name   string
	encode func(any) ([]byte, error)
	decode func([]byte, any) error
}

var storageEncodings = []storageEncoding{
	{
		name: "gob",
		encode: func(v any) ([]byte, error) {
			var b bytes.Buffer
			err := gob.NewEncoder(&b).Encode(v)
			return b.Bytes(), err
		},
		decode: func(data []byte, v any) error { return gob.NewDecoder(bytes.NewReader(data)).Decode(v) },
	},
	{name: "json", encode: json.Marshal, decode: json.Unmarshal},
}

// stored returns what a deployment reads back after it stored in.
func stored[T any](t *testing.T, e storageEncoding, in T) T {
	t.Helper()
	data, err := e.encode(in)
	if err != nil {
		t.Fatalf("%s: encoding %T: %v", e.name, in, err)
	}
	var out T
	if err := e.decode(data, &out); err != nil {
		t.Fatalf("%s: decoding %T: %v", e.name, in, err)
	}
	return out
}

// The binary form of an identifier is its text form: the same bytes out, and
// the same values accepted and refused on the way in.
func TestPreKeyIDBinaryFormIsTheTextForm(t *testing.T) {
	const value = "0123456789abcdef0123456789abcdef"
	spkID := SignedPreKeyID{value: value}
	otkID := OneTimePreKeyID{value: value}
	if got, err := spkID.MarshalBinary(); err != nil || string(got) != value {
		t.Fatalf("SignedPreKeyID.MarshalBinary = %q, %v; want %q", got, err, value)
	}
	if got, err := otkID.MarshalBinary(); err != nil || string(got) != value {
		t.Fatalf("OneTimePreKeyID.MarshalBinary = %q, %v; want %q", got, err, value)
	}
	if got, err := (SignedPreKeyID{}).MarshalBinary(); err != nil || len(got) != 0 {
		t.Fatalf("zero SignedPreKeyID.MarshalBinary = %q, %v; want empty, nil", got, err)
	}
	if got, err := (OneTimePreKeyID{}).MarshalBinary(); err != nil || len(got) != 0 {
		t.Fatalf("zero OneTimePreKeyID.MarshalBinary = %q, %v; want empty, nil", got, err)
	}
	if _, err := (SignedPreKeyID{value: "not canonical"}).MarshalBinary(); !errors.Is(err, ErrUsage) {
		t.Fatalf("SignedPreKeyID.MarshalBinary of a value no parser returned = %v, want ErrUsage", err)
	}
	if _, err := (OneTimePreKeyID{value: "not canonical"}).MarshalBinary(); !errors.Is(err, ErrUsage) {
		t.Fatalf("OneTimePreKeyID.MarshalBinary of a value no parser returned = %v, want ErrUsage", err)
	}

	var gotSPK SignedPreKeyID
	var gotOTK OneTimePreKeyID
	if err := gotSPK.UnmarshalBinary([]byte(value)); err != nil || gotSPK != spkID {
		t.Fatalf("SignedPreKeyID.UnmarshalBinary = %q, %v", gotSPK, err)
	}
	if err := gotOTK.UnmarshalBinary([]byte(value)); err != nil || gotOTK != otkID {
		t.Fatalf("OneTimePreKeyID.UnmarshalBinary = %q, %v", gotOTK, err)
	}
	for _, invalid := range []string{
		value[:31],
		value + "0",
		strings.ToUpper(value),
		"../../one-time-prekey-identifier",
		string(make([]byte, 16)),
	} {
		spk, otk := spkID, otkID
		if err := spk.UnmarshalBinary([]byte(invalid)); !errors.Is(err, ErrWire) || spk != spkID {
			t.Errorf("SignedPreKeyID.UnmarshalBinary(%q) = %v, value %q; want ErrWire and the value unchanged", invalid, err, spk)
		}
		if err := otk.UnmarshalBinary([]byte(invalid)); !errors.Is(err, ErrWire) || otk != otkID {
			t.Errorf("OneTimePreKeyID.UnmarshalBinary(%q) = %v, value %q; want ErrWire and the value unchanged", invalid, err, otk)
		}
	}
	if err := gotSPK.UnmarshalBinary(nil); err != nil || !gotSPK.IsZero() {
		t.Fatalf("SignedPreKeyID.UnmarshalBinary of no bytes = %v, value %q; want the zero value", err, gotSPK)
	}
	if err := gotOTK.UnmarshalBinary(nil); err != nil || !gotOTK.IsZero() {
		t.Fatalf("OneTimePreKeyID.UnmarshalBinary of no bytes = %v, value %q; want the zero value", err, gotOTK)
	}
	if err := (*SignedPreKeyID)(nil).UnmarshalBinary([]byte(value)); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil SignedPreKeyID.UnmarshalBinary = %v, want ErrUsage", err)
	}
	if err := (*OneTimePreKeyID)(nil).UnmarshalBinary([]byte(value)); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil OneTimePreKeyID.UnmarshalBinary = %v, want ErrUsage", err)
	}
}

// unparsedID stands in a stored value for an identifier whose bytes were
// changed in storage.
type unparsedID struct{ text string }

func (id unparsedID) MarshalBinary() ([]byte, error) { return []byte(id.text), nil }
func (id unparsedID) MarshalText() ([]byte, error)   { return []byte(id.text), nil }

// An identifier that is not canonical is refused when a stored value is read
// back, by either encoding, and is not left in the value.
func TestStoredPreKeyIDIsValidatedWhenReadBack(t *testing.T) {
	type damaged struct {
		SignedPreKeyID unparsedID
		ID             unparsedID
	}
	const good = "0123456789abcdef0123456789abcdef"
	for _, e := range storageEncodings {
		for _, in := range []damaged{
			{SignedPreKeyID: unparsedID{"0123456789ABCDEF0123456789ABCDEF"}, ID: unparsedID{good}},
			{SignedPreKeyID: unparsedID{good}, ID: unparsedID{"../../../../etc/passwd-0123456789"}},
		} {
			data, err := e.encode(in)
			if err != nil {
				t.Fatal(err)
			}
			var record OneTimePreKey
			if err := e.decode(data, &record); !errors.Is(err, ErrWire) {
				t.Errorf("%s: reading back %+v = %v, want ErrWire", e.name, in, err)
			}
			if (record.ID != OneTimePreKeyID{} && !record.ID.valid()) || (record.SignedPreKeyID != SignedPreKeyID{} && !record.SignedPreKeyID.valid()) {
				t.Errorf("%s: a refused identifier was left in the record: %+v", e.name, in)
			}
		}
	}
}

// Every value of this package that a deployment stores survives both
// encodings: what is read back verifies, restores, and completes a
// handshake. The structs whose first field is blank are among them, and the
// blank field takes no part in either encoding.
func TestStoredValuesVerifyAndRestore(t *testing.T) {
	ctx := context.Background()
	for _, e := range storageEncodings {
		t.Run(e.name, func(t *testing.T) {
			f := newProtocolFixture(t)

			// The identifiers, alone and as the key of a map.
			if got := stored(t, e, f.spk.ID()); got != f.spk.ID() {
				t.Fatalf("signed-prekey id read back as %q, want %q", got, f.spk.ID())
			}
			if got := stored(t, e, f.otk.ID()); got != f.otk.ID() {
				t.Fatalf("one-time-prekey id read back as %q, want %q", got, f.otk.ID())
			}
			if got := stored(t, e, OneTimePreKey{}); !got.ID.IsZero() || !got.SignedPreKeyID.IsZero() {
				t.Fatal("zero identifiers were not read back as zero")
			}
			byID := stored(t, e, map[OneTimePreKeyID]SignedPreKeyID{f.otk.ID(): f.spk.ID()})
			if len(byID) != 1 || byID[f.otk.ID()] != f.spk.ID() {
				t.Fatalf("a map keyed by one-time-prekey id read back as %v", byID)
			}

			// The public values a directory holds.
			bundle := stored(t, e, *f.bundle)
			peer, err := bundle.Verify(fixtureVerifyOptions(f))
			if err != nil {
				t.Fatalf("the bundle read back does not verify: %v", err)
			}
			if peer.SignedPreKeyID() != f.spk.ID() {
				t.Fatal("the bundle read back names another signed prekey")
			}
			record := stored(t, e, f.otk.Public())
			if record.Digest() != f.peerOTK.record.Digest() {
				t.Fatal("the one-time prekey read back has another digest")
			}
			otk, err := record.Verify(peer)
			if err != nil {
				t.Fatalf("the one-time prekey read back does not verify: %v", err)
			}
			if got := stored(t, e, record.Digest()); got != record.Digest() {
				t.Fatal("the one-time-prekey digest was not read back as stored")
			}

			// The private values a responder restores from.
			spkPublic, spkSignature := f.spk.Public()
			spkPrivate, err := f.spk.Private()
			if err != nil {
				t.Fatal(err)
			}
			params := stored(t, e, f.spk.Params())
			if params != f.spk.Params() {
				t.Fatalf("SignParams read back as %+v, want %+v", params, f.spk.Params())
			}
			spk, err := f.b.SignedPreKeyFromPrivate(stored(t, e, SignedPreKeyRestoreParams{
				SignParams:           f.spk.Params(),
				ExpectedX25519Public: spkPublic,
				X25519Private:        spkPrivate,
				Signature:            spkSignature,
				ExpectedID:           f.spk.ID(),
			}))
			if err != nil {
				t.Fatalf("the signed prekey read back does not restore: %v", err)
			}
			defer spk.Zero()
			if spk.ID() != f.spk.ID() {
				t.Fatal("the signed prekey read back has another id")
			}
			x25519Private, kemSeed, err := f.otk.Private()
			if err != nil {
				t.Fatal(err)
			}
			public := f.otk.Public()
			pair, err := f.b.OneTimePreKeyFromPrivate(stored(t, e, OneTimePreKeyRestoreParams{
				SignParams:           f.spk.Params(),
				SignedPreKeyPublic:   spkPublic,
				ID:                   public.ID,
				ExpectedX25519Public: public.X25519,
				ExpectedMLKEMPublic:  public.MLKEM,
				X25519Private:        x25519Private,
				MLKEMSeed:            kemSeed,
				Signature:            public.Signature,
			}))
			if err != nil {
				t.Fatalf("the one-time prekey pair read back does not restore: %v", err)
			}
			if pair.ID() != f.otk.ID() {
				t.Fatal("the one-time prekey pair read back has another id")
			}

			// A handshake made from the values read back, carried as a
			// stored message, and accepted with the keys read back.
			initiateOptions := stored(t, e, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if initiateOptions != (InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}) {
				t.Fatalf("InitiateOptions read back as %+v", initiateOptions)
			}
			session, message, err := Initiate(f.a, peer, otk, initiateOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Zero()
			wire, err := message.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			storedMessage := stored(t, e, *message)
			message = &storedMessage
			if readBack, err := message.Marshal(); err != nil || !bytes.Equal(readBack, wire) {
				t.Fatalf("the initial message read back has another wire form (%v)", err)
			}
			acceptOptions := stored(t, e, protocolAcceptOptions(f))
			if acceptOptions != protocolAcceptOptions(f) {
				t.Fatalf("AcceptOptions read back as %+v", acceptOptions)
			}
			pending, err := Accept(ctx, f.b, spk, newMemoryPreKeyStore(pair), message, acceptOptions)
			if err != nil {
				t.Fatalf("the initial message read back is not accepted: %v", err)
			}
			defer pending.Zero()
			nonce, ciphertext, err := session.Seal([]byte("first"), nil)
			if err != nil {
				t.Fatal(err)
			}
			responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
			if err != nil || string(plaintext) != "first" {
				t.Fatalf("the first record after a stored handshake: %q, %v", plaintext, err)
			}
			defer responder.Zero()

			// An envelope waits in storage until its recipient runs.
			more, err := f.b.NewOneTimePreKeys(spk, 1)
			if err != nil {
				t.Fatal(err)
			}
			moreRecord := more[0].Public()
			moreOTK, err := moreRecord.Verify(peer)
			if err != nil {
				t.Fatal(err)
			}
			envelope, err := SealEnvelope(f.a, peer, moreOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-envelope-v1"}, []byte("queued"), []byte("header"))
			if err != nil {
				t.Fatal(err)
			}
			digest, err := envelope.Digest()
			if err != nil {
				t.Fatal(err)
			}
			storedEnvelope := stored(t, e, *envelope)
			envelope = &storedEnvelope
			if readBack, err := envelope.Digest(); err != nil || readBack != digest {
				t.Fatalf("the envelope read back has another digest (%v)", err)
			}
			if got := stored(t, e, digest); got != digest {
				t.Fatal("the envelope digest was not read back as stored")
			}
			opened, err := OpenEnvelope(ctx, f.b, spk, newMemoryPreKeyStore(more[0]), envelope, AcceptOptions{
				ExpectedInitiatorID: "alice", ExpectedIdentity: stored(t, e, f.a.Public()), ExpectedAppInfo: envelope.AppInfo(),
			}, []byte("header"))
			if err != nil || string(opened) != "queued" {
				t.Fatalf("the envelope read back opens as %q, %v", opened, err)
			}

			// The verification policy, with its times and durations.
			verifyOptions := fixtureVerifyOptions(f)
			verifyOptions.MinTimestamp = f.now.Add(-time.Minute)
			readBack := stored(t, e, verifyOptions)
			if !readBack.Now.Equal(verifyOptions.Now) || !readBack.MinTimestamp.Equal(verifyOptions.MinTimestamp) {
				t.Fatalf("VerifyOptions times read back as %v and %v", readBack.Now, readBack.MinTimestamp)
			}
			readBack.Now, readBack.MinTimestamp = verifyOptions.Now, verifyOptions.MinTimestamp
			if readBack != verifyOptions {
				t.Fatalf("VerifyOptions read back as %+v, want %+v", readBack, verifyOptions)
			}
		})
	}
}
