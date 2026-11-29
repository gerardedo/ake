// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func fixtureVerifyOptions(f *protocolFixture) VerifyOptions {
	return VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	}
}

func identityWithComponent(t testing.TB, base, other PublicIdentity, start, end int) PublicIdentity {
	t.Helper()
	copy(base[start:end], other[start:end])
	if err := validatePublicIdentity(base); err != nil {
		t.Fatalf("identity with replaced component is not valid: %v", err)
	}
	return base
}

// Bundle.Verify compares all three components of the complete expected
// identity, including components beyond any plausible prefix comparison.
func TestBundleVerifyComparesEveryByteOfTheExpectedIdentity(t *testing.T) {
	f := newProtocolFixture(t)
	base := fixtureVerifyOptions(f)
	if _, err := f.bundle.Verify(base); err != nil {
		t.Fatalf("Verify with the signer's own key: %v", err)
	}
	other, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	for name, bounds := range map[string][2]int{
		"ML-DSA-87": {0, ed25519PublicOffset},
		"Ed25519":   {ed25519PublicOffset, x25519PublicOffset},
		"X25519":    {x25519PublicOffset, publicIdentitySize},
	} {
		t.Run(name, func(t *testing.T) {
			opts := base
			opts.ExpectedIdentity = identityWithComponent(t, opts.ExpectedIdentity, other.Public(), bounds[0], bounds[1])
			verified, err := f.bundle.Verify(opts)
			if !errors.Is(err, ErrKeyMismatch) || verified != nil {
				t.Fatalf("Verify with another %s identity component = %v, %v; want nil and ErrKeyMismatch", name, verified, err)
			}
		})
	}
}

// A verified one-time prekey starts a handshake only with the bundle it was
// verified against, compared on every byte of both keys and on the whole of
// each signing parameter.
func TestInitiateComparesEveryByteOfTheVerifiedBundle(t *testing.T) {
	f := newProtocolFixture(t)
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	for name, change := range map[string]func(*VerifiedBundle){
		"last byte of the identity key":      func(b *VerifiedBundle) { b.identityKey[len(b.identityKey)-1] ^= 0x80 },
		"last byte of the signed prekey":     func(b *VerifiedBundle) { b.signedPreKey[len(b.signedPreKey)-1] ^= 1 },
		"last byte of the signing context":   func(b *VerifiedBundle) { b.params.Context = "test-spk-v2" },
		"last byte of the party id":          func(b *VerifiedBundle) { b.params.PartyID = "bot" },
		"signing context extended":           func(b *VerifiedBundle) { b.params.Context += "x" },
		"party id extended":                  func(b *VerifiedBundle) { b.params.PartyID += "x" },
		"timestamp one second later":         func(b *VerifiedBundle) { b.params.Timestamp = b.params.Timestamp.Add(time.Second) },
		"timestamp one second earlier":       func(b *VerifiedBundle) { b.params.Timestamp = b.params.Timestamp.Add(-time.Second) },
		"same instant in a second time zone": nil,
	} {
		other := *f.peer
		if change == nil {
			// The same instant in another zone is the same bundle.
			other.params.Timestamp = other.params.Timestamp.In(time.FixedZone("east", 3600))
			if !f.peerOTK.matches(&other) {
				t.Errorf("%s: the same instant does not match", name)
			}
			continue
		}
		change(&other)
		if f.peerOTK.matches(&other) {
			t.Errorf("%s: the one-time prekey matches the other bundle", name)
		}
		session, msg, err := Initiate(f.a, &other, f.peerOTK, opts)
		if !errors.Is(err, ErrKeyMismatch) || session != nil || msg != nil {
			t.Errorf("%s: Initiate = %v, %v, %v; want nil, nil and ErrKeyMismatch", name, session, msg, err)
		}
		if session != nil {
			session.Zero()
		}
	}
	// None of the refusals spent the one-time prekey.
	session, _, err := Initiate(f.a, f.peer, f.peerOTK, opts)
	if err != nil {
		t.Fatalf("Initiate with the bundle the one-time prekey was verified against: %v", err)
	}
	session.Zero()
}

// The digest that guards TakeAndTombstone is compared on all 32 bytes when
// Accept checks the pair a store handed over.
func TestOneTimePreKeyDigestComparisonCoversEveryByte(t *testing.T) {
	f := newProtocolFixture(t)
	record := f.otk.Public()
	digest := record.Digest()
	if !sameOneTimePreKeyDigest(digest, digest) {
		t.Fatal("a digest does not equal itself")
	}
	for i := range digest {
		other := digest
		other[i] ^= 1
		if sameOneTimePreKeyDigest(digest, other) || sameOneTimePreKeyDigest(other, digest) {
			t.Fatalf("digests differing in byte %d alone compare equal", i)
		}
	}
	if !f.otk.matches(&record) {
		t.Fatal("a pair does not match its own public record")
	}
	// Every field of the record enters the digest.
	for name, change := range map[string]func(*OneTimePreKey){
		"signature":        func(r *OneTimePreKey) { r.Signature[len(r.Signature)-1] ^= 1 },
		"X25519 key":       func(r *OneTimePreKey) { r.X25519[len(r.X25519)-1] ^= 1 },
		"ML-KEM key":       func(r *OneTimePreKey) { r.MLKEM[len(r.MLKEM)-1] ^= 1 },
		"identifier":       func(r *OneTimePreKey) { r.ID = OneTimePreKeyID{value: strings.Repeat("0", 32)} },
		"signed-prekey id": func(r *OneTimePreKey) { r.SignedPreKeyID = SignedPreKeyID{value: strings.Repeat("0", 32)} },
	} {
		other := f.otk.Public()
		change(&other)
		if other.Digest() == digest {
			t.Errorf("a record with another %s has the same digest", name)
		}
		if f.otk.matches(&other) {
			t.Errorf("the pair matches a record with another %s", name)
		}
	}
	if (*OneTimePreKeyPair)(nil).matches(&record) {
		t.Fatal("a nil pair matches a record")
	}
}

func TestOneTimePreKeyDigestFieldsRefusesAFieldOutsideItsLengthPrefix(t *testing.T) {
	digest, ok := oneTimePreKeyDigestFields([][]byte{{1, 2}}, 1)
	if ok || digest != (OneTimePreKeyDigest{}) {
		t.Fatalf("oversized digest field = %x, %v; want zero, false", digest, ok)
	}
}

// The freshness limits of VerifyOptions are inclusive where the field says
// so: an age of exactly MaxAge, a timestamp exactly MaxFutureSkew ahead and a
// timestamp equal to MinTimestamp are accepted, and the next instant beyond
// each is refused.
func TestBundleVerifyFreshnessBoundaries(t *testing.T) {
	f := newProtocolFixture(t)
	signed := time.Unix(f.bundle.Timestamp.Unix(), 0).UTC()
	if !signed.Equal(f.bundle.Timestamp) {
		t.Fatal("the fixture's bundle timestamp is not a whole second")
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		min  time.Time
		want error
	}{
		{"age one nanosecond under MaxAge", signed.Add(time.Hour - 1), time.Time{}, nil},
		{"age exactly MaxAge", signed.Add(time.Hour), time.Time{}, nil},
		{"age one nanosecond over MaxAge", signed.Add(time.Hour + 1), time.Time{}, ErrStaleBundle},
		{"age one second over MaxAge", signed.Add(time.Hour + time.Second), time.Time{}, ErrStaleBundle},
		{"timestamp one nanosecond less than MaxFutureSkew ahead", signed.Add(-time.Minute + 1), time.Time{}, nil},
		{"timestamp exactly MaxFutureSkew ahead", signed.Add(-time.Minute), time.Time{}, nil},
		{"timestamp one nanosecond more than MaxFutureSkew ahead", signed.Add(-time.Minute - 1), time.Time{}, ErrInvalidMessage},
		{"floor one second before the timestamp", signed, signed.Add(-time.Second), nil},
		{"floor at the timestamp", signed, signed, nil},
		{"floor later within the timestamp's second", signed, signed.Add(time.Second - 1), nil},
		{"floor one second after the timestamp", signed, signed.Add(time.Second), ErrStaleBundle},
	} {
		opts := fixtureVerifyOptions(f)
		opts.Now, opts.MinTimestamp = tc.now, tc.min
		verified, err := f.bundle.Verify(opts)
		if tc.want == nil {
			if err != nil || verified == nil {
				t.Errorf("%s: Verify = %v, want the bundle accepted", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, tc.want) || verified != nil {
			t.Errorf("%s: Verify = %v, %v; want nil and %v", tc.name, verified, err, tc.want)
		}
		for _, other := range []error{ErrStaleBundle, ErrInvalidMessage, ErrKeyMismatch, ErrUsage, ErrInvalidSignature} {
			if other != tc.want && errors.Is(err, other) {
				t.Errorf("%s: Verify = %v, which also matches %v", tc.name, err, other)
			}
		}
	}

	// A bundle timestamp is compared as its whole second, as it is signed.
	withFraction := *f.bundle
	withFraction.Timestamp = signed.Add(time.Second - 1)
	opts := fixtureVerifyOptions(f)
	opts.Now, opts.MinTimestamp = signed.Add(-time.Minute), signed
	if _, err := withFraction.Verify(opts); err != nil {
		t.Errorf("Verify of a timestamp with a fraction of a second = %v, want it read as its whole second", err)
	}
}

// A zero MaxAge and a zero Now are refused as misuse, so is a context that
// is not valid UTF-8, before the bundle's party is compared with another
// expected one, and the lengths of the context and the expected party id
// are bounded at 255 bytes inclusive.
func TestBundleVerifyOptionBounds(t *testing.T) {
	f := newProtocolFixture(t)
	for name, change := range map[string]func(*VerifyOptions){
		"zero MaxAge":               func(o *VerifyOptions) { o.MaxAge = 0 },
		"zero Now":                  func(o *VerifyOptions) { o.Now = time.Time{} },
		"empty context":             func(o *VerifyOptions) { o.Context = "" },
		"context of 256 bytes":      func(o *VerifyOptions) { o.Context = strings.Repeat("c", MaxContextLen+1) },
		"context that is not text":  func(o *VerifyOptions) { o.Context, o.ExpectedPartyID = "test-spk-v1\xff", "carol" },
		"empty expected party id":   func(o *VerifyOptions) { o.ExpectedPartyID = "" },
		"expected party of 256":     func(o *VerifyOptions) { o.ExpectedPartyID = strings.Repeat("p", MaxPartyIDLen+1) },
		"MaxFutureSkew less than 0": func(o *VerifyOptions) { o.MaxFutureSkew = -1 },
		"zero expected identity":    func(o *VerifyOptions) { o.ExpectedIdentity = PublicIdentity{} },
	} {
		opts := fixtureVerifyOptions(f)
		change(&opts)
		if verified, err := f.bundle.Verify(opts); !errors.Is(err, ErrUsage) || verified != nil {
			t.Errorf("%s: Verify = %v, %v; want nil and ErrUsage", name, verified, err)
		}
	}

	// At 255 bytes both strings are within bounds: the bundle is refused for
	// what it is, not the options for what they are.
	opts := fixtureVerifyOptions(f)
	opts.Context = strings.Repeat("c", MaxContextLen)
	if _, err := f.bundle.Verify(opts); !errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrUsage) {
		t.Errorf("Verify with another context of 255 bytes = %v, want ErrInvalidSignature", err)
	}
	opts = fixtureVerifyOptions(f)
	opts.ExpectedPartyID = strings.Repeat("p", MaxPartyIDLen)
	if _, err := f.bundle.Verify(opts); !errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrUsage) {
		t.Errorf("Verify with another expected party of 255 bytes = %v, want ErrKeyMismatch", err)
	}
	opts = fixtureVerifyOptions(f)
	opts.MaxAge, opts.Now = 1, f.bundle.Timestamp.Add(1)
	if _, err := f.bundle.Verify(opts); err != nil {
		t.Errorf("Verify with a MaxAge of one nanosecond at that age = %v, want the bundle accepted", err)
	}
}

// A signed prekey and a one-time prekey batch are bounded where the
// documentation says: 255 bytes for the context and the party id, and
// MaxOneTimePreKeys records in one call, each limit inclusive.
func TestSigningParameterAndBatchBounds(t *testing.T) {
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	at := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		name    string
		params  SignParams
		refused bool
	}{
		{"context of 255 bytes", SignParams{Context: strings.Repeat("c", MaxContextLen), PartyID: "bob", Timestamp: at}, false},
		{"context of 256 bytes", SignParams{Context: strings.Repeat("c", MaxContextLen+1), PartyID: "bob", Timestamp: at}, true},
		{"party id of 255 bytes", SignParams{Context: "test-spk-v1", PartyID: strings.Repeat("p", MaxPartyIDLen), Timestamp: at}, false},
		{"party id of 256 bytes", SignParams{Context: "test-spk-v1", PartyID: strings.Repeat("p", MaxPartyIDLen+1), Timestamp: at}, true},
	} {
		spk, err := id.NewSignedPreKey(tc.params)
		if tc.refused {
			if !errors.Is(err, ErrUsage) || spk != nil {
				t.Errorf("NewSignedPreKey with a %s = %v, %v; want nil and ErrUsage", tc.name, spk, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("NewSignedPreKey with a %s = %v, want a key", tc.name, err)
			continue
		}
		bundle, err := NewBundle(id, spk)
		if err != nil {
			t.Errorf("NewBundle with a %s: %v", tc.name, err)
		} else if _, err := bundle.Verify(VerifyOptions{
			Context: tc.params.Context, ExpectedPartyID: tc.params.PartyID, ExpectedIdentity: id.Public(),
			Now: at, MaxAge: time.Hour,
		}); err != nil {
			t.Errorf("Verify with a %s: %v", tc.name, err)
		}
		spk.Zero()
	}

	spk, err := id.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: at})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	// The count is checked before any key is made, so a generator that
	// fails at once shows on which side of the limit a count falls.
	stop := errors.New("generation reached")
	generate := func(n int) error {
		_, err := id.newOneTimePreKeysWithPrimitives(spk, n,
			func([]byte) (int, error) { return 0, stop }, newX25519KeyPair, newKEMPrivate)
		return err
	}
	if err := generate(MaxOneTimePreKeys); !errors.Is(err, stop) || errors.Is(err, ErrUsage) {
		t.Errorf("a batch of MaxOneTimePreKeys = %v, want generation to begin", err)
	}
	if err := generate(MaxOneTimePreKeys + 1); !errors.Is(err, ErrUsage) || errors.Is(err, stop) {
		t.Errorf("a batch of MaxOneTimePreKeys+1 = %v, want ErrUsage before generation", err)
	}
	if err := generate(-1); !errors.Is(err, ErrUsage) || errors.Is(err, stop) {
		t.Errorf("a batch of -1 = %v, want ErrUsage before generation", err)
	}
	if keys, err := id.NewOneTimePreKeys(spk, 0); err != nil || len(keys) != 0 {
		t.Errorf("a batch of 0 = %d keys, %v; want none and no error", len(keys), err)
	}
}

// A random source that fills less than the identifier it was asked for stops
// the batch: a short identifier is never padded with whatever the buffer
// held. The error is the one io.ReadFull gives for a source that ended early,
// with the two counts, and is none of this package's kinds. An error the
// source itself returns comes back as it is.
func TestNewOneTimePreKeysRefusesAShortRandomRead(t *testing.T) {
	f := newProtocolFixture(t)
	kinds := []error{ErrUsage, ErrZeroed, ErrInvalidKey, ErrInvalidSignature, ErrKeyMismatch, ErrInvalidMessage}
	for _, short := range []int{0, 1, 15} {
		keys, err := f.b.newOneTimePreKeysWithPrimitives(f.spk, 1,
			func(b []byte) (int, error) { return short, nil }, newX25519KeyPair, newKEMPrivate)
		if !errors.Is(err, io.ErrUnexpectedEOF) || keys != nil {
			t.Errorf("a random read of %d of 16 bytes = %d keys, %v; want io.ErrUnexpectedEOF", short, len(keys), err)
			continue
		}
		if want := fmt.Sprintf("short random read %d/16", short); !strings.Contains(err.Error(), want) {
			t.Errorf("a random read of %d of 16 bytes = %q, which does not say %q", short, err, want)
		}
		for _, kind := range kinds {
			if errors.Is(err, kind) {
				t.Errorf("a random read of %d of 16 bytes = %v, which matches %v", short, err, kind)
			}
		}
	}
	sourceFailed := errors.New("the random source failed")
	keys, err := f.b.newOneTimePreKeysWithPrimitives(f.spk, 1,
		func(b []byte) (int, error) { return len(b), sourceFailed }, newX25519KeyPair, newKEMPrivate)
	if !errors.Is(err, sourceFailed) || errors.Is(err, io.ErrUnexpectedEOF) || keys != nil {
		t.Errorf("a random source that fails = %d keys, %v; want the source's error", len(keys), err)
	}
}

// mlkemModulus is q of FIPS 203: an encapsulation key encodes each
// coefficient in twelve bits and is valid only if every one is below q.
const mlkemModulus = 3329

// firstMLKEMCoefficient returns the first coefficient of a record's ML-KEM
// key: the low twelve bits of its first two bytes, least significant first.
func firstMLKEMCoefficient(r *OneTimePreKey) uint16 {
	return uint16(r.MLKEM[0]) | uint16(r.MLKEM[1]&0x0f)<<8
}

// setFirstMLKEMCoefficient replaces the first coefficient of a record's
// ML-KEM key and leaves the rest of the key as it is.
func setFirstMLKEMCoefficient(r *OneTimePreKey, c uint16) {
	r.MLKEM[0] = byte(c)
	r.MLKEM[1] = r.MLKEM[1]&0xf0 | byte(c>>8)&0x0f
}

// otherMLKEMCoefficient returns want, or instead when the key's coefficient
// is want already: a coefficient that differs from the key's for every key.
func otherMLKEMCoefficient(has, want, instead uint16) uint16 {
	if has == want {
		return instead
	}
	return want
}

// A one-time prekey record is refused by kind: an identifier that is not
// canonical is a malformed message, a record of another signed-prekey epoch
// is a key mismatch, a signature of the wrong length or over other bytes
// is an invalid signature, and an ML-KEM key that is not an encoding of one
// is an invalid key.
//
// The fixture's keys are random, so each alteration of the ML-KEM key sets
// its first coefficient to a value chosen from the one the key has: another
// key is the coefficient plus one modulo the modulus, or the smallest or
// the largest coefficient the encoding allows that is not the key's own, each
// a valid encoding that differs from the key whatever its coefficient was;
// a key that is not one has the modulus itself or more there. Flipping a bit
// of the key would give either, depending on the key.
func TestOneTimePreKeyVerifyErrorKinds(t *testing.T) {
	f := newProtocolFixture(t)
	kinds := []error{ErrInvalidMessage, ErrKeyMismatch, ErrInvalidSignature, ErrInvalidKey, ErrSmallOrderKey, ErrUsage}
	for _, tc := range []struct {
		name   string
		change func(*OneTimePreKey)
		want   error
	}{
		{"zero identifier", func(r *OneTimePreKey) { r.ID = OneTimePreKeyID{} }, ErrInvalidMessage},
		{"zero signed-prekey identifier", func(r *OneTimePreKey) { r.SignedPreKeyID = SignedPreKeyID{} }, ErrInvalidMessage},
		{"upper-case identifier", func(r *OneTimePreKey) { r.ID = OneTimePreKeyID{value: strings.Repeat("A", 32)} }, ErrInvalidMessage},
		{"another epoch", func(r *OneTimePreKey) { r.SignedPreKeyID = SignedPreKeyID{value: strings.Repeat("0", 32)} }, ErrKeyMismatch},
		{"another identifier", func(r *OneTimePreKey) { r.ID = OneTimePreKeyID{value: strings.Repeat("0", 32)} }, ErrInvalidSignature},
		{"signature one byte short", func(r *OneTimePreKey) { r.Signature = r.Signature[:SignatureSize-1] }, ErrInvalidSignature},
		{"signature one byte long", func(r *OneTimePreKey) { r.Signature = append(r.Signature, 0) }, ErrInvalidSignature},
		{"no signature", func(r *OneTimePreKey) { r.Signature = nil }, ErrInvalidSignature},
		{"altered signature", func(r *OneTimePreKey) { r.Signature[len(r.Signature)-1] ^= 1 }, ErrInvalidSignature},
		{"altered X25519 key", func(r *OneTimePreKey) { r.X25519[0] ^= 1 }, ErrInvalidSignature},
		{"another ML-KEM key", func(r *OneTimePreKey) {
			setFirstMLKEMCoefficient(r, (firstMLKEMCoefficient(r)+1)%mlkemModulus)
		}, ErrInvalidSignature},
		{"another ML-KEM key, with the smallest other coefficient", func(r *OneTimePreKey) {
			setFirstMLKEMCoefficient(r, otherMLKEMCoefficient(firstMLKEMCoefficient(r), 0, 1))
		}, ErrInvalidSignature},
		{"another ML-KEM key, with the largest other coefficient", func(r *OneTimePreKey) {
			setFirstMLKEMCoefficient(r, otherMLKEMCoefficient(firstMLKEMCoefficient(r), mlkemModulus-1, mlkemModulus-2))
		}, ErrInvalidSignature},
		{"ML-KEM key with a coefficient equal to the modulus", func(r *OneTimePreKey) { setFirstMLKEMCoefficient(r, mlkemModulus) }, ErrInvalidKey},
		{"ML-KEM key with a coefficient of twelve set bits", func(r *OneTimePreKey) { setFirstMLKEMCoefficient(r, 0xfff) }, ErrInvalidKey},
	} {
		record := f.otk.Public()
		tc.change(&record)
		verified, err := record.Verify(f.peer)
		if !errors.Is(err, tc.want) || verified != nil {
			t.Errorf("%s: Verify = %v, %v; want nil and %v", tc.name, verified, err, tc.want)
		}
		for _, other := range kinds {
			if other != tc.want && errors.Is(err, other) {
				t.Errorf("%s: Verify = %v, which also matches %v", tc.name, err, other)
			}
		}
	}
	record := f.otk.Public()
	if verified, err := record.Verify(nil); !errors.Is(err, ErrUsage) || verified != nil {
		t.Errorf("Verify(nil bundle) = %v, %v; want nil and ErrUsage", verified, err)
	}
}

// A bundle signature of a length other than SignatureSize is an invalid
// signature, whatever its bytes are.
func TestBundleVerifySignatureLengthIsAnInvalidSignature(t *testing.T) {
	f := newProtocolFixture(t)
	for _, n := range []int{0, SignatureSize - 1, SignatureSize + 1} {
		bundle := *f.bundle
		bundle.Signature = append(append([]byte(nil), f.bundle.Signature...), 0)[:n]
		verified, err := bundle.Verify(fixtureVerifyOptions(f))
		if !errors.Is(err, ErrInvalidSignature) || verified != nil {
			t.Errorf("Verify with a signature of %d bytes = %v, %v; want nil and ErrInvalidSignature", n, verified, err)
		}
	}
}

// Decoders refuse an empty party id or application info wherever one is
// read: in a bundle, in an initial message, and in the initial message an
// envelope carries.
func TestWireRefusesEmptyPartyIDsAndApplicationInfo(t *testing.T) {
	f := newProtocolFixture(t)
	bundleWire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalBundle(bundleWire); err != nil {
		t.Fatal(err)
	}
	if b, err := UnmarshalBundle(replaceWireString(t, bundleWire, "bob", "")); !errors.Is(err, ErrWire) || b != nil {
		t.Errorf("a bundle with an empty party id = %v, %v; want nil and ErrWire", b, err)
	}
	if b, err := UnmarshalBundle(replaceWireString(t, bundleWire, "bob", "b")); err != nil || b.PartyID != "b" {
		t.Errorf("a bundle with a party id of one byte = %v, want it decoded", err)
	}

	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	msgWire, err := env.Message.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	envelopeWire := func(message []byte) []byte {
		wire := []byte{wireVersion, kindEnvelope}
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(message)))
		wire = append(wire, message...)
		wire = append(wire, env.Nonce...)
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(env.Ciphertext)))
		return append(wire, env.Ciphertext...)
	}
	if _, err := UnmarshalEnvelope(envelopeWire(msgWire)); err != nil {
		t.Fatalf("the envelope encoding built by the test: %v", err)
	}
	for _, tc := range []struct{ name, field string }{
		{"initiator id", "alice"},
		{"responder id", "bob"},
		{"application info", env.Message.AppInfo},
	} {
		empty := replaceWireString(t, msgWire, tc.field, "")
		if m, err := UnmarshalInitialMessage(empty); !errors.Is(err, ErrWire) || m != nil {
			t.Errorf("an initial message with an empty %s = %v, %v; want nil and ErrWire", tc.name, m, err)
		}
		if e, err := UnmarshalEnvelope(envelopeWire(empty)); !errors.Is(err, ErrWire) || e != nil {
			t.Errorf("an envelope with an empty %s = %v, %v; want nil and ErrWire", tc.name, e, err)
		}
	}
	for _, field := range []string{"alice", "bob"} {
		if _, err := UnmarshalInitialMessage(replaceWireString(t, msgWire, field, "x")); err != nil {
			t.Errorf("an initial message with %q shortened to one byte = %v, want it decoded", field, err)
		}
	}
}

// The small-order check answers for 32-byte points only. Another length is
// an invalid key, never a point that passed the check.
func TestRejectSmallOrderRefusesAnotherLength(t *testing.T) {
	for i := range lowOrderPoints {
		point := lowOrderPoints[i][:]
		if err := rejectSmallOrder(point); err != ErrSmallOrderKey {
			t.Errorf("small-order point %d = %v, want ErrSmallOrderKey", i, err)
		}
		for _, other := range [][]byte{point[:31], append(append([]byte(nil), point...), 0), nil} {
			err := rejectSmallOrder(other)
			if !errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrSmallOrderKey) {
				t.Errorf("small-order point %d at %d bytes = %v, want ErrInvalidKey", i, len(other), err)
			}
		}
	}
	f := newProtocolFixture(t)
	public, _ := f.spk.Public()
	if err := rejectSmallOrder(public[:]); err != nil {
		t.Errorf("a generated public key = %v, want it passed", err)
	}
}

// A prekey identifier on the wire is exactly 32 lower-case hexadecimal
// characters. Every decoder that reads one refuses another length, an
// upper-case digit and a character that is not a hexadecimal digit.
func TestWireRefusesIdentifiersThatAreNotCanonical(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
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
	decodeRecord := func(b []byte) error { _, err := UnmarshalOneTimePreKey(b); return err }
	decodeMessage := func(b []byte) error { _, err := UnmarshalInitialMessage(b); return err }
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
		if err := tc.decode(replaceWireString(t, tc.wire, tc.field, strings.Repeat("0a", 16))); err != nil {
			t.Errorf("%s of 32 lower-case hexadecimal characters = %v, want it decoded", tc.name, err)
		}
		for what, value := range map[string]string{
			"in upper case":            strings.Repeat("0A", 16),
			"with a letter beyond f":   strings.Repeat("0", 31) + "g",
			"with a character below 0": "/" + strings.Repeat("0", 31),
			"of 31 characters":         strings.Repeat("0", 31),
			"of 33 characters":         strings.Repeat("0", 33),
			"of no characters":         "",
		} {
			if err := tc.decode(replaceWireString(t, tc.wire, tc.field, value)); !errors.Is(err, ErrWire) {
				t.Errorf("%s %s = %v, want ErrWire", tc.name, what, err)
			}
		}
	}
}

// An encoder refuses what a decoder would refuse: a party id or application
// info that is empty or longer than 255 bytes, an identifier that is not
// canonical, and a signature of the wrong size. Digest encodes the
// message and refuses the same.
func TestMarshalRefusesWhatDecodersRefuse(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	long, limit := strings.Repeat("x", 256), strings.Repeat("x", 255)

	for name, change := range map[string]func(*Bundle){
		"party id of 256 bytes":    func(b *Bundle) { b.PartyID = long },
		"empty party id":           func(b *Bundle) { b.PartyID = "" },
		"signature one byte short": func(b *Bundle) { b.Signature = b.Signature[:SignatureSize-1] },
		"signature one byte long":  func(b *Bundle) { b.Signature = append(append([]byte(nil), b.Signature...), 0) },
	} {
		bundle := *f.bundle
		change(&bundle)
		if wire, err := bundle.Marshal(); !errors.Is(err, ErrUsage) || wire != nil {
			t.Errorf("Bundle.Marshal with a %s = %d bytes, %v; want none and ErrUsage", name, len(wire), err)
		}
	}
	atLimit := *f.bundle
	atLimit.PartyID = limit
	if wire, err := atLimit.Marshal(); err != nil || len(wire) != 7391+255 {
		t.Errorf("Bundle.Marshal with a party id of 255 bytes = %d bytes, %v; want %d", len(wire), err, 7391+255)
	}

	for name, change := range map[string]func(*OneTimePreKey){
		"zero identifier":               func(r *OneTimePreKey) { r.ID = OneTimePreKeyID{} },
		"zero signed-prekey identifier": func(r *OneTimePreKey) { r.SignedPreKeyID = SignedPreKeyID{} },
		"signature one byte short":      func(r *OneTimePreKey) { r.Signature = r.Signature[:SignatureSize-1] },
		"signature one byte long":       func(r *OneTimePreKey) { r.Signature = append(r.Signature, 0) },
	} {
		record := f.otk.Public()
		change(&record)
		if wire, err := record.Marshal(); !errors.Is(err, ErrUsage) || wire != nil {
			t.Errorf("OneTimePreKey.Marshal with a %s = %d bytes, %v; want none and ErrUsage", name, len(wire), err)
		}
	}

	for name, change := range map[string]func(*InitialMessage){
		"initiator id of 256 bytes":     func(m *InitialMessage) { m.InitiatorID = long },
		"responder id of 256 bytes":     func(m *InitialMessage) { m.ResponderID = long },
		"application info of 256 bytes": func(m *InitialMessage) { m.AppInfo = long },
		"empty initiator id":            func(m *InitialMessage) { m.InitiatorID = "" },
		"empty responder id":            func(m *InitialMessage) { m.ResponderID = "" },
		"empty application info":        func(m *InitialMessage) { m.AppInfo = "" },
		"zero one-time prekey id":       func(m *InitialMessage) { m.OneTimePreKeyID = OneTimePreKeyID{} },
		"zero signed-prekey id":         func(m *InitialMessage) { m.SignedPreKeyID = SignedPreKeyID{} },
		"signature one byte short":      func(m *InitialMessage) { m.InitiatorSignature = m.InitiatorSignature[:SignatureSize-1] },
		"signature one byte long": func(m *InitialMessage) {
			m.InitiatorSignature = append(append([]byte(nil), m.InitiatorSignature...), 0)
		},
	} {
		message := *msg
		change(&message)
		if wire, err := message.Marshal(); !errors.Is(err, ErrUsage) || wire != nil {
			t.Errorf("InitialMessage.Marshal with a %s = %d bytes, %v; want none and ErrUsage", name, len(wire), err)
		}
		if digest, err := message.Digest(); !errors.Is(err, ErrUsage) || digest != (InitialMessageDigest{}) {
			t.Errorf("InitialMessage.Digest with a %s = %v, want the zero digest and ErrUsage", name, err)
		}
	}
	for name, change := range map[string]func(*InitialMessage){
		"initiator id":     func(m *InitialMessage) { m.InitiatorID = limit },
		"responder id":     func(m *InitialMessage) { m.ResponderID = limit },
		"application info": func(m *InitialMessage) { m.AppInfo = limit },
	} {
		message := *msg
		change(&message)
		wire, err := message.Marshal()
		if err != nil {
			t.Errorf("InitialMessage.Marshal with a %s of 255 bytes = %v, want it encoded", name, err)
			continue
		}
		if _, err := UnmarshalInitialMessage(wire); err != nil {
			t.Errorf("an initial message with a %s of 255 bytes does not decode: %v", name, err)
		}
	}
}

// Envelope.Marshal refuses a nonce that is not 12 bytes, so it never writes
// an encoding whose fixed-size nonce field has another length.
func TestEnvelopeMarshalRefusesANonceOfAnotherSize(t *testing.T) {
	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	if len(env.Nonce) != 12 {
		t.Fatalf("a sealed envelope has a nonce of %d bytes, want 12", len(env.Nonce))
	}
	if _, err := env.Marshal(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 11, 13, 24} {
		bad := &Envelope{Message: env.Message, Nonce: make([]byte, n), Ciphertext: env.Ciphertext}
		if wire, err := bad.Marshal(); !errors.Is(err, ErrUsage) || wire != nil {
			t.Errorf("Marshal with a nonce of %d bytes = %d bytes, %v; want none and ErrUsage", n, len(wire), err)
		}
		if digest, err := bad.Digest(); !errors.Is(err, ErrUsage) || digest != (EnvelopeDigest{}) {
			t.Errorf("Digest with a nonce of %d bytes = %v, want the zero digest and ErrUsage", n, err)
		}
	}
}

// A signed prekey restored with the same scalar under another timestamp is
// another epoch with another identifier. A message that names the first
// epoch carries a signature that verifies against the shared public key, and
// Accept with the second epoch still refuses it as an authentication
// failure: the store is not blamed, and nothing is consumed.
func TestAcceptRefusesAnotherEpochOfTheSameKeyAsAuthenticationFailure(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	scalar, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	public, _ := f.spk.Public()
	params := f.spk.Params()
	params.Timestamp = params.Timestamp.Add(time.Minute)
	input, err := signedPreKeyInput(params, f.b.Public(), public)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.b.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
		SignParams:           params,
		ExpectedX25519Public: public,
		X25519Private:        scalar,
		Signature:            signature,
		ExpectedID:           signedPreKeyID(params, f.b.Public(), public),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	if other.ID() == msg.SignedPreKeyID {
		t.Fatal("the second epoch has the identifier the message names")
	}

	pending, err := Accept(context.Background(), f.b, other, f.store, msg, protocolAcceptOptions(f))
	if err != ErrAuthentication || pending != nil {
		t.Fatalf("Accept with another epoch of the same key = %v, %v; want nil and exactly ErrAuthentication", pending, err)
	}
	if errors.Is(err, ErrStore) {
		t.Fatalf("Accept with another epoch of the same key = %v, which matches ErrStore", err)
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("the refusal consumed the one-time prekey")
	}
	if pending, err = Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); err != nil {
		t.Fatalf("Accept with the epoch the message names: %v", err)
	}
	pending.Zero()
}

// Accept compares the initiator's party id with the expected one byte for
// byte: one that differs from it only in the case of its letters, or in one
// byte at the same length, names another party, and is refused with
// ErrKeyMismatch before the store is asked to consume anything. The
// signature covers the id the message carries, so a comparison that let
// such an id through would accept the handshake.
func TestAcceptComparesTheInitiatorIDByteForByte(t *testing.T) {
	f := newProtocolFixture(t)
	session, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	for _, expected := range []string{"Alice", "ALICE", "alicf", "blice"} {
		opts := protocolAcceptOptions(f)
		opts.ExpectedInitiatorID = expected
		pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts)
		if !errors.Is(err, ErrKeyMismatch) || pending != nil {
			t.Errorf("Accept of a handshake from alice expecting %q = %v, %v; want nil and ErrKeyMismatch", expected, pending, err)
		}
		if pending != nil {
			pending.Zero()
		}
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("a refusal consumed the one-time prekey")
	}
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("Accept expecting the initiator the message names: %v", err)
	}
	pending.Zero()
}

// Bundle.Verify compares the bundle's party id with the expected one byte
// for byte: one that differs from it in the case of a letter, or in one
// byte at the same length, is another party.
func TestBundleVerifyComparesThePartyIDByteForByte(t *testing.T) {
	f := newProtocolFixture(t)
	for _, expected := range []string{"Bob", "BOB", "bod", "cob"} {
		opts := fixtureVerifyOptions(f)
		opts.ExpectedPartyID = expected
		if verified, err := f.bundle.Verify(opts); !errors.Is(err, ErrKeyMismatch) || verified != nil {
			t.Errorf("Verify of bob's bundle expecting %q = %v, %v; want nil and ErrKeyMismatch", expected, verified, err)
		}
	}
	if _, err := f.bundle.Verify(fixtureVerifyOptions(f)); err != nil {
		t.Fatalf("Verify expecting the party the bundle names: %v", err)
	}
}
