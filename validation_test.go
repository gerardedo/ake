// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignParamsAndPrekeyAPIsFailClosed(t *testing.T) {
	t.Parallel()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	valid := SignParams{Context: "validation-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0).UTC()}
	invalid := []SignParams{
		{PartyID: valid.PartyID, Timestamp: valid.Timestamp},
		{Context: strings.Repeat("c", MaxContextLen+1), PartyID: valid.PartyID, Timestamp: valid.Timestamp},
		{Context: valid.Context, Timestamp: valid.Timestamp},
		{Context: valid.Context, PartyID: strings.Repeat("p", MaxPartyIDLen+1), Timestamp: valid.Timestamp},
		{Context: valid.Context, PartyID: valid.PartyID},
	}
	for i, params := range invalid {
		if _, err := id.NewSignedPreKey(params); !errors.Is(err, ErrUsage) {
			t.Errorf("invalid SignParams %d = %v, want ErrUsage", i, err)
		}
	}
	spk, err := id.NewSignedPreKey(valid)
	if err != nil {
		t.Fatal(err)
	}
	pub, sig := spk.Public()
	if err := verifySignedPreKey(id.Public(), pub, sig[:len(sig)-1], valid); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short SPK signature = %v, want ErrInvalidSignature", err)
	}
	corruptSig := append([]byte(nil), sig...)
	corruptSig[0] ^= 1
	if err := verifySignedPreKey(id.Public(), pub, corruptSig, valid); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("corrupt SPK signature = %v, want ErrInvalidSignature", err)
	}
	if err := verifySignedPreKey(PublicIdentity{}, pub, sig, valid); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero identity = %v, want ErrInvalidKey", err)
	}
	if _, err := id.NewOneTimePreKeys(nil, 1); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil SPK = %v, want ErrUsage", err)
	}
	for _, n := range []int{-1, MaxOneTimePreKeys + 1} {
		if _, err := id.NewOneTimePreKeys(spk, n); !errors.Is(err, ErrUsage) {
			t.Fatalf("OTK count %d = %v, want ErrUsage", n, err)
		}
	}
	other, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Another identity's signed prekey is the caller's own mistake, in both
	// functions that take an Identity and a signed prekey together: no record
	// a directory served is in question, which is what ErrInvalidSignature
	// says to a caller.
	if _, err := other.NewOneTimePreKeys(spk, 1); !errors.Is(err, ErrUsage) || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("OTK under another identity = %v, want ErrUsage and not ErrInvalidSignature", err)
	}
	if _, err := NewBundle(other, spk); !errors.Is(err, ErrUsage) || errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("bundle under another identity = %v, want ErrUsage and not ErrInvalidSignature", err)
	}
	if keys, err := id.NewOneTimePreKeys(spk, 0); err != nil || keys == nil || len(keys) != 0 {
		t.Fatalf("no one-time prekeys = %v, %v; want an empty slice and no error", keys, err)
	}
	spk.Zero()
	if _, err := id.NewOneTimePreKeys(spk, 1); !errors.Is(err, ErrZeroed) {
		t.Fatalf("OTK under zeroed SPK = %v, want ErrZeroed", err)
	}
	if _, err := NewBundle(id, spk); !errors.Is(err, ErrZeroed) {
		t.Fatalf("bundle from zeroed SPK = %v, want ErrZeroed", err)
	}
	id.Zero()
	if _, err := id.NewSignedPreKey(valid); !errors.Is(err, ErrZeroed) {
		t.Fatalf("SPK from zeroed identity = %v, want ErrZeroed", err)
	}
}

func TestStrictEd25519VerificationRejectsNonCanonicalR(t *testing.T) {
	t.Parallel()
	// The second case is vector 9 from novifinancial/ed25519-speccheck at
	// 65519336fda78a3d016e947df6d82848aca0c9da (cases.json SHA-256
	// 08e47a36d9aead288664930505584f353fff113ab854f2800db1e4f5b3540450).
	// It distinguishes RFC 8032 behavior from ZIP-215-style acceptance. The
	// first case is Project Wycheproof ed25519_test.json tcId 55 and pins a
	// malformed R encoding under an ordinary public key.
	tests := []struct {
		name      string
		publicKey string
		message   string
		signature string
	}{
		{
			name:      "Wycheproof tcId 55",
			publicKey: "7d4d0e7f6153a69b6242b522abbee685fda4420f8834b108c3bdae369ef549fa",
			message:   "313233343030",
			signature: "657c1492402ab5ce03e2c3a7f0384d051b9cf3570f1207fc78c1bcc98c289c2be5241a345c7b5428054c74b7c382fa10d4a5f1e8f8b79a71d3fdea2254f1ff0e",
		},
		{
			name:      "speccheck vector 9",
			publicKey: "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
			message:   "9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
			signature: "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			publicKey := mustHex(t, test.publicKey)
			message := mustHex(t, test.message)
			signature := mustHex(t, test.signature)
			if verifyEd25519Strict(ed25519.PublicKey(publicKey), message, signature) {
				t.Fatal("strict Ed25519 verification accepted a non-canonical R encoding")
			}
		})
	}
}

func TestVerifiedAccessorsAndMarshalersFailClosed(t *testing.T) {
	t.Parallel()
	var bundle *VerifiedBundle
	var otk *VerifiedOneTimePreKey
	if bundle.PartyID() != "" || bundle.IdentityKey() != (PublicIdentity{}) || bundle.SignedPreKeyID() != (SignedPreKeyID{}) || otk.ID() != (OneTimePreKeyID{}) {
		t.Fatal("nil verified accessors returned non-zero values")
	}
	if _, err := (*Bundle)(nil).Marshal(); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil bundle Marshal = %v, want ErrUsage", err)
	}
	empty := new(OneTimePreKey)
	if _, err := empty.Marshal(); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero OTK Marshal = %v, want ErrUsage", err)
	}
	var nilRecord *OneTimePreKey
	if _, err := nilRecord.Marshal(); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil OTK Marshal = %v, want ErrUsage", err)
	}
	if _, err := nilRecord.Verify(nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil OTK Verify = %v, want ErrUsage", err)
	}
	if got := nilRecord.Digest(); got != (OneTimePreKeyDigest{}) {
		t.Fatalf("nil OTK Digest = %s, want zero", got)
	}
	if _, err := (*InitialMessage)(nil).Marshal(); !errors.Is(err, ErrUsage) {
		t.Fatalf("nil message Marshal = %v, want ErrUsage", err)
	}
}

func TestBundleVerificationRejectsInvalidPolicyAndFutureTimestamp(t *testing.T) {
	t.Parallel()
	f := newProtocolFixture(t)
	base := VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	}
	tests := []VerifyOptions{
		{},
		{Context: base.Context, ExpectedPartyID: base.ExpectedPartyID, ExpectedIdentity: base.ExpectedIdentity},
		{Context: base.Context, ExpectedPartyID: base.ExpectedPartyID, ExpectedIdentity: base.ExpectedIdentity, Now: base.Now, MaxAge: -1},
		{Context: base.Context, ExpectedPartyID: base.ExpectedPartyID, ExpectedIdentity: base.ExpectedIdentity, Now: base.Now, MaxAge: base.MaxAge, MaxFutureSkew: -1},
	}
	for i, opts := range tests {
		if _, err := f.bundle.Verify(opts); err == nil {
			t.Errorf("invalid VerifyOptions %d succeeded", i)
		}
	}
	future := *f.bundle
	future.Timestamp = base.Now.Add(2 * time.Minute)
	if _, err := future.Verify(base); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("future bundle = %v, want ErrInvalidMessage", err)
	}
	expired := *f.bundle
	expired.Timestamp = base.Now.Add(-2 * time.Hour)
	if _, err := expired.Verify(base); !errors.Is(err, ErrStaleBundle) {
		t.Fatalf("expired bundle = %v, want ErrStaleBundle", err)
	}
}

func TestVerifiedBundleTimestampAndRollbackFloor(t *testing.T) {
	t.Parallel()
	f := newProtocolFixture(t)
	opts := VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	}
	verified, err := f.bundle.Verify(opts)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Unix(f.bundle.Timestamp.Unix(), 0).UTC()
	if got := verified.Timestamp(); !got.Equal(want) || got.Location() != time.UTC || got.Nanosecond() != 0 {
		t.Fatalf("Timestamp = %v, want canonical %v", got, want)
	}
	if got := (*VerifiedBundle)(nil).Timestamp(); !got.IsZero() {
		t.Fatalf("nil Timestamp = %v, want zero", got)
	}

	opts.MinTimestamp = want.Add(time.Second)
	if _, err := f.bundle.Verify(opts); !errors.Is(err, ErrStaleBundle) || errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("rollback-floor rejection = %v, want only ErrStaleBundle", err)
	}
	opts.MinTimestamp = time.Time{}
	if _, err := f.bundle.Verify(opts); err != nil {
		t.Fatalf("zero MinTimestamp did not disable rollback floor: %v", err)
	}
}

func TestPersistenceRejectsEveryPublicPrivateMismatch(t *testing.T) {
	t.Parallel()
	f := newProtocolFixture(t)
	spkPrivate, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	spkPublic, spkSig := f.spk.Public()
	baseSPK := SignedPreKeyRestoreParams{
		SignParams: f.spk.Params(), ExpectedX25519Public: spkPublic,
		X25519Private: spkPrivate, Signature: spkSig, ExpectedID: f.spk.ID(),
	}
	spkCases := []func(*SignedPreKeyRestoreParams){
		func(p *SignedPreKeyRestoreParams) { p.X25519Private[1] ^= 1 },
		func(p *SignedPreKeyRestoreParams) { p.ExpectedX25519Public[0] ^= 1 },
		func(p *SignedPreKeyRestoreParams) { p.Signature[0] ^= 1 },
		func(p *SignedPreKeyRestoreParams) { p.ExpectedID = SignedPreKeyID{value: strings.Repeat("0", 32)} },
		func(p *SignedPreKeyRestoreParams) { p.X25519Private = [32]byte{} },
	}
	for i, mutate := range spkCases {
		candidate := baseSPK
		candidate.Signature = append([]byte(nil), baseSPK.Signature...)
		mutate(&candidate)
		if _, err := f.b.SignedPreKeyFromPrivate(candidate); err == nil {
			t.Errorf("corrupt SPK restore %d succeeded", i)
		}
	}

	xPrivate, seed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	baseOTK := OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: spkPublic, ID: record.ID,
		ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
		X25519Private: xPrivate, MLKEMSeed: seed, Signature: record.Signature,
	}
	otkCases := []func(*OneTimePreKeyRestoreParams){
		func(p *OneTimePreKeyRestoreParams) { p.X25519Private[1] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.ExpectedX25519Public[0] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.MLKEMSeed[0] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.ExpectedMLKEMPublic[0] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.Signature[0] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.ID = OneTimePreKeyID{value: "different"} },
		func(p *OneTimePreKeyRestoreParams) { p.SignedPreKeyPublic[0] ^= 1 },
		func(p *OneTimePreKeyRestoreParams) { p.X25519Private = [32]byte{} },
	}
	for i, mutate := range otkCases {
		candidate := baseOTK
		candidate.MLKEMSeed = append([]byte(nil), baseOTK.MLKEMSeed...)
		candidate.Signature = append([]byte(nil), baseOTK.Signature...)
		mutate(&candidate)
		if _, err := f.b.OneTimePreKeyFromPrivate(candidate); err == nil {
			t.Errorf("corrupt OTK restore %d succeeded", i)
		}
	}
}

func TestIdentityPrivateCopiesAndZeroes(t *testing.T) {
	t.Parallel()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	private, err := id.Private()
	if err != nil {
		t.Fatal(err)
	}
	if len(private) != identityPrivateSize {
		t.Fatalf("private key length = %d", len(private))
	}
	private[0] ^= 1
	if id.Public() == (PublicIdentity{}) {
		t.Fatal("mutating exported private copy changed identity")
	}
	id.Zero()
	if _, err := id.Private(); !errors.Is(err, ErrZeroed) {
		t.Fatalf("Private after Zero = %v, want ErrZeroed", err)
	}
	if id.Public() != (PublicIdentity{}) {
		t.Fatal("Public after Zero is non-zero")
	}
}

func TestIdentityFromPrivateRefusesEachKeyWithTheDocumentedError(t *testing.T) {
	t.Parallel()
	made, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer made.Zero()
	valid, err := made.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer valid.Zero()
	expected := made.Public()
	corrupt := append(IdentityPrivateKey(nil), valid...)
	corrupt[0] ^= 1
	sentinels := []error{ErrUsage, ErrInvalidKey, ErrKeyMismatch, ErrZeroed}
	for _, c := range []struct {
		name string
		key  IdentityPrivateKey
		want error
	}{
		{"a nil key", nil, ErrUsage},
		{"an empty key", IdentityPrivateKey{}, ErrInvalidKey},
		{"a key one byte short", valid[:identityPrivateSize-1], ErrInvalidKey},
		{"a key with one byte more", append(append(IdentityPrivateKey(nil), valid...), 0), ErrInvalidKey},
		{"a changed ML-DSA seed", corrupt, ErrKeyMismatch},
	} {
		id, err := IdentityFromPrivate(c.key, expected)
		if id != nil || !errors.Is(err, c.want) {
			t.Errorf("IdentityFromPrivate of %s = %v, %v; want nil and an error matching %v", c.name, id, err, c.want)
			continue
		}
		for _, other := range sentinels {
			if other != c.want && errors.Is(err, other) {
				t.Errorf("IdentityFromPrivate of %s = %v, which also matches %v", c.name, err, other)
			}
		}
	}
	id, err := IdentityFromPrivate(valid, expected)
	if err != nil {
		t.Fatalf("IdentityFromPrivate of a valid key = %v", err)
	}
	id.Zero()
}

// A timestamp is signed as its whole second, and the first second of the
// year 1 is the second of the zero time. A time within that second that is
// not the zero time is refused as the caller's mistake by every call that
// signs or restores a signed prekey, with an error that names that second
// and does not call the time zero; the zero time itself is refused as zero,
// and the next second is signed.
func TestTimestampWithinTheFirstSecondOfTheYear1IsRefusedForThatSecond(t *testing.T) {
	t.Parallel()
	f := newProtocolFixture(t)
	spkRestore, otkRestore := restoreFixture(t, f)
	refuse := map[string]func(time.Time) error{
		"NewSignedPreKey": func(at time.Time) error {
			spk, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: at})
			if spk != nil {
				spk.Zero()
			}
			return err
		},
		"SignedPreKeyFromPrivate": func(at time.Time) error {
			restore := spkRestore
			restore.SignParams.Timestamp = at
			spk, err := f.b.SignedPreKeyFromPrivate(restore)
			if spk != nil {
				spk.Zero()
			}
			return err
		},
		"OneTimePreKeyFromPrivate": func(at time.Time) error {
			restore := otkRestore
			restore.SignParams.Timestamp = at
			otk, err := f.b.OneTimePreKeyFromPrivate(restore)
			if otk != nil {
				otk.Zero()
			}
			return err
		},
	}
	within := map[string]time.Time{
		"one nanosecond into the year 1":     time.Time{}.Add(time.Nanosecond),
		"half a second into the year 1":      time.Time{}.Add(time.Second / 2),
		"the last nanosecond of that second": time.Time{}.Add(time.Second - time.Nanosecond),
		"half a second in, in another zone":  time.Time{}.Add(time.Second / 2).In(time.FixedZone("east", 3600)),
	}
	for call, run := range refuse {
		for name, at := range within {
			err := run(at)
			if !errors.Is(err, ErrUsage) {
				t.Errorf("%s with a timestamp %s: %v, want an error matching ErrUsage", call, name, err)
				continue
			}
			if message := err.Error(); strings.Contains(message, "zero") || !strings.Contains(message, "first second of the year 1") {
				t.Errorf("%s with a timestamp %s: the error reads %q; want it to name the first second of the year 1 and not to say zero", call, name, message)
			}
		}
		if err := run(time.Time{}); !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "must not be zero") {
			t.Errorf("%s with the zero time: %v, want an error matching ErrUsage that says the timestamp must not be zero", call, err)
		}
	}
	spk, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Time{}.Add(time.Second)})
	if err != nil {
		t.Fatalf("NewSignedPreKey for the second after the first of the year 1: %v", err)
	}
	spk.Zero()
}

func TestIdentityZeroScrubsPrivateBytes(t *testing.T) {
	t.Parallel()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	mlSeed := id.state.mlDSASeed[:]
	edSeed := id.state.edSeed[:]
	backing := id.state.edPriv[:]
	scalar := id.state.x25519[:]
	if isAllZero(scalar) {
		t.Fatal("a new Identity holds an all-zero X25519 scalar")
	}
	id.Zero()
	if !isAllZero(mlSeed) || !isAllZero(edSeed) || !isAllZero(backing) {
		t.Fatal("Identity.Zero left signing-key bytes in an owned backing array")
	}
	if !isAllZero(scalar) {
		t.Fatal("Identity.Zero left the X25519 scalar of the key in memory")
	}
}

// An Identity keeps its independent X25519 scalar across persistence.
func TestIdentityKeepsTheX25519ScalarOfItsKey(t *testing.T) {
	made, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer made.Zero()
	private, err := made.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer zero(private)
	restored, err := IdentityFromPrivate(private, made.Public())
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Zero()
	want := private[64:96]
	for name, id := range map[string]*Identity{"NewIdentity": made, "IdentityFromPrivate": restored} {
		var got [32]byte
		if err := id.copyX25519(&got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:], want) {
			t.Errorf("the Identity %s returned keeps an X25519 scalar other than its key's", name)
		}
	}
}

func TestIdentityConcurrentWithZero(t *testing.T) {
	t.Parallel()
	for iteration := 0; iteration < 100; iteration++ {
		id, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		errs := make(chan error, 8)
		var wg sync.WaitGroup
		for worker := 0; worker < cap(errs); worker++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for n := 0; n < 100; n++ {
					_ = id.Public()
					private, err := id.Private()
					if err == nil {
						zero(private)
						continue
					}
					if !errors.Is(err, ErrZeroed) {
						errs <- err
						return
					}
				}
			}()
		}
		close(start)
		id.Zero()
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent identity operation = %v", err)
		}
		if id.Public() != (PublicIdentity{}) {
			t.Fatal("Public after concurrent Zero is non-zero")
		}
	}
}
