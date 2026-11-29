// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

// Section 7 of the specification lists the small-order X25519 values an
// implementation refuses, and says what a canonical value is. The list is
// the canonical entries of the table the code refuses by, no more and no
// fewer, each is refused as a small-order key, and every other entry of the
// table is refused as not canonical.
func TestSpecificationListsTheSmallOrderValuesTheCodeRefuses(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	_, section, found := strings.Cut(spec, "## 7. Key agreement and KDF")
	if !found {
		t.Fatal("SPEC.md has no section 7")
	}
	section, _, _ = strings.Cut(section, "## 8. ")
	var listed []string
	for _, row := range regexp.MustCompile(`((?:[0-9a-f]{8} ){7}[0-9a-f]{8})`).FindAllString(section, -1) {
		listed = append(listed, strings.ReplaceAll(row, " ", ""))
	}

	canonical := 0
	for _, point := range lowOrderPoints {
		encoded := hex.EncodeToString(point[:])
		err := rejectSmallOrderCanonical(point[:])
		stated := false
		for _, value := range listed {
			stated = stated || value == encoded
		}
		switch {
		case errors.Is(err, ErrSmallOrderKey):
			canonical++
			if !stated {
				t.Errorf("section 7 does not list the small-order value %s", encoded)
			}
		case errors.Is(err, ErrInvalidKey):
			if stated {
				t.Errorf("section 7 lists %s as a small-order value, and it is refused as not canonical", encoded)
			}
		default:
			t.Errorf("the value %s is refused with %v", encoded, err)
		}
	}
	if len(listed) != canonical {
		t.Errorf("section 7 lists %d values of 32 bytes, and %d canonical small-order values are refused", len(listed), canonical)
	}
	for _, value := range listed {
		raw, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := rejectSmallOrderCanonical(raw); !errors.Is(err, ErrSmallOrderKey) {
			t.Errorf("the value %s that section 7 lists is refused with %v, want ErrSmallOrderKey", value, err)
		}
	}
	checkStatedNumbers(t, "SPEC.md section 7", section, []statedNumber{
		{`There are (\w+), and each is refused`, []string{map[int]string{5: "five"}[canonical]}},
	})

	// Canonical: bit 255 clear and below p. One above p - 1, and the base
	// point with bit 255 set, are refused as not canonical.
	if !strings.Contains(section, "have bit 255 clear and `u < p`, where `p = 2^255 - 19`.") {
		t.Error("section 7 does not say that a canonical value has bit 255 clear and u < p, with p = 2^255 - 19")
	}
	p := make([]byte, 32)
	for i := range p {
		p[i] = 0xff
	}
	p[0], p[31] = 0xed, 0x7f
	high := basepoint()
	high[31] |= 0x80
	for name, value := range map[string][]byte{"u = p": p, "u = 9 with bit 255 set": high} {
		if err := rejectSmallOrderCanonical(value); !errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrSmallOrderKey) {
			t.Errorf("%s is refused with %v, want ErrInvalidKey", name, err)
		}
	}
	if err := rejectSmallOrderCanonical(basepoint()); err != nil {
		t.Errorf("the base point is refused: %v", err)
	}
}

// Section 4 of the specification says on which side of each timestamp bound
// the bound itself lies, and Verify puts it there: a timestamp exactly the
// maximum age before the verification time, exactly the allowed skew after
// it, or equal to the rollback floor is accepted, and one nanosecond past
// either of the first two is refused.
func TestSpecificationStatesTheTimestampBoundsAsInclusive(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	for _, sentence := range []string{
		"The age and skew bounds are inclusive and exact to the nanosecond of the verification time: " +
			"a timestamp exactly the maximum age before that time, or exactly the allowed skew after it, is accepted, " +
			"and one nanosecond further is refused.",
		"The rollback floor is compared in whole seconds, and a timestamp equal to the floor is accepted.",
	} {
		if !strings.Contains(spec, sentence) {
			t.Errorf("section 4 does not say: %s", sentence)
		}
	}

	f := newProtocolFixture(t)
	verify := func(now time.Time) error {
		_, err := f.bundle.Verify(VerifyOptions{
			Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
			Now: now, MaxAge: time.Hour, MaxFutureSkew: time.Minute, MinTimestamp: f.now,
		})
		return err
	}
	if err := verify(f.now.Add(time.Hour)); err != nil {
		t.Errorf("a timestamp exactly the maximum age before the verification time, and equal to the floor: %v", err)
	}
	if err := verify(f.now.Add(time.Hour + time.Nanosecond)); !errors.Is(err, ErrStaleBundle) {
		t.Errorf("a timestamp one nanosecond older than the maximum age = %v, want ErrStaleBundle", err)
	}
	if err := verify(f.now.Add(-time.Minute)); err != nil {
		t.Errorf("a timestamp exactly the allowed skew after the verification time: %v", err)
	}
	if err := verify(f.now.Add(-time.Minute - time.Nanosecond)); !errors.Is(err, ErrInvalidMessage) {
		t.Errorf("a timestamp one nanosecond further ahead than the allowed skew = %v, want ErrInvalidMessage", err)
	}
}

// Section 9 of the specification gives the size of the associated data of a
// record sealed with an empty CallerAAD, and section 16 the encoding of the
// count of records in a replenishment batch, once in the formula and once
// for the batch of no records. The size is the one the Session computes,
// and the two encodings of the count are the same one, of eight bytes.
func TestSpecificationStatesTheEmptyAADSizeAndTheBatchCountEncoding(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	sA, sB, _ := newProtocolFixture(t).sessions(t)
	defer sA.Zero()
	defer sB.Zero()
	effective, err := sA.effectiveAAD(nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := sA.effectiveAAD([]byte{})
	if err != nil || len(empty) != len(effective) {
		t.Fatalf("an empty CallerAAD gives %d bytes and an absent one %d: %v", len(empty), len(effective), err)
	}
	stated := regexp.MustCompile("`AAD\\(TH, \"\"\\)`, which is (\\d+) bytes, `uint32be\\((\\d+)\\)`, `TH` and `uint32be\\(0\\)`").FindStringSubmatch(spec)
	if stated == nil {
		t.Fatal("section 9 does not give the size of the associated data for an empty CallerAAD in the form this test reads")
	}
	if want := strconv.Itoa(len(effective)); stated[1] != want {
		t.Errorf("section 9 says the associated data for an empty CallerAAD is %s bytes, and the Session computes %s", stated[1], want)
	}
	if want := strconv.Itoa(len(effective) - 8); stated[2] != want {
		t.Errorf("section 9 frames a transcript hash of %s bytes, and the Session frames one of %s", stated[2], want)
	}

	formula := regexp.MustCompile(`(uint\d+be)\(n\) \|\| OTKDigest_1`).FindStringSubmatch(spec)
	none := regexp.MustCompile("with `n = 0` the hashed bytes end at `(uint\\d+be)\\(0\\)`").FindStringSubmatch(spec)
	if formula == nil || none == nil {
		t.Fatal("section 16 does not give the count of a replenishment batch, or the batch of no records, in the form this test reads")
	}
	if formula[1] != "uint64be" || none[1] != formula[1] {
		t.Errorf("section 16 writes the count of a batch as %s(n) and that of the batch of no records as %s(0), want uint64be in both", formula[1], none[1])
	}
}

// Section 4 of the specification: the timestamp is signed and sent as a
// signed number in two's complement, and the one number that cannot be
// signed, the second of the zero time, is refused in a bundle as malformed,
// whatever the verifier's clock, and never as the caller's mistake.
func TestBundleTimestampOfTheZeroTimeIsRefusedAsMalformed(t *testing.T) {
	f := newProtocolFixture(t)
	zero := time.Time{}.Unix()
	if zero != -62135596800 {
		t.Fatalf("the zero time is the Unix second %d", zero)
	}
	if !strings.Contains(foldDocument(t, "SPEC.md"), "One number cannot be signed, -62135596800,") {
		t.Error("section 4 does not name the second that cannot be signed")
	}

	// A time before 1970 is carried with the top bit set.
	early, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(-2, 0)})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := NewBundle(f.b, early)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint64(wire[len(wire)-8:]); got != 0xfffffffffffffffe {
		t.Fatalf("the second -2 is carried as %#x, want its two's complement", got)
	}
	if _, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(zero, 0)}); !errors.Is(err, ErrUsage) {
		t.Fatalf("signing for the zero time = %v, want ErrUsage", err)
	}

	// The same bundle with the zero time on the wire, for a verifier whose
	// clock makes that second fresh and for one with an ordinary clock.
	binary.BigEndian.PutUint64(wire[len(wire)-8:], uint64(zero))
	decoded, err := UnmarshalBundle(wire)
	if err != nil {
		t.Fatalf("a decoder takes every timestamp: %v", err)
	}
	for name, now := range map[string]time.Time{"a clock in the year 1": time.Unix(zero+5, 0), "an ordinary clock": f.now} {
		verified, err := decoded.Verify(VerifyOptions{
			Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(), Now: now, MaxAge: time.Hour,
		})
		if !errors.Is(err, ErrInvalidMessage) || errors.Is(err, ErrUsage) || errors.Is(err, ErrStaleBundle) || verified != nil {
			t.Errorf("Verify of a bundle with the zero time, with %s = %v, %v; want ErrInvalidMessage only", name, verified, err)
		}
	}
	// The second after it is an ordinary old timestamp.
	binary.BigEndian.PutUint64(wire[len(wire)-8:], uint64(zero+1))
	decoded, err = UnmarshalBundle(wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decoded.Verify(VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(), Now: f.now, MaxAge: time.Hour,
	}); !errors.Is(err, ErrStaleBundle) {
		t.Errorf("Verify of a bundle of the second after the zero time = %v, want ErrStaleBundle", err)
	}
}

// Section 17 of the specification lists the eight Ed25519 points of small
// order with the order of each, and says what a canonical encoding and a
// valid identity key are. The list is the table the code refuses by, entry
// for entry, each entry is a canonically encoded point of the order the
// document gives, and each is refused as an identity key, the identity
// point included, which multiplying by L alone would let through.
func TestSpecificationListsTheSmallOrderPointsRefusedAsKeys(t *testing.T) {
	raw, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(raw), "\n## 17. ")
	if !found {
		t.Fatal("SPEC.md has no section 17")
	}
	section, _, _ = strings.Cut(section, "\n## 18. ")
	rows := regexp.MustCompile(`(?m)^order (\d)   ((?:[0-9a-f]{8} ){7}[0-9a-f]{8})$`).FindAllStringSubmatch(section, -1)
	if len(rows) != len(lowOrderEd25519) {
		t.Fatalf("section 17 lists %d points of small order, and the code refuses %d", len(rows), len(lowOrderEd25519))
	}
	identity := edwards25519.NewIdentityPoint()
	for i, row := range rows {
		encoded, err := hex.DecodeString(strings.ReplaceAll(row[2], " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(encoded, lowOrderEd25519[i][:]) {
			t.Errorf("row %d of section 17 is %x, and the code refuses %x there", i+1, encoded, lowOrderEd25519[i])
			continue
		}
		point, err := new(edwards25519.Point).SetBytes(encoded)
		if err != nil || !bytes.Equal(point.Bytes(), encoded) {
			t.Errorf("%x is not a canonically encoded point: %v", encoded, err)
			continue
		}
		// The order is the smallest of 1, 2, 4 and 8 that takes the point
		// to the identity.
		order, multiple := 1, new(edwards25519.Point).Set(point)
		for multiple.Equal(identity) != 1 && order < 8 {
			multiple.Add(multiple, multiple)
			order *= 2
		}
		if multiple.Equal(identity) != 1 || strconv.Itoa(order) != row[1] {
			t.Errorf("section 17 gives %x the order %s, and it has the order %d", encoded, row[1], order)
		}
		if err := validateIdentityKey([32]byte(encoded)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("the point %x of order %d as an identity key = %v, want ErrInvalidKey", encoded, order, err)
		}
	}
	if !inPrimeOrderSubgroup(identity) {
		t.Error("multiplying the identity point by L does not give the identity point")
	}

	folded := strings.Join(strings.Fields(section), " ")
	for _, sentence := range []string{
		"An Ed25519 identity component `A` is accepted only if it is canonically encoded and is a point of order exactly `L`: `[L]A` is the identity point and `A` is not.",
		"the y-coordinate, the low 255 bits read as a little-endian number, is below `p`; and an encoding with `x = 0` and the sign bit, bit 255, set is refused.",
		"`2^252 + 27742317777372353535851937790883648493`",
	} {
		if !strings.Contains(folded, sentence) {
			t.Errorf("section 17 does not say: %s", sentence)
		}
	}
	// L as the document writes it is the order the tests compute with.
	stated, ok := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	if !ok || stated.Add(stated, new(big.Int).Lsh(big.NewInt(1), 252)).Cmp(groupOrder) != 0 {
		t.Error("2^252 + 27742317777372353535851937790883648493 is not the group order")
	}
	// The two conditions of a canonical encoding, each on bytes that
	// decode to a point of the curve: y = p + 1, which decodes as y = 1,
	// and x = 0 with the sign bit set, the encoding of y = 1 with bit 255.
	var highY, signedZero [32]byte
	for i := range highY {
		highY[i] = 0xff
	}
	highY[0], highY[31] = 0xee, 0x7f
	signedZero[0], signedZero[31] = 0x01, 0x80
	for name, key := range map[string][32]byte{"y = p + 1": highY, "x = 0 with the sign bit set": signedZero} {
		if _, err := new(edwards25519.Point).SetBytes(key[:]); err != nil {
			t.Fatalf("%s does not decode at all: %v", name, err)
		}
		if err := validateIdentityKey(key); !errors.Is(err, ErrInvalidKey) || !strings.Contains(err.Error(), "non-canonical") {
			t.Errorf("a key with %s = %v, want ErrInvalidKey for an encoding that is not canonical", name, err)
		}
	}
}

// Section 4 of the specification gives the order of a bundle's refusals and
// the error of each, and says which MinTimestamp disables the rollback
// floor. A bundle that is at fault in every way is refused for the first
// fault of that order, and for the next one once that is put right.
func TestSpecificationStatesTheOrderAndErrorOfEachBundleRefusal(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	for _, sentence := range []string{
		"Then come a party and then an identity that is not the expected one (`ErrKeyMismatch`); " +
			"the unset timestamp above and then a timestamp further in the future than the allowed skew (`ErrInvalidMessage`); " +
			"excessive age and then a timestamp below the rollback floor (`ErrStaleBundle`); " +
			"an `SPK_B.public` that is not canonically encoded (`ErrInvalidKey`) or is of small order (`ErrSmallOrderKey`, section 7); " +
			"and an invalid signature, a signature that is not 4691 bytes among them (`ErrInvalidSignature`).",
		"The rollback floor is disabled by an unset `MinTimestamp`, the instant whose number of seconds is -62135596800 " +
			"and whose fraction of a second is zero, in whatever time zone it is written. " +
			"It is not disabled by that second with a fraction, nor by the time 1970-01-01T00:00:00Z: each is a floor like any other.",
		"Timestamp is canonicalized to a whole UTC second by floor: a fraction of a second is dropped toward the earlier second, before 1970 as after it,",
		"is the caller's mistake (`ErrUsage`) and is reported before the bundle is looked at. Then come a party",
		"A `MinTimestamp` with a fraction of a second is floored to its whole second, as Timestamp is: " +
			"toward the earlier second, before 1970 as after it.",
	} {
		if !strings.Contains(spec, sentence) {
			t.Errorf("section 4 does not say: %s", sentence)
		}
	}

	f := newProtocolFixture(t)
	other, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	var notCanonical, smallOrder [32]byte
	for i := range notCanonical {
		notCanonical[i] = 0xff
	}
	signed := f.bundle.Timestamp
	badSignature := bytes.Repeat([]byte{0x01}, len(f.bundle.Signature))
	// Every fault at once. Each step puts right the fault the step before
	// was refused for, and the time of the bundle moves through the four
	// ways a timestamp is refused while a floor above all of them stands.
	bundle := Bundle{PartyID: "mallory", IdentityKey: other.Public(), SignedPreKey: notCanonical, Signature: badSignature, Timestamp: time.Time{}}
	opts := VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: signed.Add(time.Minute), MaxAge: time.Hour, MaxFutureSkew: time.Minute, MinTimestamp: signed.Add(24 * time.Hour),
	}
	for _, step := range []struct {
		mend func()
		want error
		text string
	}{
		{func() {}, ErrKeyMismatch, "bundle party does not match"},
		{func() { bundle.PartyID = "bob" }, ErrKeyMismatch, "bundle identity does not match"},
		{func() { bundle.IdentityKey = f.b.Public() }, ErrInvalidMessage, "zero time"},
		{func() { bundle.Timestamp = opts.Now.Add(time.Minute + time.Second) }, ErrInvalidMessage, "too far in the future"},
		{func() { bundle.Timestamp = opts.Now.Add(-time.Hour - time.Second) }, ErrStaleBundle, "maximum age"},
		{func() { bundle.Timestamp = signed }, ErrStaleBundle, "rollback floor"},
		{func() { opts.MinTimestamp = time.Time{} }, ErrInvalidKey, "non-canonical"},
		{func() { bundle.SignedPreKey = smallOrder }, ErrSmallOrderKey, ""},
		{func() { bundle.SignedPreKey = f.bundle.SignedPreKey }, ErrInvalidSignature, ""},
		{func() { bundle.Signature = badSignature[:len(badSignature)-1] }, ErrInvalidSignature, fmt.Sprintf("signature is %d bytes", SignatureSize-1)},
	} {
		step.mend()
		verified, err := bundle.Verify(opts)
		if !errors.Is(err, step.want) || !strings.Contains(err.Error(), step.text) || verified != nil {
			t.Fatalf("Verify = %v, %v; want an error matching %q that says %q", verified != nil, err, step.want, step.text)
		}
		for _, later := range []error{ErrKeyMismatch, ErrInvalidMessage, ErrStaleBundle, ErrInvalidKey, ErrSmallOrderKey, ErrInvalidSignature, ErrUsage} {
			if later != step.want && errors.Is(err, later) && !errors.Is(step.want, later) {
				t.Errorf("the error %v also matches %q", err, later)
			}
		}
	}
	bundle.Signature = f.bundle.Signature
	if _, err := bundle.Verify(opts); err != nil {
		t.Fatalf("the bundle with every fault put right: %v", err)
	}

	// What the caller supplies wrongly is reported before any of that.
	bundle.PartyID = "mallory"
	for name, alter := range map[string]func(*VerifyOptions){
		"no verification time":    func(o *VerifyOptions) { o.Now = time.Time{} },
		"a maximum age of zero":   func(o *VerifyOptions) { o.MaxAge = 0 },
		"a negative skew":         func(o *VerifyOptions) { o.MaxFutureSkew = -1 },
		"an unusable trusted key": func(o *VerifyOptions) { o.ExpectedIdentity = PublicIdentity{1} },
	} {
		wrong := opts
		alter(&wrong)
		if _, err := bundle.Verify(wrong); !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) {
			t.Errorf("Verify of a bundle of another party with %s = %v, want ErrUsage", name, err)
		}
	}

	// The floor at 1970-01-01T00:00:00Z is a floor: a bundle signed for the
	// second before it is refused under it and accepted under the unset one.
	params := SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(-1, 0)}
	spk, err := f.b.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	before1970, err := NewBundle(f.b, spk)
	if err != nil {
		t.Fatal(err)
	}
	early := VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: time.Unix(0, 0), MaxAge: time.Hour, MinTimestamp: time.Unix(0, 0),
	}
	if _, err := before1970.Verify(early); !errors.Is(err, ErrStaleBundle) {
		t.Errorf("a bundle of 1969 under a floor at the first second of 1970 = %v, want ErrStaleBundle", err)
	}
	early.MinTimestamp = time.Time{}
	if _, err := before1970.Verify(early); err != nil {
		t.Errorf("a bundle of 1969 with no floor: %v", err)
	}
	// A floor half a second before 1970 is the second -1, the bundle's own,
	// and not the second 0 that a fraction dropped toward zero would give.
	early.MinTimestamp = time.Unix(-1, 500_000_000)
	if _, err := before1970.Verify(early); err != nil {
		t.Errorf("a bundle of the second -1 under a floor half a second before 1970: %v, want it accepted", err)
	}
	early.MinTimestamp = time.Unix(0, 500_000_000)
	if _, err := before1970.Verify(early); !errors.Is(err, ErrStaleBundle) {
		t.Errorf("a bundle of the second -1 under a floor half a second after 1970 = %v, want ErrStaleBundle", err)
	}
	// The unset floor is one instant. The same second with a fraction is a
	// floor, which a bundle signed for the second before it is below, and
	// the instant written in another time zone is the unset floor still.
	// This package signs no second before the year 1, so that bundle is
	// signed as a signer that applies no rule to the year would sign it.
	params.Timestamp = time.Time{}.Add(-time.Second)
	_, _, beforeYear1 := signedForSecond(t, f.b, params.Timestamp.Unix())
	early.Now = params.Timestamp
	early.MinTimestamp = time.Time{}.Add(time.Nanosecond)
	if _, err := beforeYear1.Verify(early); !errors.Is(err, ErrStaleBundle) {
		t.Errorf("a bundle of the second before the year 1 under a floor one nanosecond into that year = %v, want ErrStaleBundle", err)
	}
	for name, unset := range map[string]time.Time{"the zero time": {}, "the zero time in another zone": time.Time{}.In(time.FixedZone("east", 3600))} {
		early.MinTimestamp = unset
		if _, err := beforeYear1.Verify(early); err != nil {
			t.Errorf("a bundle of the second before the year 1 with %s as the floor: %v", name, err)
		}
	}

	// A fraction of a second is dropped toward the earlier second, before
	// 1970 as well: half a second before 1970 is signed as the second -1.
	params.Timestamp = time.Unix(-1, 500_000_000)
	floored, err := f.b.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer floored.Zero()
	if got := floored.Params().Timestamp; !got.Equal(time.Unix(-1, 0)) {
		t.Errorf("a timestamp half a second before 1970 is signed as %d s, want -1", got.Unix())
	}
}

// Section 5 of the specification gives the order of a one-time prekey's
// refusals and the error of each. A record that is at fault in every way is
// refused for the first fault of that order, and for the next one once that
// is put right.
func TestSpecificationStatesTheOrderAndErrorOfEachOneTimePreKeyRefusal(t *testing.T) {
	const sentence = "Verification refuses, in this order, the first that applies deciding the error: " +
		"an `OTKID` or `SPKID` that is not canonical (section 3) (`ErrInvalidMessage`); " +
		"an `SPKID` that is not that of the verified bundle's epoch (`ErrKeyMismatch`); " +
		"an `OTK_B.public` that is not canonically encoded (`ErrInvalidKey`) or is of small order (`ErrSmallOrderKey`, section 7); " +
		"an `MLKEM_OTK_B.public` that fails the input check FIPS 203 section 7.2 requires of an encapsulation key, " +
		"its length and every coefficient below `q` (`ErrInvalidKey`); " +
		"and a composite signature that is not 4691 bytes or does not verify (`ErrInvalidSignature`)."
	if !strings.Contains(foldDocument(t, "SPEC.md"), sentence) {
		t.Errorf("section 5 does not say: %s", sentence)
	}

	f := newProtocolFixture(t)
	genuine := f.otk.Public()
	otherEpoch, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	defer otherEpoch.Zero()
	var notCanonical, smallOrder X25519PublicKey
	for i := range notCanonical {
		notCanonical[i] = 0xff
	}
	// The first coefficient of an encoded encapsulation key is its first 12
	// bits, little-endian: all of them set is 4095, which is not below q =
	// 3329.
	outOfRange := genuine.MLKEM
	outOfRange[0], outOfRange[1] = 0xff, outOfRange[1]|0x0f
	badSignature := bytes.Repeat([]byte{0x01}, len(genuine.Signature))
	// Every fault at once; each step puts right the fault the step before
	// was refused for.
	record := OneTimePreKey{SignedPreKeyID: otherEpoch.ID(), X25519: notCanonical, MLKEM: outOfRange, Signature: badSignature[:len(badSignature)-1]}
	for _, step := range []struct {
		mend func()
		want error
		text string
	}{
		{func() {}, ErrInvalidMessage, "non-canonical prekey identifier"},
		{func() { record.ID = genuine.ID }, ErrKeyMismatch, "another signed-prekey epoch"},
		{func() { record.SignedPreKeyID = genuine.SignedPreKeyID }, ErrInvalidKey, "non-canonical"},
		{func() { record.X25519 = smallOrder }, ErrSmallOrderKey, ""},
		{func() { record.X25519 = genuine.X25519 }, ErrInvalidKey, "ML-KEM-1024 encapsulation key rejected"},
		{func() { record.MLKEM = genuine.MLKEM }, ErrInvalidSignature, fmt.Sprintf("signature is %d bytes", SignatureSize-1)},
		{func() { record.Signature = badSignature }, ErrInvalidSignature, ""},
	} {
		step.mend()
		verified, err := record.Verify(f.peer)
		if !errors.Is(err, step.want) || !strings.Contains(err.Error(), step.text) || verified != nil {
			t.Fatalf("Verify = %v, %v; want an error matching %q that says %q", verified != nil, err, step.want, step.text)
		}
		for _, other := range []error{ErrInvalidMessage, ErrKeyMismatch, ErrInvalidKey, ErrSmallOrderKey, ErrInvalidSignature, ErrUsage} {
			if other != step.want && errors.Is(err, other) && !errors.Is(step.want, other) {
				t.Errorf("the error %v also matches %q", err, other)
			}
		}
	}
	record.Signature = genuine.Signature
	if _, err := record.Verify(f.peer); err != nil {
		t.Fatalf("the record with every fault put right: %v", err)
	}
}
