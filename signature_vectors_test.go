// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

// RFC 8032 section 5.1.7 gives two equations a verifier may check. This
// implementation checks the one without the cofactor, [S]B = R + [k]A, by
// computing R from S, k and A and comparing its canonical encoding with the
// signature's first half; it refuses an S that is not below the group order
// L; it refuses an R that is a point of small order; and it refuses, before
// any signature is looked at, an identity key that is not the canonical
// encoding of a point of order exactly L: a key whose encoding does not
// re-encode to itself, a key that is one of the eight points of small order,
// the identity point among them, and a key that is the sum of a point of
// order L and one of small order.
//
// The fixed Ed25519 component corpus in testdata/kat-signatures.json uses
// three historical messages to distinguish the five verification rules.
// Its keys, messages and signatures predate the composite protocol.
// TestProtocolSignatureComponents exercises both components at every current
// authentication site. The deterministic hybrid wire vectors are in kat.json.
//
// How the signatures were made, with a the signer's secret scalar, A = [a]B
// its public key, M the message, H SHA-512 reduced modulo L, and T the point
// of order 8 the file gives as order8_point:
//
//   - accepted: the RFC 8032 signature of M under the seed.
//   - cofactored_only: R = [r]B + T for a scalar r, k = H(R || A || M),
//     S = r + k*a. [8][S]B = [8]R + [8][k]A holds and [S]B = R + [k]A does
//     not. R is canonically encoded, S is below L and A is a prime-order key.
//   - non_canonical_r: R is the identity point encoded with y = p + 1 instead
//     of y = 1, k = H(R || A || M) over those bytes, S = k*a. Both equations
//     hold once R is decoded, and the encoding is not the canonical one.
//   - high_s: the accepted signature with L added to S as an integer. [S]B is
//     unchanged, so both equations hold for a verifier that does not compare
//     S with L.
//   - small_order_r: R is the identity point, canonically encoded as y = 1,
//     k = H(R || A || M), S = k*a. [S]B = R + [k]A holds, S is below L and A
//     is a prime-order key: crypto/ed25519 accepts the signature, and only
//     the rule about R refuses it. Under a prime-order key no other
//     small-order R satisfies that equation, because [S]B - [k]A lies in the
//     prime-order subgroup, whose only point of small order is the identity;
//     TestSignatureVerificationRefusesSmallOrderR reaches the other seven
//     under a key that is not prime-order.
//   - mixed_key, mixed_signature: the key is A + T, which is not in the
//     prime-order subgroup. R = [r]B, k = H(R || A+T || M), S = r + k*a, with
//     r chosen so that k is a multiple of 8 both as the 512-bit hash value
//     and after reduction modulo L. Then [k]T is the identity and
//     [S]B = R + [k](A+T) holds: a verifier that does not check the key
//     accepts the signature, crypto/ed25519 among them. For the initial
//     message the key is part of M, so M is the commitment that names A + T.
//   - small_order_key, small_order_key_signature: the key is the identity
//     point, 01 followed by 31 zero bytes. R = [s]B and S = s, with s the
//     SHA-512 of M followed by the two zero bytes of a counter, reduced
//     modulo L. [k]A is the identity point whatever k is, so
//     [S]B = R + [k]A holds for any message and no secret is needed to make
//     the signature: a verifier that reads "A is in the prime-order
//     subgroup" as "[L]A is the identity point" accepts a forgery here. R is
//     a point of order L, so the rule about R does not refuse it.
//   - order8_key, order8_key_signature: the key is T. R = [s]B and S = s as
//     above, with the counter, two bytes most significant first, the
//     smallest for which k = H(R || T || M) is a multiple of 8 both as the
//     512-bit hash value and after reduction modulo L. Then [k]T is the
//     identity point and the equation holds, again without a secret.
//   - sign_bit_key, sign_bit_key_signature and high_y_key,
//     high_y_key_signature: each key is 32 bytes that are not the canonical
//     encoding of any point and that a decoder which does not ask for one
//     reads as the identity point: 01, 30 zero bytes and 80, which is y = 1
//     with the sign bit set although x = 0, and the little-endian bytes of
//     p + 1, which is y = 1 written without reduction. The signature is made
//     as under small_order_key, R = [s]B and S = s with the counter zero:
//     crypto/ed25519 accepts it, and where the message does not name the key
//     it is the very signature of small_order_key. Neither key is one of the
//     eight encodings of the small-order table, and [L] times the point each
//     decodes to is the identity, so an identity-key check that compares
//     bytes with that table and multiplies by L accepts both unless it first
//     requires the canonical encoding.
//   - order8_r_key, order8_r_signature: R is T, a point of small order that
//     is not the identity. The key is [a + c]B + T for a counter c, and
//     S = k*(a + c) with k = H(T || key || M), M being the message under
//     that key. c is the smallest, from zero, for which k leaves 7 when
//     divided by 8 both as the 512-bit hash value and after reduction modulo
//     L. Then [k]T = -T and [S]B = T + [k]key holds: crypto/ed25519 accepts
//     the signature, R is canonically encoded and S is below L. A rule that
//     refuses the identity point alone as R accepts it. Under a prime-order
//     key no such signature exists, which is why the key is not one, and
//     the key rule refuses the key as well: the signature rule is checked on
//     its own, at verifyEd25519Strict.
//
// Under each of the six keys that are refused the message of the initial
// message is the commitment that names that key; the other two messages do
// not contain the key.
//
// What the vectors about an encoding leave open. non_canonical_r has for R
// the identity point written as p + 1, so a verifier that decodes R without
// asking for the canonical encoding and then refuses a small-order R refuses
// it too: the vector separates this rule from one that does neither, and
// not the encoding rule from the small-order rule. No vector can. A
// signature whose R is not canonically encoded and not of small order would
// have for R one of the twenty encodings that
// TestEd25519EncodingsThatAreNotCanonical counts, and making it takes the
// discrete logarithm of that point, under whatever key. The same holds for
// keys: every key that is not canonically encoded decodes to a point that is
// not of order L, so a verifier that decodes any encoding and tests the
// order of the point refuses the two keys above for their order.
//
// The first six signatures were constructed and cannot be regenerated from
// the inputs alone, so no flag rewrites the file: checkSignatureVectors
// confirms that each value is what its name says, and for the signatures
// under a small-order key or a key that is not canonically encoded, and for
// order8_r_key with its signature, that each is exactly the value the
// construction above gives.
type signatureVectors struct {
	Name           string `json:"name"`
	PublicKey      string `json:"public_key"`
	MessageSHA256  string `json:"message_sha256"`
	Accepted       string `json:"accepted"`
	CofactoredOnly string `json:"cofactored_only"`
	NonCanonicalR  string `json:"non_canonical_r"`
	HighS          string `json:"high_s"`
	SmallOrderR    string `json:"small_order_r"`

	MixedKey           string `json:"mixed_key"`
	MixedMessageSHA256 string `json:"mixed_message_sha256"`
	MixedSignature     string `json:"mixed_signature"`

	SmallOrderKey              string `json:"small_order_key"`
	SmallOrderKeyMessageSHA256 string `json:"small_order_key_message_sha256"`
	SmallOrderKeySignature     string `json:"small_order_key_signature"`
	Order8Key                  string `json:"order8_key"`
	Order8KeyMessageSHA256     string `json:"order8_key_message_sha256"`
	Order8KeySignature         string `json:"order8_key_signature"`

	SignBitKey              string `json:"sign_bit_key"`
	SignBitKeyMessageSHA256 string `json:"sign_bit_key_message_sha256"`
	SignBitKeySignature     string `json:"sign_bit_key_signature"`
	HighYKey                string `json:"high_y_key"`
	HighYKeyMessageSHA256   string `json:"high_y_key_message_sha256"`
	HighYKeySignature       string `json:"high_y_key_signature"`

	Order8RKey           string `json:"order8_r_key"`
	Order8RMessageSHA256 string `json:"order8_r_message_sha256"`
	Order8RSignature     string `json:"order8_r_signature"`
}

// signatureVectorFile is testdata/kat-signatures.json.
type signatureVectorFile struct {
	Comment string `json:"_comment"`
	Inputs  struct {
		ResponderSeed     string `json:"responder_seed"`
		InitiatorSeed     string `json:"initiator_seed"`
		SPKPriv           string `json:"spk_priv"`
		OTKPriv           string `json:"otk_priv"`
		OTKMLKEMSeed      string `json:"otk_mlkem_seed"`
		EphPriv           string `json:"eph_priv"`
		KEMCiphertextByte string `json:"kem_ciphertext_byte"`
		Context           string `json:"context"`
		InitiatorID       string `json:"initiator_id"`
		ResponderID       string `json:"responder_id"`
		Timestamp         int64  `json:"timestamp"`
		OTKID             string `json:"otk_id"`
		Info              string `json:"info"`
	} `json:"inputs"`
	Derived struct {
		Order8Point          string `json:"order8_point"`
		SPKPublic            string `json:"spk_public"`
		SPKID                string `json:"spk_id"`
		OTKPublic            string `json:"otk_public"`
		OTKMLKEMPublicSHA256 string `json:"otk_mlkem_public_sha256"`
		KEMRejectionSecret   string `json:"kem_rejection_secret"`
		EphemeralPublic      string `json:"ephemeral_public"`
	} `json:"derived"`
	Sites []signatureVectors `json:"sites"`
}

// The three sites of the file, in its order.
var signatureVectorSites = []string{"bundle", "one-time prekey", "initial message"}

// loadSignatureVectors reads the vector file strictly: a field the test does
// not know, a missing site or a site out of place is an error, so a vector
// cannot leave the file, or enter it, without the test changing with it.
func loadSignatureVectors(t *testing.T) signatureVectorFile {
	t.Helper()
	path := filepath.Join("testdata", "kat-signatures.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var file signatureVectorFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	var names []string
	for _, site := range file.Sites {
		names = append(names, site.Name)
		for field, value := range map[string]string{
			"public_key": site.PublicKey, "message_sha256": site.MessageSHA256, "accepted": site.Accepted,
			"cofactored_only": site.CofactoredOnly, "non_canonical_r": site.NonCanonicalR, "high_s": site.HighS,
			"small_order_r": site.SmallOrderR,
			"mixed_key":     site.MixedKey, "mixed_message_sha256": site.MixedMessageSHA256, "mixed_signature": site.MixedSignature,
			"small_order_key": site.SmallOrderKey, "small_order_key_message_sha256": site.SmallOrderKeyMessageSHA256, "small_order_key_signature": site.SmallOrderKeySignature,
			"order8_key": site.Order8Key, "order8_key_message_sha256": site.Order8KeyMessageSHA256, "order8_key_signature": site.Order8KeySignature,
			"sign_bit_key": site.SignBitKey, "sign_bit_key_message_sha256": site.SignBitKeyMessageSHA256, "sign_bit_key_signature": site.SignBitKeySignature,
			"high_y_key": site.HighYKey, "high_y_key_message_sha256": site.HighYKeyMessageSHA256, "high_y_key_signature": site.HighYKeySignature,
			"order8_r_key": site.Order8RKey, "order8_r_message_sha256": site.Order8RMessageSHA256, "order8_r_signature": site.Order8RSignature,
		} {
			if value == "" {
				t.Fatalf("%s: site %q has no %s", path, site.Name, field)
			}
		}
	}
	if !slices.Equal(names, signatureVectorSites) {
		t.Fatalf("sites in %s:\n got %q\nwant %q", path, names, signatureVectorSites)
	}
	return file
}

// groupOrder is L, the order of the prime-order subgroup of edwards25519.
var groupOrder, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func littleEndianInt(b []byte) *big.Int {
	reversed := bytes.Clone(b)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	return new(big.Int).SetBytes(reversed)
}

// permissiveVerify checks a signature as a verifier does that decodes A and R
// without requiring a canonical encoding and reduces S modulo L. It reports
// whether [S]B = R + [k]A holds, and whether it holds after both sides are
// multiplied by the cofactor.
func permissiveVerify(t *testing.T, publicKey, message, signature []byte) (plain, cofactored bool) {
	t.Helper()
	if len(signature) != ed25519.SignatureSize {
		t.Fatalf("signature of %d bytes", len(signature))
	}
	a, err := new(edwards25519.Point).SetBytes(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	r, err := new(edwards25519.Point).SetBytes(signature[:32])
	if err != nil {
		t.Fatal(err)
	}
	reduced := new(big.Int).Mod(littleEndianInt(signature[32:]), groupOrder).FillBytes(make([]byte, 32))
	for i, j := 0, len(reduced)-1; i < j; i, j = i+1, j-1 {
		reduced[i], reduced[j] = reduced[j], reduced[i]
	}
	s, err := edwards25519.NewScalar().SetCanonicalBytes(reduced)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.New()
	h.Write(signature[:32])
	h.Write(publicKey)
	h.Write(message)
	k, err := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	difference := new(edwards25519.Point).ScalarBaseMult(s)
	difference.Subtract(difference, new(edwards25519.Point).ScalarMult(k, a))
	difference.Subtract(difference, r)
	identity := edwards25519.NewIdentityPoint()
	plain = difference.Equal(identity) == 1
	cofactored = new(edwards25519.Point).MultByCofactor(difference).Equal(identity) == 1
	return plain, cofactored
}

// signatureOverR returns the signature (R, k*a) for the given encoding of R,
// with a the secret scalar of seed and k = H(R || key || message). It is the
// signature a signer makes by taking the nonce to be zero and writing R
// itself: [k*a]B = R + [k]key holds when R + [k](key - [a]B) is the identity.
func signatureOverR(t *testing.T, seed, r, key, message []byte) []byte {
	t.Helper()
	expanded := sha512.Sum512(seed)
	a, err := edwards25519.NewScalar().SetBytesWithClamping(expanded[:32])
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.New()
	h.Write(r)
	h.Write(key)
	h.Write(message)
	k, err := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
	if err != nil {
		t.Fatal(err)
	}
	return append(bytes.Clone(r), edwards25519.NewScalar().Multiply(k, a).Bytes()...)
}

// signatureWithoutSecret returns the signature (R, S) = ([s]B, s) on message
// under a key of the given small order, 1 or 8, which nobody holds a secret
// for. s is the SHA-512 of the message followed by a counter of two bytes,
// most significant first, reduced modulo L, and the counter is the smallest
// for which k = H(R || key || message) is a multiple of the key's order both
// as the 512-bit hash value and after reduction modulo L: [k]key is then the
// identity point and [S]B = R + [k]key holds. For the identity point, of
// order 1, that is the counter zero.
func signatureWithoutSecret(t *testing.T, key, message []byte, order byte) []byte {
	t.Helper()
	for counter := range 1 << 16 {
		h := sha512.New()
		h.Write(message)
		h.Write([]byte{byte(counter >> 8), byte(counter)})
		s, err := edwards25519.NewScalar().SetUniformBytes(h.Sum(nil))
		if err != nil {
			t.Fatal(err)
		}
		r := new(edwards25519.Point).ScalarBaseMult(s).Bytes()
		h = sha512.New()
		h.Write(r)
		h.Write(key)
		h.Write(message)
		digest := h.Sum(nil)
		k, err := edwards25519.NewScalar().SetUniformBytes(digest)
		if err != nil {
			t.Fatal(err)
		}
		if digest[0]&(order-1) == 0 && k.Bytes()[0]&(order-1) == 0 {
			return append(r, s.Bytes()...)
		}
	}
	t.Fatalf("no counter gives a signature under the key %x", key)
	return nil
}

// signatureWithOrder8R returns a key that is not of prime order and a
// signature under it whose R is torsion, a point T of order 8. The key is
// [a + c]B + T, with a the secret scalar of seed and c a counter, and the
// signature is (T, k*(a + c)) with k = H(T || key || message), the message
// being the one signed under that key. c is the smallest, from zero, for
// which k leaves the remainder 7 when divided by 8 both as the 512-bit hash
// value and after reduction modulo L: [k]T is then -T, and
// [S]B = T + [k]([a + c]B + T) holds.
func signatureWithOrder8R(t *testing.T, seed []byte, torsion *edwards25519.Point, messageUnder func([32]byte) []byte) (key [32]byte, signature []byte) {
	t.Helper()
	expanded := sha512.Sum512(seed)
	a, err := edwards25519.NewScalar().SetBytesWithClamping(expanded[:32])
	if err != nil {
		t.Fatal(err)
	}
	one, err := edwards25519.NewScalar().SetCanonicalBytes(append([]byte{1}, make([]byte, 31)...))
	if err != nil {
		t.Fatal(err)
	}
	r := torsion.Bytes()
	for range 1 << 16 {
		point := new(edwards25519.Point).ScalarBaseMult(a)
		copy(key[:], point.Add(point, torsion).Bytes())
		h := sha512.New()
		h.Write(r)
		h.Write(key[:])
		h.Write(messageUnder(key))
		digest := h.Sum(nil)
		k, err := edwards25519.NewScalar().SetUniformBytes(digest)
		if err != nil {
			t.Fatal(err)
		}
		if digest[0]&7 == 7 && k.Bytes()[0]&7 == 7 {
			return key, append(r, edwards25519.NewScalar().Multiply(k, a).Bytes()...)
		}
		a.Add(a, one)
	}
	t.Fatalf("no counter gives a signature with the point %x as R", r)
	return key, nil
}

// identityWithSignBit is the encoding of y = 1 with the sign bit set: the
// identity point, whose x is zero, written as if its x were odd.
func identityWithSignBit() (encoded [32]byte) {
	encoded[0], encoded[31] = 0x01, 0x80
	return encoded
}

// identityWithHighY is the little-endian encoding of p + 1 in the low 255
// bits, with p = 2^255 - 19: the y-coordinate 1 of the identity point,
// written without reduction modulo p.
func identityWithHighY() (encoded [32]byte) {
	y := new(big.Int).Lsh(big.NewInt(1), 255)
	y.Sub(y, big.NewInt(18))
	for i, b := range y.FillBytes(make([]byte, 32)) {
		encoded[31-i] = b
	}
	return encoded
}

func canonicalPoint(t *testing.T, encoded []byte) bool {
	t.Helper()
	p, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(p.Bytes(), encoded)
}

// checkSignatureVectors confirms that every vector is what its name says, so
// that a signature refused further down is refused for that property and for
// no other. messageUnder returns the
// site's message when the signer's key is the one given: the commitment of
// an initial message names that key, and the other two messages do not
// depend on it.
func checkSignatureVectors(t *testing.T, v signatureVectors, order8Point string, seed []byte, messageUnder func([32]byte) []byte) {
	t.Helper()
	var signer, mixedKey [32]byte
	copy(signer[:], ed25519.NewKeyFromSeed(seed)[ed25519.SeedSize:])
	copy(mixedKey[:], mustHex(t, v.MixedKey))
	message, mixedMessage := messageUnder(signer), messageUnder(mixedKey)
	site := v.Name
	private := ed25519.NewKeyFromSeed(seed)
	public := []byte(private.Public().(ed25519.PublicKey))
	if got := hex.EncodeToString(public); got != v.PublicKey {
		t.Fatalf("%s: the signer's public key is %s, want %s", site, got, v.PublicKey)
	}
	if got := sha256.Sum256(message); hex.EncodeToString(got[:]) != v.MessageSHA256 {
		t.Fatalf("%s: the signed message has SHA-256 %x, want %s", site, got, v.MessageSHA256)
	}
	if got := sha256.Sum256(mixedMessage); hex.EncodeToString(got[:]) != v.MixedMessageSHA256 {
		t.Fatalf("%s: the message signed under the mixed-order key has SHA-256 %x, want %s", site, got, v.MixedMessageSHA256)
	}
	decoded := map[string][]byte{
		"accepted":       mustHex(t, v.Accepted),
		"cofactoredOnly": mustHex(t, v.CofactoredOnly),
		"nonCanonicalR":  mustHex(t, v.NonCanonicalR),
		"highS":          mustHex(t, v.HighS),
		"smallOrderR":    mustHex(t, v.SmallOrderR),
		"mixed":          mustHex(t, v.MixedSignature),
	}
	belowOrder := func(name string) bool {
		return littleEndianInt(decoded[name][32:]).Cmp(groupOrder) < 0
	}

	if !bytes.Equal(decoded["accepted"], ed25519.Sign(private, message)) {
		t.Fatalf("%s: accepted is not the RFC 8032 signature of the message", site)
	}

	plain, cofactored := permissiveVerify(t, public, message, decoded["cofactoredOnly"])
	if plain || !cofactored {
		t.Fatalf("%s: cofactoredOnly satisfies the equation without the cofactor: %v, with it: %v; want false, true", site, plain, cofactored)
	}
	if !canonicalPoint(t, decoded["cofactoredOnly"][:32]) || !belowOrder("cofactoredOnly") {
		t.Fatalf("%s: cofactoredOnly has an R that is not canonical or an S that is not below L", site)
	}

	plain, _ = permissiveVerify(t, public, message, decoded["nonCanonicalR"])
	if !plain || canonicalPoint(t, decoded["nonCanonicalR"][:32]) || !belowOrder("nonCanonicalR") {
		t.Fatalf("%s: nonCanonicalR is not a signature that verifies once its non-canonical R is decoded", site)
	}
	// R is the identity point written as p + 1 and S = k*a over those
	// bytes. The library refuses it for the encoding of R, before the rule
	// about a small-order R is reached; a verifier that decodes R as it
	// comes and then refuses a small-order R refuses it for that.
	highY := identityWithHighY()
	if want := signatureOverR(t, seed, highY[:], public, message); !bytes.Equal(decoded["nonCanonicalR"], want) {
		t.Fatalf("%s: nonCanonicalR is %x, want %x, the identity point written as p + 1 as R with S = k*a", site, decoded["nonCanonicalR"], want)
	}
	if ed25519.Verify(public, message, decoded["nonCanonicalR"]) {
		t.Fatalf("%s: crypto/ed25519 accepts nonCanonicalR", site)
	}
	if isLowOrderEd25519(highY) {
		t.Fatalf("%s: the R of nonCanonicalR is one of the eight canonical encodings of a small-order point", site)
	}

	plain, _ = permissiveVerify(t, public, message, decoded["highS"])
	wantS := new(big.Int).Add(littleEndianInt(decoded["accepted"][32:]), groupOrder)
	if !plain || !bytes.Equal(decoded["highS"][:32], decoded["accepted"][:32]) || littleEndianInt(decoded["highS"][32:]).Cmp(wantS) != 0 {
		t.Fatalf("%s: highS is not the accepted signature with L added to S", site)
	}

	// R is the identity point and S = k*a, and nothing but the rule about R
	// stands against the signature: the library accepts it.
	identityR := edwards25519.NewIdentityPoint().Bytes()
	if want := signatureOverR(t, seed, identityR, public, message); !bytes.Equal(decoded["smallOrderR"], want) {
		t.Fatalf("%s: smallOrderR is %x, want %x, the identity point as R with S = k*a", site, decoded["smallOrderR"], want)
	}
	if !canonicalPoint(t, decoded["smallOrderR"][:32]) || !belowOrder("smallOrderR") {
		t.Fatalf("%s: smallOrderR has an R that is not canonical or an S that is not below L", site)
	}
	if !ed25519.Verify(public, message, decoded["smallOrderR"]) {
		t.Fatalf("%s: crypto/ed25519 does not accept smallOrderR", site)
	}

	sum := new(edwards25519.Point)
	if _, err := sum.SetBytes(public); err != nil {
		t.Fatal(err)
	}
	torsion, err := new(edwards25519.Point).SetBytes(mustHex(t, order8Point))
	if err != nil {
		t.Fatal(err)
	}
	// T has order exactly 8: [8]T is the identity and [4]T is not.
	fourT := new(edwards25519.Point).Add(torsion, torsion)
	fourT.Add(fourT, fourT)
	if fourT.Equal(edwards25519.NewIdentityPoint()) == 1 || new(edwards25519.Point).MultByCofactor(torsion).Equal(edwards25519.NewIdentityPoint()) != 1 {
		t.Fatalf("%s: order8_point is not a point of order 8", site)
	}
	if !bytes.Equal(sum.Add(sum, torsion).Bytes(), mixedKey[:]) || !canonicalPoint(t, mixedKey[:]) {
		t.Fatalf("%s: the mixed-order key is not the signer's key plus the point of order 8", site)
	}
	if !ed25519.Verify(mixedKey[:], mixedMessage, decoded["mixed"]) {
		t.Fatalf("%s: crypto/ed25519 does not accept the signature under the mixed-order key", site)
	}
	if !canonicalPoint(t, decoded["mixed"][:32]) || !belowOrder("mixed") {
		t.Fatalf("%s: the signature under the mixed-order key has an R that is not canonical or an S that is not below L", site)
	}

	// The rule itself, at the one function every site verifies through.
	if !verifyEd25519Strict(public, message, decoded["accepted"]) {
		t.Fatalf("%s: the accepted signature does not verify", site)
	}
	for _, name := range refusedSignatureVectors {
		if verifyEd25519Strict(public, message, decoded[name]) {
			t.Errorf("%s: %s verifies", site, name)
		}
	}
	if err := validateIdentityKey(mixedKey); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("%s: the mixed-order key as an identity key = %v, want ErrInvalidKey", site, err)
	}

	// The two keys of small order. Each signature is the one the
	// construction gives, made without a secret; the equation holds, R is a
	// canonically encoded point that is not of small order and S is below
	// L, so crypto/ed25519 accepts it and so does the signature rule. Only
	// the rule about the key refuses it.
	//
	// The two keys that are not canonically encoded are the identity point
	// to a decoder that takes them, and the same holds of the signature
	// under each. Neither is one of the eight encodings of the small-order
	// table and [L] times the decoded point is the identity, so what refuses
	// them here is the requirement of a canonical encoding, and the error
	// says so.
	signBit, highYKey := identityWithSignBit(), identityWithHighY()
	for _, vector := range []struct {
		name, field                   string
		key, messageSHA256, signature string
		wantKey                       []byte
		order                         byte
		canonical                     bool
	}{
		{"smallOrderKey", "small_order_key", v.SmallOrderKey, v.SmallOrderKeyMessageSHA256, v.SmallOrderKeySignature, edwards25519.NewIdentityPoint().Bytes(), 1, true},
		{"order8Key", "order8_key", v.Order8Key, v.Order8KeyMessageSHA256, v.Order8KeySignature, torsion.Bytes(), 8, true},
		{"signBitKey", "sign_bit_key", v.SignBitKey, v.SignBitKeyMessageSHA256, v.SignBitKeySignature, signBit[:], 1, false},
		{"highYKey", "high_y_key", v.HighYKey, v.HighYKeyMessageSHA256, v.HighYKeySignature, highYKey[:], 1, false},
	} {
		var key [32]byte
		copy(key[:], mustHex(t, vector.key))
		if !bytes.Equal(key[:], vector.wantKey) || canonicalPoint(t, key[:]) != vector.canonical {
			t.Fatalf("%s: %s is %s, want %x, an encoding of a point of order %d that is canonical: %v", site, vector.field, key, vector.wantKey, vector.order, vector.canonical)
		}
		if !vector.canonical {
			point, err := new(edwards25519.Point).SetBytes(key[:])
			if err != nil || point.Equal(edwards25519.NewIdentityPoint()) != 1 || isLowOrderEd25519(key) || !inPrimeOrderSubgroup(point) {
				t.Fatalf("%s: %s does not decode to the identity point under an encoding the small-order table does not hold: %v", site, vector.field, err)
			}
		}
		keyMessage := messageUnder(key)
		if got := sha256.Sum256(keyMessage); hex.EncodeToString(got[:]) != vector.messageSHA256 {
			t.Fatalf("%s: the message signed under %s has SHA-256 %x, want %s", site, vector.field, got, vector.messageSHA256)
		}
		signature := mustHex(t, vector.signature)
		decoded[vector.name] = signature
		if want := signatureWithoutSecret(t, key[:], keyMessage, vector.order); !bytes.Equal(signature, want) {
			t.Fatalf("%s: %s_signature is %x, want %x", site, vector.field, signature, want)
		}
		if !canonicalPoint(t, signature[:32]) || isLowOrderEd25519([32]byte(signature[:32])) || !belowOrder(vector.name) {
			t.Fatalf("%s: %s_signature has an R that is not canonical or is of small order, or an S that is not below L", site, vector.field)
		}
		if !ed25519.Verify(key[:], keyMessage, signature) {
			t.Fatalf("%s: crypto/ed25519 does not accept the signature under %s", site, vector.field)
		}
		if !verifyEd25519Strict(key[:], keyMessage, signature) {
			t.Fatalf("%s: the signature rule alone refuses the signature under %s", site, vector.field)
		}
		err := validateIdentityKey(key)
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %s as an identity key = %v, want ErrInvalidKey", site, vector.field, err)
		}
		if !vector.canonical && (err == nil || !strings.Contains(err.Error(), "non-canonical")) {
			t.Errorf("%s: %s as an identity key = %v, want it refused for its encoding", site, vector.field, err)
		}
	}

	// The signature whose R is the point of order 8, under a key that is the
	// sum of a point of order L and that point. The library accepts it; R is
	// canonically encoded and S is below L; the rule about R refuses it, and
	// a rule that refused the identity point alone would not.
	wantKey, wantSignature := signatureWithOrder8R(t, seed, torsion, messageUnder)
	var order8RKey [32]byte
	copy(order8RKey[:], mustHex(t, v.Order8RKey))
	decoded["order8R"] = mustHex(t, v.Order8RSignature)
	order8RMessage := messageUnder(order8RKey)
	if got := sha256.Sum256(order8RMessage); hex.EncodeToString(got[:]) != v.Order8RMessageSHA256 {
		t.Fatalf("%s: the message signed under order8_r_key has SHA-256 %x, want %s", site, got, v.Order8RMessageSHA256)
	}
	if order8RKey != wantKey || !bytes.Equal(decoded["order8R"], wantSignature) {
		t.Fatalf("%s: order8_r_key and order8_r_signature are\n     %s %x\nwant %s %x", site, order8RKey, decoded["order8R"], wantKey, wantSignature)
	}
	if !bytes.Equal(decoded["order8R"][:32], torsion.Bytes()) || !belowOrder("order8R") {
		t.Fatalf("%s: order8_r_signature has an R that is not order8_point or an S that is not below L", site)
	}
	if !ed25519.Verify(order8RKey[:], order8RMessage, decoded["order8R"]) {
		t.Fatalf("%s: crypto/ed25519 does not accept order8_r_signature", site)
	}
	if verifyEd25519Strict(order8RKey[:], order8RMessage, decoded["order8R"]) {
		t.Errorf("%s: order8_r_signature, whose R is a point of order 8, verifies", site)
	}
	if err := validateIdentityKey(order8RKey); !errors.Is(err, ErrInvalidKey) || !canonicalPoint(t, order8RKey[:32]) {
		t.Errorf("%s: order8_r_key as an identity key = %v, want ErrInvalidKey for a canonically encoded key", site, err)
	}
}

// refusedKeyVectors names, for each key of the vector file that is refused
// as an identity key, the signature made under it.
func refusedKeyVectors(v signatureVectors) map[string]string {
	return map[string]string{
		"mixed":         v.MixedKey,
		"smallOrderKey": v.SmallOrderKey,
		"order8Key":     v.Order8Key,
		"signBitKey":    v.SignBitKey,
		"highYKey":      v.HighYKey,
		"order8R":       v.Order8RKey,
	}
}

var refusedSignatureVectors = []string{"cofactoredOnly", "nonCanonicalR", "highS", "smallOrderR"}

func TestProtocolSignatureComponents(t *testing.T) {
	f := newProtocolFixture(t)
	defer f.a.Zero()
	defer f.b.Zero()
	defer f.spk.Zero()
	defer f.otk.Zero()
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	session, msg, err := Initiate(f.a, f.peer, f.peerOTK, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	eFixture := newProtocolFixture(t)
	defer eFixture.a.Zero()
	defer eFixture.b.Zero()
	defer eFixture.spk.Zero()
	defer eFixture.otk.Zero()
	env, err := SealEnvelope(eFixture.a, eFixture.peer, eFixture.peerOTK, opts, []byte("record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	const split = SignatureSize - ed25519.SignatureSize
	flip := func(signature []byte, offset int) []byte {
		changed := bytes.Clone(signature)
		changed[offset] ^= 1
		return changed
	}
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"altered ML-DSA-87", func(sig []byte) []byte { return flip(sig, 0) }},
		{"altered Ed25519", func(sig []byte) []byte { return flip(sig, split) }},
		{"ML-DSA-87 alone", func(sig []byte) []byte { return sig[:split] }},
		{"Ed25519 alone", func(sig []byte) []byte { return sig[split:] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bundle := *f.bundle
			bundle.Signature = tc.change(bundle.Signature)
			if verified, err := bundle.Verify(VerifyOptions{Context: f.spk.params.Context, ExpectedPartyID: bundle.PartyID,
				ExpectedIdentity: f.b.Public(), Now: f.now, MaxAge: time.Hour}); verified != nil || !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("bundle verification with %s returned %v", tc.name, err)
			}
			otk := record
			otk.Signature = tc.change(otk.Signature)
			if verified, err := otk.Verify(f.peer); verified != nil || !errors.Is(err, ErrInvalidSignature) {
				t.Errorf("one-time prekey verification with %s returned %v", tc.name, err)
			}
			m := *msg
			m.InitiatorSignature = tc.change(m.InitiatorSignature)
			if pending, err := Accept(context.Background(), f.b, f.spk, f.store, &m, protocolAcceptOptions(f)); pending != nil || err != ErrAuthentication {
				t.Errorf("message verification with %s returned %v", tc.name, err)
			}
			e, em := *env, *env.Message
			em.InitiatorSignature = tc.change(em.InitiatorSignature)
			e.Message = &em
			if plaintext, err := OpenEnvelope(context.Background(), eFixture.b, eFixture.spk, eFixture.store, &e, protocolAcceptOptions(eFixture), nil); plaintext != nil || err != ErrAuthentication {
				t.Errorf("envelope verification with %s returned %v", tc.name, err)
			}
			if f.store.wasConsumed(record.ID) || eFixture.store.wasConsumed(eFixture.otk.ID()) {
				t.Fatal("authentication failure consumed the one-time prekey")
			}
		})
	}
}

// Bundle verification reaches the strict Ed25519 policy after a valid
// ML-DSA-87 component. The Ed25519 component below satisfies Go's ordinary
// verification equation under the bundle's prime-order identity key but uses
// the identity point as R, which the package's stricter policy refuses.
func TestProtocolVerificationUsesTheStrictEd25519Rule(t *testing.T) {
	f := newProtocolFixture(t)
	input, err := signedPreKeyInput(f.spk.params, f.b.Public(), f.spk.x25519Pub)
	if err != nil {
		t.Fatal(err)
	}
	representative := compositeRepresentative(input)
	defer clear(representative)
	state, err := f.b.lockPrivate()
	if err != nil {
		t.Fatal(err)
	}
	edSeed := bytes.Clone(state.edSeed[:])
	state.mu.RUnlock()
	defer clear(edSeed)
	_, edPublic, _ := identityPublicParts(f.b.Public())
	edSignature := signatureOverR(t, edSeed, edwards25519.NewIdentityPoint().Bytes(), edPublic, representative)
	if !ed25519.Verify(edPublic, representative, edSignature) {
		t.Fatal("crypto/ed25519 did not accept the strict-policy test signature")
	}

	bundle := *f.bundle
	bundle.Signature = bytes.Clone(bundle.Signature)
	copy(bundle.Signature[SignatureSize-ed25519.SignatureSize:], edSignature)
	verified, err := bundle.Verify(VerifyOptions{
		Context: f.spk.params.Context, ExpectedPartyID: bundle.PartyID,
		ExpectedIdentity: f.b.Public(), Now: f.now, MaxAge: time.Hour,
	})
	if verified != nil || !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Bundle.Verify with a valid ML-DSA component and small-order Ed25519 R = %v, want ErrInvalidSignature", err)
	}
}

// A signature whose R is a point of small order is refused, for each of the
// eight such points, although crypto/ed25519 accepts it. Under the signer's
// prime-order key only the identity point can be the R of a signature that
// the library accepts, so the eight are reached under the mixed-order key of
// the vector file, A + T with T of order 8: the signature (R, k*a) satisfies
// [S]B = R + [k](A + T) when R = -[k]T, which for a given R one message in
// eight brings about.
func TestSignatureVerificationRefusesSmallOrderR(t *testing.T) {
	file := loadSignatureVectors(t)
	seed := mustHex(t, file.Inputs.ResponderSeed)
	public := []byte(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	mixedKey := mustHex(t, file.Sites[0].MixedKey)

	identityR := edwards25519.NewIdentityPoint().Bytes()
	message := []byte("small-order R under a prime-order key")
	signature := signatureOverR(t, seed, identityR, public, message)
	if !ed25519.Verify(public, message, signature) {
		t.Fatal("crypto/ed25519 does not accept the identity point as R under a prime-order key")
	}
	if verifyEd25519Strict(public, message, signature) {
		t.Error("a signature whose R is the identity point verifies under a prime-order key")
	}

	for i, r := range lowOrderEd25519 {
		point, err := new(edwards25519.Point).SetBytes(r[:])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(point.Bytes(), r[:]) || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) != 1 {
			t.Fatalf("small-order point %d, %x, is not a canonically encoded point of small order", i, r)
		}
		found := false
		for counter := range 1024 {
			message := []byte{'R', byte(i), byte(counter >> 8), byte(counter)}
			signature := signatureOverR(t, seed, r[:], mixedKey, message)
			if !ed25519.Verify(mixedKey, message, signature) {
				continue
			}
			found = true
			if verifyEd25519Strict(mixedKey, message, signature) {
				t.Errorf("a signature whose R is the small-order point %x verifies", r)
			}
			break
		}
		if !found {
			t.Errorf("no message gives a signature crypto/ed25519 accepts with the small-order point %x as R", r)
		}
	}
}

// The specification points another implementation at the vector file and
// at the refusals in it by name: the file it names is the one this test
// reads, and every name it gives is a field of that file.
func TestSpecificationNamesTheSignatureVectorFile(t *testing.T) {
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	const path = "testdata/kat-signatures.json"
	vectors, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(spec, []byte("`"+path+"`")) {
		t.Errorf("SPEC.md does not name %s", path)
	}
	for _, field := range []string{
		"cofactored_only", "non_canonical_r", "high_s", "small_order_r", "mixed_key", "mixed_signature",
		"small_order_key", "small_order_key_signature", "order8_key", "order8_key_signature",
		"sign_bit_key", "sign_bit_key_signature", "high_y_key", "high_y_key_signature",
		"order8_r_key", "order8_r_signature",
	} {
		if !bytes.Contains(spec, []byte("`"+field+"`")) {
			t.Errorf("SPEC.md does not name the vector %s", field)
		}
		if !bytes.Contains(vectors, []byte(`"`+field+`":`)) {
			t.Errorf("%s has no field %s", path, field)
		}
	}

	// What the specification says the vectors are is what the file holds:
	// the number of keys that are refused, and the orders of the two keys
	// of small order.
	folded := strings.Join(strings.Fields(string(spec)), " ")
	file := loadSignatureVectors(t)
	order := func(encoded string) string {
		t.Helper()
		point, err := new(edwards25519.Point).SetBytes(mustHex(t, encoded))
		if err != nil {
			t.Fatal(err)
		}
		n := 1
		for point.Equal(edwards25519.NewIdentityPoint()) != 1 && n < 16 {
			point.Add(point, point)
			n *= 2
		}
		return map[int]string{1: "the identity point", 2: "a point of order 2", 4: "a point of order 4", 8: "a point of order 8"}[n]
	}
	stated := regexp.MustCompile("`small_order_key` is (the identity point|a point of order \\d) and `order8_key` (a point of order \\d|the identity point)\\.").FindStringSubmatch(folded)
	if stated == nil {
		t.Fatal("SPEC.md does not give the orders of small_order_key and order8_key in the form this test reads")
	}
	for _, site := range file.Sites {
		if got := order(site.SmallOrderKey); got != stated[1] {
			t.Errorf("SPEC.md says small_order_key is %s, and at the site %q it is %s", stated[1], site.Name, got)
		}
		if got := order(site.Order8Key); got != stated[2] {
			t.Errorf("SPEC.md says order8_key is %s, and at the site %q it is %s", stated[2], site.Name, got)
		}
		if got := order(site.Order8RSignature[:64]); !strings.Contains(folded, "`order8_r_signature` has "+got+".") {
			t.Errorf("SPEC.md does not say that order8_r_signature has %s as R", got)
		}
	}
	keys := regexp.MustCompile(`and (\w+) keys that are refused, each with a signature that satisfies every other condition under it:`).FindStringSubmatch(folded)
	refused := len(refusedKeyVectors(file.Sites[0])) - 1 // order8_r_key is named with its signature
	if keys == nil || keys[1] != map[int]string{3: "three", 4: "four", 5: "five", 6: "six"}[refused] {
		t.Errorf("SPEC.md does not say that %d keys are refused, each with a signature under it: %v", refused, keys)
	}

	// The two keys that each fail one condition of a canonical encoding are
	// named in the order of the encodings the sentence gives: the first is
	// the identity point with the sign bit set, the second p + 1.
	named := readSentence(t, "SPEC.md", folded,
		"`(\\w+)` and `(\\w+)` fail the two conditions of a canonical encoding, one each, on the identity point: "+
			"`01`, 30 zero bytes and `80`, which has the sign bit set where `x = 0`, "+
			"and the 32 bytes of `p \\+ 1`, a y-coordinate that is not below `p`\\.")
	signBit, highY := identityWithSignBit(), identityWithHighY()
	for _, site := range file.Sites {
		held := map[string]string{"sign_bit_key": site.SignBitKey, "high_y_key": site.HighYKey}
		for i, want := range [][32]byte{signBit, highY} {
			if key, ok := held[named[i]]; !ok || !bytes.Equal(mustHex(t, key), want[:]) {
				t.Errorf("SPEC.md gives %s the encoding %x, and at the site %q it is %s", named[i], want, site.Name, key)
			}
		}
	}
}

// TestSignatureVerificationVectors checks the current Ed25519 component rules
// against the fixed messages of the original signature corpus.
func TestSignatureVerificationVectors(t *testing.T) {
	file := loadSignatureVectors(t)
	in, derived := file.Inputs, file.Derived
	bundleSignatureVectors, oneTimePreKeySignatureVectors, initialMessageSignatureVectors := file.Sites[0], file.Sites[1], file.Sites[2]
	sized := func(name, encoded string, size int) []byte {
		t.Helper()
		raw := mustHex(t, encoded)
		if len(raw) != size {
			t.Fatalf("%s is %d bytes, want %d", name, len(raw), size)
		}
		return raw
	}
	responderSeed, initiatorSeed := sized("responder_seed", in.ResponderSeed, 32), sized("initiator_seed", in.InitiatorSeed, 32)
	spkPrivate, otkPrivate := sized("spk_priv", in.SPKPriv, 32), sized("otk_priv", in.OTKPriv, 32)
	kemSeed, ephemeralPrivate := sized("otk_mlkem_seed", in.OTKMLKEMSeed, 64), sized("eph_priv", in.EphPriv, 32)

	public := func(name string, private []byte, want string) (out [32]byte) {
		t.Helper()
		raw, err := dh(private, basepoint())
		if err != nil {
			t.Fatal(err)
		}
		copy(out[:], raw)
		if got := hex.EncodeToString(raw); got != want {
			t.Fatalf("the %s is %s, want %s", name, got, want)
		}
		return out
	}
	spkPublic := public("signed prekey", spkPrivate, derived.SPKPublic)
	otkPublic := public("one-time prekey", otkPrivate, derived.OTKPublic)
	ephemeral := public("ephemeral key", ephemeralPrivate, derived.EphemeralPublic)
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	legacyKey := kem.EncapsulationKey().Bytes()
	if got := sha256.Sum256(legacyKey); hex.EncodeToString(got[:]) != derived.OTKMLKEMPublicSHA256 {
		t.Fatalf("the ML-KEM encapsulation key has SHA-256 %x, want %s", got, derived.OTKMLKEMPublicSHA256)
	}
	var kemCiphertext [mlkem.CiphertextSize768]byte
	copy(kemCiphertext[:], bytes.Repeat(sized("kem_ciphertext_byte", in.KEMCiphertextByte, 1), len(kemCiphertext)))
	// The encapsulation key comes from the first half of the ML-KEM seed
	// alone. The second half, z, decides only what decapsulation returns
	// for a ciphertext that is not an encapsulation, as this one is not:
	// the implicit-rejection secret, which holds those 32 bytes of the
	// file in place.
	rejection, err := kem.Decapsulate(kemCiphertext[:])
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(rejection); got != derived.KEMRejectionSecret {
		t.Fatalf("decapsulating the ML-KEM ciphertext gives %s, want the implicit-rejection secret %s", got, derived.KEMRejectionSecret)
	}

	// Freeze the Ed25519 corpus's signed bytes independently of the current
	// wire suite. No legacy decoder, signing mode or handshake uses them.
	const suite = "ake-pq-v1/Ed25519-Signed/X25519-4DH/ML-KEM-768-OTK/HKDF-SHA256/AES-256-GCM"
	prefix := func(label string) []byte {
		var out []byte
		for _, field := range []string{label, suite, in.Context, in.ResponderID} {
			out = lpAppend(out, []byte(field))
		}
		return binary.BigEndian.AppendUint64(out, uint64(in.Timestamp))
	}
	bundleMessage := lpAppend(prefix("ake-spk-v1"), spkPublic[:])
	idDigest := sha256.Sum256(append([]byte("ake-spk-id-v1"), bundleMessage...))
	spkID := hex.EncodeToString(idDigest[:16])
	if spkID != derived.SPKID {
		t.Fatalf("corpus signed prekey ID = %q, want %q", spkID, derived.SPKID)
	}
	otkMessage := prefix("ake-otk-v1")
	for _, field := range [][]byte{[]byte(spkID), spkPublic[:], []byte(in.OTKID), otkPublic[:], legacyKey} {
		otkMessage = lpAppend(otkMessage, field)
	}
	responder := ed25519.NewKeyFromSeed(responderSeed).Public().(ed25519.PublicKey)
	kemDigest := sha256.Sum256(legacyKey)
	commitment := func(initiator [32]byte) []byte {
		return buildAAD([]byte("ake-handshake-v1"), []byte(suite), []byte(in.Context), []byte(in.Info),
			[]byte(in.InitiatorID), []byte(in.ResponderID), initiator[:], responder, []byte(spkID),
			spkPublic[:], []byte(in.OTKID), otkPublic[:], kemDigest[:], ephemeral[:], kemCiphertext[:])
	}
	checkSignatureVectors(t, bundleSignatureVectors, derived.Order8Point, responderSeed, func([32]byte) []byte { return bundleMessage })
	checkSignatureVectors(t, oneTimePreKeySignatureVectors, derived.Order8Point, responderSeed, func([32]byte) []byte { return otkMessage })
	checkSignatureVectors(t, initialMessageSignatureVectors, derived.Order8Point, initiatorSeed, commitment)

	// No vector stands in for another.
	seen := make(map[string]string)
	for _, v := range file.Sites {
		site := v.Name
		for name, signature := range map[string]string{
			"accepted": v.Accepted, "cofactoredOnly": v.CofactoredOnly, "nonCanonicalR": v.NonCanonicalR,
			"highS": v.HighS, "smallOrderR": v.SmallOrderR, "mixed": v.MixedSignature,
			"smallOrderKey": v.SmallOrderKeySignature, "order8Key": v.Order8KeySignature,
			"signBitKey": v.SignBitKeySignature, "highYKey": v.HighYKeySignature, "order8R": v.Order8RSignature,
		} {
			// The signature made without a secret under the identity point
			// does not depend on how that point is encoded. Where the
			// message does not name the key, the two keys that are not
			// canonically encoded have the signature of small_order_key,
			// and each is told from the others by its key.
			if alias := map[string]string{"signBitKey": v.SignBitKeyMessageSHA256, "highYKey": v.HighYKeyMessageSHA256}[name]; alias == v.SmallOrderKeyMessageSHA256 {
				if signature != v.SmallOrderKeySignature {
					t.Errorf("%s %s is not the signature of small_order_key over the same message", site, name)
				}
				continue
			}
			if signature != strings.ToLower(signature) {
				t.Errorf("%s %s is not lower-case hexadecimal", site, name)
			}
			if other, ok := seen[signature]; ok {
				t.Errorf("%s %s repeats %s", site, name, other)
			}
			seen[signature] = site + " " + name
		}
	}
}
