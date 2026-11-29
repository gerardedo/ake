// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"fmt"
)

const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "AKE-COMPSIG-MLDSA87-Ed25519-SHA512"

	// SignatureSize is the exact size of every authentication signature in
	// this suite: an ML-DSA-87 signature followed by an Ed25519 signature.
	SignatureSize = mldsa.MLDSA87SignatureSize + ed25519.SignatureSize
)

// compositeRepresentative uses RFC 10073's framing with an empty outer context
// and an ake-specific label for the unregistered ML-DSA-87 and Ed25519 pair.
// The AKE deployment context is already an authenticated field of message.
func compositeRepresentative(message []byte) []byte {
	return compositeRepresentativeFor(compositeLabel, message)
}

func compositeRepresentativeFor(label string, message []byte) []byte {
	digest := sha512.Sum512(message)
	representative := make([]byte, 0, len(compositePrefix)+len(label)+1+sha512.Size)
	representative = append(representative, compositePrefix...)
	representative = append(representative, label...)
	representative = append(representative, 0)
	representative = append(representative, digest[:]...)
	return representative
}

func signComposite(state *identityState, message []byte, deterministic bool) ([]byte, error) {
	return signCompositeFor(state, compositeLabel, message, deterministic)
}

func signCompositeFor(state *identityState, label string, message []byte, deterministic bool) ([]byte, error) {
	return signCompositeKeys(state.mlDSAPriv, state.edPriv[:], label, message, deterministic)
}

func signCompositeKeys(mlPrivate *mldsa.PrivateKey, edPrivate []byte, label string, message []byte, deterministic bool) ([]byte, error) {
	representative := compositeRepresentativeFor(label, message)
	defer clear(representative)
	opts := &mldsa.Options{Context: label}
	var (
		mlSignature []byte
		err         error
	)
	if deterministic {
		mlSignature, err = mlPrivate.SignDeterministic(representative, opts)
	} else {
		mlSignature, err = mlPrivate.Sign(nil, representative, opts)
	}
	if err != nil {
		return nil, err
	}
	edSignature := ed25519.Sign(edPrivate, representative)
	signature := make([]byte, 0, SignatureSize)
	signature = append(signature, mlSignature...)
	signature = append(signature, edSignature...)
	return signature, nil
}

func (id *Identity) sign(message []byte) ([]byte, error) {
	state, err := id.lockPrivate()
	if err != nil {
		return nil, err
	}
	defer state.mu.RUnlock()
	return signComposite(state, message, false)
}

func validatePublicIdentity(public PublicIdentity) error {
	mlEncoding, edPublic, xPublic := identityPublicParts(public)
	// An ML-DSA-87 public key is rho || t1. Under t1 = 0 verification
	// reduces to HighBits(A*z), which anyone can satisfy without a secret,
	// whatever rho is; the all-zero encoding is one such key.
	if isAllZero(mlEncoding[32:]) {
		return ErrInvalidKey
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mlEncoding); err != nil {
		// PublicIdentity fixes the ML-DSA encoding at exactly the parameter
		// set's public-key size. Every such nonzero encoding parses; an error
		// here means the selected Go cryptographic module lacks ML-DSA.
		return fmt.Errorf("ake: ML-DSA unavailable: %w", err)
	}
	var edEncoding [ed25519.PublicKeySize]byte
	copy(edEncoding[:], edPublic)
	if err := validateIdentityKey(edEncoding); err != nil {
		return err
	}
	if err := rejectSmallOrderCanonical(xPublic[:]); err != nil {
		return err
	}
	return nil
}

// verifyCompositeSignature invokes both component verifiers for every
// correctly-sized signature and combines their answers only afterward. It
// deliberately does not short-circuit one component on the other's result.
func verifyCompositeSignature(public PublicIdentity, message, signature []byte) bool {
	mlEncoding, edPublic, _ := identityPublicParts(public)
	return verifyCompositePartsWith(mlEncoding, edPublic, compositeLabel, message, signature, mldsa.Verify, verifyEd25519Strict)
}

func verifyCompositeSignatureWith(
	public PublicIdentity,
	message, signature []byte,
	verifyML func(*mldsa.PublicKey, []byte, []byte, *mldsa.Options) error,
	verifyEd func(ed25519.PublicKey, []byte, []byte) bool,
) bool {
	mlEncoding, edPublic, _ := identityPublicParts(public)
	return verifyCompositePartsWith(mlEncoding, edPublic, compositeLabel, message, signature, verifyML, verifyEd)
}

func verifyCompositeParts(mlEncoding []byte, edPublic ed25519.PublicKey, label string, message, signature []byte) bool {
	return verifyCompositePartsWith(mlEncoding, edPublic, label, message, signature, mldsa.Verify, verifyEd25519Strict)
}

func verifyCompositePartsWith(
	mlEncoding []byte,
	edPublic ed25519.PublicKey,
	label string,
	message, signature []byte,
	verifyML func(*mldsa.PublicKey, []byte, []byte, *mldsa.Options) error,
	verifyEd func(ed25519.PublicKey, []byte, []byte) bool,
) bool {
	if len(signature) != SignatureSize {
		return false
	}
	representative := compositeRepresentativeFor(label, message)
	defer clear(representative)
	mlPublic, mlParseErr := mldsa.NewPublicKey(mldsa.MLDSA87(), mlEncoding)
	mlOK := false
	if mlParseErr == nil {
		mlOK = verifyML(mlPublic, representative, signature[:mldsa.MLDSA87SignatureSize], &mldsa.Options{Context: label}) == nil
	}
	edOK := verifyEd(edPublic, representative, signature[mldsa.MLDSA87SignatureSize:])
	return mlOK && edOK
}

// verifyEd25519Strict is the Ed25519 component's verification-policy
// boundary. Every protocol signature is composite and also requires the
// ML-DSA-87 verification in verifyCompositeSignature. Ed25519 identity
// components are validated separately as canonical prime-order points;
// crypto/ed25519 additionally enforces canonical RFC 8032 signatures.
//
// Of the two equations RFC 8032 section 5.1.7 allows, crypto/ed25519 checks
// the one without the cofactor, [S]B = R + [k]A: it computes R from S, k and
// A and compares its canonical encoding with the first half of the
// signature, so an R that is not canonically encoded never matches, and it
// refuses an S that is not below the group order. A signature that only the
// cofactored equation accepts is therefore refused.
//
// A signature whose R is one of the eight points of small order is refused
// as well, which crypto/ed25519 alone does not do. Under a prime-order key
// the equation without the cofactor holds for such an R only when R is the
// identity point and S = k*a, so only the holder of the signing key can make
// one and it is not a forgery; but verifiers differ on it, some strict ones
// refusing every small-order R, and refusing it here keeps what this
// function accepts within what each of them accepts. R has passed the
// library's comparison by then, so it is canonically encoded and the eight
// encodings of lowOrderEd25519 are the whole set. The check follows the
// library's and reads public bytes only; it makes no equal-timing promise for
// accepted and refused Ed25519 components.
//
// TestStrictEd25519VerificationRejectsNonCanonicalR pins the distinction from
// more permissive verification rules such as ZIP 215, and
// TestSignatureVerificationRefusesSmallOrderR pins the refusal of each
// small-order R. TestProtocolVerificationUsesTheStrictEd25519Rule combines a
// valid ML-DSA component with an Ed25519 signature that crypto/ed25519 accepts
// and this stricter boundary refuses, through a protocol verification site.
// The frozen component corpus separately distinguishes all of these rules.
func verifyEd25519Strict(publicKey ed25519.PublicKey, message, signature []byte) bool {
	if !ed25519.Verify(publicKey, message, signature) {
		return false
	}
	// ed25519.Verify accepts a signature of ed25519.SignatureSize bytes only.
	return !isLowOrderEd25519([32]byte(signature[:32]))
}
