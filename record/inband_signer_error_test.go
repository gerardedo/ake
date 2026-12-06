// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"
)

// An error of the endpoint's own signer never matches ErrInbandSignature,
// which reports the peer's signature and which a caller without a Driver
// counts: not where the signer returns that very value, and not where its
// error wraps it, as an error of AnswerInbandRekey after its encapsulation
// or of OfferInbandRekey. It still matches what else the signer's error
// matches, and errors.As still finds the signer's error in it.
func TestSignerErrorNeverMatchesTheSignatureError(t *testing.T) {
	path := &fs.PathError{Op: "sign", Path: "key service", Err: fs.ErrPermission}
	for name, signers := range map[string]error{
		"the value itself": ErrInbandSignature,
		"a wrapped value":  fmt.Errorf("key service: %w", ErrInbandSignature),
		"joined values":    errors.Join(path, ErrInbandSignature),
	} {
		for _, what := range []string{"offer", "answer"} {
			err := signingError(what, signers)
			for step, returned := range map[string]error{"as signed": err, "after the encapsulation": afterEncapsulation(err)} {
				if errors.Is(returned, ErrInbandSignature) {
					t.Errorf("%s, %s, %s: the signer's error matches ErrInbandSignature: %v", name, what, step, returned)
				}
				if !errors.Is(returned, errInbandSigner) {
					t.Errorf("%s, %s, %s: the signer's error does not match errInbandSigner: %v", name, what, step, returned)
				}
				// What the signer's error wraps beside it still
				// matches.
				if !errors.Is(returned, ErrAuthentication) {
					t.Errorf("%s, %s, %s: the signer's error wraps ErrAuthentication and does not match it: %v", name, what, step, returned)
				}
			}
		}
	}
	err := signingError("offer", fmt.Errorf("signing: %w", path))
	var found *fs.PathError
	if !errors.As(err, &found) || found != path || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the signer's error is not found in %v", err)
	}
	if signingError("offer", nil) != nil {
		t.Fatal("no error of the signer gave an error")
	}
	// The peer's signature that fails is the value itself.
	if !errors.Is(ErrInbandSignature, ErrAuthentication) || errors.Is(ErrAuthentication, ErrInbandSignature) {
		t.Fatal("ErrInbandSignature does not match ErrAuthentication alone")
	}
}
