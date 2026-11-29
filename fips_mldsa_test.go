// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/fips140"
	"crypto/mldsa"
	"errors"
	"os"
	"testing"
	"time"
)

func TestFrozenFIPSModuleRefusesHybridAuthentication(t *testing.T) {
	if os.Getenv("AKE_EXPECT_MLDSA_UNAVAILABLE") != "1" {
		return
	}
	if fips140.Version() != "v1.0.0" || !fips140.Enforced() {
		t.Fatalf("expected enforced v1.0.0, got %s (enforced %t)", fips140.Version(), fips140.Enforced())
	}
	_, unavailable := mldsa.GenerateKey(mldsa.MLDSA87())
	if unavailable == nil {
		t.Fatal("the negative-control module provides ML-DSA")
	}
	id, err := NewIdentity()
	if id != nil || !errors.Is(err, unavailable) {
		t.Fatalf("NewIdentity returned %v, %v; want nil and the ML-DSA unavailability error", id, err)
	}

	fixture := loadStoredFormKeys(t)
	defer fixture.identityPrivate.Zero()
	restored, err := IdentityFromPrivate(fixture.identityPrivate, fixture.identityPublic)
	if restored != nil || !errors.Is(err, unavailable) || errors.Is(err, ErrInvalidKey) {
		t.Fatalf("restore accepted an unavailable identity component or hid the module error: %v, %v", restored, err)
	}
	bundle := fixture.bundle()
	verified, err := bundle.Verify(VerifyOptions{
		ExpectedPartyID: fixture.params.PartyID, ExpectedIdentity: fixture.identityPublic,
		Context: fixture.params.Context, Now: fixture.params.Timestamp, MaxAge: time.Hour,
	})
	if verified != nil || !errors.Is(err, unavailable) || errors.Is(err, ErrUsage) {
		t.Fatalf("verification accepted an unavailable identity component or hid the module error: %v, %v", verified, err)
	}
	t.Log("v1.0.0 refused hybrid identity generation, restoration and bundle verification")
}
