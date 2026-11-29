// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"testing"
)

// The standard library, encapsulating to the bridge's ek with the bridge's
// m as its randomness, gives the bridge's ct and ss: the ciphertext the
// known-answer handshake carries is the one m determines, by this
// implementation as by the independent one that recorded it. The NIST
// encapsulation case, whose m this is, gives its own ciphertext and shared
// secret under its own key in the same way.
//
// crypto/mlkem takes its randomness from the system; the derandomised
// encapsulation is in crypto/mlkem/mlkemtest. In FIPS 140-only mode the
// standard library refuses it and the test is skipped.
func TestKEMBridgeVectorCiphertextFollowsFromM(t *testing.T) {
	var bridge kemBridgeVector
	loadJSONFixture(t, "testdata/kat-kem-bridge.json", &bridge)
	var nist struct {
		Ek string `json:"ek"`
		M  string `json:"m"`
		C  string `json:"c"`
		K  string `json:"k"`
	}
	loadJSONFixture(t, "testdata/nist-acvp-mlkem1024-encap.json", &nist)

	for _, c := range []struct {
		name          string
		ek, m, ct, ss string
	}{
		{"the bridge", bridge.Ek, bridge.M, bridge.Ct, bridge.Ss},
		{"the NIST encapsulation case", nist.Ek, nist.M, nist.C, nist.K},
	} {
		ek, err := mlkem.NewEncapsulationKey1024(decodeHexField(t, "ek", c.ek))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		ss, ct, err := mlkemtest.Encapsulate1024(ek, decodeHexField(t, "m", c.m))
		if err != nil {
			t.Skipf("%s: the standard library does not encapsulate with given randomness here: %v", c.name, err)
		}
		if !bytes.Equal(ct, decodeHexField(t, "ct", c.ct)) {
			t.Errorf("%s: encapsulating with m gives another ciphertext than the recorded one", c.name)
		}
		if !bytes.Equal(ss, decodeHexField(t, "ss", c.ss)) {
			t.Errorf("%s: encapsulating with m gives the shared secret %x, and the recorded one is %s", c.name, ss, c.ss)
		}
	}
}

// The library's own encapsulation, the one Initiate and SealEnvelope call,
// gives the NIST encapsulation case's ciphertext and shared secret byte for
// byte, and the bridge's, when the FIPS 203 encapsulation it calls is given
// the case's m as its randomness: its parsing of the key, its checks and
// its copy of the ciphertext into the message's field change nothing.
// Initiate draws m from the system, which is the one difference.
//
// The test is skipped only where the standard library's encapsulation with
// given randomness, called by itself, fails, as it does in FIPS 140-only
// mode. Any error of the library's own encapsulation around it fails the
// test.
func TestLibraryEncapsulationGivesTheNISTCiphertextAndSecret(t *testing.T) {
	var bridge kemBridgeVector
	loadJSONFixture(t, "testdata/kat-kem-bridge.json", &bridge)
	var nist struct {
		Ek string `json:"ek"`
		M  string `json:"m"`
		C  string `json:"c"`
		K  string `json:"k"`
	}
	loadJSONFixture(t, "testdata/nist-acvp-mlkem1024-encap.json", &nist)

	for _, c := range []struct {
		name          string
		ek, m, ct, ss string
	}{
		{"the NIST encapsulation case", nist.Ek, nist.M, nist.C, nist.K},
		{"the bridge", bridge.Ek, bridge.M, bridge.Ct, bridge.Ss},
	} {
		m := decodeHexField(t, "m", c.m)
		ek, err := mlkem.NewEncapsulationKey1024(decodeHexField(t, "ek", c.ek))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, _, err := mlkemtest.Encapsulate1024(ek, m); err != nil {
			t.Skipf("%s: the standard library does not encapsulate with given randomness here: %v", c.name, err)
		}
		ss, ct, err := kemEncapsulateWith(decodeHexField(t, "ek", c.ek), func(ek *mlkem.EncapsulationKey1024) ([]byte, []byte, error) {
			return mlkemtest.Encapsulate1024(ek, m)
		})
		if err != nil {
			t.Fatalf("%s: the library's encapsulation with m: %v", c.name, err)
		}
		if !bytes.Equal(ct[:], decodeHexField(t, "ct", c.ct)) {
			t.Errorf("%s: the library's encapsulation with m gives another ciphertext than the recorded one", c.name)
		}
		if !bytes.Equal(ss, decodeHexField(t, "ss", c.ss)) {
			t.Errorf("%s: the library's encapsulation with m gives the shared secret %x, and the recorded one is %s", c.name, ss, c.ss)
		}
	}
}
