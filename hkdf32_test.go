// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha512"
	"fmt"
	"testing"

	"edo.dev/ake/internal/hkdf32"
)

func TestInternalHKDF32ExpandMatchesCryptoHKDF(t *testing.T) {
	for caseNumber := range 32 {
		prk := sha512.Sum384([]byte(fmt.Sprintf("expand key %d", caseNumber)))
		for _, length := range []int{0, 1, 31, 32, 63, 64, 65, 127, 128, 255, 256, 1024, 1 << 20} {
			info := make([]byte, length)
			for i := range info {
				info[i] = byte(i*131 + caseNumber)
			}
			want, err := hkdf.Expand(sha512.New384, prk[:], string(info), 32)
			if err != nil {
				t.Fatal(err)
			}
			var got [32]byte
			hkdf32.Expand(prk[:], info, &got)
			if !bytes.Equal(got[:], want) {
				t.Fatalf("case %d, info length %d: Expand = %x, crypto/hkdf = %x", caseNumber, length, got, want)
			}
		}
	}
}

func TestInternalHKDF32KeyMatchesCryptoHKDF(t *testing.T) {
	for ikmLength := 0; ikmLength <= hkdf32.MaxIKM; ikmLength++ {
		ikm := make([]byte, ikmLength)
		for i := range ikm {
			ikm[i] = byte(i*193 + ikmLength)
		}
		salt := sha512.Sum384([]byte(fmt.Sprintf("salt %d", ikmLength)))
		info := make([]byte, ikmLength*2+1)
		for i := range info {
			info[i] = byte(i*17 + ikmLength)
		}
		want, err := hkdf.Key(sha512.New384, ikm, salt[:], string(info), 32)
		if err != nil {
			t.Fatal(err)
		}
		var got [32]byte
		hkdf32.Key(ikm, &salt, info, &got)
		if !bytes.Equal(got[:], want) {
			t.Fatalf("IKM length %d: Key = %x, crypto/hkdf = %x", ikmLength, got, want)
		}
		wantFull, err := hkdf.Key(sha512.New384, ikm, salt[:], string(info), sha512.Size384)
		if err != nil {
			t.Fatal(err)
		}
		var full [sha512.Size384]byte
		hkdf32.Key48(ikm, &salt, info, &full)
		if !bytes.Equal(full[:], wantFull) {
			t.Fatalf("IKM length %d: Key48 = %x, crypto/hkdf = %x", ikmLength, full, wantFull)
		}
	}
}

func TestInternalHKDF32InvalidInternalInputsPanic(t *testing.T) {
	for name, call := range map[string]func(){
		"short expand key": func() {
			hkdf32.Expand(make([]byte, sha512.Size384-1), nil, new([32]byte))
		},
		"nil expand output": func() { hkdf32.Expand(make([]byte, sha512.Size384), nil, nil) },
		"long key input": func() {
			hkdf32.Key(make([]byte, hkdf32.MaxIKM+1), new([sha512.Size384]byte), nil, new([32]byte))
		},
		"nil salt":       func() { hkdf32.Key(nil, nil, nil, new([32]byte)) },
		"nil key output": func() { hkdf32.Key(nil, new([sha512.Size384]byte), nil, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("call did not panic")
				}
			}()
			call()
		})
	}
}
