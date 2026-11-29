// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"edo.dev/ake/internal/xmss"
)

func FuzzUnmarshalStatementKeyCertificate(f *testing.F) {
	identity, provisioning, certificate, _, _ := prepareStatementFixture(f)
	defer identity.Zero()
	defer provisioning.Zero()
	wire, err := certificate.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Add([]byte("AKSC"))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, encoded []byte) {
		certificate, err := UnmarshalStatementKeyCertificate(encoded)
		if err != nil {
			return
		}
		roundTrip, err := certificate.Marshal()
		if err != nil {
			t.Fatalf("decoded certificate did not marshal: %v", err)
		}
		if !bytes.Equal(roundTrip, encoded) {
			t.Fatal("decoded statement certificate did not round-trip canonically")
		}
	})
}

func FuzzVerifyStatementFailsClosed(f *testing.F) {
	identity, provisioning, _, key, _ := prepareStatementFixture(f)
	defer identity.Zero()
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		f.Fatal(err)
	}
	defer signer.Close()
	validStatement := []byte("statement verifier fuzz seed")
	validSignature, err := signer.SignStatement(context.Background(), operationID(1), validStatement)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte{0}, []byte(nil))
	f.Add([]byte(nil), []byte{0})
	f.Add([]byte{1, 7}, []byte{2, 9})
	f.Add([]byte(nil), []byte{0, 0x1b, 0x58})
	f.Fuzz(func(t *testing.T, statementPlan, signaturePlan []byte) {
		statement := mutateStatementFuzzValue(validStatement, statementPlan)
		signature := mutateStatementFuzzValue(validSignature, signaturePlan)
		index, err := VerifyStatement(key, statement, signature)
		unchanged := len(statementPlan) == 0 && len(signaturePlan) == 0
		if unchanged {
			if err != nil || index != 0 {
				t.Fatalf("VerifyStatement(valid) = %d, %v; want 0, nil", index, err)
			}
			return
		}
		if err == nil {
			t.Fatal("VerifyStatement accepted a mutated statement or signature")
		}
		if !errors.Is(err, ErrWire) && !errors.Is(err, ErrInvalidSignature) && !errors.Is(err, ErrKeyMismatch) {
			t.Fatalf("VerifyStatement returned unclassified error %v", err)
		}
	})
}

func FuzzStatementPrivateStateFailsClosed(f *testing.F) {
	identity, provisioning, _, key, _ := prepareStatementFixture(f)
	defer identity.Zero()
	defer provisioning.Zero()
	validState := provisioning.state.held.private.Clone()
	defer validState.Zero()
	f.Add([]byte(nil))
	f.Add([]byte{0})
	f.Add([]byte{1, 17})
	f.Add([]byte{2, 5, 9})
	f.Add([]byte{0, 0xfd, 0xe8})
	f.Add([]byte{1, 0xfd, 0xe8})
	for mode := byte(0); mode < 8; mode++ {
		f.Add([]byte{0x80 | mode, 3, 11})
	}
	f.Fuzz(func(t *testing.T, plan []byte) {
		encoded := mutateStatementPrivateStateFuzzValue(validState, plan)
		state, err := parseStatementState(StatementPrivateState(encoded), key)
		if len(plan) == 0 {
			if err != nil {
				t.Fatalf("parseStatementState(valid) = %v", err)
			}
			state.zero()
			return
		}
		if err == nil {
			state.zero()
			t.Fatal("parseStatementState accepted mutated private state")
		}
	})
}

// mutateStatementPrivateStateFuzzValue exercises both the unkeyed checksum's
// damage detection and the semantic checks that follow a valid checksum.
func mutateStatementPrivateStateFuzzValue(valid StatementPrivateState, plan []byte) []byte {
	if len(plan) == 0 || plan[0]&0x80 == 0 {
		return mutateStatementFuzzValue(valid, plan)
	}
	out := valid.Clone()
	keyIDAt := statementStateHeader
	indexAt := keyIDAt + sha512.Size384
	mlAt := indexAt + 4
	edAt := mlAt + mldsa.PrivateKeySize
	evolvingAt := edAt + ed25519.SeedSize
	randomizerAt := evolvingAt + xmss.N
	mask := plan[len(plan)-1] | 1
	switch plan[0] & 7 {
	case 0:
		out[keyIDAt+statementFuzzPosition(plan, sha512.Size384)] ^= mask
	case 1:
		binary.BigEndian.PutUint32(out[indexAt:indexAt+4], ^uint32(0))
	case 2:
		out[mlAt+statementFuzzPosition(plan, mldsa.PrivateKeySize)] ^= mask
	case 3:
		out[edAt+statementFuzzPosition(plan, ed25519.SeedSize)] ^= mask
	case 4:
		clear(out[evolvingAt : evolvingAt+xmss.N])
	case 5:
		clear(out[randomizerAt : randomizerAt+xmss.N])
	case 6:
		out[statementFuzzPosition(plan, len(statementStateMagic))] ^= mask
	case 7:
		out[4] ^= mask
	}
	out.rechecksum()
	return out
}

// mutateStatementFuzzValue interprets arbitrary fuzzer bytes as a mutation
// plan over a worker-local valid fixture. Every non-empty plan changes the
// result, so a successful verification or parse has an unambiguous oracle.
func mutateStatementFuzzValue(valid, plan []byte) []byte {
	out := bytes.Clone(valid)
	if len(plan) == 0 {
		return out
	}
	switch plan[0] % 3 {
	case 0:
		if len(out) == 0 {
			return []byte{plan[0] | 1}
		}
		out[statementFuzzPosition(plan, len(out))] ^= plan[len(plan)-1] | 1
	case 1:
		if len(out) == 0 {
			return []byte{plan[0] | 1}
		}
		cut := statementFuzzPosition(plan, len(out))
		out = out[:cut]
	case 2:
		out = append(out, plan...)
	}
	return out
}

func statementFuzzPosition(plan []byte, length int) int {
	var position uint64
	end := min(len(plan), 9)
	for _, b := range plan[1:end] {
		position = position<<8 | uint64(b)
	}
	return int(position % uint64(length))
}
