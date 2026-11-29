// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"encoding/binary"
	"testing"
)

func BenchmarkPrepareStatementKey(b *testing.B) {
	identity, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	defer identity.Zero()
	b.ReportAllocs()
	for b.Loop() {
		provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "benchmark-v1", Scope: "statements"}, newMemoryStatementBackend())
		if err != nil {
			b.Fatal(err)
		}
		provisioning.Zero()
	}
}

func benchmarkStatementSigner(b *testing.B, identity *Identity) (*StatementSigner, *VerifiedStatementKey) {
	b.Helper()
	backend := newMemoryStatementBackend()
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "benchmark-v1", Scope: "statements"}, backend)
	if err != nil {
		b.Fatal(err)
	}
	certificate := provisioning.Certificate()
	key, err := VerifyStatementKey(certificate, identity.Public(), "benchmark-v1", "statements")
	if err != nil {
		b.Fatal(err)
	}
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	return signer, key
}

func benchmarkStatementOperation(n uint64) (id StatementOperationID) {
	binary.BigEndian.PutUint64(id[len(id)-8:], n+1)
	return id
}

func BenchmarkStatementSign(b *testing.B) {
	identity, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	defer identity.Zero()
	signer, _ := benchmarkStatementSigner(b, identity)
	defer func() { _ = signer.Close() }()
	statement := []byte("benchmark statement")
	var n uint64
	b.ReportAllocs()
	for b.Loop() {
		if n != 0 && n%1023 == 0 {
			b.StopTimer()
			_ = signer.Close()
			signer, _ = benchmarkStatementSigner(b, identity)
			b.StartTimer()
		}
		if _, err := signer.SignStatement(context.Background(), benchmarkStatementOperation(n), statement); err != nil {
			b.Fatal(err)
		}
		n++
	}
}

func BenchmarkStatementVerify(b *testing.B) {
	identity, err := NewIdentity()
	if err != nil {
		b.Fatal(err)
	}
	defer identity.Zero()
	signer, key := benchmarkStatementSigner(b, identity)
	defer signer.Close()
	statement := []byte("benchmark statement")
	signature, err := signer.SignStatement(context.Background(), benchmarkStatementOperation(0), statement)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := VerifyStatement(key, statement, signature); err != nil {
			b.Fatal(err)
		}
	}
}
