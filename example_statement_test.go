// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"sync"
	"testing"

	"edo.dev/ake"
)

type exampleStatementOperation struct {
	key ake.StatementKeyID
	op  ake.StatementOperationID
}

type exampleStatementReceipt struct {
	request ake.StatementDigest
	value   []byte
}

type exampleStatementEntry struct {
	creation ake.StatementCreationID
	initial  ake.StatementDigest
	state    ake.StatementPrivateState
	active   bool
}

// exampleStatementBackend is deliberately in-memory so the example is
// runnable. A production backend must extend the same transitions across its
// journal, replicas, snapshots and backups, as ake.StatementBackend requires.
type exampleStatementBackend struct {
	mu       sync.Mutex
	entries  map[ake.StatementKeyID]*exampleStatementEntry
	receipts map[exampleStatementOperation]exampleStatementReceipt
	retired  map[ake.StatementKeyID]bool
}

func newExampleStatementBackend() *exampleStatementBackend {
	return &exampleStatementBackend{
		entries:  make(map[ake.StatementKeyID]*exampleStatementEntry),
		receipts: make(map[exampleStatementOperation]exampleStatementReceipt),
		retired:  make(map[ake.StatementKeyID]bool),
	}
}

func (b *exampleStatementBackend) Stage(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID, state ake.StatementPrivateState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired[key] {
		return ake.ErrStatementConflict
	}
	digest := ake.StatementDigest(sha512.Sum384(state))
	if old := b.entries[key]; old != nil {
		if old.creation != creation || old.initial != digest {
			return ake.ErrStatementConflict
		}
		return nil
	}
	b.entries[key] = &exampleStatementEntry{
		creation: creation,
		initial:  digest,
		state:    state.Clone(),
	}
	return nil
}

func (b *exampleStatementBackend) Activate(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry := b.entries[key]
	if b.retired[key] || entry == nil || entry.creation != creation {
		return ake.ErrStatementConflict
	}
	entry.active = true
	return nil
}

func (b *exampleStatementBackend) Discard(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[key]; entry != nil {
		if entry.creation != creation {
			return ake.ErrStatementConflict
		}
		entry.state.Zero()
		delete(b.entries, key)
	}
	b.clearReceipts(key)
	b.retired[key] = true
	return nil
}

func (b *exampleStatementBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if b.retired[key] {
		return nil, ake.ErrStatementState
	}
	op := exampleStatementOperation{key: key, op: operation}
	if done, ok := b.receipts[op]; ok {
		if done.request != request {
			return nil, ake.ErrStatementConflict
		}
		return bytes.Clone(done.value), nil
	}
	entry := b.entries[key]
	if entry == nil || !entry.active {
		return nil, ake.ErrStatementState
	}
	next, receipt, err := update(entry.state)
	if err != nil {
		return nil, err
	}
	entry.state.Zero()
	entry.state = next.Clone()
	next.Zero()
	b.receipts[op] = exampleStatementReceipt{request: request, value: bytes.Clone(receipt)}
	return bytes.Clone(receipt), nil
}

func (b *exampleStatementBackend) Retire(_ context.Context, key ake.StatementKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[key]; entry != nil {
		entry.state.Zero()
		delete(b.entries, key)
	}
	b.clearReceipts(key)
	b.retired[key] = true
	return nil
}

func (b *exampleStatementBackend) clearReceipts(key ake.StatementKeyID) {
	for operation, receipt := range b.receipts {
		if operation.key == key {
			clear(receipt.value)
			delete(b.receipts, operation)
		}
	}
}

func exampleStatementOperationID(last byte) (id ake.StatementOperationID) {
	id[len(id)-1] = last
	return id
}

type exampleTransactionBoundaryContext struct {
	context.Context
	once    sync.Once
	checked chan struct{}
}

func (c *exampleTransactionBoundaryContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestExampleStatementBackendChecksCancellationAfterTakingAuthority(t *testing.T) {
	backend := newExampleStatementBackend()
	var key ake.StatementKeyID
	key[len(key)-1] = 2
	var creation ake.StatementCreationID
	creation[len(creation)-1] = 2
	initial := ake.StatementPrivateState("initial state")
	if err := backend.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatal(err)
	}
	if err := backend.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithCancel(context.Background())
	ctx := &exampleTransactionBoundaryContext{Context: base, checked: make(chan struct{})}
	type result struct {
		err error
	}
	done := make(chan result, 1)
	updated := false
	backend.mu.Lock()
	go func() {
		_, err := backend.Transact(ctx, key, exampleStatementOperationID(2), ake.StatementDigest{2}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			updated = true
			return ake.StatementPrivateState("advanced state"), []byte("receipt"), nil
		})
		done <- result{err: err}
	}()
	<-ctx.checked
	cancel()
	backend.mu.Unlock()
	got := <-done
	if !errors.Is(got.err, context.Canceled) {
		t.Fatalf("Transact canceled while awaiting authority = %v, want context.Canceled", got.err)
	}
	if updated {
		t.Fatal("Transact updated state after cancellation while awaiting authority")
	}
}

func TestExampleStatementBackendStageRetryUsesInitialState(t *testing.T) {
	backend := newExampleStatementBackend()
	var key ake.StatementKeyID
	key[len(key)-1] = 1
	var creation ake.StatementCreationID
	creation[len(creation)-1] = 1
	initial := ake.StatementPrivateState("initial state")
	if err := backend.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatal(err)
	}
	if err := backend.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	_, err := backend.Transact(context.Background(), key, exampleStatementOperationID(1), ake.StatementDigest{1}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return ake.StatementPrivateState("advanced state"), []byte("receipt"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatalf("exact Stage retry after state advance = %v", err)
	}
}

func Example_statementSignatures() {
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer identity.Zero()

	backend := newExampleStatementBackend()
	provisioning, err := ake.PrepareStatementKey(identity, ake.StatementKeyParams{
		Context: "example-service-v1",
		Scope:   "wallet-transactions-v1",
	}, backend)
	if err != nil {
		panic(err)
	}
	defer provisioning.Zero()
	certificate := provisioning.Certificate()
	key, err := ake.VerifyStatementKey(certificate, identity.Public(), "example-service-v1", "wallet-transactions-v1")
	if err != nil {
		panic(err)
	}
	signer, err := provisioning.Publish(ctx)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := signer.Close(); err != nil && !errors.Is(err, ake.ErrStatementClosed) {
			panic(err)
		}
	}()

	statement := []byte(`{"account":"alice","amount":"10.00","currency":"EUR","nonce":1}`)
	signature, err := signer.SignStatement(ctx, exampleStatementOperationID(1), statement)
	if err != nil {
		panic(err)
	}
	index, err := ake.VerifyStatement(key, statement, signature)
	if err != nil {
		panic(err)
	}
	fmt.Println("statement index:", index)

	nextBackend := newExampleStatementBackend()
	nextProvisioning, err := ake.PrepareStatementKey(identity, ake.StatementKeyParams{
		Context:     key.Context(),
		Scope:       key.Scope(),
		Generation:  key.Generation() + 1,
		Predecessor: key.ID(),
	}, nextBackend)
	if err != nil {
		panic(err)
	}
	defer nextProvisioning.Zero()
	nextCertificate := nextProvisioning.Certificate()
	nextSigner, err := nextProvisioning.Publish(ctx)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := nextSigner.Close(); err != nil && !errors.Is(err, ake.ErrStatementClosed) {
			panic(err)
		}
	}()
	// A production application commits these exact bytes, the operation id and
	// the transition intent durably before consuming the predecessor's final
	// leaf. This in-memory example keeps them in variables only so it remains
	// runnable without an application database.
	successorOperation := exampleStatementOperationID(2)
	successorIntent, err := nextCertificate.Marshal()
	if err != nil {
		panic(err)
	}
	authorization, err := signer.SignStatementSuccessor(ctx, successorOperation, nextCertificate)
	if err != nil {
		panic(err)
	}
	nextKey, err := ake.VerifyStatementSuccessor(key, nextCertificate, authorization)
	if err != nil {
		panic(err)
	}
	fmt.Println("successor generation:", nextKey.Generation())
	_ = successorIntent
	// Production code atomically installs this pin with the delivered
	// certificate and authorization before retiring the predecessor.
	_ = nextKey.Pin()

	if err := signer.Retire(ctx); err != nil {
		panic(err)
	}

	// Output:
	// statement index: 0
	// successor generation: 1
}
