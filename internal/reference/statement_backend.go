// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"crypto/sha512"
	"fmt"
	"sync"

	"edo.dev/ake"
)

// statementBackend is an in-memory illustration of ake.StatementBackend. It
// makes the state transitions used by the statement-cluster example concrete,
// but it is not durable: production code extends the same transactions across
// its journal, replicas, snapshots and backups.
type statementBackend struct{ *statementBackendHolder }

// statementBackendHolder keeps the lock and mutable maps two pointers away
// from a backend's fields. fmt can bypass Format for a pointer in an unexported
// field and follow it once; the second pointer is then printed as an address
// instead of traversing mutable maps without their lock.
type statementBackendHolder struct{ *statementBackendState }

type statementBackendState struct {
	mu         sync.Mutex
	entries    map[ake.StatementKeyID]*statementEntry
	receipts   map[statementOperation]statementReceipt
	tombstones map[ake.StatementKeyID]ake.StatementCreationID
}

type statementOperation struct {
	key ake.StatementKeyID
	op  ake.StatementOperationID
}

type statementReceipt struct {
	request ake.StatementDigest
	value   []byte
}

type statementEntry struct {
	creation ake.StatementCreationID
	initial  ake.StatementDigest
	*statementPrivateHolder
}

// statementPrivateHolder keeps private state two pointers away from an entry's
// fields, matching the package's formatting rule for secret-holding values.
type statementPrivateHolder struct{ *statementPrivate }

type statementPrivate struct {
	state  ake.StatementPrivateState
	active bool
}

func (b *statementBackend) Format(f fmt.State, _ rune) {
	writeName(f, "statementBackend(…)", b == nil)
}

func (e *statementEntry) Format(f fmt.State, _ rune) {
	writeName(f, "statementEntry(…)", e == nil)
}

func newStatementBackend() *statementBackend {
	return &statementBackend{
		statementBackendHolder: &statementBackendHolder{&statementBackendState{
			entries:    make(map[ake.StatementKeyID]*statementEntry),
			receipts:   make(map[statementOperation]statementReceipt),
			tombstones: make(map[ake.StatementKeyID]ake.StatementCreationID),
		}},
	}
}

func (b *statementBackend) Stage(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID, state ake.StatementPrivateState) error {
	if ctx == nil {
		return ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, retired := b.tombstones[key]; retired {
		return ake.ErrStatementConflict
	}
	digest := ake.StatementDigest(sha512.Sum384(state))
	if old := b.entries[key]; old != nil {
		if old.creation != creation || old.initial != digest {
			return ake.ErrStatementConflict
		}
		return nil
	}
	b.entries[key] = &statementEntry{
		creation:               creation,
		initial:                digest,
		statementPrivateHolder: &statementPrivateHolder{&statementPrivate{state: state.Clone()}},
	}
	return nil
}

func (b *statementBackend) Activate(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	if ctx == nil {
		return ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	entry := b.entries[key]
	if _, retired := b.tombstones[key]; retired || entry == nil || entry.creation != creation {
		return ake.ErrStatementConflict
	}
	entry.active = true
	return nil
}

func (b *statementBackend) Discard(ctx context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	if ctx == nil {
		return ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if retiredCreation, retired := b.tombstones[key]; retired {
		if retiredCreation != creation {
			return ake.ErrStatementConflict
		}
		return nil
	}
	if entry := b.entries[key]; entry != nil {
		if entry.creation != creation {
			return ake.ErrStatementConflict
		}
		entry.state.Zero()
		delete(b.entries, key)
	}
	b.clearReceipts(key)
	b.tombstones[key] = creation
	return nil
}

func (b *statementBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
	if ctx == nil {
		return nil, ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, retired := b.tombstones[key]; retired {
		return nil, ake.ErrStatementState
	}
	op := statementOperation{key: key, op: operation}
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
	// Lend a disposable copy so a failed or misbehaving callback cannot change
	// the authoritative current state before the transaction commits.
	loan := entry.state.Clone()
	defer loan.Zero()
	next, receipt, err := update(loan)
	if err != nil {
		next.Zero()
		clear(receipt)
		return nil, err
	}
	// The callback owns both outputs, and the interface does not require them
	// to have disjoint backing storage or to be disjoint from current. Clone
	// both committed values before clearing any loaned bytes.
	committedState := next.Clone()
	committedReceipt := bytes.Clone(receipt)
	entry.state.Zero()
	entry.state = committedState
	next.Zero()
	clear(receipt)
	b.receipts[op] = statementReceipt{request: request, value: committedReceipt}
	return bytes.Clone(committedReceipt), nil
}

func (b *statementBackend) Retire(ctx context.Context, key ake.StatementKeyID) error {
	if ctx == nil {
		return ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, retired := b.tombstones[key]; retired {
		return nil
	}
	entry := b.entries[key]
	if entry == nil || !entry.active {
		return ake.ErrStatementState
	}
	creation := entry.creation
	entry.state.Zero()
	delete(b.entries, key)
	b.clearReceipts(key)
	b.tombstones[key] = creation
	return nil
}

// lookupReceipt returns only a receipt that is already committed. It is the
// reference application's recovery path after a policy transition, where
// execute-or-replay Transact is no longer authorized to create a new result.
// The caller verifies the receipt against its retained operation intent.
func (b *statementBackend) lookupReceipt(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID) ([]byte, bool, error) {
	if ctx == nil {
		return nil, false, ake.ErrUsage
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	receipt, ok := b.receipts[statementOperation{key: key, op: operation}]
	if !ok {
		return nil, false, nil
	}
	return bytes.Clone(receipt.value), true, nil
}

func (b *statementBackend) clearReceipts(key ake.StatementKeyID) {
	for operation, receipt := range b.receipts {
		if operation.key == key {
			clear(receipt.value)
			delete(b.receipts, operation)
		}
	}
}
