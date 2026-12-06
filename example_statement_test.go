// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"runtime"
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
// Each tombstone keeps the creation id of the key it ended, so that an exact
// Discard retry succeeds and a Discard for another creation is a conflict.
type exampleStatementBackend struct {
	mu         sync.Mutex
	entries    map[ake.StatementKeyID]*exampleStatementEntry
	receipts   map[exampleStatementOperation]exampleStatementReceipt
	tombstones map[ake.StatementKeyID]ake.StatementCreationID
}

func newExampleStatementBackend() *exampleStatementBackend {
	return &exampleStatementBackend{
		entries:    make(map[ake.StatementKeyID]*exampleStatementEntry),
		receipts:   make(map[exampleStatementOperation]exampleStatementReceipt),
		tombstones: make(map[ake.StatementKeyID]ake.StatementCreationID),
	}
}

func (b *exampleStatementBackend) Stage(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID, state ake.StatementPrivateState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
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
	if _, retired := b.tombstones[key]; retired || entry == nil || entry.creation != creation {
		return ake.ErrStatementConflict
	}
	entry.active = true
	return nil
}

func (b *exampleStatementBackend) Discard(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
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

func (b *exampleStatementBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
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
	// The callback gets a copy, cleared on every way out, so that one that
	// fails, panics or writes to what it was lent changes nothing stored.
	loan := entry.state.Clone()
	defer loan.Zero()
	next, receipt, err := update(loan)
	if err != nil {
		next.Zero()
		clear(receipt)
		return nil, err
	}
	// The two outputs may share storage with each other and with the loan,
	// so both are copied before anything is cleared, and the copies are
	// committed together.
	committedState := next.Clone()
	committedReceipt := bytes.Clone(receipt)
	next.Zero()
	clear(receipt)
	entry.state.Zero()
	entry.state = committedState
	b.receipts[op] = exampleStatementReceipt{request: request, value: committedReceipt}
	return bytes.Clone(committedReceipt), nil
}

func (b *exampleStatementBackend) Retire(_ context.Context, key ake.StatementKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, retired := b.tombstones[key]; retired {
		return nil
	}
	entry := b.entries[key]
	if entry == nil || !entry.active {
		return ake.ErrStatementState
	}
	entry.state.Zero()
	delete(b.entries, key)
	b.clearReceipts(key)
	b.tombstones[key] = entry.creation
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

// newActiveExampleStatementKey stages and activates initial under a key and
// creation id that end in last.
func newActiveExampleStatementKey(t *testing.T, last byte, initial ake.StatementPrivateState) (*exampleStatementBackend, ake.StatementKeyID) {
	t.Helper()
	backend := newExampleStatementBackend()
	var key ake.StatementKeyID
	key[len(key)-1] = last
	var creation ake.StatementCreationID
	creation[len(creation)-1] = last
	if err := backend.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatal(err)
	}
	if err := backend.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	return backend, key
}

func exampleStatementAllZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

// The callback's two outputs may share storage with each other and with the
// state it was lent. The backend copies both before it clears anything, so
// what it commits and returns is what the callback returned.
func TestExampleStatementBackendClonesOverlappingOutputsBeforeClearing(t *testing.T) {
	want := []byte("one shared state and receipt")
	backend, key := newActiveExampleStatementKey(t, 3, ake.StatementPrivateState(want))
	var loan ake.StatementPrivateState
	receipt, err := backend.Transact(context.Background(), key, exampleStatementOperationID(3), ake.StatementDigest{3}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		loan = current
		return current, current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(receipt, want) {
		t.Fatalf("receipt = %q, want %q", receipt, want)
	}
	if got := backend.entries[key].state; !bytes.Equal(got, want) {
		t.Fatalf("committed state = %q, want %q", got, want)
	}
	if !exampleStatementAllZero(loan) {
		t.Fatal("Transact left the state it lent to the callback live")
	}
	retry, err := backend.Transact(context.Background(), key, exampleStatementOperationID(3), ake.StatementDigest{3}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		t.Fatal("exact retry invoked update")
		return nil, nil, nil
	})
	if err != nil || !bytes.Equal(retry, want) {
		t.Fatalf("exact retry = %q, %v; want %q", retry, err, want)
	}
}

// A callback that writes to the state it was lent and then fails changes
// nothing the backend holds, and the backend clears the loan.
func TestExampleStatementBackendFailedUpdateCannotChangeCurrentState(t *testing.T) {
	want := []byte("authoritative current state")
	backend, key := newActiveExampleStatementKey(t, 4, ake.StatementPrivateState(bytes.Clone(want)))
	updateErr := errors.New("example test: update failed")
	var loan ake.StatementPrivateState
	if _, err := backend.Transact(context.Background(), key, exampleStatementOperationID(4), ake.StatementDigest{4}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		loan = current
		current[0] ^= 0xff
		return current, current, updateErr
	}); !errors.Is(err, updateErr) {
		t.Fatalf("failed update = %v, want the callback's error", err)
	}
	if got := backend.entries[key].state; !bytes.Equal(got, want) {
		t.Fatalf("failed update changed the current state to %q, want %q", got, want)
	}
	if !exampleStatementAllZero(loan) {
		t.Fatal("failed update left the state it lent to the callback live")
	}
}

// A failed update commits nothing and leaves none of its outputs live; a
// successful one clears the callback's outputs and the superseded state once
// it has committed copies of them.
func TestExampleStatementBackendClearsAbortedAndSupersededState(t *testing.T) {
	backend, key := newActiveExampleStatementKey(t, 5, ake.StatementPrivateState("initial"))
	superseded := backend.entries[key].state
	abortedState := ake.StatementPrivateState("aborted successor state")
	abortedReceipt := []byte("aborted signature receipt")
	abortErr := errors.New("example test: update aborted")
	if _, err := backend.Transact(context.Background(), key, exampleStatementOperationID(5), ake.StatementDigest{5}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return abortedState, abortedReceipt, abortErr
	}); !errors.Is(err, abortErr) {
		t.Fatalf("aborted Transact = %v, want the callback's error", err)
	}
	if !exampleStatementAllZero(abortedState) || !exampleStatementAllZero(abortedReceipt) {
		t.Fatal("aborted Transact left the callback's outputs live")
	}
	next := ake.StatementPrivateState("successor state")
	receipt := []byte("signature receipt")
	got, err := backend.Transact(context.Background(), key, exampleStatementOperationID(6), ake.StatementDigest{6}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return next, receipt, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "signature receipt" || string(backend.entries[key].state) != "successor state" {
		t.Fatalf("Transact returned %q and committed %q", got, backend.entries[key].state)
	}
	if !exampleStatementAllZero(next) || !exampleStatementAllZero(receipt) {
		t.Fatal("Transact left the callback's outputs live after committing copies")
	}
	if !exampleStatementAllZero(superseded) {
		t.Fatal("Transact left the superseded state live")
	}
}

// A callback that panics or ends its goroutine changes nothing the backend
// holds, and the backend clears the loan and releases its lock.
func TestExampleStatementBackendClearsTheLoanOnAbnormalCallbackExit(t *testing.T) {
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit, func(t *testing.T) {
			want := []byte("authoritative state survives abnormal callback exit")
			backend, key := newActiveExampleStatementKey(t, 7, ake.StatementPrivateState(bytes.Clone(want)))
			var loan ake.StatementPrivateState
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_, _ = backend.Transact(context.Background(), key, exampleStatementOperationID(7), ake.StatementDigest{7}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
					loan = current
					if exit == "panic" {
						panic("example test: callback panic")
					}
					runtime.Goexit()
					return nil, nil, nil
				})
			}()
			<-done
			if !exampleStatementAllZero(loan) {
				t.Fatalf("%s left the state lent to the callback live", exit)
			}
			if got := backend.entries[key].state; !bytes.Equal(got, want) {
				t.Fatalf("%s changed the current state to %q", exit, got)
			}
			if _, err := backend.Transact(context.Background(), key, exampleStatementOperationID(8), ake.StatementDigest{8}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
				return ake.StatementPrivateState("advanced"), []byte("receipt"), nil
			}); err != nil {
				t.Fatalf("transaction after %s: %v", exit, err)
			}
		})
	}
}

// Discard keeps the creation id in its tombstone: an exact retry succeeds,
// and a discard for another creation id is a conflict.
func TestExampleStatementBackendDiscardFencesTheCreation(t *testing.T) {
	backend := newExampleStatementBackend()
	var key ake.StatementKeyID
	key[len(key)-1] = 9
	var creation, other ake.StatementCreationID
	creation[len(creation)-1] = 9
	other[len(other)-1] = 10
	if err := backend.Stage(context.Background(), key, creation, ake.StatementPrivateState("private state")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Discard(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	if err := backend.Discard(context.Background(), key, creation); err != nil {
		t.Fatalf("exact Discard retry = %v", err)
	}
	if err := backend.Discard(context.Background(), key, other); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("Discard for another creation = %v, want ErrStatementConflict", err)
	}
	if err := backend.Activate(context.Background(), key, creation); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("Activate after Discard = %v, want ErrStatementConflict", err)
	}
}

// Retire destroys only an active key. An absent or staged key is refused and
// left as it was; an exact retry after retirement succeeds.
func TestExampleStatementBackendRetireRefusesAnAbsentOrStagedKey(t *testing.T) {
	backend := newExampleStatementBackend()
	var key ake.StatementKeyID
	key[len(key)-1] = 11
	var creation, other ake.StatementCreationID
	creation[len(creation)-1] = 11
	other[len(other)-1] = 12
	if err := backend.Retire(context.Background(), key); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Retire of an absent key = %v, want ErrStatementState", err)
	}
	if err := backend.Stage(context.Background(), key, creation, ake.StatementPrivateState("later legitimate state")); err != nil {
		t.Fatalf("Stage after a refused Retire = %v", err)
	}
	if err := backend.Retire(context.Background(), key); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Retire of a staged key = %v, want ErrStatementState", err)
	}
	if err := backend.Activate(context.Background(), key, creation); err != nil {
		t.Fatalf("Activate after a refused Retire = %v", err)
	}
	if err := backend.Retire(context.Background(), key); err != nil {
		t.Fatalf("Retire of an active key = %v", err)
	}
	if err := backend.Retire(context.Background(), key); err != nil {
		t.Fatalf("exact Retire retry = %v", err)
	}
	if err := backend.Discard(context.Background(), key, creation); err != nil {
		t.Fatalf("matching Discard after Retire = %v", err)
	}
	if err := backend.Discard(context.Background(), key, other); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("Discard for another creation after Retire = %v, want ErrStatementConflict", err)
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
	// Zero clears the private state only while no Publish has begun. After
	// that, a failed Publish may have committed at the backend: keep the
	// provisioning and call Publish again, or Abort it, which also destroys
	// a staged copy. This example panics instead.
	defer provisioning.Zero()
	certificate := provisioning.Certificate()
	verified, err := ake.VerifyStatementKey(certificate, identity.Public(), "example-service-v1", "wallet-transactions-v1")
	if err != nil {
		panic(err)
	}
	// A verifier durably stores the pin of the key it verified and from then
	// on checks the certificate against that pin. This example keeps the pin
	// in a variable.
	pin := verified.Pin()
	key, err := ake.VerifyPinnedStatementKey(certificate, pin)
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

	// A production application commits the key id, the operation id and these
	// exact bytes durably before the first SignStatement call, so that after
	// an ambiguous error it retries the same operation and gets the committed
	// signature back (Example_statementRetryAfterLostReply).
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

// errExampleReplyLost stands for a reply that a backend's transaction
// committed and that never reached the caller, such as one on a connection
// that dropped.
var errExampleReplyLost = errors.New("example: the backend's reply was lost")

// exampleLostReplyBackend commits each Transact and, after loseNextReply,
// loses the reply of the next one that commits. Its lock holds each
// Transact from its start to its reply, so that the Transact that reads
// loseNext is the one whose commit it decides about, however many run at
// once.
type exampleLostReplyBackend struct {
	*exampleStatementBackend
	mu       sync.Mutex
	loseNext bool
}

// loseNextReply has the next Transact that commits lose its reply.
func (b *exampleLostReplyBackend) loseNextReply() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.loseNext = true
}

func (b *exampleLostReplyBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	receipt, err := b.exampleStatementBackend.Transact(ctx, key, operation, request, update)
	if err == nil && b.loseNext {
		b.loseNext = false
		clear(receipt)
		return nil, errExampleReplyLost
	}
	return receipt, err
}

// The wrapper loses the reply of exactly one Transact, the next one that
// commits, however many run at once.
func TestExampleLostReplyBackendLosesOneReplyAmongConcurrentTransacts(t *testing.T) {
	ctx := context.Background()
	backend := &exampleLostReplyBackend{exampleStatementBackend: newExampleStatementBackend()}
	var key ake.StatementKeyID
	key[len(key)-1] = 9
	var creation ake.StatementCreationID
	creation[len(creation)-1] = 9
	if err := backend.Stage(ctx, key, creation, ake.StatementPrivateState("state")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Activate(ctx, key, creation); err != nil {
		t.Fatal(err)
	}
	backend.loseNextReply()
	const callers = 8
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			_, errs[i] = backend.Transact(ctx, key, exampleStatementOperationID(byte(10+i)), ake.StatementDigest{byte(10 + i)}, func(state ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
				return state.Clone(), []byte("receipt"), nil
			})
		})
	}
	wg.Wait()
	lost := 0
	for _, err := range errs {
		switch {
		case errors.Is(err, errExampleReplyLost):
			lost++
		case err != nil:
			t.Fatal(err)
		}
	}
	if lost != 1 {
		t.Fatalf("%d of %d concurrent Transacts lost their reply, want 1", lost, callers)
	}
}

// exampleStatementIntent is what an application commits durably before it
// asks for a signature: the statement key, the operation id and the exact
// statement.
type exampleStatementIntent struct {
	key       ake.StatementKeyID
	operation ake.StatementOperationID
	statement []byte
}

// Example_statementRetryAfterLostReply signs an ordinary statement whose
// reply is lost after the backend committed it. The application records the
// intent of every operation before it asks for the signature, this one's
// before the first call. After the error it restores a signer
// from the pinned key and the same backend, as a restarted process does,
// reloads the intent and retries the same operation: the backend returns
// the signature it committed, at the same index, and the next operation
// takes the next leaf. The application applies the statement's effect once,
// keyed by the operation id; a production application does that in the
// transaction that also clears the intent. The maps here stand in for the
// application's database.
func Example_statementRetryAfterLostReply() {
	ctx := context.Background()
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer identity.Zero()

	backend := &exampleLostReplyBackend{exampleStatementBackend: newExampleStatementBackend()}
	provisioning, err := ake.PrepareStatementKey(identity, ake.StatementKeyParams{
		Context: "example-service-v1",
		Scope:   "wallet-transactions-v1",
	}, backend)
	if err != nil {
		panic(err)
	}
	defer provisioning.Zero()
	certificate := provisioning.Certificate()
	verified, err := ake.VerifyStatementKey(certificate, identity.Public(), "example-service-v1", "wallet-transactions-v1")
	if err != nil {
		panic(err)
	}
	pin := verified.Pin()
	signer, err := provisioning.Publish(ctx)
	if err != nil {
		panic(err)
	}

	intents := make(map[ake.StatementOperationID]exampleStatementIntent)
	applied := make(map[ake.StatementOperationID]bool)
	operation := exampleStatementOperationID(1)
	intents[operation] = exampleStatementIntent{
		key:       verified.ID(),
		operation: operation,
		statement: []byte(`{"account":"alice","amount":"10.00","currency":"EUR","nonce":1}`),
	}
	backend.loseNextReply()
	_, err = signer.SignStatement(ctx, operation, intents[operation].statement)
	fmt.Println("reply lost:", errors.Is(err, errExampleReplyLost))
	if err := signer.Close(); err != nil {
		panic(err)
	}

	// The restarted process has the pin, the certificate and the backend.
	key, err := ake.VerifyPinnedStatementKey(certificate, pin)
	if err != nil {
		panic(err)
	}
	restored, err := ake.RestoreStatementSigner(key, backend)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := restored.Close(); err != nil {
			panic(err)
		}
	}()
	intent := intents[operation]
	if intent.key != key.ID() {
		panic("the intent names another statement key")
	}
	signature, err := restored.SignStatement(ctx, intent.operation, intent.statement)
	if err != nil {
		panic(err)
	}
	index, err := ake.VerifyStatement(key, intent.statement, signature)
	if err != nil {
		panic(err)
	}
	fmt.Println("retry index:", index)
	if !applied[intent.operation] {
		applied[intent.operation] = true
		delete(intents, intent.operation)
	}

	// The next operation goes the same way: its intent is recorded before
	// the call, so that a reply lost again is recovered as the first was.
	nextOperation := exampleStatementOperationID(2)
	intents[nextOperation] = exampleStatementIntent{
		key:       key.ID(),
		operation: nextOperation,
		statement: []byte(`{"account":"alice","amount":"5.00","currency":"EUR","nonce":2}`),
	}
	nextIntent := intents[nextOperation]
	nextSignature, err := restored.SignStatement(ctx, nextIntent.operation, nextIntent.statement)
	if err != nil {
		panic(err)
	}
	nextIndex, err := ake.VerifyStatement(key, nextIntent.statement, nextSignature)
	if err != nil {
		panic(err)
	}
	fmt.Println("next operation index:", nextIndex)
	if !applied[nextIntent.operation] {
		applied[nextIntent.operation] = true
		delete(intents, nextIntent.operation)
	}

	// Output:
	// reply lost: true
	// retry index: 0
	// next operation index: 1
}
