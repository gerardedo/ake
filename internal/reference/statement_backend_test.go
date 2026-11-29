// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

func statementTestKey(last byte) (id ake.StatementKeyID) {
	id[len(id)-1] = last
	return id
}

func statementTestCreation(last byte) (id ake.StatementCreationID) {
	id[len(id)-1] = last
	return id
}

func statementTestOperation(last byte) (id ake.StatementOperationID) {
	id[len(id)-1] = last
	return id
}

func TestStatementBackendTransactionContract(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(1)
	creation := statementTestCreation(1)
	initial := ake.StatementPrivateState("initial private state")
	wantInitial := bytes.Clone(initial)
	if err := b.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatal(err)
	}
	clear(initial)
	if err := b.Stage(context.Background(), key, creation, wantInitial); err != nil {
		t.Fatalf("exact Stage retry = %v", err)
	}
	if _, err := b.Transact(context.Background(), key, statementTestOperation(9), ake.StatementDigest{9}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		t.Fatal("Transact before Activate invoked update")
		return nil, nil, nil
	}); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Transact before Activate = %v, want ErrStatementState", err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}

	request := ake.StatementDigest{1}
	operation := statementTestOperation(1)
	updates := 0
	receipt, err := b.Transact(context.Background(), key, operation, request, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		updates++
		if !bytes.Equal(current, wantInitial) {
			t.Fatalf("backend retained caller's Stage slice: got %q, want %q", current, wantInitial)
		}
		return ake.StatementPrivateState("next private state"), []byte("committed receipt"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Stage(context.Background(), key, creation, wantInitial); err != nil {
		t.Fatalf("exact Stage retry after state evolution = %v", err)
	}
	if got, want := b.entries[key].state, ake.StatementPrivateState("next private state"); !bytes.Equal(got, want) {
		t.Fatalf("late Stage retry restored state %q, want evolved state %q", got, want)
	}
	storedReceipt, ok, err := b.lookupReceipt(context.Background(), key, operation)
	if err != nil || !ok || !bytes.Equal(storedReceipt, []byte("committed receipt")) {
		t.Fatalf("receipt-only recovery = %q, found %t, %v", storedReceipt, ok, err)
	}
	storedReceipt[0] ^= 0xff
	receipt[0] ^= 0xff
	retry, err := b.Transact(context.Background(), key, operation, request, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		t.Fatal("exact retry invoked update")
		return nil, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(retry), "committed receipt"; got != want {
		t.Fatalf("retry receipt = %q, want %q", got, want)
	}
	if updates != 1 {
		t.Fatalf("updates = %d, want 1", updates)
	}
	if _, err := b.Transact(context.Background(), key, operation, ake.StatementDigest{2}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return nil, nil, nil
	}); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("changed request under one operation id = %v, want ErrStatementConflict", err)
	}

	if err := b.Retire(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if receipt, ok, err := b.lookupReceipt(context.Background(), key, operation); err != nil || ok || receipt != nil {
		t.Fatalf("receipt-only recovery after Retire = %q, found %t, %v", receipt, ok, err)
	}
	if _, err := b.Transact(context.Background(), key, statementTestOperation(2), ake.StatementDigest{3}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return nil, nil, nil
	}); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Transact after Retire = %v, want ErrStatementState", err)
	}
	if err := b.Stage(context.Background(), key, creation, wantInitial); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("Stage after Retire = %v, want ErrStatementConflict", err)
	}
}

func TestStatementBackendDiscardFencesTheCreation(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(2)
	creation := statementTestCreation(2)
	state := ake.StatementPrivateState("private state")
	if err := b.Stage(context.Background(), key, creation, state); err != nil {
		t.Fatal(err)
	}
	if err := b.Discard(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	if err := b.Discard(context.Background(), key, creation); err != nil {
		t.Fatalf("exact Discard retry = %v", err)
	}
	if err := b.Discard(context.Background(), key, statementTestCreation(3)); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("different Discard retry = %v, want ErrStatementConflict", err)
	}
	if err := b.Activate(context.Background(), key, creation); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("Activate after Discard = %v, want ErrStatementConflict", err)
	}
}

func TestStatementBackendClearsCallbackLoansAndRetiredState(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(5)
	creation := statementTestCreation(5)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("initial")); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	superseded := b.entries[key].state
	abortedState := ake.StatementPrivateState("aborted successor state")
	abortedReceipt := []byte("aborted signature receipt")
	abortErr := errors.New("reference test: statement update aborted")
	if _, err := b.Transact(context.Background(), key, statementTestOperation(4), ake.StatementDigest{4}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return abortedState, abortedReceipt, abortErr
	}); !errors.Is(err, abortErr) {
		t.Fatalf("aborted Transact = %v, want callback error", err)
	}
	if !allZero(abortedState) {
		t.Fatal("aborted Transact left the callback's successor-state backing bytes live")
	}
	if !allZero(abortedReceipt) {
		t.Fatal("aborted Transact left the callback's receipt backing bytes live")
	}
	next := ake.StatementPrivateState("successor state")
	receipt := []byte("signature receipt")
	if _, err := b.Transact(context.Background(), key, statementTestOperation(5), ake.StatementDigest{5}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return next, receipt, nil
	}); err != nil {
		t.Fatal(err)
	}
	if !allZero(next) {
		t.Fatal("Transact left the callback's successor-state backing bytes live")
	}
	if !allZero(receipt) {
		t.Fatal("Transact left the callback's receipt backing bytes live")
	}
	if !allZero(superseded) {
		t.Fatal("Transact left the superseded stored private-state backing bytes live")
	}
	stored := b.entries[key].state
	if err := b.Retire(context.Background(), key); err != nil {
		t.Fatal(err)
	}
	if !allZero(stored) {
		t.Fatal("Retire left the stored private-state backing bytes live")
	}
}

func TestStatementBackendClonesOverlappingTransactionOutputsBeforeClearing(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(8)
	creation := statementTestCreation(8)
	want := []byte("one shared state and receipt")
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState(want)); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	var loan ake.StatementPrivateState
	receipt, err := b.Transact(context.Background(), key, statementTestOperation(8), ake.StatementDigest{8}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		loan = current
		return current, current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(receipt, want) {
		t.Fatalf("receipt = %q, want %q", receipt, want)
	}
	if !bytes.Equal(b.entries[key].state, want) {
		t.Fatalf("committed state = %q, want %q", b.entries[key].state, want)
	}
	if !allZero(loan) {
		t.Fatal("Transact left the overlapping callback loan live")
	}
	retry, err := b.Transact(context.Background(), key, statementTestOperation(8), ake.StatementDigest{8}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		t.Fatal("exact retry invoked update")
		return nil, nil, nil
	})
	if err != nil || !bytes.Equal(retry, want) {
		t.Fatalf("exact retry = %q, %v; want %q", retry, err, want)
	}
}

func TestStatementBackendFailedOverlappingUpdateCannotChangeCurrentState(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(14)
	creation := statementTestCreation(14)
	want := ake.StatementPrivateState("authoritative current state")
	if err := b.Stage(context.Background(), key, creation, want); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	updateErr := errors.New("reference test: update failed")
	var loan ake.StatementPrivateState
	if _, err := b.Transact(context.Background(), key, statementTestOperation(14), ake.StatementDigest{14}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		loan = current
		return current, current, updateErr
	}); !errors.Is(err, updateErr) {
		t.Fatalf("failed overlapping update = %v, want injected error", err)
	}
	if !allZero(loan) {
		t.Fatal("failed update left the callback's current-state loan live")
	}
	if !bytes.Equal(b.entries[key].state, want) {
		t.Fatalf("failed update changed current state to %q, want %q", b.entries[key].state, want)
	}
}

func TestStatementBackendClearsCurrentStateLoanOnAbnormalCallbackExit(t *testing.T) {
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit, func(t *testing.T) {
			b := newStatementBackend()
			key := statementTestKey(17)
			creation := statementTestCreation(17)
			want := ake.StatementPrivateState("authoritative state survives abnormal callback exit")
			if err := b.Stage(context.Background(), key, creation, want); err != nil {
				t.Fatal(err)
			}
			if err := b.Activate(context.Background(), key, creation); err != nil {
				t.Fatal(err)
			}
			var loan ake.StatementPrivateState
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = recover() }()
				_, _ = b.Transact(context.Background(), key, statementTestOperation(17), ake.StatementDigest{17}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
					loan = current
					if exit == "panic" {
						panic("reference test: callback panic")
					}
					runtime.Goexit()
					return nil, nil, nil
				})
			}()
			<-done
			if !allZero(loan) {
				t.Fatalf("%s left the callback's private-state loan live", exit)
			}
			if !bytes.Equal(b.entries[key].state, want) {
				t.Fatalf("%s changed authoritative state to %q", exit, b.entries[key].state)
			}
			if _, err := b.Transact(context.Background(), key, statementTestOperation(18), ake.StatementDigest{18}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
				return ake.StatementPrivateState("advanced"), []byte("receipt"), nil
			}); err != nil {
				t.Fatalf("transaction after %s: %v", exit, err)
			}
		})
	}
}

func TestStatementBackendDiscardClearsCommittedReceipts(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(9)
	creation := statementTestCreation(9)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("state")); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	operation := statementTestOperation(9)
	if _, err := b.Transact(context.Background(), key, operation, ake.StatementDigest{9}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return ake.StatementPrivateState("next"), []byte("receipt to erase"), nil
	}); err != nil {
		t.Fatal(err)
	}
	storedReceipt := b.receipts[statementOperation{key: key, op: operation}].value
	if err := b.Discard(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	if !allZero(storedReceipt) {
		t.Fatal("Discard left committed receipt backing bytes live")
	}
	if receipt, found, err := b.lookupReceipt(context.Background(), key, operation); err != nil || found || receipt != nil {
		t.Fatalf("receipt after Discard = %q, found %t, %v", receipt, found, err)
	}
}

func TestStatementBackendRetireRefusesAnAbsentKey(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(10)
	if err := b.Retire(context.Background(), key); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Retire absent key = %v, want ErrStatementState", err)
	}
	creation := statementTestCreation(10)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("later legitimate state")); err != nil {
		t.Fatalf("Stage after refused absent Retire = %v", err)
	}
	if err := b.Retire(context.Background(), key); !errors.Is(err, ake.ErrStatementState) {
		t.Fatalf("Retire staged key = %v, want ErrStatementState", err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatalf("Activate after refused staged Retire = %v", err)
	}
	if err := b.Retire(context.Background(), key); err != nil {
		t.Fatalf("Retire active key = %v", err)
	}
	if err := b.Retire(context.Background(), key); err != nil {
		t.Fatalf("exact Retire retry = %v", err)
	}
	if err := b.Discard(context.Background(), key, creation); err != nil {
		t.Fatalf("matching Discard retry after Retire = %v", err)
	}
	if err := b.Discard(context.Background(), key, statementTestCreation(11)); !errors.Is(err, ake.ErrStatementConflict) {
		t.Fatalf("mismatched Discard retry after Retire = %v, want ErrStatementConflict", err)
	}
}

func TestStatementBackendReceiptCleanupIsPerKey(t *testing.T) {
	b := newStatementBackend()
	operation := statementTestOperation(11)
	for _, last := range []byte{11, 12} {
		key := statementTestKey(last)
		creation := statementTestCreation(last)
		if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState{last}); err != nil {
			t.Fatal(err)
		}
		if err := b.Activate(context.Background(), key, creation); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Transact(context.Background(), key, operation, ake.StatementDigest{last}, func(current ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return current.Clone(), []byte{last, last}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	first := statementTestKey(11)
	second := statementTestKey(12)
	if err := b.Retire(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if receipt, found, err := b.lookupReceipt(context.Background(), first, operation); err != nil || found || receipt != nil {
		t.Fatalf("retired key receipt = %x, found %t, %v", receipt, found, err)
	}
	receipt, found, err := b.lookupReceipt(context.Background(), second, operation)
	if err != nil || !found || !bytes.Equal(receipt, []byte{12, 12}) {
		t.Fatalf("other key receipt = %x, found %t, %v", receipt, found, err)
	}
	if !bytes.Equal(b.entries[second].state, []byte{12}) {
		t.Fatal("retiring one key changed another key's private state")
	}
}

func TestStatementBackendDiscardCleanupIsPerKey(t *testing.T) {
	b := newStatementBackend()
	operation := statementTestOperation(15)
	for _, last := range []byte{15, 16} {
		key := statementTestKey(last)
		creation := statementTestCreation(last)
		if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState{last}); err != nil {
			t.Fatal(err)
		}
		if err := b.Activate(context.Background(), key, creation); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Transact(context.Background(), key, operation, ake.StatementDigest{last}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			return ake.StatementPrivateState{last, last}, []byte{last, last}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	removedKey := statementTestKey(15)
	removedState := b.entries[removedKey].state
	removedReceipt := b.receipts[statementOperation{key: removedKey, op: operation}].value
	if err := b.Discard(context.Background(), removedKey, statementTestCreation(15)); err != nil {
		t.Fatal(err)
	}
	if !allZero(removedState) || !allZero(removedReceipt) {
		t.Fatal("Discard did not erase the selected key's state and receipt")
	}
	keptKey := statementTestKey(16)
	receipt, found, err := b.lookupReceipt(context.Background(), keptKey, operation)
	if err != nil || !found || !bytes.Equal(receipt, []byte{16, 16}) {
		t.Fatalf("other key receipt after Discard = %x, found %t, %v", receipt, found, err)
	}
	if !bytes.Equal(b.entries[keptKey].state, []byte{16, 16}) {
		t.Fatal("discarding one key changed another key's private state")
	}
}

func TestStatementBackendRejectsNilContexts(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(13)
	creation := statementTestCreation(13)
	operation := statementTestOperation(13)
	var nilContext context.Context
	if err := b.Stage(nilContext, key, creation, nil); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Stage nil context = %v, want ErrUsage", err)
	}
	if err := b.Activate(nilContext, key, creation); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Activate nil context = %v, want ErrUsage", err)
	}
	if err := b.Discard(nilContext, key, creation); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Discard nil context = %v, want ErrUsage", err)
	}
	if _, err := b.Transact(nilContext, key, operation, ake.StatementDigest{}, nil); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Transact nil context = %v, want ErrUsage", err)
	}
	if err := b.Retire(nilContext, key); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("Retire nil context = %v, want ErrUsage", err)
	}
	if _, _, err := b.lookupReceipt(nilContext, key, operation); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("lookupReceipt nil context = %v, want ErrUsage", err)
	}
}

func TestStatementBackendFormattingDoesNotExposePrivateState(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(6)
	creation := statementTestCreation(6)
	secret := []byte{0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7, 0xf8, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xfa}
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState(secret)); err != nil {
		t.Fatal(err)
	}
	entry := b.entries[key]
	secrets := map[string][]byte{"statement private state": secret}
	checkNameAlone(t, "statementBackend(…)", b, secrets)
	checkNameAlone(t, "statementEntry(…)", entry, secrets)
}

func TestStatementBackendFormattingDoesNotRaceActivation(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(7)
	creation := statementTestCreation(7)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("private state for concurrent formatting")); err != nil {
		t.Fatal(err)
	}
	entry := b.entries[key]
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for range 1_000 {
			if err := b.Activate(context.Background(), key, creation); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for range 1_000 {
			for _, shape := range hiddenShapes(entry) {
				_ = fmt.Sprint(shape)
			}
		}
	}()
	close(start)
	wg.Wait()
}

func allZero(value []byte) bool {
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

func TestStatementBackendConcurrentRetryCommitsOnce(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(3)
	creation := statementTestCreation(3)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("state")); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}

	const callers = 16
	var updates atomic.Int32
	receipts := make([][]byte, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			receipts[i], errs[i] = b.Transact(context.Background(), key, statementTestOperation(3), ake.StatementDigest{3}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
				updates.Add(1)
				return ake.StatementPrivateState("next"), []byte("one receipt"), nil
			})
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
		if !bytes.Equal(receipts[i], receipts[0]) {
			t.Fatalf("caller %d received a different receipt", i)
		}
	}
	if got := updates.Load(); got != 1 {
		t.Fatalf("updates = %d, want 1", got)
	}
}

type statementBoundaryContext struct {
	context.Context
	once    sync.Once
	checked chan struct{}
}

func (c *statementBoundaryContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestStatementBackendChecksCancellationAfterTakingAuthority(t *testing.T) {
	b := newStatementBackend()
	key := statementTestKey(4)
	creation := statementTestCreation(4)
	if err := b.Stage(context.Background(), key, creation, ake.StatementPrivateState("state")); err != nil {
		t.Fatal(err)
	}
	if err := b.Activate(context.Background(), key, creation); err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithCancel(context.Background())
	ctx := &statementBoundaryContext{Context: base, checked: make(chan struct{})}
	done := make(chan error, 1)
	updated := false
	b.mu.Lock()
	go func() {
		_, err := b.Transact(ctx, key, statementTestOperation(4), ake.StatementDigest{4}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			updated = true
			return ake.StatementPrivateState("next"), []byte("receipt"), nil
		})
		done <- err
	}()
	<-ctx.checked
	cancel()
	b.mu.Unlock()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Transact canceled while awaiting authority = %v, want context.Canceled", err)
	}
	if updated {
		t.Fatal("Transact updated state after cancellation while awaiting authority")
	}
}
