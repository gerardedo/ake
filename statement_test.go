// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"edo.dev/ake/internal/xmss"
)

type memoryStatementReceipt struct {
	keyID   StatementKeyID
	request StatementDigest
	receipt []byte
}

type memoryStatementOperation struct {
	keyID       StatementKeyID
	operationID StatementOperationID
}

type memoryStatementEntry struct {
	creation StatementCreationID
	digest   StatementDigest
	state    StatementPrivateState
	active   bool
}

type memoryStatementBackend struct {
	mu                sync.Mutex
	states            map[StatementKeyID]*memoryStatementEntry
	receipts          map[memoryStatementOperation]memoryStatementReceipt
	retired           map[StatementKeyID]bool
	failNext          error
	failStageAfter    error
	failActivateAfter error
	failRetireAfter   error
	stageLoan         StatementPrivateState
	activateSawLoan   bool
	transactCalls     int
}

func newMemoryStatementBackend() *memoryStatementBackend {
	return &memoryStatementBackend{
		states:   make(map[StatementKeyID]*memoryStatementEntry),
		receipts: make(map[memoryStatementOperation]memoryStatementReceipt),
		retired:  make(map[StatementKeyID]bool),
	}
}

func privateStateDigest(state StatementPrivateState) StatementDigest {
	return StatementDigest(sha512.Sum384(state))
}

func (b *memoryStatementBackend) Stage(_ context.Context, keyID StatementKeyID, creationID StatementCreationID, state StatementPrivateState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stageLoan = state
	if b.retired[keyID] {
		return ErrStatementConflict
	}
	if old, ok := b.states[keyID]; ok {
		if old.creation != creationID || old.digest != privateStateDigest(state) {
			return ErrStatementConflict
		}
		return nil
	}
	b.states[keyID] = &memoryStatementEntry{creation: creationID, digest: privateStateDigest(state), state: state.Clone()}
	if b.failStageAfter != nil {
		err := b.failStageAfter
		b.failStageAfter = nil
		return err
	}
	return nil
}

func (b *memoryStatementBackend) Activate(_ context.Context, keyID StatementKeyID, creationID StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, value := range b.stageLoan {
		if value != 0 {
			b.activateSawLoan = true
			break
		}
	}
	entry := b.states[keyID]
	if entry == nil || entry.creation != creationID || b.retired[keyID] {
		return ErrStatementConflict
	}
	entry.active = true
	if b.failActivateAfter != nil {
		err := b.failActivateAfter
		b.failActivateAfter = nil
		return err
	}
	return nil
}

func (b *memoryStatementBackend) Discard(_ context.Context, keyID StatementKeyID, creationID StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.retired[keyID] {
		return nil
	}
	entry := b.states[keyID]
	if entry != nil && entry.creation != creationID {
		return ErrStatementConflict
	}
	if entry != nil {
		entry.state.Zero()
		delete(b.states, keyID)
	}
	for operation, receipt := range b.receipts {
		if receipt.keyID == keyID {
			clear(receipt.receipt)
			delete(b.receipts, operation)
		}
	}
	b.retired[keyID] = true
	return nil
}

func (b *memoryStatementBackend) Transact(_ context.Context, keyID StatementKeyID, operationID StatementOperationID, request StatementDigest, update StatementStateUpdate) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.transactCalls++
	if b.retired[keyID] {
		return nil, ErrStatementState
	}
	operation := memoryStatementOperation{keyID: keyID, operationID: operationID}
	if done, ok := b.receipts[operation]; ok {
		if done.request != request {
			return nil, ErrStatementConflict
		}
		return append([]byte(nil), done.receipt...), nil
	}
	entry := b.states[keyID]
	if entry == nil || !entry.active || b.retired[keyID] {
		return nil, ErrStatementState
	}
	next, receipt, err := update(entry.state)
	if err != nil {
		return nil, err
	}
	entry.state.Zero()
	entry.state = next.Clone()
	next.Zero()
	b.receipts[operation] = memoryStatementReceipt{keyID: keyID, request: request, receipt: append([]byte(nil), receipt...)}
	if b.failNext != nil {
		err := b.failNext
		b.failNext = nil
		return nil, err
	}
	return append([]byte(nil), receipt...), nil
}

type retainingStatementRandomReader struct {
	calls  int
	failAt int
	loans  [][]byte
}

type cancelOnErrCallContext struct {
	context.Context
	calls    int
	cancelAt int
}

func (c *cancelOnErrCallContext) Err() error {
	c.calls++
	if c.calls >= c.cancelAt {
		return context.Canceled
	}
	return nil
}

func (r *retainingStatementRandomReader) Read(p []byte) (int, error) {
	r.calls++
	r.loans = append(r.loans, p)
	for i := range p {
		p[i] = byte(r.calls + i + 1)
	}
	if r.calls == r.failAt {
		return len(p), errors.New("statement random failure")
	}
	return len(p), nil
}

func (b *memoryStatementBackend) Retire(_ context.Context, keyID StatementKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.states[keyID]; entry != nil {
		entry.state.Zero()
		delete(b.states, keyID)
	}
	b.retired[keyID] = true
	for operation, receipt := range b.receipts {
		if receipt.keyID == keyID {
			clear(receipt.receipt)
			delete(b.receipts, operation)
		}
	}
	if b.failRetireAfter != nil {
		err := b.failRetireAfter
		b.failRetireAfter = nil
		return err
	}
	return nil
}

func operationID(n byte) StatementOperationID {
	var id StatementOperationID
	id[len(id)-1] = n
	return id
}

func TestStatementZeroValuesFailClosed(t *testing.T) {
	ctx := context.Background()
	var provisioning StatementProvisioning
	if _, err := provisioning.Publish(ctx); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementProvisioning.Publish = %v, want ErrUsage", err)
	}
	if err := provisioning.Abort(ctx); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementProvisioning.Abort = %v, want ErrUsage", err)
	}
	var signer StatementSigner
	if _, err := signer.SignStatement(ctx, operationID(1), nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementSigner.SignStatement = %v, want ErrUsage", err)
	}
	if _, err := signer.SignStatementSuccessor(ctx, operationID(1), nil); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementSigner.SignStatementSuccessor = %v, want ErrUsage", err)
	}
	if err := signer.Close(); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementSigner.Close = %v, want ErrUsage", err)
	}
	if err := signer.Retire(ctx); !errors.Is(err, ErrUsage) {
		t.Fatalf("zero StatementSigner.Retire = %v, want ErrUsage", err)
	}
}

func TestStatementSecretsIgnoreALateCryptoRandReaderReplacement(t *testing.T) {
	previous := rand.Reader
	rand.Reader = zeroRandomReader{}
	defer func() { rand.Reader = previous }()

	var first [xmss.N]byte
	if err := fillStatementXMSSSeed(&first); err != nil {
		t.Fatal(err)
	}
	defer clear(first[:])
	var second [xmss.N]byte
	if err := fillStatementXMSSSeed(&second); err != nil {
		t.Fatal(err)
	}
	defer clear(second[:])
	if isAllZero(first[:]) || isAllZero(second[:]) || first == second {
		t.Fatal("statement XMSS seeds followed the replaced crypto/rand.Reader or repeated")
	}

	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "random-v1", Scope: "statements"}, newMemoryStatementBackend())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provisioning.Zero)
	state, err := parseStatementState(provisioning.state.held.private, provisioning.state.key)
	if err != nil {
		t.Fatal(err)
	}
	defer state.zero()
	if isAllZero(state.evolving[:]) || isAllZero(state.randomizer[:]) || state.evolving == state.randomizer {
		t.Fatal("prepared statement state followed the replaced crypto/rand.Reader")
	}
}

func TestStatementCreationIDRejectsReservedZeroWithoutLooping(t *testing.T) {
	previous := systemRandom
	systemRandom = zeroRandomReader{}
	defer func() { systemRandom = previous }()
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	if _, err := PrepareStatementKey(identity, StatementKeyParams{Context: "random-v1", Scope: "statements"}, newMemoryStatementBackend()); err == nil || !strings.Contains(err.Error(), "reserved zero value") {
		t.Fatalf("PrepareStatementKey with zero creation id = %v, want reserved-zero error", err)
	}
}

func TestStatementPreparationRejectsClosedIdentityBeforeGeneration(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	identity.Zero()
	if _, err := PrepareStatementKey(identity, StatementKeyParams{Context: "closed-v1", Scope: "statements"}, newMemoryStatementBackend()); !errors.Is(err, ErrZeroed) {
		t.Fatalf("PrepareStatementKey with closed Identity = %v, want ErrZeroed", err)
	}
}

func TestStatementXMSSSeedDrawsAreClearedAfterEveryPreparationExit(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	previous := statementRandom
	defer func() { statementRandom = previous }()
	for failAt := 1; failAt <= 4; failAt++ {
		reader := &retainingStatementRandomReader{failAt: failAt}
		statementRandom.reader = reader
		statementRandom.trusted = true
		provisioning, err := PrepareStatementKey(identity, StatementKeyParams{
			Context: "random-failure-v1",
			Scope:   "statements",
		}, newMemoryStatementBackend())
		if failAt <= 3 {
			if provisioning != nil || err == nil || !strings.Contains(err.Error(), "statement random failure") {
				if provisioning != nil {
					provisioning.Zero()
				}
				t.Fatalf("failure at draw %d = %v, %v; want nil and source error", failAt, provisioning, err)
			}
		} else if err != nil || provisioning == nil {
			t.Fatalf("successful preparation = %v, %v; want provisioning, nil", provisioning, err)
		}
		wantLoans := min(failAt, 3)
		if len(reader.loans) != wantLoans {
			t.Fatalf("exit at draw %d retained %d loans, want %d", failAt, len(reader.loans), wantLoans)
		}
		for i, loan := range reader.loans {
			if !isAllZero(loan) {
				t.Fatalf("exit at draw %d left loan %d uncleared", failAt, i+1)
			}
		}
		if provisioning != nil {
			provisioning.Zero()
		}
	}
}

func TestStatementPreparationRefusesUnrecognizedInitializationReader(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	previous := statementRandom
	defer func() { statementRandom = previous }()
	statementRandom.reader = zeroRandomReader{}
	statementRandom.trusted = false
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{
		Context: "unrecognized-random-v1",
		Scope:   "statements",
	}, newMemoryStatementBackend())
	if provisioning != nil || !errors.Is(err, ErrStatementUnavailable) {
		if provisioning != nil {
			provisioning.Zero()
		}
		t.Fatalf("PrepareStatementKey with unrecognized initialization reader = %v, %v; want nil, ErrStatementUnavailable", provisioning, err)
	}
}

func TestCanceledStatementCallsBeforeDispatchDoNotReachTheBackend(t *testing.T) {
	_, provisioning, _, _, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := signer.SignStatement(ctx, operationID(41), []byte("statement")); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignStatement with pre-canceled context = %v, want context.Canceled", err)
	}
	if _, err := signer.SignStatementSuccessor(ctx, operationID(42), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignStatementSuccessor with pre-canceled context = %v, want context.Canceled", err)
	}
	duringHashing := &cancelOnErrCallContext{Context: context.Background(), cancelAt: 2}
	if _, err := signer.SignStatement(duringHashing, operationID(43), []byte("statement")); !errors.Is(err, context.Canceled) {
		t.Fatalf("SignStatement canceled before dispatch = %v, want context.Canceled", err)
	}
	if duringHashing.calls != 2 {
		t.Fatalf("SignStatement checked context %d times, want entry and pre-dispatch checks", duringHashing.calls)
	}
	backend.mu.Lock()
	calls := backend.transactCalls
	backend.mu.Unlock()
	if calls != 0 {
		t.Fatalf("pre-canceled statement calls reached Transact %d times", calls)
	}
}

func prepareStatementFixture(t testing.TB) (*Identity, *StatementProvisioning, *StatementKeyCertificate, *VerifiedStatementKey, *memoryStatementBackend) {
	t.Helper()
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	backend := newMemoryStatementBackend()
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "example-v1", Scope: "wallet-transactions"}, backend)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provisioning.Zero)
	certificate := provisioning.Certificate()
	wire, err := certificate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := UnmarshalStatementKeyCertificate(wire)
	if err != nil {
		t.Fatal(err)
	}
	key, err := VerifyStatementKey(parsed, identity.Public(), "example-v1", "wallet-transactions")
	if err != nil {
		t.Fatal(err)
	}
	return identity, provisioning, certificate, key, backend
}

func TestStatementSignVerifyAndRetry(t *testing.T) {
	_, provisioning, certificate, key, _ := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	if got := signer.Key(); got == nil || got.ID() != key.ID() {
		t.Fatal("signer did not retain the verified public key")
	}

	statement := []byte(`{"account":"a","amount":7,"nonce":1}`)
	first, err := signer.SignStatement(context.Background(), operationID(1), statement)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != StatementSignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(first), StatementSignatureSize)
	}
	if index, err := VerifyStatement(key, statement, first); err != nil || index != 0 {
		t.Fatalf("VerifyStatement(first) = %d, %v", index, err)
	}
	retry, err := signer.SignStatement(context.Background(), operationID(1), statement)
	if err != nil || !bytes.Equal(retry, first) {
		t.Fatalf("exact retry differs: equal=%t, err=%v", bytes.Equal(retry, first), err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("different")); !errors.Is(err, ErrStatementConflict) {
		t.Fatalf("operation-id reuse = %v, want ErrStatementConflict", err)
	}
	second, err := signer.SignStatement(context.Background(), operationID(2), []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if index, err := VerifyStatement(key, []byte("second"), second); err != nil || index != 1 {
		t.Fatalf("VerifyStatement(second) = %d, %v", index, err)
	}
	if _, err := VerifyStatement(key, []byte("wrong"), first); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("altered statement = %v, want ErrInvalidSignature", err)
	}

	certificate.Signature[0] ^= 1
	if _, err := VerifyStatementKey(certificate, certificate.Identity, certificate.Context, certificate.Scope); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("altered certificate = %v, want ErrInvalidSignature", err)
	}
}

func TestStatementAmbiguousCommitReturnsStoredReceipt(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	ambiguous := errors.New("backend reply lost")
	backend.failNext = ambiguous
	statement := []byte("committed once")
	if _, err := signer.SignStatement(context.Background(), operationID(3), statement); !errors.Is(err, ambiguous) {
		t.Fatalf("first call = %v, want ambiguous backend error", err)
	}
	receipt, err := signer.SignStatement(context.Background(), operationID(3), statement)
	if err != nil {
		t.Fatal(err)
	}
	if index, err := VerifyStatement(key, statement, receipt); err != nil || index != 0 {
		t.Fatalf("stored receipt = %d, %v", index, err)
	}
	next, err := signer.SignStatement(context.Background(), operationID(4), []byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	if index, err := VerifyStatement(key, []byte("next"), next); err != nil || index != 1 {
		t.Fatalf("next receipt = %d, %v", index, err)
	}
}

func TestStatementSignerAuthenticatesReturnedReceiptOnRetry(t *testing.T) {
	ctx := context.Background()
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	statement := []byte("requested")
	op := operationID(1)
	good, err := signer.SignStatement(ctx, op, statement)
	if err != nil {
		t.Fatal(err)
	}
	other, err := signer.SignStatement(ctx, operationID(2), []byte("different"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseStatementSignature(good)
	if err != nil {
		t.Fatal(err)
	}
	otherKey := key.ID()
	otherKey[0] ^= 1
	corrupt := bytes.Clone(good)
	corrupt[len(corrupt)-1] ^= 1
	operation := memoryStatementOperation{keyID: key.ID(), operationID: op}
	stored := backend.receipts[operation]
	for _, test := range []struct {
		name    string
		receipt []byte
	}{
		{"other content", other},
		{"other key", marshalStatementSignature(otherKey, parsed.index, parsed.kind, parsed.static, parsed.xmss)},
		{"other kind", marshalStatementSignature(parsed.keyID, parsed.index, statementKindSuccessor, parsed.static, parsed.xmss)},
		{"inconsistent index", marshalStatementSignature(parsed.keyID, parsed.index+1, parsed.kind, parsed.static, parsed.xmss)},
		{"corrupt signature", corrupt},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Keep the operation and its request digest valid. This faulty
			// backend answers the retry with a substituted receipt.
			substitute := stored
			substitute.receipt = test.receipt
			backend.receipts[operation] = substitute
			got, err := signer.SignStatement(ctx, op, statement)
			if got != nil || !errors.Is(err, ErrStatementState) {
				t.Fatalf("retry returned %d bytes and %v, want nil and ErrStatementState", len(got), err)
			}
		})
	}
	backend.receipts[operation] = stored
	if got, err := signer.SignStatement(ctx, op, statement); err != nil || !bytes.Equal(got, good) {
		t.Fatalf("retry with restored receipt = equal %t, %v", bytes.Equal(got, good), err)
	}
}

func TestStatementConcurrentSigningUsesEachLeafOnce(t *testing.T) {
	_, provisioning, _, key, _ := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })

	const count = 16
	indices := make(chan uint32, count)
	errs := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statement := []byte(fmt.Sprintf("statement-%d", i))
			receipt, err := signer.SignStatement(context.Background(), operationID(byte(i+1)), statement)
			if err != nil {
				errs <- err
				return
			}
			index, err := VerifyStatement(key, statement, receipt)
			if err != nil {
				errs <- err
				return
			}
			indices <- index
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	close(indices)
	seen := make(map[uint32]bool)
	for index := range indices {
		if seen[index] {
			t.Fatalf("XMSS leaf %d was used twice", index)
		}
		seen[index] = true
	}
	if len(seen) != count {
		t.Fatalf("used %d leaves, want %d", len(seen), count)
	}
}

func TestStatementSignatureMutationsFailClosed(t *testing.T) {
	_, provisioning, _, key, _ := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	statement := []byte("mutation target")
	signature, err := signer.SignStatement(context.Background(), operationID(9), statement)
	if err != nil {
		t.Fatal(err)
	}
	staticAt := 5 + len(StatementKeyID{}) + 4 + 1
	for _, at := range []int{
		0, 4, 5, 5 + len(StatementKeyID{}), staticAt - 1,
		staticAt, staticAt + mldsa.MLDSA87SignatureSize,
		staticAt + SignatureSize, StatementSignatureSize - 1,
	} {
		mutated := append([]byte(nil), signature...)
		mutated[at] ^= 1
		if _, err := VerifyStatement(key, statement, mutated); err == nil {
			t.Errorf("mutation at %d verified", at)
		}
	}
	for _, size := range []int{0, 1, StatementSignatureSize - 1, StatementSignatureSize + 1} {
		data := make([]byte, size)
		copy(data, signature)
		if _, err := VerifyStatement(key, statement, data); !errors.Is(err, ErrWire) {
			t.Errorf("signature of %d bytes = %v, want ErrWire", size, err)
		}
	}
}

func TestStatementRetireDestroysStateAndClosesSigner(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("before retirement")); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	state := backend.states[key.ID()].state
	backend.mu.Unlock()
	if len(state) == 0 {
		t.Fatal("backend held no state before retirement")
	}
	if err := signer.Retire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if signer.Key() != nil {
		t.Fatal("retired signer still exposes a key")
	}
	if _, err := signer.SignStatement(context.Background(), operationID(2), []byte("after retirement")); !errors.Is(err, ErrStatementClosed) {
		t.Fatalf("SignStatement after Retire = %v, want ErrStatementClosed", err)
	}
	for i, b := range state {
		if b != 0 {
			t.Fatalf("retired backend state byte %d was not cleared", i)
		}
	}
}

func TestStatementVerifierRejectsAValidXMSSSignatureWithAnotherOuterIndex(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("period zero")); err != nil {
		t.Fatal(err)
	}

	backend.mu.Lock()
	encoded := backend.states[key.ID()].state.Clone()
	backend.mu.Unlock()
	defer encoded.Zero()
	state, err := parseStatementState(encoded, key)
	if err != nil {
		t.Fatal(err)
	}
	defer state.zero()
	const claimedIndex = uint32(0)
	statement := []byte("forged after period zero")
	input := statementInput(key.ID(), claimedIndex, statementKindOrdinary, statement)
	defer clear(input)
	var xmssPublic xmss.PublicKey
	copy(xmssPublic[:], key.public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:])
	var xmssSignature xmss.Signature
	var nextState [xmss.N]byte
	if err := xmss.Sign(&state.evolving, &state.randomizer, &xmssPublic, state.tree, state.index, input, &xmssSignature, &nextState); err != nil {
		t.Fatal(err)
	}
	defer clear(nextState[:])
	if inner, ok := xmss.Index(xmssSignature[:]); !ok || inner == claimedIndex {
		t.Fatalf("constructed inner index = %d, %t; want a different valid index", inner, ok)
	}
	mlPrivate, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), state.mlSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { *mlPrivate = mldsa.PrivateKey{} }()
	edPrivate := ed25519.NewKeyFromSeed(state.edSeed[:])
	defer clear(edPrivate)
	staticSignature, err := signCompositeKeys(mlPrivate, edPrivate, statementSignatureLabel, input, false)
	if err != nil {
		t.Fatal(err)
	}
	receipt := marshalStatementSignature(key.ID(), claimedIndex, statementKindOrdinary, staticSignature, xmssSignature[:])
	if _, err := VerifyStatement(key, statement, receipt); !errors.Is(err, ErrWire) {
		t.Fatalf("mixed-index receipt = %v, want ErrWire", err)
	}
}

func TestStatementVerifierRejectsAnOrdinarySignatureAtTheReservedLeaf(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	if _, err := provisioning.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	encoded := backend.states[key.ID()].state.Clone()
	backend.mu.Unlock()
	defer encoded.Zero()
	state, err := parseStatementState(encoded, key)
	if err != nil {
		t.Fatal(err)
	}
	defer state.zero()
	var reservedState [xmss.N]byte
	if err := xmss.Advance(&state.evolving, xmss.LeafCount-1, &reservedState); err != nil {
		t.Fatal(err)
	}
	defer clear(reservedState[:])
	statement := []byte("ordinary use of reserved leaf")
	input := statementInput(key.ID(), xmss.LeafCount-1, statementKindOrdinary, statement)
	defer clear(input)
	var xmssPublic xmss.PublicKey
	copy(xmssPublic[:], key.public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:])
	var xmssSignature xmss.Signature
	var nextState [xmss.N]byte
	if err := xmss.Sign(&reservedState, &state.randomizer, &xmssPublic, state.tree, xmss.LeafCount-1, input, &xmssSignature, &nextState); err != nil {
		t.Fatal(err)
	}
	defer clear(nextState[:])
	mlPrivate, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), state.mlSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { *mlPrivate = mldsa.PrivateKey{} }()
	edPrivate := ed25519.NewKeyFromSeed(state.edSeed[:])
	defer clear(edPrivate)
	staticSignature, err := signCompositeKeys(mlPrivate, edPrivate, statementSignatureLabel, input, false)
	if err != nil {
		t.Fatal(err)
	}
	receipt := marshalStatementSignature(key.ID(), xmss.LeafCount-1, statementKindOrdinary, staticSignature, xmssSignature[:])
	if _, err := VerifyStatement(key, statement, receipt); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("ordinary signature at reserved leaf = %v, want ErrInvalidSignature", err)
	}
}

func TestStatementProvisioningReconcilesAmbiguousStageAndActivation(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	local := provisioning.state.held.private
	stageLost := errors.New("stage reply lost")
	backend.failStageAfter = stageLost
	if _, err := provisioning.Publish(context.Background()); !errors.Is(err, stageLost) {
		t.Fatalf("ambiguous Stage = %v", err)
	}
	if provisioning.state.phase != statementProvisioningStaging {
		t.Fatalf("phase after ambiguous Stage = %d", provisioning.state.phase)
	}
	restored, err := RestoreStatementSigner(key, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.SignStatement(context.Background(), operationID(1), []byte("must stay inactive")); !errors.Is(err, ErrStatementState) {
		t.Fatalf("sign before activation = %v, want ErrStatementState", err)
	}
	activateLost := errors.New("activate reply lost")
	backend.failActivateAfter = activateLost
	if _, err := provisioning.Publish(context.Background()); !errors.Is(err, activateLost) {
		t.Fatalf("ambiguous Activate = %v", err)
	}
	if backend.activateSawLoan {
		t.Fatal("Activate observed a live copy lent to Stage")
	}
	for i, b := range local {
		if b != 0 {
			t.Fatalf("local period-zero state byte %d survived acknowledged Stage", i)
		}
	}
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(2), []byte("active")); err != nil {
		t.Fatal(err)
	}
}

func TestStatementRetirementTombstoneRefusesDelayedStage(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	original := provisioning.state.held.private.Clone()
	defer original.Zero()
	creationID := provisioning.state.creationID
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("used")); err != nil {
		t.Fatal(err)
	}
	if err := signer.Retire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := backend.Stage(context.Background(), key.ID(), creationID, original); !errors.Is(err, ErrStatementConflict) {
		t.Fatalf("delayed Stage after Retire = %v, want ErrStatementConflict", err)
	}
}

func TestStatementAbortDestroysAnAmbiguouslyActivatedKey(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	lost := errors.New("activate reply lost")
	backend.failActivateAfter = lost
	if _, err := provisioning.Publish(context.Background()); !errors.Is(err, lost) {
		t.Fatalf("ambiguous Activate = %v", err)
	}
	if entry := backend.states[key.ID()]; entry == nil || !entry.active {
		t.Fatal("test did not commit activation before losing its reply")
	}
	if err := provisioning.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if backend.states[key.ID()] != nil || !backend.retired[key.ID()] {
		t.Fatal("Abort did not destroy and tombstone the active record")
	}
	restored, err := RestoreStatementSigner(key, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.SignStatement(context.Background(), operationID(1), []byte("after abort")); !errors.Is(err, ErrStatementState) {
		t.Fatalf("sign after Abort = %v, want ErrStatementState", err)
	}
}

func TestStatementAbortInvalidatesReceiptsMadeAfterAmbiguousActivation(t *testing.T) {
	_, provisioning, _, key, backend := prepareStatementFixture(t)
	lost := errors.New("activate reply lost")
	backend.failActivateAfter = lost
	if _, err := provisioning.Publish(context.Background()); !errors.Is(err, lost) {
		t.Fatalf("ambiguous Activate = %v", err)
	}
	restored, err := RestoreStatementSigner(key, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restored.SignStatement(context.Background(), operationID(1), []byte("committed before abort")); err != nil {
		t.Fatal(err)
	}
	if err := provisioning.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.SignStatement(context.Background(), operationID(1), []byte("committed before abort")); !errors.Is(err, ErrStatementState) {
		t.Fatalf("retry after Abort = %v, want ErrStatementState", err)
	}
}

func TestStatementAmbiguousRetirementBlocksSigningUntilRetry(t *testing.T) {
	_, provisioning, _, _, backend := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("retire reply lost")
	backend.failRetireAfter = lost
	if err := signer.Retire(context.Background()); !errors.Is(err, lost) {
		t.Fatalf("ambiguous Retire = %v", err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("after retirement began")); !errors.Is(err, ErrStatementClosed) {
		t.Fatalf("SignStatement after retirement began = %v, want ErrStatementClosed", err)
	}
	if err := signer.Retire(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStatementSuccessorUsesReservedFinalLeaf(t *testing.T) {
	identity, provisioning, _, key, _ := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(1), []byte("ordinary")); err != nil {
		t.Fatal(err)
	}
	nextBackend := newMemoryStatementBackend()
	nextProvisioning, err := PrepareStatementKey(identity, StatementKeyParams{
		Context:     key.Context(),
		Scope:       key.Scope(),
		Generation:  key.Generation() + 1,
		Predecessor: key.ID(),
	}, nextBackend)
	if err != nil {
		t.Fatal(err)
	}
	nextCertificate := nextProvisioning.Certificate()
	nextSigner, err := nextProvisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := signer.SignStatementSuccessor(context.Background(), operationID(2), nextCertificate)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseStatementSignature(authorization)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.index != xmss.LeafCount-1 || parsed.kind != statementKindSuccessor {
		t.Fatalf("successor authorization = index %d kind %d", parsed.index, parsed.kind)
	}
	nextKey, err := VerifyStatementSuccessor(key, nextCertificate, authorization)
	if err != nil {
		t.Fatal(err)
	}
	if nextKey.ID() != nextSigner.Key().ID() {
		t.Fatal("verified successor differs from published successor")
	}
	wire, err := nextCertificate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	restartedCertificate, err := UnmarshalStatementKeyCertificate(wire)
	if err != nil {
		t.Fatal(err)
	}
	restartedKey, err := VerifyPinnedStatementKey(restartedCertificate, nextKey.Pin())
	if err != nil {
		t.Fatal(err)
	}
	if restartedKey.ID() != nextKey.ID() {
		t.Fatal("durable pin restored another statement key")
	}
	if _, err := VerifyStatement(key, nil, authorization); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("successor as ordinary statement = %v, want ErrInvalidSignature", err)
	}
	if _, err := signer.SignStatement(context.Background(), operationID(3), []byte("too late")); !errors.Is(err, ErrStatementExhausted) {
		t.Fatalf("ordinary statement after successor = %v, want ErrStatementExhausted", err)
	}
	if receipt, err := nextSigner.SignStatement(context.Background(), operationID(1), []byte("new generation")); err != nil {
		t.Fatal(err)
	} else if index, err := VerifyStatement(nextKey, []byte("new generation"), receipt); err != nil || index != 0 {
		t.Fatalf("new generation statement = %d, %v", index, err)
	}

	siblingBackend := newMemoryStatementBackend()
	sibling, err := PrepareStatementKey(identity, StatementKeyParams{Context: key.Context(), Scope: key.Scope(), Generation: key.Generation() + 1, Predecessor: key.ID()}, siblingBackend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyStatementSuccessor(key, sibling.Certificate(), authorization); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("authorization of a sibling successor = %v, want ErrInvalidSignature", err)
	}
}

// The reserved final leaf authorizes one successor. A second, different
// successor would sign at that leaf again: a verifier accepts either
// authorization, so only the signer's refusal keeps the one-time key single
// use and the lineage unforked. An exact retry of the first authorization
// still returns it, before and after the refused attempt.
func TestStatementKeyAuthorizesOnlyOneSuccessor(t *testing.T) {
	identity, provisioning, _, key, _ := prepareStatementFixture(t)
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signer.Close() })
	successor := func() *StatementKeyCertificate {
		p, err := PrepareStatementKey(identity, StatementKeyParams{
			Context:     key.Context(),
			Scope:       key.Scope(),
			Generation:  key.Generation() + 1,
			Predecessor: key.ID(),
		}, newMemoryStatementBackend())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Zero)
		return p.Certificate()
	}
	first, second := successor(), successor()

	authorization, err := signer.SignStatementSuccessor(context.Background(), operationID(1), first)
	if err != nil {
		t.Fatal(err)
	}
	if retry, err := signer.SignStatementSuccessor(context.Background(), operationID(1), first); err != nil || !bytes.Equal(retry, authorization) {
		t.Fatalf("exact retry of the successor authorization = equal %t, %v", bytes.Equal(retry, authorization), err)
	}
	for attempt := range 2 {
		if _, err := signer.SignStatementSuccessor(context.Background(), operationID(2), second); !errors.Is(err, ErrStatementExhausted) {
			t.Fatalf("second successor, attempt %d = %v, want ErrStatementExhausted", attempt+1, err)
		}
	}
	if _, err := signer.SignStatement(context.Background(), operationID(3), []byte("after rotation")); !errors.Is(err, ErrStatementExhausted) {
		t.Fatalf("ordinary statement after rotation = %v, want ErrStatementExhausted", err)
	}
	if retry, err := signer.SignStatementSuccessor(context.Background(), operationID(1), first); err != nil || !bytes.Equal(retry, authorization) {
		t.Fatalf("exact retry after the refused successor = equal %t, %v", bytes.Equal(retry, authorization), err)
	}
	if _, err := VerifyStatementSuccessor(key, first, authorization); err != nil {
		t.Fatalf("the one successor no longer verifies: %v", err)
	}
}

type panicStatementBackend struct {
	*memoryStatementBackend
	panicStage    bool
	panicTransact bool
	lent          StatementPrivateState
	update        StatementStateUpdate
}

type reentrantStatementBackend struct {
	*memoryStatementBackend
	provisioning *StatementProvisioning
	signer       *StatementSigner
	abortErr     error
	retireErr    error
}

type blockingStatementRetireBackend struct {
	*memoryStatementBackend
	entered chan struct{}
	release chan struct{}
	err     error
}

func (b *blockingStatementRetireBackend) Retire(ctx context.Context, keyID StatementKeyID) error {
	close(b.entered)
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	if b.err != nil {
		return b.err
	}
	return b.memoryStatementBackend.Retire(ctx, keyID)
}

func (b *reentrantStatementBackend) Activate(ctx context.Context, keyID StatementKeyID, creationID StatementCreationID) error {
	if b.provisioning != nil {
		b.abortErr = b.provisioning.Abort(ctx)
	}
	return b.memoryStatementBackend.Activate(ctx, keyID, creationID)
}

func (b *reentrantStatementBackend) Retire(ctx context.Context, keyID StatementKeyID) error {
	if b.signer != nil {
		b.retireErr = b.signer.Retire(ctx)
	}
	return b.memoryStatementBackend.Retire(ctx, keyID)
}

func (b *panicStatementBackend) Stage(ctx context.Context, keyID StatementKeyID, creationID StatementCreationID, state StatementPrivateState) error {
	if b.panicStage {
		b.lent = state
		panic("stage panic")
	}
	return b.memoryStatementBackend.Stage(ctx, keyID, creationID, state)
}

func (b *panicStatementBackend) Transact(ctx context.Context, keyID StatementKeyID, operationID StatementOperationID, request StatementDigest, update StatementStateUpdate) ([]byte, error) {
	if b.panicTransact {
		b.update = update
		panic("transact panic")
	}
	return b.memoryStatementBackend.Transact(ctx, keyID, operationID, request, update)
}

func catchPanic(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()
	return false
}

func TestStatementBackendPanicsDoNotLeakLoansOrWedgeHandles(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	backend := &panicStatementBackend{memoryStatementBackend: newMemoryStatementBackend(), panicStage: true}
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "example-v1", Scope: "panic"}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if !catchPanic(func() { _, _ = provisioning.Publish(context.Background()) }) {
		t.Fatal("Stage did not panic")
	}
	for i, b := range backend.lent {
		if b != 0 {
			t.Fatalf("borrowed Stage copy byte %d survived panic", i)
		}
	}
	backend.panicStage = false
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	backend.panicTransact = true
	if !catchPanic(func() { _, _ = signer.SignStatement(context.Background(), operationID(1), []byte("panic")) }) {
		t.Fatal("Transact did not panic")
	}
	backend.panicTransact = false
	if backend.update == nil {
		t.Fatal("backend retained no update callback")
	}
	if _, _, err := backend.update(nil); !errors.Is(err, ErrStatementState) {
		t.Fatalf("callback after Transact panic = %v, want ErrStatementState", err)
	}
	if signer.Key() == nil {
		t.Fatal("panic wedged or closed signer")
	}
	if _, err := signer.SignStatement(context.Background(), operationID(2), []byte("after panic")); err != nil {
		t.Fatal(err)
	}
}

func TestStatementLifecycleRejectsBackendReentry(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	backend := &reentrantStatementBackend{memoryStatementBackend: newMemoryStatementBackend()}
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "example-v1", Scope: "reentry"}, backend)
	if err != nil {
		t.Fatal(err)
	}
	backend.provisioning = provisioning
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(backend.abortErr, ErrStatementBusy) {
		t.Fatalf("Abort reentered from Activate = %v, want ErrStatementBusy", backend.abortErr)
	}
	backend.signer = signer
	if err := signer.Retire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(backend.retireErr, ErrStatementBusy) {
		t.Fatalf("Retire reentered from Retire = %v, want ErrStatementBusy", backend.retireErr)
	}
}

func TestStatementCloseCannotRemoveAnAmbiguousRetirementRetry(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Zero)
	backend := &blockingStatementRetireBackend{
		memoryStatementBackend: newMemoryStatementBackend(),
		entered:                make(chan struct{}),
		release:                make(chan struct{}),
		err:                    errors.New("retirement reply lost"),
	}
	provisioning, err := PrepareStatementKey(identity, StatementKeyParams{Context: "example-v1", Scope: "retire-close"}, backend)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	retired := make(chan error, 1)
	go func() { retired <- signer.Retire(context.Background()) }()
	<-backend.entered
	if err := signer.Close(); !errors.Is(err, ErrStatementBusy) {
		t.Fatalf("Close during Retire = %v, want ErrStatementBusy", err)
	}
	close(backend.release)
	if err := <-retired; !errors.Is(err, backend.err) {
		t.Fatalf("Retire = %v, want ambiguous backend error", err)
	}
	backend.err = nil
	backend.entered = make(chan struct{})
	backend.release = make(chan struct{})
	go func() {
		<-backend.entered
		close(backend.release)
	}()
	if err := signer.Retire(context.Background()); err != nil {
		t.Fatalf("Retire retry = %v", err)
	}
}
