// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"edo.dev/ake"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	statementCertLabel = "AKE-STATEMENT-KEY-CERT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256"
	statementSigLabel  = "AKE-STATEMENT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256"
	statementInputTag  = "ake-statement-input-v1"
	xmssN              = 32
	xmssHeight         = 10
	xmssWOTSLen        = 67
	xmssWOTSSigSize    = xmssN * xmssWOTSLen
	xmssSigSize        = 4 + xmssN + xmssWOTSSigSize + xmssHeight*xmssN
)

type statementOperation struct {
	key ake.StatementKeyID
	op  ake.StatementOperationID
}

type statementReceipt struct {
	request ake.StatementDigest
	wire    []byte
}

type statementEntry struct {
	creation ake.StatementCreationID
	initial  ake.StatementDigest
	state    ake.StatementPrivateState
	active   bool
}

type statementBackend struct {
	mu       sync.Mutex
	entries  map[ake.StatementKeyID]*statementEntry
	receipts map[statementOperation]statementReceipt
	retired  map[ake.StatementKeyID]bool
}

func newStatementBackend() *statementBackend {
	return &statementBackend{
		entries:  make(map[ake.StatementKeyID]*statementEntry),
		receipts: make(map[statementOperation]statementReceipt),
		retired:  make(map[ake.StatementKeyID]bool),
	}
}

func (b *statementBackend) Stage(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID, state ake.StatementPrivateState) error {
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
	b.entries[key] = &statementEntry{
		creation: creation,
		initial:  digest,
		state:    state.Clone(),
	}
	return nil
}

func (b *statementBackend) Activate(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	entry := b.entries[key]
	if b.retired[key] || entry == nil || entry.creation != creation {
		return ake.ErrStatementConflict
	}
	entry.active = true
	return nil
}

func (b *statementBackend) Discard(_ context.Context, key ake.StatementKeyID, creation ake.StatementCreationID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[key]; entry != nil {
		if entry.creation != creation {
			return ake.ErrStatementConflict
		}
		entry.state.Zero()
		delete(b.entries, key)
	}
	b.retired[key] = true
	b.clearReceipts(key)
	return nil
}

func (b *statementBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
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
	op := statementOperation{key: key, op: operation}
	if old, ok := b.receipts[op]; ok {
		if old.request != request {
			return nil, ake.ErrStatementConflict
		}
		return bytes.Clone(old.wire), nil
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
	b.receipts[op] = statementReceipt{request: request, wire: bytes.Clone(receipt)}
	return bytes.Clone(receipt), nil
}

func (b *statementBackend) Retire(_ context.Context, key ake.StatementKeyID) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if entry := b.entries[key]; entry != nil {
		entry.state.Zero()
		delete(b.entries, key)
	}
	b.retired[key] = true
	b.clearReceipts(key)
	return nil
}

func (b *statementBackend) clearReceipts(key ake.StatementKeyID) {
	for op, receipt := range b.receipts {
		if op.key == key {
			clear(receipt.wire)
			delete(b.receipts, op)
		}
	}
}

func statementOp(n byte) (id ake.StatementOperationID) {
	id[len(id)-1] = n
	return id
}

type transactionBoundaryContext struct {
	context.Context
	once    sync.Once
	checked chan struct{}
}

func (c *transactionBoundaryContext) Err() error {
	err := c.Context.Err()
	c.once.Do(func() { close(c.checked) })
	return err
}

func TestStatementBackendChecksCancellationAfterTakingAuthority(t *testing.T) {
	backend := newStatementBackend()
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
	ctx := &transactionBoundaryContext{Context: base, checked: make(chan struct{})}
	done := make(chan error, 1)
	updated := false
	backend.mu.Lock()
	go func() {
		_, err := backend.Transact(ctx, key, statementOp(2), ake.StatementDigest{2}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
			updated = true
			return ake.StatementPrivateState("advanced state"), []byte("receipt"), nil
		})
		done <- err
	}()
	<-ctx.checked
	cancel()
	backend.mu.Unlock()
	err := <-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Transact canceled while awaiting authority = %v, want context.Canceled", err)
	}
	if updated {
		t.Fatal("Transact updated state after cancellation while awaiting authority")
	}
}

func TestStatementBackendStageRetryUsesInitialState(t *testing.T) {
	backend := newStatementBackend()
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
	_, err := backend.Transact(context.Background(), key, statementOp(1), ake.StatementDigest{1}, func(ake.StatementPrivateState) (ake.StatementPrivateState, []byte, error) {
		return ake.StatementPrivateState("advanced state"), []byte("receipt"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Stage(context.Background(), key, creation, initial); err != nil {
		t.Fatalf("exact Stage retry after state advance = %v", err)
	}
}

func appendU16(out []byte, value []byte) []byte {
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

func independentStatementCertificateBody(c *ake.StatementKeyCertificate) []byte {
	var out []byte
	out = append(out, "AKSC"...)
	out = append(out, 1)
	out = append(out, c.Identity[:]...)
	out = appendU16(out, []byte(c.Context))
	out = appendU16(out, []byte(c.Scope))
	out = binary.BigEndian.AppendUint64(out, c.Generation)
	out = append(out, c.Predecessor[:]...)
	out = append(out, c.PublicKey[:]...)
	return out
}

func independentCompositeRepresentative(label string, message []byte) []byte {
	digest := sha512.Sum512(message)
	out := append([]byte("CompositeAlgorithmSignatures2025"+label+"\x00"), digest[:]...)
	return out
}

func independentVerifyComposite(t *testing.T, public, signature []byte, label string, message []byte) {
	t.Helper()
	if len(public) < mldsa87.PublicKeySize+ed25519.PublicKeySize || len(signature) != mldsa87.SignatureSize+ed25519.SignatureSize {
		t.Fatal("composite key or signature has the wrong size")
	}
	var ml mldsa87.PublicKey
	if err := ml.UnmarshalBinary(public[:mldsa87.PublicKeySize]); err != nil {
		t.Fatal(err)
	}
	representative := independentCompositeRepresentative(label, message)
	defer clear(representative)
	if !mldsa87.Verify(&ml, representative, []byte(label), signature[:mldsa87.SignatureSize]) {
		t.Fatal("CIRCL refused the ML-DSA-87 component")
	}
	if !ed25519.Verify(ed25519.PublicKey(public[mldsa87.PublicKeySize:mldsa87.PublicKeySize+ed25519.PublicKeySize]), representative, signature[mldsa87.SignatureSize:]) {
		t.Fatal("crypto/ed25519 refused the Ed25519 component")
	}
}

func independentStatementInput(key ake.StatementKeyID, index uint32, kind byte, statement []byte) []byte {
	digest := sha512.Sum384(statement)
	out := append([]byte(statementInputTag), key[:]...)
	out = binary.BigEndian.AppendUint32(out, index)
	out = append(out, kind)
	out = append(out, digest[:]...)
	return out
}

func independentVerifyStatementCertificate(t *testing.T, certificate *ake.StatementKeyCertificate) []byte {
	t.Helper()
	body := independentStatementCertificateBody(certificate)
	wire, err := certificate.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := append(bytes.Clone(body), certificate.Signature...)
	if !bytes.Equal(wire, want) {
		t.Fatal("certificate wire differs from the independent body and signature framing")
	}
	independentVerifyComposite(t, certificate.Identity[:], wire[len(body):], statementCertLabel, body)
	return body
}

func independentVerifyStatement(t *testing.T, key *ake.VerifiedStatementKey, statement, wire []byte, wantKind byte, wantIndex uint32) {
	t.Helper()
	staticSize := mldsa87.SignatureSize + ed25519.SignatureSize
	if len(wire) != ake.StatementSignatureSize || string(wire[:4]) != "AKSG" || wire[4] != 1 {
		t.Fatal("statement signature header or size differs")
	}
	at := 5
	keyID := key.ID()
	if !bytes.Equal(wire[at:at+48], keyID[:]) {
		t.Fatal("statement signature names another key")
	}
	at += 48
	index := binary.BigEndian.Uint32(wire[at : at+4])
	at += 4
	kind := wire[at]
	at++
	if index != wantIndex || kind != wantKind {
		t.Fatalf("statement signature position = (%d,%d), want (%d,%d)", index, kind, wantIndex, wantKind)
	}
	input := independentStatementInput(keyID, index, kind, statement)
	defer clear(input)
	public := key.PublicKey()
	independentVerifyComposite(t, public[:], wire[at:at+staticSize], statementSigLabel, input)
	at += staticSize
	xmssSignature := wire[at:]
	if binary.BigEndian.Uint32(xmssSignature[:4]) != index {
		t.Fatal("statement signature's outer and XMSS positions differ")
	}
	if !independentXMSSVerify(public[mldsa87.PublicKeySize+ed25519.PublicKeySize:], input, xmssSignature) {
		t.Fatal("independent RFC 8391 verifier refused the XMSS component")
	}
}

func TestIndependentStatementSignatureConformance(t *testing.T) {
	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	backend := newStatementBackend()
	provisioning, err := ake.PrepareStatementKey(identity, ake.StatementKeyParams{Context: "conformance-v1", Scope: "transaction-approval"}, backend)
	if err != nil {
		t.Fatal(err)
	}
	defer provisioning.Zero()
	certificate := provisioning.Certificate()
	body := independentVerifyStatementCertificate(t, certificate)
	id := ake.StatementKeyID(sha512.Sum384(body))
	key, err := ake.VerifyStatementKey(certificate, identity.Public(), "conformance-v1", "transaction-approval")
	if err != nil || key.ID() != id {
		t.Fatalf("VerifyStatementKey = %v, %v", key, err)
	}
	signer, err := provisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	statement := []byte("approve transfer 7 from account A to B")
	signature, err := signer.SignStatement(context.Background(), statementOp(1), statement)
	if err != nil {
		t.Fatal(err)
	}
	independentVerifyStatement(t, key, statement, signature, 1, 0)

	nextBackend := newStatementBackend()
	nextProvisioning, err := ake.PrepareStatementKey(identity, ake.StatementKeyParams{
		Context: "conformance-v1", Scope: "transaction-approval", Generation: 1, Predecessor: key.ID(),
	}, nextBackend)
	if err != nil {
		t.Fatal(err)
	}
	defer nextProvisioning.Zero()
	nextCertificate := nextProvisioning.Certificate()
	nextBody := independentVerifyStatementCertificate(t, nextCertificate)
	nextSigner, err := nextProvisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer nextSigner.Close()
	authorization, err := signer.SignStatementSuccessor(context.Background(), statementOp(2), nextCertificate)
	if err != nil {
		t.Fatal(err)
	}
	independentVerifyStatement(t, key, nextBody, authorization, 2, 1023)
	next, err := ake.VerifyStatementSuccessor(key, nextCertificate, authorization)
	if err != nil || next.ID() != nextSigner.Key().ID() {
		t.Fatalf("VerifyStatementSuccessor = %v, %v", next, err)
	}
}

type independentXMSSAddress [8]uint32

func (a *independentXMSSAddress) typ(v uint32) { a[3], a[4], a[5], a[6], a[7] = v, 0, 0, 0, 0 }

func (a independentXMSSAddress) bytes() (out [32]byte) {
	for i, value := range a {
		binary.BigEndian.PutUint32(out[4*i:], value)
	}
	return out
}

func xmssU32(v uint32) (out [32]byte) { binary.BigEndian.PutUint32(out[28:], v); return out }

func xmssPRF(key, input []byte) [32]byte {
	block := make([]byte, 96)
	block[31] = 3
	copy(block[32:64], key)
	copy(block[64:], input)
	return sha256.Sum256(block)
}

func xmssF(key, input []byte) [32]byte {
	block := make([]byte, 96)
	copy(block[32:64], key)
	copy(block[64:], input)
	return sha256.Sum256(block)
}

func xmssH(key, left, right []byte) [32]byte {
	block := make([]byte, 128)
	block[31] = 1
	copy(block[32:64], key)
	copy(block[64:96], left)
	copy(block[96:], right)
	return sha256.Sum256(block)
}

func xmssRandomF(input, seed []byte, addr *independentXMSSAddress) [32]byte {
	addr[7] = 0
	encoded := addr.bytes()
	key := xmssPRF(seed, encoded[:])
	addr[7] = 1
	encoded = addr.bytes()
	mask := xmssPRF(seed, encoded[:])
	for i := range mask {
		mask[i] ^= input[i]
	}
	return xmssF(key[:], mask[:])
}

func xmssRandomH(left, right, seed []byte, addr *independentXMSSAddress) [32]byte {
	addr[7] = 0
	encoded := addr.bytes()
	key := xmssPRF(seed, encoded[:])
	addr[7] = 1
	encoded = addr.bytes()
	lm := xmssPRF(seed, encoded[:])
	addr[7] = 2
	encoded = addr.bytes()
	rm := xmssPRF(seed, encoded[:])
	for i := range lm {
		lm[i] ^= left[i]
		rm[i] ^= right[i]
	}
	return xmssH(key[:], lm[:], rm[:])
}

func xmssLengths(message []byte) [xmssWOTSLen]byte {
	var out [xmssWOTSLen]byte
	for i := 0; i < 64; i++ {
		if i&1 == 0 {
			out[i] = message[i/2] >> 4
		} else {
			out[i] = message[i/2] & 15
		}
	}
	checksum := uint16(0)
	for _, v := range out[:64] {
		checksum += 15 - uint16(v)
	}
	checksum <<= 4
	out[64], out[65], out[66] = byte(checksum>>12), byte(checksum>>8)&15, byte(checksum>>4)&15
	return out
}

func xmssChain(start []byte, first, count byte, seed []byte, addr *independentXMSSAddress) [32]byte {
	var current [32]byte
	copy(current[:], start)
	for i := first; i < first+count && i < 16; i++ {
		addr[6] = uint32(i)
		current = xmssRandomF(current[:], seed, addr)
	}
	return current
}

func independentXMSSVerify(public, message, signature []byte) bool {
	if len(public) != 68 || len(signature) != xmssSigSize || binary.BigEndian.Uint32(public[:4]) != 1 {
		return false
	}
	root, seed := public[4:36], public[36:68]
	index := binary.BigEndian.Uint32(signature[:4])
	if index >= 1<<xmssHeight {
		return false
	}
	h := sha256.New()
	padding := make([]byte, 32)
	padding[31] = 2
	h.Write(padding)
	h.Write(signature[4:36])
	h.Write(root)
	idx := xmssU32(index)
	h.Write(idx[:])
	h.Write(message)
	digest := h.Sum(nil)
	lengths := xmssLengths(digest)
	wots := make([]byte, xmssWOTSSigSize)
	var addr independentXMSSAddress
	addr.typ(0)
	addr[4] = index
	for i := 0; i < xmssWOTSLen; i++ {
		addr[5] = uint32(i)
		value := xmssChain(signature[36+i*32:36+(i+1)*32], lengths[i], 15-lengths[i], seed, &addr)
		copy(wots[i*32:], value[:])
	}
	addr = independentXMSSAddress{}
	addr.typ(1)
	addr[4] = index
	length := xmssWOTSLen
	for height := uint32(0); length > 1; height++ {
		parents := length / 2
		addr[5] = height
		for i := 0; i < parents; i++ {
			addr[6] = uint32(i)
			parent := xmssRandomH(wots[2*i*32:(2*i+1)*32], wots[(2*i+1)*32:(2*i+2)*32], seed, &addr)
			copy(wots[i*32:], parent[:])
		}
		if length&1 != 0 {
			copy(wots[parents*32:], wots[(length-1)*32:length*32])
			length = parents + 1
		} else {
			length = parents
		}
	}
	node := bytes.Clone(wots[:32])
	auth := 36 + xmssWOTSSigSize
	addr = independentXMSSAddress{}
	addr.typ(2)
	for height := uint32(0); height < xmssHeight; height++ {
		addr[5] = height
		addr[6] = index >> (height + 1)
		sibling := signature[auth+int(height)*32 : auth+int(height+1)*32]
		var parent [32]byte
		if (index>>height)&1 == 0 {
			parent = xmssRandomH(node, sibling, seed, &addr)
		} else {
			parent = xmssRandomH(sibling, node, seed, &addr)
		}
		node = append(node[:0], parent[:]...)
	}
	return bytes.Equal(node, root)
}
