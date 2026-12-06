// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

type memoryStore struct {
	mu   sync.Mutex
	keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
}

func (s *memoryStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	if key == nil {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s *memoryStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, digest ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	if key == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	public := key.Public()
	if public.Digest() != digest {
		return nil, errors.New("test store: one-time prekey changed before consumption")
	}
	delete(s.keys, id)
	return key, nil
}

func testSessions(t testing.TB) (*ake.Session, *ake.Session) {
	return testSessionsWithApp(t, "record-test-session-v1")
}

func testSessionsWithApp(t testing.TB, appInfo string) (*ake.Session, *ake.Session) {
	t.Helper()
	a := testIdentityFromByte(t, 0xa1)
	b := testIdentityFromByte(t, 0xb2)
	t.Cleanup(a.Zero)
	t.Cleanup(b.Zero)
	params := ake.SignParams{Context: "record-test-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0).UTC()}
	spk, err := b.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(spk.Zero)
	otks, err := b.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ake.NewBundle(b, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: b.Public(),
		Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	otkRecord := otks[0].Public()
	otk, err := otkRecord.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	initiator, initial, err := ake.Initiate(a, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: appInfo})
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otks[0].ID(): otks[0]}}
	pending, err := ake.Accept(context.Background(), b, spk, store, initial, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: a.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := initiator.Seal([]byte("confirm"), nil)
	if err != nil {
		t.Fatal(err)
	}
	responder, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "confirm" {
		t.Fatalf("confirmation plaintext = %q", plaintext)
	}
	return initiator, responder
}

func TestSessionBindingMatchesAndRekeyRejectsAnotherChannel(t *testing.T) {
	initiator, responder := testSessions(t)
	bindingA, err := initiator.Binding()
	if err != nil {
		t.Fatal(err)
	}
	bindingB, err := responder.Binding()
	if err != nil {
		t.Fatal(err)
	}
	if bindingA != bindingB {
		t.Fatal("handshake endpoints computed different Session bindings")
	}

	channel, err := NewChannel(initiator, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Zero()
	peerChannel, err := NewChannel(responder, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer peerChannel.Zero()
	if channel.binding != bindingA || peerChannel.binding != bindingA {
		t.Fatal("record Channel did not retain the authenticated Session binding")
	}

	wrongRole, wrongRolePeer := testSessions(t)
	defer wrongRole.Zero()
	defer wrongRolePeer.Zero()
	if _, err := channel.StageRekey(wrongRolePeer); !errors.Is(err, ErrSessionBinding) {
		t.Fatalf("StageRekey with wrong role = %v, want ErrSessionBinding", err)
	}
	if _, err := wrongRolePeer.Export("still-live"); err != nil {
		t.Fatalf("wrong-role Session was consumed: %v", err)
	}

	otherApp, otherAppPeer := testSessionsWithApp(t, "record-test-session-v1/parallel-channel")
	defer otherApp.Zero()
	defer otherAppPeer.Zero()
	if _, err := channel.StageRekey(otherApp); !errors.Is(err, ErrSessionBinding) {
		t.Fatalf("StageRekey with same peers but distinct channel AppInfo = %v, want ErrSessionBinding", err)
	}
	if _, err := otherApp.Export("still-live"); err != nil {
		t.Fatalf("distinct-channel Session was consumed: %v", err)
	}

	otherA, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherB, err := ake.NewIdentity()
	if err != nil {
		otherA.Zero()
		t.Fatal(err)
	}
	defer otherA.Zero()
	defer otherB.Zero()
	params := ake.SignParams{Context: "record-test-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0).UTC()}
	spk, err := otherB.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	otks, err := otherB.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ake.NewBundle(otherB, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: otherB.Public(), Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	otkRecord := otks[0].Public()
	otk, err := otkRecord.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	otherSession, initial, err := ake.Initiate(otherA, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "record-test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer otherSession.Zero()
	store := &memoryStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otks[0].ID(): otks[0]}}
	pending, err := ake.Accept(context.Background(), otherB, spk, store, initial, ake.AcceptOptions{ExpectedInitiatorID: "alice", ExpectedIdentity: otherA.Public(), ExpectedAppInfo: "record-test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := otherSession.Seal([]byte("confirm"), nil)
	if err != nil {
		t.Fatal(err)
	}
	otherResponder, _, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer otherResponder.Zero()
	if _, err := channel.StageRekey(otherSession); !errors.Is(err, ErrSessionBinding) {
		t.Fatalf("StageRekey with another channel = %v, want ErrSessionBinding", err)
	}
	if _, err := otherSession.Export("still-live"); err != nil {
		t.Fatalf("wrong-binding Session was consumed: %v", err)
	}
	record, err := channel.Seal([]byte("unchanged"), nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := peerChannel.Open(record, nil)
	if err != nil || string(plaintext) != "unchanged" {
		t.Fatalf("channel after rejected rekeys = %q, %v", plaintext, err)
	}
}

func testChannels(t *testing.T, initiatorOpts, responderOpts ChannelOptions) (*Channel, *Channel) {
	t.Helper()
	aSession, bSession := testSessions(t)
	a, err := NewChannel(aSession, initiatorOpts)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewChannel(bSession, responderOpts)
	if err != nil {
		t.Fatal(err)
	}
	aSession.Zero()
	bSession.Zero()
	t.Cleanup(func() { zeroAtCleanup(t, a.Zero) })
	t.Cleanup(func() { zeroAtCleanup(t, b.Zero) })
	return a, b
}

// zeroAtCleanup runs zero, a Zero method, at the end of a test. After a
// failure Zero may wait for a call the failure left holding a lock: it is
// then given 5 s on a goroutine of its own, and the test reports it rather
// than hold the package up.
func zeroAtCleanup(t *testing.T, zero func()) {
	if !t.Failed() {
		zero()
		return
	}
	zeroed := make(chan struct{})
	go func() {
		zero()
		close(zeroed)
	}()
	select {
	case <-zeroed:
	case <-time.After(5 * time.Second):
		t.Error("Zero did not return within 5 s after the test failed")
	}
}

// stageRekeyPair stages one fresh handshake on the initiator a and the
// responder b and exchanges the confirmation and its reply, leaving a
// authorized to activate and b committed. It returns a's confirmation.
func stageRekeyPair(t testing.TB, a, b *Channel, initiator, responder *ake.Session) RekeyConfirmation {
	t.Helper()
	confirmationA, err := a.StageRekey(initiator)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(responder); err != nil {
		t.Fatal(err)
	}
	verifyRekeyPair(t, a, b, confirmationA)
	return confirmationA
}

// verifyRekeyPair has the responder accept the initiator's confirmation and
// the initiator verify the reply, and requires each endpoint to refuse its own
// value reflected back. It returns the responder's reply.
func verifyRekeyPair(t testing.TB, a, b *Channel, confirmationA RekeyConfirmation) RekeyConfirmation {
	t.Helper()
	reply, err := b.AcceptRekeyConfirmation(confirmationA)
	if err != nil {
		t.Fatalf("responder rejected the initiator confirmation: %v", err)
	}
	if err := a.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatalf("initiator rejected the responder reply: %v", err)
	}
	if err := a.VerifyRekeyConfirmation(confirmationA); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("initiator accepted its own reflected confirmation: %v", err)
	}
	if _, err := b.AcceptRekeyConfirmation(reply); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("responder accepted its own reflected reply: %v", err)
	}
	return reply
}

// activateRekeyPair completes a verified transition in the documented order:
// the initiator a activates, the responder b is refused until a's first
// staged-epoch record authenticates, and then b activates. b's receiving
// direction has promoted on return; a's promotes with b's next record.
func activateRekeyPair(t testing.TB, a, b *Channel) uint32 {
	t.Helper()
	epochA, err := a.ActivateRekey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("responder ActivateRekey before a staged-epoch record = %v, want ErrRekeyState", err)
	}
	first, err := a.Seal([]byte("first staged-epoch record"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("first staged-epoch record: %v", err)
	}
	epochB, err := b.ActivateRekey()
	if err != nil {
		t.Fatal(err)
	}
	if epochA != epochB {
		t.Fatalf("active epochs differ: %d and %d", epochA, epochB)
	}
	return epochA
}

func TestReservedRootExportMatchesChannelDerivation(t *testing.T) {
	initiator, responder := testSessions(t)
	root, err := initiator.ConsumeExport(labels.RecordRootExport)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root[:])
	var i2r, r2i [32]byte
	if err := expand(&root, i2rLabel, initialEpoch, &i2r); err != nil {
		t.Fatal(err)
	}
	if err := expand(&root, r2iLabel, initialEpoch, &r2i); err != nil {
		t.Fatal(err)
	}
	channel, err := NewChannel(responder, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Zero()
	if channel.recv.chain != i2r || channel.sendChain != r2i {
		t.Fatal("record.NewChannel and ConsumeExport derived different root chains")
	}
	var wantRekey [32]byte
	if err := deriveInitialRekeySecret(&root, channel.binding, &wantRekey); err != nil {
		t.Fatal(err)
	}
	if channel.rekeySecret != wantRekey || !channel.rekeyLive {
		t.Fatal("record.NewChannel did not retain the domain-separated rekey-chain secret")
	}
}

func TestRekeyInputExportMatchesRekeyDerivation(t *testing.T) {
	channel, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	initiator, responder := testSessions(t)
	defer initiator.Zero()
	defer responder.Zero()

	var input [32]byte
	defer clear(input[:])
	if err := linkseam.ConsumeRekeyInput(responder, &input); err != nil {
		t.Fatal(err)
	}
	var wantRoot, wantRekey, wantSend, wantReceive [32]byte
	if err := deriveRekeyMaterial(&channel.rekeySecret, &input, channel.binding, 1, &wantRoot, &wantRekey); err != nil {
		t.Fatal(err)
	}
	defer clear(wantRoot[:])
	defer clear(wantRekey[:])
	if err := deriveChains(&wantRoot, channel.role, 1, &wantSend, &wantReceive); err != nil {
		t.Fatal(err)
	}

	wantConfirmation, err := deriveRekeyConfirmation(&wantRoot, channel.binding, 1, 1, channel.sendDir)
	if err != nil {
		t.Fatal(err)
	}
	confirmation, err := channel.StageRekey(initiator)
	if err != nil {
		t.Fatal(err)
	}
	if confirmation.Epoch != 1 || confirmation.Attempt != 1 {
		t.Fatalf("StageRekey epoch, attempt = %d, %d; want 1, 1", confirmation.Epoch, confirmation.Attempt)
	}
	if confirmation.Tag != wantConfirmation {
		t.Fatal("record.StageRekey returned the wrong rekey confirmation tag")
	}
	if channel.pendingSend != wantSend || channel.pendingRecv == nil || channel.pendingRecv.chain != wantReceive {
		t.Fatal("record.StageRekey and the rekey-input export derived different root chains")
	}
	if channel.pendingRekeySecret != wantRekey || !channel.pendingRekeyLive {
		t.Fatal("record.StageRekey did not retain the expected next rekey-chain secret")
	}
}

func TestChannelRoundTripDirectionsAndHeaders(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	record, err := a.Seal([]byte("hello"), []byte("type-1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(record) < HeaderSize || record[0] != wireVersion || record[1] != directionI2R {
		t.Fatalf("initiator header = %x", record[:HeaderSize])
	}
	if epoch := binary.BigEndian.Uint32(record[2:6]); epoch != 0 {
		t.Fatalf("epoch = %d", epoch)
	}
	if sequence := binary.BigEndian.Uint64(record[6:14]); sequence != 0 {
		t.Fatalf("sequence = %d", sequence)
	}
	plaintext, err := b.Open(record, []byte("type-1"))
	if err != nil || string(plaintext) != "hello" {
		t.Fatalf("open = %q, %v", plaintext, err)
	}
	reply, err := b.Seal([]byte("world"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if reply[1] != directionR2I {
		t.Fatalf("responder direction = %d", reply[1])
	}
	plaintext, err = a.Open(reply, nil)
	if err != nil || string(plaintext) != "world" {
		t.Fatalf("reply = %q, %v", plaintext, err)
	}
}

func TestSessionRoleAndDirectionSeparateKeyNonceDomains(t *testing.T) {
	aSession, bSession := testSessions(t)
	if role, err := aSession.Role(); err != nil || role != ake.RoleInitiator {
		t.Fatalf("initiator Role = %v, %v", role, err)
	}
	if role, err := bSession.Role(); err != nil || role != ake.RoleResponder {
		t.Fatalf("responder Role = %v, %v", role, err)
	}
	a, err := NewChannel(aSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewChannel(bSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Zero()
	defer b.Zero()
	if a.sendChain == b.sendChain {
		t.Fatal("opposite directions derived the same sending chain")
	}
	i2r := header(directionI2R, 0, 0)
	r2i := header(directionR2I, 0, 0)
	if bytes.Equal(i2r[2:], r2i[2:]) {
		t.Fatal("opposite directions produced the same GCM nonce")
	}
	if got := len(i2r[2:]); got != 12 {
		t.Fatalf("GCM nonce size = %d, want 12", got)
	}
	if got := binary.BigEndian.Uint32(r2i[2:6]); got != 1<<31 {
		t.Fatalf("reverse-direction nonce prefix = %#x", got)
	}
}

func TestChainDerivationBindsEpoch(t *testing.T) {
	var root [32]byte
	root[0] = 1
	var first, second [32]byte
	if err := expand(&root, i2rLabel, 0, &first); err != nil {
		t.Fatal(err)
	}
	if err := expand(&root, i2rLabel, 1, &second); err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("record chain derivation ignored epoch")
	}
}

func TestRekeyMaterialDependsOnOldSecretAndInput(t *testing.T) {
	old := fixtureKey("old-rekey-secret")
	input := fixtureKey("rekey-input")
	binding := sha512.Sum384([]byte("channel-binding"))
	derive := func(old, input [32]byte, binding [48]byte, epoch uint32) (root, next [32]byte) {
		t.Helper()
		if err := deriveRekeyMaterial(&old, &input, binding, epoch, &root, &next); err != nil {
			t.Fatal(err)
		}
		return root, next
	}
	root, next := derive(old, input, binding, 1)
	changedOld := old
	changedOld[0] ^= 1
	rootWithChangedOld, nextWithChangedOld := derive(changedOld, input, binding, 1)
	if root == rootWithChangedOld || next == nextWithChangedOld {
		t.Fatal("rekey material did not depend on the old rekey secret")
	}
	changedInput := input
	changedInput[0] ^= 1
	rootWithChangedInput, nextWithChangedInput := derive(old, changedInput, binding, 1)
	if root == rootWithChangedInput || next == nextWithChangedInput {
		t.Fatal("rekey material did not depend on the rekey input")
	}
	changedBinding := binding
	changedBinding[0] ^= 1
	rootWithChangedBinding, nextWithChangedBinding := derive(old, input, changedBinding, 1)
	if root == rootWithChangedBinding || next == nextWithChangedBinding {
		t.Fatal("rekey material did not depend on the channel binding")
	}
	rootAtNextEpoch, nextAtNextEpoch := derive(old, input, binding, 2)
	if root == rootAtNextEpoch || next == nextAtNextEpoch {
		t.Fatal("rekey material did not depend on the epoch")
	}
}

func randomDigest(t *testing.T) [48]byte {
	t.Helper()
	var d [48]byte
	if _, err := rand.Read(d[:]); err != nil {
		t.Fatal(err)
	}
	return d
}

func fixtureKey(label string) [32]byte {
	d := sha512.Sum384([]byte(label))
	return [32]byte(d[:32])
}

// randomSecret returns 32 bytes from crypto/rand, for a test that needs
// secrets independent of each other.
func randomSecret(t *testing.T) [32]byte {
	t.Helper()
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		t.Fatal(err)
	}
	return secret
}

// deriveRekeyOutputs runs deriveRekeyMaterial with the carried rekey secret
// carried and the rekey input input, at one binding and epoch.
func deriveRekeyOutputs(t *testing.T, carried, input [32]byte) (root, next [32]byte) {
	t.Helper()
	binding := sha512.Sum384([]byte("channel-binding"))
	if err := deriveRekeyMaterial(&carried, &input, binding, 1, &root, &next); err != nil {
		t.Fatal(err)
	}
	return root, next
}

// xorOf returns the XOR of the given 32-byte values.
func xorOf(values ...[32]byte) [32]byte {
	var sum [32]byte
	for _, v := range values {
		for i := range sum {
			sum[i] ^= v[i]
		}
	}
	return sum
}

// TestRekeyMaterialIsNotXORSeparable holds that neither output of the rekey
// derivation splits as a(carried) XOR b(input). A combiner of that form
// satisfies F(Q1,H1)^F(Q1,H2)^F(Q2,H1)^F(Q2,H2) = 0 for all inputs, and that
// sum is zero for all inputs only for such a combiner. Under one, when one
// carried secret meets several rekey inputs, as the candidates of one epoch
// do, the output of one leaked candidate and the rekey inputs of two give the
// output of the other candidate without the carried secret.
// For a PRF-based combiner the sum is zero with probability about 2^-256.
func TestRekeyMaterialIsNotXORSeparable(t *testing.T) {
	q1, q2 := randomSecret(t), randomSecret(t)
	h1, h2 := randomSecret(t), randomSecret(t)
	root11, next11 := deriveRekeyOutputs(t, q1, h1)
	root12, next12 := deriveRekeyOutputs(t, q1, h2)
	root21, next21 := deriveRekeyOutputs(t, q2, h1)
	root22, next22 := deriveRekeyOutputs(t, q2, h2)
	var zero [32]byte
	if xorOf(root11, root12, root21, root22) == zero {
		t.Fatal("the epoch root is XOR-separable in the carried secret and the rekey input")
	}
	if xorOf(next11, next12, next21, next22) == zero {
		t.Fatal("the next rekey secret is XOR-separable in the carried secret and the rekey input")
	}
}

// TestRekeyMaterialTellsCarriedFromInput holds that the derivation gives the
// carried secret and the rekey input distinct roles: exchanging them changes
// both outputs. A combiner that put both inputs under one label, or that
// symmetrised them, would give the same keys either way round.
func TestRekeyMaterialTellsCarriedFromInput(t *testing.T) {
	q, h := randomSecret(t), randomSecret(t)
	root, next := deriveRekeyOutputs(t, q, h)
	swappedRoot, swappedNext := deriveRekeyOutputs(t, h, q)
	if root == swappedRoot {
		t.Fatal("exchanging the carried secret and the rekey input left the epoch root unchanged")
	}
	if next == swappedNext {
		t.Fatal("exchanging the carried secret and the rekey input left the next rekey secret unchanged")
	}
}

// TestRekeyMaterialOfEqualInputsIsNotZero holds that a carried secret equal to
// the rekey input still gives nonzero, distinct outputs. A combiner that
// XORs two values computed under the same label cancels to zero there.
func TestRekeyMaterialOfEqualInputsIsNotZero(t *testing.T) {
	k := randomSecret(t)
	root, next := deriveRekeyOutputs(t, k, k)
	var zero [32]byte
	if root == zero || next == zero {
		t.Fatal("an equal carried secret and rekey input gave a zero output")
	}
	if root == next {
		t.Fatal("an equal carried secret and rekey input gave the same epoch root and next rekey secret")
	}
}

func TestReplayWindowAcceptsBoundedReordering(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	records := make([][]byte, 3)
	for i := range records {
		var err error
		records[i], err = a.Seal([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, index := range []int{2, 0, 1} {
		plaintext, err := b.Open(records[index], nil)
		if err != nil || !bytes.Equal(plaintext, []byte{byte(index)}) {
			t.Fatalf("open %d = %x, %v", index, plaintext, err)
		}
	}
	if _, err := b.Open(records[1], nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay = %v, want ErrReplay", err)
	}
}

func TestReplayWindowRejectsTooOld(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{ReplayWindow: 2}, ChannelOptions{ReplayWindow: 2})
	records := make([][]byte, 4)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	// The window covers the two sequence numbers below the highest accepted
	// one: with 3 accepted, 1 and 2 are inside and 0 is too old.
	for _, i := range []int{2, 3} {
		if _, err := b.Open(records[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Open(records[0], nil); !errors.Is(err, ErrTooOld) {
		t.Fatalf("old record = %v, want ErrTooOld", err)
	}
	if _, err := b.Open(records[1], nil); err != nil {
		t.Fatalf("record inside window = %v", err)
	}
}

func TestStrictOrderRejectsGapWithoutConsumingIt(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{StrictOrder: true}, ChannelOptions{StrictOrder: true})
	first, _ := a.Seal([]byte("first"), nil)
	second, _ := a.Seal([]byte("second"), nil)
	if _, err := b.Open(second, nil); !errors.Is(err, ErrOutOfOrder) {
		t.Fatalf("gap = %v, want ErrOutOfOrder", err)
	}
	if _, err := b.Open(first, nil); err != nil {
		t.Fatalf("first after gap = %v", err)
	}
	if _, err := b.Open(second, nil); err != nil {
		t.Fatalf("second after first = %v", err)
	}
	if _, err := b.Open(first, nil); !errors.Is(err, ErrReplay) {
		t.Fatalf("strict replay = %v, want ErrReplay", err)
	}
}

func TestAuthenticationFailureDoesNotAdvanceWindow(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	chainBefore := b.recv.chain
	record, _ := a.Seal([]byte("message"), []byte("right"))
	if _, err := b.Open(record, []byte("wrong")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong AAD = %v, want ErrAuthentication", err)
	}
	if b.recv.chain != chainBefore || b.recv.next != 0 || len(b.recv.skipped) != 0 || len(b.recv.ahead) != 1 {
		t.Fatal("failed authentication advanced ratchet state")
	}
	plaintext, err := b.Open(record, []byte("right"))
	if err != nil || string(plaintext) != "message" {
		t.Fatalf("correct retry = %q, %v", plaintext, err)
	}
	if len(b.recv.ahead) != 0 {
		t.Fatalf("correct retry retained %d speculative keys", len(b.recv.ahead))
	}
}

func TestTruncatedRecordsDoNotAdvanceReceiveState(t *testing.T) {
	sender, receiver := testChannels(t, ChannelOptions{}, ChannelOptions{})
	record, err := sender.Seal([]byte("truncation probe"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	chainBefore := receiver.recv.chain
	for length := 0; length < len(record); length++ {
		_, err := receiver.Open(record[:length], []byte("aad"))
		want := ErrAuthentication
		if length < recordOverhead {
			want = ErrMalformed
		}
		if !errors.Is(err, want) {
			t.Fatalf("Open prefix length %d = %v, want %v", length, err, want)
		}
		if receiver.recv.chain != chainBefore || receiver.recv.next != 0 ||
			receiver.recv.replaySeen.seen || len(receiver.recv.skipped) != 0 {
			t.Fatalf("prefix length %d changed receive state", length)
		}
	}
	plaintext, err := receiver.Open(record, []byte("aad"))
	if err != nil || string(plaintext) != "truncation probe" {
		t.Fatalf("complete record after prefixes = %q, %v", plaintext, err)
	}
}

func TestForwardGapWorkIsBoundedAndCached(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{ReplayWindow: MaxReplayWindow}, ChannelOptions{ReplayWindow: MaxReplayWindow})
	records := make([][]byte, DefaultReplayWindow+2)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	if _, err := b.Open(records[DefaultReplayWindow+1], nil); !errors.Is(err, ErrTooFarAhead) {
		t.Fatalf("default maximum skip = %v, want ErrTooFarAhead", err)
	}
	corrupt := append([]byte(nil), records[DefaultReplayWindow]...)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := b.Open(corrupt, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("first forged gap = %v", err)
	}
	if got := len(b.recv.ahead); got != DefaultReplayWindow+1 {
		t.Fatalf("cached forward states = %d, want %d", got, DefaultReplayWindow+1)
	}
	cached := b.recv.ahead[DefaultReplayWindow]
	b.recv.chain[0] ^= 0xff
	var message, next [32]byte
	fromSkipped, err := b.receiveKey(&b.recv, DefaultReplayWindow, &message, &next)
	b.recv.chain[0] ^= 0xff
	if err != nil || fromSkipped || message != cached.message || next != cached.next {
		t.Fatal("repeated forged gap did not reuse its cached ratchet state")
	}
}

func TestForwardGapCacheSurvivesLowerAuthenticatedRecord(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	records := make([][]byte, 4)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	corrupt := append([]byte(nil), records[3]...)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := b.Open(corrupt, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged record = %v", err)
	}
	if _, err := b.Open(records[1], nil); err != nil {
		t.Fatalf("lower authentic record = %v", err)
	}
	if len(b.recv.ahead) != 2 || len(b.recv.skipped) != 1 {
		t.Fatalf("after lower record: ahead=%d skipped=%d", len(b.recv.ahead), len(b.recv.skipped))
	}
	for _, sequence := range []int{3, 0, 2} {
		if _, err := b.Open(records[sequence], nil); err != nil {
			t.Fatalf("record %d = %v", sequence, err)
		}
	}
	if len(b.recv.ahead) != 0 || len(b.recv.skipped) != 0 {
		t.Fatalf("final state: ahead=%d skipped=%d", len(b.recv.ahead), len(b.recv.skipped))
	}
}

func TestZeroClearsForwardGapCache(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	record, _ := a.Seal([]byte("message"), nil)
	record[len(record)-1] ^= 1
	if _, err := b.Open(record, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
	b.Zero()
	if b.recv.ahead != nil || b.recv.aheadHigh != 0 {
		t.Fatal("Zero retained the forward-gap cache")
	}
}

func TestSymmetricRatchetAndSkippedKeyLifecycle(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	sendBefore := a.sendChain
	records := make([][]byte, 3)
	for i := range records {
		var err error
		records[i], err = a.Seal([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	if a.sendChain == sendBefore {
		t.Fatal("send chain did not advance")
	}
	if _, err := b.Open(records[2], nil); err != nil {
		t.Fatal(err)
	}
	if b.recv.next != 3 || len(b.recv.skipped) != 2 {
		t.Fatalf("after sequence 2: recvNext=%d skipped=%d", b.recv.next, len(b.recv.skipped))
	}
	chainAfterTwo := b.recv.chain
	if _, err := b.Open(records[0], nil); err != nil {
		t.Fatal(err)
	}
	if b.recv.chain != chainAfterTwo || len(b.recv.skipped) != 1 {
		t.Fatalf("opening skipped key changed chain or retained key: skipped=%d", len(b.recv.skipped))
	}
	if _, err := b.Open(records[1], nil); err != nil {
		t.Fatal(err)
	}
	if len(b.recv.skipped) != 0 {
		t.Fatalf("used skipped keys retained: %d", len(b.recv.skipped))
	}
}

func TestForgedSkippedRecordDoesNotConsumeMessageKey(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	records := make([][]byte, 3)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	if _, err := b.Open(records[2], nil); err != nil {
		t.Fatal(err)
	}
	corrupt := append([]byte(nil), records[0]...)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := b.Open(corrupt, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged skipped record = %v, want ErrAuthentication", err)
	}
	plaintext, err := b.Open(records[0], nil)
	if err != nil || !bytes.Equal(plaintext, []byte{0}) {
		t.Fatalf("authentic skipped record after forgery = %x, %v", plaintext, err)
	}
}

func TestSkippedKeysOutsideReplayWindowArePruned(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{ReplayWindow: 2, MaxSkip: 2}, ChannelOptions{ReplayWindow: 2, MaxSkip: 2})
	records := make([][]byte, 4)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	if _, err := b.Open(records[2], nil); err != nil {
		t.Fatal(err)
	}
	for _, sequence := range []uint64{0, 1} {
		if _, retained := b.recv.skipped[sequence]; !retained {
			t.Fatalf("message key %d inside the replay window after a maximal skip was pruned", sequence)
		}
	}
	if _, err := b.Open(records[3], nil); err != nil {
		t.Fatal(err)
	}
	if _, old := b.recv.skipped[0]; old {
		t.Fatal("message key older than replay window was retained")
	}
	if _, retained := b.recv.skipped[1]; !retained {
		t.Fatal("message key inside replay window was pruned")
	}
}

func TestSkippedKeyPruningKeepsTheWindowBoundary(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{ReplayWindow: 4, MaxSkip: 4}, ChannelOptions{ReplayWindow: 4, MaxSkip: 4})
	records := make([][]byte, 6)
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	// With 5 accepted and a window of 4, sequences 1 to 4 are inside the
	// window and 0 is just below it.
	for _, i := range []int{3, 4, 5} {
		if _, err := b.Open(records[i], nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, retained := b.recv.skipped[0]; retained {
		t.Fatal("sequence below the replay-window floor was retained")
	}
	for _, sequence := range []int{1, 2} {
		if _, retained := b.recv.skipped[uint64(sequence)]; !retained {
			t.Fatalf("sequence %d inside the replay window was pruned", sequence)
		}
		if _, err := b.Open(records[sequence], nil); err != nil {
			t.Fatalf("open sequence %d at the window boundary: %v", sequence, err)
		}
	}
	if _, err := b.Open(records[0], nil); !errors.Is(err, ErrTooOld) {
		t.Fatalf("sequence below window = %v, want ErrTooOld", err)
	}
}

func TestSkippedKeyPruningBoundsPathologicalFloorAdvance(t *testing.T) {
	const sequence = uint64(1 << 63)
	var expired, retained [32]byte
	expired[0], retained[0] = 1, 2
	chain := fixtureKey("pathological-floor-chain")
	var message, next [32]byte
	ratchetStep(&chain, &message, &next)
	h := header(directionI2R, initialEpoch, sequence)
	effective, err := effectiveAAD(h[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	g, err := makeAEAD(message[:])
	if err != nil {
		t.Fatal(err)
	}
	wire := append(h[:], g.Seal(nil, nil, []byte("message"), effective)...)
	floor := sequence - 63
	receiver := &Channel{channelState: &channelState{
		channelKeys: &channelKeys{recv: receiveState{
			chain:      chain,
			epoch:      initialEpoch,
			next:       sequence,
			replaySeen: newReplayWindow(64),
			skipped: map[uint64]*[32]byte{
				1:     &expired,
				floor: &retained,
			},
		}},
		recvLive: true,
		recvDir:  directionI2R,
		maxSkip:  64,
	}}
	plaintext, err := receiver.Open(wire, nil)
	if err != nil || string(plaintext) != "message" {
		t.Fatalf("Open = %q, %v", plaintext, err)
	}
	if _, ok := receiver.recv.skipped[1]; ok {
		t.Fatal("pathological floor advance retained expired skipped key")
	}
	if got := receiver.recv.skipped[floor]; got == nil || *got != [32]byte{2} {
		t.Fatal("pathological floor advance removed window-boundary key")
	}
	if expired != ([32]byte{}) {
		t.Fatal("the expired skipped key was dropped without being erased")
	}
}

func TestRatchetStepMatchesHMACReference(t *testing.T) {
	chain := fixtureKey("ratchet-reference")
	var message, next [32]byte
	ratchetStep(&chain, &message, &next)
	for _, test := range []struct {
		name  string
		label string
		got   [32]byte
	}{
		{"message", messageLabel, message},
		{"next", nextLabel, next},
	} {
		t.Run(test.name, func(t *testing.T) {
			mac := hmac.New(sha512.New384, chain[:])
			_, _ = mac.Write([]byte(test.label))
			want := mac.Sum(nil)[:32]
			if !bytes.Equal(test.got[:], want) {
				t.Fatalf("ratchet output = %x, want %x", test.got, want)
			}
			// HMAC as RFC 2104 defines it, for a key of one block or less:
			// H((K ^ opad) || H((K ^ ipad) || message)).
			var ipad, opad [sha512.BlockSize]byte
			for i := range ipad {
				ipad[i], opad[i] = 0x36, 0x5c
			}
			for i, b := range chain {
				ipad[i] ^= b
				opad[i] ^= b
			}
			inner := sha512.Sum384(append(ipad[:], test.label...))
			defined := sha512.Sum384(append(opad[:], inner[:]...))
			if test.got != [32]byte(defined[:32]) {
				t.Fatalf("ratchet output = %x, and HMAC-SHA-384 by its definition is %x", test.got, defined)
			}
		})
	}
}

// hmacSHA384Label is HMAC-SHA-384 for every label of up to one block, the
// options refusal's included, as crypto/hmac computes it, and it panics on
// a longer label rather than cut it.
func TestHMACOfALabelIsHMACAsDefined(t *testing.T) {
	key := fixtureKey("label-reference")
	long := strings.Repeat("l", hmacLabelBlock)
	for _, label := range []string{"", messageLabel, nextLabel, linkRefusalMACLabel, long[:hmacLabelBlock-1], long} {
		mac := hmac.New(sha512.New384, key[:])
		_, _ = mac.Write([]byte(label))
		var got [32]byte
		hmacSHA384Label(key[:], label, &got)
		if !bytes.Equal(got[:], mac.Sum(nil)[:32]) {
			t.Errorf("a label of %d bytes: %x, and crypto/hmac gives %x", len(label), got, mac.Sum(nil)[:32])
		}
	}
	if len(linkRefusalMACLabel) <= 32 {
		t.Errorf("the refusal label is %d bytes, and this test means one longer than the key", len(linkRefusalMACLabel))
	}
	panicked := func() (p any) {
		defer func() { p = recover() }()
		var out [32]byte
		hmacSHA384Label(key[:], long+"l", &out)
		return nil
	}()
	if panicked == nil {
		t.Error("a label one byte longer than a block did not panic")
	}
}

func TestMoveKeyScrubsSource(t *testing.T) {
	source := fixtureKey("record move source")
	want := source
	var destination [32]byte
	moveKey(&destination, &source)
	if destination != want {
		t.Fatal("moveKey changed the destination value")
	}
	if source != ([32]byte{}) {
		t.Fatal("moveKey retained the source key copy")
	}
}

func TestSequentialRecordsRequireRatchetAdvance(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	for i := range 4 {
		record, err := a.Seal([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		plaintext, err := b.Open(record, nil)
		if err != nil || !bytes.Equal(plaintext, []byte{byte(i)}) {
			t.Fatalf("record %d = %x, %v", i, plaintext, err)
		}
	}
}

func TestRatchetRejectsUnboundedFutureWork(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{ReplayWindow: 2}, ChannelOptions{ReplayWindow: 2})
	var records [4][]byte
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	if _, err := b.Open(records[3], nil); !errors.Is(err, ErrTooFarAhead) {
		t.Fatalf("far-future record = %v, want ErrTooFarAhead", err)
	}
	if b.recv.next != 0 || len(b.recv.skipped) != 0 {
		t.Fatal("far-future record changed ratchet state")
	}
	if _, err := b.Open(records[0], nil); err != nil {
		t.Fatalf("first record after rejected future = %v", err)
	}
}

func TestFreshHandshakeRekeyEpochTransition(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	oldRecord, err := a.Seal([]byte("old"), nil)
	if err != nil {
		t.Fatal(err)
	}
	newInitiator, newResponder := testSessions(t)
	defer newInitiator.Zero()
	defer newResponder.Zero()
	confirmationA, err := a.StageRekey(newInitiator)
	if err != nil || confirmationA.Epoch != 1 {
		t.Fatalf("initiator StageRekey = %v, %v", confirmationA, err)
	}
	if err := b.AddRekeyCandidate(newResponder); err != nil {
		t.Fatalf("AddRekeyCandidate = %v", err)
	}
	if reply := verifyRekeyPair(t, a, b, confirmationA); reply.Epoch != 1 {
		t.Fatalf("responder reply epoch = %d, want 1", reply.Epoch)
	}
	if plaintext, err := b.Open(oldRecord, nil); err != nil || string(plaintext) != "old" {
		t.Fatalf("old epoch during staged grace = %q, %v", plaintext, err)
	}
	if epoch, err := a.ActivateRekey(); err != nil || epoch != 1 {
		t.Fatalf("initiator ActivateRekey = %d, %v", epoch, err)
	}
	newRecord, err := a.Seal([]byte("new"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(newRecord[2:6]); got != 1 {
		t.Fatalf("new record epoch = %d", got)
	}
	if got := binary.BigEndian.Uint64(newRecord[6:14]); got != 0 {
		t.Fatalf("new record sequence = %d", got)
	}
	detached := b.pendingRecv
	plaintext, err := b.Open(newRecord, nil)
	if err != nil || string(plaintext) != "new" {
		t.Fatalf("new epoch retry = %q, %v", plaintext, err)
	}
	if _, err := b.Open(oldRecord, nil); !errors.Is(err, ErrEpoch) {
		t.Fatalf("old epoch after transition = %v, want ErrEpoch", err)
	}
	if detached.chain != ([32]byte{}) {
		t.Fatal("promoted receive state retained a detached chain key")
	}
	if b.recv.chain == ([32]byte{}) {
		t.Fatal("promotion scrubbed the live receive chain")
	}
	if b.graceLive || b.oldSinceActivate != 0 {
		t.Fatalf("promotion retained old-epoch grace state %v/%d", b.graceLive, b.oldSinceActivate)
	}
	if got, err := b.Epoch(); err != nil || got != 0 {
		t.Fatalf("responder send epoch before activation = %d, %v", got, err)
	}
	if got, err := b.ReceiveEpoch(); err != nil || got != 1 {
		t.Fatalf("responder receive epoch after authenticated promotion = %d, %v", got, err)
	}
	if epoch, err := b.ActivateRekey(); err != nil || epoch != 1 {
		t.Fatalf("responder ActivateRekey = %d, %v", epoch, err)
	}
	reply, err := b.Seal([]byte("reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := a.Open(reply, nil); err != nil || string(plaintext) != "reply" {
		t.Fatalf("initiator staged receive promotion = %q, %v", plaintext, err)
	}
	if got, err := a.Epoch(); err != nil || got != 1 {
		t.Fatalf("initiator Epoch = %d, %v", got, err)
	}
	if got, err := b.Epoch(); err != nil || got != 1 {
		t.Fatalf("responder Epoch = %d, %v", got, err)
	}
}

// The grace bound applies to the endpoint that activated while its receiving
// direction still waits, which is the initiator. Once it is used up, old-epoch
// records are refused with ErrRekeyStalled, which still matches ErrEpoch, and
// the transition completes as soon as the responder follows.
func TestStagedRekeyBoundsOldEpochGrace(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{RekeyGrace: 2}, ChannelOptions{RekeyGrace: 2})
	old := make([][]byte, 6)
	for i := range old {
		var err error
		old[i], err = b.Seal([]byte{byte(i)}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	newInitiator, newResponder := testSessions(t)
	stageRekeyPair(t, a, b, newInitiator, newResponder)
	// The confirmation exchange runs on the old epoch between StageRekey and
	// ActivateRekey, so traffic in that interval must not consume the grace:
	// more than RekeyGrace old records open before the local activation.
	for i := range 3 {
		if _, err := a.Open(old[i], nil); err != nil {
			t.Fatalf("old record %d before local activation: %v", i, err)
		}
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	for i := 3; i < 5; i++ {
		if _, err := a.Open(old[i], nil); err != nil {
			t.Fatalf("old record %d inside grace: %v", i, err)
		}
	}
	_, err := a.Open(old[5], nil)
	if !errors.Is(err, ErrRekeyStalled) || !errors.Is(err, ErrEpoch) {
		t.Fatalf("old record beyond grace = %v, want ErrRekeyStalled matching ErrEpoch", err)
	}
	if errors.Is(ErrEpoch, ErrRekeyStalled) {
		t.Fatal("a bare ErrEpoch matches ErrRekeyStalled")
	}
	// A record for an epoch nobody staged stays a bare ErrEpoch.
	unknown := append([]byte(nil), old[5]...)
	unknown[5] = 9
	if _, err := a.Open(unknown, nil); !errors.Is(err, ErrEpoch) || errors.Is(err, ErrRekeyStalled) {
		t.Fatalf("unknown epoch = %v, want ErrEpoch only", err)
	}
	// Resending on the staged epoch is what ends the stall.
	first, err := a.Seal([]byte("new"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := b.Open(first, nil); err != nil || string(plaintext) != "new" {
		t.Fatalf("staged record at the responder = %q, %v", plaintext, err)
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	newRecord, err := b.Seal([]byte("followed"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := a.Open(newRecord, nil); err != nil || string(plaintext) != "followed" {
		t.Fatalf("staged record after exhausted old grace = %q, %v", plaintext, err)
	}
}

func TestAbortOfStagedRekeyOnlyBeforeTransitionStarts(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	firstA, firstB := testSessions(t)
	if _, err := a.StageRekey(firstA); err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(firstB); err != nil {
		t.Fatal(err)
	}
	extra, extraPeer := testSessions(t)
	defer extra.Zero()
	defer extraPeer.Zero()
	if _, err := a.StageRekey(extra); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("second StageRekey = %v, want ErrRekeyState", err)
	}
	if _, err := extra.Export("still-live"); err != nil {
		t.Fatalf("rejected StageRekey consumed Session: %v", err)
	}
	// The initiator's stage is its pending transition; the uncommitted
	// responder's is a candidate beside an untouched Channel.
	stagedA := a.pendingRecv
	if stagedA == nil || stagedA.chain == ([32]byte{}) || len(b.candidates) != 1 || b.candidates[0].receive == ([32]byte{}) {
		t.Fatal("StageRekey did not retain staged receive chains")
	}
	stagedB := b.candidates[0]
	if b.pendingRecv != nil || b.pendingSendLive || b.pendingRekeyLive {
		t.Fatal("an uncommitted responder stage touched the pending transition")
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatalf("initiator AbortRekey = %v", err)
	}
	if err := b.AbortRekey(); err != nil {
		t.Fatalf("uncommitted responder AbortRekey = %v", err)
	}
	if a.pendingRecv != nil || len(b.candidates) != 0 {
		t.Fatal("AbortRekey retained staged receive state")
	}
	if stagedA.chain != ([32]byte{}) || *stagedB != (rekeyCandidate{}) {
		t.Fatal("AbortRekey did not scrub detached staged receive chains")
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("ActivateRekey after Abort = %v, want ErrRekeyState", err)
	}
	old, err := a.Seal([]byte("old"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(old, nil); err != nil {
		t.Fatalf("old epoch after AbortRekey: %v", err)
	}

	secondA, secondB := testSessions(t)
	stageRekeyPair(t, a, b, secondA, secondB)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if err := a.AbortRekey(); !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("AbortRekey after send activation = %v, want a bare ErrRekeyState", err)
	}
	// The responder answered the initiator, so it may no longer withdraw: the
	// initiator has activated on the strength of that answer.
	if err := b.AbortRekey(); !errors.Is(err, ErrRekeyCommitted) {
		t.Fatalf("committed responder AbortRekey = %v, want ErrRekeyCommitted", err)
	}
	if b.pendingRecv == nil || !b.pendingSendLive {
		t.Fatal("refused AbortRekey destroyed the responder's staged transition")
	}
}

func TestRekeyClearsSkippedKeysAndResetsSequences(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	var records [3][]byte
	for i := range records {
		records[i], _ = a.Seal([]byte{byte(i)}, nil)
	}
	if _, err := b.Open(records[2], nil); err != nil {
		t.Fatal(err)
	}
	if len(b.recv.skipped) != 2 {
		t.Fatalf("skipped before Rekey = %d", len(b.recv.skipped))
	}
	future, _ := a.Seal([]byte("forged"), nil)
	future[len(future)-1] ^= 1
	if _, err := b.Open(future, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged record before Rekey = %v", err)
	}
	if len(b.recv.ahead) == 0 {
		t.Fatal("forged record did not populate forward-gap cache")
	}
	newInitiator, newResponder := testSessions(t)
	defer newInitiator.Zero()
	defer newResponder.Zero()
	oldSendChain := a.sendChain
	stageRekeyPair(t, a, b, newInitiator, newResponder)
	if len(b.recv.skipped) != 2 || len(b.recv.ahead) == 0 {
		t.Fatal("staging discarded authenticated old-epoch receive state")
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if a.sendChain == oldSendChain {
		t.Fatal("ActivateRekey retained the old send chain")
	}
	if a.sendSeq != 0 || len(b.recv.skipped) != 2 || len(b.recv.ahead) == 0 {
		t.Fatalf("activation changed receive state before authentication: send=%d skipped=%d ahead=%d", a.sendSeq, len(b.recv.skipped), len(b.recv.ahead))
	}
	record, err := a.Seal([]byte("epoch-one"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Promotion replaces b.recv wholesale; the old epoch's maps must be scrubbed
	// rather than merely dropped.
	oldSkipped, oldAhead := b.recv.skipped, b.recv.ahead
	if _, err := b.Open(record, nil); err != nil {
		t.Fatal(err)
	}
	if b.recv.next != 1 || len(b.recv.skipped) != 0 || len(b.recv.ahead) != 0 || !b.recv.replaySeen.seen {
		t.Fatalf("promoted state: recv=%d skipped=%d ahead=%d seen=%v", b.recv.next, len(b.recv.skipped), len(b.recv.ahead), b.recv.replaySeen.seen)
	}
	if len(oldSkipped) != 0 || len(oldAhead) != 0 {
		t.Fatalf("promotion left old-epoch keys unscrubbed: skipped=%d ahead=%d", len(oldSkipped), len(oldAhead))
	}
	if _, err := b.ActivateRekey(); err != nil || b.sendSeq != 0 {
		t.Fatalf("responder ActivateRekey after promotion = %v, send sequence %d", err, b.sendSeq)
	}
}

func TestFailedRekeyLeavesExistingEpochUsable(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	closed, peer := testSessions(t)
	closed.Zero()
	defer peer.Zero()
	chainBefore := a.sendChain
	if _, err := a.StageRekey(closed); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("StageRekey with closed Session = %v", err)
	}
	if a.sendEpoch != 0 || a.sendChain != chainBefore {
		t.Fatal("failed Rekey changed channel state")
	}
	record, err := a.Seal([]byte("still-live"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(record, nil); err != nil {
		t.Fatalf("old epoch after failed Rekey = %v", err)
	}
}

func TestRekeyFailsClosedWhenCarriedSecretsDiffer(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	// Model endpoints whose live channel histories do not agree. Even with the
	// same fresh handshake, the carried secret must keep their next epoch apart.
	b.rekeySecret[0] ^= 1
	freshA, freshB := testSessions(t)
	confirmationA, err := a.StageRekey(freshA)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(freshB); err != nil {
		t.Fatal(err)
	}
	// The responder never releases its value for a confirmation it cannot
	// match; the value it would have sent does not verify either.
	if reply, err := b.AcceptRekeyConfirmation(confirmationA); !errors.Is(err, ErrRekeyState) || reply != (RekeyConfirmation{}) {
		t.Fatalf("different carried rekey secrets verified at the responder: %v, %v", reply, err)
	}
	if b.peerConfirmationLive || b.pendingSendLive || len(b.candidates) != 1 {
		t.Fatal("an unmatched confirmation committed the responder or cost it its candidate")
	}
	wouldReply, err := deriveRekeyConfirmation(&b.candidates[0].root, b.binding, confirmationA.Epoch, confirmationA.Attempt, b.sendDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyRekeyConfirmation(RekeyConfirmation{Epoch: confirmationA.Epoch, Attempt: confirmationA.Attempt, Tag: wouldReply}); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("different carried rekey secrets verified at the initiator: %v", err)
	}
	if _, err := a.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("initiator activated an unverified rekey: %v", err)
	}
	if _, err := b.ActivateRekey(); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("responder activated an unverified rekey: %v", err)
	}
	// The initiator gives up on its timeout; the uncommitted responder may
	// drop its candidate on its own.
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if err := b.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	record, err := a.Seal([]byte("old channel remains usable"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := b.Open(record, nil); err != nil || string(plaintext) != "old channel remains usable" {
		t.Fatalf("old channel after refused rekey = %q, %v", plaintext, err)
	}
}

func TestCrossedRekeysHaveDifferentConfirmations(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})

	aFirst, aFirstPeer := testSessions(t)
	bFirstPeer, bFirst := testSessions(t)
	defer aFirstPeer.Zero()
	defer bFirstPeer.Zero()
	confirmationA, err := a.StageRekey(aFirst)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.AddRekeyCandidate(bFirst); err != nil {
		t.Fatal(err)
	}
	// confirmationB is the reply the responder would release for the same
	// attempt number if its handshake matched.
	if b.candidates[0].epoch != confirmationA.Epoch {
		t.Fatalf("crossed rekeys proposed epochs %d and %d, want the same next epoch", confirmationA.Epoch, b.candidates[0].epoch)
	}
	tagB, err := deriveRekeyConfirmation(&b.candidates[0].root, b.binding, confirmationA.Epoch, confirmationA.Attempt, b.sendDir)
	if err != nil {
		t.Fatal(err)
	}
	confirmationB := RekeyConfirmation{Epoch: confirmationA.Epoch, Attempt: confirmationA.Attempt, Tag: tagB}
	if err := a.VerifyRekeyConfirmation(confirmationB); !errors.Is(err, ErrRekeyConfirmation) {
		t.Fatalf("crossed rekey verified at the initiator: %v", err)
	}
	// No candidate matches: the responder does not commit and releases
	// nothing.
	if reply, err := b.AcceptRekeyConfirmation(confirmationA); !errors.Is(err, ErrRekeyState) || reply != (RekeyConfirmation{}) || b.peerConfirmationLive {
		t.Fatalf("crossed rekey verified at the responder: %v, %v", reply, err)
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if err := b.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if err := a.VerifyRekeyConfirmation(confirmationB); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("VerifyRekeyConfirmation after abort = %v, want ErrRekeyState", err)
	}
	record, err := a.Seal([]byte("old channel remains usable"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := b.Open(record, nil); err != nil || string(plaintext) != "old channel remains usable" {
		t.Fatalf("old channel after abort = %q, %v", plaintext, err)
	}
}

func TestOneSidedRecoveryCannotReplacePartiallyActivatedRekey(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	h1a, h1b := testSessions(t)
	stageRekeyPair(t, a, b, h1a, h1b)
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	record, err := a.Seal([]byte("h1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := b.Open(record, nil); err != nil || string(plaintext) != "h1" {
		t.Fatalf("responder H1 promotion = %q, %v", plaintext, err)
	}

	h2a, h2b := testSessions(t)
	defer h2a.Zero()
	defer h2b.Zero()
	if _, err := a.StageRekey(h2a); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("one-sided replacement StageRekey = %v, want ErrRekeyState", err)
	}
	if _, err := h2a.Export("still-live"); err != nil {
		t.Fatalf("rejected replacement consumed Session: %v", err)
	}

	// H1 remains intact and can be completed normally.
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	reply, err := b.Seal([]byte("h1-reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := a.Open(reply, nil); err != nil || string(plaintext) != "h1-reply" {
		t.Fatalf("initiator H1 promotion = %q, %v", plaintext, err)
	}
}

func TestNextRekeyWaitsForBothReceiveDirections(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	h1a, h1b := testSessions(t)
	stageRekeyPair(t, a, b, h1a, h1b)
	activateRekeyPair(t, a, b)

	oneWay, err := a.Seal([]byte("one-way"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := b.Open(oneWay, nil); err != nil || string(plaintext) != "one-way" {
		t.Fatalf("responder H1 promotion = %q, %v", plaintext, err)
	}

	h2a, h2b := testSessions(t)
	defer h2a.Zero()
	defer h2b.Zero()
	if _, err := a.StageRekey(h2a); !errors.Is(err, ErrRekeyState) {
		t.Fatalf("next rekey before peer record = %v, want ErrRekeyState", err)
	}
	if _, err := h2a.Export("still-live"); err != nil {
		t.Fatalf("refused next rekey consumed Session: %v", err)
	}

	reply, err := b.Seal([]byte("reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := a.Open(reply, nil); err != nil || string(plaintext) != "reply" {
		t.Fatalf("initiator H1 promotion = %q, %v", plaintext, err)
	}
	if confirmation := stageRekeyPair(t, a, b, h2a, h2b); confirmation.Epoch != 2 {
		t.Fatalf("next rekey epoch = %d, want 2", confirmation.Epoch)
	}
}

func TestRekeyValidationAndEpochExhaustion(t *testing.T) {
	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	newInitiator, newResponder := testSessions(t)
	defer newInitiator.Zero()
	defer newResponder.Zero()
	a.sendEpoch = maxEpoch
	a.recv.epoch = maxEpoch
	if _, err := a.StageRekey(newInitiator); !errors.Is(err, ErrExhausted) {
		t.Fatalf("epoch exhaustion = %v, want ErrExhausted", err)
	}
	a.sendEpoch = 0
	a.recv.epoch = 0
	a.Zero()
	if _, err := a.StageRekey(newInitiator); !errors.Is(err, ErrClosed) {
		t.Fatalf("StageRekey after Zero = %v, want ErrClosed", err)
	}
	if _, err := a.Epoch(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Epoch after Zero = %v, want ErrClosed", err)
	}
}

func TestZeroClearsStagedRekeyKeys(t *testing.T) {
	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	oldRekeySecret := a.rekeySecret
	fresh, peer := testSessions(t)
	defer peer.Zero()
	if _, err := a.StageRekey(fresh); err != nil {
		t.Fatal(err)
	}
	pendingReceive := a.pendingRecv
	if a.pendingSend == ([32]byte{}) || pendingReceive == nil || pendingReceive.chain == ([32]byte{}) || !a.pendingRekeyLive || a.pendingRekeySecret == ([32]byte{}) {
		t.Fatal("StageRekey did not retain both staged chains and the next rekey secret")
	}
	if a.rekeySecret != oldRekeySecret {
		t.Fatal("StageRekey replaced the active rekey secret before either direction entered")
	}
	a.Zero()
	if a.pendingSend != ([32]byte{}) || a.pendingSendLive || a.pendingRecv != nil {
		t.Fatal("Zero retained staged send or receive state")
	}
	if pendingReceive.chain != ([32]byte{}) {
		t.Fatal("Zero did not scrub detached staged receive chain")
	}
	if a.rekeySecret != ([32]byte{}) || a.pendingRekeySecret != ([32]byte{}) || a.rekeyLive || a.pendingRekeyLive {
		t.Fatal("Zero retained active or pending rekey-chain state")
	}
}

func TestRekeySecretPromotesWhenFirstDirectionEnters(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	oldA, oldB := a.rekeySecret, b.rekeySecret
	if oldA == ([32]byte{}) || oldA != oldB {
		t.Fatal("initial rekey secrets are empty or disagree")
	}
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	pendingA, pendingB := a.pendingRekeySecret, b.pendingRekeySecret
	if pendingA == ([32]byte{}) || pendingA != pendingB {
		t.Fatal("staged rekey secrets are empty or disagree")
	}
	if a.rekeySecret != oldA || b.rekeySecret != oldB {
		t.Fatal("staging replaced an active rekey secret")
	}
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if a.rekeySecret != pendingA || a.pendingRekeyLive || a.pendingRekeySecret != ([32]byte{}) {
		t.Fatal("sending entry did not promote and scrub the pending rekey secret")
	}
	record, err := a.Seal([]byte("new epoch"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Open(record, nil); err != nil {
		t.Fatal(err)
	}
	if b.rekeySecret != pendingB || b.pendingRekeyLive || b.pendingRekeySecret != ([32]byte{}) {
		t.Fatal("receiving entry did not promote and scrub the pending rekey secret")
	}
	if _, err := b.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	if b.rekeySecret != pendingB {
		t.Fatal("second direction changed the promoted responder rekey secret")
	}
	reply, err := b.Seal([]byte("reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(reply, nil); err != nil {
		t.Fatal(err)
	}
	if a.rekeySecret != pendingA {
		t.Fatal("second direction changed the promoted initiator rekey secret")
	}
}

func TestAbortRekeyClearsOnlyPendingRekeySecret(t *testing.T) {
	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	active := a.rekeySecret
	fresh, peer := testSessions(t)
	defer peer.Zero()
	if _, err := a.StageRekey(fresh); err != nil {
		t.Fatal(err)
	}
	if a.pendingRekeySecret == ([32]byte{}) {
		t.Fatal("StageRekey did not retain a pending rekey secret")
	}
	if err := a.AbortRekey(); err != nil {
		t.Fatal(err)
	}
	if a.rekeySecret != active || !a.rekeyLive {
		t.Fatal("AbortRekey changed the active rekey secret")
	}
	if a.pendingRekeySecret != ([32]byte{}) || a.pendingRekeyLive {
		t.Fatal("AbortRekey retained pending rekey-chain state")
	}
}

func TestNewAndRekeyConsumeExactlyOneSession(t *testing.T) {
	initiatorSession, responderSession := testSessions(t)
	defer responderSession.Zero()
	channel, err := NewChannel(initiatorSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Zero()
	if _, err := initiatorSession.Export("after-record-new"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("Session after NewChannel = %v, want ErrSessionClosed", err)
	}
	if _, err := NewChannel(initiatorSession, ChannelOptions{}); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("second NewChannel = %v, want ErrSessionClosed", err)
	}

	freshInitiator, freshResponder := testSessions(t)
	defer freshResponder.Zero()
	if _, err := channel.StageRekey(freshInitiator); err != nil {
		t.Fatal(err)
	}
	if _, err := freshInitiator.Export("after-record-rekey"); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("Session after StageRekey = %v, want ErrSessionClosed", err)
	}
	if err := channel.AbortRekey(); err != nil {
		t.Fatal(err)
	}

	unconsumed, unconsumedPeer := testSessions(t)
	defer unconsumed.Zero()
	defer unconsumedPeer.Zero()
	channel.sendEpoch = maxEpoch
	channel.recv.epoch = maxEpoch
	if _, err := channel.StageRekey(unconsumed); !errors.Is(err, ErrExhausted) {
		t.Fatalf("exhausted Rekey = %v", err)
	}
	if _, err := unconsumed.Export("rekey-failed-before-derivation"); err != nil {
		t.Fatalf("failed Rekey consumed Session: %v", err)
	}
}

func TestConcurrentNewConsumesSessionExactlyOnce(t *testing.T) {
	session, peerSession := testSessions(t)
	peer, err := NewChannel(peerSession, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Zero()

	const callers = 32
	start := make(chan struct{})
	results := make(chan struct {
		channel *Channel
		err     error
	}, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			channel, err := NewChannel(session, ChannelOptions{})
			results <- struct {
				channel *Channel
				err     error
			}{channel, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var winner *Channel
	for result := range results {
		switch {
		case result.err == nil:
			if winner != nil {
				result.channel.Zero()
				winner.Zero()
				t.Fatal("more than one concurrent NewChannel consumed the Session")
			}
			winner = result.channel
		case errors.Is(result.err, ake.ErrSessionClosed):
		default:
			t.Fatalf("NewChannel loser = %v, want ErrSessionClosed", result.err)
		}
	}
	if winner == nil {
		t.Fatal("no concurrent NewChannel consumed the Session")
	}
	defer winner.Zero()
	record, err := winner.Seal([]byte("one owner"), nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := peer.Open(record, nil)
	if err != nil || string(plaintext) != "one owner" {
		t.Fatalf("winning channel = %q, %v", plaintext, err)
	}
}

func TestConcurrentStageRekeyWithRecordOperationsAndZero(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	oldReply, err := b.Seal([]byte("old reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	freshA, freshB := testSessions(t)
	defer freshB.Zero()
	start := make(chan struct{})
	results := make(chan error, 3)
	go func() {
		<-start
		_, err := a.StageRekey(freshA)
		results <- err
	}()
	go func() {
		<-start
		_, err := a.Seal([]byte("old send"), nil)
		results <- err
	}()
	go func() {
		<-start
		_, err := a.Open(oldReply, nil)
		results <- err
	}()
	close(start)
	for range 3 {
		if err := <-results; err != nil {
			t.Fatalf("concurrent record/rekey operation: %v", err)
		}
	}

	c, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	zeroSession, zeroPeer := testSessions(t)
	defer zeroSession.Zero()
	defer zeroPeer.Zero()
	start = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		<-start
		_, err := c.StageRekey(zeroSession)
		done <- err
	}()
	close(start)
	c.Zero()
	if err := <-done; err != nil && !errors.Is(err, ErrClosed) {
		t.Fatalf("StageRekey racing Zero = %v", err)
	}
}

// The responder's two directions can enter the staged epoch back to back: the
// initiator's first record promotes the receiving direction while the
// application is already calling ActivateRekey. The activation either follows
// the promotion or is refused and succeeds when repeated, and the staged
// rekey secret is finalized exactly once.
func TestConcurrentRekeyPromotionsFinalizeSecretOnce(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	want := b.pendingRekeySecret
	if _, err := a.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	first, err := a.Seal([]byte("concurrent promotion"), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	activated := make(chan error, 1)
	opened := make(chan error, 1)
	go func() {
		<-start
		_, err := b.ActivateRekey()
		activated <- err
	}()
	go func() {
		<-start
		plaintext, err := b.Open(first, nil)
		if err == nil && string(plaintext) != "concurrent promotion" {
			err = errors.New("unexpected promotion plaintext")
		}
		opened <- err
	}()
	close(start)
	if err := <-opened; err != nil {
		t.Fatal(err)
	}
	if err := <-activated; err != nil {
		if !errors.Is(err, ErrRekeyState) {
			t.Fatalf("ActivateRekey racing the promoting record = %v, want nil or ErrRekeyState", err)
		}
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatalf("ActivateRekey after promotion = %v", err)
		}
	}
	if b.rekeySecret != want || b.pendingRekeySecret != ([32]byte{}) || b.pendingRekeyLive {
		t.Fatal("concurrent direction promotions did not finalize exactly one rekey secret")
	}
}

func TestHeaderAndCiphertextTamperingFailClosed(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	record, _ := a.Seal([]byte("message"), nil)
	tests := []struct {
		name string
		edit func([]byte)
		want error
	}{
		{"version", func(r []byte) { r[0]++ }, ErrMalformed},
		{"direction", func(r []byte) { r[1] = directionR2I }, ErrWrongDirection},
		{"epoch", func(r []byte) { r[5] = 1 }, ErrEpoch},
		{"sequence", func(r []byte) { r[13] = 1 }, ErrAuthentication},
		{"ciphertext", func(r []byte) { r[len(r)-1] ^= 1 }, ErrAuthentication},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := append([]byte(nil), record...)
			test.edit(candidate)
			if _, err := b.Open(candidate, nil); !errors.Is(err, test.want) {
				t.Fatalf("Open = %v, want %v", err, test.want)
			}
		})
	}
	if plaintext, err := b.Open(record, nil); err != nil || string(plaintext) != "message" {
		t.Fatalf("original after tampering = %q, %v", plaintext, err)
	}
}

func TestReflectionAndConcurrentReplay(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	record, _ := a.Seal([]byte("message"), nil)
	if _, err := a.Open(record, nil); !errors.Is(err, ErrWrongDirection) {
		t.Fatalf("reflection = %v, want ErrWrongDirection", err)
	}
	const callers = 16
	start := make(chan struct{})
	var success atomic.Int32
	var replay atomic.Int32
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := b.Open(record, nil)
			switch {
			case err == nil:
				success.Add(1)
			case errors.Is(err, ErrReplay):
				replay.Add(1)
			default:
				t.Errorf("Open = %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if success.Load() != 1 || replay.Load() != callers-1 {
		t.Fatalf("success=%d replay=%d", success.Load(), replay.Load())
	}
}

func TestChannelValidationExhaustionAndZero(t *testing.T) {
	sessionA, sessionB := testSessions(t)
	defer sessionB.Zero()
	if _, err := NewChannel(sessionA, ChannelOptions{ReplayWindow: MaxReplayWindow + 1}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("oversized window = %v", err)
	}
	if _, err := NewChannel(sessionA, ChannelOptions{ReplayWindow: 64, MaxSkip: 65}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("maximum skip beyond replay window = %v", err)
	}
	if _, err := NewChannel(sessionA, ChannelOptions{RekeyGrace: MaxReplayWindow + 1}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("rekey grace beyond maximum = %v", err)
	}
	sessionA.Zero()
	if _, err := NewChannel(sessionA, ChannelOptions{}); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("closed session = %v", err)
	}

	a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
	a.sendSeq = math.MaxUint64
	if _, err := a.Seal(nil, nil); !errors.Is(err, ErrExhausted) {
		t.Fatalf("exhausted Seal = %v", err)
	}
	a.Zero()
	leftover := &[32]byte{1}
	skipped := map[uint64]*[32]byte{7: leftover}
	a.recv.skipped = skipped
	a.Zero()
	if len(skipped) != 0 || *leftover != ([32]byte{}) {
		t.Fatalf("Zero retained %d skipped message keys, or left one unerased", len(skipped))
	}
	if _, err := a.Seal(nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Seal after Zero = %v", err)
	}
	if _, err := a.Open(make([]byte, recordOverhead), nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Open after Zero = %v", err)
	}
}

func TestReplayWindowWordBoundaries(t *testing.T) {
	w := newReplayWindow(130)
	for _, sequence := range []uint64{0, 63, 64, 65, 127, 128, 129} {
		w.mark(sequence)
	}
	for _, sequence := range []uint64{0, 63, 64, 65, 127, 128, 129} {
		if err := w.check(sequence); !errors.Is(err, ErrReplay) {
			t.Fatalf("sequence %d = %v, want ErrReplay", sequence, err)
		}
	}
	w.mark(194)
	if err := w.check(64); !errors.Is(err, ErrTooOld) {
		t.Fatalf("shifted-out sequence = %v, want ErrTooOld", err)
	}
	if err := w.check(65); !errors.Is(err, ErrReplay) {
		t.Fatalf("oldest retained sequence = %v, want ErrReplay", err)
	}
}

// replaySequences encodes sequence numbers as FuzzReplayWindowReference
// reads them: eight big-endian bytes each.
func replaySequences(sequences ...uint64) []byte {
	out := make([]byte, 0, 8*len(sequences))
	for _, sequence := range sequences {
		out = binary.BigEndian.AppendUint64(out, sequence)
	}
	return out
}

func FuzzReplayWindowReference(f *testing.F) {
	f.Add(uint16(64), []byte{0, 1, 2, 1})
	f.Add(uint16(130), []byte{0, 63, 64, 65, 127, 128, 129, 194})
	// The window size is the first argument plus one. In a window of 64,
	// one word: records out of order, each then replayed.
	f.Add(uint16(63), replaySequences(0, 1, 2, 1, 5, 3, 3, 4, 4, 0, 5))
	// The oldest sequence a window of 64 still holds, 63 behind the
	// highest, then one further back, then the oldest one replayed.
	f.Add(uint16(63), replaySequences(100, 37, 36, 37, 101, 37, 38))
	// A window of 130, three words. Marks on both sides of each word
	// boundary, then the window moved by 1, by 64 and by 65, with every
	// earlier sequence asked again after each move: a mark has to cross
	// from one word into the next with the carry.
	crossing := []uint64{0, 1, 62, 63, 64, 65, 126, 127, 128, 129}
	moved := append([]uint64(nil), crossing...)
	for _, highest := range []uint64{130, 194, 259} {
		moved = append(moved, highest)
		moved = append(moved, crossing...)
		moved = append(moved, 130, 131, 194, 195)
	}
	f.Add(uint16(129), replaySequences(moved...))
	// The same in the largest window, 4096, which is 64 words: a mark at
	// both ends of each of the lowest 8 words, and moves of 1, 63, 64 and
	// 65 that leave them all inside.
	var spread []uint64
	for word := uint64(0); word < 8; word++ {
		spread = append(spread, 64*word, 64*word+63)
	}
	wide := append([]uint64(nil), spread...)
	for _, highest := range []uint64{512, 575, 639, 704} {
		wide = append(wide, highest)
		wide = append(wide, spread...)
	}
	f.Add(uint16(MaxReplayWindow-1), replaySequences(wide...))
	// A record far ahead: exactly the window's size ahead of the highest,
	// which leaves nothing of the old window, and then the largest
	// sequence number there is, with the sequences around the new window's
	// two ends.
	const top = ^uint64(0)
	f.Add(uint16(63), replaySequences(5, 6, 69, 5, 6, 70, 7, 69, top, top, top-63, top-64, top-1, top-63, 70))
	f.Add(uint16(129), replaySequences(0, 129, 130, 0, 1, 260, 130, 131, top-129, top, top-129, top-130))
	// A window of one sequence.
	f.Add(uint16(0), replaySequences(0, 0, 1, 0, 1, 3, 2, 3, top, top-1, top))
	f.Fuzz(func(t *testing.T, rawSize uint16, data []byte) {
		// Every eight bytes are one sequence number, and each new highest
		// one walks the reference set, so the cost grows faster than the
		// input: the input is bounded.
		if len(data) > 4096 {
			data = data[:4096]
		}
		size := uint64(rawSize%MaxReplayWindow) + 1
		window := newReplayWindow(uint(size))
		accepted := make(map[uint64]struct{})
		var highest uint64
		seen := false
		for offset := 0; offset < len(data); offset += 8 {
			var encoded [8]byte
			copy(encoded[:], data[offset:min(offset+8, len(data))])
			sequence := binary.BigEndian.Uint64(encoded[:])

			var want error
			if seen && sequence <= highest {
				age := highest - sequence
				switch {
				case age >= size:
					want = ErrTooOld
				default:
					if _, ok := accepted[sequence]; ok {
						want = ErrReplay
					}
				}
			}
			got := window.check(sequence)
			if !errors.Is(got, want) || (got == nil) != (want == nil) {
				t.Fatalf("size=%d sequence=%d highest=%d: check=%v, want %v", size, sequence, highest, got, want)
			}
			if want != nil {
				continue
			}
			window.mark(sequence)
			accepted[sequence] = struct{}{}
			if !seen || sequence > highest {
				highest = sequence
				seen = true
				for old := range accepted {
					if highest-old >= size {
						delete(accepted, old)
					}
				}
			}
		}
	})
}

func FuzzRatchetStateMachine(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3})
	f.Add([]byte{255, 128, 64, 32, 16, 8, 4, 2, 1})
	f.Add([]byte{0, 1, 3, 2, 4, 0, 1, 2, 3, 4})
	f.Add([]byte{0, 5, 0, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, operations []byte) {
		if len(operations) > 64 {
			operations = operations[:64]
		}
		sender, receiver := testChannels(t, ChannelOptions{}, ChannelOptions{})
		type queuedRecord struct {
			sequence  int
			operation byte
			plaintext []byte
			aad       []byte
			wire      []byte
		}
		pending := make([]queuedRecord, 0, len(operations))
		for sequence, operation := range operations {
			plaintext := []byte{byte(sequence), operation}
			aad := []byte{operation >> 2}
			wire, err := sender.Seal(plaintext, aad)
			if err != nil {
				t.Fatal(err)
			}
			pending = append(pending, queuedRecord{sequence, operation, plaintext, aad, wire})
		}
		for step := 0; len(pending) != 0; step++ {
			pick := int(operations[step%len(operations)]) % len(pending)
			item := pending[pick]
			pending = append(pending[:pick], pending[pick+1:]...)
			sequence, operation := item.sequence, item.operation
			if operation&1 != 0 {
				corrupt := append([]byte(nil), item.wire...)
				corrupt[len(corrupt)-1] ^= 1
				if _, err := receiver.Open(corrupt, item.aad); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("sequence %d corrupt Open = %v", sequence, err)
				}
			}
			if operation&2 != 0 {
				if _, err := receiver.Open(item.wire, []byte{operation}); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("sequence %d wrong-AAD Open = %v", sequence, err)
				}
			}
			opened, err := receiver.Open(item.wire, item.aad)
			if err != nil || !bytes.Equal(opened, item.plaintext) {
				t.Fatalf("sequence %d Open = %x, %v", sequence, opened, err)
			}
			if _, err := receiver.Open(item.wire, item.aad); !errors.Is(err, ErrReplay) {
				t.Fatalf("sequence %d replay = %v", sequence, err)
			}
		}

		// Exercise rekey transitions after the out-of-order delivery phase. At
		// most two fresh handshakes keep each fuzz execution bounded while still
		// covering a completed rekey followed by another one.
		stages := 0
		restageChecks := 0
		deliver := func(from, to *Channel, operation byte, corruptFirst bool) {
			t.Helper()
			plaintext := []byte{operation, byte(stages)}
			aad := []byte{operation >> 3}
			wire, err := from.Seal(plaintext, aad)
			if err != nil {
				t.Fatal(err)
			}
			if corruptFirst {
				corrupt := append([]byte(nil), wire...)
				corrupt[len(corrupt)-1] ^= 1
				before, err := to.ReceiveEpoch()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := to.Open(corrupt, aad); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("corrupt rekey-state Open = %v, want ErrAuthentication", err)
				}
				after, err := to.ReceiveEpoch()
				if err != nil {
					t.Fatal(err)
				}
				if after != before {
					t.Fatalf("forged record promoted receive epoch from %d to %d", before, after)
				}
			}
			opened, err := to.Open(wire, aad)
			if err != nil || !bytes.Equal(opened, plaintext) {
				t.Fatalf("rekey-state Open = %x, %v", opened, err)
			}
			if _, err := to.Open(wire, aad); !errors.Is(err, ErrReplay) {
				t.Fatalf("rekey-state replay = %v, want ErrReplay", err)
			}
		}
		canStage := func(c *Channel) bool {
			return !c.pendingSendLive && c.pendingRecv == nil &&
				c.sendEpoch == c.recv.epoch && c.rekeyLive && !c.pendingRekeyLive
		}
		// exchanged reports whether the staged transition has had its
		// confirmation and reply exchanged: the responder is committed and the
		// initiator authorized, or already activated.
		exchanged := func() bool {
			return receiver.peerConfirmationLive && receiver.peerConfirmation.Attempt == sender.attempt
		}
		// matched reports whether the responder holds, as a candidate or as
		// its committed transition, the handshake the initiator has staged.
		// An initiator abort leaves the responder's side behind, so the
		// initiator can be staged on an attempt the responder never saw.
		matched := false
		stageBoth := func() RekeyConfirmation {
			t.Helper()
			initiator, responder := testSessions(t)
			confirmation, err := sender.StageRekey(initiator)
			if err != nil {
				t.Fatal(err)
			}
			if err := receiver.AddRekeyCandidate(responder); err != nil {
				t.Fatal(err)
			}
			initiator.Zero()
			responder.Zero()
			matched = true
			return confirmation
		}
		for _, operation := range operations {
			switch operation & 7 {
			case 0: // Stage a matching fresh handshake when both ends are ready.
				if stages >= 2 || !canStage(sender) || receiver.sendEpoch != receiver.recv.epoch {
					continue
				}
				// A responder still committed to an attempt the initiator
				// withdrew is superseded by this one's confirmation.
				confirmationA := stageBoth()
				// Half of the stages leave the exchange to a later operation,
				// so the operations below also meet an uncommitted responder
				// and an unauthorized initiator.
				if operation&8 == 0 {
					verifyRekeyPair(t, sender, receiver, confirmationA)
				}
				stages++
			case 1: // Activate the initiator's sending direction.
				authorized := sender.pendingSendLive && sender.peerConfirmationVerified
				_, err := sender.ActivateRekey()
				if authorized != (err == nil) {
					t.Fatalf("initiator ActivateRekey = %v with authorization %v", err, authorized)
				}
				if err != nil && !errors.Is(err, ErrRekeyState) {
					t.Fatalf("initiator ActivateRekey = %v", err)
				}
			case 2: // Exchange the confirmations, or let the responder follow.
				if sender.pendingSendLive && matched && !exchanged() {
					verifyRekeyPair(t, sender, receiver, sender.localConfirmation)
					continue
				}
				promoted := receiver.pendingSendLive && receiver.pendingRecv == nil
				_, err := receiver.ActivateRekey()
				if promoted != (err == nil) {
					t.Fatalf("responder ActivateRekey = %v with receive promotion %v", err, promoted)
				}
				if err != nil && !errors.Is(err, ErrRekeyState) {
					t.Fatalf("responder ActivateRekey = %v", err)
				}
			case 3:
				deliver(sender, receiver, operation, false)
			case 4:
				deliver(receiver, sender, operation, false)
			case 5: // Abort only while neither endpoint has entered the new epoch.
				if sender.pendingSendLive && sender.pendingRecv != nil {
					committed := receiver.peerConfirmationLive
					candidates := len(receiver.candidates)
					if err := sender.AbortRekey(); err != nil {
						t.Fatal(err)
					}
					matched = false
					// The initiator sends nothing. An uncommitted responder
					// may drop its candidates; a committed one stays
					// committed until the next attempt supersedes it.
					err := receiver.AbortRekey()
					switch {
					case committed:
						if !errors.Is(err, ErrRekeyCommitted) || !receiver.pendingSendLive || receiver.pendingRecv == nil || len(receiver.candidates) != candidates {
							t.Fatalf("committed responder AbortRekey = %v", err)
						}
					case candidates != 0:
						if err != nil || len(receiver.candidates) != 0 {
							t.Fatalf("uncommitted responder AbortRekey = %v, %d candidates left", err, len(receiver.candidates))
						}
					default:
						if !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
							t.Fatalf("responder AbortRekey with nothing staged = %v", err)
						}
					}
				}
			case 6: // A forged record must not promote a staged receive epoch.
				if operation&8 == 0 {
					deliver(sender, receiver, operation, true)
				} else {
					deliver(receiver, sender, operation, true)
				}
			case 7: // Restaging an in-progress transition must fail closed.
				if canStage(sender) || restageChecks >= 2 {
					continue
				}
				restageChecks++
				fresh, peer := testSessions(t)
				if _, err := sender.StageRekey(fresh); !errors.Is(err, ErrRekeyState) {
					t.Fatalf("restage = %v, want ErrRekeyState", err)
				}
				exported, err := fresh.Export("fuzz-rejected-rekey-session")
				if err != nil {
					t.Fatalf("rejected StageRekey consumed Session: %v", err)
				}
				clear(exported[:])
				fresh.Zero()
				// The responder adds a candidate whenever both of its
				// directions are on one epoch, committed or not, and the
				// candidate displaces nothing: the pending transition, the
				// commitment and the earlier candidates stay. Otherwise it
				// refuses and keeps the Session. At most two stages and two
				// of these checks keep the candidates within the limit.
				stageable := receiver.sendEpoch == receiver.recv.epoch
				pendingSend, pendingRecv, committedTo := receiver.pendingSend, receiver.pendingRecv, receiver.peerConfirmation
				earlier := append([]*rekeyCandidate(nil), receiver.candidates...)
				err = receiver.AddRekeyCandidate(peer)
				if stageable {
					if err != nil {
						t.Fatalf("AddRekeyCandidate beside an in-progress transition = %v", err)
					}
					if len(receiver.candidates) != len(earlier)+1 {
						t.Fatalf("responder holds %d candidates after adding one to %d", len(receiver.candidates), len(earlier))
					}
					for i, candidate := range earlier {
						if receiver.candidates[i] != candidate || candidate.root == ([32]byte{}) {
							t.Fatal("a new candidate displaced an earlier one")
						}
					}
				} else {
					if !errors.Is(err, ErrRekeyState) || errors.Is(err, ErrRekeyCommitted) {
						t.Fatalf("AddRekeyCandidate before completing its transition = %v", err)
					}
					exported, err := peer.Export("fuzz-rejected-rekey-session")
					if err != nil {
						t.Fatalf("rejected AddRekeyCandidate consumed Session: %v", err)
					}
					clear(exported[:])
				}
				if receiver.pendingSend != pendingSend || receiver.pendingRecv != pendingRecv || receiver.peerConfirmation != committedTo {
					t.Fatal("AddRekeyCandidate changed the pending transition")
				}
				peer.Zero()
			}
		}

		// Complete any in-progress transition and require both directions to
		// converge. This catches states that remain usable locally but wedge the
		// peer pair after an operation sequence.
		if sender.pendingSendLive {
			if !sender.peerConfirmationVerified {
				if !matched {
					// The responder dropped this attempt's handshake: the
					// initiator times out and tries again.
					if err := sender.AbortRekey(); err != nil {
						t.Fatal(err)
					}
					stageBoth()
				}
				verifyRekeyPair(t, sender, receiver, sender.localConfirmation)
			}
			if _, err := sender.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
		}
		if sender.pendingRecv != nil || receiver.pendingRecv != nil || receiver.pendingSendLive {
			deliver(sender, receiver, 0xf0, false)
			// A responder still committed to an attempt the initiator
			// withdrew has not promoted; it stays on the common epoch.
			if receiver.pendingSendLive && receiver.pendingRecv == nil {
				if _, err := receiver.ActivateRekey(); err != nil {
					t.Fatal(err)
				}
			}
			deliver(receiver, sender, 0xf1, false)
		}
		sendEpoch, err := sender.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		sendReceiveEpoch, err := sender.ReceiveEpoch()
		if err != nil {
			t.Fatal(err)
		}
		receiveEpoch, err := receiver.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		receiveReceiveEpoch, err := receiver.ReceiveEpoch()
		if err != nil {
			t.Fatal(err)
		}
		if sendEpoch != sendReceiveEpoch || sendEpoch != receiveEpoch || sendEpoch != receiveReceiveEpoch {
			t.Fatalf("epochs did not converge: sender=%d/%d receiver=%d/%d",
				sendEpoch, sendReceiveEpoch, receiveEpoch, receiveReceiveEpoch)
		}
	})
}

// FuzzOpenDuringRekey exercises Open while another goroutine changes the
// channel's rekey state. Each mode pins the outcomes allowed by the locking
// order, including the boundary where either a first new-epoch record promotes
// the receive state or a superseding confirmation removes that state first.
func FuzzOpenDuringRekey(f *testing.F) {
	f.Add(byte(0), []byte("old epoch"), []byte("aad"))
	f.Add(byte(2), []byte("new epoch"), []byte(nil))
	f.Add(byte(7), []byte(nil), []byte("boundary"))
	f.Add(byte(8), []byte("early"), []byte("staged epoch"))
	f.Add(byte(9), []byte("early"), []byte(nil))
	f.Fuzz(func(t *testing.T, mode byte, plaintext, aad []byte) {
		if len(plaintext) > 1024 {
			plaintext = plaintext[:1024]
		}
		if len(aad) > 1024 {
			aad = aad[:1024]
		}

		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		type openResult struct {
			plaintext []byte
			err       error
		}
		race := func(opener *Channel, wire []byte, transition func() error) (openResult, error) {
			t.Helper()
			start := make(chan struct{})
			opened := make(chan openResult, 1)
			transitioned := make(chan error, 1)
			go func() {
				<-start
				got, err := opener.Open(wire, aad)
				opened <- openResult{plaintext: got, err: err}
			}()
			go func() {
				<-start
				transitioned <- transition()
			}()
			close(start)
			return <-opened, <-transitioned
		}
		stage := func() RekeyConfirmation {
			t.Helper()
			freshA, freshB := testSessions(t)
			defer freshA.Zero()
			defer freshB.Zero()
			return stageRekeyPair(t, a, b, freshA, freshB)
		}
		// stageAndActivateInitiator leaves the responder committed and still
		// waiting for the initiator's first staged-epoch record.
		stageAndActivateInitiator := func() RekeyConfirmation {
			t.Helper()
			confirmation := stage()
			if _, err := a.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
			return confirmation
		}
		abortInitiator := a.AbortRekey
		activateResponder := func() error {
			_, err := b.ActivateRekey()
			return err
		}
		seal := func(sender *Channel) []byte {
			t.Helper()
			wire, err := sender.Seal(plaintext, aad)
			if err != nil {
				t.Fatal(err)
			}
			return wire
		}
		wantOpen := func(result openResult) {
			t.Helper()
			if result.err != nil || !bytes.Equal(result.plaintext, plaintext) {
				t.Fatalf("concurrent Open = %x, %v", result.plaintext, result.err)
			}
		}

		switch mode % 10 {
		case 0: // StageRekey leaves the active receive state usable.
			wire := seal(b)
			freshA, freshB := testSessions(t)
			defer freshA.Zero()
			defer freshB.Zero()
			opened, transitionErr := race(a, wire, func() error {
				_, err := a.StageRekey(freshA)
				return err
			})
			wantOpen(opened)
			if transitionErr != nil {
				t.Fatalf("concurrent StageRekey = %v", transitionErr)
			}

		case 1: // Activating send does not disturb an old receive record.
			stage()
			wire := seal(b)
			opened, transitionErr := race(a, wire, func() error {
				_, err := a.ActivateRekey()
				return err
			})
			wantOpen(opened)
			if transitionErr != nil {
				t.Fatalf("concurrent ActivateRekey = %v", transitionErr)
			}

		case 2: // The responder's activation follows its promotion or is refused.
			stageAndActivateInitiator()
			wire := seal(a)
			opened, transitionErr := race(b, wire, activateResponder)
			wantOpen(opened)
			if transitionErr != nil {
				if !errors.Is(transitionErr, ErrRekeyState) {
					t.Fatalf("ActivateRekey racing the promoting record = %v", transitionErr)
				}
				if err := activateResponder(); err != nil {
					t.Fatalf("ActivateRekey after promotion = %v", err)
				}
			}
			if b.pendingRekeyLive || b.pendingSendLive || b.sendEpoch != 1 || b.recv.epoch != 1 {
				t.Fatal("responder did not enter the staged epoch in both directions")
			}

		case 3: // Aborting a staged epoch leaves the old receive state intact.
			stage()
			wire := seal(b)
			opened, transitionErr := race(a, wire, abortInitiator)
			wantOpen(opened)
			if transitionErr != nil {
				t.Fatalf("concurrent AbortRekey = %v", transitionErr)
			}

		case 4: // A forgery neither promotes nor lets the responder activate.
			stageAndActivateInitiator()
			wire := seal(a)
			wire[len(wire)-1] ^= 1
			opened, transitionErr := race(b, wire, activateResponder)
			if !errors.Is(opened.err, ErrAuthentication) {
				t.Fatalf("concurrent forged Open = %v, want ErrAuthentication", opened.err)
			}
			if !errors.Is(transitionErr, ErrRekeyState) {
				t.Fatalf("ActivateRekey beside forged Open = %v, want ErrRekeyState", transitionErr)
			}

		case 5: // Zero either waits for Open or makes it fail closed.
			stageAndActivateInitiator()
			wire := seal(a)
			opened, transitionErr := race(b, wire, func() error {
				b.Zero()
				return nil
			})
			if transitionErr != nil {
				t.Fatal(transitionErr)
			}
			if opened.err == nil {
				if !bytes.Equal(opened.plaintext, plaintext) {
					t.Fatalf("Open racing Zero plaintext = %x", opened.plaintext)
				}
			} else if !errors.Is(opened.err, ErrClosed) {
				t.Fatalf("Open racing Zero = %v, want success or ErrClosed", opened.err)
			}

		case 6: // Open does not make an in-progress transition replaceable.
			stage()
			wire := seal(b)
			freshA, freshB := testSessions(t)
			defer freshA.Zero()
			defer freshB.Zero()
			opened, transitionErr := race(a, wire, func() error {
				_, err := a.StageRekey(freshA)
				return err
			})
			wantOpen(opened)
			if !errors.Is(transitionErr, ErrRekeyState) {
				t.Fatalf("concurrent restage = %v, want ErrRekeyState", transitionErr)
			}
			exported, err := freshA.Export("fuzz-rejected-concurrent-restage")
			if err != nil {
				t.Fatalf("rejected concurrent restage consumed Session: %v", err)
			}
			clear(exported[:])

		case 7: // A superseding confirmation and the first new record have exactly one winner.
			// An initiator that follows the procedure never sends both, so
			// this is the responder's boundary against one that does not: it
			// either enters the committed epoch or commits to the other
			// candidate, never half of each. The superseding confirmation is
			// computed from the candidate's own root, which no initiator that
			// activated could do.
			committedTo := stageAndActivateInitiator()
			otherA, otherB := testSessions(t)
			otherA.Zero()
			if err := b.AddRekeyCandidate(otherB); err != nil {
				t.Fatal(err)
			}
			other := b.candidates[0]
			otherReceive := other.receive
			superseding := RekeyConfirmation{Epoch: committedTo.Epoch, Attempt: committedTo.Attempt + 1}
			tag, err := deriveRekeyConfirmation(&other.root, b.binding, superseding.Epoch, superseding.Attempt, b.recvDir)
			if err != nil {
				t.Fatal(err)
			}
			superseding.Tag = tag
			wire := seal(a)
			opened, transitionErr := race(b, wire, func() error {
				_, err := b.AcceptRekeyConfirmation(superseding)
				return err
			})
			switch {
			case opened.err == nil:
				if !bytes.Equal(opened.plaintext, plaintext) {
					t.Fatalf("promoting Open plaintext = %x", opened.plaintext)
				}
				if !errors.Is(transitionErr, ErrRekeyConfirmation) {
					t.Fatalf("superseding confirmation after receive promotion = %v, want ErrRekeyConfirmation", transitionErr)
				}
				if len(b.candidates) != 0 || *other != (rekeyCandidate{}) {
					t.Fatal("promotion kept a candidate")
				}
				if err := activateResponder(); err != nil {
					t.Fatalf("ActivateRekey after promotion = %v", err)
				}
			case errors.Is(opened.err, ErrAuthentication):
				// The record belongs to the superseded transition, whose keys
				// are gone: it does not open under the other candidate's.
				if transitionErr != nil {
					t.Fatalf("Open after a superseding confirmation = %v; confirmation = %v", opened.err, transitionErr)
				}
				if b.recv.epoch != 0 || b.pendingRecv == nil || b.pendingRecv.chain != otherReceive || b.peerConfirmation != superseding {
					t.Fatal("superseding confirmation did not leave the responder committed to the other candidate on the old epoch")
				}
				if err := activateResponder(); !errors.Is(err, ErrRekeyState) {
					t.Fatalf("ActivateRekey after superseding = %v, want ErrRekeyState", err)
				}
			default:
				t.Fatalf("Open racing a superseding confirmation = %v", opened.err)
			}

		case 8: // A staged-epoch record enters the initiator only after it activates.
			stage()
			wire := earlyStagedEpochRecord(t, b, plaintext, aad)
			opened, transitionErr := race(a, wire, func() error {
				_, err := a.ActivateRekey()
				return err
			})
			if transitionErr != nil {
				t.Fatalf("ActivateRekey beside a staged-epoch record = %v", transitionErr)
			}
			switch {
			case opened.err == nil:
				if !bytes.Equal(opened.plaintext, plaintext) || a.recv.epoch != 1 || a.pendingRecv != nil {
					t.Fatalf("Open after activation = %x, receive epoch %d", opened.plaintext, a.recv.epoch)
				}
			case errors.Is(opened.err, ErrEpoch) && !errors.Is(opened.err, ErrRekeyStalled):
				if a.recv.epoch != 0 || a.pendingRecv == nil || a.pendingRecv.next != 0 || a.pendingRecv.replaySeen.seen {
					t.Fatal("refused staged-epoch record changed the initiator's receive state")
				}
				if got, err := a.Open(wire, aad); err != nil || !bytes.Equal(got, plaintext) {
					t.Fatalf("staged-epoch record after activation = %x, %v", got, err)
				}
			default:
				t.Fatalf("Open racing the initiator's ActivateRekey = %v", opened.err)
			}

		case 9: // The peer cannot take away the initiator's abort.
			stage()
			wire := earlyStagedEpochRecord(t, b, plaintext, aad)
			opened, transitionErr := race(a, wire, abortInitiator)
			if transitionErr != nil {
				t.Fatalf("AbortRekey beside a staged-epoch record = %v", transitionErr)
			}
			if !errors.Is(opened.err, ErrEpoch) {
				t.Fatalf("staged-epoch record before activation = %v, want ErrEpoch", opened.err)
			}
			if a.recv.epoch != 0 || a.sendEpoch != 0 || a.pendingRecv != nil || a.pendingSendLive || a.pendingRekeyLive {
				t.Fatal("initiator did not return to the old epoch with nothing staged")
			}
		}
	})
}

// earlyStagedEpochRecord makes the responder b send on the staged epoch before
// the initiator has, which ActivateRekey refuses, by forcing its state, and
// returns its first staged-epoch record. It models a responder that does not
// follow the procedure.
func earlyStagedEpochRecord(t testing.TB, b *Channel, plaintext, aad []byte) []byte {
	t.Helper()
	receiveEpoch := b.recv.epoch
	b.recv.epoch = b.pendingSendEpoch
	_, err := b.ActivateRekey()
	b.recv.epoch = receiveEpoch
	if err != nil {
		t.Fatal(err)
	}
	wire, err := b.Seal(plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	return wire
}
