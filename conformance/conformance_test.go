// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"edo.dev/ake"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

const (
	testSignContext = "ake-conformance-spk-v1"
	testSessionInfo = "ake-conformance-session-v1"
)

var testNow = time.Unix(1_750_000_100, 0).UTC()

type preKeyStore struct {
	mu   sync.Mutex
	keys map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
}

func (s *preKeyStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	if key == nil {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s *preKeyStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, digest ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[id]
	if key == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	public := key.Public()
	if public.Digest() != digest {
		return nil, errors.New("conformance store: one-time prekey changed before consumption")
	}
	delete(s.keys, id)
	return key, nil
}

type endpoint struct {
	id     *ake.Identity
	spk    *ake.SignedPreKeyPair
	params ake.SignParams
	otks   []*ake.OneTimePreKeyPair
	store  *preKeyStore
}

func newEndpoint(t testing.TB, partyID string, otkCount int) *endpoint {
	t.Helper()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	params := ake.SignParams{Context: testSignContext, PartyID: partyID, Timestamp: time.Unix(1_750_000_000, 0).UTC()}
	spk, err := id.NewSignedPreKey(params)
	if err != nil {
		id.Zero()
		t.Fatal(err)
	}
	otks, err := id.NewOneTimePreKeys(spk, otkCount)
	if err != nil {
		spk.Zero()
		id.Zero()
		t.Fatal(err)
	}
	store := &preKeyStore{keys: make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair, len(otks))}
	for _, key := range otks {
		store.keys[key.ID()] = key
	}
	e := &endpoint{id: id, spk: spk, params: params, otks: otks, store: store}
	t.Cleanup(func() {
		for _, key := range e.otks {
			key.Zero()
		}
		e.spk.Zero()
		e.id.Zero()
	})
	return e
}

func verifiedPeer(t testing.TB, e *endpoint, index int) (*ake.VerifiedBundle, *ake.VerifiedOneTimePreKey) {
	t.Helper()
	bundle, err := ake.NewBundle(e.id, e.spk)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: testSignContext, ExpectedPartyID: e.params.PartyID,
		ExpectedIdentity: e.id.Public(), Now: testNow, MaxAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := e.otks[index].Public()
	otk, err := record.Verify(verified)
	if err != nil {
		t.Fatal(err)
	}
	return verified, otk
}

func sessions(t testing.TB) (*endpoint, *endpoint, *ake.Session, *ake.Session, *ake.InitialMessage, ake.OneTimePreKey) {
	t.Helper()
	a := newEndpoint(t, "alice", 0)
	b := newEndpoint(t, "bob", 1)
	peer, otk := verifiedPeer(t, b, 0)
	publicOTK := b.otks[0].Public()
	sa, msg, err := ake.Initiate(a.id, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sa.Zero)
	pending, err := ake.Accept(context.Background(), b.id, b.spk, b.store, msg, ake.AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    a.id.Public(),
		ExpectedAppInfo:     testSessionInfo,
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := sa.Seal([]byte("confirmation"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sb, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "confirmation" {
		t.Fatalf("confirm: plaintext=%q err=%v", plaintext, err)
	}
	t.Cleanup(sb.Zero)
	return a, b, sa, sb, msg, publicOTK
}

func TestSignedPreKeyTranscriptRejectsBoundaryAlias(t *testing.T) {
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	ts := time.Unix(1_750_000_000, 0).UTC()
	original := ake.SignParams{Context: "ctx", PartyID: "\x00\x02AB", Timestamp: ts}
	alias := ake.SignParams{Context: "ctx\x00\x04", PartyID: "AB", Timestamp: ts}
	spk, err := id.NewSignedPreKey(original)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	pub, sig := spk.Public()
	bundle := &ake.Bundle{
		PartyID: original.PartyID, IdentityKey: id.Public(), SignedPreKey: pub,
		Signature: sig, Timestamp: original.Timestamp,
	}
	if _, err := bundle.Verify(ake.VerifyOptions{
		Context: original.Context, ExpectedPartyID: original.PartyID,
		ExpectedIdentity: id.Public(), Now: ts.Add(time.Second), MaxAge: time.Minute,
	}); err != nil {
		t.Fatal(err)
	}
	bundle.PartyID = alias.PartyID
	if _, err := bundle.Verify(ake.VerifyOptions{
		Context: alias.Context, ExpectedPartyID: alias.PartyID,
		ExpectedIdentity: id.Public(), Now: ts.Add(time.Second), MaxAge: time.Minute,
	}); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("boundary alias verified: %v", err)
	}
}

func TestSignedOTKSubstitutionAndRemovalFailClosed(t *testing.T) {
	peer := newEndpoint(t, "bob", 2)
	bundle, err := ake.NewBundle(peer.id, peer.spk)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := bundle.Verify(ake.VerifyOptions{Context: testSignContext, ExpectedPartyID: "bob", ExpectedIdentity: peer.id.Public(), Now: testNow, MaxAge: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	first := peer.otks[0].Public()
	second := peer.otks[1].Public()
	first.X25519 = second.X25519
	if _, err := first.Verify(verified); !errors.Is(err, ake.ErrInvalidSignature) {
		t.Fatalf("substituted OTK verified: %v", err)
	}
	initiator := newEndpoint(t, "alice", 0)
	if _, _, err := ake.Initiate(initiator.id, verified, nil, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo}); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("missing OTK did not fail closed: %v", err)
	}
}

// A directory asked for one OTK record of a signed prekey can hand out
// another complete, valid record of the same signed prekey instead, and
// nothing detects it: the record verifies, the handshake completes in both
// directions, and the responder consumes the record the initiator used and
// keeps the one that was asked for. The exchange is the same one any valid
// record of that signed prekey gives. Only an altered or foreign record
// fails verification (TestSignedOTKSubstitutionAndRemovalFailClosed).
func TestWholeOTKRecordFromTheSameSignedPrekeyCompletes(t *testing.T) {
	a := newEndpoint(t, "alice", 0)
	b := newEndpoint(t, "bob", 2)
	asked, handed := b.otks[0].ID(), b.otks[1].ID()
	peer, otk := verifiedPeer(t, b, 1)
	sa, msg, err := ake.Initiate(a.id, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
	if err != nil {
		t.Fatalf("Initiate with the record handed out: %v", err)
	}
	t.Cleanup(sa.Zero)
	if msg.OneTimePreKeyID != handed {
		t.Fatalf("the initial message names OTK %v, want %v, the record handed out", msg.OneTimePreKeyID, handed)
	}
	pending, err := ake.Accept(context.Background(), b.id, b.spk, b.store, msg, ake.AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    a.id.Public(),
		ExpectedAppInfo:     testSessionInfo,
	})
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	nonce, ciphertext, err := sa.Seal([]byte("to the responder"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sb, plaintext, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "to the responder" {
		t.Fatalf("Open: %q, %v", plaintext, err)
	}
	t.Cleanup(sb.Zero)
	nonce, ciphertext, err = sb.Seal([]byte("to the initiator"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext, err := sa.Open(nonce, ciphertext, nil); err != nil || string(plaintext) != "to the initiator" {
		t.Fatalf("Open of the reply: %q, %v", plaintext, err)
	}
	b.store.mu.Lock()
	_, handedKept := b.store.keys[handed]
	_, askedKept := b.store.keys[asked]
	b.store.mu.Unlock()
	if handedKept || !askedKept {
		t.Fatalf("the store keeps the record handed out: %v, and the one asked for: %v; want only the one asked for", handedKept, askedKept)
	}
}

func TestForgedHandshakeRejectedBeforeOTKConsumption(t *testing.T) {
	a := newEndpoint(t, "alice", 0)
	b := newEndpoint(t, "bob", 1)
	peer, otk := verifiedPeer(t, b, 0)
	_, msg, err := ake.Initiate(a.id, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
	if err != nil {
		t.Fatal(err)
	}
	msg.InitiatorSignature[0] ^= 1
	if _, err := ake.Accept(context.Background(), b.id, b.spk, b.store, msg, ake.AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    a.id.Public(),
		ExpectedAppInfo:     testSessionInfo,
	}); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("forged signature: %v", err)
	}
	if len(b.store.keys) != 1 {
		t.Fatal("forged public input consumed the OTK")
	}
}

func TestLowOrderIdentityRejected(t *testing.T) {
	honest := newEndpoint(t, "source", 0)
	spk, sig := honest.spk.Public()
	identity := honest.id.Public()
	ed := identity[mldsa87.PublicKeySize : mldsa87.PublicKeySize+ed25519.PublicKeySize]
	clear(ed)
	ed[0] = 1
	params := honest.params
	bundle := &ake.Bundle{
		PartyID: params.PartyID, IdentityKey: identity, SignedPreKey: spk,
		Signature: sig, Timestamp: params.Timestamp,
	}
	// The caller itself pins the low-order key here, so the refusal is of its
	// own expected identity: caller misuse, and no verified bundle.
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID,
		ExpectedIdentity: identity, Now: params.Timestamp.Add(time.Second), MaxAge: time.Minute,
	})
	if verified != nil || !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("low-order identity accepted: %v, %v", verified, err)
	}
}

func TestConcurrentSessionUse(t *testing.T) {
	_, _, initiator, receiver, _, _ := sessions(t)
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			want := []byte(fmt.Sprintf("message-%d", i))
			nonce, ciphertext, err := initiator.Seal(want, nil)
			if err != nil {
				errs <- err
				return
			}
			got, err := receiver.Open(nonce, ciphertext, nil)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- errors.New("plaintext mismatch")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
