// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryPreKeyStore struct {
	mu       sync.Mutex
	pairs    map[OneTimePreKeyID]*OneTimePreKeyPair
	consumed map[OneTimePreKeyID]struct{}
}

func newMemoryPreKeyStore(keys ...*OneTimePreKeyPair) *memoryPreKeyStore {
	s := &memoryPreKeyStore{pairs: make(map[OneTimePreKeyID]*OneTimePreKeyPair), consumed: make(map[OneTimePreKeyID]struct{})}
	for _, key := range keys {
		s.pairs[key.ID()] = key
	}
	return s
}

func (s *memoryPreKeyStore) Lookup(_ context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.pairs[id]
	if key == nil {
		return OneTimePreKey{}, ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s *memoryPreKeyStore) TakeAndTombstone(_ context.Context, id OneTimePreKeyID, expected OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.pairs[id]
	if key == nil {
		return nil, ErrOneTimePreKeyUnavailable
	}
	public := key.Public()
	digest := oneTimePreKeyDigest(&public)
	if !bytes.Equal(digest[:], expected[:]) {
		return nil, errors.New("test store: one-time prekey changed before consumption")
	}
	delete(s.pairs, id)
	s.consumed[id] = struct{}{}
	return key, nil
}

func (s *memoryPreKeyStore) wasConsumed(id OneTimePreKeyID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.consumed[id]
	return ok
}

type protocolFixture struct {
	a, b    *Identity
	spk     *SignedPreKeyPair
	otk     *OneTimePreKeyPair
	bundle  *Bundle
	peer    *VerifiedBundle
	peerOTK *VerifiedOneTimePreKey
	store   *memoryPreKeyStore
	now     time.Time
}

func protocolAcceptOptions(f *protocolFixture) AcceptOptions {
	return AcceptOptions{
		ExpectedInitiatorID: "alice",
		ExpectedIdentity:    f.a.Public(),
		ExpectedAppInfo:     "test-session-v1",
	}
}

func newProtocolFixture(t testing.TB) *protocolFixture {
	t.Helper()
	a, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	spk, err := b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		t.Fatal(err)
	}
	otks, err := b.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := NewBundle(b, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(VerifyOptions{
		Context:          "test-spk-v1",
		ExpectedPartyID:  "bob",
		ExpectedIdentity: b.Public(),
		Now:              now.Add(time.Second),
		MaxAge:           time.Hour,
		MaxFutureSkew:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := otks[0].Public()
	peerOTK, err := record.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	return &protocolFixture{
		a: a, b: b, spk: spk, otk: otks[0], bundle: bundle,
		peer: peer, peerOTK: peerOTK, store: newMemoryPreKeyStore(otks[0]), now: now,
	}
}

func (f *protocolFixture) sessions(t *testing.T) (*Session, *Session, *InitialMessage) {
	t.Helper()
	sA, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := sA.Seal([]byte("first"), []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	sB, plaintext, err := pending.Open(nonce, ciphertext, []byte("header"))
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintext) != "first" {
		t.Fatalf("first plaintext = %q", plaintext)
	}
	return sA, sB, msg
}

// TestIndependentDirectionalKeyAndAAD re-derives the directional key,
// transcript hash, and effective AAD without the package framing helpers, then
// uses them to open a live Session.Seal record. It lives in the root package so
// conformance coverage does not require exposing the raw session secret.
func TestIndependentDirectionalKeyAndAAD(t *testing.T) {
	f := newProtocolFixture(t)
	otk := f.otk.Public()
	initiator, _, msg := f.sessions(t)
	callerAAD := []byte("conformance-aad")
	nonce, ciphertext, err := initiator.Seal([]byte("independent-open"), callerAAD)
	if err != nil {
		t.Fatal(err)
	}
	secret := append([]byte(nil), initiator.state.keys.secret...)
	defer zero(secret)
	key, err := hkdf.Expand(sha512.New384, secret, "ake-dir-i2r-v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	spkID := f.spk.ID()
	spkPublic, _ := f.spk.Public()
	initiatorIdentity := f.a.Public()
	responderIdentity := f.b.Public()
	hc := independentTestAAD(
		[]byte("ake-handshake-v1"), []byte(Suite), []byte("test-spk-v1"), []byte("test-session-v1"),
		[]byte("alice"), []byte("bob"), initiatorIdentity[:], responderIdentity[:],
		[]byte(spkID.String()), spkPublic[:], []byte(otk.ID.String()), otk.X25519[:], otk.MLKEM[:], msg.EphemeralKey[:], msg.MLKEMCiphertext[:],
	)
	th := sha512.Sum384(independentTestAAD([]byte("ake-transcript-v1"), hc))
	plaintext, err := gcm.Open(nil, nonce, ciphertext, independentTestAAD(th[:], callerAAD))
	if err != nil || string(plaintext) != "independent-open" {
		t.Fatalf("independent open: plaintext=%q err=%v", plaintext, err)
	}
}

func independentTestAAD(fields ...[]byte) []byte {
	var out []byte
	for _, field := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return out
}

func TestProtocolRoundTripAndSingleUse(t *testing.T) {
	f := newProtocolFixture(t)
	sA, sB, msg := f.sessions(t)
	if !f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("Accept returned before durable consumption")
	}
	nonce, ciphertext, err := sB.Seal([]byte("reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := sA.Open(nonce, ciphertext, nil)
	if err != nil || string(plaintext) != "reply" {
		t.Fatalf("reply = %q, %v", plaintext, err)
	}
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("replay = %v, want ErrAuthentication", err)
	}
}

func TestAcceptDoesNotExposePreAuthenticationOneTimePreKeyState(t *testing.T) {
	active := newProtocolFixture(t)
	_, activeMessage, err := Initiate(active.a, active.peer, active.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	activeMessage.InitiatorSignature = append([]byte(nil), activeMessage.InitiatorSignature...)
	activeMessage.InitiatorSignature[0] ^= 1

	missing := newProtocolFixture(t)
	_, missingMessage, err := Initiate(missing.a, missing.peer, missing.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	missingMessage.OneTimePreKeyID = OneTimePreKeyID{value: "00000000000000000000000000000000"}

	consumed := newProtocolFixture(t)
	_, _, consumedMessage := consumed.sessions(t)

	for name, test := range map[string]struct {
		fixture *protocolFixture
		message *InitialMessage
	}{
		"active but forged": {active, activeMessage},
		"never issued":      {missing, missingMessage},
		"already consumed":  {consumed, consumedMessage},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Accept(context.Background(), test.fixture.b, test.fixture.spk, test.fixture.store, test.message, protocolAcceptOptions(test.fixture))
			if err != ErrAuthentication {
				t.Fatalf("Accept = %v, want exact ErrAuthentication", err)
			}
			if errors.Is(err, ErrOneTimePreKeyUnavailable) || errors.Is(err, ErrStore) {
				t.Fatalf("opaque result also disclosed a state classification: %v", err)
			}
		})
	}
}

func TestInitiateConsumesVerifiedOneTimePreKeyAcrossCopies(t *testing.T) {
	f := newProtocolFixture(t)
	copyOfOTK := *f.peerOTK
	session, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	if _, _, err := Initiate(f.a, f.peer, &copyOfOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}); !errors.Is(err, ErrOneTimePreKeySpent) {
		t.Fatalf("Initiate through copied verified OTK = %v, want ErrOneTimePreKeySpent", err)
	}
}

func TestInitiateFailureDoesNotConsumeVerifiedOneTimePreKey(t *testing.T) {
	f := newProtocolFixture(t)
	wantErr := errors.New("encapsulation failed")
	_, _, err := initiateWithPrimitives(
		f.a,
		f.peer,
		f.peerOTK,
		InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"},
		newX25519KeyPair,
		func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
			return nil, [MLKEMCiphertextSize]byte{}, wantErr
		},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("Initiate with failed encapsulation = %v, want %v", err, wantErr)
	}

	session, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatalf("Initiate after failed attempt = %v, want success", err)
	}
	session.Zero()
}

func TestInitiateOptionsFailBeforeCryptographicWork(t *testing.T) {
	f := newProtocolFixture(t)
	tests := []InitiateOptions{
		{},
		{InitiatorID: "alice"},
		{AppInfo: "test-session-v1"},
		{InitiatorID: strings.Repeat("a", MaxPartyIDLen+1), AppInfo: "test-session-v1"},
		{InitiatorID: "alice", AppInfo: strings.Repeat("a", MaxAppInfoLen+1)},
	}
	for i, opts := range tests {
		ephemeralCalled := false
		encapsulateCalled := false
		_, _, err := initiateWithPrimitives(
			f.a,
			f.peer,
			f.peerOTK,
			opts,
			func() ([32]byte, []byte, error) {
				ephemeralCalled = true
				return [32]byte{}, nil, errors.New("unexpected ephemeral generation")
			},
			func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
				encapsulateCalled = true
				return nil, [MLKEMCiphertextSize]byte{}, errors.New("unexpected encapsulation")
			},
		)
		if !errors.Is(err, ErrUsage) {
			t.Errorf("case %d Initiate = %v, want ErrUsage", i, err)
		}
		if ephemeralCalled || encapsulateCalled {
			t.Errorf("case %d reached cryptographic work: ephemeral=%v encapsulate=%v", i, ephemeralCalled, encapsulateCalled)
		}
	}
}

func TestInitiateAlreadySpentFailsBeforeCryptographicWork(t *testing.T) {
	f := newProtocolFixture(t)
	session, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()

	ephemeralCalled := false
	encapsulateCalled := false
	_, _, err = initiateWithPrimitives(
		f.a,
		f.peer,
		f.peerOTK,
		InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"},
		func() ([32]byte, []byte, error) {
			ephemeralCalled = true
			return [32]byte{}, nil, errors.New("unexpected ephemeral generation")
		},
		func([]byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
			encapsulateCalled = true
			return nil, [MLKEMCiphertextSize]byte{}, errors.New("unexpected encapsulation")
		},
	)
	if !errors.Is(err, ErrOneTimePreKeySpent) {
		t.Fatalf("Initiate with spent OTK = %v, want ErrOneTimePreKeySpent", err)
	}
	if ephemeralCalled || encapsulateCalled {
		t.Fatalf("spent OTK reached cryptographic work: ephemeral=%v encapsulate=%v", ephemeralCalled, encapsulateCalled)
	}
}

func TestInitiateConcurrentSingleUseHasOneWinner(t *testing.T) {
	f := newProtocolFixture(t)
	const callers = 16
	start := make(chan struct{})
	results := make(chan error, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			session, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if session != nil {
				session.Zero()
			}
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrOneTimePreKeySpent):
		default:
			t.Fatalf("competing Initiate returned %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("successful Initiate calls = %d, want 1", winners)
	}
}

func TestAcceptConcurrentSingleUseHasOneWinner(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	const callers = 16
	start := make(chan struct{})
	results := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
			if pending != nil {
				pending.Zero()
			}
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		switch {
		case err == nil:
			winners++
		case errors.Is(err, ErrOneTimePreKeyUnavailable), errors.Is(err, ErrAuthentication):
		default:
			t.Fatalf("competing Accept returned %v", err)
		}
	}
	if winners != 1 {
		t.Fatalf("successful Accept calls = %d, want 1", winners)
	}
}

func TestAcceptRequiresExpectedInitiatorBindingBeforeConsumption(t *testing.T) {
	tests := map[string]func(*AcceptOptions, *protocolFixture){
		"party id":         func(opts *AcceptOptions, _ *protocolFixture) { opts.ExpectedInitiatorID = "mallory" },
		"identity":         func(opts *AcceptOptions, f *protocolFixture) { opts.ExpectedIdentity = f.b.Public() },
		"application info": func(opts *AcceptOptions, _ *protocolFixture) { opts.ExpectedAppInfo = "another-channel" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if err != nil {
				t.Fatal(err)
			}
			opts := protocolAcceptOptions(f)
			mutate(&opts, f)
			if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts); !errors.Is(err, ErrKeyMismatch) {
				t.Fatalf("Accept with wrong %s = %v, want ErrKeyMismatch", name, err)
			}
			if f.store.wasConsumed(msg.OneTimePreKeyID) {
				t.Fatalf("Accept consumed OTK after %s mismatch", name)
			}
		})
	}
}

func TestAcceptIdentifierMismatchErrorsDoNotEchoValues(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*InitialMessage, *AcceptOptions, *protocolFixture) []string
		message string
	}{
		{
			name: "initiator",
			mutate: func(msg *InitialMessage, opts *AcceptOptions, _ *protocolFixture) []string {
				msg.InitiatorID = "untrusted-initiator-marker"
				opts.ExpectedInitiatorID = "expected-initiator-marker"
				return []string{msg.InitiatorID, opts.ExpectedInitiatorID}
			},
			message: ErrKeyMismatch.Error() + ": initiator identifier does not match expected peer",
		},
		{
			name: "responder",
			mutate: func(msg *InitialMessage, _ *AcceptOptions, f *protocolFixture) []string {
				msg.ResponderID = "untrusted-responder-marker"
				return []string{msg.ResponderID, f.spk.params.PartyID}
			},
			message: ErrKeyMismatch.Error() + ": responder identifier does not match local party",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if err != nil {
				t.Fatal(err)
			}
			opts := protocolAcceptOptions(f)
			markers := test.mutate(msg, &opts, f)
			_, err = Accept(context.Background(), f.b, f.spk, f.store, msg, opts)
			if err == nil || err.Error() != test.message {
				t.Fatalf("Accept error = %q, want %q", err, test.message)
			}
			for _, marker := range markers {
				if strings.Contains(err.Error(), marker) {
					t.Fatalf("Accept error exposed identifier %q: %q", marker, err)
				}
			}
			if f.store.wasConsumed(msg.OneTimePreKeyID) {
				t.Fatal("identifier mismatch consumed the OTK")
			}
		})
	}
}

func TestInitialMessageCarriesAuthenticatedAppInfo(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalInitialMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.AppInfo != "test-session-v1" {
		t.Fatalf("decoded AppInfo = %q", decoded.AppInfo)
	}
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = "another-channel"
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, decoded, opts); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Accept with wrong expected AppInfo = %v, want ErrKeyMismatch", err)
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("AppInfo mismatch consumed OTK")
	}
}

func TestInitialMessageWireRejectsEmptyAppInfo(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	withoutAppInfo := *msg
	withoutAppInfo.AppInfo = ""
	if _, err := withoutAppInfo.Marshal(); !errors.Is(err, ErrUsage) {
		t.Fatalf("Marshal with empty AppInfo = %v, want ErrUsage", err)
	}
	if _, err := UnmarshalInitialMessage(replaceWireString(t, wire, msg.AppInfo, "")); !errors.Is(err, ErrWire) {
		t.Fatalf("Unmarshal with empty AppInfo = %v, want ErrWire", err)
	}
}

func TestAcceptRejectsResponderIDMismatchBeforeLookup(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	msg.ResponderID = "mallory"
	spkPublic, _ := f.spk.Public()
	hc, err := handshakeCommitment(f.spk.params.Context, "test-session-v1", msg.InitiatorID, msg.ResponderID,
		msg.IdentityKey, f.b.Public(), f.spk.ID(), spkPublic, f.otk.Public(), msg.EphemeralKey, msg.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	msg.InitiatorSignature, err = f.a.sign(hc)
	if err != nil {
		t.Fatal(err)
	}
	store := new(rejectingIdentifierStore)
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Accept mismatched responder = %v, want ErrKeyMismatch", err)
	}
	if store.lookupCalled || store.takeCalled {
		t.Fatalf("responder mismatch reached store: lookup=%v take=%v", store.lookupCalled, store.takeCalled)
	}
}

func TestNewOneTimePreKeysCleansPartialGeneration(t *testing.T) {
	f := newProtocolFixture(t)
	var generatedXPrivates [][]byte
	var generatedKEMs []*kemPrivate
	xgen := func() ([32]byte, []byte, error) {
		pub, private, err := newX25519KeyPair()
		if private != nil {
			generatedXPrivates = append(generatedXPrivates, private)
		}
		return pub, private, err
	}
	kemCalls := 0
	kemgen := func() (*kemPrivate, error) {
		kemCalls++
		if kemCalls == 2 {
			return nil, errors.New("injected ML-KEM failure")
		}
		kem, err := newKEMPrivate()
		if kem != nil {
			generatedKEMs = append(generatedKEMs, kem)
		}
		return kem, err
	}
	fill := byte(0)
	readRandom := func(dst []byte) (int, error) {
		fill++
		for i := range dst {
			dst[i] = fill
		}
		return len(dst), nil
	}
	keys, err := f.b.newOneTimePreKeysWithPrimitives(f.spk, 2, readRandom, xgen, kemgen)
	if err == nil || keys != nil {
		t.Fatalf("partial generation = %v, %v; want nil, error", keys, err)
	}
	if len(generatedXPrivates) != 2 || len(generatedKEMs) != 1 {
		t.Fatalf("generated X25519/ML-KEM keys = %d/%d, want 2/1", len(generatedXPrivates), len(generatedKEMs))
	}
	for i, private := range generatedXPrivates {
		for _, b := range private {
			if b != 0 {
				t.Fatalf("X25519 private %d was not scrubbed", i)
			}
		}
	}
	if generatedKEMs[0].dk != nil {
		t.Fatal("completed ML-KEM private remained linked after later failure")
	}
}

// A reader supplied before package initialization is not expected to abort a
// goroutine, but cleanup does not depend on that contract: a panic or Goexit
// after one private pair was completed still scrubs the unpublished pair.
func TestNewOneTimePreKeysCleansPartialGenerationAfterAbnormalExit(t *testing.T) {
	for name, stop := range map[string]func(){
		"panic":  func() { panic("injected random-source panic") },
		"Goexit": runtime.Goexit,
	} {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			var generatedKEMs []*kemPrivate
			kemgen := func() (*kemPrivate, error) {
				kem, err := newKEMPrivate()
				if kem != nil {
					generatedKEMs = append(generatedKEMs, kem)
				}
				return kem, err
			}
			reads := 0
			readRandom := func(dst []byte) (int, error) {
				reads++
				if reads == 2 {
					stop()
				}
				for i := range dst {
					dst[i] = byte(reads)
				}
				return len(dst), nil
			}

			done := make(chan struct{})
			var recovered any
			go func() {
				defer func() {
					recovered = recover()
					close(done)
				}()
				_, _ = f.b.newOneTimePreKeysWithPrimitives(
					f.spk, 2, readRandom, newX25519KeyPair, kemgen)
			}()
			<-done
			if (recovered != nil) != (name == "panic") {
				t.Fatalf("recovered %v after %s", recovered, name)
			}
			if reads != 2 || len(generatedKEMs) != 1 {
				t.Fatalf("reads and generated ML-KEM keys = %d/%d, want 2/1", reads, len(generatedKEMs))
			}
			if generatedKEMs[0].dk != nil {
				t.Fatal("completed ML-KEM private remained linked after abnormal exit")
			}
		})
	}
}

func TestNewOneTimePreKeysRejectsAndCleansDuplicateIDs(t *testing.T) {
	f := newProtocolFixture(t)
	var generatedX []byte
	var generatedKEM *kemPrivate
	xgen := func() ([32]byte, []byte, error) {
		pub, private, err := newX25519KeyPair()
		if generatedX == nil {
			generatedX = private
		}
		return pub, private, err
	}
	kemgen := func() (*kemPrivate, error) {
		kem, err := newKEMPrivate()
		if generatedKEM == nil {
			generatedKEM = kem
		}
		return kem, err
	}
	readSameID := func(dst []byte) (int, error) {
		for i := range dst {
			dst[i] = 0x42
		}
		return len(dst), nil
	}
	keys, err := f.b.newOneTimePreKeysWithPrimitives(f.spk, 2, readSameID, xgen, kemgen)
	if err == nil || keys != nil {
		t.Fatalf("duplicate generation = %v, %v; want nil, error", keys, err)
	}
	for _, b := range generatedX {
		if b != 0 {
			t.Fatal("first X25519 private survived duplicate-id failure")
		}
	}
	if generatedKEM == nil || generatedKEM.dk != nil {
		t.Fatal("first ML-KEM private survived duplicate-id failure")
	}
}

func TestBundleVerificationPinsTrustAndFreshness(t *testing.T) {
	f := newProtocolFixture(t)
	tests := []struct {
		name string
		opts VerifyOptions
		want error
	}{
		{"wrong party", VerifyOptions{Context: "test-spk-v1", ExpectedPartyID: "mallory", ExpectedIdentity: f.b.Public(), Now: f.now.Add(time.Second), MaxAge: time.Hour}, ErrKeyMismatch},
		{"wrong identity", VerifyOptions{Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.a.Public(), Now: f.now.Add(time.Second), MaxAge: time.Hour}, ErrKeyMismatch},
		{"wrong context", VerifyOptions{Context: "another-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(), Now: f.now.Add(time.Second), MaxAge: time.Hour}, ErrInvalidSignature},
		{"stale", VerifyOptions{Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(), Now: f.now.Add(2 * time.Hour), MaxAge: time.Hour}, ErrStaleBundle},
		{"rollback floor", VerifyOptions{Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(), Now: f.now.Add(time.Second), MaxAge: time.Hour, MinTimestamp: f.now.Add(time.Second)}, ErrStaleBundle},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verified, err := f.bundle.Verify(tc.opts)
			if !errors.Is(err, tc.want) || verified != nil {
				t.Fatalf("Verify = %v, %v; want nil and %v", verified, err, tc.want)
			}
		})
	}
}

func TestOneTimePreKeyAuthentication(t *testing.T) {
	f := newProtocolFixture(t)
	original := f.otk.Public()
	// Every change here leaves a record that is well formed, so that it is
	// the signature, or the epoch the record names, that refuses it. The
	// ML-KEM key is changed in its last 32 bytes, a seed of which every
	// value is a valid encoding; a changed coefficient could leave the range
	// the encoding allows and be refused as an invalid key instead.
	tests := []struct {
		name   string
		mutate func(*OneTimePreKey)
		want   error
	}{
		{"id", func(k *OneTimePreKey) { k.ID = OneTimePreKeyID{value: "ffffffffffffffffffffffffffffffff"} }, ErrInvalidSignature},
		{"x25519", func(k *OneTimePreKey) { k.X25519[0] ^= 1 }, ErrInvalidSignature},
		{"mlkem", func(k *OneTimePreKey) { k.MLKEM[len(k.MLKEM)-1] ^= 1 }, ErrInvalidSignature},
		{"epoch", func(k *OneTimePreKey) { k.SignedPreKeyID = SignedPreKeyID{value: "00000000000000000000000000000000"} }, ErrKeyMismatch},
		{"signature", func(k *OneTimePreKey) { k.Signature[0] ^= 1 }, ErrInvalidSignature},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := original
			candidate.Signature = append([]byte(nil), original.Signature...)
			tc.mutate(&candidate)
			verified, err := candidate.Verify(f.peer)
			if !errors.Is(err, tc.want) || verified != nil {
				t.Fatalf("Verify = %v, %v; want nil and %v", verified, err, tc.want)
			}
		})
	}
}

func TestOneTimePreKeyRejectsMalformedKEMWithValidSignature(t *testing.T) {
	f := newProtocolFixture(t)
	record := f.otk.Public()
	for i := range record.MLKEM {
		record.MLKEM[i] = 0xff
	}
	spkPublic, _ := f.spk.Public()
	input, err := oneTimePreKeyInput(f.spk.params, f.b.Public(), spkPublic, &record)
	if err != nil {
		t.Fatal(err)
	}
	record.Signature, err = f.b.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := record.Verify(f.peer); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("validly signed malformed ML-KEM key = %v, want ErrInvalidKey", err)
	}
}

// lowOrderWant is the verification error for lowOrderPoints[i]: the first five
// are canonical small-order points, the rest non-canonical aliases.
func lowOrderWant(i int) error {
	if i >= 5 {
		return ErrInvalidKey
	}
	return ErrSmallOrderKey
}

func TestBundleRejectsLowOrderSignedPreKeyWithValidSignature(t *testing.T) {
	f := newProtocolFixture(t)
	p := f.spk.params
	for i := range lowOrderPoints {
		input, err := signedPreKeyInput(p, f.b.Public(), lowOrderPoints[i])
		if err != nil {
			t.Fatal(err)
		}
		bundle := *f.bundle
		bundle.SignedPreKey = lowOrderPoints[i]
		bundle.Signature, err = f.b.sign(input)
		if err != nil {
			t.Fatal(err)
		}
		_, err = bundle.Verify(VerifyOptions{
			Context: p.Context, ExpectedPartyID: p.PartyID, ExpectedIdentity: f.b.Public(),
			Now: p.Timestamp, MaxAge: time.Hour,
		})
		if want := lowOrderWant(i); !errors.Is(err, want) {
			t.Errorf("validly signed low-order signed prekey %d = %v, want %v", i, err, want)
		}
	}
}

func TestOneTimePreKeyRejectsLowOrderX25519WithValidSignature(t *testing.T) {
	f := newProtocolFixture(t)
	spkPublic, _ := f.spk.Public()
	for i := range lowOrderPoints {
		record := f.otk.Public()
		record.X25519 = lowOrderPoints[i]
		input, err := oneTimePreKeyInput(f.spk.params, f.b.Public(), spkPublic, &record)
		if err != nil {
			t.Fatal(err)
		}
		record.Signature, err = f.b.sign(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := record.Verify(f.peer); !errors.Is(err, lowOrderWant(i)) {
			t.Errorf("validly signed low-order one-time X25519 key %d = %v, want %v", i, err, lowOrderWant(i))
		}
	}
}

// The signed prekey reaches verifyOneTimePreKey only from a VerifiedBundle, so
// this exercises its own low-order check directly.
func TestOneTimePreKeyVerificationRejectsLowOrderSignedPreKey(t *testing.T) {
	f := newProtocolFixture(t)
	record := f.otk.Public()
	for i := range lowOrderPoints {
		record.SignedPreKeyID = signedPreKeyID(f.spk.params, f.b.Public(), lowOrderPoints[i])
		err := verifyOneTimePreKey(f.b.Public(), lowOrderPoints[i], f.spk.params, &record)
		if want := lowOrderWant(i); !errors.Is(err, want) {
			t.Errorf("one-time prekey under low-order signed prekey %d = %v, want %v", i, err, want)
		}
	}
}

func TestInitiatorCommitmentFailsBeforeConsumption(t *testing.T) {
	// What the responder compares with its own expectation is a mismatch;
	// everything else a sender can change is an authentication failure.
	mutations := []struct {
		name string
		fn   func(*InitialMessage)
		want error
	}{
		{"initiator id", func(m *InitialMessage) { m.InitiatorID = "mallory" }, ErrKeyMismatch},
		{"responder id", func(m *InitialMessage) { m.ResponderID = "mallory" }, ErrKeyMismatch},
		{"identity", func(m *InitialMessage) { m.IdentityKey[0] ^= 1 }, ErrKeyMismatch},
		{"ephemeral", func(m *InitialMessage) { m.EphemeralKey[0] ^= 1 }, ErrAuthentication},
		{"one-time prekey id", func(m *InitialMessage) {
			m.OneTimePreKeyID = OneTimePreKeyID{value: "ffffffffffffffffffffffffffffffff"}
		}, ErrAuthentication},
		{"signed prekey id", func(m *InitialMessage) { m.SignedPreKeyID = SignedPreKeyID{value: "00000000000000000000000000000000"} }, ErrAuthentication},
		{"kem ciphertext", func(m *InitialMessage) { m.MLKEMCiphertext[0] ^= 1 }, ErrAuthentication},
		{"signature", func(m *InitialMessage) { m.InitiatorSignature[0] ^= 1 }, ErrAuthentication},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if err != nil {
				t.Fatal(err)
			}
			mutation.fn(msg)
			pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
			if !errors.Is(err, mutation.want) || pending != nil {
				t.Fatalf("Accept of the changed handshake = %v, %v; want nil and %v", pending, err, mutation.want)
			}
			if f.store.wasConsumed(f.otk.ID()) {
				t.Fatal("invalid public message consumed its one-time prekey")
			}
		})
	}
}

// The expected identity is compared in full. Replacing any one of its three
// valid public components makes it another identity: Accept reports the
// mismatch and consumes nothing.
func TestAcceptComparesEveryByteOfTheExpectedIdentity(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	for name, bounds := range map[string][2]int{
		"ML-DSA-87": {0, ed25519PublicOffset},
		"Ed25519":   {ed25519PublicOffset, x25519PublicOffset},
		"X25519":    {x25519PublicOffset, publicIdentitySize},
	} {
		t.Run(name, func(t *testing.T) {
			opts := protocolAcceptOptions(f)
			opts.ExpectedIdentity = identityWithComponent(t, opts.ExpectedIdentity, other.Public(), bounds[0], bounds[1])
			pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts)
			if !errors.Is(err, ErrKeyMismatch) || pending != nil {
				t.Fatalf("Accept with another %s identity component = %v, %v; want nil and ErrKeyMismatch", name, pending, err)
			}
			if f.store.wasConsumed(msg.OneTimePreKeyID) {
				t.Fatal("the mismatch consumed the one-time prekey")
			}
		})
	}
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("Accept with the initiator's own key: %v", err)
	}
	pending.Zero()
}

// Accept owns the one-time prekey pair the store hands over and scrubs it
// before returning, on success as on failure: the pair cannot be used again,
// and its private halves cannot be exported.
func TestAcceptZeroesTheConsumedOneTimePreKeyPair(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.otk.Private(); err != nil {
		t.Fatalf("the pair before Accept: %v", err)
	}
	scalar := f.otk.state.x25519Priv[:]
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Zero()
	if !f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("Accept did not take the pair from the store")
	}
	if _, _, err := f.otk.Private(); !errors.Is(err, ErrZeroed) {
		t.Fatalf("the consumed pair's Private = %v, want ErrZeroed", err)
	}
	if !isAllZero(scalar) {
		t.Fatal("Accept left the consumed pair's X25519 scalar in memory")
	}
	// A store that hands the same pair over a second time gets no session
	// from it: a pair that cannot be used is the store's failure.
	again := &wrongPairStore{record: f.otk.Public(), pair: f.otk}
	if _, err := Accept(context.Background(), f.b, f.spk, again, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) || errors.Is(err, ErrZeroed) {
		t.Fatalf("Accept with the consumed pair = %v, want an error matching ErrStore and not ErrZeroed", err)
	}
}

type mismatchedLookupStore struct {
	record OneTimePreKey
	take   bool
}

type rejectingIdentifierStore struct {
	lookupCalled bool
	takeCalled   bool
}

func replaceWireString(t testing.TB, wire []byte, old, replacement string) []byte {
	t.Helper()
	start := bytes.Index(wire, []byte(old))
	if start < 2 || int(binary.BigEndian.Uint16(wire[start-2:start])) != len(old) {
		t.Fatalf("wire does not contain length-prefixed string %q", old)
	}
	out := make([]byte, 0, len(wire)-len(old)+len(replacement))
	out = append(out, wire[:start-2]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(replacement)))
	out = append(out, replacement...)
	out = append(out, wire[start+len(old):]...)
	return out
}

func (s *rejectingIdentifierStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	s.lookupCalled = true
	return OneTimePreKey{}, errors.New("Lookup must not be called")
}

func (s *rejectingIdentifierStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.takeCalled = true
	return nil, errors.New("TakeAndTombstone must not be called")
}

func TestOneTimePreKeyIDGrammarFailsBeforeStoreLookup(t *testing.T) {
	invalid := []string{
		"",
		"0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdef0",
		"0123456789ABCDEF0123456789ABCDEF",
		"../../one-time-prekey-identifier",
		"0123456789abcdef0123456789abcde/",
	}
	for _, id := range invalid {
		t.Run(id, func(t *testing.T) {
			f := newProtocolFixture(t)
			record := f.otk.Public()
			validID := record.ID
			recordWire, err := record.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			record.ID = OneTimePreKeyID{value: id}
			if _, err := record.Marshal(); !errors.Is(err, ErrUsage) {
				t.Fatalf("OneTimePreKey.Marshal = %v, want ErrUsage", err)
			}
			if _, err := record.Verify(f.peer); !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("OneTimePreKey.Verify = %v, want ErrInvalidMessage", err)
			}

			_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
			if err != nil {
				t.Fatal(err)
			}
			messageWire, err := msg.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			msg.OneTimePreKeyID = OneTimePreKeyID{value: id}
			if _, err := msg.Marshal(); !errors.Is(err, ErrUsage) {
				t.Fatalf("InitialMessage.Marshal = %v, want ErrUsage", err)
			}
			store := new(rejectingIdentifierStore)
			if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("Accept non-canonical one-time prekey id = %v, want ErrInvalidMessage", err)
			}
			if store.lookupCalled || store.takeCalled {
				t.Fatalf("invalid id reached store: lookup=%v take=%v", store.lookupCalled, store.takeCalled)
			}

			if _, err := UnmarshalOneTimePreKey(replaceWireString(t, recordWire, validID.String(), id)); !errors.Is(err, ErrWire) {
				t.Fatalf("UnmarshalOneTimePreKey = %v, want ErrWire", err)
			}
			if _, err := UnmarshalInitialMessage(replaceWireString(t, messageWire, validID.String(), id)); !errors.Is(err, ErrWire) {
				t.Fatalf("UnmarshalInitialMessage = %v, want ErrWire", err)
			}
		})
	}
}

func (s *mismatchedLookupStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	return s.record, nil
}

func (s *mismatchedLookupStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.take = true
	return nil, errors.New("must not be called")
}

func TestAcceptClassifiesWrongStoreRecordIDAsStoreFailure(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	record.ID = OneTimePreKeyID{value: "different-id"}
	store := &mismatchedLookupStore{record: record}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) {
		t.Fatalf("mismatched store record = %v, want ErrStore", err)
	}
	if store.take {
		t.Fatal("mismatched public record reached TakeAndTombstone")
	}
}

func TestAcceptHidesStoreRecordEpochMismatch(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	otherSPK, err := f.b.NewSignedPreKey(f.spk.Params())
	if err != nil {
		t.Fatal(err)
	}
	defer otherSPK.Zero()
	otherKeys, err := f.b.NewOneTimePreKeys(otherSPK, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer otherKeys[0].Zero()
	record := otherKeys[0].Public()
	record.ID = msg.OneTimePreKeyID
	store := &mismatchedLookupStore{record: record}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong-epoch store record = %v, want ErrAuthentication", err)
	}
	if store.take {
		t.Fatal("wrong-epoch store record reached TakeAndTombstone")
	}
}

func TestSignedPreKeyCompromiseDoesNotForgeInitiator(t *testing.T) {
	f := newProtocolFixture(t)
	attacker, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	_, msg, err := Initiate(attacker, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	msg.IdentityKey = f.a.Public()
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("forged initiator = %v", err)
	}
}

func TestAcceptReverifiesRetainedSignedPreKeyBeforeConsumption(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	f.spk.signature[0] ^= 1
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("corrupt retained signed prekey = %v, want ErrInvalidSignature", err)
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("failed retained-SPK re-verification consumed the OTK")
	}
}

func TestAcceptChecksRetainedSignedPreKeyIsLiveBeforeConsumption(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	f.spk.Zero()
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrZeroed) {
		t.Fatalf("zeroed retained signed prekey = %v, want ErrZeroed", err)
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("zeroed retained signed prekey consumed the OTK")
	}
}

type trackingRecordStore struct {
	record OneTimePreKey
	pair   *OneTimePreKeyPair
	err    error
	lookup bool
	take   bool
}

type lookupErrorStore struct{ err error }

func (s *lookupErrorStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	return OneTimePreKey{}, s.err
}

func (*lookupErrorStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	panic("TakeAndTombstone called after failed Lookup")
}

func TestAcceptReportsStoreFailuresWithoutLeakingBackendText(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, cause := range map[string]error{
		"canceled": context.Canceled,
		"deadline": context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			backendErr := fmt.Errorf("private database address and row: %w", cause)
			_, err := Accept(context.Background(), f.b, f.spk, &lookupErrorStore{err: backendErr}, msg, protocolAcceptOptions(f))
			if !errors.Is(err, ErrStore) || !errors.Is(err, cause) {
				t.Fatalf("Lookup failure = %v, want ErrStore and %v", err, cause)
			}
			if strings.Contains(err.Error(), "database") {
				t.Fatalf("Lookup failure exposed backend text: %q", err)
			}
			// The context error's text follows ErrStore's, so a log tells
			// a store that ran out of time from one that failed by itself.
			if want := ErrStore.Error() + ": " + cause.Error(); err.Error() != want {
				t.Fatalf("Lookup failure text = %q, want %q", err, want)
			}
		})
	}
}

func TestAcceptStoreFailureDoesNotExposeBackendSentinels(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	backendErr := fmt.Errorf("private store mismatch: %w", ErrKeyMismatch)
	_, err = Accept(context.Background(), f.b, f.spk, &lookupErrorStore{err: backendErr}, msg, protocolAcceptOptions(f))
	if !errors.Is(err, ErrStore) {
		t.Fatalf("Lookup failure = %v, want ErrStore", err)
	}
	if errors.Is(err, ErrKeyMismatch) {
		t.Fatal("Lookup failure exposed the backend's ErrKeyMismatch sentinel")
	}
	if err.Error() != ErrStore.Error() {
		t.Fatalf("Lookup failure text = %q, want %q", err, ErrStore)
	}
}

func (s *trackingRecordStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	s.lookup = true
	return s.record, nil
}

func (s *trackingRecordStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.take = true
	return s.pair, s.err
}

func TestAcceptReverifiesStoredOneTimePreKeyBeforeConsumption(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	record.Signature = append([]byte(nil), record.Signature...)
	record.Signature[0] ^= 1
	store := &trackingRecordStore{record: record, pair: f.otk}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) {
		t.Fatalf("corrupt stored one-time prekey = %v, want ErrStore", err)
	}
	if store.take {
		t.Fatal("failed stored-OTK verification reached TakeAndTombstone")
	}
}

func TestAcceptDoesNotBranchOnSignedPreKeyEpochBeforeInitiatorSignature(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	otherSPK, err := f.b.NewSignedPreKey(SignParams{
		Context:   f.spk.Params().Context,
		PartyID:   f.spk.Params().PartyID,
		Timestamp: f.spk.Params().Timestamp.Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer otherSPK.Zero()
	store := &trackingRecordStore{record: f.otk.Public()}
	if _, err := Accept(context.Background(), f.b, otherSPK, store, msg, protocolAcceptOptions(f)); err != ErrAuthentication {
		t.Fatalf("Accept with another local epoch = %v, want exact ErrAuthentication", err)
	}
	if !store.lookup || store.take {
		t.Fatalf("epoch mismatch branched before signature: lookup=%v take=%v", store.lookup, store.take)
	}
}

func TestAcceptRejectsSmallOrderEphemeralBeforeConsumption(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	msg.EphemeralKey = lowOrderPoints[1]
	spkPublic, _ := f.spk.Public()
	hc, err := handshakeCommitment(f.spk.params.Context, "test-session-v1", msg.InitiatorID, msg.ResponderID,
		msg.IdentityKey, f.b.Public(), f.spk.ID(), spkPublic, f.otk.Public(), msg.EphemeralKey, msg.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	msg.InitiatorSignature, err = f.a.sign(hc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrSmallOrderKey) {
		t.Fatalf("small-order ephemeral = %v, want ErrSmallOrderKey", err)
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("small-order ephemeral consumed the OTK")
	}
}

func TestAcceptRejectsNonCanonicalEphemeralBeforeConsumption(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	msg.EphemeralKey[31] |= 0x80
	spkPublic, _ := f.spk.Public()
	hc, err := handshakeCommitment(f.spk.params.Context, "test-session-v1", msg.InitiatorID, msg.ResponderID,
		msg.IdentityKey, f.b.Public(), f.spk.ID(), spkPublic, f.otk.Public(), msg.EphemeralKey, msg.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	msg.InitiatorSignature, err = f.a.sign(hc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("non-canonical ephemeral = %v, want ErrInvalidKey", err)
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("non-canonical ephemeral consumed the OTK")
	}
}

func TestAcceptScrubsPairReturnedWithError(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected store failure")
	store := &trackingRecordStore{record: f.otk.Public(), pair: f.otk, err: injected}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) || errors.Is(err, injected) || err.Error() != ErrStore.Error() {
		t.Fatalf("TakeAndTombstone error = %v, want fixed-text ErrStore hiding injected error", err)
	}
	if _, _, err := f.otk.Private(); !errors.Is(err, ErrZeroed) {
		t.Fatalf("pair returned with error was not scrubbed: %v", err)
	}
}

func TestAcceptReportsAuthenticatedConsumptionRace(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	store := &trackingRecordStore{record: f.otk.Public(), err: ErrOneTimePreKeyUnavailable}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); err != ErrOneTimePreKeyUnavailable {
		t.Fatalf("authenticated TakeAndTombstone race = %v, want exact ErrOneTimePreKeyUnavailable", err)
	}
}

type ambiguousTakeStore struct {
	base *memoryPreKeyStore
	err  error
}

func (s *ambiguousTakeStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	return s.base.Lookup(ctx, id)
}

func (s *ambiguousTakeStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	pair, err := s.base.TakeAndTombstone(ctx, id, digest)
	if err != nil {
		return nil, err
	}
	pair.Zero() // the committed backend retains no private half after losing its reply
	return nil, s.err
}

func TestAcceptRetryAfterAmbiguousConsumptionFindsTombstone(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("commit reply lost")
	store := &ambiguousTakeStore{base: f.store, err: injected}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) || errors.Is(err, injected) {
		t.Fatalf("ambiguous consumption = %v, want ErrStore hiding injected cause", err)
	}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); err != ErrAuthentication {
		t.Fatalf("retry after committed tombstone = %v, want exact ErrAuthentication", err)
	}
}

type wrongPairStore struct {
	record OneTimePreKey
	pair   *OneTimePreKeyPair
}

func (s *wrongPairStore) Lookup(context.Context, OneTimePreKeyID) (OneTimePreKey, error) {
	return s.record, nil
}

func (s *wrongPairStore) TakeAndTombstone(context.Context, OneTimePreKeyID, OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	return s.pair, nil
}

func TestAcceptRejectsAndScrubsMismatchedConsumedPair(t *testing.T) {
	f := newProtocolFixture(t)
	other, err := f.b.NewOneTimePreKeys(f.spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	store := &wrongPairStore{record: f.otk.Public(), pair: other[0]}
	if _, err := Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrStore) {
		t.Fatalf("mismatched consumed pair = %v, want ErrStore", err)
	}
	if _, _, err := other[0].Private(); !errors.Is(err, ErrZeroed) {
		t.Fatalf("rejected private pair was not scrubbed: %v", err)
	}
}

func TestAcceptScrubsPartialDecapsulationOutputOnError(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	partial := bytes.Repeat([]byte{0xa5}, kemSharedSize)
	decapsulate := func(*kemPrivate, []byte) ([]byte, error) {
		return partial, errors.New("injected decapsulation failure")
	}
	if _, err := acceptWithPrimitive(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f), decapsulate); err == nil {
		t.Fatal("partial decapsulation failure accepted")
	}
	for _, b := range partial {
		if b != 0 {
			t.Fatal("partial decapsulation secret was not scrubbed")
		}
	}
}

func TestVerifiedRecordsAreImmutableSnapshots(t *testing.T) {
	f := newProtocolFixture(t)
	sourceOTK := f.otk.Public()
	verifiedOTK, err := sourceOTK.Verify(f.peer)
	if err != nil {
		t.Fatal(err)
	}
	partyID, identity, spkID, otkID := f.peer.PartyID(), f.peer.IdentityKey(), f.peer.SignedPreKeyID(), verifiedOTK.ID()
	f.bundle.PartyID = "mallory"
	f.bundle.IdentityKey[0] ^= 1
	f.bundle.SignedPreKey[0] ^= 1
	sourceOTK.ID = OneTimePreKeyID{value: "changed"}
	sourceOTK.X25519[0] ^= 1
	sourceOTK.MLKEM[0] ^= 1
	sourceOTK.Signature[0] ^= 1
	if f.peer.PartyID() != partyID || f.peer.IdentityKey() != identity || f.peer.SignedPreKeyID() != spkID || verifiedOTK.ID() != otkID {
		t.Fatal("verified value changed after mutating its source record")
	}
	if _, _, err := Initiate(f.a, f.peer, verifiedOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}); err != nil {
		t.Fatalf("immutable verified records became unusable: %v", err)
	}
}

func TestWireRejectsTruncationWrongHeadersAndTrailingData(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	bundleWire, _ := f.bundle.Marshal()
	record := f.otk.Public()
	otkWire, _ := record.Marshal()
	messageWire, _ := msg.Marshal()
	tests := []struct {
		name   string
		wire   []byte
		decode func([]byte) error
	}{
		{"bundle", bundleWire, func(b []byte) error { _, err := UnmarshalBundle(b); return err }},
		{"otk", otkWire, func(b []byte) error { _, err := UnmarshalOneTimePreKey(b); return err }},
		{"message", messageWire, func(b []byte) error { _, err := UnmarshalInitialMessage(b); return err }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < len(tc.wire); i++ {
				if err := tc.decode(tc.wire[:i]); !errors.Is(err, ErrWire) {
					t.Fatalf("prefix length %d = %v, want ErrWire", i, err)
				}
			}
			trailing := append(append([]byte(nil), tc.wire...), 0)
			if err := tc.decode(trailing); !errors.Is(err, ErrWire) {
				t.Fatalf("trailing byte = %v, want ErrWire", err)
			}
			wrongVersion := append([]byte(nil), tc.wire...)
			wrongVersion[0]++
			if err := tc.decode(wrongVersion); !errors.Is(err, ErrWire) {
				t.Fatalf("wrong version = %v, want ErrWire", err)
			}
			wrongKind := append([]byte(nil), tc.wire...)
			wrongKind[1] = 0xff
			if err := tc.decode(wrongKind); !errors.Is(err, ErrWire) {
				t.Fatalf("wrong kind = %v, want ErrWire", err)
			}
			overlongFirstString := append([]byte(nil), tc.wire...)
			overlongFirstString[2], overlongFirstString[3] = 0xff, 0xff
			if err := tc.decode(overlongFirstString); !errors.Is(err, ErrWire) {
				t.Fatalf("overlong first string = %v, want ErrWire", err)
			}
		})
	}
}

func TestWireRoundTripsAndSeparatesKinds(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	bundleWire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	otkWire, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	msgWire, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalBundle(bundleWire); err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalOneTimePreKey(otkWire); err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalInitialMessage(msgWire); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{bundleWire, otkWire, msgWire} {
		if _, err := UnmarshalBundle(data); err == nil && data[1] != kindBundle {
			t.Fatal("cross-kind bundle decode succeeded")
		}
		if _, err := UnmarshalOneTimePreKey(data); err == nil && data[1] != kindOneTimePreKey {
			t.Fatal("cross-kind OTK decode succeeded")
		}
		if _, err := UnmarshalInitialMessage(data); err == nil && data[1] != kindInitialMessage {
			t.Fatal("cross-kind message decode succeeded")
		}
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	f := newProtocolFixture(t)
	spkPrivate, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	spkPublic, spkSig := f.spk.Public()
	restoredSPK, err := f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
		SignParams: f.spk.Params(), ExpectedX25519Public: spkPublic,
		X25519Private: spkPrivate, Signature: spkSig, ExpectedID: f.spk.ID(),
	})
	if err != nil {
		t.Fatal(err)
	}
	xPrivate, kemSeed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	restoredOTK, err := f.b.OneTimePreKeyFromPrivate(OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: spkPublic, ID: record.ID,
		ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
		X25519Private: xPrivate, MLKEMSeed: kemSeed, Signature: record.Signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	if restoredSPK.ID() != f.spk.ID() || !restoredOTK.matches(&record) {
		t.Fatal("restored records differ")
	}
	kemSeed[0] ^= 1
	if _, err := f.b.OneTimePreKeyFromPrivate(OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: spkPublic, ID: record.ID,
		ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
		X25519Private: xPrivate, MLKEMSeed: kemSeed, Signature: record.Signature,
	}); err == nil {
		t.Fatal("corrupt KEM seed restored")
	}
}

func TestInitiatorSignatureIsComposite(t *testing.T) {
	f := newProtocolFixture(t)
	spkPublic, _ := f.spk.Public()
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	hc, err := handshakeCommitment(f.peer.params.Context, "test-session-v1", "alice", "bob",
		f.a.Public(), f.b.Public(), f.spk.ID(), spkPublic, f.otk.Public(), msg.EphemeralKey, msg.MLKEMCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyCompositeSignature(f.a.Public(), hc, msg.InitiatorSignature) {
		t.Fatal("composite initiator signature does not verify")
	}
}

func TestVerifiedOneTimePreKeyPinsExactBundle(t *testing.T) {
	f := newProtocolFixture(t)
	tests := map[string]func(*VerifiedBundle){
		"identity":      func(bundle *VerifiedBundle) { bundle.identityKey[0] ^= 1 },
		"signed prekey": func(bundle *VerifiedBundle) { bundle.signedPreKey[0] ^= 1 },
		"context":       func(bundle *VerifiedBundle) { bundle.params.Context += "-other" },
		"party":         func(bundle *VerifiedBundle) { bundle.params.PartyID += "-other" },
		"timestamp": func(bundle *VerifiedBundle) {
			bundle.params.Timestamp = bundle.params.Timestamp.Add(time.Second)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			other := *f.peer
			mutate(&other)
			// Keep the locator fixed to prove Initiate compares the complete
			// verified binding rather than relying on its 128-bit value.
			other.id = f.peer.id
			if _, _, err := Initiate(f.a, &other, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}); !errors.Is(err, ErrKeyMismatch) {
				t.Fatalf("Initiate with mismatched %s = %v, want ErrKeyMismatch", name, err)
			}
		})
	}
}
