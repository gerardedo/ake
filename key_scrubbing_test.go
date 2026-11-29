// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"runtime"
	"testing"
)

// recordedExchange is an X25519 that keeps hold of every scalar it was
// handed and every shared value it returned, so that a test can look at
// them after the handshake that used them has returned.
type recordedExchange struct {
	scalars [][]byte
	shared  [][]byte
	// failAt is the call that fails, counted from one; zero is none.
	failAt int
	// live counts the scalars that held a key when they were handed over.
	live int
}

var errInjectedExchange = errors.New("injected exchange failure")

func (r *recordedExchange) exchange(scalar, point []byte) ([]byte, error) {
	r.scalars = append(r.scalars, scalar)
	if len(scalar) == 32 && !isAllZero(scalar) {
		r.live++
	}
	if len(r.scalars) == r.failAt {
		return nil, errInjectedExchange
	}
	out, err := dh(scalar, point)
	if err == nil {
		r.shared = append(r.shared, out)
	}
	return out, err
}

// scrubbed checks that the handshake made calls exchanges with live scalars
// and left none of the scalars it was handed, and none of the shared values
// it got back, in memory.
func (r *recordedExchange) scrubbed(t *testing.T, who string, calls int) {
	t.Helper()
	if len(r.scalars) != calls || r.live != calls {
		t.Fatalf("%s made %d exchanges, %d of them with a live scalar; want %d", who, len(r.scalars), r.live, calls)
	}
	want := calls
	if r.failAt != 0 {
		want = r.failAt - 1
	}
	if len(r.shared) != want {
		t.Fatalf("%s got %d shared values, want %d", who, len(r.shared), want)
	}
	for i, scalar := range r.scalars {
		if !isAllZero(scalar) {
			t.Errorf("%s left the scalar of DH%d in memory", who, i+1)
		}
	}
	for i, shared := range r.shared {
		if len(shared) != 32 {
			t.Fatalf("%s: the shared value of DH%d is %d bytes, want 32", who, i+1, len(shared))
		}
		if !isAllZero(shared) {
			t.Errorf("%s left the shared value of DH%d in memory", who, i+1)
		}
	}
}

// Initiate scrubs the four shared values of the agreement and its copy of
// the identity key's X25519 scalar, when it succeeds and when an exchange
// fails part of the way through. The Identity itself stays usable.
func TestInitiateZeroesTheSharedValuesAndTheIdentityScalar(t *testing.T) {
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	for _, failAt := range []int{0, 1, 3, 4} {
		f := newProtocolFixture(t)
		recorded := &recordedExchange{failAt: failAt}
		session, message, err := initiateExchange(f.a, f.peer, f.peerOTK, opts, newX25519KeyPair, kemEncapsulate, nil, recorded.exchange,
			func(state *identityState, message []byte) ([]byte, error) {
				return signComposite(state, message, false)
			})
		calls := 4
		if failAt == 0 {
			if err != nil {
				t.Fatal(err)
			}
			session.Zero()
		} else {
			calls = failAt
			if !errors.Is(err, errInjectedExchange) || session != nil || message != nil {
				t.Fatalf("Initiate with exchange %d failing = %v, %v, %v; want the injected failure alone", failAt, session, message, err)
			}
		}
		recorded.scrubbed(t, "Initiate", calls)
		if _, err := f.a.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "alice", Timestamp: f.now}); err != nil {
			t.Errorf("the initiator's Identity after Initiate: %v", err)
		}
	}
}

// Accept scrubs the four shared values of the agreement, its copy of the
// signed prekey's scalar, its copy of the identity key's X25519 scalar and
// the one-time prekey's scalar, when it succeeds and when an exchange
// fails part of the way through. The signed prekey itself stays usable.
func TestAcceptZeroesTheSharedValuesAndItsCopiesOfTheScalars(t *testing.T) {
	for _, failAt := range []int{0, 1, 3, 4} {
		f := newProtocolFixture(t)
		_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
		if err != nil {
			t.Fatal(err)
		}
		recorded := &recordedExchange{failAt: failAt}
		pending, err := acceptExchange(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f),
			(*kemPrivate).decapsulate, nil, recorded.exchange)
		calls := 4
		if failAt == 0 {
			if err != nil {
				t.Fatal(err)
			}
			pending.Zero()
		} else {
			calls = failAt
			if !errors.Is(err, errInjectedExchange) || pending != nil {
				t.Fatalf("Accept with exchange %d failing = %v, %v; want the injected failure alone", failAt, pending, err)
			}
		}
		recorded.scrubbed(t, "Accept", calls)
		private, err := f.spk.Private()
		if err != nil || isAllZero(private[:]) {
			t.Errorf("the signed prekey after Accept: scalar all zero %v, %v; want the key intact", isAllZero(private[:]), err)
		}
	}
}

// Zero overwrites the signed prekey's scalar where it lies, and does not
// merely let go of it.
func TestSignedPreKeyZeroOverwritesTheScalar(t *testing.T) {
	f := newProtocolFixture(t)
	scalar := f.spk.state.x25519Priv[:]
	if len(scalar) != 32 || isAllZero(scalar) {
		t.Fatalf("the signed prekey holds a scalar of %d bytes, all zero %v", len(scalar), isAllZero(scalar))
	}
	f.spk.Zero()
	if !isAllZero(scalar) {
		t.Error("Zero left the signed prekey's scalar in memory")
	}
	if _, err := f.spk.Private(); err != ErrZeroed {
		t.Errorf("Private after Zero = %v, want ErrZeroed", err)
	}
}

// sessionKeys returns the three secrets a Session holds, as it holds them.
func sessionKeys(t *testing.T, s *Session) [][]byte {
	t.Helper()
	keys := [][]byte{s.state.keys.secret, s.state.keys.send, s.state.keys.recv}
	for _, key := range keys {
		if len(key) == 0 || isAllZero(key) {
			t.Fatalf("the session holds a key of %d bytes, all zero %v", len(key), isAllZero(key))
		}
	}
	return keys
}

func requireScrubbed(t *testing.T, who string, keys [][]byte) {
	t.Helper()
	if len(keys) == 0 {
		t.Fatalf("%s: no session was seen", who)
	}
	for i, key := range keys {
		if !isAllZero(key) {
			t.Errorf("%s left key %d of its session in memory", who, i+1)
		}
	}
}

func TestSealEnvelopeZeroesItsSessionOnAbnormalExit(t *testing.T) {
	for _, exit := range []string{"panic", "Goexit"} {
		t.Run(exit, func(t *testing.T) {
			f := newProtocolFixture(t)
			aad, err := envelopeAAD(nil)
			if err != nil {
				t.Fatal(err)
			}
			var session *Session
			var keys [][]byte
			var recovered any
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { recovered = recover() }()
				_, err := sealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"},
					nil, aad, func(s *Session, _, _ []byte) ([]byte, []byte, error) {
						session, keys = s, sessionKeys(t, s)
						if exit == "panic" {
							panic("seal interrupted")
						}
						runtime.Goexit()
						return nil, nil, nil
					})
				t.Errorf("interrupted seal returned: %v", err)
			}()
			<-done
			if exit == "panic" && recovered != "seal interrupted" || exit == "Goexit" && recovered != nil {
				t.Fatalf("unexpected panic: %v", recovered)
			}
			requireScrubbed(t, "interrupted seal", keys)
			if _, _, err := session.Seal(nil, nil); !errors.Is(err, ErrSessionClosed) || f.peerOTK.alreadySpent() {
				t.Fatalf("after interrupted seal: Session.Seal returned %v, prekey spent %v", err, f.peerOTK.alreadySpent())
			}
		})
	}
}

// SealEnvelope scrubs the session of its handshake before it returns: the
// keys that sealed the record are gone, and the envelope still opens.
func TestSealEnvelopeZeroesItsSession(t *testing.T) {
	f := newProtocolFixture(t)
	aad, err := envelopeAAD([]byte("queue-7"))
	if err != nil {
		t.Fatal(err)
	}
	var session *Session
	var keys [][]byte
	env, err := sealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"},
		[]byte("payload"), aad, func(s *Session, plaintext, aad []byte) ([]byte, []byte, error) {
			session, keys = s, sessionKeys(t, s)
			return s.Seal(plaintext, aad)
		})
	if err != nil {
		t.Fatal(err)
	}
	requireScrubbed(t, "SealEnvelope", keys)
	if _, _, err := session.Seal([]byte("more"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Seal under the session of a sealed envelope = %v, want ErrSessionClosed", err)
	}
	if got, err := openTestEnvelope(f, env, []byte("queue-7")); err != nil || string(got) != "payload" {
		t.Fatalf("the envelope = %q, %v", got, err)
	}

	// A seal that fails leaves no envelope and no session either: the keys
	// the handshake derived are scrubbed, and the verified one-time prekey
	// is unspent, since no handshake went out.
	g := newProtocolFixture(t)
	failed := errors.New("injected seal failure")
	session, keys = nil, nil
	env, err = sealEnvelope(g.a, g.peer, g.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"},
		[]byte("payload"), aad, func(s *Session, _, _ []byte) ([]byte, []byte, error) {
			session, keys = s, sessionKeys(t, s)
			return nil, nil, failed
		})
	if err != failed || env != nil {
		t.Fatalf("SealEnvelope with a failing seal = %v, %v; want the seal's error alone", env, err)
	}
	requireScrubbed(t, "SealEnvelope with a failing seal", keys)
	if _, _, err := session.Seal([]byte("more"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Seal under the session of a failed envelope = %v, want ErrSessionClosed", err)
	}
	if g.peerOTK.alreadySpent() {
		t.Error("a SealEnvelope whose seal failed spent the verified one-time prekey")
	}
}

// A handshake that loses the verified one-time prekey to another one
// started at the same time scrubs the session it derived: it returns
// ErrOneTimePreKeySpent and no session, and the keys of the one it made are
// gone. The other handshake claims the prekey here at the last moment it
// can, while the seal of an envelope runs, after this one derived its keys
// and before it claims the prekey itself.
func TestInitiateThatLosesTheOneTimePreKeyZeroesItsSession(t *testing.T) {
	f := newProtocolFixture(t)
	aad, err := envelopeAAD([]byte("queue-7"))
	if err != nil {
		t.Fatal(err)
	}
	var session *Session
	var keys [][]byte
	env, err := sealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: envelopeAppInfoPrefix + "test-session-v1"},
		[]byte("payload"), aad, func(s *Session, plaintext, aad []byte) ([]byte, []byte, error) {
			session, keys = s, sessionKeys(t, s)
			if !f.peerOTK.claim() {
				t.Error("the one-time prekey was spent before the handshake claimed it")
			}
			return s.Seal(plaintext, aad)
		})
	if !errors.Is(err, ErrOneTimePreKeySpent) || env != nil {
		t.Fatalf("SealEnvelope that loses its one-time prekey = %v, %v; want ErrOneTimePreKeySpent alone", env, err)
	}
	if session == nil {
		t.Fatal("the seal was not called")
	}
	requireScrubbed(t, "a handshake that lost its one-time prekey", keys)
	if _, _, err := session.Seal([]byte("more"), nil); !errors.Is(err, ErrSessionClosed) {
		t.Errorf("Seal under the session of a handshake that lost its one-time prekey = %v, want ErrSessionClosed", err)
	}
}

// OpenEnvelope scrubs the session of its handshake before it returns,
// whether the record opened or not.
func TestOpenEnvelopeZeroesItsSession(t *testing.T) {
	failed := errors.New("injected open failure")
	for _, tc := range []struct {
		name string
		open func(p *PendingSession, nonce, ciphertext, aad []byte) (*Session, []byte, error)
		want error
	}{
		{name: "a record that opens", open: (*PendingSession).Open},
		{name: "a record that does not open", open: func(p *PendingSession, nonce, ciphertext, aad []byte) (*Session, []byte, error) {
			if _, _, err := p.Open(nonce, ciphertext[:len(ciphertext)-1], aad); err == nil {
				t.Fatal("a truncated record opened")
			}
			return nil, nil, failed
		}, want: ErrAuthentication},
		{name: "an open that fails without trying", open: func(*PendingSession, []byte, []byte, []byte) (*Session, []byte, error) {
			return nil, nil, failed
		}, want: ErrAuthentication},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			env := sealTestEnvelope(t, f, []byte("payload"), nil)
			aad, err := envelopeAAD(nil)
			if err != nil {
				t.Fatal(err)
			}
			opts := protocolAcceptOptions(f)
			opts.ExpectedAppInfo = envelopeAppInfoPrefix + opts.ExpectedAppInfo
			var session *Session
			var keys [][]byte
			plaintext, err := openEnvelope(context.Background(), f.b, f.spk, f.store, env, opts, aad,
				func(p *PendingSession, nonce, ciphertext, aad []byte) (*Session, []byte, error) {
					session, keys = p.state.s, sessionKeys(t, p.state.s)
					return tc.open(p, nonce, ciphertext, aad)
				})
			if tc.want == nil {
				if err != nil || string(plaintext) != "payload" {
					t.Fatalf("OpenEnvelope = %q, %v", plaintext, err)
				}
			} else if err != tc.want || plaintext != nil {
				t.Fatalf("OpenEnvelope = %q, %v; want %v itself", plaintext, err, tc.want)
			}
			requireScrubbed(t, "OpenEnvelope", keys)
			if _, _, err := session.Seal([]byte("more"), nil); !errors.Is(err, ErrSessionClosed) {
				t.Errorf("Seal under the session of an opened envelope = %v, want ErrSessionClosed", err)
			}
		})
	}
}

// A stored signed prekey whose private scalar reads as all zero is refused
// on restore, also when everything else about it is consistent: the public
// value is the one that scalar gives, the identity signed it and the
// identifier is its own.
func TestSignedPreKeyFromPrivateRefusesAnAllZeroScalar(t *testing.T) {
	f := newProtocolFixture(t)
	var scalar [32]byte
	public, err := derivedX25519Public(scalar[:])
	if err != nil {
		t.Fatal(err)
	}
	params := SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now}
	input, err := signedPreKeyInput(params, f.b.Public(), public)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.b.sign(input)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySignedPreKey(f.b.Public(), public, signature, params); err != nil {
		t.Fatalf("the stored form is not otherwise consistent: %v", err)
	}
	restored, err := f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
		SignParams: params, ExpectedX25519Public: public, X25519Private: scalar,
		Signature: signature, ExpectedID: signedPreKeyID(params, f.b.Public(), public),
	})
	if !errors.Is(err, ErrInvalidKey) || restored != nil {
		t.Fatalf("a signed prekey with an all-zero scalar = %v, %v; want ErrInvalidKey", restored, err)
	}
}

// scrubbingStore hands over each one-time prekey pair with its private keys
// already scrubbed, as a store does that released the pair before returning
// it.
type scrubbingStore struct {
	*memoryPreKeyStore
}

func (s *scrubbingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	pair, err := s.memoryPreKeyStore.TakeAndTombstone(ctx, id, digest)
	if pair != nil {
		pair.Zero()
	}
	return pair, err
}

// A pair that the store returns scrubbed is the store's failure: Accept
// reports ErrStore, as the OneTimePreKeyStore documentation says for a pair
// that cannot be used, and not ErrZeroed, which is about the caller's own
// Identity and signed prekey.
func TestAcceptReportsAScrubbedPairFromTheStoreAsAStoreFailure(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := Accept(context.Background(), f.b, f.spk, &scrubbingStore{f.store}, msg, protocolAcceptOptions(f))
	if !errors.Is(err, ErrStore) || errors.Is(err, ErrZeroed) || pending != nil {
		t.Fatalf("Accept with a scrubbed pair from the store = %v, %v; want an error matching ErrStore and not ErrZeroed", pending, err)
	}
	if !f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("the store did not consume the one-time prekey it handed over")
	}
}
