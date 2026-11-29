// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"edo.dev/ake/internal/linkseam"
)

// A Session that was zeroed gives package record nothing: the tag, the
// material and the two identity keys are each refused with
// ErrSessionClosed, and no key comes back with the error. The identity
// keys are not secret and Zero does not clear them, so the refusal is what
// keeps a closed Session from being taken for a live one.
func TestLinkSeamRefusesAZeroedSession(t *testing.T) {
	initiator, responder := testSessions(t)
	for name, session := range map[string]*Session{"initiator": initiator, "responder": responder} {
		if local, peer, err := linkseam.Identities(session); err != nil || bytes.Equal(local, peer) || len(local) == 0 {
			t.Fatalf("the %s's identities before Zero: %x, %x, %v", name, local, peer, err)
		}
		session.Zero()
		if local, peer, err := linkseam.Identities(session); !errors.Is(err, ErrSessionClosed) || local != nil || peer != nil {
			t.Errorf("the identities of a zeroed %s: %x, %x, %v; want none and ErrSessionClosed", name, local, peer, err)
		}
		if _, _, err := linkseam.Tag(session); !errors.Is(err, ErrSessionClosed) {
			t.Errorf("the tag of a zeroed %s: %v, want ErrSessionClosed", name, err)
		}
		if err := linkseam.Consume(session, new(linkseam.Material)); !errors.Is(err, ErrSessionClosed) {
			t.Errorf("the material of a zeroed %s: %v, want ErrSessionClosed", name, err)
		}
	}
}

// A one-time prekey is restored only when its seed derives the whole
// expected ML-KEM public key: a difference in any one byte of it, the first,
// one in the middle or the last, is ErrKeyMismatch, which says the private
// and public halves do not belong together, and not the invalid signature
// that the altered record would be refused for afterwards.
func TestOneTimePreKeyRestoreComparesTheWholeMLKEMPublicKey(t *testing.T) {
	f := newProtocolFixture(t)
	public := f.otk.Public()
	x25519Private, kemSeed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	restore := OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: f.bundle.SignedPreKey, ID: public.ID,
		ExpectedX25519Public: public.X25519, ExpectedMLKEMPublic: public.MLKEM,
		X25519Private: x25519Private, MLKEMSeed: kemSeed, Signature: public.Signature,
	}
	pair, err := f.b.OneTimePreKeyFromPrivate(restore)
	if err != nil {
		t.Fatalf("the unaltered record is not restored: %v", err)
	}
	pair.Zero()
	for _, at := range []int{0, 7, 8, 9, MLKEMEncapsulationKeySize / 2, MLKEMEncapsulationKeySize - 1} {
		altered := restore
		altered.ExpectedMLKEMPublic[at] ^= 1
		if pair, err := f.b.OneTimePreKeyFromPrivate(altered); !errors.Is(err, ErrKeyMismatch) || pair != nil {
			t.Errorf("an expected ML-KEM public key that differs in byte %d: %v, want ErrKeyMismatch", at, err)
		}
	}
}

// Accept refuses, as misuse, an expected initiator identifier one byte
// longer than a party identifier may be, and takes one of exactly that
// length as a valid expectation, which this message then does not meet.
// Neither consumes the one-time prekey.
func TestAcceptBoundsTheExpectedInitiatorID(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		length int
		want   error
	}{
		{MaxPartyIDLen, ErrKeyMismatch},
		{MaxPartyIDLen + 1, ErrUsage},
	} {
		opts := protocolAcceptOptions(f)
		opts.ExpectedInitiatorID = strings.Repeat("a", c.length)
		if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts); !errors.Is(err, c.want) {
			t.Errorf("Accept with an expected initiator id of %d bytes: %v, want %v", c.length, err, c.want)
		}
		if f.store.wasConsumed(msg.OneTimePreKeyID) {
			t.Fatalf("Accept with an expected initiator id of %d bytes consumed the one-time prekey", c.length)
		}
	}
}

// Zero clears the channel binding a Session holds along with its keys. The
// binding is not returned by a closed Session, so the test reads the state.
func TestSessionZeroClearsTheBinding(t *testing.T) {
	for _, close := range []struct {
		name string
		by   func(*testing.T, *Session)
	}{
		{"Zero", func(_ *testing.T, s *Session) { s.Zero() }},
		{"ConsumeExport", func(t *testing.T, s *Session) {
			if _, err := s.ConsumeExport("application-export-v1"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		session, _ := testSessions(t)
		if binding, err := session.Binding(); err != nil || binding == (SessionBinding{}) {
			t.Fatalf("the binding of a live Session: %x, %v", binding, err)
		}
		close.by(t, session)
		if session.state.binding != (SessionBinding{}) {
			t.Errorf("%s left the channel binding in the Session's state", close.name)
		}
		if binding, err := session.Binding(); !errors.Is(err, ErrSessionClosed) || binding != (SessionBinding{}) {
			t.Errorf("the binding after %s: %x, %v; want none and ErrSessionClosed", close.name, binding, err)
		}
	}
}
