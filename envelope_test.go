// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// sealTestEnvelope seals plaintext from the fixture's initiator to its
// responder.
func sealTestEnvelope(t *testing.T, f *protocolFixture, plaintext, aad []byte) *Envelope {
	t.Helper()
	env, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func openTestEnvelope(f *protocolFixture, env *Envelope, aad []byte) ([]byte, error) {
	return OpenEnvelope(context.Background(), f.b, f.spk, f.store, env, protocolAcceptOptions(f), aad)
}

// An envelope carries one message from an authenticated sender, across its
// wire encoding, and does not open a second time.
func TestEnvelopeRoundTripAndSingleUse(t *testing.T) {
	for _, plaintext := range [][]byte{nil, []byte("one message"), bytes.Repeat([]byte{0x5a}, 70_000)} {
		f := newProtocolFixture(t)
		aad := []byte("queue-7")
		env := sealTestEnvelope(t, f, plaintext, aad)
		wire, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		// 2 + 4 + message + 12 + 4 + plaintext + tag.
		messageWire, err := env.Message.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if want := 2 + 4 + len(messageWire) + 12 + 4 + len(plaintext) + 16; len(wire) != want {
			t.Fatalf("envelope is %d bytes, want %d", len(wire), want)
		}
		if wire[0] != 0x01 || wire[1] != 0x04 {
			t.Fatalf("envelope header % x, want 01 04", wire[:2])
		}
		received, err := UnmarshalEnvelope(wire)
		if err != nil {
			t.Fatal(err)
		}
		if received.Message.InitiatorID != "alice" || received.Message.SignedPreKeyID != f.spk.ID() {
			t.Fatal("the decoded envelope does not name its sender and signed prekey")
		}
		got, err := openTestEnvelope(f, received, aad)
		if err != nil {
			t.Fatalf("OpenEnvelope: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("opened %d bytes, want %d", len(got), len(plaintext))
		}
		if !f.store.wasConsumed(received.Message.OneTimePreKeyID) {
			t.Fatal("opening the envelope did not consume its one-time prekey")
		}
		// A second copy, of the decoded value or of the original, fails.
		for _, again := range []*Envelope{received, env} {
			if _, err := openTestEnvelope(f, again, aad); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("second copy = %v, want ErrAuthentication", err)
			}
		}
	}
}

// Copies of one envelope opened at the same time have one winner. Every
// other copy is refused with one of the two errors the documentation names,
// whichever point the winner had reached.
func TestOpenEnvelopeConcurrentCopiesHaveOneWinner(t *testing.T) {
	const copies = 8
	for range 20 {
		f := newProtocolFixture(t)
		env := sealTestEnvelope(t, f, []byte("once"), nil)
		wire, err := env.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, copies)
		start := make(chan struct{})
		for range copies {
			go func() {
				received, err := UnmarshalEnvelope(wire)
				if err != nil {
					errs <- err
					return
				}
				<-start
				_, err = openTestEnvelope(f, received, nil)
				errs <- err
			}()
		}
		close(start)
		winners := 0
		for range copies {
			switch err := <-errs; {
			case err == nil:
				winners++
			case errors.Is(err, ErrOneTimePreKeyUnavailable), errors.Is(err, ErrAuthentication):
			default:
				t.Fatalf("a racing copy = %v, want ErrOneTimePreKeyUnavailable or ErrAuthentication", err)
			}
		}
		if winners != 1 {
			t.Fatalf("%d copies opened, want exactly 1", winners)
		}
	}
}

// The sender's session does not outlive SealEnvelope: the verified one-time
// prekey is spent, so a second envelope needs a fresh one.
func TestSealEnvelopeSpendsItsOneTimePreKey(t *testing.T) {
	f := newProtocolFixture(t)
	sealTestEnvelope(t, f, []byte("first"), nil)
	_, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}, []byte("second"), nil)
	if !errors.Is(err, ErrOneTimePreKeySpent) {
		t.Fatalf("second SealEnvelope with the same one-time prekey = %v, want ErrOneTimePreKeySpent", err)
	}
}

// A damaged handshake part, a forged sender and a caller's own mistake are
// refused before anything is consumed: the intact envelope still opens.
func TestOpenEnvelopeRefusalsThatConsumeNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(f *protocolFixture, env *Envelope, opts *AcceptOptions)
		want   error
	}{
		"altered signature": {func(_ *protocolFixture, env *Envelope, _ *AcceptOptions) {
			env.Message.InitiatorSignature[5] ^= 1
		}, ErrAuthentication},
		"altered KEM ciphertext": {func(_ *protocolFixture, env *Envelope, _ *AcceptOptions) {
			env.Message.MLKEMCiphertext[9] ^= 1
		}, ErrAuthentication},
		"altered application info": {func(_ *protocolFixture, env *Envelope, _ *AcceptOptions) {
			env.Message.AppInfo = "another-application-v1"
		}, ErrKeyMismatch},
		"another sender expected": {func(f *protocolFixture, _ *Envelope, opts *AcceptOptions) {
			opts.ExpectedIdentity = f.b.Public()
		}, ErrKeyMismatch},
		"no sender expected": {func(_ *protocolFixture, _ *Envelope, opts *AcceptOptions) {
			opts.ExpectedIdentity = PublicIdentity{}
		}, ErrUsage},
	} {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			env := sealTestEnvelope(t, f, []byte("payload"), nil)
			wire, err := env.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			bad, err := UnmarshalEnvelope(wire)
			if err != nil {
				t.Fatal(err)
			}
			opts := protocolAcceptOptions(f)
			tc.mutate(f, bad, &opts)
			if _, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, bad, opts, nil); !errors.Is(err, tc.want) {
				t.Fatalf("OpenEnvelope = %v, want %v", err, tc.want)
			}
			if f.store.wasConsumed(env.Message.OneTimePreKeyID) {
				t.Fatal("a refused envelope consumed the one-time prekey")
			}
			if got, err := openTestEnvelope(f, env, nil); err != nil || string(got) != "payload" {
				t.Fatalf("the intact envelope afterwards = %q, %v", got, err)
			}
		})
	}
}

// An envelope's handshake is not an ordinary handshake, and the reverse,
// even where the application uses one application info for both: each is
// refused where the other is expected, before the one-time prekey is
// consumed, and the intended use still works afterwards.
func TestEnvelopeHandshakeIsSeparateFromAnOrdinaryHandshake(t *testing.T) {
	aad := []byte("shared")

	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("for OpenEnvelope only"), aad)
	if got := env.AppInfo(); got != "test-session-v1" {
		t.Fatalf("Envelope.AppInfo = %q, want the sender's application info", got)
	}
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, env.Message, protocolAcceptOptions(f)); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("Accept of an envelope's handshake = %v, want ErrKeyMismatch", err)
	}
	if len(f.store.consumed) != 0 {
		t.Fatal("Accept of an envelope's handshake consumed the one-time prekey")
	}
	if got, err := openTestEnvelope(f, env, aad); err != nil || string(got) != "for OpenEnvelope only" {
		t.Fatalf("the envelope after the refused Accept = %q, %v", got, err)
	}

	g := newProtocolFixture(t)
	session, msg, err := Initiate(g.a, g.peer, g.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	nonce, ciphertext, err := session.Seal([]byte("first record of a session"), aad)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &Envelope{Message: msg, Nonce: nonce, Ciphertext: ciphertext}
	if got := wrapped.AppInfo(); got != "" {
		t.Fatalf("Envelope.AppInfo of an ordinary handshake = %q, want empty", got)
	}
	if _, err := openTestEnvelope(g, wrapped, aad); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("OpenEnvelope of an ordinary handshake = %v, want ErrKeyMismatch", err)
	}
	if len(g.store.consumed) != 0 {
		t.Fatal("OpenEnvelope of an ordinary handshake consumed the one-time prekey")
	}
	pending, err := Accept(context.Background(), g.b, g.spk, g.store, msg, protocolAcceptOptions(g))
	if err != nil {
		t.Fatalf("the handshake after the refused OpenEnvelope: %v", err)
	}
	defer pending.Zero()
	if _, got, err := pending.Open(nonce, ciphertext, aad); err != nil || string(got) != "first record of a session" {
		t.Fatalf("the first record after the refused OpenEnvelope = %q, %v", got, err)
	}
}

// The reserved prefix belongs to the library: no caller-supplied application
// info may carry it, in either API, and an envelope's application info has
// its own, shorter bound.
func TestEnvelopeApplicationInfoBounds(t *testing.T) {
	const prefix = "ake-envelope-v1/"
	if MaxEnvelopeAppInfoLen != MaxAppInfoLen-len(prefix) {
		t.Fatalf("MaxEnvelopeAppInfoLen = %d", MaxEnvelopeAppInfoLen)
	}
	for _, tc := range []struct {
		name    string
		appInfo string
		ok      bool
	}{
		{"one byte", "x", true},
		{"at the bound", strings.Repeat("x", MaxEnvelopeAppInfoLen), true},
		{"one past the bound", strings.Repeat("x", MaxEnvelopeAppInfoLen+1), false},
		{"the handshake bound", strings.Repeat("x", MaxAppInfoLen), false},
		{"empty", "", false},
		{"carries the prefix", prefix + "x", false},
		{"is the prefix", prefix, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProtocolFixture(t)
			env, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: tc.appInfo}, []byte("m"), nil)
			if !tc.ok {
				if !errors.Is(err, ErrUsage) {
					t.Fatalf("SealEnvelope = %v, want ErrUsage", err)
				}
				if f.peerOTK.alreadySpent() {
					t.Fatal("a refused SealEnvelope spent the verified one-time prekey")
				}
				opts := protocolAcceptOptions(f)
				opts.ExpectedAppInfo = tc.appInfo
				good := sealTestEnvelope(t, f, []byte("m"), nil)
				if _, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, good, opts, nil); !errors.Is(err, ErrUsage) {
					t.Fatalf("OpenEnvelope = %v, want ErrUsage", err)
				}
				if len(f.store.consumed) != 0 {
					t.Fatal("a refused OpenEnvelope consumed the one-time prekey")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if env.Message.AppInfo != prefix+tc.appInfo || env.AppInfo() != tc.appInfo {
				t.Fatalf("wire application info %q, accessor %q", env.Message.AppInfo, env.AppInfo())
			}
			opts := protocolAcceptOptions(f)
			opts.ExpectedAppInfo = tc.appInfo
			if got, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, env, opts, nil); err != nil || string(got) != "m" {
				t.Fatalf("OpenEnvelope = %q, %v", got, err)
			}
		})
	}

	f := newProtocolFixture(t)
	if _, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: prefix + "x"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("Initiate with the reserved prefix = %v, want ErrUsage", err)
	}
	if f.peerOTK.alreadySpent() {
		t.Fatal("a refused Initiate spent the verified one-time prekey")
	}
	env := sealTestEnvelope(t, f, []byte("m"), nil)
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = env.Message.AppInfo
	if _, err := Accept(context.Background(), f.b, f.spk, f.store, env.Message, opts); !errors.Is(err, ErrUsage) {
		t.Fatalf("Accept expecting the reserved prefix = %v, want ErrUsage", err)
	}
	if len(f.store.consumed) != 0 {
		t.Fatal("a refused Accept consumed the one-time prekey")
	}

	var nilEnvelope *Envelope
	if nilEnvelope.AppInfo() != "" || (&Envelope{}).AppInfo() != "" {
		t.Fatal("Envelope.AppInfo of a nil or empty envelope is not empty")
	}
}

// An Envelope built as a struct can carry any Message.AppInfo its sender
// chose. AppInfo returns the empty string for every value that is not an
// envelope's, and the empty string is the recipient's signal to refuse the
// envelope without calling OpenEnvelope. A caller that passes it on as
// ExpectedAppInfo all the same gets an error matching ErrUsage, the answer
// for its own mistake and for nothing the peer sent, with nothing consumed.
// Every value AppInfo returns that is not empty is one OpenEnvelope takes.
func TestEnvelopeAppInfoIsEmptyForAMessageThatIsNotAnEnvelopes(t *testing.T) {
	const prefix = "ake-envelope-v1/"
	for name, appInfo := range map[string]string{
		"the prefix twice":      prefix + prefix + "x",
		"not text":              prefix + "\xff",
		"a truncated character": prefix + "x\xe2\x82",
		"nothing behind":        prefix,
		"too long":              prefix + strings.Repeat("x", MaxEnvelopeAppInfoLen+1),
		"a session's":           "plain",
		"empty":                 "",
	} {
		t.Run(name, func(t *testing.T) {
			f := newProtocolFixture(t)
			env := sealTestEnvelope(t, f, []byte("payload"), nil)
			message := *env.Message
			message.AppInfo = appInfo
			built := &Envelope{Message: &message, Nonce: env.Nonce, Ciphertext: env.Ciphertext}
			if got := built.AppInfo(); got != "" {
				t.Fatalf("AppInfo of the application info %q = %q, want empty", appInfo, got)
			}
			opts := protocolAcceptOptions(f)
			opts.ExpectedAppInfo = built.AppInfo()
			for _, opened := range []*Envelope{built, env} {
				_, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, opened, opts, nil)
				if !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrAuthentication) || errors.Is(err, ErrInvalidMessage) {
					t.Fatalf("OpenEnvelope expecting the empty application info = %v, want ErrUsage alone", err)
				}
			}
			if f.store.wasConsumed(env.Message.OneTimePreKeyID) {
				t.Fatal("reading the application info, or opening with the empty one, consumed the one-time prekey")
			}
			if got, err := openTestEnvelope(f, env, nil); err != nil || string(got) != "payload" {
				t.Fatalf("the intact envelope afterwards = %q, %v", got, err)
			}
		})
	}

	// Every value AppInfo does return is one OpenEnvelope takes.
	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	for _, appInfo := range []string{"x", "é€😀", strings.Repeat("x", MaxEnvelopeAppInfoLen), "ake-envelope-v1"} {
		message := *env.Message
		message.AppInfo = prefix + appInfo
		built := &Envelope{Message: &message, Nonce: env.Nonce, Ciphertext: env.Ciphertext}
		got := built.AppInfo()
		if got != appInfo {
			t.Fatalf("AppInfo of %q = %q, want %q", message.AppInfo, got, appInfo)
		}
		opts := protocolAcceptOptions(f)
		opts.ExpectedAppInfo = got
		if _, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, built, opts, nil); errors.Is(err, ErrUsage) || err == nil {
			t.Fatalf("OpenEnvelope expecting what AppInfo returned = %v, want a refusal of the altered handshake that is not ErrUsage", err)
		}
	}
	if f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatal("an altered handshake consumed the one-time prekey")
	}
}

// The encoding is canonical and strict, and the digest is SHA-384 of it.
func TestEnvelopeWireAndDigest(t *testing.T) {
	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	wire, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := env.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if digest != EnvelopeDigest(sha512.Sum384(wire)) {
		t.Fatal("the digest is not SHA-384 of the wire encoding")
	}
	decoded, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := decoded.Marshal(); err != nil || !bytes.Equal(again, wire) {
		t.Fatalf("re-encoding a decoded envelope changed it: %v", err)
	}
	if again, err := decoded.Digest(); err != nil || again != digest {
		t.Fatalf("the digest of the decoded envelope differs: %v", err)
	}
	// The decoded value owns its bytes.
	clear(wire)
	if bytes.Equal(decoded.Nonce, make([]byte, 12)) || !bytes.Equal(decoded.Ciphertext, env.Ciphertext) {
		t.Fatal("the decoded envelope aliases the input")
	}
	wire, _ = env.Marshal()

	for cut := range len(wire) {
		if _, err := UnmarshalEnvelope(wire[:cut]); !errors.Is(err, ErrWire) {
			t.Fatalf("envelope cut to %d bytes = %v, want ErrWire", cut, err)
		}
	}
	if _, err := UnmarshalEnvelope(append(append([]byte(nil), wire...), 0)); !errors.Is(err, ErrWire) {
		t.Fatalf("trailing byte = %v, want ErrWire", err)
	}
	for name, mutate := range map[string]func([]byte){
		"wrong version":             func(b []byte) { b[0] = 2 },
		"another kind":              func(b []byte) { b[1] = 0x02 },
		"message length too large":  func(b []byte) { b[2] = 0xff },
		"message length one short":  func(b []byte) { b[5]-- },
		"ciphertext length too big": func(b []byte) { b[len(b)-len(env.Ciphertext)-4] = 0xff },
	} {
		bad := append([]byte(nil), wire...)
		mutate(bad)
		if _, err := UnmarshalEnvelope(bad); !errors.Is(err, ErrWire) {
			t.Errorf("%s = %v, want ErrWire", name, err)
		}
	}
	// A ciphertext shorter than its tag cannot be a record.
	short := &Envelope{Message: env.Message, Nonce: env.Nonce, Ciphertext: env.Ciphertext[:15]}
	if _, err := short.Marshal(); !errors.Is(err, ErrUsage) {
		t.Errorf("Marshal with a 15-byte ciphertext = %v, want ErrUsage", err)
	}
	// The decoder draws the line at the same length: 15 bytes are refused,
	// and 16, a tag with an empty plaintext behind it, decode.
	if _, err := UnmarshalEnvelope(envelopeWireAround(t, short)); !errors.Is(err, ErrWire) {
		t.Errorf("Unmarshal with a 15-byte ciphertext = %v, want ErrWire", err)
	}
	tagOnly := &Envelope{Message: env.Message, Nonce: env.Nonce, Ciphertext: env.Ciphertext[:envelopeTagSize]}
	if decoded, err := UnmarshalEnvelope(envelopeWireAround(t, tagOnly)); err != nil || len(decoded.Ciphertext) != envelopeTagSize {
		t.Errorf("Unmarshal with a 16-byte ciphertext = %v, want it decoded", err)
	}

	// The other wire kinds are not envelopes, and an envelope is none of them.
	messageWire, _ := env.Message.Marshal()
	if _, err := UnmarshalEnvelope(messageWire); !errors.Is(err, ErrWire) {
		t.Errorf("an initial message decoded as an envelope: %v", err)
	}
	if _, err := UnmarshalInitialMessage(wire); !errors.Is(err, ErrWire) {
		t.Errorf("an envelope decoded as an initial message: %v", err)
	}
}

// The decoder takes only the handshake of an envelope. A well-formed
// encoding around any other handshake is refused as an invalid message, not
// as malformed bytes, and what AppInfo returns for a decoded Envelope is the
// sender's value.
func TestUnmarshalEnvelopeRefusesAHandshakeThatIsNotAnEnvelopes(t *testing.T) {
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), "The decoder makes that check as soon as the initial message is decoded, "+
		"before it reads the nonce and the ciphertext: an envelope whose initial message has such an `AppInfo` is refused with "+
		"`ErrInvalidMessage` whatever follows it, a remainder that is truncated or has trailing bytes included\\.")
	f := newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	wire, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatalf("a genuine envelope: %v", err)
	}
	if got := decoded.AppInfo(); got != "test-session-v1" {
		t.Fatalf("AppInfo of a decoded envelope = %q, want the sender's value", got)
	}
	if decoded.Message.AppInfo != envelopeAppInfoPrefix+"test-session-v1" {
		t.Fatalf("the handshake carries the application info %q", decoded.Message.AppInfo)
	}
	if got, err := openTestEnvelope(f, decoded, nil); err != nil || string(got) != "payload" {
		t.Fatalf("the decoded envelope = %q, %v", got, err)
	}

	for name, appInfo := range map[string]string{
		"without the prefix":     "test-session-v1",
		"with nothing behind it": envelopeAppInfoPrefix,
		"with the prefix twice":  envelopeAppInfoPrefix + envelopeAppInfoPrefix + "test-session-v1",
		"of two prefixes only":   envelopeAppInfoPrefix + envelopeAppInfoPrefix,
	} {
		message := *env.Message
		message.AppInfo = appInfo
		other := &Envelope{Message: &message, Nonce: env.Nonce, Ciphertext: env.Ciphertext}
		// The encoder does not produce such an envelope either.
		if _, err := other.Marshal(); !errors.Is(err, ErrUsage) {
			t.Errorf("application info %s: Marshal = %v, want ErrUsage", name, err)
		}
		if _, err := other.Digest(); !errors.Is(err, ErrUsage) {
			t.Errorf("application info %s: Digest = %v, want ErrUsage", name, err)
		}
		otherWire := envelopeWireAround(t, other)
		got, err := UnmarshalEnvelope(otherWire)
		if got != nil || !errors.Is(err, ErrInvalidMessage) || errors.Is(err, ErrWire) {
			t.Errorf("application info %s: decoded=%v, %v; want ErrInvalidMessage", name, got != nil, err)
		}
		// The check is made once the handshake is decoded, before the rest
		// is read, as SPEC.md section 15 says: a remainder cut short, cut
		// off before the nonce, or followed by more bytes does not change
		// the refusal.
		handshakeEnd := len(otherWire) - len(env.Nonce) - 4 - len(env.Ciphertext)
		for remainder, cut := range map[string][]byte{
			"cut short":            otherWire[:len(otherWire)-1],
			"cut before the nonce": otherWire[:handshakeEnd],
			"cut inside the nonce": otherWire[:handshakeEnd+1],
			"with a byte after":    append(bytes.Clone(otherWire), 0),
		} {
			got, err := UnmarshalEnvelope(cut)
			if got != nil || !errors.Is(err, ErrInvalidMessage) || errors.Is(err, ErrWire) {
				t.Errorf("application info %s, the rest %s: decoded=%v, %v; want ErrInvalidMessage", name, remainder, got != nil, err)
			}
		}
		// The same handshake by itself is well formed.
		messageWire, err := message.Marshal()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := UnmarshalInitialMessage(messageWire); err != nil {
			t.Errorf("application info %s: the handshake alone does not decode: %v", name, err)
		}
	}
	// The hand-made encoding is the encoder's for a genuine envelope, so the
	// refusals above are for the handshake and not for the framing.
	if !bytes.Equal(envelopeWireAround(t, env), wire) {
		t.Fatal("the hand-made encoding of a genuine envelope differs from Marshal's")
	}
}

// envelopeWireAround encodes env as Envelope.Marshal does, without that
// method's checks, so that a test can give the decoder a well-formed
// encoding the encoder refuses to make.
func envelopeWireAround(t testing.TB, env *Envelope) []byte {
	t.Helper()
	message, err := env.Message.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	wire := []byte{wireVersion, kindEnvelope}
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(message)))
	wire = append(wire, message...)
	wire = append(wire, env.Nonce...)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(env.Ciphertext)))
	return append(wire, env.Ciphertext...)
}

func TestEnvelopeNilAndInvalidArguments(t *testing.T) {
	f := newProtocolFixture(t)
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	if _, err := SealEnvelope(nil, f.peer, f.peerOTK, opts, nil, nil); !errors.Is(err, ErrUsage) {
		t.Errorf("SealEnvelope(nil identity) = %v, want ErrUsage", err)
	}
	if _, err := SealEnvelope(f.a, nil, f.peerOTK, opts, nil, nil); !errors.Is(err, ErrUsage) {
		t.Errorf("SealEnvelope(nil bundle) = %v, want ErrUsage", err)
	}
	if _, err := SealEnvelope(f.a, f.peer, nil, opts, nil, nil); !errors.Is(err, ErrUsage) {
		t.Errorf("SealEnvelope(nil one-time prekey) = %v, want ErrUsage", err)
	}
	// None of those consumed the one-time prekey.
	env := sealTestEnvelope(t, f, []byte("payload"), nil)

	for name, bad := range map[string]*Envelope{"nil": nil, "no message": {Nonce: env.Nonce, Ciphertext: env.Ciphertext}} {
		if _, err := openTestEnvelope(f, bad, nil); !errors.Is(err, ErrUsage) {
			t.Errorf("OpenEnvelope(%s) = %v, want ErrUsage", name, err)
		}
		if _, err := bad.Marshal(); !errors.Is(err, ErrUsage) {
			t.Errorf("Marshal(%s) = %v, want ErrUsage", name, err)
		}
		if _, err := bad.Digest(); !errors.Is(err, ErrUsage) {
			t.Errorf("Digest(%s) = %v, want ErrUsage", name, err)
		}
	}
	if _, err := OpenEnvelope(context.Background(), nil, f.spk, f.store, env, protocolAcceptOptions(f), nil); !errors.Is(err, ErrUsage) {
		t.Errorf("OpenEnvelope(nil identity) = %v, want ErrUsage", err)
	}
	if got, err := openTestEnvelope(f, env, nil); err != nil || string(got) != "payload" {
		t.Fatalf("the envelope after the refused calls = %q, %v", got, err)
	}
}
