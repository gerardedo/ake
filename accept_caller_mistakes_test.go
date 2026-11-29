// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// callCountingStore records every call a store receives.
type callCountingStore struct {
	inner OneTimePreKeyStore
	calls int
}

func (s *callCountingStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.calls++
	return s.inner.Lookup(ctx, id)
}

func (s *callCountingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.calls++
	return s.inner.TakeAndTombstone(ctx, id, digest)
}

// Section 8 of the specification reports the caller's mistakes before
// anything the message holds. An expected identity that is not a usable
// identity key returns the error the sentence names, and no other, from
// Accept and from OpenEnvelope, whether the message's application info and
// initiator are the expected ones or not; the store is not called, and the
// genuine message is accepted afterwards with usable options.
func TestAcceptReportsAnUnusableExpectedIdentityWhateverTheMessageHolds(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	want := readSentence(t, "SPEC.md", spec,
		"a trusted `IK_A.public` that is not a valid identity key \\(section 17\\), and a candidate SPK signed by another identity key "+
			"than the receiver's, are the caller's mistake \\(`(\\w+)`\\) "+
			"and are reported before anything the message holds is looked at: what the message holds does not change that error\\.")[0]

	unusable := map[string]PublicIdentity{"an unset identity": {}, "the neutral point": {1}}
	messages := []struct {
		name      string
		appInfo   string
		initiator string
	}{
		{"the expected application info", "", ""},
		{"another application info", "another-app-v1", ""},
		{"another initiator", "", "carol"},
	}
	ctx := context.Background()

	f := newProtocolFixture(t)
	_, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	store := &callCountingStore{inner: f.store}
	for identityName, identity := range unusable {
		for _, m := range messages {
			message := *genuine
			if m.appInfo != "" {
				message.AppInfo = m.appInfo
			}
			if m.initiator != "" {
				message.InitiatorID = m.initiator
			}
			opts := protocolAcceptOptions(f)
			opts.ExpectedIdentity = identity
			pending, err := Accept(ctx, f.b, f.spk, store, &message, opts)
			if pending != nil || !matchesOnly(t, err, want) {
				t.Errorf("Accept with %s expected and a message with %s: a session %v, error %v; section 8 names %s and no other",
					identityName, m.name, pending != nil, err, want)
			}
		}
	}
	if store.calls != 0 {
		t.Errorf("Accept called the store %d times for options it refuses", store.calls)
	}
	pending, err := Accept(ctx, f.b, f.spk, f.store, genuine, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("the genuine message with usable options: %v", err)
	}
	pending.Zero()

	g := newProtocolFixture(t)
	const appInfo = "mail-v1"
	aad := []byte("aad")
	env, err := SealEnvelope(g.a, g.peer, g.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: appInfo}, []byte("hello"), aad)
	if err != nil {
		t.Fatal(err)
	}
	envelopeStore := &callCountingStore{inner: g.store}
	for identityName, identity := range unusable {
		for _, expected := range []string{appInfo, "another-mail-v1"} {
			opts := protocolAcceptOptions(g)
			opts.ExpectedAppInfo = expected
			opts.ExpectedIdentity = identity
			plaintext, err := OpenEnvelope(ctx, g.b, g.spk, envelopeStore, env, opts, aad)
			if plaintext != nil || !matchesOnly(t, err, want) {
				t.Errorf("OpenEnvelope with %s expected and the application info %q: a plaintext %v, error %v; section 8 names %s and no other",
					identityName, expected, plaintext != nil, err, want)
			}
		}
	}
	if envelopeStore.calls != 0 {
		t.Errorf("OpenEnvelope called the store %d times for options it refuses", envelopeStore.calls)
	}
	opts := protocolAcceptOptions(g)
	opts.ExpectedAppInfo = appInfo
	if plaintext, err := OpenEnvelope(ctx, g.b, g.spk, g.store, env, opts, aad); err != nil || string(plaintext) != "hello" {
		t.Fatalf("the genuine envelope with usable options: %q, %v", plaintext, err)
	}
}

// callerMistake is one mistake of the caller of Accept or OpenEnvelope and
// the error it returns, whatever the message holds.
type callerMistake struct {
	name string
	want string
	// scrubbed passes a scrubbed signed prekey in place of the genuine one.
	scrubbed bool
	alter    func(*AcceptOptions)
	// otherSigner passes a signed prekey of the same party and epoch that
	// another identity signed in place of the genuine one.
	otherSigner bool
}

// messageVariant is one message the caller's mistakes are tried against:
// the genuine one, or one that is malformed or names other parties.
type messageVariant struct {
	name  string
	alter func(*InitialMessage)
}

// messageVariants are a message as it came, messages malformed in each way
// section 8 names, and messages that do not match the expected values.
func messageVariants() []messageVariant {
	return []messageVariant{
		{"as it came", func(*InitialMessage) {}},
		{"another application info", func(m *InitialMessage) { m.AppInfo += "-other" }},
		{"another initiator", func(m *InitialMessage) { m.InitiatorID = "carol" }},
		{"another initiator identity", func(m *InitialMessage) { m.IdentityKey[0] ^= 1 }},
		{"another responder", func(m *InitialMessage) { m.ResponderID = "carol" }},
		{"an empty initiator built in memory", func(m *InitialMessage) { m.InitiatorID = "" }},
		{"an empty application info", func(m *InitialMessage) { m.AppInfo = "" }},
		{"an application info that is not valid UTF-8", func(m *InitialMessage) { m.AppInfo = "\xff" }},
		{"an initiator that is not valid UTF-8", func(m *InitialMessage) { m.InitiatorID = "\xff" }},
		{"an unset OTKID", func(m *InitialMessage) { m.OneTimePreKeyID = OneTimePreKeyID{} }},
		{"an unset SPKID", func(m *InitialMessage) { m.SignedPreKeyID = SignedPreKeyID{} }},
		{"a signature one byte short", func(m *InitialMessage) { m.InitiatorSignature = m.InitiatorSignature[:SignatureSize-1] }},
	}
}

// Section 8 of the specification reports every mistake of the caller, a
// scrubbed signed prekey and one that another identity signed among them,
// before anything the message holds is looked at. Accept and OpenEnvelope
// return the caller's error, and no other, for every message here: one as
// it came, ones malformed in each way section 8 names and ones that name
// other parties or values. A mistake
// checked after any check of the message would return that check's error
// for one of them. The store is never called, and the genuine message and
// envelope are accepted afterwards with usable options.
func TestAcceptAndOpenEnvelopeReportEveryCallerMistakeWhateverTheMessageHolds(t *testing.T) {
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), regexp.QuoteMeta(
		"A candidate SPK whose private scalar was scrubbed is the receiver's own state, not the message's: "+
			"the receiver copies the still-live scalar with these checks and refuses a scrubbed one there, "+
			"before anything the message holds is looked at, as `ErrZeroed`."))
	ctx := context.Background()

	mistakes := func(appInfoLimit int) []callerMistake {
		return []callerMistake{
			{"an expected application info one byte over its limit", "ErrUsage", false,
				func(o *AcceptOptions) { o.ExpectedAppInfo = strings.Repeat("a", appInfoLimit+1) }, false},
			{"an empty expected application info", "ErrUsage", false, func(o *AcceptOptions) { o.ExpectedAppInfo = "" }, false},
			{"an expected application info that is not valid UTF-8", "ErrUsage", false, func(o *AcceptOptions) { o.ExpectedAppInfo = "\xff" }, false},
			{"an expected application info with the envelope prefix", "ErrUsage", false,
				func(o *AcceptOptions) { o.ExpectedAppInfo = envelopeAppInfoPrefix + o.ExpectedAppInfo }, false},
			{"an expected initiator one byte over its limit", "ErrUsage", false,
				func(o *AcceptOptions) { o.ExpectedInitiatorID = strings.Repeat("a", MaxPartyIDLen+1) }, false},
			{"an empty expected initiator", "ErrUsage", false, func(o *AcceptOptions) { o.ExpectedInitiatorID = "" }, false},
			{"an expected initiator that is not valid UTF-8", "ErrUsage", false, func(o *AcceptOptions) { o.ExpectedInitiatorID = "\xff" }, false},
			{"an unset expected identity", "ErrUsage", false, func(o *AcceptOptions) { o.ExpectedIdentity = PublicIdentity{} }, false},
			{"a scrubbed signed prekey", "ErrZeroed", true, func(*AcceptOptions) {}, false},
			{"a signed prekey of another identity", "ErrUsage", false, func(*AcceptOptions) {}, true},
		}
	}
	// otherSignerOf returns a signed prekey of the party and epoch of the
	// signed prekey of f, signed by another identity.
	otherSignerOf := func(f *protocolFixture) *SignedPreKeyPair {
		t.Helper()
		other, err := NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer other.Zero()
		handle, err := other.NewSignedPreKey(f.spk.Params())
		if err != nil {
			t.Fatal(err)
		}
		return handle
	}
	// scrubbedOf returns a scrubbed handle on the signed prekey of f, of the
	// same epoch and party.
	scrubbedOf := func(f *protocolFixture) *SignedPreKeyPair {
		t.Helper()
		private, err := f.spk.Private()
		if err != nil {
			t.Fatal(err)
		}
		public, signature := f.spk.Public()
		handle, err := f.b.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{
			SignParams: f.spk.Params(), ExpectedX25519Public: public, X25519Private: private, Signature: signature,
			ExpectedID: f.spk.ID(),
		})
		clear(private[:])
		if err != nil {
			t.Fatal(err)
		}
		handle.Zero()
		return handle
	}

	f := newProtocolFixture(t)
	_, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	scrubbed := scrubbedOf(f)
	otherSigned := otherSignerOf(f)
	defer otherSigned.Zero()
	store := &callCountingStore{inner: f.store}
	for _, mistake := range mistakes(MaxAppInfoLen) {
		for _, variant := range messageVariants() {
			message := *genuine
			message.InitiatorSignature = bytes.Clone(genuine.InitiatorSignature)
			variant.alter(&message)
			opts := protocolAcceptOptions(f)
			mistake.alter(&opts)
			spk := f.spk
			if mistake.scrubbed {
				spk = scrubbed
			}
			if mistake.otherSigner {
				spk = otherSigned
			}
			pending, err := Accept(ctx, f.b, spk, store, &message, opts)
			if pending != nil || !matchesOnly(t, err, mistake.want) {
				t.Errorf("Accept with %s and a message with %s: a session %v, error %v; want %s and no other",
					mistake.name, variant.name, pending != nil, err, mistake.want)
			}
		}
	}
	if store.calls != 0 {
		t.Errorf("Accept called the store %d times for calls with a mistake of the caller", store.calls)
	}
	pending, err := Accept(ctx, f.b, f.spk, f.store, genuine, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("the genuine message with usable options: %v", err)
	}
	pending.Zero()

	g := newProtocolFixture(t)
	const appInfo = "mail-v1"
	aad := []byte("aad")
	env, err := SealEnvelope(g.a, g.peer, g.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: appInfo}, []byte("hello"), aad)
	if err != nil {
		t.Fatal(err)
	}
	scrubbed = scrubbedOf(g)
	otherSigned = otherSignerOf(g)
	defer otherSigned.Zero()
	envelopeStore := &callCountingStore{inner: g.store}
	envelopeVariants := append(messageVariants(),
		messageVariant{"a nonce of 11 bytes", nil},
		messageVariant{"a ciphertext shorter than its tag", nil},
	)
	for _, mistake := range mistakes(MaxEnvelopeAppInfoLen) {
		for _, variant := range envelopeVariants {
			message := *env.Message
			message.InitiatorSignature = bytes.Clone(env.Message.InitiatorSignature)
			copied := Envelope{Message: &message, Nonce: env.Nonce, Ciphertext: env.Ciphertext}
			switch {
			case variant.alter != nil:
				variant.alter(&message)
			case strings.HasPrefix(variant.name, "a nonce"):
				copied.Nonce = env.Nonce[:len(env.Nonce)-1]
			default:
				copied.Ciphertext = env.Ciphertext[:envelopeTagSize-1]
			}
			opts := protocolAcceptOptions(g)
			opts.ExpectedAppInfo = appInfo
			mistake.alter(&opts)
			spk := g.spk
			if mistake.scrubbed {
				spk = scrubbed
			}
			if mistake.otherSigner {
				spk = otherSigned
			}
			plaintext, err := OpenEnvelope(ctx, g.b, spk, envelopeStore, &copied, opts, aad)
			if plaintext != nil || !matchesOnly(t, err, mistake.want) {
				t.Errorf("OpenEnvelope with %s and an envelope with %s: a plaintext %v, error %v; want %s and no other",
					mistake.name, variant.name, plaintext != nil, err, mistake.want)
			}
		}
	}
	if envelopeStore.calls != 0 {
		t.Errorf("OpenEnvelope called the store %d times for calls with a mistake of the caller", envelopeStore.calls)
	}
	opts := protocolAcceptOptions(g)
	opts.ExpectedAppInfo = appInfo
	if plaintext, err := OpenEnvelope(ctx, g.b, g.spk, g.store, env, opts, aad); err != nil || string(plaintext) != "hello" {
		t.Fatalf("the genuine envelope with usable options: %q, %v", plaintext, err)
	}
}

// Section 8 refuses an initiator signature of the wrong size in step 2,
// before step 3 looks the one-time prekey up: Accept and OpenEnvelope
// return ErrAuthentication for a signature a byte short or a byte long
// without a call of the store, and the genuine message and envelope are
// accepted afterwards.
func TestAcceptRefusesASignatureOfTheWrongSizeBeforeTheStore(t *testing.T) {
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), regexp.QuoteMeta(
		"In step 2 an `OTKID` or `SPKID` that is not canonical (section 3) is malformed, `ErrInvalidMessage`, and a signature that is not "+
			strconv.Itoa(SignatureSize)+" bytes is `ErrAuthentication`."))
	ctx := context.Background()
	f := newProtocolFixture(t)
	_, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	g := newProtocolFixture(t)
	env := sealTestEnvelope(t, g, []byte("hello"), nil)
	resized := map[string]func([]byte) []byte{
		"a byte short": func(s []byte) []byte { return bytes.Clone(s[:len(s)-1]) },
		"a byte long":  func(s []byte) []byte { return append(bytes.Clone(s), 0) },
	}
	for name, resize := range resized {
		message := *genuine
		message.InitiatorSignature = resize(genuine.InitiatorSignature)
		store := &callCountingStore{inner: f.store}
		pending, err := Accept(ctx, f.b, f.spk, store, &message, protocolAcceptOptions(f))
		if pending != nil || !matchesOnly(t, err, "ErrAuthentication") || store.calls != 0 {
			t.Errorf("Accept with a signature %s: a session %v, %v, %d store calls; want ErrAuthentication alone and no call", name, pending != nil, err, store.calls)
		}
		copied := *env
		signed := *env.Message
		signed.InitiatorSignature = resize(env.Message.InitiatorSignature)
		copied.Message = &signed
		envelopeStore := &callCountingStore{inner: g.store}
		plaintext, err := OpenEnvelope(ctx, g.b, g.spk, envelopeStore, &copied, protocolAcceptOptions(g), nil)
		if plaintext != nil || !matchesOnly(t, err, "ErrAuthentication") || envelopeStore.calls != 0 {
			t.Errorf("OpenEnvelope with a signature %s: a plaintext %v, %v, %d store calls; want ErrAuthentication alone and no call", name, plaintext != nil, err, envelopeStore.calls)
		}
	}
	pending, err := Accept(ctx, f.b, f.spk, f.store, genuine, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("the genuine message afterwards: %v", err)
	}
	pending.Zero()
	if plaintext, err := openTestEnvelope(g, env, nil); err != nil || string(plaintext) != "hello" {
		t.Fatalf("the genuine envelope afterwards: %q, %v", plaintext, err)
	}
}
