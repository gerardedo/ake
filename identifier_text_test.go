// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// notText holds one string of each kind that is not valid UTF-8, with the
// words the specification refuses that kind in. Each has a permitted length
// and is not empty, so only the rule that an identifier is text refuses it.
var notText = []struct{ kind, text, spec string }{
	{"a byte that begins no sequence", "node-\xff", "a byte outside an encoded code point"},
	{"a truncated sequence", "node-\xe2\x82", "a truncated sequence"},
	{"an encoded surrogate half", "node-\xed\xa0\x80", "an encoded surrogate, alone"},
	{"an overlong encoding", "node-\xc0\xaf", "an overlong form"},
	{"an encoded pair of surrogates", "node-\xed\xa0\xbd\xed\xb8\x80", "an encoded surrogate, alone or as a pair"},
	{"a value above U+10FFFF", "node-\xf4\x90\x80\x80", "a value above U+10FFFF"},
	{"a form of five bytes", "node-\xf8\x88\x80\x80\x80", "a form of five or six bytes"},
}

// keptText holds one valid identifier of each kind that an implementation
// with zero-terminated strings, a decoder that drops or substitutes, or a
// normalizing comparison would change or refuse, with the words the
// specification accepts that kind in.
var keptText = []struct{ kind, text, spec string }{
	{"U+0000", "node-\x00-7", "one that holds U+0000"},
	{"a leading U+FEFF", "\xef\xbb\xbfnode-7", "one that begins with U+FEFF"},
	{"a noncharacter", "node-\xef\xbf\xbe-\xf4\x8f\xbf\xbf", "one that holds a noncharacter such as U+FFFE or U+10FFFF"},
	{"U+FFFD", "node-\xef\xbf\xbd", "U+FFFD itself"},
	{"a private-use character", "node-\xee\x80\x80-\xf3\xb0\x80\x80", "a private-use or an unassigned code point"},
	{"an unassigned code point", "node-\xf0\xbf\xbf\xbd", "a private-use or an unassigned code point"},
	{"a decomposed form", "node-e\xcc\x81", "a decomposed form, which names another party than the composed one"},
	{"255 bytes ending in a 4-byte character", strings.Repeat("a", MaxPartyIDLen-4) + "\xf0\x9f\x94\x91", "A length limit counts bytes"},
}

// cutText is a valid identifier one byte over the limit, and the same bytes
// cut at the limit, inside its last character.
var cutText = strings.Repeat("a", MaxPartyIDLen-1) + "\xc3\xa9"

// The specification says which identifiers are text in the words of each
// kind the tables above hold, and the tables hold what they say they do:
// every string of keptText is valid UTF-8 of a permitted length, and no
// string of notText is valid.
func TestSpecificationStatesWhichIdentifiersAreText(t *testing.T) {
	_, rule, found := strings.Cut(foldDocument(t, "SPEC.md"), "Identifiers are text. ")
	rule, _, foundEnd := strings.Cut(rule, "## 3. Algorithms and sizes")
	if !found || !foundEnd {
		t.Fatal("SPEC.md does not state that identifiers are text before its section 3")
	}
	for _, bad := range notText {
		if !strings.Contains(rule, bad.spec) {
			t.Errorf("SPEC.md does not refuse %s in the words %q", bad.kind, bad.spec)
		}
	}
	for _, kept := range keptText {
		if !strings.Contains(rule, kept.spec) {
			t.Errorf("SPEC.md does not accept %s in the words %q", kept.kind, kept.spec)
		}
		if !utf8.ValidString(kept.text) || kept.text == "" || len(kept.text) > MaxPartyIDLen {
			t.Errorf("%s: %q is not a valid identifier", kept.kind, kept.text)
		}
	}
	for _, words := range []string{
		"an identifier that the limit would cut inside an encoded code point is too long, not shortened",
		"compared as its bytes, and nothing is normalized, removed or replaced",
		"MUST be accepted and kept byte for byte",
	} {
		if !strings.Contains(rule, words) {
			t.Errorf("SPEC.md does not say of an identifier: %q", words)
		}
	}
	if !utf8.ValidString(cutText) || len(cutText) != MaxPartyIDLen+1 || utf8.ValidString(cutText[:MaxPartyIDLen]) {
		t.Error("cutText is not a valid identifier that the limit cuts inside a character")
	}
}

// Every valid identifier is accepted in every place one enters and comes
// back as the bytes that went in: as the context and the party of a signed
// prekey, through the wire and both stored encodings of a bundle, as the
// expected party of its verification, and as the initiator, the responder
// and the application info of a handshake through its wire encoding and
// Accept. Nothing is cut at a zero byte, dropped from the front, replaced
// or normalized.
func TestEveryValidIdentifierIsAcceptedAndKeptByteForByte(t *testing.T) {
	a, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Zero()
	b, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Zero()
	now := time.Unix(1_800_000_000, 0).UTC()
	options := func(signedContext, party string) VerifyOptions {
		return VerifyOptions{
			Context: signedContext, ExpectedPartyID: party, ExpectedIdentity: b.Public(),
			Now: now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
		}
	}
	for _, kept := range keptText {
		t.Run(kept.kind, func(t *testing.T) {
			text := kept.text
			spk, err := b.NewSignedPreKey(SignParams{Context: text, PartyID: text, Timestamp: now})
			if err != nil {
				t.Fatalf("NewSignedPreKey: %v", err)
			}
			defer spk.Zero()
			if params := spk.Params(); params.Context != text || params.PartyID != text {
				t.Fatalf("the signed prekey holds the context %q and the party %q, want %q", params.Context, params.PartyID, text)
			}
			otks, err := b.NewOneTimePreKeys(spk, 1)
			if err != nil {
				t.Fatal(err)
			}
			bundle, err := NewBundle(b, spk)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := bundle.Marshal()
			if err != nil {
				t.Fatalf("Bundle.Marshal: %v", err)
			}
			decoded, err := UnmarshalBundle(wire)
			if err != nil {
				t.Fatalf("UnmarshalBundle: %v", err)
			}
			var peer *VerifiedBundle
			for _, e := range storageEncodings {
				readBack := stored(t, e, *decoded)
				if readBack.PartyID != text {
					t.Fatalf("the bundle read back from %s names the party %q, want %q", e.name, readBack.PartyID, text)
				}
				if peer, err = readBack.Verify(options(text, text)); err != nil {
					t.Fatalf("the bundle read back from %s does not verify: %v", e.name, err)
				}
				if peer.PartyID() != text {
					t.Fatalf("the verified bundle names the party %q, want %q", peer.PartyID(), text)
				}
			}
			record := otks[0].Public()
			peerOTK, err := record.Verify(peer)
			if err != nil {
				t.Fatal(err)
			}
			initiator, message, err := Initiate(a, peer, peerOTK, InitiateOptions{InitiatorID: text, AppInfo: text})
			if err != nil {
				t.Fatalf("Initiate: %v", err)
			}
			defer initiator.Zero()
			messageWire, err := message.Marshal()
			if err != nil {
				t.Fatalf("InitialMessage.Marshal: %v", err)
			}
			received, err := UnmarshalInitialMessage(messageWire)
			if err != nil {
				t.Fatalf("UnmarshalInitialMessage: %v", err)
			}
			if received.InitiatorID != text || received.ResponderID != text || received.AppInfo != text {
				t.Fatalf("the message from the wire holds %q, %q and %q, want %q in each", received.InitiatorID, received.ResponderID, received.AppInfo, text)
			}
			pending, err := Accept(context.Background(), b, spk, newMemoryPreKeyStore(otks[0]), received,
				AcceptOptions{ExpectedInitiatorID: text, ExpectedIdentity: a.Public(), ExpectedAppInfo: text})
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			pending.Zero()
		})
	}

	// Two identifiers that a normalizing comparison takes for one are two
	// parties, and so are one with and one without a leading U+FEFF or a
	// zero byte with what follows it.
	for _, pair := range []struct{ signed, expected string }{
		{"node-e\xcc\x81", "node-\xc3\xa9"},
		{"\xef\xbb\xbfnode-7", "node-7"},
		{"node-\x00-7", "node-"},
	} {
		spk, err := b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: pair.signed, Timestamp: now})
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := NewBundle(b, spk)
		if err != nil {
			t.Fatal(err)
		}
		_, err = bundle.Verify(options("test-spk-v1", pair.expected))
		wantErrorKind(t, "Verify of a bundle of "+pair.signed+" as "+pair.expected, err, ErrKeyMismatch)
		if _, err := bundle.Verify(options("test-spk-v1", pair.signed)); err != nil {
			t.Errorf("the bundle of %q does not verify as its own party: %v", pair.signed, err)
		}
		spk.Zero()
	}
}

// An identifier one byte over the limit is refused as too long, and the
// same bytes cut at the limit, inside the last character, are refused as
// not being text: nothing shortens an identifier to make it fit.
func TestIdentifierCutInsideACharacterByTheLengthLimitIsRefused(t *testing.T) {
	f := newProtocolFixture(t)
	wire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ kind, text string }{
		{"one byte over the limit", cutText},
		{"cut at the limit inside a character", cutText[:MaxPartyIDLen]},
	}
	for _, c := range cases {
		for _, params := range []SignParams{
			{Context: c.text, PartyID: "bob", Timestamp: f.now},
			{Context: "test-spk-v1", PartyID: c.text, Timestamp: f.now},
		} {
			spk, err := f.b.NewSignedPreKey(params)
			wantErrorKind(t, "NewSignedPreKey, "+c.kind, err, ErrUsage)
			if spk != nil {
				t.Errorf("NewSignedPreKey returned a key for an identifier %s", c.kind)
			}
		}
		opts := VerifyOptions{
			Context: "test-spk-v1", ExpectedPartyID: c.text, ExpectedIdentity: f.b.Public(),
			Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
		}
		_, err := f.bundle.Verify(opts)
		wantErrorKind(t, "Verify with an expected party id "+c.kind, err, ErrUsage)
		decoded, err := UnmarshalBundle(replaceWireString(t, wire, "bob", c.text))
		wantErrorKind(t, "UnmarshalBundle of a party id "+c.kind, err, ErrWire)
		if decoded != nil {
			t.Errorf("UnmarshalBundle returned a bundle for a party id %s", c.kind)
		}
		for _, options := range []InitiateOptions{
			{InitiatorID: c.text, AppInfo: "test-session-v1"},
			{InitiatorID: "alice", AppInfo: c.text},
		} {
			session, message, err := Initiate(f.a, f.peer, f.peerOTK, options)
			wantErrorKind(t, "Initiate, "+c.kind, err, ErrUsage)
			if session != nil || message != nil {
				t.Errorf("Initiate returned a handshake for an identifier %s", c.kind)
			}
		}
	}
	// The refusals spent nothing: the one-time prekey starts a handshake.
	initiator, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	for _, c := range cases {
		message := *genuine
		message.AppInfo = c.text
		_, err = Accept(context.Background(), f.b, f.spk, f.store, &message, protocolAcceptOptions(f))
		wantErrorKind(t, "Accept of a message whose application info is "+c.kind, err, ErrInvalidMessage)
	}
	// The cut identifier is not text in a message's party identifiers
	// either; the one that is only too long is another party there.
	for field, change := range map[string]func(*InitialMessage, string){
		"initiator id": func(m *InitialMessage, s string) { m.InitiatorID = s },
		"responder id": func(m *InitialMessage, s string) { m.ResponderID = s },
	} {
		message := *genuine
		change(&message, cutText[:MaxPartyIDLen])
		_, err := Accept(context.Background(), f.b, f.spk, f.store, &message, protocolAcceptOptions(f))
		wantErrorKind(t, "Accept of a message whose "+field+" is cut inside a character", err, ErrInvalidMessage)
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("a refused message consumed the one-time prekey")
	}
}

// What Accept and Bundle.Verify report for a value built in memory that no
// decoder returns is what their documentation says. A message whose
// initiator or responder identifier is empty or too long names another
// party than the expected one, and one whose application info is empty or
// too long is malformed. A bundle whose party identifier is not valid
// UTF-8, verified with valid options, names another party.
func TestValuesBuiltInMemoryWithUnusableIdentifiersAreReportedAsDocumented(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	tooLong := strings.Repeat("a", MaxPartyIDLen+1)
	for _, c := range []struct {
		what   string
		change func(*InitialMessage)
		kind   error
	}{
		{"an empty initiator id", func(m *InitialMessage) { m.InitiatorID = "" }, ErrKeyMismatch},
		{"an initiator id that is too long", func(m *InitialMessage) { m.InitiatorID = tooLong }, ErrKeyMismatch},
		{"an empty responder id", func(m *InitialMessage) { m.ResponderID = "" }, ErrKeyMismatch},
		{"a responder id that is too long", func(m *InitialMessage) { m.ResponderID = tooLong }, ErrKeyMismatch},
		{"an empty application info", func(m *InitialMessage) { m.AppInfo = "" }, ErrInvalidMessage},
		{"an application info that is too long", func(m *InitialMessage) { m.AppInfo = tooLong }, ErrInvalidMessage},
	} {
		message := *genuine
		c.change(&message)
		pending, err := Accept(context.Background(), f.b, f.spk, f.store, &message, protocolAcceptOptions(f))
		wantErrorKind(t, "Accept of a message with "+c.what, err, c.kind)
		if pending != nil {
			t.Errorf("Accept returned a pending session for a message with %s", c.what)
		}
	}
	if f.store.wasConsumed(f.otk.ID()) {
		t.Fatal("a refused message consumed the one-time prekey")
	}

	options := VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	}
	for _, party := range []string{notText[0].text, "", tooLong} {
		bundle := *f.bundle
		bundle.PartyID = party
		verified, err := bundle.Verify(options)
		wantErrorKind(t, "Verify of a bundle built with the party id "+party, err, ErrKeyMismatch)
		if verified != nil {
			t.Errorf("Verify returned a bundle for the party id %q", party)
		}
	}
}

func wantErrorKind(t *testing.T, what string, err, kind error) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Errorf("%s: %v, want an error matching %q", what, err, kind)
	}
}

func TestNotTextStringsAreNotValidUTF8(t *testing.T) {
	for _, bad := range notText {
		if utf8.ValidString(bad.text) || len(bad.text) > MaxEnvelopeAppInfoLen {
			t.Errorf("%s: %q does not test the rule", bad.kind, bad.text)
		}
	}
}

// A signed prekey is neither made nor restored for a context or a party
// identifier that is not valid UTF-8: the caller's value is refused as
// misuse, before anything is signed or verified.
func TestSignedPreKeysRefuseIdentifiersThatAreNotText(t *testing.T) {
	f := newProtocolFixture(t)
	private, err := f.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	public, signature := f.spk.Public()
	spkRestore := SignedPreKeyRestoreParams{
		SignParams: f.spk.Params(), ExpectedX25519Public: public, X25519Private: private,
		Signature: signature, ExpectedID: f.spk.ID(),
	}
	x25519, seed, err := f.otk.Private()
	if err != nil {
		t.Fatal(err)
	}
	record := f.otk.Public()
	otkRestore := OneTimePreKeyRestoreParams{
		SignParams: f.spk.Params(), SignedPreKeyPublic: public, ID: record.ID,
		ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
		X25519Private: x25519, MLKEMSeed: seed, Signature: record.Signature,
	}
	if spk, err := f.b.SignedPreKeyFromPrivate(spkRestore); err != nil {
		t.Fatalf("the signed prekey does not restore from its own values: %v", err)
	} else {
		spk.Zero()
	}
	if pair, err := f.b.OneTimePreKeyFromPrivate(otkRestore); err != nil {
		t.Fatalf("the one-time prekey does not restore from its own values: %v", err)
	} else {
		pair.Zero()
	}
	for _, bad := range notText {
		for _, params := range []SignParams{
			{Context: bad.text, PartyID: "bob", Timestamp: f.now},
			{Context: "test-spk-v1", PartyID: bad.text, Timestamp: f.now},
		} {
			spk, err := f.b.NewSignedPreKey(params)
			wantErrorKind(t, "NewSignedPreKey, "+bad.kind, err, ErrUsage)
			if spk != nil {
				t.Errorf("NewSignedPreKey returned a key for %s", bad.kind)
			}
			restore := spkRestore
			restore.SignParams = params
			_, err = f.b.SignedPreKeyFromPrivate(restore)
			wantErrorKind(t, "SignedPreKeyFromPrivate, "+bad.kind, err, ErrUsage)
			restoreOTK := otkRestore
			restoreOTK.SignParams = params
			_, err = f.b.OneTimePreKeyFromPrivate(restoreOTK)
			wantErrorKind(t, "OneTimePreKeyFromPrivate, "+bad.kind, err, ErrUsage)
		}
	}
}

// Bundle verification refuses a context or an expected party identifier of
// its caller that is not valid UTF-8, also for a bundle that names the same
// party identifier, and the bundle's encoder and decoder refuse such a party
// identifier.
func TestBundlesRefuseIdentifiersThatAreNotText(t *testing.T) {
	f := newProtocolFixture(t)
	options := func() VerifyOptions {
		return VerifyOptions{
			Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
			Now: f.now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
		}
	}
	if _, err := f.bundle.Verify(options()); err != nil {
		t.Fatal(err)
	}
	wire, err := f.bundle.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range notText {
		opts := options()
		opts.Context = bad.text
		_, err := f.bundle.Verify(opts)
		wantErrorKind(t, "Verify with a context that is "+bad.kind, err, ErrUsage)

		opts = options()
		opts.ExpectedPartyID = bad.text
		_, err = f.bundle.Verify(opts)
		wantErrorKind(t, "Verify with an expected party id that is "+bad.kind, err, ErrUsage)

		bundle := *f.bundle
		bundle.PartyID = bad.text
		_, err = bundle.Verify(opts)
		wantErrorKind(t, "Verify of a bundle with the same party id, "+bad.kind, err, ErrUsage)
		_, err = bundle.Marshal()
		wantErrorKind(t, "Bundle.Marshal with a party id that is "+bad.kind, err, ErrUsage)

		decoded, err := UnmarshalBundle(replaceWireString(t, wire, "bob", bad.text))
		wantErrorKind(t, "UnmarshalBundle of a party id that is "+bad.kind, err, ErrWire)
		if decoded != nil {
			t.Errorf("UnmarshalBundle returned a bundle for a party id that is %s", bad.kind)
		}
	}
}

// Initiate and SealEnvelope refuse an initiator identifier or an application
// info that is not valid UTF-8, and the verified one-time prekey stays
// unspent: it starts a handshake afterwards.
func TestInitiationRefusesIdentifiersThatAreNotTextAndSpendsNothing(t *testing.T) {
	f := newProtocolFixture(t)
	for _, bad := range notText {
		for _, opts := range []InitiateOptions{
			{InitiatorID: bad.text, AppInfo: "test-session-v1"},
			{InitiatorID: "alice", AppInfo: bad.text},
		} {
			session, message, err := Initiate(f.a, f.peer, f.peerOTK, opts)
			wantErrorKind(t, "Initiate, "+bad.kind, err, ErrUsage)
			if session != nil || message != nil {
				t.Errorf("Initiate returned a handshake for %s", bad.kind)
			}
			envelope, err := SealEnvelope(f.a, f.peer, f.peerOTK, opts, []byte("payload"), nil)
			wantErrorKind(t, "SealEnvelope, "+bad.kind, err, ErrUsage)
			if envelope != nil {
				t.Errorf("SealEnvelope returned an envelope for %s", bad.kind)
			}
		}
	}
	session, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatalf("a refused initiation spent the one-time prekey: %v", err)
	}
	session.Zero()
}

// Accept refuses an expected initiator identifier or application info of its
// caller that is not valid UTF-8 as misuse, and a message that carries a
// party identifier or an application info that is not as malformed. Nothing
// is consumed, and the genuine message is accepted afterwards.
func TestAcceptRefusesIdentifiersThatAreNotTextAndConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	defer initiator.Zero()
	accept := func(what string, message *InitialMessage, opts AcceptOptions, kind error) {
		t.Helper()
		pending, err := Accept(context.Background(), f.b, f.spk, f.store, message, opts)
		wantErrorKind(t, "Accept, "+what, err, kind)
		if pending != nil {
			t.Errorf("Accept returned a pending session, %s", what)
			pending.Zero()
		}
		if f.store.wasConsumed(f.otk.ID()) {
			t.Fatalf("Accept consumed the one-time prekey, %s", what)
		}
	}
	for _, bad := range notText {
		opts := protocolAcceptOptions(f)
		opts.ExpectedInitiatorID = bad.text
		accept("expected initiator id is "+bad.kind, genuine, opts, ErrUsage)
		opts = protocolAcceptOptions(f)
		opts.ExpectedAppInfo = bad.text
		accept("expected application info is "+bad.kind, genuine, opts, ErrUsage)

		for field, change := range map[string]func(*InitialMessage){
			"initiator id":     func(m *InitialMessage) { m.InitiatorID = bad.text },
			"responder id":     func(m *InitialMessage) { m.ResponderID = bad.text },
			"application info": func(m *InitialMessage) { m.AppInfo = bad.text },
		} {
			message := *genuine
			change(&message)
			accept("the message's "+field+" is "+bad.kind, &message, protocolAcceptOptions(f), ErrInvalidMessage)
		}
	}
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, genuine, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("the genuine message is refused after the refusals: %v", err)
	}
	pending.Zero()
}

// OpenEnvelope holds its caller's expected values and the envelope's
// handshake to the same rule as Accept, with nothing consumed, and the
// genuine envelope opens afterwards.
func TestOpenEnvelopeRefusesIdentifiersThatAreNotTextAndConsumesNothing(t *testing.T) {
	f := newProtocolFixture(t)
	genuine, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}, []byte("payload"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(what string, envelope *Envelope, opts AcceptOptions, kind error) {
		t.Helper()
		plaintext, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, envelope, opts, []byte("aad"))
		wantErrorKind(t, "OpenEnvelope, "+what, err, kind)
		if plaintext != nil {
			t.Errorf("OpenEnvelope returned a plaintext, %s", what)
		}
		if f.store.wasConsumed(f.otk.ID()) {
			t.Fatalf("OpenEnvelope consumed the one-time prekey, %s", what)
		}
	}
	for _, bad := range notText {
		opts := protocolAcceptOptions(f)
		opts.ExpectedInitiatorID = bad.text
		open("expected initiator id is "+bad.kind, genuine, opts, ErrUsage)
		opts = protocolAcceptOptions(f)
		opts.ExpectedAppInfo = bad.text
		open("expected application info is "+bad.kind, genuine, opts, ErrUsage)

		for field, change := range map[string]func(*InitialMessage){
			"initiator id":     func(m *InitialMessage) { m.InitiatorID = bad.text },
			"responder id":     func(m *InitialMessage) { m.ResponderID = bad.text },
			"application info": func(m *InitialMessage) { m.AppInfo = envelopeAppInfoPrefix + bad.text },
		} {
			message := *genuine.Message
			change(&message)
			envelope := &Envelope{Message: &message, Nonce: genuine.Nonce, Ciphertext: genuine.Ciphertext}
			open("the handshake's "+field+" is "+bad.kind, envelope, protocolAcceptOptions(f), ErrInvalidMessage)
			// Such a handshake is not an envelope's, and AppInfo returns
			// nothing for it that a caller could pass on as expected.
			if got := envelope.AppInfo(); field == "application info" && got != "" {
				t.Fatalf("the envelope under test reports the application info %q, want none for one that is not text", got)
			}
		}
	}
	plaintext, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, genuine, protocolAcceptOptions(f), []byte("aad"))
	if err != nil || string(plaintext) != "payload" {
		t.Fatalf("the genuine envelope does not open after the refusals: %q, %v", plaintext, err)
	}
}

// The encoders of an initial message and of an envelope refuse to write a
// party identifier or an application info that is not valid UTF-8, and the
// decoders refuse an encoding that carries one.
func TestHandshakeEncodingsRefuseIdentifiersThatAreNotText(t *testing.T) {
	f := newProtocolFixture(t)
	envelope, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}, []byte("payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The handshake of an envelope and the same one as the handshake of a
	// session, which the decoder of an initial message takes alike.
	plain := *envelope.Message
	plain.AppInfo = "test-session-v1"
	wire, err := plain.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalInitialMessage(wire); err != nil {
		t.Fatal(err)
	}
	envelopeMessage, err := envelope.Message.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	around := func(message []byte) []byte {
		out := []byte{wireVersion, kindEnvelope}
		out = binary.BigEndian.AppendUint32(out, uint32(len(message)))
		out = append(out, message...)
		out = append(out, envelope.Nonce...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(envelope.Ciphertext)))
		return append(out, envelope.Ciphertext...)
	}
	if genuine, err := envelope.Marshal(); err != nil || !bytes.Equal(genuine, around(envelopeMessage)) {
		t.Fatalf("the test does not frame an envelope as Marshal does: %v", err)
	}
	for _, bad := range notText {
		for _, field := range []struct {
			name, old string
			set       func(*InitialMessage, string)
		}{
			{"initiator id", "alice", func(m *InitialMessage, s string) { m.InitiatorID = s }},
			{"responder id", "bob", func(m *InitialMessage, s string) { m.ResponderID = s }},
			{"application info", "test-session-v1", func(m *InitialMessage, s string) { m.AppInfo = s }},
		} {
			what := field.name + " that is " + bad.kind
			message := plain
			field.set(&message, bad.text)
			_, err := message.Marshal()
			wantErrorKind(t, "InitialMessage.Marshal with "+what, err, ErrUsage)
			_, err = message.Digest()
			wantErrorKind(t, "InitialMessage.Digest with "+what, err, ErrUsage)
			decoded, err := UnmarshalInitialMessage(replaceWireString(t, wire, field.old, bad.text))
			wantErrorKind(t, "UnmarshalInitialMessage of "+what, err, ErrWire)
			if decoded != nil {
				t.Errorf("UnmarshalInitialMessage returned a message for %s", what)
			}

			// In an envelope the application info stands behind the prefix.
			old, replacement := field.old, bad.text
			if field.name == "application info" {
				old, replacement = envelopeAppInfoPrefix+old, envelopeAppInfoPrefix+replacement
			}
			inEnvelope := *envelope.Message
			field.set(&inEnvelope, replacement)
			_, err = (&Envelope{Message: &inEnvelope, Nonce: envelope.Nonce, Ciphertext: envelope.Ciphertext}).Marshal()
			wantErrorKind(t, "Envelope.Marshal with "+what, err, ErrUsage)
			opened, err := UnmarshalEnvelope(around(replaceWireString(t, envelopeMessage, old, replacement)))
			wantErrorKind(t, "UnmarshalEnvelope of "+what, err, ErrWire)
			if opened != nil {
				t.Errorf("UnmarshalEnvelope returned an envelope for %s", what)
			}
		}
	}
}

// What a deployment stores of a signed prekey reads back usable from both
// encodings for every context and party identifier the package signs:
// encoding/json writes text, and an identifier is text. One that is not
// valid UTF-8, which encoding/json would not give back as the bytes that
// were signed, is never signed, and a stored value that holds one is refused
// as misuse and not as a signature of another identity.
func TestStoredFormsKeepEveryIdentifierThatIsSigned(t *testing.T) {
	identity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Zero()
	at := time.Unix(1_800_000_000, 0)
	restoreParams := func(spk *SignedPreKeyPair) SignedPreKeyRestoreParams {
		private, err := spk.Private()
		if err != nil {
			t.Fatal(err)
		}
		public, signature := spk.Public()
		return SignedPreKeyRestoreParams{
			SignParams: spk.Params(), ExpectedX25519Public: public, X25519Private: private,
			Signature: signature, ExpectedID: spk.ID(),
		}
	}
	for _, c := range []struct{ name, context, party string }{
		{"plain", "stored-v1", "node-7"},
		{"beyond ASCII", "almacén-v1", "nœud-7 ✓ \U0001F511"},
		{"characters encoding/json escapes", "<stored&v1>", "node \"7\"\\  \x00\x1f\x7f"},
		{"the replacement character itself", "stored-�", "node-�"},
		{"at the limit", string(bytes.Repeat([]byte("é"), MaxContextLen/2)), string(bytes.Repeat([]byte("€"), MaxPartyIDLen/3))},
	} {
		spk, err := identity.NewSignedPreKey(SignParams{Context: c.context, PartyID: c.party, Timestamp: at})
		if err != nil {
			t.Fatalf("%s: NewSignedPreKey: %v", c.name, err)
		}
		bundle, err := NewBundle(identity, spk)
		if err != nil {
			t.Fatalf("%s: NewBundle: %v", c.name, err)
		}
		verify := VerifyOptions{
			Context: c.context, ExpectedPartyID: c.party, ExpectedIdentity: identity.Public(),
			Now: at.Add(10 * time.Second), MaxAge: time.Hour,
		}
		wire, err := bundle.Marshal()
		if err != nil {
			t.Fatalf("%s: Marshal: %v", c.name, err)
		}
		decoded, err := UnmarshalBundle(wire)
		if err != nil {
			t.Fatalf("%s: UnmarshalBundle: %v", c.name, err)
		}
		if _, err := decoded.Verify(verify); err != nil {
			t.Fatalf("%s: the bundle from the wire does not verify: %v", c.name, err)
		}
		for _, e := range storageEncodings {
			restored, err := identity.SignedPreKeyFromPrivate(stored(t, e, restoreParams(spk)))
			if err != nil {
				t.Errorf("%s: the signed prekey does not restore from %s: %v", c.name, e.name, err)
				continue
			}
			if restored.ID() != spk.ID() || restored.Params() != spk.Params() {
				t.Errorf("%s: %s restores another signed prekey", c.name, e.name)
			}
			restored.Zero()
			readBack := stored(t, e, *bundle)
			if _, err := readBack.Verify(verify); err != nil {
				t.Errorf("%s: the bundle read back from %s does not verify: %v", c.name, e.name, err)
			}
		}
		spk.Zero()
	}

	spk, err := identity.NewSignedPreKey(SignParams{Context: "stored-v1", PartyID: "node-7", Timestamp: at})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	for _, bad := range notText {
		for _, params := range []SignParams{
			{Context: bad.text, PartyID: "node-7", Timestamp: at},
			{Context: "stored-v1", PartyID: bad.text, Timestamp: at},
		} {
			_, err := identity.NewSignedPreKey(params)
			wantErrorKind(t, "NewSignedPreKey, "+bad.kind, err, ErrUsage)
			// encoding/gob keeps the bytes of a string, so a stored value
			// can hold such an identifier where another program wrote it.
			restore := restoreParams(spk)
			restore.SignParams = params
			gob := storageEncodings[0]
			if gob.name != "gob" {
				t.Fatal("the first storage encoding is not gob")
			}
			_, err = identity.SignedPreKeyFromPrivate(stored(t, gob, restore))
			wantErrorKind(t, "SignedPreKeyFromPrivate from gob, "+bad.kind, err, ErrUsage)
			if errors.Is(err, ErrInvalidSignature) {
				t.Errorf("an identifier that is %s reads as a signature of another identity: %v", bad.kind, err)
			}
		}
	}
}
