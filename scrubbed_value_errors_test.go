// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
	"edo.dev/ake/record"
)

// The package documentation names the sentinel that a value whose key
// material was scrubbed reports, for Identity and the key pairs, for Session
// and PendingSession, and for a record.Channel. Each of those values,
// scrubbed with Zero, returns the error the sentence names from a method
// that would use its keys, and none of the other two.
func TestScrubbedValuesReportTheSentinelThePackageDocumentationNames(t *testing.T) {
	text := foldedPackageDocumentation(t)
	found := regexp.MustCompile(`A value whose key material was scrubbed reports its own sentinel instead: `+
		`(\w+) for Identity and the key pairs, (\w+) for Session and PendingSession, record\.(\w+) for a Channel\.`).FindAllStringSubmatch(text, -1)
	if len(found) != 1 {
		t.Fatalf("doc.go has %d sentences that name the sentinel of a scrubbed value, want one", len(found))
	}
	sentinels := map[string]error{
		"ErrZeroed": ake.ErrZeroed, "ErrSessionClosed": ake.ErrSessionClosed, "ErrClosed": record.ErrClosed, "ErrUsage": ake.ErrUsage,
	}
	named := func(name string) error {
		t.Helper()
		sentinel, known := sentinels[name]
		if !known {
			t.Fatalf("doc.go names %s, which this test does not know", name)
		}
		return sentinel
	}
	keys, sessions, channels := named(found[0][1]), named(found[0][2]), named(found[0][3])
	check := func(what string, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s after Zero: %v, want an error matching %v as doc.go says", what, err, want)
		}
		for name, other := range sentinels {
			if other != want && errors.Is(err, other) {
				t.Errorf("%s after Zero: %v, which also matches %s", what, err, name)
			}
		}
	}

	now := time.Unix(1_800_000_000, 0).UTC()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "scrubbed-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		t.Fatal(err)
	}
	otks, err := bob.NewOneTimePreKeys(spk, 3)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: "scrubbed-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now, MaxAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	initiate := func(otk *ake.OneTimePreKeyPair) (*ake.Session, *ake.InitialMessage) {
		t.Helper()
		public := otk.Public()
		verified, err := public.Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		session, msg, err := ake.Initiate(alice, peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "scrubbed-v1"})
		if err != nil {
			t.Fatal(err)
		}
		return session, msg
	}

	// A Session, and a PendingSession that Accept returned.
	session, msg := initiate(otks[0])
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otks[0].ID(): otks[0]},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	pending, err := ake.Accept(context.Background(), bob, spk, store, msg, ake.AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "scrubbed-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, err := session.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	_, _, err = session.Seal([]byte("second"), nil)
	check("Session.Seal", err, sessions)
	pending.Zero()
	_, _, err = pending.Open(nonce, ciphertext, nil)
	check("PendingSession.Open", err, sessions)

	// A record.Channel.
	forChannel, _ := initiate(otks[1])
	channel, err := record.NewChannel(forChannel, record.ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	channel.Zero()
	_, err = channel.Seal([]byte("record"), nil)
	check("Channel.Seal", err, channels)

	// The key pairs, and the Identity.
	otks[2].Zero()
	_, _, err = otks[2].Private()
	check("OneTimePreKeyPair.Private", err, keys)
	spk.Zero()
	_, err = spk.Private()
	check("SignedPreKeyPair.Private", err, keys)
	bob.Zero()
	_, err = bob.Private()
	check("Identity.Private", err, keys)
}

// foldedPackageDocumentation returns the text of the comments of doc.go with
// every run of white space and comment marks folded into one space, so a
// sentence is found however it is wrapped.
func foldedPackageDocumentation(t *testing.T) string {
	t.Helper()
	source, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(source), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	return strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
}

// The package documentation names the sentinel that a Session and an
// Identity which no constructor returned report as an argument, wherever
// they are used. Such an Identity given to every function that takes one,
// and such a Session given to record.NewChannel, return the error the
// sentence names and none of the other sentinels; such an Identity as a
// receiver reports what a scrubbed one does.
func TestUnconstructedValuesReportTheSentinelThePackageDocumentationNames(t *testing.T) {
	text := foldedPackageDocumentation(t)
	found := regexp.MustCompile(`As an argument, such a Session reports (\w+) and such an Identity reports (\w+), wherever it is used\.`).FindAllStringSubmatch(text, -1)
	if len(found) != 1 {
		t.Fatalf("doc.go has %d sentences that name the sentinel of an unconstructed argument, want one", len(found))
	}
	scrubbed := regexp.MustCompile(`A value whose key material was scrubbed reports its own sentinel instead: (\w+) for Identity`).FindStringSubmatch(text)
	if scrubbed == nil {
		t.Fatal("doc.go has no sentence that names the sentinel of a scrubbed Identity")
	}
	sentinels := map[string]error{
		"ErrZeroed": ake.ErrZeroed, "ErrSessionClosed": ake.ErrSessionClosed, "ErrClosed": record.ErrClosed, "ErrUsage": ake.ErrUsage,
	}
	named := func(name string) error {
		t.Helper()
		sentinel, known := sentinels[name]
		if !known {
			t.Fatalf("doc.go names %s, which this test does not know", name)
		}
		return sentinel
	}
	sessions, identities, receivers := named(found[0][1]), named(found[0][2]), named(scrubbed[1])
	check := func(what string, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want an error matching %v as doc.go says", what, err, want)
		}
		for name, other := range sentinels {
			if other != want && errors.Is(err, other) {
				t.Errorf("%s: %v, which also matches %s", what, err, name)
			}
		}
	}

	now := time.Unix(1_800_000_000, 0).UTC()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "unconstructed-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	otks, err := bob.NewOneTimePreKeys(spk, 3)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: "unconstructed-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now, MaxAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	verified := func(otk *ake.OneTimePreKeyPair) *ake.VerifiedOneTimePreKey {
		t.Helper()
		public := otk.Public()
		v, err := public.Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	initiate := ake.InitiateOptions{InitiatorID: "alice", AppInfo: "unconstructed-v1"}
	_, msg, err := ake.Initiate(alice, peer, verified(otks[0]), initiate)
	if err != nil {
		t.Fatal(err)
	}
	env, err := ake.SealEnvelope(alice, peer, verified(otks[1]), initiate, []byte("sealed"), nil)
	if err != nil {
		t.Fatal(err)
	}
	store := &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otks[0].ID(): otks[0], otks[1].ID(): otks[1]},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	accept := ake.AcceptOptions{ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: "unconstructed-v1"}
	ctx := context.Background()

	_, err = ake.NewBundle(new(ake.Identity), spk)
	check("NewBundle with an unconstructed Identity", err, identities)
	_, _, err = ake.Initiate(new(ake.Identity), peer, verified(otks[2]), initiate)
	check("Initiate with an unconstructed Identity", err, identities)
	_, err = ake.SealEnvelope(new(ake.Identity), peer, verified(otks[2]), initiate, []byte("sealed"), nil)
	check("SealEnvelope with an unconstructed Identity", err, identities)
	_, err = ake.Accept(ctx, new(ake.Identity), spk, store, msg, accept)
	check("Accept with an unconstructed Identity", err, identities)
	_, err = ake.OpenEnvelope(ctx, new(ake.Identity), spk, store, env, accept, nil)
	check("OpenEnvelope with an unconstructed Identity", err, identities)
	_, err = new(ake.Identity).Private()
	check("Private of an unconstructed Identity", err, receivers)
	_, err = record.NewChannel(new(ake.Session), record.ChannelOptions{})
	check("record.NewChannel with an unconstructed Session", err, sessions)

	// The refusals consumed nothing: the genuine message is accepted.
	pending, err := ake.Accept(ctx, bob, spk, store, msg, accept)
	if err != nil {
		t.Fatalf("the genuine message after the refusals: %v", err)
	}
	pending.Zero()
}

// The package documentation names the one method for which a nil receiver
// is not misuse: Close on a nil prekey.Manager, which returns nil, as the
// prekey documentation says. That call returns nil, and the prekey
// documentation says it is a no-op.
func TestNilManagerCloseIsTheExceptionThePackageDocumentationNames(t *testing.T) {
	found := regexp.MustCompile(`The one exception is prekey\.(\w+)\.(\w+), which returns nil for a nil (\w+), `+
		`as the prekey documentation says: closing nothing is not misuse\.`).FindAllStringSubmatch(foldedPackageDocumentation(t), -1)
	if len(found) != 1 {
		t.Fatalf("doc.go has %d sentences that name the exception for a nil receiver, want one", len(found))
	}
	if named := strings.Join(found[0][1:], " "); named != "Manager Close Manager" {
		t.Errorf("doc.go names the exception for a nil receiver as %s, and it is Close of a nil Manager", named)
	}
	if err := (*prekey.Manager)(nil).Close(); err != nil {
		t.Errorf("Close on a nil prekey.Manager = %v, want nil as doc.go says", err)
	}
	if !strings.Contains(foldedComments(t, "prekey/doc.go"), "Close on a nil Manager is a no-op") {
		t.Error("doc.go says the prekey documentation calls Close on a nil Manager no misuse, and prekey/doc.go does not say it is a no-op")
	}
}
