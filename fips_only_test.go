// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"bytes"
	"context"
	"crypto/fips140"
	"errors"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// fipsOnlyCopy names the environment variable that marks a copy of the
// test binary that TestPackageRunsInFIPS140OnlyMode runs.
const fipsOnlyCopy = "AKE_TEST_FIPS140_ONLY_COPY"

// The lines of the FIPS 140-only test: fipsOnlyRefused is what its copy
// fails with where fips140.Enforced() reports false, fipsOnlyEnforced what
// the copy logs as the last statement of the test function, which it
// reaches only where that check passed, no return or t.Fatal stopped the
// function before it, and fipsExercises.require found that each exercise
// reached its call of done as often as the test requires (an early return
// elsewhere, in a closure of the test function, in a helper an exercise
// calls or after done, is not seen), and fipsOnlyHeld, which names this
// package, what the test logs once both of its copies did as
// runFIPSOnlyCopies requires. The ci steps that run the FIPS 140-only tests
// require exactly one line that ends in fipsOnlyHeld for each package that
// has such a test.
const (
	fipsOnlyRefused  = "GODEBUG=fips140=only did not enforce FIPS 140-only mode"
	fipsOnlyEnforced = "fips140.Enforced() reported true in this copy, and the copy ran to its end"
	fipsOnlyHeld     = "FIPS 140-only mode held in edo.dev/ake: enforced in one copy, refused in a copy with fips140=on"
)

// runFIPSOnlyCopies runs the test name in two copies of the test binary,
// each marked by the environment variable copyVar. The copy run with
// GODEBUG=fips140=only reports no "--- SKIP: " line, so neither the test
// nor a subtest of it skipped, passes, and logs fipsOnlyEnforced, which the
// copy's test function logs as its last statement, after its check and its
// exercises: a copy whose test function returns or stops before that logs
// no such line, and the test fails. The copy run with GODEBUG=fips140=on, a
// FIPS mode that is enabled and refuses nothing, fails with fipsOnlyRefused,
// the message of the copy's Enforced check, and logs no fipsOnlyEnforced,
// so that check is what stops a copy in which the mode is not enforced. The
// test logs fipsOnlyHeld only where the control failed at that check, and
// fails otherwise: a control that is not run, or that fails at another
// check, as a copy run without FIPS mode fails at the Enabled check, leaves
// the package without the line the ci steps require.
func runFIPSOnlyCopies(t *testing.T, name, copyVar string) {
	t.Helper()
	run := func(godebug string) (string, error) {
		copied := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.v")
		copied.Env = append(os.Environ(), godebug, copyVar+"=1")
		output, err := copied.CombinedOutput()
		return string(output), err
	}
	output, err := run("GODEBUG=fips140=only")
	var skipped []string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "--- SKIP: ") {
			skipped = append(skipped, strings.TrimSpace(line))
		}
	}
	if len(skipped) > 0 {
		t.Fatalf("the copy of the test in FIPS 140-only mode skipped: %s\n%s", strings.Join(skipped, "; "), output)
	}
	if err != nil || !strings.Contains(output, "--- PASS: "+name) || !strings.Contains(output, fipsOnlyEnforced) {
		t.Fatalf("the copy of the test in FIPS 140-only mode did not pass after logging %q: %v\n%s", fipsOnlyEnforced, err, output)
	}
	output, err = run("GODEBUG=fips140=on")
	if err != nil && strings.Contains(output, fipsOnlyRefused) && !strings.Contains(output, fipsOnlyEnforced) {
		t.Log(fipsOnlyHeld)
		return
	}
	t.Fatalf("the copy of the test in FIPS 140 mode without enforcement did not fail with %q: %v\n%s", fipsOnlyRefused, err, output)
}

// The package runs in FIPS 140-only mode through its exported API alone:
// NewIdentity, NewSignedPreKey and NewOneTimePreKeys make keys, a handshake
// completes with each party in each role, the two Sessions of each exchange
// records both ways, an Envelope is sealed, encoded, decoded and opened,
// and the two restore functions restore a signed prekey and a one-time
// prekey from what their pairs return, which then serve a handshake; the two
// identities sign an in-band rekey offer and answer, which verify. The
// mode is set when a process starts, so the test runs a copy of itself with
// GODEBUG=fips140=only and checks the calls there. The exercises fipsParty,
// fipsVerifiedBundle and fipsHandshake each call done as their last
// statement before they return, and the copy requires each call of them to
// have reached it; it then logs fipsOnlyEnforced as its last statement,
// after its check found the mode enforced. runFIPSOnlyCopies holds only
// that this copy skips nothing, passes and logs that line, and that a copy
// run with GODEBUG=fips140=on fails at the check.
func TestPackageRunsInFIPS140OnlyMode(t *testing.T) {
	if os.Getenv(fipsOnlyCopy) == "" {
		runFIPSOnlyCopies(t, "TestPackageRunsInFIPS140OnlyMode", fipsOnlyCopy)
		return
	}
	if !fips140.Enabled() {
		t.Fatal("GODEBUG=fips140=only did not set FIPS 140 mode")
	}
	// Enabled alone holds for fips140=on as well, which refuses nothing:
	// the copy has to run where the mode is enforced.
	if !fips140.Enforced() {
		t.Fatal(fipsOnlyRefused)
	}
	exercises := fipsExercises{}
	now := time.Unix(1_800_000_000, 0).UTC()
	alice := fipsParty(t, exercises, "alice", now)
	bob := fipsParty(t, exercises, "bob", now)

	// A handshake each way, each confirmed by records both ways.
	fipsHandshake(t, exercises, alice, bob, now, bob.otks[0], bob.spk)
	fipsHandshake(t, exercises, bob, alice, now, alice.otks[0], alice.spk)

	// An Envelope from Alice to Bob, through its encoding.
	peer := fipsVerifiedBundle(t, exercises, bob, bob.spk, now)
	record := bob.otks[1].Public()
	otk, err := record.Verify(peer)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := ake.SealEnvelope(alice.id, peer, otk,
		ake.InitiateOptions{InitiatorID: alice.name, AppInfo: "fips-notices-v1"}, []byte("one message"), []byte("queue"))
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	wire, err := envelope.Marshal()
	if err != nil {
		t.Fatalf("Envelope.Marshal: %v", err)
	}
	received, err := ake.UnmarshalEnvelope(wire)
	if err != nil {
		t.Fatalf("UnmarshalEnvelope: %v", err)
	}
	opened, err := ake.OpenEnvelope(context.Background(), bob.id, bob.spk, fipsStore(bob.otks[1]), received, ake.AcceptOptions{
		ExpectedInitiatorID: alice.name, ExpectedIdentity: alice.id.Public(), ExpectedAppInfo: received.AppInfo(),
	}, []byte("queue"))
	if err != nil || string(opened) != "one message" {
		t.Fatalf("OpenEnvelope = %q, %v", opened, err)
	}

	// Bob's signed prekey and his third one-time prekey, restored from what
	// their pairs return, serve a handshake from Alice.
	spkPrivate, err := bob.spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(spkPrivate[:])
	spkPublic, spkSignature := bob.spk.Public()
	restoredSPK, err := bob.id.SignedPreKeyFromPrivate(ake.SignedPreKeyRestoreParams{
		SignParams: bob.params, ExpectedX25519Public: spkPublic, X25519Private: spkPrivate,
		Signature: spkSignature, ExpectedID: bob.spk.ID(),
	})
	if err != nil {
		t.Fatalf("SignedPreKeyFromPrivate: %v", err)
	}
	defer restoredSPK.Zero()
	public := bob.otks[2].Public()
	otkX25519, otkSeed, err := bob.otks[2].Private()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otkX25519[:])
	defer clear(otkSeed)
	restoredOTK, err := bob.id.OneTimePreKeyFromPrivate(ake.OneTimePreKeyRestoreParams{
		SignParams: bob.params, SignedPreKeyPublic: spkPublic, ID: public.ID,
		ExpectedX25519Public: public.X25519, ExpectedMLKEMPublic: public.MLKEM,
		X25519Private: otkX25519, MLKEMSeed: otkSeed, Signature: public.Signature,
	})
	if err != nil {
		t.Fatalf("OneTimePreKeyFromPrivate: %v", err)
	}
	fipsHandshake(t, exercises, alice, bob, now, restoredOTK, restoredSPK)
	fipsStatementRefusal(t, exercises)
	fipsStatementWorkerBoundary(t, exercises)
	fipsInbandSignatures(t, exercises, alice, bob)
	exercises.require(t, map[string]int{"fipsParty": 2, "fipsVerifiedBundle": 4, "fipsHandshake": 3, "fipsStatementRefusal": 1, "fipsStatementWorkerBoundary": 1, "fipsInbandSignatures": 1})
	// Logged last, so that the line says the test function reached its end.
	t.Log(fipsOnlyEnforced)
}

// fipsStatementRefusal checks every public statement-signature entry point
// that performs cryptography. The software XMSS implementation is not an
// approved SP 800-208 service, so each operation must refuse before it
// validates or uses any caller-supplied object.
func fipsStatementRefusal(t *testing.T, exercises fipsExercises) {
	t.Helper()
	want := ake.ErrStatementUnavailable
	checks := []struct {
		name string
		call func() error
	}{
		{"PrepareStatementKey", func() error { _, err := ake.PrepareStatementKey(nil, ake.StatementKeyParams{}, nil); return err }},
		{"VerifyStatementKey", func() error { _, err := ake.VerifyStatementKey(nil, ake.PublicIdentity{}, "", ""); return err }},
		{"VerifyPinnedStatementKey", func() error { _, err := ake.VerifyPinnedStatementKey(nil, ake.StatementKeyPin{}); return err }},
		{"RestoreStatementSigner", func() error { _, err := ake.RestoreStatementSigner(nil, nil); return err }},
		{"SignStatement", func() error {
			_, err := (*ake.StatementSigner)(nil).SignStatement(context.Background(), ake.StatementOperationID{}, nil)
			return err
		}},
		{"SignStatementSuccessor", func() error {
			_, err := (*ake.StatementSigner)(nil).SignStatementSuccessor(context.Background(), ake.StatementOperationID{}, nil)
			return err
		}},
		{"VerifyStatement", func() error { _, err := ake.VerifyStatement(nil, nil, nil); return err }},
		{"VerifyStatementSuccessor", func() error { _, err := ake.VerifyStatementSuccessor(nil, nil, nil); return err }},
	}
	for _, check := range checks {
		if err := check.call(); !errors.Is(err, want) {
			t.Errorf("%s = %v, want ErrStatementUnavailable", check.name, err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
	exercises.done("fipsStatementRefusal")
}

type fipsStatementJob struct {
	ctx       context.Context
	key       ake.StatementKeyID
	operation ake.StatementOperationID
	request   ake.StatementDigest
	update    ake.StatementStateUpdate
	result    chan fipsStatementResult
}

type fipsStatementResult struct {
	receipt []byte
	err     error
}

type fipsStatementWorkerBackend struct {
	*exampleStatementBackend
	jobs chan fipsStatementJob
}

func newFIPSStatementWorkerBackend() *fipsStatementWorkerBackend {
	b := &fipsStatementWorkerBackend{
		exampleStatementBackend: newExampleStatementBackend(),
		jobs:                    make(chan fipsStatementJob),
	}
	go func() {
		for job := range b.jobs {
			receipt, err := b.exampleStatementBackend.Transact(job.ctx, job.key, job.operation, job.request, job.update)
			job.result <- fipsStatementResult{receipt: receipt, err: err}
		}
	}()
	return b
}

func (b *fipsStatementWorkerBackend) Transact(ctx context.Context, key ake.StatementKeyID, operation ake.StatementOperationID, request ake.StatementDigest, update ake.StatementStateUpdate) ([]byte, error) {
	result := make(chan fipsStatementResult, 1)
	b.jobs <- fipsStatementJob{ctx: ctx, key: key, operation: operation, request: request, update: update, result: result}
	got := <-result
	return got.receipt, got.err
}

// fipsStatementWorkerBoundary proves that the update callback checks the
// enforcement state of the goroutine that actually handles private state.
// The worker is created before the caller enters WithoutEnforcement, so it
// remains enforced while the caller explicitly disables enforcement.
func fipsStatementWorkerBoundary(t *testing.T, exercises fipsExercises) {
	t.Helper()
	backend := newFIPSStatementWorkerBackend()
	defer close(backend.jobs)
	var identity *ake.Identity
	var provisioning *ake.StatementProvisioning
	var signer *ake.StatementSigner
	var signErr error
	fips140.WithoutEnforcement(func() {
		var err error
		identity, err = ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		provisioning, err = ake.PrepareStatementKey(identity, ake.StatementKeyParams{Context: "fips-worker-v1", Scope: "statements"}, backend)
		if err != nil {
			t.Fatal(err)
		}
		signer, err = provisioning.Publish(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, signErr = signer.SignStatement(context.Background(), exampleStatementOperationID(99), []byte("must not reach XMSS under enforcement"))
	})
	defer identity.Zero()
	defer provisioning.Zero()
	defer signer.Close()
	if !errors.Is(signErr, ake.ErrStatementUnavailable) {
		t.Fatalf("statement update on an enforced worker = %v, want ErrStatementUnavailable", signErr)
	}
	exercises.done("fipsStatementWorkerBoundary")
}

// fipsInbandSignatures has the initiator sign an in-band rekey offer and the
// responder its answer, as a record channel's signers do, and verifies each
// through the seam package record uses: both composite signatures run under
// enforcement, as the handshake's do, and a changed signature is refused.
func fipsInbandSignatures(t *testing.T, exercises fipsExercises, initiator, responder *fipsPeer) {
	t.Helper()
	var binding ake.SessionBinding
	for i := range binding {
		binding[i] = byte(i + 1)
	}
	instance := bytes.Repeat([]byte{0x5e}, 32)
	offer := bytes.Repeat([]byte{0x01}, 1608)
	answer := append(bytes.Clone(offer[:8]), bytes.Repeat([]byte{0x02}, 1600)...)
	sigO, err := initiator.id.SignInbandOffer(context.Background(), binding, instance, offer)
	if err != nil {
		t.Fatalf("SignInbandOffer: %v", err)
	}
	sigA, err := responder.id.SignInbandAnswer(context.Background(), binding, instance, offer, answer)
	if err != nil {
		t.Fatalf("SignInbandAnswer: %v", err)
	}
	initiatorPublic, responderPublic := initiator.id.Public(), responder.id.Public()
	if !linkseam.VerifyInbandOffer(initiatorPublic[:], binding, [32]byte(instance), offer, sigO) {
		t.Fatal("the offer signature does not verify")
	}
	if !linkseam.VerifyInbandAnswer(responderPublic[:], binding, [32]byte(instance), offer, answer, sigA) {
		t.Fatal("the answer signature does not verify")
	}
	sigO[0] ^= 1
	if linkseam.VerifyInbandOffer(initiatorPublic[:], binding, [32]byte(instance), offer, sigO) {
		t.Fatal("a changed offer signature verifies")
	}
	exercises.done("fipsInbandSignatures")
}

// fipsExercises counts, by name, how often each exercise of a FIPS 140-only
// copy reached its call of done. An exercise is a function of this file
// that calls done, after its last cryptographic call, as its last statement
// before it returns. done records only that the exercise reached that call:
// an early return in a helper the exercise calls, or in code after done, is
// not seen.
type fipsExercises map[string]int

// done records that the exercise name reached its call of done.
func (e fipsExercises) done(name string) { e[name]++ }

// require fails the test, naming each exercise that reached its call of
// done other than as often as want gives, and each that reached it and is
// not in want.
func (e fipsExercises) require(t *testing.T, want map[string]int) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if e[name] != want[name] {
			t.Errorf("the exercise %s reached its call of done %d times, want %d", name, e[name], want[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(e)) {
		if _, ok := want[name]; !ok {
			t.Errorf("the exercise %s reached its call of done %d times and is not in want", name, e[name])
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

// fipsPeer is one party of TestPackageRunsInFIPS140OnlyMode: an identity,
// a signed prekey and three one-time prekeys under it.
type fipsPeer struct {
	name   string
	id     *ake.Identity
	params ake.SignParams
	spk    *ake.SignedPreKeyPair
	otks   []*ake.OneTimePreKeyPair
}

// fipsParty makes a party's keys and scrubs them when the test ends.
func fipsParty(t *testing.T, exercises fipsExercises, name string, now time.Time) *fipsPeer {
	t.Helper()
	id, err := ake.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	t.Cleanup(id.Zero)
	params := ake.SignParams{Context: "fips-spk-v1", PartyID: name, Timestamp: now}
	spk, err := id.NewSignedPreKey(params)
	if err != nil {
		t.Fatalf("NewSignedPreKey: %v", err)
	}
	t.Cleanup(spk.Zero)
	otks, err := id.NewOneTimePreKeys(spk, 3)
	if err != nil {
		t.Fatalf("NewOneTimePreKeys: %v", err)
	}
	for _, otk := range otks {
		t.Cleanup(otk.Zero)
	}
	exercises.done("fipsParty")
	return &fipsPeer{name: name, id: id, params: params, spk: spk, otks: otks}
}

// fipsVerifiedBundle publishes the bundle of to with spk and verifies it as
// a peer of to would.
func fipsVerifiedBundle(t *testing.T, exercises fipsExercises, to *fipsPeer, spk *ake.SignedPreKeyPair, now time.Time) *ake.VerifiedBundle {
	t.Helper()
	bundle, err := ake.NewBundle(to.id, spk)
	if err != nil {
		t.Fatalf("NewBundle: %v", err)
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context: to.params.Context, ExpectedPartyID: to.name, ExpectedIdentity: to.id.Public(),
		Now: now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatalf("Bundle.Verify: %v", err)
	}
	exercises.done("fipsVerifiedBundle")
	return verified
}

// fipsStore is a store that holds one one-time prekey.
func fipsStore(otk *ake.OneTimePreKeyPair) *exampleStore {
	return &exampleStore{
		keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{otk.ID(): otk},
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
}

// fipsHandshake runs a handshake from initiator to responder over the
// responder's one-time prekey otk under spk, and exchanges records between
// the two Sessions both ways.
func fipsHandshake(t *testing.T, exercises fipsExercises, initiator, responder *fipsPeer, now time.Time, otk *ake.OneTimePreKeyPair, spk *ake.SignedPreKeyPair) {
	t.Helper()
	peer := fipsVerifiedBundle(t, exercises, responder, spk, now)
	record := otk.Public()
	verifiedOTK, err := record.Verify(peer)
	if err != nil {
		t.Fatalf("OneTimePreKey.Verify: %v", err)
	}
	appInfo := "fips-" + initiator.name + "-v1"
	sender, message, err := ake.Initiate(initiator.id, peer, verifiedOTK, ake.InitiateOptions{InitiatorID: initiator.name, AppInfo: appInfo})
	if err != nil {
		t.Fatalf("Initiate from %s: %v", initiator.name, err)
	}
	defer sender.Zero()
	wire, err := message.Marshal()
	if err != nil {
		t.Fatalf("InitialMessage.Marshal: %v", err)
	}
	received, err := ake.UnmarshalInitialMessage(wire)
	if err != nil {
		t.Fatalf("UnmarshalInitialMessage: %v", err)
	}
	pending, err := ake.Accept(context.Background(), responder.id, spk, fipsStore(otk), received, ake.AcceptOptions{
		ExpectedInitiatorID: initiator.name, ExpectedIdentity: initiator.id.Public(), ExpectedAppInfo: appInfo,
	})
	if err != nil {
		t.Fatalf("Accept by %s: %v", responder.name, err)
	}
	defer pending.Zero()
	nonce, ciphertext, err := sender.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatalf("Session.Seal: %v", err)
	}
	receiver, opened, err := pending.Open(nonce, ciphertext, nil)
	if err != nil || !bytes.Equal(opened, []byte("first")) {
		t.Fatalf("PendingSession.Open = %q, %v", opened, err)
	}
	defer receiver.Zero()
	nonce, ciphertext, err = receiver.Seal([]byte("reply"), []byte("aad"))
	if err != nil {
		t.Fatalf("Session.Seal: %v", err)
	}
	if opened, err := sender.Open(nonce, ciphertext, []byte("aad")); err != nil || !bytes.Equal(opened, []byte("reply")) {
		t.Fatalf("Session.Open = %q, %v", opened, err)
	}
	exercises.done("fipsHandshake")
}
