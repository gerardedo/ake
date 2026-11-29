// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// zeroRandomReader stands for the weakest reader a program could install in
// crypto/rand.Reader: it fills every request with zero bytes.
type zeroRandomReader struct{}

func (zeroRandomReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestStatementRandomSourceRecognizesOnlyGoDefault(t *testing.T) {
	if !isGoDefaultRandomReader(rand.Reader) {
		t.Fatalf("Go %s default crypto/rand.Reader has an unrecognized concrete type %T", runtime.Version(), rand.Reader)
	}
	if isGoDefaultRandomReader(zeroRandomReader{}) {
		t.Fatal("a caller-defined crypto/rand.Reader was recognized as Go's default")
	}
}

// The raw all-zero X25519 draw is a valid input to crypto/ecdh after its
// internal clamping, but ake's persisted prekey forms reserve that encoding
// for an erased scalar. Generation therefore refuses it rather than producing
// a key that cannot be restored.
func TestAllZeroRawX25519DrawIsRefusedDuringGeneration(t *testing.T) {
	const helper = "AKE_TEST_ZERO_X25519_DRAW"
	if os.Getenv(helper) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAllZeroRawX25519DrawIsRefusedDuringGeneration$", "-test.count=1")
		cmd.Env = make([]string, 0, len(os.Environ())+2)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "GODEBUG=") && !strings.HasPrefix(entry, helper+"=") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, "GODEBUG=cryptocustomrand=1", helper+"=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("zero-draw helper: %v\n%s", err, output)
		}
		return
	}

	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	params := SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0)}
	spk, err := id.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()

	previous := rand.Reader
	rand.Reader = zeroRandomReader{}
	defer func() { rand.Reader = previous }()
	if generated, err := id.NewSignedPreKey(params); !errors.Is(err, ErrInvalidKey) || generated != nil {
		if generated != nil {
			generated.Zero()
		}
		t.Fatalf("NewSignedPreKey with repeated all-zero draws = %v, %v; want nil, ErrInvalidKey", generated, err)
	}
	if generated, err := id.NewOneTimePreKeys(spk, 1); !errors.Is(err, ErrInvalidKey) || generated != nil {
		zeroOneTimePreKeys(generated)
		t.Fatalf("NewOneTimePreKeys with repeated all-zero draws = %d keys, %v; want nil, ErrInvalidKey", len(generated), err)
	}
	if generated, err := PrepareStatementKey(id, StatementKeyParams{
		Context: "zero-random-v1",
		Scope:   "statements",
	}, newMemoryStatementBackend()); !errors.Is(err, ErrInvalidKey) || generated != nil {
		if generated != nil {
			generated.Zero()
		}
		t.Fatalf("PrepareStatementKey with repeated all-zero draws = %v, %v; want nil, ErrInvalidKey", generated, err)
	}
}

// fillRandomReader fills each request with an independently recognizable
// sequence and records exactly what it returned. The test below therefore
// derives neither expected key component from the component under test.
type fillRandomReader struct {
	next  byte
	draws [][]byte
}

func (r *fillRandomReader) Read(p []byte) (int, error) {
	r.next++
	if r.next == 0 {
		r.next = 1
	}
	for i := range p {
		p[i] = r.next + byte(17*i)
	}
	r.draws = append(r.draws, bytes.Clone(p))
	return len(p), nil
}

// With GODEBUG=cryptocustomrand=1, crypto/ed25519 and crypto/ecdh read
// crypto/rand.Reader, so a reader that records a different sequence for each
// call shows where each identity component came from. The Ed25519 seed must
// equal one complete recorded draw, and the X25519 scalar must equal the
// clamped bytes of another complete draw.
func TestIdentityX25519ScalarIsTheClampedBytesOfItsOwnDraw(t *testing.T) {
	const helper = "AKE_TEST_X25519_OWN_DRAW"
	if os.Getenv(helper) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestIdentityX25519ScalarIsTheClampedBytesOfItsOwnDraw$", "-test.count=1", "-test.v")
		cmd.Env = make([]string, 0, len(os.Environ())+2)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "GODEBUG=") && !strings.HasPrefix(entry, helper+"=") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, "GODEBUG=cryptocustomrand=1", helper+"=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("own-draw helper: %v\n%s", err, output)
		}
		t.Logf("own-draw helper:\n%s", output)
		return
	}
	previous := rand.Reader
	probe := new(fillRandomReader)
	rand.Reader = probe
	defer func() { rand.Reader = previous }()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Zero()
	private, err := id.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer private.Zero()
	seed, scalar := private[32:64], private[64:]
	seedDraw, scalarDraw := -1, -1
	for i, draw := range probe.draws {
		if bytes.Equal(seed, draw) {
			seedDraw = i
		}
		candidate := bytes.Clone(draw)
		if len(candidate) == 32 {
			candidate[0] &= 248
			candidate[31] &= 127
			candidate[31] |= 64
			if bytes.Equal(scalar, candidate) {
				scalarDraw = i
			}
		}
		clear(candidate)
	}
	if seedDraw < 0 {
		t.Fatalf("the Ed25519 seed %x does not equal any complete draw", seed)
	}
	if scalarDraw < 0 {
		t.Fatalf("the X25519 identity scalar %x is not the clamped bytes of any complete draw", scalar)
	}
	if scalarDraw == seedDraw {
		t.Fatalf("the Ed25519 seed and X25519 scalar came from the same draw %d", seedDraw)
	}
	t.Logf("Ed25519 seed from draw %d, X25519 scalar from draw %d", seedDraw, scalarDraw)
}

// A reader assigned to crypto/rand.Reader once the package is initialised
// is not followed: the keys and nonces come from Go's cryptographic module,
// and the identifiers from the reader the package took at initialisation,
// so with a zero-filled one installed, nonces, keys and identifiers are
// still fresh.
func TestAssignedRandReaderIsNotFollowed(t *testing.T) {
	previous := rand.Reader
	rand.Reader = zeroRandomReader{}
	defer func() { rand.Reader = previous }()

	first, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if first.Public() == second.Public() {
		t.Fatal("two generated identities are the same key")
	}

	params := SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0)}
	spk, err := second.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	otherSPK, err := second.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	spkPublic, _ := spk.Public()
	otherSPKPublic, _ := otherSPK.Public()
	if spkPublic == otherSPKPublic {
		t.Fatal("two generated signed prekeys are the same key")
	}

	// A batch refuses a repeated identifier, so one batch of two shows two
	// identifiers; two batches of one show it across calls.
	batch, err := second.NewOneTimePreKeys(spk, 2)
	if err != nil {
		t.Fatalf("a batch of two one-time prekeys: %v", err)
	}
	single, err := second.NewOneTimePreKeys(spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	keys := append(batch, single...)
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			a, b := keys[i].Public(), keys[j].Public()
			if a.ID == b.ID {
				t.Fatalf("one-time prekeys %d and %d have the same identifier", i, j)
			}
			if a.X25519 == b.X25519 {
				t.Fatalf("one-time prekeys %d and %d have the same X25519 key", i, j)
			}
			if a.MLKEM == b.MLKEM {
				t.Fatalf("one-time prekeys %d and %d have the same ML-KEM key", i, j)
			}
		}
	}

	bundle, err := NewBundle(second, spk)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := bundle.Verify(VerifyOptions{
		Context: params.Context, ExpectedPartyID: params.PartyID, ExpectedIdentity: second.Public(),
		Now: params.Timestamp.Add(time.Second), MaxAge: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	var sessions []*Session
	var messages []*InitialMessage
	for _, key := range keys[:2] {
		record := key.Public()
		verified, err := record.Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		session, message, err := Initiate(first, peer, verified, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Zero()
		sessions, messages = append(sessions, session), append(messages, message)
	}
	if messages[0].EphemeralKey == messages[1].EphemeralKey {
		t.Fatal("two handshakes have the same ephemeral key")
	}

	// Two records under one key: a repeated nonce here is the failure that
	// gives up the plaintexts and the authentication key.
	nonce, _, err := sessions[0].Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	otherNonce, _, err := sessions[0].Seal([]byte("second"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(nonce, otherNonce) {
		t.Fatal("two Session.Seal nonces under one key are equal")
	}
	if bytes.Equal(nonce, make([]byte, len(nonce))) || bytes.Equal(otherNonce, make([]byte, len(otherNonce))) {
		t.Fatal("a Session.Seal nonce came from the assigned reader's bytes")
	}
}
