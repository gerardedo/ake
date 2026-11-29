// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// randomProbeReader is a package whose initialisation puts a deterministic
// reader in crypto/rand.Reader: each read continues one counting sequence of
// bytes, so two runs of a program read the same bytes. Packages are
// initialised in the order of their import paths, each once the packages it
// imports are, and this one imports nothing that package ake does not, so
// its path, which sorts before edo.dev/ake, makes it initialised first.
const randomProbeReader = `package reader

import (
	"crypto/rand"
	"sync"
)

type counting struct {
	mu    sync.Mutex
	next  byte
	total int
}

func (c *counting) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range p {
		p[i] = c.next
		c.next++
	}
	c.total += len(p)
	return len(p), nil
}

var installed = &counting{}

func init() { rand.Reader = installed }

// Count returns how many bytes the reader has given.
func Count() int {
	installed.mu.Lock()
	defer installed.mu.Unlock()
	return installed.total
}
`

// randomProbeMain makes two identities, a signed prekey and two one-time
// prekeys, starts a handshake and seals two records on its Session, seals an
// Envelope, and prints each value that is drawn at random, and the private
// halves of the keys it can read, one name=value line each. With
// PROBE_KEYS=1 it generates one identity and one signed prekey under a
// fixed identity, and prints for each how many bytes of the reader the
// generation took, and the private key or the error.
const randomProbeMain = `package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"time"

	"a.example/probe/reader"
	"edo.dev/ake"
)

func main() {
	probe := run
	if os.Getenv("PROBE_KEYS") == "1" {
		probe = keys
	}
	if os.Getenv("PROBE_STATEMENT") == "1" {
		probe = statement
	}
	if err := probe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type statementBackend struct{}

func (statementBackend) Stage(context.Context, ake.StatementKeyID, ake.StatementCreationID, ake.StatementPrivateState) error { return nil }
func (statementBackend) Activate(context.Context, ake.StatementKeyID, ake.StatementCreationID) error { return nil }
func (statementBackend) Discard(context.Context, ake.StatementKeyID, ake.StatementCreationID) error { return nil }
func (statementBackend) Transact(context.Context, ake.StatementKeyID, ake.StatementOperationID, ake.StatementDigest, ake.StatementStateUpdate) ([]byte, error) { return nil, nil }
func (statementBackend) Retire(context.Context, ake.StatementKeyID) error { return nil }

func statement() error {
	id, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	defer id.Zero()
	before := reader.Count()
	provisioning, err := ake.PrepareStatementKey(id, ake.StatementKeyParams{Context: "probe-statement-v1", Scope: "statements"}, statementBackend{})
	fmt.Printf("statement read=%d\n", reader.Count()-before)
	if provisioning != nil {
		provisioning.Zero()
	}
	if err == nil {
		fmt.Printf("statement error=none\n")
	} else {
		fmt.Printf("statement error=%v\n", err)
	}
	return nil
}

func keys() error {
	fmt.Printf("go=%s\n", runtime.Version())
	before := reader.Count()
	id, err := ake.NewIdentity()
	fmt.Printf("identity read=%d\n", reader.Count()-before)
	if err != nil {
		fmt.Printf("identity error=%v\n", err)
	} else {
		private, err := id.Private()
		if err != nil {
			return err
		}
		fmt.Printf("identity ML-DSA seed=%x\n", private[:32])
		fmt.Printf("identity Ed25519 seed=%x\n", private[32:64])
		fmt.Printf("identity X25519 scalar=%x\n", private[64:96])
	}
	if id == nil {
		private, err := hex.DecodeString(os.Getenv("PROBE_IDENTITY_PRIVATE"))
		if err != nil {
			return err
		}
		publicBytes, err := hex.DecodeString(os.Getenv("PROBE_IDENTITY_PUBLIC"))
		if err != nil || len(publicBytes) != len(ake.PublicIdentity{}) {
			return fmt.Errorf("invalid probe identity public value")
		}
		var public ake.PublicIdentity
		copy(public[:], publicBytes)
		id, err = ake.IdentityFromPrivate(private, public)
		if err != nil {
			return err
		}
	}
	before = reader.Count()
	spk, err := id.NewSignedPreKey(ake.SignParams{Context: "probe-spk-v1", PartyID: "bob", Timestamp: time.Unix(1_800_000_000, 0)})
	fmt.Printf("signed prekey read=%d\n", reader.Count()-before)
	if err != nil {
		return err
	}
	scalar, err := spk.Private()
	if err != nil {
		return err
	}
	fmt.Printf("signed prekey scalar=%x\n", scalar[:])
	return nil
}

func run() error {
	now := time.Unix(1_800_000_000, 0).UTC()
	alice, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	bob, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	spk, err := bob.NewSignedPreKey(ake.SignParams{Context: "probe-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		return err
	}
	otks, err := bob.NewOneTimePreKeys(spk, 2)
	if err != nil {
		return err
	}
	bundle, err := ake.NewBundle(bob, spk)
	if err != nil {
		return err
	}
	peer, err := bundle.Verify(ake.VerifyOptions{
		Context: "probe-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(), Now: now, MaxAge: time.Hour,
	})
	if err != nil {
		return err
	}
	first, second := otks[0].Public(), otks[1].Public()
	otk, err := first.Verify(peer)
	if err != nil {
		return err
	}
	session, msg, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "probe-session-v1"})
	if err != nil {
		return err
	}
	defer session.Zero()
	nonce1, _, err := session.Seal([]byte("one"), nil)
	if err != nil {
		return err
	}
	nonce2, _, err := session.Seal([]byte("two"), nil)
	if err != nil {
		return err
	}
	otk2, err := second.Verify(peer)
	if err != nil {
		return err
	}
	envelope, err := ake.SealEnvelope(alice, peer, otk2, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "probe-envelope-v1"}, []byte("m"), nil)
	if err != nil {
		return err
	}
	spkPublic, _ := spk.Public()
	alicePrivate, err := alice.Private()
	if err != nil {
		return err
	}
	bobPrivate, err := bob.Private()
	if err != nil {
		return err
	}
	spkPrivate, err := spk.Private()
	if err != nil {
		return err
	}
	otkPrivate, _, err := otks[0].Private()
	if err != nil {
		return err
	}
	fmt.Printf("identity ML-DSA seed=%x\nidentity Ed25519 seed=%x\nidentity X25519 scalar=%x\n", alicePrivate[:32], alicePrivate[32:64], alicePrivate[64:96])
	fmt.Printf("other identity ML-DSA seed=%x\nother identity Ed25519 seed=%x\nother identity X25519 scalar=%x\n", bobPrivate[:32], bobPrivate[32:64], bobPrivate[64:96])
	fmt.Printf("signed prekey scalar=%x\none-time prekey scalar=%x\n", spkPrivate[:], otkPrivate[:])
	for _, line := range []struct {
		name  string
		value fmt.Stringer
	}{
		{"identity", alice.Public()}, {"other identity", bob.Public()}, {"signed prekey", spkPublic},
		{"one-time prekey id", first.ID}, {"one-time prekey X25519", first.X25519},
		{"ephemeral", msg.EphemeralKey}, {"envelope ephemeral", envelope.Message.EphemeralKey},
		{"one-time prekey ML-KEM", first.MLKEM}, {"ML-KEM ciphertext", msg.MLKEMCiphertext},
		{"envelope ML-KEM ciphertext", envelope.Message.MLKEMCiphertext},
	} {
		fmt.Printf("%s=%s\n", line.name, line.value)
	}
	fmt.Printf("first Seal nonce=%s\nsecond Seal nonce=%s\nenvelope nonce=%s\n",
		hex.EncodeToString(nonce1), hex.EncodeToString(nonce2), hex.EncodeToString(envelope.Nonce))
	return nil
}
`

// consecutiveBytes reports whether the hexadecimal value is a run of bytes
// each one more than the one before, as the probe's reader gives them: a
// value drawn from that reader. A value of 16 bytes or more from any other
// generator is such a run with probability 2^-120 or less.
func consecutiveBytes(t *testing.T, value string) bool {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil || len(b) < 16 {
		t.Fatalf("the probe printed %q, want 16 or more bytes in hexadecimal", value)
	}
	for i := 1; i < len(b); i++ {
		if b[i] != b[i-1]+1 {
			return false
		}
	}
	return true
}

// clampedConsecutiveBytes reports whether value is a counting-reader run
// after RFC 7748 scalar clamping.
func clampedConsecutiveBytes(t *testing.T, value string) bool {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil || len(b) != 32 {
		t.Fatalf("the probe printed %q, want a 32-byte scalar in hexadecimal", value)
	}
	for start := range 256 {
		var want [32]byte
		for i := range want {
			want[i] = byte(start + i)
		}
		want[0] &= 248
		want[31] &= 127
		want[31] |= 64
		if string(b) == string(want[:]) {
			return true
		}
	}
	return false
}

// A reader put in crypto/rand.Reader before this package is initialised
// gives the public identifiers the package draws itself and nothing else: a program whose
// first initialised package installs a deterministic reader generates the
// same identifiers on each run, and other identity keys, signed-prekey,
// one-time-prekey and ephemeral X25519 keys, ML-KEM keys and ciphertexts
// and Session.Seal and Envelope nonces, none of whose private bytes come
// from that reader, in a plain process and in one run with
// GODEBUG=fips140=only. Run with GODEBUG=cryptocustomrand=1 the Ed25519 and
// X25519 private inputs come from that reader, while the ML-DSA and ML-KEM
// values and the nonces do not. With fips140=only as well, Go 1.27 refuses
// the Ed25519 key before reading the custom reader; X25519 generation still
// follows it because ake runs that operation outside enforcement. The
// package documentation says so.
func TestAReaderAssignedBeforeInitialisationGivesOnlyThePublicIdentifiers(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	readSentence(t, "doc.go", doc, `The asymmetric keys the package generates, and the nonces of Session\.Seal and SealEnvelope, come from the generator of Go's cryptographic module, `+
		`its SP 800-90A DRBG in FIPS mode and the operating system's generator otherwise: crypto/mldsa draws each ML-DSA identity and statement key and `+
		`each production signature's hedging randomness; crypto/ed25519 draws each `+
		`Ed25519 identity and statement key; crypto/ecdh each identity, signed-prekey, one-time-prekey and ephemeral X25519 key, `+
		`crypto/mlkem each ML-KEM key and the randomness of each encapsulation, and the AES-GCM of cipher\.NewGCMWithRandomNonce each nonce, and none of them consults crypto/rand\.Reader, whatever that variable holds\.`)
	readSentence(t, "doc.go", doc, `The GODEBUG setting cryptocustomrand=1 is the exception: with it, crypto/ed25519 and crypto/ecdh draw the identity and X25519 keys `+
		`from crypto/rand\.Reader as that variable is at the call\.`)
	readSentence(t, "doc.go", doc, `The three statement XMSS seeds are filled directly into caller-owned arrays from a separate capture of Go's default cryptographic reader\.`)
	readSentence(t, "doc.go", doc, `Statement-key preparation refuses if that reader was replaced before package initialization or its Go 1\.27 concrete type is no longer recognized; a later assignment cannot redirect it\.`)
	readSentence(t, "doc.go", doc, `The public values the package draws from a reader itself are each one-time-prekey identifier and each statement-key `+
		`creation identifier, neither of which keys anything: they come from the reader that the variable crypto/rand\.Reader held when this package was `+
		`initialised, which is the operating system's random generator, `+
		`passed through Go's SP 800-90A DRBG in FIPS mode, unless something replaced it before then\.`)

	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not on the path, so the probe cannot be built")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "reader"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"go.mod":           "module a.example/probe\n\ngo 1.27.0\n\nrequire edo.dev/ake v0.0.0\n\nreplace edo.dev/ake => " + strconv.Quote(root) + "\n",
		"go.sum":           string(sums),
		"main.go":          randomProbeMain,
		"reader/reader.go": randomProbeReader,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	binary := filepath.Join(dir, "probe")
	build := exec.CommandContext(ctx, tool, "build", "-o", binary, ".")
	build.Dir = dir
	// The probe's go.mod names this module alone; -mod=mod lets the go tool
	// add the modules it requires, whose sums go.sum holds.
	build.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the probe: %v\n%s", err, output)
	}
	// probe runs the binary twice with the GODEBUG setting given and the
	// further environment entries env, and returns what each run printed,
	// by name.
	probe := func(godebug string, env ...string) [2]map[string]string {
		var runs [2]map[string]string
		for i := range runs {
			run := exec.CommandContext(ctx, binary)
			run.Env = append(append(os.Environ(), "GODEBUG="+godebug), env...)
			output, err := run.Output()
			if err != nil {
				t.Fatalf("run %d of the probe with GODEBUG=%s: %v", i+1, godebug, err)
			}
			runs[i] = map[string]string{}
			for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
				name, value, found := strings.Cut(line, "=")
				if !found || value == "" {
					t.Fatalf("run %d of the probe with GODEBUG=%s printed %q", i+1, godebug, line)
				}
				runs[i][name] = value
			}
		}
		return runs
	}
	statementRuns := probe("", "PROBE_STATEMENT=1")
	for i, run := range statementRuns {
		if got := run["statement read"]; got != "0" {
			t.Fatalf("statement probe run %d read %s bytes from the replacement reader, want 0", i+1, got)
		}
		if got := run["statement error"]; !strings.Contains(got, ErrStatementUnavailable.Error()) {
			t.Fatalf("statement probe run %d error = %q, want ErrStatementUnavailable", i+1, got)
		}
	}
	privates := []string{
		"identity ML-DSA seed", "identity Ed25519 seed", "identity X25519 scalar",
		"other identity ML-DSA seed", "other identity Ed25519 seed", "other identity X25519 scalar",
		"signed prekey scalar", "one-time prekey scalar",
	}
	module := []string{
		"one-time prekey ML-KEM", "ML-KEM ciphertext", "envelope ML-KEM ciphertext", "first Seal nonce", "second Seal nonce", "envelope nonce",
	}
	for _, godebug := range []string{"fips140=off", "fips140=only"} {
		runs := probe(godebug)
		if name := "one-time prekey id"; runs[0][name] == "" || runs[0][name] != runs[1][name] || !consecutiveBytes(t, runs[0][name]) {
			t.Errorf("with GODEBUG=%s the %s is %s in one run and %s in the other: it does not come from the reader installed before initialisation",
				godebug, name, runs[0][name], runs[1][name])
		}
		for _, name := range append([]string{
			"identity", "other identity", "signed prekey", "one-time prekey X25519", "ephemeral", "envelope ephemeral",
		}, append(privates, module...)...) {
			if runs[0][name] == "" || runs[0][name] == runs[1][name] {
				t.Errorf("with GODEBUG=%s the %s is %s in both runs: it comes from the reader installed before initialisation", godebug, name, runs[0][name])
			}
		}
		for _, name := range privates {
			for i, run := range runs {
				if consecutiveBytes(t, run[name]) {
					t.Errorf("with GODEBUG=%s the %s of run %d is %s, the bytes of the reader installed before initialisation", godebug, name, i+1, run[name])
				}
			}
		}
		if runs[0]["first Seal nonce"] == runs[0]["second Seal nonce"] {
			t.Errorf("with GODEBUG=%s two Seals of one run used the nonce %s", godebug, runs[0]["first Seal nonce"])
		}
	}
	runs := probe("cryptocustomrand=1")
	for _, name := range []string{"identity Ed25519 seed", "other identity Ed25519 seed"} {
		for i, run := range runs {
			if !consecutiveBytes(t, run[name]) {
				t.Errorf("with GODEBUG=cryptocustomrand=1 the %s of run %d is %s, not bytes of crypto/rand.Reader", name, i+1, run[name])
			}
		}
	}
	for _, name := range []string{"identity X25519 scalar", "other identity X25519 scalar"} {
		for i, run := range runs {
			if !clampedConsecutiveBytes(t, run[name]) {
				t.Errorf("with GODEBUG=cryptocustomrand=1 the %s of run %d is %s, not clamped bytes of crypto/rand.Reader", name, i+1, run[name])
			}
		}
	}
	for _, name := range []string{"signed prekey scalar", "one-time prekey scalar"} {
		for i, run := range runs {
			if !consecutiveBytes(t, run[name]) {
				t.Errorf("with GODEBUG=cryptocustomrand=1 the %s of run %d is %s, not bytes of crypto/rand.Reader", name, i+1, run[name])
			}
		}
	}
	for _, name := range []string{"identity ML-DSA seed", "other identity ML-DSA seed"} {
		if runs[0][name] == "" || runs[0][name] == runs[1][name] {
			t.Errorf("with GODEBUG=cryptocustomrand=1 the %s is %s in both runs: it follows crypto/rand.Reader", name, runs[0][name])
		}
		for i, run := range runs {
			if consecutiveBytes(t, run[name]) {
				t.Errorf("with GODEBUG=cryptocustomrand=1 the %s of run %d follows crypto/rand.Reader", name, i+1)
			}
		}
	}
	for _, name := range module {
		if runs[0][name] == "" || runs[0][name] == runs[1][name] {
			t.Errorf("with GODEBUG=cryptocustomrand=1 the %s is %s in both runs: it comes from crypto/rand.Reader", name, runs[0][name])
		}
	}

	// With fips140=only as well, Go 1.27 refuses the Ed25519 component before
	// reading a byte of the custom reader. A separately restored identity lets
	// the probe continue to the X25519 generation, which follows that reader.
	const combined = "fips140=only,cryptocustomrand=1"
	probeIdentity, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	probePrivate, err := probeIdentity.Private()
	if err != nil {
		t.Fatal(err)
	}
	probePublic := probeIdentity.Public()
	probeIdentity.Zero()
	defer probePrivate.Zero()
	probeEnv := []string{
		"PROBE_KEYS=1",
		"PROBE_IDENTITY_PRIVATE=" + hex.EncodeToString(probePrivate),
		"PROBE_IDENTITY_PUBLIC=" + hex.EncodeToString(probePublic[:]),
	}
	for i, run := range probe(combined, probeEnv...) {
		line := run["go"]
		switch {
		case strings.HasPrefix(line, "go1.27."):
			const refusal = "crypto/ed25519: only crypto/rand.Reader is allowed in FIPS 140-only mode"
			if run["identity read"] != "0" || !strings.Contains(run["identity error"], refusal) || run["identity Ed25519 seed"] != "" {
				t.Errorf("run %d with GODEBUG=%s on %s: the identity read %s bytes, error %q; want no byte read and %q",
					i+1, combined, line, run["identity read"], run["identity error"], refusal)
			}
		default:
			t.Fatalf("the probe ran on %s, a Go line this test has no expectations for under GODEBUG=%s: "+
				"measure what Ed25519 and X25519 key generation read there, and update SPEC.md section 17 and this test", line, combined)
		}
		if read := run["signed prekey read"]; (read != "32" && read != "33") || !consecutiveBytes(t, run["signed prekey scalar"]) {
			t.Errorf("run %d with GODEBUG=%s on %s: the X25519 key read %s bytes of the reader, scalar %s; want the reader's bytes",
				i+1, combined, line, read, run["signed prekey scalar"])
		}
	}
}
