// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// failingProbeReader is a package whose initialisation puts a reader in
// crypto/rand.Reader that passes the system's bytes through until Fail is
// called and fails every read after it. Packages are initialised in the
// order of their import paths, each once the packages it imports are, and
// this one imports only standard packages, so its path, which sorts before
// edo.dev/ake, makes it initialised before package ake.
const failingProbeReader = `package reader

import (
	"crypto/rand"
	"errors"
	"io"
	"sync/atomic"
)

// ErrFailed is the error of every read after Fail.
var ErrFailed = errors.New("probe reader failed")

var failing atomic.Bool

type switching struct{ system io.Reader }

func (s switching) Read(p []byte) (int, error) {
	if failing.Load() {
		return 0, ErrFailed
	}
	return s.system.Read(p)
}

// Fail makes every later read fail with ErrFailed.
func Fail() { failing.Store(true) }

func init() { rand.Reader = switching{rand.Reader} }
`

// failingProbeMain builds a Manager around a signed prekey, makes a reader
// fail, and prints, for a PrepareReplenishment and then a PrepareRotation,
// whether the error wraps the reader's error and whether anything was left
// pending, one name|wraps|pending|error line each. The reader that fails is
// the one installed before package ake was initialised, or, with
// PROBE_LATE=1, one assigned to crypto/rand.Reader once the Manager is
// built, which the first keeps passing over.
const failingProbeMain = `package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"a.example/probe/reader"
	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

var errLate = errors.New("late reader failed")

type late struct{}

func (late) Read([]byte) (int, error) { return 0, errLate }

type backend struct{}

func (backend) Stage(context.Context, *prekey.PrivateEpoch) error { return nil }
func (backend) Publish(context.Context, prekey.PublicEpoch) error { return nil }
func (backend) Discard(context.Context, ake.SignedPreKeyID) error { return nil }
func (backend) Retire(context.Context, ake.SignedPreKeyID) error { return nil }
func (backend) Replenish(context.Context, *prekey.PrivateReplenishment) error { return nil }

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	now := time.Now().UTC().Truncate(time.Second)
	identity, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	params := ake.SignParams{Context: "probe-spk-v1", PartyID: "bob", Timestamp: now}
	spk, err := identity.NewSignedPreKey(params)
	if err != nil {
		return err
	}
	m, err := prekey.NewManager(identity, backend{}, spk)
	if err != nil {
		return err
	}
	failed := reader.ErrFailed
	if os.Getenv("PROBE_LATE") == "1" {
		rand.Reader, failed = late{}, errLate
	} else {
		reader.Fail()
	}
	batch, err := m.PrepareReplenishment(1)
	fmt.Printf("PrepareReplenishment|%t|%t|%v\n", errors.Is(err, failed), m.PendingReplenishment() != nil, err)
	if batch != nil {
		if err := batch.Abort(); err != nil {
			return err
		}
	}
	params.Timestamp = now.Add(time.Second)
	rotation, err := m.PrepareRotation(params, 1)
	fmt.Printf("PrepareRotation|%t|%t|%v\n", errors.Is(err, failed), m.PendingRotation() != nil, err)
	if rotation != nil {
		if err := rotation.Abort(context.Background()); err != nil {
			return err
		}
	}
	return nil
}
`

// The documentation of PrepareRotation and of PrepareReplenishment names
// the errors beyond the ones it lists: ake.ErrZeroed for an identity that
// was zeroed, and for PrepareReplenishment a current signed prekey as well,
// and an error of a random source: of a reader assigned to
// crypto/rand.Reader before package ake was initialised, from which the
// one-time prekey identifiers are drawn, and, with
// GODEBUG=cryptocustomrand=1, of crypto/rand.Reader as that variable is at
// the call, from which crypto/ecdh draws the X25519 keys; without that
// setting no key is drawn from a reader. PrepareRotation returns
// ake.ErrZeroed for a Manager whose identity was zeroed. A program whose
// first initialised package installs a reader that fails on demand gets,
// from each of the two, an error that wraps the reader's, and nothing
// pending. One that assigns a failing reader to crypto/rand.Reader once the
// Manager is built gets the same with GODEBUG=cryptocustomrand=1, and
// without it both calls succeed.
func TestPrepareRotationErrorsNameTheZeroedIdentityAndTheRandomSource(t *testing.T) {
	randomSource := func(keys string) string {
		return "- an error from a random source, as ake.Identity.NewOneTimePreKeys describes: one that wraps an error of a reader " +
			"assigned to crypto/rand.Reader before package ake was initialised, from which package ake draws each one-time prekey " +
			"identifier, or one that reports two equal identifiers drawn from it; and, with GODEBUG=cryptocustomrand=1, one that " +
			"wraps an error crypto/ecdh reports from crypto/rand.Reader as that variable is at the call, from which it draws the X25519 keys of " + keys +
			". crypto/ecdh uses io.ReadFull, which accepts a full final read accompanied by a non-EOF error. Without that setting no key is drawn from a reader: the keys come from the generator of Go's cryptographic module, " +
			"which does not fail;"
	}
	invalidKey := "- ake.ErrInvalidKey if X25519 key generation repeatedly produces the all-zero raw encoding, " +
		"which the persisted forms reserve for an erased scalar; "
	for method, sentence := range map[string]string{
		"PrepareRotation":      "- ake.ErrZeroed for an identity that was zeroed; " + invalidKey + randomSource("the signed prekey and of the one-time prekeys"),
		"PrepareReplenishment": "- ake.ErrZeroed for an identity or a current signed prekey that was zeroed; " + invalidKey + randomSource("the one-time prekeys"),
	} {
		sentence = "Any other error is one of these: " + sentence
		if !strings.Contains(managerMethodDoc(t, method), sentence) {
			t.Errorf("the documentation of %s does not state: %s", method, sentence)
		}
	}

	identity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	backend := new(memoryBackend)
	defer backend.Close()
	m, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	identity.Zero()
	params := ake.SignParams{Context: "zeroed-identity-v1", PartyID: "bob", Timestamp: time.Now().UTC().Truncate(time.Second)}
	if r, err := m.PrepareRotation(params, 1); !errors.Is(err, ake.ErrZeroed) || r != nil || m.PendingRotation() != nil {
		t.Errorf("PrepareRotation with a zeroed identity = %v, a Rotation %t, one pending %t; want %v and nothing pending",
			err, r != nil, m.PendingRotation() != nil, ake.ErrZeroed)
	}

	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not on the path, so the probe cannot be built")
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(here)
	sums, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "reader"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"go.mod":           "module a.example/probe\n\ngo 1.26.0\n\nrequire edo.dev/ake v0.0.0\n\nreplace edo.dev/ake => " + strconv.Quote(root) + "\n",
		"go.sum":           string(sums),
		"main.go":          failingProbeMain,
		"reader/reader.go": failingProbeReader,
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
	for _, run := range []struct {
		what  string
		env   []string
		fails bool
	}{
		{"the reader installed before package ake was initialised failing", nil, true},
		{"a reader assigned later failing, with GODEBUG=cryptocustomrand=1", []string{"PROBE_LATE=1", "GODEBUG=cryptocustomrand=1"}, true},
		{"a reader assigned later failing, without GODEBUG=cryptocustomrand=1", []string{"PROBE_LATE=1", "GODEBUG=cryptocustomrand=0"}, false},
	} {
		probe := exec.CommandContext(ctx, binary)
		probe.Env = append(os.Environ(), run.env...)
		output, err := probe.Output()
		if err != nil {
			t.Fatalf("the probe with %s: %v", run.what, err)
		}
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
			fields := strings.SplitN(line, "|", 4)
			if len(fields) != 4 {
				t.Fatalf("the probe printed %q", line)
			}
			seen[fields[0]] = true
			if run.fails && (fields[1] != "true" || fields[2] != "false") {
				t.Errorf("%s with %s: the error %q wraps the reader's %s, something pending %s; want it wrapped and nothing pending",
					fields[0], run.what, fields[3], fields[1], fields[2])
			}
			if !run.fails && (fields[3] != "<nil>" || fields[2] != "true") {
				t.Errorf("%s with %s = %s, something pending %s; want it prepared: no key is drawn from that reader",
					fields[0], run.what, fields[3], fields[2])
			}
		}
		if !seen["PrepareRotation"] || !seen["PrepareReplenishment"] {
			t.Errorf("the probe with %s printed %q, want a line for PrepareRotation and one for PrepareReplenishment", run.what, output)
		}
	}
}
