// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// failingProbeReader is a package whose initialisation puts a reader in
// crypto/rand.Reader that passes the system's bytes through until Fail is
// called and fails every read after it. Packages are initialised in the
// order of their import paths, each once the packages it imports are, and
// this one imports only standard packages, so its path, which sorts before
// edo.dev/ake/internal/reference, makes it initialised before this package.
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

// failingProbeMain makes a Link, makes the reader fail, and prints, for
// NewCluster and NewDelivery, whether the error wraps the reader's error and
// whether a value was returned, one name|wraps|returned|error line each.
const failingProbeMain = `package main

import (
	"errors"
	"fmt"
	"os"

	"edo.dev/ake"
	"edo.dev/ake/internal/randomprobe/reader"
	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	local, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	peer, err := ake.NewIdentity()
	if err != nil {
		return err
	}
	link, err := record.NewLink(record.LinkOptions{
		Driver: record.DriverOptions{
			ResendInterval: reference.DriverResendInterval,
			RekeyTimeout:   reference.DriverRekeyTimeout,
			AAD:            []byte("randomprobe-v1"),
		},
		Local: local.Public(),
		Peer:  peer.Public(),
	})
	if err != nil {
		return err
	}
	defer link.Zero()
	reader.Fail()
	cluster, err := reference.NewCluster()
	fmt.Printf("NewCluster|%t|%t|%v\n", errors.Is(err, reader.ErrFailed), cluster != nil, err)
	delivery, err := reference.NewDelivery(link, reference.DeliveryOptions{})
	fmt.Printf("NewDelivery|%t|%t|%v\n", errors.Is(err, reader.ErrFailed), delivery != nil, err)
	return nil
}
`

// The package's random source is the reader crypto/rand.Reader held when
// the package was initialised, also when something replaced the system's
// before then, and NewDelivery reads its stream identifier from it and
// returns its error, as the documentation of systemRandom and of
// NewDelivery says. A program whose reader package, initialised before this
// one, installs a reader that fails on demand gets, from NewCluster, which
// draws the cluster secret, and from NewDelivery, an error that wraps the
// reader's and no value. The program is built with an overlay that adds its
// two packages to this module, which is the one that may import this
// package; nothing is written to the module's directory.
func TestRandomSourceIsTheReaderInstalledBeforeInitialisation(t *testing.T) {
	random := foldedDocument(t, "random.go")
	for _, sentence := range []string{
		"systemRandom is the system's random source as crypto/rand.Reader held it when the package was initialised: " +
			"the operating system's generator, passed through Go's SP 800-90A DRBG in FIPS mode, unless something replaced it before then.",
		"Every secret this package draws itself comes from it: the cluster secret and group keys.",
	} {
		if !strings.Contains(random, sentence) {
			t.Errorf("random.go does not state: %s", sentence)
		}
	}
	if sentence := "It reads the stream identifier from crypto/rand.Reader as the package found it when it was initialised, " +
		"and returns that source's error."; !strings.Contains(foldedDocument(t, "delivery.go"), sentence) {
		t.Errorf("delivery.go does not state: %s", sentence)
	}

	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not on the path, so the probe cannot be built")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	probe := filepath.Join(root, "internal", "randomprobe")
	// The overlay is written by hand, so that this package's tests use no
	// encoding/json: a quoted path is valid JSON for the paths a test's
	// temporary folder and a module's folder have.
	var replace []string
	for name, content := range map[string]string{
		"main.go":          failingProbeMain,
		"reader/reader.go": failingProbeReader,
	} {
		source := filepath.Join(dir, strings.ReplaceAll(name, "/", "_"))
		if err := os.WriteFile(source, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		replace = append(replace, strconv.Quote(filepath.Join(probe, filepath.FromSlash(name)))+": "+strconv.Quote(source))
	}
	overlay := `{"Replace": {` + strings.Join(replace, ", ") + `}}`
	overlayFile := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlayFile, []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	binary := filepath.Join(dir, "probe")
	build := exec.CommandContext(ctx, tool, "build", "-overlay", overlayFile, "-o", binary, "edo.dev/ake/internal/randomprobe")
	build.Dir = root
	build.Env = append(os.Environ(), "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build of the probe: %v\n%s", err, output)
	}
	output, err := exec.CommandContext(ctx, binary).Output()
	if err != nil {
		t.Fatalf("the probe: %v", err)
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		fields := strings.SplitN(line, "|", 4)
		if len(fields) != 4 {
			t.Fatalf("the probe printed %q", line)
		}
		seen[fields[0]] = true
		if fields[1] != "true" || fields[2] != "false" {
			t.Errorf("%s with the installed reader failing: the error %q wraps the reader's %s, a value returned %s; want it wrapped and no value",
				fields[0], fields[3], fields[1], fields[2])
		}
	}
	if !seen["NewCluster"] || !seen["NewDelivery"] {
		t.Errorf("the probe printed %q, want a line for NewCluster and one for NewDelivery", output)
	}
}
