//go:build linux && amd64 && !race && !asan && !msan

// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

const (
	preKeyProcessProbeEnvironment = "AKE_PREKEY_PROCESS_RECONSTRUCTION"
	preKeyProcessChildEnvironment = "AKE_PREKEY_PROCESS_RECONSTRUCTION_CHILD"
	preKeyProcessDecoyName        = "parent-only negative control"
	preKeyProcessChunkSize        = 1 << 20
	preKeyProcessChunkOverlap     = 127
)

type preKeyProcessTarget struct {
	Name   string `json:"name"`
	X25519 string `json:"x25519"`
	MLKEM  string `json:"mlkem,omitempty"`
}

type preKeyProcessMetadata struct {
	Mode      string                `json:"mode"`
	GoVersion string                `json:"go_version"`
	Targets   []preKeyProcessTarget `json:"targets"`
}

type preKeyProcessRegion struct {
	start uint64
	end   uint64
}

type parsedPreKeyProcessTarget struct {
	name   string
	x25519 [32]byte
	mlkem  []byte
	marker []byte
}

type preKeyProcessFinding struct {
	x25519 bool
	mlkem  bool
	xAddr  uint64
	kAddr  uint64
}

func preKeyProcessPublicEpochTargets(epoch prekey.PublicEpoch, otkLimit int) []preKeyProcessTarget {
	targets := []preKeyProcessTarget{{
		Name:   "signed prekey",
		X25519: hex.EncodeToString(epoch.Bundle.SignedPreKey[:]),
	}}
	for i := range epoch.OneTimePreKeys {
		if otkLimit == 0 {
			break
		}
		record := &epoch.OneTimePreKeys[i]
		targets = append(targets, preKeyProcessTarget{
			Name:   "one-time prekey",
			X25519: hex.EncodeToString(record.X25519[:]),
			MLKEM:  hex.EncodeToString(record.MLKEM[:]),
		})
		otkLimit--
	}
	return targets
}

func preKeyProcessChild(t *testing.T, mode string) {
	t.Helper()
	ctx := context.Background()
	runtime.GC()
	previousGC := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(previousGC)
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	manager, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = manager.Close() }()
	const (
		probeContext = "prekey-process-reconstruction-v1"
		probeParty   = "bob"
	)
	baseTime := time.Now().UTC().Truncate(time.Second)
	publish := func(at time.Time) prekey.PublicEpoch {
		rotation, err := manager.PrepareRotation(ake.SignParams{
			Context: probeContext, PartyID: probeParty, Timestamp: at,
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		public := rotation.Public()
		if err := rotation.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		if err := rotation.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		return public
	}
	original := publish(baseTime)
	targets := preKeyProcessPublicEpochTargets(original, 1)
	if len(targets) != 2 {
		t.Fatalf("captured %d prekey targets, want a signed and a one-time prekey", len(targets))
	}

	var alice *ake.Identity
	switch mode {
	case "live":
	case "consumed":
		alice, err = ake.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		defer alice.Zero()
		peer, err := original.Bundle.Verify(ake.VerifyOptions{
			Context:          probeContext,
			ExpectedPartyID:  probeParty,
			ExpectedIdentity: bob.Public(),
			Now:              time.Now(),
			MaxAge:           time.Hour,
			MaxFutureSkew:    time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		otk, err := original.OneTimePreKeys[0].Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		initiator, initial, err := ake.Initiate(alice, peer, otk, ake.InitiateOptions{
			InitiatorID: "alice",
			AppInfo:     probeContext,
		})
		if err != nil {
			t.Fatal(err)
		}
		initiator.Zero()
		store := &backendStore{backend: backend, identity: bob, epoch: original.ID}
		err = manager.WithSignedPreKey(initial.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
			pending, err := ake.Accept(ctx, bob, spk, store, initial, ake.AcceptOptions{
				ExpectedInitiatorID: "alice",
				ExpectedIdentity:    alice.Public(),
				ExpectedAppInfo:     probeContext,
			})
			if err != nil {
				return err
			}
			pending.Zero()
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		backend.mu.Lock()
		consumed := len(backend.tombstones)
		backend.mu.Unlock()
		if consumed != 1 {
			t.Fatalf("the successful receive left %d tombstones, want one", consumed)
		}
		// The signed prekey stays current after one OTK is consumed. It is a
		// live key, not an old-key target of this mode.
		targets = targets[1:]
	case "retired":
		publish(baseTime.Add(time.Second))
		if err := manager.RetirePrevious(ctx); err != nil {
			t.Fatal(err)
		}
	case "discarded":
		rotation, err := manager.PrepareRotation(ake.SignParams{
			Context: probeContext, PartyID: probeParty, Timestamp: baseTime.Add(time.Second),
		}, 1)
		if err != nil {
			t.Fatal(err)
		}
		targets = preKeyProcessPublicEpochTargets(rotation.Public(), 1)
		if err := rotation.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		if err := rotation.Abort(ctx); err != nil {
			t.Fatal(err)
		}
	case "closed":
		if err := manager.Close(); err != nil {
			t.Fatal(err)
		}
		backend.Close()
		bob.Zero()
	default:
		t.Fatalf("unknown prekey reconstruction child mode %q", mode)
	}

	metadata := preKeyProcessMetadata{Mode: mode, GoVersion: runtime.Version(), Targets: targets}
	if err := json.NewEncoder(os.Stdout).Encode(metadata); err != nil {
		t.Fatal(err)
	}
	var release [1]byte
	if _, err := os.Stdin.Read(release[:]); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	runtime.KeepAlive(alice)
	runtime.KeepAlive(bob)
	runtime.KeepAlive(backend)
	runtime.KeepAlive(manager)
}

func parsePreKeyProcessTargets(t testing.TB, metadata preKeyProcessMetadata) []parsedPreKeyProcessTarget {
	t.Helper()
	if len(metadata.Targets) == 0 {
		t.Fatal("child reported no prekey targets")
	}
	parsed := make([]parsedPreKeyProcessTarget, 0, len(metadata.Targets))
	for _, target := range metadata.Targets {
		x, err := hex.DecodeString(target.X25519)
		if err != nil || len(x) != 32 {
			t.Fatalf("child target %q has an invalid X25519 public key", target.Name)
		}
		p := parsedPreKeyProcessTarget{name: target.Name}
		copy(p.x25519[:], x)
		if target.MLKEM != "" {
			p.mlkem, err = hex.DecodeString(target.MLKEM)
			if err != nil || len(p.mlkem) != mlkem.EncapsulationKeySize1024 {
				t.Fatalf("child target %q has an invalid ML-KEM public key", target.Name)
			}
			// Go 1.27's opaque ML-KEM key begins d||z||rho||H(ek). rho and
			// H(ek) are public, so they locate a candidate d||z without giving
			// this scanner the private seed. Validation below uses only the
			// public crypto/mlkem API. A future Go layout can make this locator
			// miss decapsulation-capable expanded state, which is why this is a
			// versioned survey rather than an erasure assertion.
			digest := sha3.Sum256(p.mlkem)
			p.marker = make([]byte, 0, 64)
			p.marker = append(p.marker, p.mlkem[len(p.mlkem)-32:]...)
			p.marker = append(p.marker, digest[:]...)
		}
		parsed = append(parsed, p)
	}
	return parsed
}

func preKeyProcessRegions(t testing.TB, pid int) []preKeyProcessRegion {
	t.Helper()
	maps, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer maps.Close()
	var regions []preKeyProcessRegion
	scanner := bufio.NewScanner(maps)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || len(fields[1]) < 4 || fields[1][0] != 'r' || fields[1][1] != 'w' || fields[1][3] != 'p' {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, errStart := strconv.ParseUint(bounds[0], 16, 64)
		end, errEnd := strconv.ParseUint(bounds[1], 16, 64)
		if errStart != nil || errEnd != nil || end <= start {
			continue
		}
		regions = append(regions, preKeyProcessRegion{start: start, end: end})
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if len(regions) == 0 {
		t.Fatal("child has no readable private writable process regions")
	}
	return regions
}

func preKeyProcessMatchesMLKEM(candidate, public []byte) bool {
	if len(candidate) != 64 {
		return false
	}
	key, err := mlkem.NewDecapsulationKey1024(candidate)
	if err != nil {
		return false
	}
	return bytes.Equal(key.EncapsulationKey().Bytes(), public)
}

type preKeyProcessScan struct {
	mu       sync.Mutex
	findings map[string]preKeyProcessFinding
	targets  []parsedPreKeyProcessTarget
	xTargets map[[32]byte][]int
}

func newPreKeyProcessScan(targets []parsedPreKeyProcessTarget) *preKeyProcessScan {
	s := &preKeyProcessScan{
		findings: make(map[string]preKeyProcessFinding, len(targets)),
		targets:  targets,
		xTargets: make(map[[32]byte][]int, len(targets)),
	}
	for i := range targets {
		s.xTargets[targets[i].x25519] = append(s.xTargets[targets[i].x25519], i)
		s.findings[targets[i].name] = preKeyProcessFinding{}
	}
	return s
}

func (s *preKeyProcessScan) scanChunk(base uint64, raw []byte) {
	for i := range s.targets {
		target := &s.targets[i]
		if len(target.marker) == 0 {
			continue
		}
		for search := raw; ; {
			offset := bytes.Index(search, target.marker)
			if offset < 0 {
				break
			}
			absolute := len(raw) - len(search) + offset
			if absolute >= 64 && preKeyProcessMatchesMLKEM(raw[absolute-64:absolute], target.mlkem) {
				s.mu.Lock()
				finding := s.findings[target.name]
				finding.mlkem = true
				finding.kAddr = base + uint64(absolute-64)
				s.findings[target.name] = finding
				s.mu.Unlock()
				break
			}
			search = search[offset+1:]
		}
	}

	first := int((8 - base%8) % 8)
	curve := ecdh.X25519()
	for offset := first; offset+32 <= len(raw); offset += 8 {
		candidate := raw[offset : offset+32]
		key, err := curve.NewPrivateKey(candidate)
		if err != nil {
			continue
		}
		public := key.PublicKey().Bytes()
		var comparable [32]byte
		copy(comparable[:], public)
		indices := s.xTargets[comparable]
		if len(indices) == 0 {
			continue
		}
		s.mu.Lock()
		for _, index := range indices {
			name := s.targets[index].name
			finding := s.findings[name]
			finding.x25519 = true
			finding.xAddr = base + uint64(offset)
			s.findings[name] = finding
		}
		s.mu.Unlock()
	}
}

type preKeyProcessChunk struct {
	base uint64
	raw  []byte
}

func reconstructPreKeysFromProcess(t testing.TB, pid int, targets []parsedPreKeyProcessTarget) (map[string]preKeyProcessFinding, uint64, int) {
	t.Helper()
	memory, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	scan := newPreKeyProcessScan(targets)
	workers := min(runtime.GOMAXPROCS(0), 32)
	chunks := make(chan preKeyProcessChunk, workers)
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for chunk := range chunks {
				scan.scanChunk(chunk.base, chunk.raw)
			}
		}()
	}
	regions := preKeyProcessRegions(t, pid)
	var scanned uint64
	var readErr error

scanRegions:
	for _, region := range regions {
		for start := region.start; start < region.end; {
			remaining := region.end - start
			size := uint64(preKeyProcessChunkSize)
			if remaining < size {
				size = remaining
			}
			raw := make([]byte, int(size))
			n, err := memory.ReadAt(raw, int64(start))
			if n > 0 {
				raw = raw[:n]
				chunks <- preKeyProcessChunk{base: start, raw: raw}
				scanned += uint64(n)
			}
			if err != nil {
				readErr = fmt.Errorf("read process memory at %#x: %w", start+uint64(n), err)
				break scanRegions
			}
			if size <= preKeyProcessChunkOverlap || remaining <= size {
				break
			}
			start += size - preKeyProcessChunkOverlap
		}
	}
	close(chunks)
	group.Wait()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return scan.findings, scanned, len(regions)
}

func waitForStoppedPreKeyProcess(t testing.TB, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(status), "\nState:\tT") || strings.HasPrefix(string(status), "State:\tT") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not stop before its process-memory scan")
		}
		time.Sleep(time.Millisecond)
	}
}

// parentOnlyPreKeyProcessTarget creates a valid public-key target after the
// child is running. Its private inputs exist only in the scanner process, so a
// child-memory hit would expose an overbroad or false-positive matcher.
func parentOnlyPreKeyProcessTarget(t testing.TB) parsedPreKeyProcessTarget {
	t.Helper()
	xSeed := sha3.Sum256([]byte("ake prekey process-memory parent-only X25519 control"))
	xKey, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	clear(xSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	kemSeed := sha3.Sum512([]byte("ake prekey process-memory parent-only ML-KEM control"))
	kemKey, err := mlkem.NewDecapsulationKey1024(kemSeed[:])
	clear(kemSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	public := kemKey.EncapsulationKey().Bytes()
	digest := sha3.Sum256(public)
	target := parsedPreKeyProcessTarget{
		name:   preKeyProcessDecoyName,
		mlkem:  bytes.Clone(public),
		marker: make([]byte, 0, 64),
	}
	copy(target.x25519[:], xKey.PublicKey().Bytes())
	target.marker = append(target.marker, public[len(public)-32:]...)
	target.marker = append(target.marker, digest[:]...)
	return target
}

func runPreKeyProcessMode(t *testing.T, mode string) (map[string]preKeyProcessFinding, uint64, int, string) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestPreKeyReconstructionFromProcessMemory$")
	command.Env = append(os.Environ(), preKeyProcessChildEnvironment+"="+mode)
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if stopped {
			_ = command.Process.Signal(syscall.SIGCONT)
		}
		_ = stdin.Close()
		if err := command.Wait(); err != nil {
			t.Fatalf("child %s: %v: %s", mode, err, stderr.String())
		}
	}()
	var metadata preKeyProcessMetadata
	if err := json.NewDecoder(stdout).Decode(&metadata); err != nil {
		t.Fatalf("child %s metadata: %v: %s", mode, err, stderr.String())
	}
	if metadata.Mode != mode {
		t.Fatalf("child mode = %q, want %q", metadata.Mode, mode)
	}
	targets := parsePreKeyProcessTargets(t, metadata)
	targets = append(targets, parentOnlyPreKeyProcessTarget(t))
	if err := command.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stopped = true
	waitForStoppedPreKeyProcess(t, command.Process.Pid)
	findings, scanned, regions := reconstructPreKeysFromProcess(t, command.Process.Pid, targets)
	decoy := findings[preKeyProcessDecoyName]
	if decoy.x25519 || decoy.mlkem {
		t.Errorf("the parent-only negative control appeared in child memory: X25519=%v, ML-KEM=%v", decoy.x25519, decoy.mlkem)
	}
	delete(findings, preKeyProcessDecoyName)
	return findings, scanned, regions, metadata.GoVersion
}

// TestPreKeyReconstructionFromProcessMemory is an opt-in measurement of one
// immediate, stopped Linux process. It never treats recovery of an old key as
// a test failure: the package's security claim excludes a process-memory read,
// crypto/ecdh retains an unreachable scalar clone, and crypto/mlkem exposes no
// erasure operation for its expanded key. The live mode is a mandatory control
// for the exact scanner and build. Negative observations cover only raw
// 8-byte-aligned X25519 encodings and the Go 1.27 d||z ML-KEM layout in the
// readable private writable regions reported below; they do not prove erasure.
func TestPreKeyReconstructionFromProcessMemory(t *testing.T) {
	if mode := os.Getenv(preKeyProcessChildEnvironment); mode != "" {
		preKeyProcessChild(t, mode)
		return
	}
	if os.Getenv(preKeyProcessProbeEnvironment) != "1" {
		t.Log(preKeyProcessProbeEnvironment + " is not 1: no process-memory prekey reconstruction survey")
		return
	}

	live, scanned, regions, goVersion := runPreKeyProcessMode(t, "live")
	for name, finding := range live {
		if !finding.x25519 {
			t.Errorf("live %s: scanned %d bytes but did not reconstruct its X25519 private key", name, scanned)
		}
		if name == "one-time prekey" && !finding.mlkem {
			t.Errorf("live %s: scanned %d bytes but did not reconstruct its ML-KEM seed", name, scanned)
		}
	}
	if t.Failed() {
		return
	}
	t.Logf("live controls passed on %s after scanning %d regions and %d readable private writable bytes", goVersion, regions, scanned)

	for _, mode := range []string{"consumed", "retired", "discarded", "closed"} {
		findings, scanned, regions, goVersion := runPreKeyProcessMode(t, mode)
		for name, finding := range findings {
			t.Logf("%s %s on %s after scanning %d regions and %d readable private writable bytes: X25519 reconstructable=%v at %#x, ML-KEM seed reconstructable=%v at %#x", mode, name, goVersion, regions, scanned, finding.x25519, finding.xAddr, finding.mlkem, finding.kAddr)
		}
	}
	t.Log("this opt-in survey covers 8-byte-aligned raw X25519 scalar candidates and the Go 1.27 ML-KEM d||z layout located through public rho||H(ek); it is a bounded measurement, not an erasure guarantee")
}
