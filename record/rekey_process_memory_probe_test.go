// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64 && !race && !asan && !msan

package record

import (
	"bufio"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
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
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

const reconstructionChildEnvironment = "AKE_RECONSTRUCTION_CHILD"

const (
	processMemoryChunkSize = 1 << 20
	processMemoryOverlap   = sha512.BlockSize - 1
)

var reconstructionRetainedInput [32]byte

type reconstructionChildMetadata struct {
	Binding        string `json:"binding"`
	Epoch          uint32 `json:"epoch"`
	Attempt        uint32 `json:"attempt"`
	Tag            string `json:"tag"`
	Direction      byte   `json:"direction"`
	CarriedAddress uint64 `json:"carried_address"`
}

func runReconstructionChild(t *testing.T, mode string) {
	t.Helper()
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	fa, fb := testSessions(t)
	binding := a.binding
	direction := a.sendDir
	if mode == "live-input" {
		if err := linkseam.ConsumeRekeyInput(fb, &reconstructionRetainedInput); err != nil {
			t.Fatal(err)
		}
		defer clear(reconstructionRetainedInput[:])
		b.Zero()
	} else if mode == "post-stage" {
		// Model one endpoint's process. Keeping the synthetic peer here would
		// leave both the carried secret and the peer Session's rekey input in
		// one address space, from which the root can legitimately be recomputed.
		b.Zero()
		fb.Zero()
	}
	confirmation, err := a.StageRekey(fa)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "live-candidate" || mode == "post-zero" {
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "post-zero" {
		verifyRekeyPair(t, a, b, confirmation)
		activateRekeyPair(t, a, b)
		a.Zero()
		b.Zero()
	} else if mode != "live-candidate" && mode != "live-input" && mode != "post-stage" {
		t.Fatalf("unknown reconstruction child mode %q", mode)
	}

	metadata := reconstructionChildMetadata{
		Binding:   hex.EncodeToString(binding[:]),
		Epoch:     confirmation.Epoch,
		Attempt:   confirmation.Attempt,
		Tag:       hex.EncodeToString(confirmation.Tag[:]),
		Direction: direction,
		// Only the address crosses the pipe. The parent obtains the carried
		// secret itself from the frozen child's process memory.
		CarriedAddress: uint64(uintptr(unsafe.Pointer(&a.rekeySecret[0]))),
	}
	if err := json.NewEncoder(os.Stdout).Encode(metadata); err != nil {
		t.Fatal(err)
	}
	var release [1]byte
	if _, err := os.Stdin.Read(release[:]); err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	runtime.KeepAlive(a)
	runtime.KeepAlive(b)
	runtime.KeepAlive(reconstructionRetainedInput)
}

type processRegion struct {
	start uint64
	end   uint64
	name  string
}

func readablePrivateWritableRegions(t testing.TB, pid int) []processRegion {
	t.Helper()
	file, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var regions []processRegion
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || len(fields[1]) < 4 || fields[1][0] != 'r' || fields[1][1] != 'w' || fields[1][3] != 'p' {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			t.Fatalf("bad maps range %q", fields[0])
		}
		start, err := strconv.ParseUint(bounds[0], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		end, err := strconv.ParseUint(bounds[1], 16, 64)
		if err != nil {
			t.Fatal(err)
		}
		name := "anonymous"
		if len(fields) >= 6 {
			name = strings.Join(fields[5:], " ")
		}
		regions = append(regions, processRegion{start: start, end: end, name: name})
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return regions
}

func processChunkHit(raw []byte, base uint64, o *reconstructionOracle) *reconstructionHit {
	for offset := 0; offset+32 <= len(raw); offset++ {
		var encoded [32]byte
		copy(encoded[:], raw[offset:])
		if o.matchesRoot(&encoded) {
			return &reconstructionHit{kind: "raw root", offset: int(base) + offset}
		}
		reversed := reverseWordLanes32(&encoded)
		if o.matchesRoot(&reversed) {
			return &reconstructionHit{kind: "word-reversed root", offset: int(base) + offset}
		}
		if (base+uint64(offset))%8 != 0 || !o.hasCarried {
			continue
		}
		if o.matchesRekeyInput(&encoded) {
			return &reconstructionHit{kind: "8-byte-aligned raw rekey input with captured active carried secret", offset: int(base) + offset}
		}
		if o.matchesRekeyInput(&reversed) {
			return &reconstructionHit{kind: "8-byte-aligned word-reversed rekey input with captured active carried secret", offset: int(base) + offset}
		}
		for _, pad := range []byte{0x36, 0x5c} {
			input := xor32(&encoded, pad)
			if o.matchesRekeyInput(&input) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned rekey input from %02x pad prefix", pad), offset: int(base) + offset}
			}
			input = xor32(&reversed, pad)
			if o.matchesRekeyInput(&input) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned rekey input from word-reversed %02x pad prefix", pad), offset: int(base) + offset}
			}
			input = schedulePlusKCandidate32(&encoded, pad)
			if o.matchesRekeyInput(&input) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned rekey input from W+K %02x schedule prefix", pad), offset: int(base) + offset}
			}
		}
	}
	for offset := 0; offset+sha512.Size384 <= len(raw); offset++ {
		var value [sha512.Size384]byte
		copy(value[:], raw[offset:])
		if o.matchesPRK(&value) {
			return &reconstructionHit{kind: "raw PRK", offset: int(base) + offset}
		}
		if o.matchesExtractInner(&value) {
			return &reconstructionHit{kind: "raw Extract inner digest", offset: int(base) + offset}
		}
		reversed := reverseWordLanes48(&value)
		if o.matchesPRK(&reversed) {
			return &reconstructionHit{kind: "word-reversed PRK", offset: int(base) + offset}
		}
		if o.matchesExtractInner(&reversed) {
			return &reconstructionHit{kind: "word-reversed Extract inner digest", offset: int(base) + offset}
		}
		if (base+uint64(offset))%8 != 0 {
			continue
		}
		if o.matchesCombinedKey(&value) {
			return &reconstructionHit{kind: "8-byte-aligned raw combined key", offset: int(base) + offset}
		}
		if o.matchesCombinedKey(&reversed) {
			return &reconstructionHit{kind: "8-byte-aligned word-reversed combined key", offset: int(base) + offset}
		}
		for _, pad := range []byte{0x36, 0x5c} {
			candidate := xor48(&value, pad)
			if o.matchesPRK(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned PRK from %02x pad prefix", pad), offset: int(base) + offset}
			}
			if o.matchesCombinedKey(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned combined key from %02x pad prefix", pad), offset: int(base) + offset}
			}
			candidate = xor48(&reversed, pad)
			if o.matchesPRK(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned PRK from word-reversed %02x pad prefix", pad), offset: int(base) + offset}
			}
			if o.matchesCombinedKey(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned combined key from word-reversed %02x pad prefix", pad), offset: int(base) + offset}
			}
			candidate = schedulePlusKCandidate(&value, pad)
			if o.matchesPRK(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned PRK from W+K %02x schedule prefix", pad), offset: int(base) + offset}
			}
			if o.matchesCombinedKey(&candidate) {
				return &reconstructionHit{kind: fmt.Sprintf("8-byte-aligned combined key from W+K %02x schedule prefix", pad), offset: int(base) + offset}
			}
		}
	}
	// A complete HMAC pad block or the first 16 words of its SHA-384
	// schedule identifies itself through the ten public pad-only words after
	// the six key-dependent words. Test both the native little-endian W form
	// and the W+K working-word form without running an oracle on unstructured
	// windows.
	for offset := 0; offset+sha512.BlockSize <= len(raw); offset++ {
		for _, plusK := range []bool{false, true} {
			var words [16]uint64
			for lane := range words {
				words[lane] = binary.LittleEndian.Uint64(raw[offset+8*lane:])
				if plusK {
					words[lane] -= roundConstants[lane]
				}
			}
			valid := words[4] == 0x8000000000000000 && words[15] == uint64((sha512.BlockSize+32)*8)
			for lane := 5; lane < 15; lane++ {
				valid = valid && words[lane] == 0
			}
			if valid {
				var root [32]byte
				for lane := range len(root) / 8 {
					binary.BigEndian.PutUint64(root[8*lane:], words[lane])
				}
				if o.matchesRoot(&root) {
					kind := "native Extract message schedule"
					if plusK {
						kind = "native Extract W+K message schedule"
					}
					return &reconstructionHit{kind: kind, offset: int(base) + offset}
				}
			}
		}
		for _, pad := range []byte{0x36, 0x5c} {
			for _, plusK := range []bool{false, true} {
				var candidate [sha512.Size384]byte
				valid := true
				for lane := range 16 {
					word := binary.LittleEndian.Uint64(raw[offset+8*lane:])
					if plusK {
						word -= roundConstants[lane]
					}
					if lane >= len(candidate)/8 {
						if word != uint64(pad)*0x0101010101010101 {
							valid = false
							break
						}
						continue
					}
					binary.BigEndian.PutUint64(candidate[8*lane:], word)
					for i := range 8 {
						candidate[8*lane+i] ^= pad
					}
				}
				if valid {
					kind := "native SHA-384 pad schedule"
					if plusK {
						kind = "native SHA-384 W+K pad schedule"
					}
					if o.matchesPRK(&candidate) {
						return &reconstructionHit{kind: kind + " for PRK", offset: int(base) + offset}
					}
					if o.matchesCombinedKey(&candidate) {
						return &reconstructionHit{kind: kind + " for combined key", offset: int(base) + offset}
					}
				}
			}

			if o.hasCarried {
				var words [16]uint64
				for lane := range words {
					words[lane] = binary.LittleEndian.Uint64(raw[offset+8*lane:])
				}
				for _, plusK := range []bool{false, true} {
					var input [32]byte
					valid := true
					padWord := uint64(pad) * 0x0101010101010101
					for lane, word := range words {
						if plusK {
							word -= roundConstants[lane]
						}
						if lane >= len(input)/8 {
							valid = valid && word == padWord
							continue
						}
						binary.BigEndian.PutUint64(input[8*lane:], word)
						for i := range 8 {
							input[8*lane+i] ^= pad
						}
					}
					if valid && o.matchesRekeyInput(&input) {
						kind := "complete initial SHA-384 pad schedule for rekey input"
						if plusK {
							kind = "complete initial SHA-384 W+K pad schedule for rekey input"
						}
						return &reconstructionHit{kind: kind, offset: int(base) + offset}
					}
				}
			}

			if raw[offset+48] != pad || raw[offset+127] != pad {
				continue
			}
			valid := true
			for _, b := range raw[offset+48 : offset+sha512.BlockSize] {
				if b != pad {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}
			var candidate [sha512.Size384]byte
			for i := range candidate {
				candidate[i] = raw[offset+i] ^ pad
			}
			if o.matchesPRK(&candidate) {
				return &reconstructionHit{kind: "complete HMAC pad block", offset: int(base) + offset}
			}
			if o.matchesCombinedKey(&candidate) {
				return &reconstructionHit{kind: "complete HMAC pad block for combined key", offset: int(base) + offset}
			}
		}
	}
	return nil
}

type processChunk struct {
	base uint64
	data []byte
}

func reconstructFromProcessMemory(t testing.TB, pid int, o *reconstructionOracle) (*reconstructionHit, uint64) {
	t.Helper()
	regions := readablePrivateWritableRegions(t, pid)
	memory, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()

	workers := runtime.GOMAXPROCS(0)
	jobs := make(chan processChunk, workers)
	hits := make(chan *reconstructionHit, 1)
	var stopped atomic.Bool
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for chunk := range jobs {
				if stopped.Load() {
					clear(chunk.data)
					continue
				}
				if hit := processChunkHit(chunk.data, chunk.base, o); hit != nil && stopped.CompareAndSwap(false, true) {
					hits <- hit
				}
				clear(chunk.data)
			}
		}()
	}

	var scanned uint64
	for _, region := range regions {
		for address := region.start; address < region.end && !stopped.Load(); {
			remaining := region.end - address
			size := uint64(processMemoryChunkSize)
			if remaining < size {
				size = remaining
			}
			if size == 0 {
				break
			}
			data := make([]byte, int(size))
			n, readErr := memory.ReadAt(data, int64(address))
			if n != int(size) || (readErr != nil && !errors.Is(readErr, io.EOF)) {
				clear(data)
				close(jobs)
				wg.Wait()
				t.Fatalf("incomplete frozen-process read of %s at %#x: got %d of %d bytes: %v", region.name, address, n, size, readErr)
			}
			jobs <- processChunk{base: address, data: data}
			scanned += uint64(n)
			if size >= remaining {
				break
			}
			advance := size
			if advance > processMemoryOverlap {
				advance -= processMemoryOverlap
			}
			if advance == 0 {
				break
			}
			address += advance
		}
	}
	close(jobs)
	wg.Wait()
	close(hits)
	for hit := range hits {
		return hit, scanned
	}
	return nil, scanned
}

func parseReconstructionMetadata(t testing.TB, metadata reconstructionChildMetadata) (ake.SessionBinding, RekeyConfirmation, byte, uint64) {
	t.Helper()
	var binding ake.SessionBinding
	decoded, err := hex.DecodeString(metadata.Binding)
	if err != nil || len(decoded) != len(binding) {
		t.Fatalf("bad child binding: %v, %d bytes", err, len(decoded))
	}
	copy(binding[:], decoded)
	clear(decoded)
	var tag [32]byte
	decoded, err = hex.DecodeString(metadata.Tag)
	if err != nil || len(decoded) != len(tag) {
		t.Fatalf("bad child tag: %v, %d bytes", err, len(decoded))
	}
	copy(tag[:], decoded)
	clear(decoded)
	if metadata.CarriedAddress == 0 {
		t.Fatal("child reported a zero carried-secret address")
	}
	return binding, RekeyConfirmation{Epoch: metadata.Epoch, Attempt: metadata.Attempt, Tag: tag}, metadata.Direction, metadata.CarriedAddress
}

func readCapturedCarriedSecret(t testing.TB, pid int, address uint64) (carried [32]byte) {
	t.Helper()
	memory, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	n, err := memory.ReadAt(carried[:], int64(address))
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if n != len(carried) {
		t.Fatalf("read %d bytes of the active carried secret from the frozen child, want %d", n, len(carried))
	}
	return carried
}

func runProcessReconstructionMode(t *testing.T, mode string) (*reconstructionHit, uint64) {
	t.Helper()
	command := exec.Command(os.Args[0], "-test.run=^TestRekeyRootReconstructionFromProcessMemory$")
	command.Env = append(os.Environ(), reconstructionChildEnvironment+"="+mode)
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
	var metadata reconstructionChildMetadata
	if err := json.NewDecoder(stdout).Decode(&metadata); err != nil {
		t.Fatalf("child %s metadata: %v", mode, err)
	}
	binding, confirmation, direction, carriedAddress := parseReconstructionMetadata(t, metadata)
	if err := command.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stopped = true
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", command.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(status), "\nState:\tT") || strings.HasPrefix(string(status), "State:\tT") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child did not stop before its process-memory scan")
		}
		time.Sleep(time.Millisecond)
	}
	var oracle *reconstructionOracle
	if mode == "post-zero" {
		oracle = newReconstructionOracle(t, binding, confirmation, direction)
	} else {
		carried := readCapturedCarriedSecret(t, command.Process.Pid, carriedAddress)
		oracle = newReconstructionOracleWithCarried(t, binding, confirmation, direction, &carried)
		clear(carried[:])
	}
	defer oracle.close()
	return reconstructFromProcessMemory(t, command.Process.Pid, oracle)
}

func processReconstructionControls(t *testing.T) {
	t.Helper()
	var root [32]byte
	var binding ake.SessionBinding
	if _, err := rand.Read(root[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(binding[:]); err != nil {
		t.Fatal(err)
	}
	tag, err := deriveRekeyConfirmation(&root, binding, 3, 5, directionI2R)
	if err != nil {
		t.Fatal(err)
	}
	oracle := newReconstructionOracle(t, binding, RekeyConfirmation{Epoch: 3, Attempt: 5, Tag: tag}, directionI2R)
	defer oracle.close()
	inner, prk := extractState(&root)

	type control struct {
		name string
		data []byte
	}
	controls := []control{
		{name: "raw root", data: append([]byte(nil), root[:]...)},
		{name: "word-reversed root", data: func() []byte {
			reversed := reverseWordLanes32(&root)
			return append([]byte(nil), reversed[:]...)
		}()},
		{name: "raw PRK", data: append([]byte(nil), prk[:]...)},
		{name: "word-reversed PRK", data: func() []byte {
			reversed := reverseWordLanes48(&prk)
			return append([]byte(nil), reversed[:]...)
		}()},
		{name: "raw Extract inner digest", data: append([]byte(nil), inner[:]...)},
		{name: "word-reversed Extract inner digest", data: func() []byte {
			reversed := reverseWordLanes48(&inner)
			return append([]byte(nil), reversed[:]...)
		}()},
	}
	var extractBlock [sha512.BlockSize]byte
	copy(extractBlock[:], root[:])
	extractBlock[len(root)] = 0x80
	binary.BigEndian.PutUint64(extractBlock[len(extractBlock)-8:], uint64((sha512.BlockSize+len(root))*8))
	extractWords := schedule(extractBlock[:])
	for _, plusK := range []bool{false, true} {
		encoded := make([]byte, sha512.BlockSize)
		for i := range 16 {
			word := extractWords[i]
			if plusK {
				word += roundConstants[i]
			}
			binary.LittleEndian.PutUint64(encoded[8*i:], word)
		}
		name := "native Extract message schedule"
		if plusK {
			name = "native Extract W+K message schedule"
		}
		controls = append(controls, control{name: name, data: encoded})
	}
	clear(extractBlock[:])
	for _, pad := range []byte{0x36, 0x5c} {
		block := make([]byte, sha512.BlockSize)
		for i := range block {
			block[i] = pad
		}
		for i, b := range prk {
			block[i] ^= b
		}
		controls = append(controls, control{name: fmt.Sprintf("complete %02x pad", pad), data: append([]byte(nil), block...)})
		words := schedule(block)
		for _, plusK := range []bool{false, true} {
			encoded := make([]byte, 16*8)
			for i := range 16 {
				word := words[i]
				if plusK {
					word += roundConstants[i]
				}
				binary.LittleEndian.PutUint64(encoded[8*i:], word)
			}
			name := fmt.Sprintf("native %02x schedule", pad)
			if plusK {
				name = fmt.Sprintf("native %02x W+K schedule", pad)
			}
			controls = append(controls, control{name: name, data: encoded})
		}
		clear(block)
	}

	for i, control := range controls {
		t.Run("process scanner "+control.name, func(t *testing.T) {
			raw := make([]byte, 311)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			copy(raw[7+i*3:], control.data)
			if hit := processChunkHit(raw, 0x1000, oracle); hit == nil {
				t.Fatal("the process-memory scanner did not recover its planted control")
			}
			clear(raw)
		})
	}

	t.Run("process chunk boundary", func(t *testing.T) {
		raw := make([]byte, processMemoryChunkSize+sha512.BlockSize)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		block := make([]byte, sha512.BlockSize)
		for i := range block {
			block[i] = 0x36
		}
		for i, b := range prk {
			block[i] ^= b
		}
		copy(raw[processMemoryChunkSize-64:], block)
		var hit *reconstructionHit
		for offset := 0; offset < len(raw) && hit == nil; {
			end := offset + processMemoryChunkSize
			if end > len(raw) {
				end = len(raw)
			}
			hit = processChunkHit(raw[offset:end], uint64(offset), oracle)
			if end == len(raw) {
				break
			}
			offset = end - processMemoryOverlap
		}
		if hit == nil {
			t.Fatal("the process-memory scanner missed a root-equivalent HMAC-pad representation across a chunk boundary")
		}
		clear(block)
		clear(raw)
	})
	clear(root[:])
	clear(inner[:])
	clear(prk[:])
}

func processCombinerReconstructionControls(t *testing.T) {
	t.Helper()
	var carried, input [32]byte
	var binding ake.SessionBinding
	if _, err := rand.Read(carried[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(input[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(binding[:]); err != nil {
		t.Fatal(err)
	}
	trace := referenceCombiner(&carried, &input, binding, 19)
	tag, err := deriveRekeyConfirmation(&trace.epochRoot, binding, 19, 23, directionI2R)
	if err != nil {
		t.Fatal(err)
	}
	oracle := newReconstructionOracleWithCarried(t, binding, RekeyConfirmation{Epoch: 19, Attempt: 23, Tag: tag}, directionI2R, &carried)
	defer oracle.close()

	type control struct {
		name string
		data []byte
		want string
	}
	controls := []control{
		{name: "raw rekey input", data: append([]byte(nil), input[:]...), want: "rekey input"},
		{name: "word-reversed rekey input", data: func() []byte {
			reversed := reverseWordLanes32(&input)
			return append([]byte(nil), reversed[:]...)
		}(), want: "rekey input"},
		{name: "raw combined key", data: append([]byte(nil), trace.p[:]...), want: "combined key"},
		{name: "word-reversed combined key", data: func() []byte {
			reversed := reverseWordLanes48(&trace.p)
			return append([]byte(nil), reversed[:]...)
		}(), want: "combined key"},
	}
	for _, pad := range []byte{0x36, 0x5c} {
		inputPad := hmacPadBlock(input[:], pad)
		combinedPad := hmacPadBlock(trace.p[:], pad)
		controls = append(controls,
			control{name: fmt.Sprintf("rekey input %02x pad prefix", pad), data: append([]byte(nil), inputPad[:len(input)]...), want: "rekey input"},
			control{name: fmt.Sprintf("rekey input %02x schedule prefix", pad), data: initialSchedulePrefix(input[:], pad, false), want: "rekey input"},
			control{name: fmt.Sprintf("rekey input %02x W+K schedule prefix", pad), data: initialSchedulePrefix(input[:], pad, true), want: "rekey input"},
			control{name: fmt.Sprintf("combined key %02x pad prefix", pad), data: append([]byte(nil), combinedPad[:len(trace.p)]...), want: "combined key"},
			control{name: fmt.Sprintf("combined key %02x schedule prefix", pad), data: initialSchedulePrefix(trace.p[:], pad, false), want: "combined key"},
			control{name: fmt.Sprintf("combined key %02x W+K schedule prefix", pad), data: initialSchedulePrefix(trace.p[:], pad, true), want: "combined key"},
			control{name: fmt.Sprintf("complete rekey input %02x pad", pad), data: append([]byte(nil), inputPad[:]...), want: "rekey input"},
			control{name: fmt.Sprintf("complete rekey input %02x schedule", pad), data: laterScheduleEncoding(inputPad[:], 0, false), want: "rekey input"},
			control{name: fmt.Sprintf("complete rekey input %02x W+K schedule", pad), data: laterScheduleEncoding(inputPad[:], 0, true), want: "rekey input"},
			control{name: fmt.Sprintf("complete combined key %02x pad", pad), data: append([]byte(nil), combinedPad[:]...), want: "combined key"},
			control{name: fmt.Sprintf("complete combined key %02x schedule", pad), data: laterScheduleEncoding(combinedPad[:], 0, false), want: "combined key"},
			control{name: fmt.Sprintf("complete combined key %02x W+K schedule", pad), data: laterScheduleEncoding(combinedPad[:], 0, true), want: "combined key"},
		)
		clear(inputPad[:])
		clear(combinedPad[:])
	}

	for _, control := range controls {
		t.Run("process scanner "+control.name, func(t *testing.T) {
			raw := make([]byte, 384)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			copy(raw[64:], control.data)
			hit := processChunkHit(raw, 0x1000, oracle)
			if hit == nil {
				t.Fatal("the process-memory scanner did not recover its planted combiner control")
			} else if !strings.Contains(hit.kind, control.want) {
				t.Fatalf("process scanner recovered planted %s through %s", control.want, hit.kind)
			}
			clear(raw)
		})
	}
	clear(carried[:])
	clear(input[:])
	clear(trace.contextAAD)
	clear(trace.x[:])
	clear(trace.cq[:])
	clear(trace.ch[:])
	clear(trace.tq[:])
	clear(trace.th[:])
	clear(trace.p[:])
	clear(trace.epochRoot[:])
	clear(trace.nextRekeySecret[:])
}

func TestRekeyRootReconstructionFromProcessMemory(t *testing.T) {
	if mode := os.Getenv(reconstructionChildEnvironment); mode != "" {
		runReconstructionChild(t, mode)
		return
	}
	if os.Getenv("AKE_PROCESS_RECONSTRUCTION") != "1" {
		t.Log("AKE_PROCESS_RECONSTRUCTION is not 1: no process-memory reconstruction probe")
		return
	}
	processReconstructionControls(t)
	processCombinerReconstructionControls(t)

	t.Run("live responder candidate is recoverable", func(t *testing.T) {
		hit, scanned := runProcessReconstructionMode(t, "live-candidate")
		if hit == nil {
			t.Fatalf("scanned %d bytes but did not recover the intentionally live responder epoch root", scanned)
		}
		t.Logf("recovered intentionally live root-equivalent material as %s after scanning %d bytes", hit.kind, scanned)
	})

	t.Run("retained rekey input plus captured carried secret is recoverable", func(t *testing.T) {
		hit, scanned := runProcessReconstructionMode(t, "live-input")
		if hit == nil {
			t.Fatalf("scanned %d bytes but did not reconstruct the root from the intentionally retained rekey input and captured active carried secret", scanned)
		}
		if !strings.Contains(hit.kind, "rekey input") {
			t.Fatalf("reconstruction used %s, want the retained rekey-input lane", hit.kind)
		}
		t.Logf("reconstructed the root through %s after scanning %d bytes", hit.kind, scanned)
	})

	for _, mode := range []string{"post-stage", "post-zero"} {
		t.Run(mode, func(t *testing.T) {
			hit, scanned := runProcessReconstructionMode(t, mode)
			if hit != nil {
				t.Fatalf("reconstructed root-equivalent material as %s at process address %#x after scanning %d bytes", hit.kind, hit.offset, scanned)
			}
			coverage := "byte-stride raw root, PRK, Extract-inner and structurally recognized full-block candidates, plus the enumerated 8-byte-aligned combined-key and pad-prefix candidates"
			if mode == "post-stage" {
				coverage += " or active-carried-secret-plus-rekey-input candidates"
			}
			t.Logf("no epoch root was reconstructed from %s after processing %d readable private writable bytes including chunk overlap; later schedule fragments were inverted only by the selected dead-stack probe, paired SHA-384 midstates and separated combiner-share combinations were not combined", coverage, scanned)
		})
	}
}
