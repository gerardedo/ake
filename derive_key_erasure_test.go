// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding"
	"encoding/binary"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
)

const erasureWindow = 8

// erasureInput writes a value that occurs nowhere in the binary. The caller
// owns and clears dst; the temporary returned by SHA-384 is cleared here.
//
//go:noinline
func erasureInput(dst []byte, tag string) {
	sum := sha512.Sum384([]byte("ake kdf erasure test " + tag))
	copy(dst, sum[:])
	clear(sum[:])
}

func complementedSecret(secret []byte) []byte {
	out := make([]byte, len(secret))
	for i, b := range secret {
		out[i] = ^b
	}
	return out
}

// erasureSink makes the positive control an abandoned heap object.
var erasureSink []byte

//go:noinline
func abandonSecrets(secrets ...[]byte) {
	length := 0
	for _, secret := range secrets {
		length += len(secret)
	}
	buffer := make([]byte, 0, length)
	for _, secret := range secrets {
		buffer = append(buffer, secret...)
	}
	erasureSink = buffer
	erasureSink = nil
}

// referenceExtract computes HMAC-SHA384(0^48, ikm) in fixed arrays. It is
// used only to name the PRK the production derivation must not leave on the
// heap. Its goroutine ends before the dump, so its stack is outside the
// search, and it clears every temporary it owns.
//
//go:noinline
func referenceExtract(ikm []byte) (out [sha512.Size384]byte) {
	var inner [sha512.BlockSize + 5*32]byte
	var outer [sha512.BlockSize + sha512.Size384]byte
	var innerHash [sha512.Size384]byte
	for i := range sha512.BlockSize {
		inner[i] = 0x36
		outer[i] = 0x5c
	}
	copy(inner[sha512.BlockSize:], ikm)
	innerHash = sha512.Sum384(inner[:sha512.BlockSize+len(ikm)])
	copy(outer[sha512.BlockSize:], innerHash[:])
	out = sha512.Sum384(outer[:])
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
	return out
}

type derivationResidue struct {
	secrets  [][]byte
	forms    [][]byte
	controls [][]byte
	err      error
}

// complementedHMACForms returns complemented copies of both HMAC pad blocks
// and the SHA-384 midstate after each block. The production KDF's digest
// object would retain these forms if its final public pass did not replace
// its state.
func complementedHMACForms(key []byte) [][]byte {
	forms := make([][]byte, 0, 6)
	for _, constant := range []byte{0x36, 0x5c} {
		var block [sha512.BlockSize]byte
		for i := range block {
			block[i] = constant
		}
		for i := range key {
			block[i] ^= key[i]
		}
		forms = append(forms, complementedSecret(block[:]))
		h := sha512.New384()
		_, _ = h.Write(block[:])
		state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			panic(err)
		}
		midBE := state[4 : 4+sha512.Size]
		forms = append(forms, complementedSecret(midBE))
		var midLE [sha512.Size]byte
		for i := range 8 {
			binary.LittleEndian.PutUint64(midLE[8*i:], binary.BigEndian.Uint64(midBE[8*i:]))
		}
		forms = append(forms, complementedSecret(midLE[:]))
		clear(midLE[:])
		clear(state)
		clear(block[:])
		h.Reset()
		var public [sha512.BlockSize]byte
		_, _ = h.Write(public[:])
		_ = h.Sum(nil)
	}
	return forms
}

func hmacPad(key []byte, constant byte) []byte {
	pad := make([]byte, sha512.BlockSize)
	for i := range pad {
		pad[i] = constant
	}
	for i := range key {
		pad[i] ^= key[i]
	}
	return pad
}

//go:noinline
func deriveAndForget() derivationResidue {
	values := make([]byte, 7*32)
	defer clear(values)
	at := func(i int) []byte { return values[i*32 : (i+1)*32 : (i+1)*32] }
	for i, tag := range []string{"dh1", "dh2", "dh3", "dh4", "kem", "control a", "control b"} {
		erasureInput(at(i), tag)
	}
	result := derivationResidue{}
	for i := range 5 {
		result.secrets = append(result.secrets, complementedSecret(at(i)))
	}
	controlPad := hmacPad(at(5), 0x36)
	defer clear(controlPad)
	result.controls = [][]byte{complementedSecret(at(5)), complementedSecret(at(6)), complementedSecret(controlPad)}

	ikm := make([]byte, 0, 5*32)
	for i := range 5 {
		ikm = append(ikm, at(i)...)
	}
	prk := referenceExtract(ikm)
	result.secrets = append(result.secrets, complementedSecret(prk[:]))
	result.forms = append(result.forms, complementedHMACForms(prk[:])...)
	clear(prk[:])
	clear(ikm)

	key, err := deriveKey([][]byte{at(0), at(1), at(2), at(3)}, at(4),
		"test-spk-v1", "test-session-v1", make([]byte, sha512.Size384))
	result.err = err
	if key != nil {
		result.secrets = append(result.secrets, complementedSecret(key))
		result.forms = append(result.forms, complementedHMACForms(key)...)
		clear(key)
	}
	abandonSecrets(at(5), at(6), controlPad)
	return result
}

//go:noinline
func makeAndForgetSession() derivationResidue {
	secret := make([]byte, sha512.Size384)
	erasureInput(secret, "session secret")
	control := make([]byte, sha512.Size384)
	erasureInput(control, "session control")
	controlPad := hmacPad(control, 0x36)
	defer clear(controlPad)
	result := derivationResidue{controls: [][]byte{complementedSecret(control), complementedSecret(controlPad)}}

	s, err := newSession(secret, RoleInitiator, make([]byte, sha512.Size384), SessionBinding{})
	if err != nil {
		result.err = err
		clear(control)
		return result
	}
	result.secrets = append(result.secrets,
		complementedSecret(s.state.keys.secret),
		complementedSecret(s.state.keys.send),
		complementedSecret(s.state.keys.recv),
	)
	result.forms = append(result.forms, complementedHMACForms(s.state.keys.secret)...)
	var exported [32]byte
	if err := exportInto(s.state, "erasure-test-export", &exported); err != nil {
		result.err = err
	} else {
		result.secrets = append(result.secrets, complementedSecret(exported[:]))
	}
	clear(exported[:])
	s.Zero()
	abandonSecrets(control, controlPad)
	clear(control)
	return result
}

func heapAfterEndedGoroutine(t *testing.T, run func() derivationResidue) (derivationResidue, []byte) {
	t.Helper()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	before := runtime.NumGoroutine()
	done := make(chan derivationResidue, 1)
	go func() { done <- run() }()
	result := <-done
	for deadline := time.Now().Add(10 * time.Second); runtime.NumGoroutine() > before; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatalf("the derivation goroutine did not end")
		}
	}

	path := filepath.Join(t.TempDir(), "heap")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	debug.WriteHeapDump(file.Fd())
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	dump, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range dump {
		dump[i] = ^dump[i]
	}
	return result, dump
}

func assertNoErasureResidue(t *testing.T, result derivationResidue, dump []byte) {
	t.Helper()
	defer clear(dump)
	if result.err != nil {
		t.Fatal(result.err)
	}
	for i, control := range result.controls {
		if !bytes.Contains(dump, control) {
			t.Fatalf("heap-dump control %d was not found", i)
		}
	}
	for i, secret := range result.secrets {
		if first, last, found := erasureWindowsIn(dump, secret); found {
			t.Errorf("secret %d left at least %d consecutive bytes on the heap, covering bytes %d through %d", i, erasureWindow, first, last)
		}
	}
	for i, form := range result.forms {
		if bytes.Contains(dump, form) {
			t.Errorf("secret HMAC form %d remains on the heap", i)
		}
	}
}

// compilerMovesToHeap asks the compiler where a local variable lives: it
// builds the package in dir with the escape analysis printed and looks for
// the line that moves the variable called name, which the function called
// function declares in the file called file, to the heap. It reports whether
// the answer could be had at all, and if not, why.
func compilerMovesToHeap(t *testing.T, dir, file, function, name string) (moved, asked bool, why string) {
	t.Helper()
	path := filepath.Join(dir, file)
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	line := 0
	for _, decl := range parsed.Decls {
		declared, ok := decl.(*ast.FuncDecl)
		if !ok || declared.Recv != nil || declared.Name.Name != function {
			continue
		}
		ast.Inspect(declared.Body, func(n ast.Node) bool {
			if spec, ok := n.(*ast.ValueSpec); ok {
				for _, ident := range spec.Names {
					if ident.Name == name {
						line = fset.Position(ident.Pos()).Line
					}
				}
			}
			return true
		})
	}
	if line == 0 {
		t.Fatalf("%s in %s declares no variable named %s: the test does not know which memory it searches", function, path, name)
	}

	tool, err := exec.LookPath("go")
	if err != nil {
		return false, false, "the go tool is not on the path"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	version, err := exec.CommandContext(ctx, tool, "env", "GOVERSION").Output()
	if err != nil {
		return false, false, "go env GOVERSION: " + err.Error()
	}
	if got := strings.TrimSpace(string(version)); got != runtime.Version() {
		return false, false, "the go tool on the path is " + got + " and this test was built with " + runtime.Version()
	}
	// The escape analysis goes to standard error; a build that succeeds
	// writes nothing else, and leaves no file for a package that is not a
	// command.
	output, err := exec.CommandContext(ctx, tool, "build", "-gcflags=-m", "./"+filepath.ToSlash(dir)).CombinedOutput()
	if err != nil {
		t.Fatalf("go build -gcflags=-m: %v\n%s", err, output)
	}
	where := regexp.QuoteMeta(filepath.ToSlash(path)) + `:` + strconv.Itoa(line)
	movedLine := regexp.MustCompile(`(?m)^(\./)?` + where + `:\d+: moved to heap: ` + regexp.QuoteMeta(name) + `$`)
	return movedLine.Match(output), true, ""
}

// requireHeapObject fails the test when the compiler keeps the named local
// off the heap, where a heap dump does not show it and a search of the dump
// for its contents would pass whether it was cleared or not. When the
// compiler cannot be asked, it says so in the test's log.
func requireHeapObject(t *testing.T, dir, file, function, name, what string) {
	t.Helper()
	switch moved, asked, why := compilerMovesToHeap(t, dir, file, function, name); {
	case !asked:
		t.Logf("%s is not shown to be a heap object: %s", what, why)
	case !moved:
		t.Fatalf("the compiler keeps %s off the heap, where a heap dump does not show it", what)
	}
}

// deriveKey joins the four DH values and the ML-KEM shared secret in its
// array ikm and clears it before it returns. The test searches a heap dump
// for them, and a heap dump holds that array only because the compiler
// moves it to the heap: it escapes through the hash.Hash the derivation
// writes it to. Were it kept in deriveKey's frame, the search for the DH
// values and the ML-KEM secret would pass whether the array was cleared or
// not, so the test asks the compiler first and fails when the array is not
// a heap object. When the go tool is not on the path, or is another release
// than the one that built the test, the compiler is not asked, and the test
// says so in its log. The compiler is asked about the package as go build
// compiles it; a test binary built with other compiler flags, -race or
// -gcflags, may place the array differently.
func TestDeriveKeyLeavesNoInputPRKOrOutputOnTheHeap(t *testing.T) {
	skipUnlessOptimized(t)
	requireHeapObject(t, ".", "agree.go", "deriveKey", "ikm", "deriveKey's input keying material")
	result, dump := heapAfterEndedGoroutine(t, deriveAndForget)
	assertNoErasureResidue(t, result, dump)
}

// A Session derives its secret, its directional keys and its exports
// through the HMAC of internal/hkdf32, whose two pads and inner hash are
// arrays it writes to a hash.Hash and clears. The test searches a heap dump
// for the forms those arrays take under the session secret, and a heap dump
// holds the arrays only because the compiler moves them to the heap for
// that call. Were they kept in the HMAC's frame, the search would pass
// whether they were cleared or not, so the test asks the compiler first, as
// the derive-key test does, and fails when one is not a heap object.
func TestSessionKDFLeavesNoSecretDirectionalKeyOrExportOnTheHeapAfterZero(t *testing.T) {
	skipUnlessOptimized(t)
	for _, name := range []string{"innerPad", "outerPad", "innerHash"} {
		requireHeapObject(t, "internal/hkdf32", "hkdf32.go", "hmac", name, "the HKDF's "+name)
	}
	result, dump := heapAfterEndedGoroutine(t, makeAndForgetSession)
	assertNoErasureResidue(t, result, dump)
}

// erasureWindowsIn looks in dump for every run of erasureWindow consecutive
// bytes of secret, and reports whether any was found and the first and the
// last byte of secret that a found run covers.
func erasureWindowsIn(dump, secret []byte) (first, last int, found bool) {
	for i := 0; i+erasureWindow <= len(secret); i++ {
		if !bytes.Contains(dump, secret[i:i+erasureWindow]) {
			continue
		}
		if !found {
			first, found = i, true
		}
		last = i + erasureWindow - 1
	}
	return first, last, found
}
