// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"edo.dev/ake"
)

// packageNames returns every name the package declares at its top level in
// its non-test files, and the source of those files.
func packageNames(t *testing.T) (map[string]bool, string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	var source strings.Builder
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(raw)
		file, err := parser.ParseFile(fset, name, raw, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				names[decl.Name.Name] = true
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						names[spec.Name.Name] = true
					case *ast.ValueSpec:
						for _, n := range spec.Names {
							names[n.Name] = true
						}
					}
				}
			}
		}
	}
	return names, source.String()
}

// The names of the package that its documentation uses are names the
// package declares: an event, an error, a type or a function the
// documentation names under another spelling is one a reader cannot find.
// The names read are those that begin as the package's types, events and
// errors do. The standard library's names it uses are names its code calls.
func TestPackageDocumentationNamesWhatThePackageDeclares(t *testing.T) {
	names, source := packageNames(t)
	doc := foldDocument(t, "doc.go")
	// A name after a dot is another package's or a field's, as in
	// ake.ErrUsage and LinkOutput.Opened.
	own := regexp.MustCompile(`\b(?:Link|Driver|Channel|Err|Purpose|Record)[A-Z]\w*`)
	seen := 0
	for _, span := range own.FindAllStringIndex(doc, -1) {
		if span[0] > 0 && doc[span[0]-1] == '.' {
			continue
		}
		name := doc[span[0]:span[1]]
		seen++
		if !names[name] {
			t.Errorf("doc.go names %s, which the package does not declare", name)
		}
	}
	if seen == 0 {
		t.Fatal("doc.go names nothing of the package: the pattern reads nothing")
	}
	for _, call := range regexp.MustCompile(`\bcipher\.\w+`).FindAllString(doc, -1) {
		if !strings.Contains(source, call+"(") {
			t.Errorf("doc.go names %s, which the package does not call", call)
		}
	}
}

// ratchetCalls returns the names that ratchetStep calls, a selector written
// in full.
func ratchetCalls(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "record.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Name.Name != "ratchetStep" {
			continue
		}
		ast.Inspect(f.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					calls = append(calls, fun.Name)
				case *ast.SelectorExpr:
					if x, ok := fun.X.(*ast.Ident); ok {
						calls = append(calls, x.Name+"."+fun.Sel.Name)
					}
				}
			}
			return true
		})
	}
	return calls
}

// What doc.go says of the record IV, the ratchet, the AES key schedules and
// the record layer's one-block expansion, the refusal of a plaintext too
// long, the helper a port of Delivery takes, the causes of a probe, the
// delays drawn and the idle hour at an endpoint whose echoes are spent, and
// what SPEC.md section 13 says of a handshake refused for its options, holds
// the implementation's words and numbers: the AEAD that draws the IV,
// HMAC-SHA-384 computed by the package's own hmacSHA384Label, a cipher from
// aes.NewCipher, the package's stack-only hkdfSHA384, an error wrapping
// ake.ErrUsage, readSystemRandom in random.go, four causes of a probe
// besides the application, a delay drawn up to half the step again, the
// same idle hour as the specification measures, and the rule number of the
// probe.
func TestPackageDocumentationIVRatchetAndProbeSentences(t *testing.T) {
	names, source := packageNames(t)
	if calls := ratchetCalls(t); !names["hmacSHA384Label"] || !slices.Equal(calls, []string{"hmacSHA384Label", "hmacSHA384Label", "hmacSHA384Label", "clear"}) {
		t.Fatalf("ratchetStep calls %v: the ratchet is not the package's own HMAC-SHA-384, and the sentence below holds nothing", calls)
	}
	if !strings.Contains(source, "aes.NewCipher(") {
		t.Error("the package makes no cipher with aes.NewCipher, whose key schedule doc.go says stays on the heap")
	}
	if !names["hkdfSHA384"] || !names["hkdfSHA384Pass"] {
		t.Error("the package does not declare the stack-only one-block expansion that doc.go names")
	}
	if got := strings.Count(source, "hkdfSHA384Pass("); got != 3 {
		t.Errorf("hkdfSHA384Pass occurs %d times in declarations and calls, want its declaration and the secret and public calls", got)
	}
	if strings.Contains(source, "hkdf.Key") || strings.Contains(source, "hkdf.Extract") {
		t.Error("the package derives with crypto/hkdf's Key or Extract, of which doc.go says nothing")
	}
	if !errors.Is(errTooLarge, ake.ErrUsage) {
		t.Errorf("the refusal of a plaintext no record carries, %v, does not wrap ake.ErrUsage", errTooLarge)
	}
	// The helper a port of Delivery takes is declared in the file doc.go
	// names, and delivery.go calls it.
	helper, err := parser.ParseFile(token.NewFileSet(), "../internal/reference/random.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	declared := false
	for _, decl := range helper.Decls {
		if f, ok := decl.(*ast.FuncDecl); ok && f.Recv == nil && f.Name.Name == "readSystemRandom" {
			declared = true
		}
	}
	delivery, err := os.ReadFile("../internal/reference/delivery.go")
	if err != nil {
		t.Fatal(err)
	}
	if !declared || !strings.Contains(string(delivery), "readSystemRandom(") {
		t.Errorf("internal/reference/random.go declares readSystemRandom: %v; delivery.go calls it: %v", declared, strings.Contains(string(delivery), "readSystemRandom("))
	}
	// The second thing a port takes: text.go declares Delivery's Format,
	// which calls writeName, declared there too.
	text, err := parser.ParseFile(token.NewFileSet(), "../internal/reference/text.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var format, name bool
	for _, decl := range text.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if f.Recv == nil && f.Name.Name == "writeName" {
			name = true
		}
		if f.Recv != nil && f.Name.Name == "Format" && len(f.Recv.List) == 1 {
			if star, ok := f.Recv.List[0].Type.(*ast.StarExpr); ok {
				if ident, ok := star.X.(*ast.Ident); ok && ident.Name == "Delivery" {
					ast.Inspect(f.Body, func(n ast.Node) bool {
						if call, ok := n.(*ast.CallExpr); ok {
							if fn, ok := call.Fun.(*ast.Ident); ok && fn.Name == "writeName" {
								format = true
							}
						}
						return true
					})
				}
			}
		}
	}
	if !format || !name {
		t.Errorf("internal/reference/text.go declares a Format of *Delivery that calls writeName: %v; declares writeName: %v", format, name)
	}
	doc := foldDocument(t, "doc.go")
	for _, words := range []string{
		"The IV is drawn for each record by cipher.NewGCMWithRandomNonce, so by Go's cryptographic module (its SP 800-90A DRBG in FIPS mode, the operating system's generator otherwise), never from crypto/rand.Reader",
		"Each step of the ratchet is HMAC-SHA-384 under the chain key, computed in arrays the package clears before the step returns",
		"Those arrays, on the stack, hold the two pads of the chain key, from which that key would follow; the package's tests find neither pad on the heap after a step, nor as the bytes of the pad on the stack below the step's caller.",
		"The code of a Link's options refusal, HMAC-SHA-384 under the refusal key, is computed the same way, and the tests find neither pad of that key on the heap or as the bytes of the pad on the stack below the caller of that HMAC. What SHA-384 leaves in its frames is followed by a call through the same non-inlined HMAC frame under a public zero key",
		"Package ake writes the exports a Channel or a Link takes from a Session, the record root, the rekey input, the secret a Link's channel root is derived from and the refusal key, into memory this package holds and clears, and every key derived from them is written through a pointer. Package ake makes those exports with an owned SHA-384 object that it overwrites with a public computation before return; of a Link's three exports the channel tag, which is not secret, is derived last.",
		"The record layer's HKDF-SHA384 derivations extract a 48-byte PRK with a zero salt and expand it to 32 bytes. They run in fixed stack arrays that the package clears, repeat the same non-inlined pass under an all-zero public key, and repeat the last derivations under a public zero root through the caller frames that handled the secret. These overwrites change no protocol output. They are measured best-effort erasure, not a guarantee made by the Go language or compiler.",
		"The checked-in optimized-build stack tests search after NewChannel, every rekey step, and the Link handshake paths for the complete record root, Link secrets, chain keys, rekey inputs and epoch roots that those calls handled.",
		"Seal and Open clear their caller-owned message and next-chain keys after use or transfer. The dead-stack tests find no copy of either output, the source chain key or either pad of that key below the caller of Seal or Open on amd64 and 386.",
		"The package erases the keys it holds. Each Seal and each Open makes an AES-256 cipher under the record's message key, and the key schedule of that cipher, which begins with the message key, stays in heap objects the package cannot reach or clear until the runtime reclaims them.",
		"The package's expansions, of the chain keys, the first rekey secret, the rekey confirmations and the root of a Link's channel, use the stack-only HKDF-SHA384 operations described above.",
		"Seal refuses a plaintext that no record can carry, longer than one AES-GCM encryption takes (2^32 - 2 blocks of 16 bytes) or than an int holds with what the frame adds, with an error wrapping ake.ErrUsage.",
		"A port takes delivery.go and two things from outside it: readSystemRandom in random.go,",
		"and, in text.go, Delivery's Format method with the writeName it calls, with which fmt prints a Delivery as its name alone. A port without the second prints, with fmt, the fields of a Delivery, its stream identifiers, counters and timers among them, though not its messages.",
		"something makes it probe: a hint, a frame for a channel it does not hold, the peer's records refused as too far ahead, or a handshake of the peer's refused for its options.",
		"probes only for the four reasons \"A silent peer\" names",
		"A Driver's data frame is 44 bytes more than its plaintext",
		"a Link's is 52, with its channel tag as well; and a Link's control frame is 50 bytes",
		"Later versions may add errors, LinkEvent and DriverEvent values and reasons in Dropped.",
		"A Link compares the times it is given and needs them not to go backwards further than calls made at the same moment bring about: a goroutine that reads time.Now() before it waits for the Link's lock can hand it a time a little older than the call before it had, and what is due at the newer time and not at the older one is done by a later call (Link).",
	} {
		if !strings.Contains(doc, words) {
			t.Errorf("doc.go does not say: %s", words)
		}
	}
	// The jitter of a request: the step and up to half of it again.
	l := upLinkSim(t).a.l
	for range 1000 {
		if d := l.jitter(1000); d < 1000 || d > 1500 {
			t.Fatalf("a delay drawn from a step of 1000 is %d, outside 1000 to 1500", d)
		}
	}
	checkStatedNumbers(t, "doc.go", doc, []statedNumber{
		{`eight rekey timeouts and drawn up to (\w+(?: \w+)?) as long again`, []string{"half"}},
	})
	// The idle hour is measured once, and the two documents state it alike.
	idle := regexp.MustCompile(`measured once, cost (\w+) requests and hints at (?:this|that) endpoint and (\w+) probes at the peer`)
	inDoc := idle.FindStringSubmatch(doc)
	inSpec := idle.FindStringSubmatch(specLinkSection(t))
	if inDoc == nil || inSpec == nil || inDoc[1] != inSpec[1] || inDoc[2] != inSpec[2] {
		t.Errorf("doc.go states the idle hour as %q and SPEC.md as %q; want the one measurement in both", inDoc, inSpec)
	}
	// Rule 5 refers to the rule of the probe by its number, and says what
	// a flood of mismatched handshakes costs.
	section := specLinkSection(t)
	probeRule := regexp.MustCompile(`(\d+)\. \*Probe\.\*`).FindStringSubmatch(section)
	if probeRule == nil {
		t.Fatal("SPEC.md section 13 has no rule named Probe")
	}
	checkStatedNumbers(t, "SPEC.md section 13", section, []statedNumber{
		{`starts a probe of that channel, as a hint does \(rule 13\), within rule (\d+), and destroys nothing for the refusal`, []string{probeRule[1]}},
	})
	// The wait of a seek that a failed probe begins after a request was
	// brought forward beside a channel gives way to the time another rule
	// sets: the peer's abandoned record sets it from the confirmation step.
	link := foldDocument(t, "link.go")
	for _, words := range []string{
		"then the request comes when those are over, or earlier or later where another rule of SPEC.md section 13 sets it (rule 2), as when the peer's abandoned record gives the channel up meanwhile.",
		"makes its first request eight rekey timeouts after the hint, or earlier or later where another rule of SPEC.md section 13 sets it (rule 2), as when the peer's abandoned record gives the channel up meanwhile.",
		"last did this, where it would otherwise be made at once, or earlier or later where another rule sets it (rule 2 of SPEC.md section 13).",
	} {
		if !strings.Contains(link, words) {
			t.Errorf("link.go does not say: %s", words)
		}
	}
	for _, words := range []string{
		"A flood of such handshakes starts no more probes than as many hints.",
		"Unlike a hint, such a handshake brings no request forward",
		"Not confirmed within `T / 2`, the endpoint seals one abandoned record on the channel and sends it once, when the channel can still seal one, then destroys the channel and seeks;",
		"The abandoned record, which the responder sends when the channel can still seal one, tells the initiator; if it is lost or not sent, the initiator learns from the responder's next handshake.",
	} {
		if !strings.Contains(section, words) {
			t.Errorf("SPEC.md section 13 does not say: %s", words)
		}
	}
}

// The package documentation says how many skipped message keys Open keeps
// and that a new Link is ticked at once, and the documentation of
// Direction and of Link.Options says what their values are and how they
// are written. Each sentence is held here as it is worded, so that an edit
// that changes what it says fails until this list follows it.
func TestDocumentsStateTheKeptKeysTheFirstTickDirectionAndOptions(t *testing.T) {
	for document, sentences := range map[string][]string{
		"doc.go": {
			"Open advances the receiving chain only after authentication and retains at most one replay window of skipped message keys.",
			"A Link not ticked yet, with nothing left to report, reports the instant one nanosecond after the zero time, which has passed at any time time.Now returns, so a new Link is ticked at once, also by an application that sets its timer only when Wake is not zero; from the first Tick on, the zero time means no timer is needed.",
		},
		"link.go": {
			"Each direction has a name, which String returns and MarshalText writes, and the names are part of what a stored or logged RecordPosition holds, so they stay as they are: \"none\" for NoDirection, \"initiator to responder\" for InitiatorToResponder and \"responder to initiator\" for ResponderToInitiator.",
			"The Go values, 0 for NoDirection, 1 and 2 for the other two, are not the direction byte of a record's header, which is 0 for a record the initiator sealed and 1 for one the responder sealed (SPEC.md section 10); encoding/gob writes the Go value.",
			"MarshalText returns the direction as String gives it, so that a RecordPosition encodes its direction as a name: encoding/json writes it as a string. A value that has no name is written as Direction(n).",
			"UnmarshalText reads what MarshalText wrote: a direction's name, or Direction(n) for any n from 0 to 255, also one that has a name. It returns an error matching ErrMalformed for anything else, and one matching ake.ErrUsage for a nil receiver, and leaves the direction as it was. The error states the length of the text it refuses and quotes its first 32 bytes at most.",
			"String returns the direction's name. Unknown numeric values are formatted as Direction(n).",
			"Options returns the options NewLink was given, as it was given them: the two identity keys, which are public, the Driver and Channel options, and the Rand reader itself, with one exception: Signer is nil, since a signer holds a private key and the options are no way to reach it.",
			"Driver.AAD is a copy, nil where NewLink was given nil and empty where it was given an empty slice, which the caller may change without changing the Link; the options cannot be changed through what Options returns. It is the zero LinkOptions on a nil Link and after Zero, as Status is.",
		},
	} {
		text := foldDocument(t, document)
		for _, words := range sentences {
			if !strings.Contains(text, words) {
				t.Errorf("%s does not say: %s", document, words)
			}
		}
	}
	// The names and the numbers the documentation of Direction gives.
	for d, name := range map[Direction]string{NoDirection: "none", InitiatorToResponder: "initiator to responder", ResponderToInitiator: "responder to initiator"} {
		if d.String() != name {
			t.Errorf("Direction %d is named %q; its documentation says %q", uint8(d), d.String(), name)
		}
	}
	if NoDirection != 0 || InitiatorToResponder != 1 || ResponderToInitiator != 2 || directionI2R != 0 || directionR2I != 1 {
		t.Error("the Go values of Direction or the header's direction bytes are not those the documentation of Direction states")
	}
}

// The documents distinguish the residue of the ratchet's HMAC from the
// record layer's stack-only one-block expansion, and state that the latter's
// public overwrite is measured best-effort erasure rather than a Go-language
// guarantee. hmacSHA384Label's documentation, SPEC.md sections 10 and 17 and
// doc.go (held here and by
// TestPackageDocumentationIVRatchetAndProbeSentences) word it alike.
func TestDocumentsDescribePublicOverwriteAndResidue(t *testing.T) {
	for document, sentences := range map[string][]string{
		"record.go": {
			"Secret callers run this same non-inlined function once more under a public key, so that public computation occupies the frame last.",
		},
		"link.go": {
			"After it copies the public code, it runs the same frame under a public zero key and clears both local outputs.",
		},
		"../SPEC.md": {
			"The record layer computes each 32-byte HKDF-SHA384 above with a zero-salt Extract and one Expand block, in fixed stack arrays that it clears. It then repeats the same non-inlined pass under an all-zero public key and repeats the last derivations under a public zero root through the caller frames that handled the secret. These overwrites change no protocol output. They are measured best-effort erasure, not a guarantee made by the Go language or compiler.",
			"Once the Channel is zeroed, heap tests find no record-layer HMAC pad block or midstate under that root and no record-layer key derived from it.",
			"The checked-in optimized-build stack tests search after `NewChannel`, every rekey step, and the Link handshake paths for the complete record root, Link secrets, chain keys, rekey inputs and epoch roots that those calls handled.",
			"The optional `TestRekeyResidueSurvey` searches for known SHA-384 values in stack snapshots. A match identifies those bytes in that build. The search supplies no estimate of how many secret bits remain unknown.",
			"Package ake makes the Session exports through an owned SHA-384 object and overwrites it with a public computation before return. These stack and heap searches are lower bounds on what a particular optimized build can retain, and the public overwrite is measured best-effort erasure, not a guarantee made by the Go language or compiler.",
			"`C_Q`, `C_H`, `T_Q`, `T_H`, then `P`, `EpochRoot_(E+1)` and, last of the outputs, `RekeySecret_(E+1)`. It also computes two HMAC-SHA384 under the public `X`, whose outputs are public and change nothing it derives: one of `\"ake-record-rekey-sx-v1\" || X`, right after `T_H`, and one of the empty string, right after `RekeySecret_(E+1)`. " +
				"Their purpose is erasure: the first runs through the stack frames of the four HMACs under `RekeySecret_E` and `RekeyInput`, the second through those of the two under `P`, and each overwrites what SHA-384 left there (section 17).",
			"The commitments, shares and outputs of the rekey combiner (section 11) use cleared arrays and public overwrite passes in the same way.",
		},
		"doc.go": {
			"The checked-in optimized-build stack tests search after NewChannel, every rekey step, and the Link handshake paths for the complete record root, Link secrets, chain keys, rekey inputs and epoch roots that those calls handled.",
			"The record layer's HKDF-SHA384 derivations extract a 48-byte PRK with a zero salt and expand it to 32 bytes. They run in fixed stack arrays that the package clears, repeat the same non-inlined pass under an all-zero public key, and repeat the last derivations under a public zero root through the caller frames that handled the secret. These overwrites change no protocol output. They are measured best-effort erasure, not a guarantee made by the Go language or compiler.",
			"The optional TestRekeyResidueSurvey searches for known SHA-384 values in stack snapshots. A match identifies those bytes in that build. The search supplies no estimate of how many secret bits remain unknown.",
			"The heap tests search for complete record-layer keys and HMAC pad states after a Channel or Link is zeroed.",
			"It also runs two HMACs under its public context, whose outputs it clears and which change nothing it derives: one with a field, after the share under the rekey input, and one with a label alone, after the next rekey secret. The first runs through the stack frames of the four HMACs with a field and the second through those of the two under the combined key, and each overwrites what SHA-384 left there.",
		},
	} {
		text := foldDocument(t, document)
		for _, words := range sentences {
			if !strings.Contains(text, words) {
				t.Errorf("%s does not say: %s", document, words)
			}
		}
		for _, count := range []string{"16 of the 32 bytes", "half of the outer pad", "Built with the purego tag"} {
			if strings.Contains(text, count) {
				t.Errorf("%s states %q, a count that holds for one build", document, count)
			}
		}
	}
}
