// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/aes"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// statedNumber is one place where a document states numbers that the code
// decides: a pattern that finds the sentence or the table row, with one
// capture group for each number, and what each group reads when the
// document agrees with the code. The pattern is matched against the
// document with every run of white space, and in a Go file every comment
// mark, folded into one space, so a sentence is found however it is
// wrapped.
type statedNumber struct {
	pattern string
	want    []string
}

// foldDocument returns the text of a document as statedNumber patterns see
// it. For a Go file that is the text of its comments.
func foldDocument(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.HasSuffix(path, ".go") {
		var comment []string
		for _, line := range strings.Split(text, "\n") {
			if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
				comment = append(comment, rest)
			}
		}
		text = strings.Join(comment, "\n")
	}
	return strings.Join(strings.Fields(text), " ")
}

// numberToken finds what counts as one number that a document states: a
// hexadecimal value, a power of two with or without something taken off
// it, or a decimal number. A match is not a stated number where it is part
// of a name, as in SHA-384, ML-KEM-1024, X25519, uint32be or a label's -v1.
var numberToken = regexp.MustCompile(`0x[0-9A-Fa-f]+|2\^\d+(?:-\d+)?|\d+(?:\.\d+)?`)

// statedNumbers returns the positions in text of the numbers it states.
func statedNumbers(text string) []int {
	alnum := func(b byte) bool {
		return b == '_' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
	}
	var at []int
	for _, span := range numberToken.FindAllStringIndex(text, -1) {
		start, end := span[0], span[1]
		switch {
		case start > 0 && (alnum(text[start-1]) || text[start-1] == '.'):
		case start > 1 && text[start-1] == '-' && alnum(text[start-2]):
		case end < len(text) && alnum(text[end]):
		default:
			at = append(at, start)
		}
	}
	return at
}

// checkStatedNumbers holds every row against the text of one document: the
// pattern is found at least once, and wherever it is found each group reads
// what the code gives. It reports how many numbers the document states and
// how many of them the rows read.
func checkStatedNumbers(t *testing.T, document, text string, rows []statedNumber) {
	t.Helper()
	stated := statedNumbers(text)
	held := map[int]bool{}
	for _, row := range rows {
		pattern := regexp.MustCompile(row.pattern)
		if pattern.NumSubexp() != len(row.want) {
			t.Fatalf("%s: the pattern %s has %d groups for %d values", document, row.pattern, pattern.NumSubexp(), len(row.want))
		}
		matches := pattern.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			t.Errorf("%s: nothing has the form %s; where the sentence was reworded the pattern follows it, and where its number moved the document is wrong", document, row.pattern)
		}
		for _, match := range matches {
			for i, want := range row.want {
				start, end := match[2*i+2], match[2*i+3]
				if got := text[start:end]; got != want {
					t.Errorf("%s says %s where the implementation has %s, in %q", document, got, want, text[match[0]:match[1]])
				}
				for _, at := range stated {
					if start <= at && at < end {
						held[at] = true
					}
				}
			}
		}
	}
	t.Logf("%s states %d numbers; %d of them are read here and compared with the implementation", document, len(stated), len(held))
}

// decimal writes a number as the documents do.
func decimal(n int) string { return strconv.Itoa(n) }

// hexByte writes a one-byte code as the documents do.
func hexByte(n int) string { return fmt.Sprintf("0x%02x", n) }

// specOutsideTheLink returns the folded text of SPEC.md without section 13,
// whose numbers are held by the tests of the record package.
func specOutsideTheLink(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	before, rest, found := strings.Cut(string(raw), "\n## 13. Link\n")
	_, after, foundEnd := strings.Cut(rest, "\n## 14. ")
	if !found || !foundEnd {
		t.Fatal("SPEC.md has no section 13 followed by a section 14")
	}
	return strings.Join(strings.Fields(before+"\n## 14. "+after), " ")
}

// goVersions returns the minimum Go release line and the preferred patch
// release that go.mod and AGENTS.md name for repository verification.
func goVersions(t *testing.T) (release, toolchain string) {
	t.Helper()
	module, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	directive := regexp.MustCompile(`(?m)^go (\d+\.\d+)(?:\.\d+)?$`).FindSubmatch(module)
	if directive == nil {
		t.Fatal("go.mod does not have a go directive")
	}
	release = string(directive[1])
	named := regexp.MustCompile(`\(Go (\d+\.\d+\.\d+)\+\)`).FindStringSubmatch(foldDocument(t, "AGENTS.md"))
	if named == nil {
		t.Fatal("AGENTS.md does not name the Go toolchain the battery runs with")
	}
	toolchain = named[1]
	directive = regexp.MustCompile(`(?m)^toolchain go(\d+\.\d+\.\d+)$`).FindSubmatch(module)
	if directive == nil || string(directive[1]) != toolchain {
		t.Fatalf("AGENTS.md pins Go %s; go.mod toolchain directive is %s", toolchain, directive)
	}
	if !strings.HasPrefix(toolchain, release+".") {
		t.Fatalf("AGENTS.md runs the battery with Go %s, which is not a patch of Go %s, the release go.mod requires", toolchain, release)
	}
	return release, toolchain
}

// The sizes, limits, budgets and codes of the handshake and the session
// that the specification states outside section 13 are the
// implementation's, each read where the specification states it: one that
// changes in the code changes in SPEC.md with it, and a number edited in
// SPEC.md alone fails here. The record layer's numbers are held by a test
// of the record package.
func TestSpecificationNumbersAreTheImplementation(t *testing.T) {
	f := newProtocolFixture(t)
	initiator, responder, msg := f.sessions(t)
	defer initiator.Zero()
	defer responder.Zero()
	nonce, _, err := initiator.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	nonceBits := decimal(8 * len(nonce))
	size := func(wire []byte, err error) int {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return len(wire)
	}
	record := f.otk.Public()
	bundleFixed := size(f.bundle.Marshal()) - len(f.bundle.PartyID)
	recordSize := size(record.Marshal())
	messageFixed := size(msg.Marshal()) - len(msg.InitiatorID) - len(msg.ResponderID) - len(msg.AppInfo)
	envelopeFixed := 2 + 4 + envelopeNonceSize + 4 + envelopeTagSize

	if limits := []int{MaxPartyIDLen, MaxContextLen, MaxAppInfoLen}; slices.Min(limits) != slices.Max(limits) {
		t.Fatalf("party ids, contexts and AppInfo hold %v bytes: the specification states one limit for the three", limits)
	}
	if lengths := []int{oneTimePreKeyIDLen, signedPreKeyIDLen, len(record.ID.String()), len(record.SignedPreKeyID.String())}; slices.Min(lengths) != slices.Max(lengths) {
		t.Fatalf("the two identifiers and their written forms are %v characters: the specification states one length", lengths)
	}
	// An identifier is written in hexadecimal: two characters for a byte.
	idChars, idBytes, idBits := decimal(oneTimePreKeyIDLen), decimal(oneTimePreKeyIDLen/2), decimal(oneTimePreKeyIDLen*4)
	lengthPrefix := len(lpAppend(nil, nil))
	if uint64(maxSessionSeals) != uint64(1)<<(bits.Len64(maxSessionSeals)-1) {
		t.Fatalf("the seal budget, %d, is not a power of two", uint64(maxSessionSeals))
	}
	identityKey, signature := decimal(len(f.bundle.IdentityKey)), decimal(len(f.bundle.Signature))
	x25519 := decimal(len(f.bundle.SignedPreKey))
	encapsulationKey, ciphertext := decimal(MLKEMEncapsulationKeySize), decimal(MLKEMCiphertextSize)
	partyID, envelopeAppInfo := decimal(MaxPartyIDLen), decimal(MaxEnvelopeAppInfoLen)
	// The bounds of an Envelope's plaintext and associated data are written
	// as 2^32 less a number, and where lengths are signed 32-bit integers
	// as 2^31 less a number.
	lengthBits, narrowBits := decimal(bits.Len64(math.MaxUint32)), decimal(bits.Len64(math.MaxInt32+1)-1)
	framedPlaintext, framedAAD := envelopeBounds(math.MaxInt64)
	narrowPlaintext, narrowAAD := envelopeBounds(math.MaxInt32)
	plaintextShort := decimal(int(uint64(math.MaxUint32) + 1 - framedPlaintext))
	envelopeAADShort := decimal(int(uint64(math.MaxUint32) + 1 - framedAAD))
	narrowPlaintextShort := decimal(int(uint64(math.MaxInt32) + 1 - narrowPlaintext))
	narrowAADShort := decimal(int(uint64(math.MaxInt32) + 1 - narrowAAD))
	labelFraming := decimal(len(buildAAD([]byte(envelopeAADLabel), nil)))
	// The bound of a Session record's plaintext is written as 2^36 less a
	// number, the blocks of 16 bytes it is as 2^32 less a number, and where
	// lengths are signed 32-bit integers the bound as 2^31 less a number.
	sessionWide, sessionNarrow := sessionPlaintextBounds()
	sessionBits := decimal(bits.Len64(sessionWide))
	sessionShort := decimal(int(uint64(1)<<bits.Len64(sessionWide) - sessionWide))
	gcmBlocks := sessionWide / aes.BlockSize
	gcmBlocksShort := decimal(int(uint64(math.MaxUint32) + 1 - gcmBlocks))
	sessionNarrowShort := decimal(int(uint64(math.MaxInt32) + 1 - sessionNarrow))
	sessionTag := decimal(int(uint64(math.MaxInt32)-sessionNarrow) - sessionNonceSize)
	// A Session record's associated data is a field of what the record is
	// sealed under, after the transcript hash: 2^32 less one byte, and where
	// lengths are signed 32-bit integers 2^31 less what leaves the whole of
	// it a length there, which is what it adds to an empty aad and one byte.
	var held sessionState
	sessionAADShort := decimal(int(uint64(math.MaxUint32) + 1 - maxAADFieldLength))
	sessionAADNarrowShort := decimal(len(held.transcriptAAD) + 1)
	if longest := min(maxAADFieldLength, uint64(math.MaxInt)-uint64(len(held.transcriptAAD))); shortestRefusedAAD() != longest+1 {
		t.Errorf("Seal refuses an aad from %d bytes on, and on this platform the documents' bound is %d", shortestRefusedAAD(), longest)
	}
	// An export label is the last field of what an export is derived under:
	// 2^32 less one byte, and where lengths are signed 32-bit integers 2^31
	// less what its framing adds to an empty label and one byte
	// (TestExportRefusesALabelLongerThanItsFramingLeavesALength).
	exportLabelShort := decimal(int(uint64(math.MaxUint32) + 1 - maxAADFieldLength))
	exportLabelNarrowShort := decimal(exportLabelFraming() + 1)

	checkStatedNumbers(t, "SPEC.md outside section 13, handshake and session", specOutsideTheLink(t), []statedNumber{
		// Section 3.
		{`The complete public identity is (\d+) bytes`, []string{identityKey}},
		{`ML-DSA-87 public \((\d+) bytes\), Ed25519 public \((\d+) bytes\), independent X25519 public \((\d+) bytes\)`, []string{decimal(mlDSAPublicKeySize), decimal(x25519PublicOffset - ed25519PublicOffset), x25519}},
		{`(\d+) \+ (\d+) = (\d+) bytes`, []string{decimal(mldsa.MLDSA87SignatureSize), decimal(ed25519.SignatureSize), signature}},
		{`stored form is (\d+) bytes`, []string{decimal(identityPrivateSize)}},
		{`(\d+)-byte representative and accepts only when both succeed`, []string{decimal(len(compositeRepresentative(nil)))}},
		{`X25519, (\d+)-byte public/private/shared value`, []string{x25519}},
		{`\| ML-KEM public / ciphertext / shared secret \| (\d+) / (\d+) / (\d+) bytes \|`, []string{encapsulationKey, ciphertext, decimal(kemSharedSize)}},
		{`AES-256-GCM, random (\d+)-bit nonce`, []string{nonceBits}},
		{"party id, context and `AppInfo`: 1 to (\\d+) bytes", []string{partyID}},
		{`a caller gives for an envelope: 1 to (\d+) bytes`, []string{envelopeAppInfo}},
		{`OTK id: exactly (\d+) lowercase hexadecimal ASCII characters`, []string{idChars}},
		{`signed-prekey id: exactly (\d+) lowercase hexadecimal ASCII characters`, []string{idChars}},
		{`OTK generation batch: at most (\d+) records`, []string{decimal(MaxOneTimePreKeys)}},
		// Sections 5 and 6.
		{`(\d+)-bit random identifier encoded as exactly (\d+) lowercase hexadecimal ASCII characters`, []string{idBits, idChars}},
		{"`LP` framing with (\\d+)-byte lengths and the digest uses `AAD` framing with (\\d+)-byte lengths", []string{decimal(lengthPrefix), decimal(len(buildAAD(nil)))}},
		{"The (\\d+)-bit `SPKID` is only a locator", []string{idBits}},
		// Section 7.
		{`salt=0\^(\d+), info=Info`, []string{decimal(len(kdfSalt))}},
		{"Every contribution is fixed at (\\d+) bytes, so `IKM` is (\\d+) bytes", []string{x25519, decimal(4*len(f.bundle.SignedPreKey) + kemSharedSize)}},
		// Section 9.
		{
			"a `CallerAAD` longer than a field of `AAD` can be, 2\\^(\\d+) - (\\d+) bytes \\(section 2\\), or on a platform whose lengths are signed (\\d+)-bit integers " +
				"longer than 2\\^(\\d+) - (\\d+) bytes, so that `EffectiveAAD` \\(below\\) is a length there, is the caller's mistake \\(`(\\w+)`\\)",
			// The error Session.Seal's refusal matches alone
			// (TestSealRefusesAnAADThatBuildAADRefusesBeforeItCountsTheSeal).
			[]string{lengthBits, sessionAADShort, lengthBits, narrowBits, sessionAADNarrowShort, "ErrUsage"},
		},
		{"`Seal` refuses such a `CallerAAD` the same way, before it counts the record among those the Session may seal \\(below\\)\\.", nil},
		{
			"and it is as long as a field of `AAD` can be, 2\\^(\\d+) - (\\d+) bytes \\(section 2\\), or on a platform whose lengths are signed (\\d+)-bit integers " +
				"at most 2\\^(\\d+) - (\\d+) bytes, so that `AAD\\(\"ake-export-v1\", Suite, TH, label\\)` is a length there\\. A longer label is the caller's mistake \\(`(\\w+)`\\)\\.",
			// The error the three exports' refusals match alone
			// (TestExportRefusesALabelLongerThanItsFramingLeavesALength).
			[]string{lengthBits, exportLabelShort, lengthBits, narrowBits, exportLabelNarrowShort, "ErrUsage"},
		},
		{"`CallerAppInfo` is 1 to (\\d+) bytes", []string{envelopeAppInfo}},
		{
			"`Plaintext` is at most 2\\^(\\d+) - (\\d+) bytes, so that `Ciphertext` fits the (\\d+)-bit length section 15 gives it, " +
				"and `CallerAAD` at most 2\\^(\\d+) - (\\d+) bytes, so that `EnvelopeAAD`, (\\d+) bytes longer,",
			[]string{lengthBits, plaintextShort, lengthBits, lengthBits, envelopeAADShort, labelFraming},
		},
		{
			"On a platform whose lengths are signed (\\d+)-bit integers the bounds are lower, 2\\^(\\d+) - (\\d+) and 2\\^(\\d+) - (\\d+) bytes,",
			[]string{lengthBits, narrowBits, narrowPlaintextShort, narrowBits, narrowAADShort},
		},
		{"`Ciphertext` with at most (\\d+) bytes of the rest of section 15's encoding around it", []string{decimal(maxEnvelopeFraming)}},
		{`AES-GCM nonces are random (\d+)-bit values\. A Session seals at most 2\^(\d+) records`, []string{nonceBits, decimal(bits.Len64(maxSessionSeals) - 1)}},
		{`with random (\d+)-bit nonces that is the number`, []string{nonceBits}},
		{
			"A Session record's plaintext is at most 2\\^(\\d+) - (\\d+) bytes, the `2\\^(\\d+) - (\\d+)` blocks of (\\d+) bytes one AES-GCM encryption carries \\(section 10\\), " +
				"and at most 2\\^(\\d+) - (\\d+) bytes on a platform whose lengths are signed (\\d+)-bit integers, " +
				"so that the (\\d+)-byte nonce and the ciphertext, (\\d+) bytes longer than the plaintext, together are a length there\\. " +
				"A Session refuses a longer plaintext from its caller by its length, before it counts the record among those 2\\^(\\d+), " +
				"as the caller's mistake \\(`(\\w+)`\\)\\.",
			[]string{
				sessionBits, sessionShort, lengthBits, gcmBlocksShort, decimal(aes.BlockSize),
				narrowBits, sessionNarrowShort, lengthBits,
				decimal(sessionNonceSize), sessionTag, decimal(bits.Len64(maxSessionSeals) - 1),
				// The error Session.Seal's refusal matches alone
				// (TestSealRefusesAPlaintextLongerThanTheCipherSealsByItsLength).
				"ErrUsage",
			},
		},
		// Section 15.
		{"Version is `(0x[0-9a-f]+)`", []string{hexByte(wireVersion)}},
		{"- Bundle: `(0x[0-9a-f]+)` - InitialMessage: `(0x[0-9a-f]+)` - OneTimePreKey: `(0x[0-9a-f]+)` - Envelope: `(0x[0-9a-f]+)`", []string{hexByte(kindBundle), hexByte(kindInitialMessage), hexByte(kindOneTimePreKey), hexByte(kindEnvelope)}},
		{"Party ids and `AppInfo` are strings of 1 to (\\d+) bytes", []string{partyID}},
		{
			`the (\d+) lowercase hexadecimal ASCII characters of the identifier, so each occupies (\d+) bytes on the wire, and it is those (\d+) ASCII bytes, not a (\d+)-byte binary value`,
			[]string{idChars, decimal(lengthPrefix + oneTimePreKeyIDLen), idChars, idBytes},
		},
		{"Bundle, `(\\d+) \\+ len\\(ID_B\\)` bytes", []string{decimal(bundleFixed)}},
		{`IK_B\((\d+)\) \|\| SPK_B\((\d+)\) \|\| SPKSignature\((\d+)\)`, []string{identityKey, x25519, signature}},
		{`OneTimePreKey, (\d+) bytes:`, []string{decimal(recordSize)}},
		{`OTK_B\((\d+)\) \|\| MLKEM_OTK_B\((\d+)\) \|\| OTKSignature\((\d+)\)`, []string{decimal(len(record.X25519)), encapsulationKey, decimal(len(record.Signature))}},
		{"InitialMessage, `(\\d+) \\+ len\\(ID_A\\) \\+ len\\(ID_B\\) \\+ len\\(AppInfo\\)` bytes", []string{decimal(messageFixed)}},
		{`IK_A\((\d+)\) \|\| EK_A\((\d+)\)`, []string{decimal(len(msg.IdentityKey)), decimal(len(msg.EphemeralKey))}},
		{`KEM_CT\((\d+)\) \|\| InitiatorSignature\((\d+)\)`, []string{ciphertext, decimal(len(msg.InitiatorSignature))}},
		{"Envelope, `(\\d+) \\+ len\\(InitialMessage\\) \\+ len\\(Plaintext\\)` bytes", []string{decimal(envelopeFixed)}},
		{`AES-256-GCM output, (\d+) bytes longer than the plaintext`, []string{decimal(envelopeTagSize)}},
		{`Nonce\((\d+)\) \|\| uint32be\(len\(Ciphertext\)\)`, []string{decimal(envelopeNonceSize)}},
		{"not exactly (\\d+) lowercase hexadecimal characters, an envelope ciphertext shorter than (\\d+) bytes", []string{idChars, decimal(envelopeTagSize)}},
		{
			"The (\\d+)-bit length of `Ciphertext` bounds `Plaintext` at 2\\^(\\d+) - (\\d+) bytes, and section 9 bounds the associated data at 2\\^(\\d+) - (\\d+) bytes; " +
				"both bounds are lower where lengths are signed (\\d+)-bit integers \\(section 9\\)\\.",
			[]string{lengthBits, lengthBits, plaintextShort, lengthBits, envelopeAADShort, lengthBits},
		},
		// Section 16.
		{`The generator uses random (\d+)-bit ids`, []string{idBits}},
		{"the identifier of the epoch as its (\\d+) ASCII characters", []string{idChars}},
		// Appendix A, wire kinds.
		{"begins with version `(0x[0-9a-f]+)` and a kind", []string{hexByte(wireVersion)}},
		{"\\| `(0x[0-9a-f]+)` \\| Bundle \\| (\\d+) \\+ len\\(ID_B\\) \\|", []string{hexByte(kindBundle), decimal(bundleFixed)}},
		{"\\| `(0x[0-9a-f]+)` \\| InitialMessage \\| (\\d+) \\+ len\\(ID_A\\)", []string{hexByte(kindInitialMessage), decimal(messageFixed)}},
		{"\\| `(0x[0-9a-f]+)` \\| OneTimePreKey \\| (\\d+) \\|", []string{hexByte(kindOneTimePreKey), decimal(recordSize)}},
		{"\\| `(0x[0-9a-f]+)` \\| Envelope \\| (\\d+) \\+ len\\(InitialMessage\\)", []string{hexByte(kindEnvelope), decimal(envelopeFixed)}},
		// Appendix A, sizes and limits.
		{
			"\\| an envelope's plaintext \\| at most 2\\^(\\d+) - (\\d+) bytes, 2\\^(\\d+) - (\\d+) where lengths are (\\d+)-bit \\|",
			[]string{lengthBits, plaintextShort, narrowBits, narrowPlaintextShort, lengthBits},
		},
		{
			"\\| an envelope's associated data \\| at most 2\\^(\\d+) - (\\d+) bytes, 2\\^(\\d+) - (\\d+) where lengths are (\\d+)-bit \\|",
			[]string{lengthBits, envelopeAADShort, narrowBits, narrowAADShort, lengthBits},
		},
		{
			"\\| a Session record's plaintext \\| at most 2\\^(\\d+) - (\\d+) bytes, 2\\^(\\d+) - (\\d+) where lengths are (\\d+)-bit \\|",
			[]string{sessionBits, sessionShort, narrowBits, sessionNarrowShort, lengthBits},
		},
		{
			"\\| a Session record's associated data \\| at most 2\\^(\\d+) - (\\d+) bytes, 2\\^(\\d+) - (\\d+) where lengths are (\\d+)-bit \\|",
			[]string{lengthBits, sessionAADShort, narrowBits, sessionAADNarrowShort, lengthBits},
		},
		{
			"\\| an export label \\| (\\d+) to 2\\^(\\d+) - (\\d+) bytes, 2\\^(\\d+) - (\\d+) where lengths are (\\d+)-bit \\|",
			[]string{decimal(len("x")), lengthBits, exportLabelShort, narrowBits, exportLabelNarrowShort, lengthBits},
		},
	})
}

// The numbers the README and the package documentation state beside a
// requirement, a size or a code are the module's: the Go release is the
// one go.mod requires, the toolchain AGENTS.md names is one patch of
// that release, the same in every place they name it, and the
// nonce size and the wire codes are the implementation's. The
// documentation of package prekey states no number.
func TestDocumentNumbersAreTheModules(t *testing.T) {
	release, toolchain := goVersions(t)
	f := newProtocolFixture(t)
	initiator, responder, _ := f.sessions(t)
	defer initiator.Zero()
	defer responder.Zero()
	nonce, _, err := initiator.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}

	// The documents state one length limit for a context, a party id and an
	// application info, and the smallest length each of them takes.
	if limits := []int{MaxPartyIDLen, MaxContextLen, MaxAppInfoLen}; slices.Min(limits) != slices.Max(limits) {
		t.Fatalf("party ids, contexts and application infos hold %v bytes: the documents state one limit for the three", limits)
	}
	shortest, longest := decimal(len("x")), decimal(MaxPartyIDLen)
	envelopeLongest := decimal(MaxEnvelopeAppInfoLen)
	for name, params := range map[string]SignParams{
		"an empty context":          {Context: "", PartyID: "x", Timestamp: f.now},
		"an empty party id":         {Context: "x", PartyID: "", Timestamp: f.now},
		"a context over the limit":  {Context: strings.Repeat("x", MaxContextLen+1), PartyID: "x", Timestamp: f.now},
		"a party id over the limit": {Context: "x", PartyID: strings.Repeat("x", MaxPartyIDLen+1), Timestamp: f.now},
	} {
		if err := params.validate(); err == nil {
			t.Errorf("%s is taken, and the documents give the lengths %s to %s", name, shortest, longest)
		}
	}
	if err := (SignParams{Context: "x", PartyID: strings.Repeat("x", MaxPartyIDLen), Timestamp: f.now}).validate(); err != nil {
		t.Errorf("a context of %s byte and a party id of %s bytes are refused: %v", shortest, longest, err)
	}
	// The limit the go command sets for one package when no -timeout is
	// given (go help testflag): ten minutes. The test binary cannot read
	// it, since the command passes the limit in force and not its default,
	// so the number is stated here and the document is held to it.
	const goTestDefaultTimeout = 10 * time.Minute
	minutes := map[time.Duration]string{10 * time.Minute: "ten"}[goTestDefaultTimeout]

	checkStatedNumbers(t, "README.md", foldDocument(t, "README.md"), []statedNumber{
		{`It requires Go (\d+\.\d+) or newer`, []string{release}},
		{"Handshake `Context`, party ids and `AppInfo` are (\\d+) to (\\d+) bytes of valid UTF-8", []string{shortest, longest}},
		{`Envelope application info is (\d+) to (\d+) bytes`, []string{shortest, envelopeLongest}},
	})
	// A directional key is the key of the AES that seals with it, so its
	// length decides which AES that is, and the cipher a Session seals with
	// is GCM over that key, which draws its nonce itself and puts it before
	// the ciphertext and the tag.
	directional, err := expandKey(make([]byte, 48), dirLabelInitiatorToResponder)
	if err != nil {
		t.Fatal(err)
	}
	if aead, err := new(Session).aead(directional); err != nil || aead.NonceSize() != 0 || aead.Overhead() != len(nonce)+envelopeTagSize {
		t.Fatalf("a Session seals with %v, %v; want GCM that draws a nonce of %d bytes itself and has a tag of %d", aead, err, len(nonce), envelopeTagSize)
	}
	aesBits := decimal(8 * len(directional))
	if want := "AES-" + aesBits + "-GCM"; !strings.HasSuffix(Suite, "/"+want) {
		t.Errorf("the suite %q does not end in the AEAD its sessions use, %s", Suite, want)
	}
	// A 32-bit target has an int of 32 bits, so the largest int constant it
	// takes is math.MaxInt32, which is 2^31 - 1.
	int32Bits := decimal(bits.Len64(math.MaxInt32))
	// The ProVerif release the recorded run used, which the instructions for
	// running the models name.
	results, err := os.ReadFile(filepath.Join("formal", "proverif", "RESULTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	checked := regexp.MustCompile(`ProVerif (\d+\.\d+) executable`).FindSubmatch(results)
	if checked == nil {
		t.Fatal("formal/proverif/RESULTS.md does not name the ProVerif release its run used")
	}
	proverif := string(checked[1])
	checkStatedNumbers(t, "formal/proverif/README.md", foldDocument(t, filepath.Join("formal", "proverif", "README.md")), []statedNumber{
		{`ProVerif (\d+\.\d+) is required`, []string{proverif}},
		{`ProVerif (\d+\.\d+)`, []string{proverif}},
	})

	checkStatedNumbers(t, "doc.go", foldDocument(t, "doc.go"), []statedNumber{
		{`an application info are text: each is (\d+) to (\d+) bytes of valid UTF-8`, []string{shortest, longest}},
		{`Seal draws a random (\d+)-bit nonce`, []string{decimal(8 * len(nonce))}},
		{`Session derives distinct AES-(\d+)-GCM keys for each direction`, []string{aesBits}},
		{`AES-(\d+)-GCM`, []string{aesBits}},
		{
			`distinct kind bytes \((0x[0-9a-f]+) to (0x[0-9a-f]+)\) under wire version (0x[0-9a-f]+)`,
			[]string{hexByte(min(kindBundle, kindInitialMessage, kindOneTimePreKey, kindEnvelope)), hexByte(max(kindBundle, kindInitialMessage, kindOneTimePreKey, kindEnvelope)), hexByte(wireVersion)},
		},
	})
	checkStatedNumbers(t, "prekey/doc.go", foldDocument(t, "prekey/doc.go"), nil)
	// AGENTS.md names the staticcheck release continuous integration
	// installs.
	workflow, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	installed := regexp.MustCompile(`staticcheck@(\d+\.\d+)\b`).FindSubmatch(workflow)
	if installed == nil {
		t.Fatal("the ci workflow does not install a staticcheck release")
	}
	staticcheck := string(installed[1])
	// The workflow runs staticcheck on one release line of its matrix, and
	// AGENTS.md names that line and one release of it: the toolchain it
	// runs the battery with, which the command it gives pins.
	step := regexp.MustCompile(`- name: staticcheck\s+if: matrix\.go == '(\d+\.\d+)'`).FindSubmatch(workflow)
	if step == nil {
		t.Fatal("the ci workflow does not run staticcheck on one release line of its matrix")
	}
	line := string(step[1])
	if !strings.HasPrefix(toolchain, line+".") {
		t.Errorf("the ci workflow runs staticcheck on the Go %s line, and the toolchain AGENTS.md pins, %s, is not of it", line, toolchain)
	}
	checkStatedNumbers(t, "AGENTS.md", foldDocument(t, "AGENTS.md"), []statedNumber{
		{`takes several minutes on a fast machine, and the default limit of go test is (\w+) for each package`, []string{minutes}},
		{`an int constant above 2\^(\d+) fails there`, []string{int32Bits}},
		{`\(Go (\d+\.\d+\.\d+)\+\)`, []string{toolchain}},
		{`Run staticcheck \d+\.\d+ under the Go (\d+\.\d+) line`, []string{line}},
		{`and (\d+\.\d+\.\d+) is of that line`, []string{toolchain}},
		{`GOTOOLCHAIN=go(\d+\.\d+\.\d+) `, []string{toolchain}},
		{`staticcheck (\d+\.\d+)\b`, []string{staticcheck}},
		{`staticcheck@(\d+\.\d+)\b`, []string{staticcheck}},
	})
}

// The text forms of the ML-KEM-1024 values are two hexadecimal characters
// for each byte, and their documentation states how many characters that is.
func TestMLKEMTextFormLengthsAreTheDocumentedOnes(t *testing.T) {
	doc := foldDocument(t, "text.go")
	ek, ct := 2*MLKEMEncapsulationKeySize, 2*MLKEMCiphertextSize
	for _, tc := range []struct {
		pattern string
		want    int
	}{
		{`of MLKEMEncapsulationKeySize bytes\. Its text form is lower-case hexadecimal, (\d+) characters\.`, ek},
		{`of MLKEMCiphertextSize bytes\. Its text form is lower-case hexadecimal, (\d+) characters\.`, ct},
		{`String returns the encapsulation key as (\d+) lower-case hexadecimal characters`, ek},
		{`String returns the ciphertext as (\d+) lower-case hexadecimal characters`, ct},
	} {
		if got := readSentence(t, "text.go", doc, tc.pattern)[0]; got != strconv.Itoa(tc.want) {
			t.Errorf("text.go states %s characters where %q is %d", got, tc.pattern, tc.want)
		}
	}
	var key MLKEMEncapsulationKey
	var ciphertext MLKEMCiphertext
	if len(key.String()) != ek || len(ciphertext.String()) != ct {
		t.Errorf("the text forms are %d and %d characters, want %d and %d", len(key.String()), len(ciphertext.String()), ek, ct)
	}
}
