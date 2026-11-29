// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// namedErrors are the errors a sentence of a document may name.
var namedErrors = map[string]error{
	"ErrKeyMismatch": ErrKeyMismatch, "ErrInvalidMessage": ErrInvalidMessage, "ErrAuthentication": ErrAuthentication,
	"ErrInvalidKey": ErrInvalidKey, "ErrSmallOrderKey": ErrSmallOrderKey, "ErrStore": ErrStore, "ErrUsage": ErrUsage,
	"ErrOneTimePreKeyUnavailable": ErrOneTimePreKeyUnavailable, "ErrSessionClosed": ErrSessionClosed,
	"ErrInvalidSignature": ErrInvalidSignature, "ErrWire": ErrWire, "ErrZeroed": ErrZeroed,
	"ErrSessionExhausted": ErrSessionExhausted, "ErrStaleBundle": ErrStaleBundle, "ErrOneTimePreKeySpent": ErrOneTimePreKeySpent,
}

// readSentence finds, in the folded text of a document, the one sentence
// that has the form of pattern and returns what its groups read.
func readSentence(t *testing.T, document, text, pattern string) []string {
	t.Helper()
	found := regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1)
	if len(found) != 1 {
		t.Fatalf("%s has %d sentences of the form %s, want one", document, len(found), pattern)
	}
	return found[0][1:]
}

// matchesOnly reports whether err matches the error a document names and
// none of the other errors a document may name.
func matchesOnly(t *testing.T, err error, name string) bool {
	t.Helper()
	want, known := namedErrors[name]
	if !known {
		t.Fatalf("a document names %s, which this test does not know", name)
	}
	if !errors.Is(err, want) {
		return false
	}
	for other, sentinel := range namedErrors {
		if other != name && errors.Is(err, sentinel) {
			return false
		}
	}
	return true
}

// alteringStore is a store that hands Accept something other than what it
// holds: a record that was changed on the way out of Lookup, or another
// private pair from TakeAndTombstone.
type alteringStore struct {
	inner  *memoryPreKeyStore
	damage func(*OneTimePreKey)
	other  *OneTimePreKeyPair
	takes  int
}

func (s *alteringStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	record, err := s.inner.Lookup(ctx, id)
	if err == nil && s.damage != nil {
		s.damage(&record)
	}
	return record, err
}

func (s *alteringStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.takes++
	if s.other != nil {
		return s.other, nil
	}
	return s.inner.TakeAndTombstone(ctx, id, digest)
}

// Section 8 of the specification names the error of each refusal of the
// receiver's steps. Accept returns the error the sentence names, and no
// other, for each: the errors expected here are read from the sentences.
func TestSpecificationNamesTheErrorOfEachReceiverStep(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	read := func(pattern string) []string { return readSentence(t, "SPEC.md", spec, pattern) }
	step1Sentence := read("The errors of these steps: a mismatch in step 1 is `(\\w+)`, and so is an `ID_A` or `ID_B` that is empty or longer " +
		"than (\\d+) bytes in a message built in memory, which no decoder returns: no expected value is either, " +
		"so the message names another party and is not refused as malformed\\.")
	step1 := step1Sentence[0]
	if step1Sentence[1] != strconv.Itoa(MaxPartyIDLen) {
		t.Errorf("section 8 bounds an in-memory ID_A or ID_B at %s bytes, and the implementation at %d", step1Sentence[1], MaxPartyIDLen)
	}
	overlongID := strings.Repeat("a", MaxPartyIDLen+1)
	step2 := read("In step 2 an `OTKID` or `SPKID` that is not canonical \\(section 3\\) is malformed, `(\\w+)`, and a signature that is not " + strconv.Itoa(SignatureSize) + " bytes is `(\\w+)`\\.")
	step5 := read("In step 5 an `SPKID` that does not name the candidate SPK is `(\\w+)`, an `EK_A` that is not canonically encoded is `(\\w+)` " +
		"and one of small order `(\\w+)` \\(section 7\\), a retained SPK whose signature does not verify under the receiver's identity key " +
		"is inconsistent local state, `(\\w+)`, which a candidate SPK signed by the receiver's identity key does not reach, " +
		"and a stored OTK that fails its checks is the store's failure, `(\\w+)`\\.")
	step7 := read("A private pair that does not match the verified record in step 7 is `(\\w+)` as well\\.")[0]
	if step7 != step5[4] {
		t.Errorf("section 8 gives step 7 the error %s \"as well\", and the store's failure of step 5 is %s", step7, step5[4])
	}
	otherSigner := read("and a candidate SPK signed by another identity key than the receiver's, are the caller's mistake \\(`(\\w+)`\\)")[0]
	scrubbedSPK := read("refuses a scrubbed one there, before anything the message holds is looked at, as `(\\w+)`\\.")[0]
	appInfoSentence := read("An `AppInfo` that is empty or longer than (\\d+) bytes in a message built in memory is malformed, `(\\w+)`, " +
		"as one that is not valid UTF-8 is, and is refused before the comparisons of step 1\\.")
	if appInfoSentence[0] != strconv.Itoa(MaxAppInfoLen) {
		t.Errorf("section 8 bounds an in-memory AppInfo at %s bytes, and the implementation at %d", appInfoSentence[0], MaxAppInfoLen)
	}
	step3 := read("In step 3 a record whose id is not `OTKID` is the store's failure, `(\\w+)`\\.")[0]

	ctx := context.Background()
	f := newProtocolFixture(t)
	_, genuine, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	opts := protocolAcceptOptions(f)
	// resign signs an altered message as its initiator does, so that the
	// alteration is met where its step looks at it and not at the signature.
	resign := func(m *InitialMessage) {
		t.Helper()
		hc, err := handshakeCommitment(f.spk.params.Context, m.AppInfo, m.InitiatorID, m.ResponderID,
			m.IdentityKey, f.b.Public(), m.SignedPreKeyID, f.spk.x25519Pub, f.otk.Public(), m.EphemeralKey, m.MLKEMCiphertext)
		if err != nil {
			t.Fatal(err)
		}
		m.InitiatorSignature, err = f.a.sign(hc)
		if err != nil {
			t.Fatal(err)
		}
	}
	later, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	defer later.Zero()
	others, err := f.b.NewOneTimePreKeys(f.spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer others[0].Zero()
	var notCanonical [32]byte
	for i := range notCanonical {
		notCanonical[i] = 0xff
	}
	scrubbed, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now})
	if err != nil {
		t.Fatal(err)
	}
	scrubbed.Zero()
	carol, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer carol.Zero()
	carolSPK, err := carol.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now})
	if err != nil {
		t.Fatal(err)
	}
	defer carolSPK.Zero()
	overlongAppInfo := strings.Repeat("a", MaxAppInfoLen+1)
	// A retained signed prekey whose signature changed in memory: the
	// receiver's identity is still its signer, so only the re-verification
	// of step 5 can refuse it. Nothing of the API makes one.
	changedSignature := bytes.Clone(f.spk.signature)
	changedSignature[1] ^= 1
	inconsistentSPK := &SignedPreKeyPair{state: f.spk.state, x25519Pub: f.spk.x25519Pub, params: f.spk.params, signature: changedSignature, signer: f.spk.signer}

	for _, c := range []struct {
		name  string
		want  string
		spk   *SignedPreKeyPair
		store OneTimePreKeyStore
		alter func(*InitialMessage, *AcceptOptions)
		takes int
	}{
		{"a candidate SPK of another identity", otherSigner, carolSPK, nil, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"a candidate SPK that was scrubbed", scrubbedSPK, scrubbed, nil, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"an empty AppInfo built in memory", appInfoSentence[1], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.AppInfo = "" }, 0},
		{"an overlong AppInfo built in memory", appInfoSentence[1], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.AppInfo = overlongAppInfo }, 0},
		{"a record of another id from Lookup", step3, f.spk, &alteringStore{inner: f.store, damage: func(r *OneTimePreKey) {
			r.ID = others[0].ID()
		}}, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"another expected initiator", step1, f.spk, nil, func(_ *InitialMessage, o *AcceptOptions) { o.ExpectedInitiatorID = "carol" }, 0},
		{"another expected identity", step1, f.spk, nil, func(_ *InitialMessage, o *AcceptOptions) { o.ExpectedIdentity = f.b.Public() }, 0},
		{"another responder", step1, f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.ResponderID = "carol" }, 0},
		{"an empty ID_A built in memory", step1, f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.InitiatorID = "" }, 0},
		{"an overlong ID_A built in memory", step1, f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.InitiatorID = overlongID }, 0},
		{"an empty ID_B built in memory", step1, f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.ResponderID = "" }, 0},
		{"an overlong ID_B built in memory", step1, f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.ResponderID = overlongID }, 0},
		{"an unset OTKID", step2[0], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.OneTimePreKeyID = OneTimePreKeyID{} }, 0},
		{"an unset SPKID", step2[0], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) { m.SignedPreKeyID = SignedPreKeyID{} }, 0},
		{"a signature one byte short", step2[1], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) {
			m.InitiatorSignature = m.InitiatorSignature[:SignatureSize-1]
		}, 0},
		{"a signature one byte long", step2[1], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) {
			m.InitiatorSignature = append(bytes.Clone(m.InitiatorSignature), 0)
		}, 0},
		{"an SPKID that does not name the candidate", step5[0], later, nil, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"an EK_A that is not canonically encoded", step5[1], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) {
			m.EphemeralKey = notCanonical
			resign(m)
		}, 0},
		{"an EK_A of small order", step5[2], f.spk, nil, func(m *InitialMessage, _ *AcceptOptions) {
			m.EphemeralKey = [32]byte{}
			resign(m)
		}, 0},
		{"a retained SPK whose signature was changed", step5[3], inconsistentSPK, nil, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"a stored OTK whose signature was changed", step5[4], f.spk, &alteringStore{inner: f.store, damage: func(r *OneTimePreKey) {
			r.Signature = bytes.Clone(r.Signature)
			r.Signature[1] ^= 1
		}}, func(*InitialMessage, *AcceptOptions) {}, 0},
		{"another private pair", step7, f.spk, &alteringStore{inner: f.store, other: others[0]}, func(*InitialMessage, *AcceptOptions) {}, 1},
	} {
		message, options := *genuine, opts
		c.alter(&message, &options)
		store := c.store
		if store == nil {
			store = f.store
		}
		pending, err := Accept(ctx, f.b, c.spk, store, &message, options)
		if pending != nil || !matchesOnly(t, err, c.want) {
			t.Errorf("Accept with %s: a session %v, error %v; section 8 names %s and no other", c.name, pending != nil, err, c.want)
		}
		if altering, ok := store.(*alteringStore); ok && altering.takes != c.takes {
			t.Errorf("Accept with %s called TakeAndTombstone %d times, want %d", c.name, altering.takes, c.takes)
		}
		if f.store.wasConsumed(f.otk.ID()) {
			t.Fatalf("Accept with %s consumed the one-time prekey", c.name)
		}
	}
	pending, err := Accept(ctx, f.b, f.spk, f.store, genuine, opts)
	if err != nil {
		t.Fatalf("the genuine message after every refusal: %v", err)
	}
	pending.Zero()
}

// Section 9 of the specification says what an export label may be and that
// the three exports give one value for one label, and section 2 and
// section 9 give the largest field of AAD. A label that is not text, one
// with no version at its end and a long one are taken, the reusable, the
// consuming and the unconfirmed export of one handshake are the same bytes,
// and the largest field is the one the length prefix can state.
func TestSpecificationStatesWhatAnExportLabelIsAndThatTheThreeExportsAgree(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	for _, sentence := range []string{
		"Of a label an implementation checks only that it is not empty, is not reserved as stated here and below and is not too long: " +
			"it is taken as its bytes, with no check of its form, of its text encoding or of a version at its end, " +
			"and it is as long as a field of `AAD` can be, 2^32 - 1 bytes (section 2), or on a platform whose lengths are signed 32-bit integers at most 2^31 - 170 bytes, " +
			"so that `AAD(\"ake-export-v1\", Suite, TH, label)` is a length there. A longer label is the caller's mistake (`ErrUsage`).",
	} {
		if !strings.Contains(spec, sentence) {
			t.Errorf("section 9 does not say: %s", sentence)
		}
	}
	size := readSentence(t, "SPEC.md", spec, `The reusable, the consuming and the unconfirmed export give the same (\d+) bytes for one label\.`)[0]

	ctx := context.Background()
	for _, label := range []string{"x", "\xff\xfe not text", "no version at its end", strings.Repeat("L", 1<<16)} {
		f := newProtocolFixture(t)
		initiator, message, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
		if err != nil {
			t.Fatal(err)
		}
		pending, err := Accept(ctx, f.b, f.spk, f.store, message, protocolAcceptOptions(f))
		if err != nil {
			t.Fatal(err)
		}
		reusable, err1 := initiator.Export(label)
		unconfirmed, err2 := pending.ExportUnconfirmed(label)
		consumed, err3 := initiator.ConsumeExport(label)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Errorf("a label of %d bytes, %.20q: Export %v, ExportUnconfirmed %v, ConsumeExport %v", len(label), label, err1, err2, err3)
			continue
		}
		if reusable != unconfirmed || reusable != consumed || reusable == [32]byte{} {
			t.Errorf("a label of %d bytes: the three exports are not one value", len(label))
		}
		if size != strconv.Itoa(len(reusable)) {
			t.Errorf("section 9 says an export is %s bytes, and it is %d", size, len(reusable))
		}
		initiator.Zero()
	}
	f := newProtocolFixture(t)
	initiator, _, _ := f.sessions(t)
	defer initiator.Zero()
	for _, label := range []string{"", "ake-record-root-v1", "ake-record-rekey-input-v1"} {
		if _, err := initiator.Export(label); !errors.Is(err, ErrUsage) {
			t.Errorf("Export(%q) = %v, want ErrUsage", label, err)
		}
	}

	// The largest field: one less than two to the number of bits of the
	// length prefix, in section 2 and where section 9 repeats it.
	prefixBits := strconv.Itoa(8 * len(buildAAD(nil)))
	if maxAADFieldLength != uint64(1)<<(8*len(buildAAD(nil)))-1 {
		t.Fatalf("the largest field of AAD is %d bytes, and its prefix is %s bits", maxAADFieldLength, prefixBits)
	}
	for _, pattern := range []string{
		`A field is at most 2\^(\d+) - (\d+) bytes, the largest length its prefix can state; a longer one is refused, never truncated\.`,
		"a `CallerAAD` longer than a field of `AAD` can be, 2\\^(\\d+) - (\\d+) bytes \\(section 2\\), or on a platform whose lengths are signed",
	} {
		if got := readSentence(t, "SPEC.md", spec, pattern); got[0] != prefixBits || got[1] != "1" {
			t.Errorf("SPEC.md gives the largest field as 2^%s - %s bytes, and it is 2^%s - 1, in a sentence of the form %s", got[0], got[1], prefixBits, pattern)
		}
	}
}

// The specification and the package documentation say what happens to a
// stored context that was damaged so that it is not valid UTF-8, when a
// JSON decoder reads it: the decoder puts U+FFFD in its place, the restore
// is handed a valid identifier, and the fault is not refused as text but
// shows as a signature or a key that does not match.
func TestDamagedStoredTextIsReportedAsTheDocumentsSay(t *testing.T) {
	replacement := fmt.Sprintf("U+%04X", utf8.RuneError)
	spec := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		`A text decoder that puts (U\+[0-9A-F]{4}) in place of bytes it cannot decode, as some JSON libraries do, hands over another identifier, a valid one, `+
			`for a stored form that was damaged: the damage is then (not refused|refused) as text, and shows as a signature or a key that does not match\.`)
	doc := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`A stored JSON form that was damaged, so that one of them is not valid UTF-8 when it is read, is (not refused|refused) as text: `+
			`encoding/json puts (U\+[0-9A-F]{4}) in place of the bytes it cannot decode, the library is handed another identifier that is valid, `+
			`and the fault shows as a signature or a key that does not match\.`)
	if spec[0] != replacement || doc[1] != replacement {
		t.Errorf("SPEC.md names %s and doc.go %s, and the replacement character is %s", spec[0], doc[1], replacement)
	}

	f := newProtocolFixture(t)
	stored, _ := restoreFixture(t, f)
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	intact := []byte(`"Context":"` + stored.SignParams.Context[:1])
	if bytes.Count(raw, intact) != 1 {
		t.Fatalf("the stored form does not hold the context once: %s", raw)
	}
	damaged := bytes.Replace(raw, intact, []byte("\"Context\":\"\xff"), 1)
	var read SignedPreKeyRestoreParams
	if err := json.Unmarshal(damaged, &read); err != nil {
		t.Fatalf("encoding/json refuses the damaged form itself: %v", err)
	}
	if want := string(utf8.RuneError) + stored.SignParams.Context[1:]; read.SignParams.Context != want || !utf8.ValidString(read.SignParams.Context) {
		t.Fatalf("the damaged context is read as %q, want %q", read.SignParams.Context, want)
	}
	pair, err := f.b.SignedPreKeyFromPrivate(read)
	refusedAsText := errors.Is(err, ErrUsage)
	if pair != nil || err == nil || (!errors.Is(err, ErrInvalidSignature) && !errors.Is(err, ErrKeyMismatch)) {
		t.Fatalf("restoring the damaged form = %v, want a signature or a key that does not match", err)
	}
	for document, says := range map[string]string{"SPEC.md": spec[1], "doc.go": doc[0]} {
		if (says == "refused") != refusedAsText {
			t.Errorf("%s says the damage is %s as text, and the restore returned %v", document, says, err)
		}
	}
	// The same bytes handed over as they are, are refused as text.
	stored.SignParams.Context = "\xff" + stored.SignParams.Context[1:]
	if _, err := f.b.SignedPreKeyFromPrivate(stored); !errors.Is(err, ErrUsage) {
		t.Errorf("restoring a context that is not valid UTF-8 = %v, want ErrUsage", err)
	}
}

// The package documentation says what becomes of the genuine Envelope once a
// recipient opened a second sender's signed copy of it as that sender's:
// its one-time prekey is consumed, and the genuine Envelope does not open.
func TestPackageDocumentationStatesTheFateOfTheGenuineEnvelopeAfterASecondSendersCopy(t *testing.T) {
	says := readSentence(t, "doc.go", foldDocument(t, "doc.go"),
		`a recipient that opens the copy as the second sender's consumes the one-time prekey, after which the genuine Envelope (cannot open|still opens)\.`)[0]

	f := newProtocolFixture(t)
	aad := []byte("queue-7")
	env := sealTestEnvelope(t, f, []byte("payload"), aad)
	second, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Zero()
	copied := resignedBySecondSender(t, f, env, aad, "second", second, f.otk.Public())
	opts := protocolAcceptOptions(f)
	opts.ExpectedInitiatorID, opts.ExpectedIdentity = "second", second.Public()
	if _, err := OpenEnvelope(context.Background(), f.b, f.spk, f.store, copied, opts, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("the copy opened as the second sender's: %v, want ErrAuthentication", err)
	}
	if !f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Fatal("opening the copy as the second sender's did not consume the one-time prekey")
	}
	_, err = OpenEnvelope(context.Background(), f.b, f.spk, f.store, env, protocolAcceptOptions(f), aad)
	if opens := err == nil; opens != (says == "still opens") {
		t.Errorf("doc.go says the genuine Envelope %s afterwards, and OpenEnvelope returned %v", says, err)
	}
}

// The documentation of PendingSession.ExportUnconfirmed names its two
// errors: one after a failed Open, for a nil PendingSession and for a label
// that is empty, longer than Session.Export takes or reserved, and one for a
// PendingSession that Open promoted, that an earlier export spent or that
// was zeroed.
func TestExportUnconfirmedReturnsTheErrorsItsDocumentationNames(t *testing.T) {
	names := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`The error matches (\w+) after a failed Open, for a nil PendingSession and for a label that is empty, longer than Session\.Export takes or reserved, `+
			`and is (\w+) for a PendingSession that Open promoted, that an earlier export spent or that was zeroed\.`)
	misuse, closed := names[0], names[1]

	initiator, pending := pendingReceiver(t)
	defer initiator.Zero()
	labels := []string{"", "ake-record-root-v1", "ake-record-rekey-input-v1"}
	if long, ok := fakeLengthLabel(exportLabelBound() + 1); ok {
		labels = append(labels, long)
	}
	for _, label := range labels {
		if _, err := pending.ExportUnconfirmed(label); !matchesOnly(t, err, misuse) {
			t.Errorf("ExportUnconfirmed of a label of %d bytes = %v; the documentation names %s", len(label), err, misuse)
		}
	}
	if _, err := (*PendingSession)(nil).ExportUnconfirmed("external-root-v1"); !matchesOnly(t, err, misuse) {
		t.Errorf("ExportUnconfirmed of a nil PendingSession = %v; the documentation names %s", err, misuse)
	}
	nonce, ciphertext, err := initiator.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(ciphertext)
	tampered[0] ^= 1
	if _, _, err := pending.Open(nonce, tampered, nil); err == nil {
		t.Fatal("a tampered record opens")
	}
	if _, err := pending.ExportUnconfirmed("external-root-v1"); !matchesOnly(t, err, misuse) {
		t.Errorf("ExportUnconfirmed after a failed Open = %v; the documentation names %s", err, misuse)
	}
	session, _, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	if _, err := pending.ExportUnconfirmed("external-root-v1"); err != namedErrors[closed] {
		t.Errorf("ExportUnconfirmed after Open promoted the PendingSession = %v; the documentation says it is %s", err, closed)
	}

	_, spent := pendingReceiver(t)
	if _, err := spent.ExportUnconfirmed("external-root-v1"); err != nil {
		t.Fatal(err)
	}
	if _, err := spent.ExportUnconfirmed("external-root-v1"); err != namedErrors[closed] {
		t.Errorf("a second ExportUnconfirmed = %v; the documentation says it is %s", err, closed)
	}
	_, zeroed := pendingReceiver(t)
	zeroed.Zero()
	if _, err := zeroed.ExportUnconfirmed("external-root-v1"); err != namedErrors[closed] {
		t.Errorf("ExportUnconfirmed of a zeroed PendingSession = %v; the documentation says it is %s", err, closed)
	}
}

// Section 18 of the specification says that one case of the handshake
// vectors has a timestamp before 1970, carried in two's complement. The
// vector file has exactly one such case, and the eight bytes its bundle
// ends with are the two's complement of its timestamp, which is not how
// its magnitude is written.
func TestSpecificationStatesHowTheVectorsCarryATimestampBefore1970(t *testing.T) {
	says := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		`(\w+) case has a timestamp before 1970, in (two's complement|sign and magnitude) on the wire and in what is signed \(section 4\)`)
	var early []katCase
	for _, c := range loadKATCases(t) {
		if c.Timestamp < 0 {
			early = append(early, c)
		}
	}
	if len(early) != 1 || says[0] != "One" {
		t.Fatalf("%d cases of testdata/kat.json have a timestamp before 1970, and section 18 says %q", len(early), says[0])
	}
	wire := mustHex(t, early[0].BundleWire)
	carried := binary.BigEndian.Uint64(wire[len(wire)-8:])
	encodings := map[string]uint64{
		"two's complement":   uint64(early[0].Timestamp),
		"sign and magnitude": 1<<63 | uint64(-early[0].Timestamp),
	}
	if carried != encodings[says[1]] || carried != encodings["two's complement"] {
		t.Errorf("the bundle of the case %s carries its timestamp %d as %#x; section 18 says %s, which is %#x",
			early[0].Name, early[0].Timestamp, carried, says[1], encodings[says[1]])
	}
}

// The specification and AGENTS.md say at how many of the places
// a signature is verified the Python cross-check gives its own answer to the
// signature vectors. The numbers are those of the script: the sites it
// names, which are the sites of the vector file, and the sites it checks.
func TestDocumentsStateHowManySignatureSitesThePythonChecks(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("testdata", "crosscheck", "ake_crosscheck.py"))
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^SIGNATURE_SITES = \[(.*)\]$`).FindSubmatch(script)
	if list == nil {
		t.Fatal("the script does not list the sites of the signature vectors")
	}
	var all []string
	for _, name := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(list[1], -1) {
		all = append(all, string(name[1]))
	}
	if fmt.Sprint(all) != fmt.Sprint(signatureVectorSites) {
		t.Fatalf("the script names the sites %q, and the vector file has %q", all, signatureVectorSites)
	}
	var checked []string
	for _, site := range regexp.MustCompile(`(?m)^        \("([^"]+)", bytes\.fromhex\(inputs\["\w+"\]\), `).FindAllSubmatch(script, -1) {
		checked = append(checked, string(site[1]))
	}
	words := map[int]string{1: "one", 2: "two", 3: "three"}
	want := []string{words[len(checked)], words[len(all)]}
	if len(checked) == 0 || len(checked) >= len(all) {
		t.Fatalf("the script checks the sites %q of %q", checked, all)
	}
	spec := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		"checks (\\w+) of the (\\w+) fixed Ed25519 component vector sets in `testdata/kat-signatures.json`, the (.+?) and the (.+?)\\.")
	agents := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"),
		`Python cross-check verifies (\w+) of the (\w+) sets, the (.+?) and the (.+?);`)
	if spec[0] != want[0] || spec[1] != want[1] || fmt.Sprint(spec[2:]) != fmt.Sprint(checked) {
		t.Errorf("SPEC.md says the Python answers at %s of the %s places, %q; the script checks %q of %d", spec[0], spec[1], spec[2:], checked, len(all))
	}
	if agents[0] != want[0] || agents[1] != want[1] || fmt.Sprint(agents[2:]) != fmt.Sprint(checked) {
		t.Errorf("AGENTS.md says the Python answers at %s of the %s sites; the script checks %d of %d", agents[0], agents[1], len(checked), len(all))
	}
}

// Every vector file, generator and cross-check AGENTS.md names under a
// testdata directory exists at the path it gives.
func TestDocumentedTestdataFilesExist(t *testing.T) {
	agents, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	paths := regexp.MustCompile(`(?:[\w-]+/)*testdata/[\w./*-]*[\w*]`).FindAllString(string(agents), -1)
	if len(paths) < 5 {
		t.Fatalf("AGENTS.md names %d paths under testdata: %q", len(paths), paths)
	}
	for _, path := range paths {
		if strings.Contains(path, "*") {
			if matches, err := filepath.Glob(filepath.FromSlash(path)); err != nil || len(matches) == 0 {
				t.Errorf("AGENTS.md names %s, which matches no file: %v", path, err)
			}
			continue
		}
		if _, err := os.Stat(filepath.FromSlash(path)); err != nil {
			t.Errorf("AGENTS.md names %s: %v", path, err)
		}
	}
}

// The symbolic trust tuple and the verification rule must cover all three
// public identity components and both required signatures.
func TestFormalModelChecksBothSignaturesUnderTheCompleteIdentity(t *testing.T) {
	library := foldDocument(t, filepath.Join("formal", "proverif", "ake.pvl"))
	for _, declaration := range []string{
		"fun publicIdentity(mlpublic, edpublic, G): pkey [data].",
		"verify(composite(mlSign(representative(msg),m,r), edSign(representative(msg),e)), msg, publicIdentity(mlPublic(m),edPublic(e),x)) = true.",
		"let th = sha((tTH, hc)) in",
	} {
		if !strings.Contains(library, declaration) {
			t.Errorf("formal/proverif/ake.pvl is missing %q", declaration)
		}
	}
	guide := foldDocument(t, filepath.Join("formal", "proverif", "README.md"))
	if !strings.Contains(guide, "Every composite signature verifies both components on the same representative.") {
		t.Error("formal/proverif/README.md must describe the composite verification rule")
	}
}

// The README describes one of the reference integrations as acknowledged
// in-order delivery over a link, in the words of the table of that
// package's own README, whose tests hold the behaviour.
func TestReadmeDescribesTheReferenceDeliveryAsItsOwnReadmeDoes(t *testing.T) {
	readme := readSentence(t, "README.md", foldDocument(t, "README.md"), `a pair of links with their handshakes and timers, (\w+) ([\w-]+) delivery over a link,`)
	reference := readSentence(t, "internal/reference/README.md", foldDocument(t, filepath.Join("internal", "reference", "README.md")),
		"\\| `NewDelivery\\(link, opts\\)` \\| (\\w+), ([\\w-]+) delivery of messages over one `record\\.Link`")
	if readme[0] != strings.ToLower(reference[0]) || readme[1] != reference[1] {
		t.Errorf("README.md speaks of %s %s delivery over a link, and the reference package of %s, %s delivery", readme[0], readme[1], reference[0], reference[1])
	}
}

// SPEC.md section 7 writes IKM as the five shared secrets in the order the
// vectors concatenate them, with nothing before, between or after them:
// in every case of testdata/kat.json, ikm is the terms of that line, read
// from the case's own fields, one after the other.
func TestSpecificationWritesTheInputKeyingMaterialAsTheVectorsHoldIt(t *testing.T) {
	line := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), "```text IKM = ([^`]+?) Info = AAD\\(\"ake-kdf-v1\", Suite, Context, AppInfo, TH\\) "+
		"SK = HKDF-SHA384\\(IKM, salt=0\\^48, info=Info, length=48\\) ```")
	terms := strings.Split(line[0], " || ")
	var file katFile
	loadJSONFixture(t, filepath.Join("testdata", "kat.json"), &file)
	for _, c := range file.Cases {
		field := map[string]string{"DH1": c.DH1, "DH2": c.DH2, "DH3": c.DH3, "DH4": c.DH4, "KEM_SS": c.KEMSharedSecret}
		var ikm strings.Builder
		for _, term := range terms {
			value, known := field[term]
			if !known {
				t.Fatalf("SPEC.md writes IKM as %q, and %q is no shared secret of the vectors", line[0], term)
			}
			ikm.WriteString(value)
		}
		if ikm.String() != c.IKM {
			t.Errorf("in the case %s, ikm is not %s", c.Name, line[0])
		}
	}
}

// The documents cite one section of NIST SP 800-227 for the key combiner,
// section 4.6.2, wherever they cite it.
func TestDocumentsCiteTheSectionOfTheKeyCombiner(t *testing.T) {
	cited := regexp.MustCompile(`SP 800-227 (?:\[SP800-227\] )?(?:section |§)(\d+(?:\.\d+)*)`)
	for _, document := range []string{"doc.go", "README.md", "SPEC.md"} {
		found := cited.FindAllStringSubmatch(foldDocument(t, document), -1)
		if len(found) == 0 {
			t.Errorf("%s cites no section of NIST SP 800-227", document)
		}
		for _, match := range found {
			if match[1] != "4.6.2" {
				t.Errorf("%s cites %q, and the key combiner is that of section 4.6.2", document, match[0])
			}
		}
	}
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), "The derivation has the form of the key combiner of NIST SP 800-227 \\[SP800-227\\] section 4\\.6\\.2, "+
		"`K ← KDM\\(\\(S1, …, St\\), other input\\)`\\.")
}

// The README and the package documentation write the four DH values with
// the operands of SPEC.md section 7's initiator computations, in the same
// order: the initiator's key first, then the responder's, each named
// without the part of its key that enters.
func TestDocumentsWriteTheDHValuesAsTheSpecificationDoes(t *testing.T) {
	const dh = `DH1 = X25519\((\S+), (\S+)\) DH2 = X25519\((\S+), (\S+)\) DH3 = X25519\((\S+), (\S+)\) DH4 = X25519\((\S+), (\S+)\)`
	spec := readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"), "Initiator computations: ```text "+dh+" ```")
	for i, operand := range spec {
		spec[i], _, _ = strings.Cut(operand, ".")
	}
	if want := []string{"IK_A", "SPK_B", "EK_A", "IK_B", "EK_A", "SPK_B", "EK_A", "OTK_B"}; !slices.Equal(spec, want) {
		t.Fatalf("SPEC.md section 7 writes the initiator's operands as %v, want %v", spec, want)
	}
	for _, document := range []string{"README.md", "doc.go"} {
		if got := readSentence(t, document, foldDocument(t, document), dh); !slices.Equal(got, spec) {
			t.Errorf("%s writes the operands of DH1 to DH4 as %v, and SPEC.md as %v", document, got, spec)
		}
	}
}

// SPEC.md forbids applications to put secrets or personal data in AppInfo
// with MUST NOT, as the README forbids it, and the README names the bound
// and the prefix reserved for envelopes as the package applies them.
func TestDocumentsStateTheApplicationInfoRulesAndTheEnvelopePrefix(t *testing.T) {
	readSentence(t, "SPEC.md", foldDocument(t, "SPEC.md"),
		`Applications MUST NOT put secrets or personal data in it; repeated values are linkable on the wire\.`)
	readme := foldDocument(t, "README.md")
	readSentence(t, "README.md", readme, "`AppInfo` is public on the wire; use an opaque channel binding, never a secret or personal data\\.")
	prefix := readSentence(t, "README.md", readme, "Envelope application info is 1 to (\\d+) bytes and must not begin with the reserved prefix `([^`]+)`\\.")
	if prefix[0] != strconv.Itoa(MaxEnvelopeAppInfoLen) {
		t.Errorf("README.md bounds envelope application info at %s bytes, and MaxEnvelopeAppInfoLen is %d", prefix[0], MaxEnvelopeAppInfoLen)
	}
	if prefix[1] != envelopeAppInfoPrefix {
		t.Errorf("README.md names the reserved prefix %q, and the package reserves %q", prefix[1], envelopeAppInfoPrefix)
	}
	f := newProtocolFixture(t)
	if _, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: prefix[1] + "x"}); !errors.Is(err, ErrUsage) {
		t.Errorf("Initiate with an AppInfo that begins with %q = %v, want ErrUsage", prefix[1], err)
	}
}

// SPEC.md states as requirements on every implementation what keeps an
// identifier whole and what keeps an altered record from choosing whether
// the unconfirmed path stays open, and states the attacker's inability as
// what follows from the second.
func TestSpecificationBindsEveryImplementationToItsIdentifierAndOpenRules(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	readSentence(t, "SPEC.md", spec, `Every implementation MUST carry an identifier as its bytes with their length, through every step that holds it, `+
		`so that none ends it at a zero byte, drops a leading U\+FEFF or puts U\+FFFD in place of any of its bytes\.`)
	readSentence(t, "SPEC.md", spec, "so an implementation MUST disable the unconfirmed path after every failed `Open`, whatever made it fail: "+
		`whoever alters a record then cannot choose by it whether that path stays open\.`)
}

// The README writes the suite string as Suite is.
func TestReadmeWritesTheSuiteString(t *testing.T) {
	said := readSentence(t, "README.md", foldDocument(t, "README.md"), "## The suite ```text (\\S+) ```")
	if said[0] != Suite {
		t.Errorf("README.md writes the suite as %s, and Suite is %s", said[0], Suite)
	}
}

// The package documentation says which of the two JSON packages writes a
// duration: encoding/json writes its number of nanoseconds, as it does for
// MaxAge of VerifyOptions, and encoding/json/v2 has no form for one.
func TestPackageDocumentationSaysWhichJSONPackageWritesADuration(t *testing.T) {
	readSentence(t, "doc.go", foldDocument(t, "doc.go"), `encoding/json/v2 has no form for a time\.Duration and does not write the structs that hold one, `+
		`VerifyOptions, record\.DriverOptions and record\.LinkOptions; encoding/json writes a duration as its number of nanoseconds\.`)
	written, err := json.Marshal(VerifyOptions{MaxAge: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(written, []byte(`"MaxAge":1500000000`)) {
		t.Errorf("encoding/json writes VerifyOptions as %s, without MaxAge as its number of nanoseconds", written)
	}
}

// The public API and specification require an X25519 identity scalar
// independent of the two signing keys.
func TestDocumentsSayIdentitySigningAndDHKeysAreIndependent(t *testing.T) {
	sentences := map[string][]string{
		"identity.go": {
			"There is no single-signature or signing-key-to-DH conversion path.",
		},
		"doc.go": {
			"The ML-DSA-87, Ed25519 and X25519 identity keys are generated independently; no signing key is converted into a DH key.",
		},
		"SPEC.md": {
			"The identity X25519 key is generated independently of both signing keys.",
		},
	}
	for document, written := range sentences {
		text := foldDocument(t, document)
		for _, sentence := range written {
			readSentence(t, document, text, regexp.QuoteMeta(sentence))
		}
	}
}
