// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The registry describes each of an envelope's four labels by the use the
// implementation makes of it and names the section that defines it: the
// description and the section of each row are exactly those of the table
// below.
func TestRegistryDescribesEachEnvelopeLabelByItsUse(t *testing.T) {
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := strings.Cut(string(spec), "\n### Labels\n")
	if !found {
		t.Fatal("SPEC.md has no label table")
	}
	if next := strings.Index(table, "\n### "); next >= 0 {
		table = table[:next]
	}
	type cells struct{ description, section string }
	registered := map[string]cells{}
	for _, line := range strings.Split(table, "\n") {
		row := strings.Split(strings.Trim(line, "|"), "|")
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		if len(row) != 3 {
			t.Fatalf("the label table has a row that is not three cells: %q", line)
		}
		registered[strings.Trim(strings.TrimSpace(row[0]), "`")] = cells{strings.TrimSpace(row[1]), strings.TrimSpace(row[2])}
	}
	// What each label separates, and the section that defines it, as the
	// implementation uses the label: envelopeAAD, envelopeAppInfo,
	// envelopeTranscriptHash and envelopeSignatureInput. A row reads exactly
	// as it does here, so a description that keeps a word of its use and
	// says something else of it, or that points to another section, fails.
	for _, row := range []struct {
		label string
		want  cells
	}{
		{envelopeAADLabel, cells{"an envelope's associated data", "section 9"}},
		{envelopeAppInfoPrefix, cells{"an envelope's application info (reserved prefix)", "section 9"}},
		{envelopeTranscriptLabel, cells{"the transcript hash of an envelope's handshake", "section 9"}},
		{envelopeSignatureLabel, cells{"the signed input of an envelope: its handshake commitment and its record", "section 9"}},
	} {
		got, found := registered[row.label]
		if !found {
			t.Errorf("the registry has no row for %q", row.label)
			continue
		}
		if got.description != row.want.description {
			t.Errorf("the registry describes %q as %q, and the implementation uses it for %q", row.label, got.description, row.want.description)
		}
		if got.section != row.want.section {
			t.Errorf("the registry says %q is defined in %q, and it is defined in %q", row.label, got.section, row.want.section)
		}
	}
}

// The documents say how many NIST ACVP cases the ML-KEM checks use, and the
// tree holds that many: one key-generation case and one encapsulation case,
// each a single test case of its upstream file.
func TestDocumentsStateTheNumberOfNISTCases(t *testing.T) {
	for _, file := range []string{"testdata/nist-acvp-mlkem1024-keygen.json", "testdata/nist-acvp-mlkem1024-encap.json"} {
		var excerpt struct {
			TcID   *int  `json:"tcId"`
			Tests  []any `json:"tests"`
			Groups []any `json:"testGroups"`
		}
		loadJSONFixture(t, file, &excerpt)
		if excerpt.TcID == nil || len(excerpt.Tests)+len(excerpt.Groups) != 0 {
			t.Fatalf("%s does not hold exactly one test case", file)
		}
	}
	stated := regexp.MustCompile(`against (\w+) NIST ACVP (encapsulation |key-generation )?case\b`)
	for document, want := range map[string]int{"README.md": 2, "doc.go": 2, "SPEC.md": 2} {
		matches := stated.FindAllStringSubmatch(foldDocument(t, document), -1)
		if len(matches) != want {
			t.Errorf("%s states the number of NIST ACVP cases %d times, want %d: where a sentence was reworded this test follows it", document, len(matches), want)
		}
		for _, match := range matches {
			if match[1] != "one" {
				t.Errorf("%s says %q, and the tree holds one such case", document, match[0])
			}
		}
	}
}

// The text of each error value is part of what a caller sees in a log and
// what the documents quote: it changes only together with this table.
func TestErrorValuesKeepTheirText(t *testing.T) {
	for _, row := range []struct {
		err  error
		text string
	}{
		{ErrInvalidKey, "ake: invalid key"},
		{ErrSmallOrderKey, "ake: small-order point rejected"},
		{ErrInvalidSignature, "ake: invalid signature"},
		{ErrSessionClosed, "ake: session closed"},
		{ErrZeroed, "ake: key material zeroed"},
		{ErrUsage, "ake: invalid usage"},
		{ErrWire, "ake: malformed wire data"},
		{ErrInvalidMessage, "ake: invalid peer message"},
		{ErrKeyMismatch, "ake: key or authenticated identity mismatch"},
		{ErrStaleBundle, "ake: stale bundle"},
		{ErrAuthentication, "ake: authentication failed"},
		{ErrStore, "ake: one-time-prekey store operation failed"},
		{ErrOneTimePreKeyUnavailable, "ake: authenticated one-time prekey is unavailable"},
		{ErrOneTimePreKeySpent, "ake: verified one-time prekey already used for initiation"},
		{ErrSessionExhausted, "ake: session seal budget exhausted"},
	} {
		if got := row.err.Error(); got != row.text {
			t.Errorf("an error value reads %q, want %q", got, row.text)
		}
	}
}
