// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

var labelPattern = regexp.MustCompile(`^ake-[a-z0-9-]+/?$`)

// sourceLabels returns every string literal that has the form of a label in
// the non-test Go files of the packages that implement the specification.
func sourceLabels(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, dir := range []string{".", "record", "prekey", "internal/labels", "internal/linkseam"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				value, err := strconv.Unquote(literal.Value)
				if err == nil && labelPattern.MatchString(value) {
					seen[value] = true
				}
				return true
			})
		}
	}
	labels := make([]string, 0, len(seen))
	for label := range seen {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	return labels
}

// registryLabels returns the first column of the label table in the
// specification's registry.
func registryLabels(t *testing.T) []string {
	t.Helper()
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, registry, found := strings.Cut(string(spec), "\n## Appendix A. Registry\n")
	if !found {
		t.Fatal("SPEC.md has no registry appendix")
	}
	_, table, found := strings.Cut(registry, "\n### Labels\n")
	if !found {
		t.Fatal("the registry has no label table")
	}
	if next := strings.Index(table, "\n### "); next >= 0 {
		table = table[:next]
	}
	var labels []string
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		label, _, found := strings.Cut(line[len("| `"):], "`")
		if !found {
			t.Fatalf("label row without a closing quote: %q", line)
		}
		labels = append(labels, label)
	}
	sorted := slices.Clone(labels)
	slices.Sort(sorted)
	if compact := slices.Compact(slices.Clone(sorted)); len(compact) != len(sorted) {
		t.Fatalf("the label table lists a label twice: %v", sorted)
	}
	return sorted
}

// The registry's label table lists exactly the labels the implementation
// uses: one that the code gains or loses must be added to or removed from
// the specification with it.
func TestRegistryListsEveryLabel(t *testing.T) {
	source, registry := sourceLabels(t), registryLabels(t)
	if len(source) < 20 {
		t.Fatalf("found only %d labels in the source: %v", len(source), source)
	}
	for _, label := range source {
		if !slices.Contains(registry, label) {
			t.Errorf("label %q is used by the implementation and missing from the registry", label)
		}
	}
	for _, label := range registry {
		if !slices.Contains(source, label) {
			t.Errorf("label %q is in the registry and not used by the implementation", label)
		}
	}
}

// Every label carries the version of the construction: it ends in "-v1", or
// in "-v1/" where it is a prefix.
func TestRegistryLabelsCarryTheVersion(t *testing.T) {
	for _, label := range registryLabels(t) {
		if !strings.HasSuffix(label, "-v1") && !strings.HasSuffix(label, "-v1/") {
			t.Errorf("label %q does not end in -v1 or -v1/", label)
		}
	}
}

// registryTable returns the rows of one table of the registry, the first
// column of each mapped to the second.
func registryTable(t *testing.T, heading string) map[string]string {
	t.Helper()
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, registry, found := strings.Cut(string(spec), "\n## Appendix A. Registry\n")
	if !found {
		t.Fatal("SPEC.md has no registry appendix")
	}
	_, table, found := strings.Cut(registry, "\n### "+heading+"\n")
	if !found {
		t.Fatalf("the registry has no table %q", heading)
	}
	if next := strings.Index(table, "\n## "); next >= 0 {
		table = table[:next]
	}
	if next := strings.Index(table, "\n### "); next >= 0 {
		table = table[:next]
	}
	rows := map[string]string{}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) < 2 {
			t.Fatalf("table %q: row with one column: %q", heading, line)
		}
		name, value := strings.TrimSpace(cells[0]), strings.TrimSpace(cells[1])
		if strings.HasPrefix(name, "---") {
			continue
		}
		if _, twice := rows[name]; twice {
			t.Fatalf("table %q lists %q twice", heading, name)
		}
		rows[name] = value
	}
	if len(rows) < 2 {
		t.Fatalf("table %q has no rows", heading)
	}
	return rows
}

// The registry's sizes and limits that the root package and the prekey
// package hold as constants are those constants. The rows that package
// record holds are checked by a test there.
func TestRegistrySizesAreTheConstants(t *testing.T) {
	sizes := registryTable(t, "Sizes and limits")
	for _, row := range []struct {
		name    string
		pattern string
		want    []int
	}{
		{"party id, context, `AppInfo`", `^1 to (\d+) bytes$`, []int{ake.MaxPartyIDLen}},
		{"party id, context, `AppInfo`", `^1 to (\d+) bytes$`, []int{ake.MaxContextLen}},
		{"party id, context, `AppInfo`", `^1 to (\d+) bytes$`, []int{ake.MaxAppInfoLen}},
		{"an envelope's application info", `^1 to (\d+) bytes$`, []int{ake.MaxEnvelopeAppInfoLen}},
		{"one-time prekey batch", `^at most (\d+) records$`, []int{ake.MaxOneTimePreKeys}},
		{"signed-prekey timestamp ahead of the clock", `^at most (\d+) minutes$`, []int{int(prekey.MaxEpochFutureSkew / time.Minute)}},
	} {
		value, found := sizes[row.name]
		if !found {
			t.Errorf("the registry has no row %q", row.name)
			continue
		}
		match := regexp.MustCompile(row.pattern).FindStringSubmatch(value)
		if match == nil {
			t.Errorf("row %q: the value %q does not have the form %s", row.name, value, row.pattern)
			continue
		}
		for i, want := range row.want {
			if got, err := strconv.Atoi(match[i+1]); err != nil || got != want {
				t.Errorf("row %q says %s, the implementation has %d", row.name, match[i+1], want)
			}
		}
	}
}

// The registry's sizes of a Driver data frame, a Link data frame, a Link
// control frame, an in-band offer or answer and the in-band frames of a
// Driver and of a Link are those of the record layer's known-answer
// vectors: what a data frame adds to the plaintext it carries, and the
// whole of the others. The vectors come from a second implementation, and
// the tests of package record hold the frames the code makes to them.
func TestRegistryFrameSizesAreThoseOfTheRecordVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("record", "testdata", "kat.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Plaintext string `json:"plaintext"`
		Driver    struct {
			DataI2R           string `json:"data_i2r"`
			InbandOfferWire   string `json:"inband_offer_wire"`
			InbandOfferFrame  string `json:"inband_offer_frame"`
			InbandAnswerFrame string `json:"inband_answer_frame"`
		} `json:"driver"`
		Link struct {
			DataFrame         string `json:"data_frame"`
			ControlFrame      string `json:"control_frame"`
			InbandOfferFrame  string `json:"inband_offer_frame"`
			InbandAnswerFrame string `json:"inband_answer_frame"`
		} `json:"link"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	size := func(field, value string) int {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) == 0 {
			t.Fatalf("the record vectors' %s is %q: %v", field, value, err)
		}
		return len(decoded)
	}
	plaintext := size("plaintext", vector.Plaintext)
	sizes := registryTable(t, "Sizes and limits")
	for _, row := range []struct {
		name, pattern string
		want          int
	}{
		{"a Driver data frame", `^its plaintext and (\d+) bytes: `, size("driver data_i2r", vector.Driver.DataI2R) - plaintext},
		{"a Link data frame", `^its plaintext and (\d+) bytes: `, size("link data_frame", vector.Link.DataFrame) - plaintext},
		{"a Link control frame", `^(\d+) bytes: `, size("link control_frame", vector.Link.ControlFrame)},
		{"in-band offer, in-band answer", `^(\d+) bytes each: `, size("driver inband_offer_wire", vector.Driver.InbandOfferWire)},
		{"a Driver in-band frame", `^(\d+) bytes: `, size("driver inband_offer_frame", vector.Driver.InbandOfferFrame)},
		{"a Driver in-band frame", `^(\d+) bytes: `, size("driver inband_answer_frame", vector.Driver.InbandAnswerFrame)},
		{"a Link in-band frame", `^(\d+) bytes: `, size("link inband_offer_frame", vector.Link.InbandOfferFrame)},
		{"a Link in-band frame", `^(\d+) bytes: `, size("link inband_answer_frame", vector.Link.InbandAnswerFrame)},
	} {
		value, found := sizes[row.name]
		if !found {
			t.Errorf("the registry has no row %q", row.name)
			continue
		}
		match := regexp.MustCompile(row.pattern).FindStringSubmatch(value)
		if match == nil {
			t.Errorf("row %q: the value %q does not have the form %s", row.name, value, row.pattern)
			continue
		}
		if got, err := strconv.Atoi(match[1]); err != nil || got != row.want {
			t.Errorf("row %q says %s bytes, and the frame of the record vectors has %d", row.name, match[1], row.want)
		}
	}
}

// Every label named anywhere in the specification is in its registry.
func TestRegistryCoversTheSpecification(t *testing.T) {
	spec, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	registry := registryLabels(t)
	quoted := regexp.MustCompile("[`\"](ake-[a-z0-9-]+/?)[`\"]")
	for _, match := range quoted.FindAllStringSubmatch(string(spec), -1) {
		// The suite string's prefix is not a label.
		if label := match[1]; label != "ake-pq-v1" && !slices.Contains(registry, label) {
			t.Errorf("label %q appears in the specification and not in its registry", label)
		}
	}
}
