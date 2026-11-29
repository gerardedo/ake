// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The registry's table of wire kinds has one row for each encoded record of
// the handshake and no other, in the order of their kinds, and each row
// states the kind the encoder writes and the size that section 15 states
// above the record's layout. Every encoding of the known-answer vectors,
// which a second implementation re-derives, begins with the version the
// table states and the kind of its row, and is as long as the size of its
// row, and of section 15, gives for the lengths of that vector's fields.
func TestRegistryWireKindsAreTheEncoderAndTheVectors(t *testing.T) {
	raw, err := os.ReadFile("SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, registry, found := strings.Cut(string(raw), "\n## Appendix A. Registry\n")
	if !found {
		t.Fatal("SPEC.md has no registry appendix")
	}
	_, section, found := strings.Cut(registry, "\n### Wire kinds (section 15)\n")
	if !found {
		t.Fatal("the registry has no table of wire kinds")
	}
	if next := strings.Index(section, "\n### "); next >= 0 {
		section = section[:next]
	}
	version := regexp.MustCompile("begins with version `0x([0-9a-f]{2})` and a kind").FindStringSubmatch(section)
	if version == nil {
		t.Fatal("the table of wire kinds does not state the version records begin with")
	}
	if v, err := strconv.ParseUint(version[1], 16, 8); err != nil || byte(v) != wireVersion {
		t.Errorf("the table of wire kinds states the version 0x%s, the encoder writes 0x%02x", version[1], wireVersion)
	}

	type row struct {
		kind   byte
		record string
		size   string
	}
	var rows []row
	for _, line := range strings.Split(section, "\n") {
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if !strings.HasPrefix(line, "|") || len(cells) != 3 {
			continue
		}
		kind, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(cells[0]), "`"), 0, 8)
		if err != nil {
			continue // the header row and the rule below it
		}
		rows = append(rows, row{byte(kind), strings.TrimSpace(cells[1]), strings.TrimSpace(cells[2])})
	}
	sizes := specWireSizes(t)
	want := []struct {
		kind   byte
		record string
	}{{kindBundle, "Bundle"}, {kindInitialMessage, "InitialMessage"}, {kindOneTimePreKey, "OneTimePreKey"}, {kindEnvelope, "Envelope"}}
	if len(rows) != len(want) {
		t.Fatalf("the table of wire kinds has %d rows %v, the encoder writes %d records", len(rows), rows, len(want))
	}
	for i, w := range want {
		stated := sizes[w.record]
		if rows[i].kind != w.kind || rows[i].record != w.record || rows[i].size != strconv.Itoa(stated.fixed)+stated.terms {
			t.Errorf("row %d of the table of wire kinds is %+v; the encoder writes %s with the kind 0x%02x, and section 15 states its size as %d%s",
				i+1, rows[i], w.record, w.kind, stated.fixed, stated.terms)
		}
	}

	var file katFile
	loadJSONFixture(t, filepath.Join("testdata", "kat.json"), &file)
	envelopes := 0
	for _, c := range file.Cases {
		message := mustHex(t, c.InitialMessageWire)
		plaintext := mustHex(t, c.EnvelopePlaintext)
		lengths := map[string]int{
			"ID_A": len(c.InitiatorID), "ID_B": len(c.ResponderID), "AppInfo": len(c.Info),
			"InitialMessage": len(message), "Plaintext": len(plaintext),
		}
		encodings := map[string][]byte{
			"Bundle": mustHex(t, c.BundleWire), "OneTimePreKey": mustHex(t, c.OTKWire), "InitialMessage": message,
		}
		if c.EnvelopeWire != "" {
			encodings["Envelope"] = mustHex(t, c.EnvelopeWire)
			envelopes++
		}
		for _, w := range want {
			encoding, present := encodings[w.record]
			if !present {
				continue
			}
			stated := sizes[w.record]
			size := stated.fixed
			for _, term := range regexp.MustCompile(`len\(([A-Za-z_]+)\)`).FindAllStringSubmatch(stated.terms, -1) {
				length, known := lengths[term[1]]
				if !known {
					t.Fatalf("section 15 adds len(%s) to the size of %s, which the vectors do not give", term[1], w.record)
				}
				size += length
			}
			if len(encoding) != size || len(encoding) < 2 || encoding[0] != wireVersion || encoding[1] != w.kind {
				t.Errorf("%s: the vector's %s is %d bytes beginning % x; the registry gives %d bytes beginning %02x %02x",
					c.Name, w.record, len(encoding), encoding[:min(2, len(encoding))], size, wireVersion, w.kind)
			}
		}
	}
	if len(file.Cases) == 0 || envelopes == 0 {
		t.Fatalf("the vectors hold %d cases, %d of them envelopes", len(file.Cases), envelopes)
	}
}
