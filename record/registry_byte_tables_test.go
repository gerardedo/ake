// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// registryRows returns the rows of the table under one heading of the
// registry, each as its trimmed cells, without the header row and the rule
// below it.
func registryRows(t *testing.T, heading string) [][]string {
	t.Helper()
	var rows [][]string
	header := true
	for _, line := range strings.Split(specRegistrySection(t, heading), "\n") {
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if strings.HasPrefix(cells[0], "---") {
			continue
		}
		if header {
			header = false
			continue
		}
		rows = append(rows, cells)
	}
	return rows
}

// registryByte writes a one-byte code as the registry's tables do, in
// backticks, with the last value of a byte as 0xFF.
func registryByte(n byte) string {
	if n == 0xff {
		return "`0xFF`"
	}
	return "`" + hexByte(n) + "`"
}

// reservedBytes writes the byte values that assigned leaves free, as the
// registry's tables do: a run of one or two values each by itself, a longer
// run as its first and last value.
func reservedBytes(assigned ...byte) string {
	var parts []string
	for start := 0; start <= 0xff; {
		if slices.Contains(assigned, byte(start)) {
			start++
			continue
		}
		end := start
		for end < 0xff && !slices.Contains(assigned, byte(end+1)) {
			end++
		}
		if end-start < 2 {
			for n := start; n <= end; n++ {
				parts = append(parts, registryByte(byte(n)))
			}
		} else {
			parts = append(parts, registryByte(byte(start))+" to "+registryByte(byte(end)))
		}
		start = end + 1
	}
	return strings.Join(parts, ", ")
}

// checkRegistryRows requires the table under heading to have exactly the
// rows given, in that order: a row added, removed or changed in the
// specification, or a code that changes in the implementation, fails.
func checkRegistryRows(t *testing.T, heading string, want [][]string) {
	t.Helper()
	got := registryRows(t, heading)
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("the registry's table %q has the rows\n%q\nand the implementation gives\n%q", heading, got, want)
	}
}

// The registry's tables of the record header, the frame kinds, the record
// types and the handshake purposes have exactly one row for each value the
// implementation assigns and one for the values it leaves reserved, and
// each row states the implementation's code and size. The vectors carry the
// same codes and sizes wherever they stand in the clear: this package's,
// which a Python script seals without it, in the record header, the first
// byte of a Driver's frame, the byte after the channel tag in a Link's and
// the direction byte of a control frame, and the root package's in the
// purpose records. A record's type is sealed inside it; the vectors' frames
// open as the types of this table in TestDriverFramingKnownAnswer and
// TestLinkFramingKnownAnswer.
func TestRegistryByteTablesAreTheImplementationAndTheVectors(t *testing.T) {
	checkRegistryRows(t, "Channel record header (section 10)", [][]string{
		{"Version", registryByte(wireVersion)},
		{"Direction", registryByte(directionI2R) + " initiator to responder, " + registryByte(directionR2I) + " responder to initiator"},
		{"Header size", fmt.Sprintf("%d bytes", HeaderSize)},
	})
	checkRegistryRows(t, "Frame kinds (sections 12 and 13)", [][]string{
		{registryByte(frameRecord), "record", "section 12"},
		{registryByte(frameControl), fmt.Sprintf("control frame, %d bytes; direction %s confirmation, %s reply", controlFrameSize, registryByte(controlConfirmation), registryByte(controlReply)), "section 12"},
		{registryByte(frameAnswer), "answer, a Link's only", "section 13"},
		{registryByte(frameRefusal), "refusal, a Link's only", "section 13"},
		{registryByte(frameInbandOffer), "in-band offer, with an in-band signer only", "sections 11 and 12"},
		{registryByte(frameInbandAnswer), "in-band answer, with an in-band signer only", "sections 11 and 12"},
		{reservedBytes(frameRecord, frameControl, frameAnswer, frameRefusal, frameInbandOffer, frameInbandAnswer), "reserved", ""},
	})
	checkRegistryRows(t, "Record types (sections 12 and 13)", [][]string{
		{registryByte(driverData), "application data", "the application's plaintext", "section 12"},
		{registryByte(driverEpoch), "epoch opener", fmt.Sprintf("%d-byte count", epochCountSize), "section 12"},
		{registryByte(driverAnswer), "answer", "empty", "section 13"},
		{registryByte(driverEcho), "echo", fmt.Sprintf("%d-byte nonce", linkNonceSize), "section 13"},
		{registryByte(driverReady), "ready", fmt.Sprintf("%d-byte nonce", linkNonceSize), "section 13"},
		{registryByte(driverAbandoned), "abandoned", "empty", "section 13"},
		{reservedBytes(driverData, driverEpoch, driverAnswer, driverEcho, driverReady, driverAbandoned), "reserved", "", ""},
	})
	checkRegistryRows(t, "Handshake purposes (sections 12 and 13)", [][]string{
		{registryByte(byte(PurposeNewChannel)), "new channel"},
		{registryByte(byte(PurposeRekey)), "rekey"},
	})

	// The record header of every record the vectors seal.
	raw, err := os.ReadFile("testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var sealed recordKAT
	if err := json.Unmarshal(raw, &sealed); err != nil {
		t.Fatal(err)
	}
	headers := 0
	for _, epoch := range sealed.Epochs {
		for direction, records := range map[byte][]recordKATRecord{directionI2R: epoch.I2R.Records, directionR2I: epoch.R2I.Records} {
			for _, r := range records {
				header := decodeKATBytes(t, r.Header)
				if len(header) != HeaderSize || header[0] != wireVersion || header[1] != direction {
					t.Errorf("epoch %d, sequence %d: the vector's header %x is not %d bytes beginning %02x %02x", epoch.Epoch, r.Sequence, header, HeaderSize, wireVersion, direction)
				}
				headers++
			}
		}
	}
	if headers == 0 {
		t.Fatal("the vectors hold no record header")
	}

	// The frame kinds and the control frame's direction and size.
	vector := loadFramingKAT(t)
	for _, frame := range []struct {
		name      string
		hex       string
		at        int
		kind      byte
		direction int
	}{
		{"a Driver's data frame from the initiator", vector.Driver.DataI2R, 0, frameRecord, -1},
		{"a Driver's data frame from the responder", vector.Driver.DataR2I, 0, frameRecord, -1},
		{"a Driver's epoch opener", vector.Driver.OpenerI2R, 0, frameRecord, -1},
		{"a Driver's confirmation", vector.Driver.ConfirmationFrame, 0, frameControl, int(controlConfirmation)},
		{"a Driver's reply", vector.Driver.ReplyFrame, 0, frameControl, int(controlReply)},
		{"a Link's answer", vector.Link.AnswerFrame, ChannelTagSize, frameAnswer, -1},
		{"a Link's echo", vector.Link.EchoFrame, ChannelTagSize, frameRecord, -1},
		{"a Link's ready", vector.Link.ReadyFrame, ChannelTagSize, frameRecord, -1},
		{"a Link's data frame", vector.Link.DataFrame, ChannelTagSize, frameRecord, -1},
		{"a Link's abandoned record", vector.Link.AbandonedFrame, ChannelTagSize, frameRecord, -1},
		{"a Link's refusal", vector.Link.RefusalFrame, ChannelTagSize, frameRefusal, -1},
		{"a Link's control frame", vector.Link.ControlFrame, ChannelTagSize, frameControl, int(controlConfirmation)},
		{"a Driver's in-band offer", vector.Driver.InbandOfferFrame, 0, frameInbandOffer, -1},
		{"a Driver's in-band answer", vector.Driver.InbandAnswerFrame, 0, frameInbandAnswer, -1},
		{"a Link's in-band offer", vector.Link.InbandOfferFrame, ChannelTagSize, frameInbandOffer, -1},
		{"a Link's in-band answer", vector.Link.InbandAnswerFrame, ChannelTagSize, frameInbandAnswer, -1},
	} {
		encoded := decodeKATBytes(t, frame.hex)
		if len(encoded) <= frame.at || encoded[frame.at] != frame.kind {
			t.Errorf("%s in the vectors does not carry the kind %s at byte %d: %x", frame.name, hexByte(frame.kind), frame.at, encoded)
			continue
		}
		if frame.direction < 0 {
			continue
		}
		if control := encoded[frame.at:]; len(control) != controlFrameSize || control[1] != byte(frame.direction) {
			t.Errorf("%s in the vectors is not a control frame of %d bytes with the direction %s: %x", frame.name, controlFrameSize, hexByte(byte(frame.direction)), control)
		}
	}

	// The purpose records, which the root package's vectors seal: one byte
	// for a Driver or a Channel, the Link's longer one beginning with its
	// purpose.
	raw, err = os.ReadFile("../testdata/kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Cases []struct {
			Name                 string `json:"name"`
			PurposePlaintext     string `json:"purpose_plaintext"`
			LinkPurposePlaintext string `json:"link_purpose_plaintext"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	purposes := 0
	for _, c := range root.Cases {
		if c.PurposePlaintext == "" {
			continue // an envelope's handshake has no purpose record
		}
		purposes++
		if got := decodeKATBytes(t, c.PurposePlaintext); len(got) != 1 || HandshakePurpose(got[0]) != PurposeNewChannel {
			t.Errorf("%s: the purpose record %x is not the one byte %s", c.Name, got, hexByte(byte(PurposeNewChannel)))
		}
		if got := decodeKATBytes(t, c.LinkPurposePlaintext); len(got) != linkPurposeSize || HandshakePurpose(got[0]) != PurposeRekey {
			t.Errorf("%s: the Link's purpose record %x is not %d bytes beginning %s", c.Name, got, linkPurposeSize, hexByte(byte(PurposeRekey)))
		}
	}
	if purposes == 0 {
		t.Fatal("the root vectors hold no purpose record")
	}
}
