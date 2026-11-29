// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"strings"
	"testing"
)

// Each place that describes the position a frame states, as one more than
// the sequence number of the peer's frame its sender opened latest, says
// which frame that is: the one sealed latest of those opened, by epoch and
// then sequence number of their records, as take compares them. A
// description that drops the definition fails here.
func TestDocumentsDefineTheFrameOpenedLatestWhereThePositionIsDescribed(t *testing.T) {
	for _, c := range []struct{ name, definition string }{
		{"delivery.go", "The frame opened latest is the one sealed latest among the frames of a Delivery opened on the channel in use: the highest epoch and, within it, the highest sequence number, as OpenedAt reports them."},
		{"README.md", "The frame opened latest is the one sealed latest among the frames of a `Delivery` opened on the channel in use, by the epoch and sequence number of their records."},
		{"README.md", "one more than the sequence number of the peer's frame it opened latest, which is the one sealed latest of those it opened: the highest epoch and, within it, the highest sequence number."},
		{"../../record/doc.go", "one more than the sequence number of the frame of the peer's that its sender opened latest, so the next sequence number and not the highest opened. The frame opened latest is the one sealed latest of those it opened: the highest epoch and, within it, the highest sequence number."},
	} {
		if !strings.Contains(foldedDocument(t, c.name), c.definition) {
			t.Errorf("%s does not state: %s", c.name, c.definition)
		}
	}
}
