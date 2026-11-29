// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"regexp"
	"strconv"
	"testing"
)

// The documents of a Delivery state the size of a frame's header and the
// label its marker is the SHA-384 of, which a port writes its frames from:
// every size they give for the header is deliveryHeaderSize, every label of
// a frame they name is deliveryFrameLabel, and each of them is stated as
// often as the documents state it. TestDeliveryFrameHeaderLayout holds the
// code to the layout; an edit of the size or of the label in a document
// fails here.
func TestDeliveryDocumentsStateTheHeaderSizeAndTheLabelOfAFrame(t *testing.T) {
	size := strconv.Itoa(deliveryHeaderSize)
	sizes := regexp.MustCompile(`(?:header of|shorter than) (\d+) bytes|(\d+)-byte header`)
	labels := regexp.MustCompile(`ake-delivery-frame-[0-9A-Za-z-]*`)
	for _, c := range []struct {
		name          string
		sizes, labels int
	}{
		// delivery.go names the label once in the layout of the frame and
		// once in the constant. It and the README give the size once more
		// where they bound what Send takes.
		{"delivery.go", 4, 2},
		{"README.md", 2, 1},
		{"doc.go", 1, 0},
	} {
		document := foldedDocument(t, c.name)
		found := sizes.FindAllStringSubmatch(document, -1)
		for _, m := range found {
			// One of the two numbers is matched, and the other is empty.
			if m[1]+m[2] != size {
				t.Errorf("%s states %q: the header of a frame is %s bytes", c.name, m[0], size)
			}
		}
		if len(found) != c.sizes {
			t.Errorf("%s states the size of the header %d times, want %d", c.name, len(found), c.sizes)
		}
		named := labels.FindAllString(document, -1)
		for _, label := range named {
			if label != deliveryFrameLabel {
				t.Errorf("%s names the label %q: the marker is the SHA-384 of %q", c.name, label, deliveryFrameLabel)
			}
		}
		if len(named) != c.labels {
			t.Errorf("%s names the label of a frame %d times, want %d", c.name, len(named), c.labels)
		}
	}
}
