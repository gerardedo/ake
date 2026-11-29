// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// exportLabelFraming returns how many bytes an export frames before its
// label in what the key is derived under: the export's own label, the
// suite and the transcript hash, each after its length, and the length of
// the label.
func exportLabelFraming() int {
	var held sessionState
	return len(buildAAD([]byte(exportLabelPrefix), []byte(Suite), held.transcript(), nil))
}

// exportLabelBound returns the longest label an export takes on this
// platform: the longest field BuildAAD frames, or, where an int is too
// short for that, the longest that leaves the label and its framing a
// length.
func exportLabelBound() uint64 {
	return min(maxAADFieldLength, uint64(math.MaxInt)-uint64(exportLabelFraming()))
}

// fakeLengthLabel returns a label of n bytes of which only the first is
// memory of its own, and false where no slice of that length fits this
// platform. It is for a call that must refuse the label by its length
// before it reads any of it.
//
//go:nocheckptr
func fakeLengthLabel(n uint64) (string, bool) {
	if n > math.MaxInt {
		return "", false
	}
	b := fakeLength(int(n))
	if b == nil {
		return "", false
	}
	return unsafe.String(unsafe.SliceData(b), len(b)), true
}

// An export label is the last field of what the key is derived under,
// after 169 bytes of framing, so it is at most the longest field BuildAAD
// frames, 2^32 - 1 bytes, and where an int has 32 bits at most 2^31 - 170
// bytes, beyond which the framed whole is longer than an int holds. The
// size check BuildAAD makes takes a label of this platform's bound with
// its framing and refuses one byte more. Session.Export,
// Session.ConsumeExport and PendingSession.ExportUnconfirmed refuse a label
// one byte longer than the bound with an error matching ErrUsage alone,
// whose text names the export label, its length and the bound, before they
// read it, and leave the Session and the PendingSession as they were: the
// three exports under an ordinary label then give one key.
// Export's documentation states the bounds, the framing and the error;
// TestSpecificationNumbersAreTheImplementation holds those of SPEC.md.
func TestExportRefusesALabelLongerThanItsFramingLeavesALength(t *testing.T) {
	framing := exportLabelFraming()
	bound := exportLabelBound()
	here := map[int]uint64{64: 1<<32 - 1, 32: 1<<31 - 170}[strconv.IntSize]
	if bound != here {
		t.Errorf("on a %d-bit platform an export takes a label of at most %d bytes, want %d", strconv.IntSize, bound, here)
	}
	if maxExportLabelLen != bound {
		t.Errorf("an export refuses a label longer than %d bytes, and its framing leaves %d", maxExportLabelLen, bound)
	}
	// The export's own check takes a label of the bound and refuses one
	// byte more; a label that long cannot be handed to an export here
	// without its bytes, which the export reads once it takes the label.
	for _, n := range []uint64{bound, bound + 1} {
		if n > math.MaxInt {
			t.Logf("a label of %d bytes: no slice of that length fits this platform's int", n)
			continue
		}
		if refused := exportLabelTooLong(int(n)); refused != (n > bound) {
			t.Errorf("the export's check of a label of %d bytes, the bound %+d: refused %v", n, int64(n-bound), refused)
		}
	}
	lengthBits, narrowBits := decimal(bits.Len64(math.MaxUint32)), decimal(bits.Len64(math.MaxInt32+1)-1)
	stated := readSentence(t, "session.go", foldDocument(t, "session.go"),
		`label must not be empty, and it is at most 2\^(\d+) - (\d+) bytes, the longest field BuildAAD frames, `+
			`or 2\^(\d+) - (\d+) bytes on a platform whose int has (\d+) bits, so that the label and the (\d+) bytes framed before it are a length there\. `+
			`Export, ConsumeExport and ExportUnconfirmed refuse an empty or a longer label with an error matching (\w+)\.`)
	want := []string{
		lengthBits, decimal(int(uint64(math.MaxUint32) + 1 - maxAADFieldLength)),
		narrowBits, decimal(framing + 1), lengthBits, decimal(framing),
		// The error the three refusals below match alone.
		"ErrUsage",
	}
	for i := range want {
		if stated[i] != want[i] {
			t.Errorf("Export's documentation says %s where the implementation has %s", stated[i], want[i])
		}
	}

	// The bound leaves room for its framing in an int, so one byte more is
	// still an int.
	var held sessionState
	for _, n := range []uint64{bound, bound + 1} {
		label := fakeLength(int(n))
		if label == nil {
			t.Logf("a label of %d bytes: no slice of that length fits this platform", n)
			continue
		}
		fields := [][]byte{[]byte(exportLabelPrefix), []byte(Suite), held.transcript(), label}
		if _, err := checkedAADSize(fields, maxAADFieldLength, uint64(math.MaxInt)); (err != nil) != (n > bound) {
			t.Errorf("BuildAAD's size check of a label of %d bytes, the bound %+d, with its framing: %v", n, int64(n-bound), err)
		}
	}

	long, ok := fakeLengthLabel(bound + 1)
	if !ok {
		t.Logf("a label of %d bytes: no slice of that length fits this platform", bound+1)
		return
	}
	initiator, pending := pendingReceiver(t)
	defer initiator.Zero()
	defer pending.Zero()
	named := fmt.Sprintf(": export label is %d bytes, maximum %d", bound+1, bound)
	if key, err := initiator.Export(long); key != ([32]byte{}) || !matchesOnly(t, err, stated[6]) || !strings.HasSuffix(err.Error(), named) {
		t.Errorf("Export of a label of %d bytes: a key %v, %v; want %s alone, ending %q", bound+1, key != ([32]byte{}), err, stated[6], named)
	}
	if key, err := initiator.ConsumeExport(long); key != ([32]byte{}) || !matchesOnly(t, err, stated[6]) || !strings.HasSuffix(err.Error(), named) {
		t.Errorf("ConsumeExport of a label of %d bytes: a key %v, %v; want %s alone, ending %q", bound+1, key != ([32]byte{}), err, stated[6], named)
	}
	if key, err := pending.ExportUnconfirmed(long); key != ([32]byte{}) || !matchesOnly(t, err, stated[6]) || !strings.HasSuffix(err.Error(), named) {
		t.Errorf("ExportUnconfirmed of a label of %d bytes: a key %v, %v; want %s alone, ending %q", bound+1, key != ([32]byte{}), err, stated[6], named)
	}
	reusable, err1 := initiator.Export("after-v1")
	unconfirmed, err2 := pending.ExportUnconfirmed("after-v1")
	consumed, err3 := initiator.ConsumeExport("after-v1")
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatalf("the exports after a label of %d bytes: Export %v, ExportUnconfirmed %v, ConsumeExport %v", bound+1, err1, err2, err3)
	}
	if reusable != unconfirmed || reusable != consumed || reusable == ([32]byte{}) {
		t.Errorf("after a label of %d bytes the three exports are not one key", bound+1)
	}
}
