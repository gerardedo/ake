// SPDX-License-Identifier: Apache-2.0

//go:build (amd64 || 386) && !race && !asan && !msan

package record

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"edo.dev/ake"
)

type reconstructionOracle struct {
	info       []byte
	tag        [32]byte
	hasCarried bool
	carried    [32]byte
	x          [sha512.Size384]byte
	cq         [sha512.Size384]byte
}

func newReconstructionOracle(t testing.TB, binding ake.SessionBinding, confirmation RekeyConfirmation, direction byte) *reconstructionOracle {
	t.Helper()
	var epoch, attempt [4]byte
	binary.BigEndian.PutUint32(epoch[:], confirmation.Epoch)
	binary.BigEndian.PutUint32(attempt[:], confirmation.Attempt)
	info, err := ake.BuildAAD([]byte(rekeyConfirmLabel), binding[:], epoch[:], attempt[:], []byte{direction})
	if err != nil {
		t.Fatal(err)
	}
	return &reconstructionOracle{info: info, tag: confirmation.Tag}
}

func newReconstructionOracleWithCarried(t testing.TB, binding ake.SessionBinding, confirmation RekeyConfirmation, direction byte, carried *[32]byte) *reconstructionOracle {
	t.Helper()
	o := newReconstructionOracle(t, binding, confirmation, direction)
	o.hasCarried = true
	o.carried = *carried
	var epoch [4]byte
	binary.BigEndian.PutUint32(epoch[:], confirmation.Epoch)
	context, err := ake.BuildAAD([]byte(rekeyContextLabel), binding[:], epoch[:])
	if err != nil {
		t.Fatal(err)
	}
	o.x = sha512.Sum384(context)
	clear(context)
	reconstructionHMACField(o.carried[:], rekeyCQLabel, &o.x, &o.cq)
	return o
}

func (o *reconstructionOracle) close() {
	clear(o.info)
	clear(o.carried[:])
	clear(o.x[:])
	clear(o.cq[:])
}

func reconstructionHMAC(key, message []byte, out *[sha512.Size384]byte) {
	var inner [sha512.BlockSize + hkdfExpandMaxInfo + 1]byte
	var outer [sha512.BlockSize + sha512.Size384]byte
	for i := range sha512.BlockSize {
		inner[i], outer[i] = 0x36, 0x5c
	}
	for i, b := range key {
		inner[i] ^= b
		outer[i] ^= b
	}
	copy(inner[sha512.BlockSize:], message)
	innerHash := sha512.Sum384(inner[:sha512.BlockSize+len(message)])
	copy(outer[sha512.BlockSize:], innerHash[:])
	*out = sha512.Sum384(outer[:])
	clear(inner[:])
	clear(outer[:])
	clear(innerHash[:])
}

func reconstructionHMACField(key []byte, label string, field *[sha512.Size384]byte, out *[sha512.Size384]byte) {
	var message [sha512.BlockSize]byte
	if len(label)+len(field) > len(message) {
		panic("reconstruction HMAC field is too long")
	}
	n := copy(message[:], label)
	copy(message[n:], field[:])
	reconstructionHMAC(key, message[:n+len(field)], out)
	clear(message[:])
}

func (o *reconstructionOracle) matchesPRK(prk *[sha512.Size384]byte) bool {
	var message [hkdfExpandMaxInfo + 1]byte
	var block [sha512.Size384]byte
	copy(message[:], o.info)
	message[len(o.info)] = 1
	reconstructionHMAC(prk[:], message[:len(o.info)+1], &block)
	match := subtle.ConstantTimeCompare(block[:len(o.tag)], o.tag[:]) == 1
	clear(message[:])
	clear(block[:])
	return match
}

func (o *reconstructionOracle) matchesRoot(root *[32]byte) bool {
	var salt, prk [sha512.Size384]byte
	reconstructionHMAC(salt[:], root[:], &prk)
	match := o.matchesPRK(&prk)
	clear(prk[:])
	return match
}

func (o *reconstructionOracle) matchesCombinedKey(combined *[sha512.Size384]byte) bool {
	var digest [sha512.Size384]byte
	var root [32]byte
	reconstructionHMAC(combined[:], []byte(rekeyERLabel), &digest)
	copy(root[:], digest[:len(root)])
	match := o.matchesRoot(&root)
	clear(digest[:])
	clear(root[:])
	return match
}

func (o *reconstructionOracle) matchesRekeyInput(input *[32]byte) bool {
	if !o.hasCarried {
		return false
	}
	var ch, tq, th, combined [sha512.Size384]byte
	reconstructionHMACField(input[:], rekeyCHLabel, &o.x, &ch)
	reconstructionHMACField(o.carried[:], rekeyTQLabel, &ch, &tq)
	reconstructionHMACField(input[:], rekeyTHLabel, &o.cq, &th)
	for i := range combined {
		combined[i] = tq[i] ^ th[i]
	}
	match := o.matchesCombinedKey(&combined)
	clear(ch[:])
	clear(tq[:])
	clear(th[:])
	clear(combined[:])
	return match
}

// matchesExtractInner treats inner as the SHA-384 result of the inner half of
// HKDF-Extract. Extract's salt is the public all-zero 48-byte default, so its
// outer pad is public and turns that digest into the PRK.
func (o *reconstructionOracle) matchesExtractInner(inner *[sha512.Size384]byte) bool {
	var outer [sha512.BlockSize + sha512.Size384]byte
	for i := range sha512.BlockSize {
		outer[i] = 0x5c
	}
	copy(outer[sha512.BlockSize:], inner[:])
	prk := sha512.Sum384(outer[:])
	match := o.matchesPRK(&prk)
	clear(outer[:])
	clear(prk[:])
	return match
}

type reconstructionHit struct {
	kind   string
	offset int
}

func rawDumpByte(dump []byte, i int) byte {
	return ^dump[i]
}

func rawWindow32(dump []byte, offset int) (out [32]byte) {
	for i := range out {
		out[i] = rawDumpByte(dump, offset+i)
	}
	return out
}

func rawWindow48(dump []byte, offset int) (out [sha512.Size384]byte) {
	for i := range out {
		out[i] = rawDumpByte(dump, offset+i)
	}
	return out
}

func reverseWordLanes32(in *[32]byte) (out [32]byte) {
	for lane := range len(out) / 8 {
		for i := range 8 {
			out[8*lane+i] = in[8*lane+7-i]
		}
	}
	return out
}

func reverseWordLanes48(in *[sha512.Size384]byte) (out [sha512.Size384]byte) {
	for lane := range len(out) / 8 {
		for i := range 8 {
			out[8*lane+i] = in[8*lane+7-i]
		}
	}
	return out
}

func xor48(in *[sha512.Size384]byte, value byte) (out [sha512.Size384]byte) {
	for i := range out {
		out[i] = in[i] ^ value
	}
	return out
}

func xor32(in *[32]byte, value byte) (out [32]byte) {
	for i := range out {
		out[i] = in[i] ^ value
	}
	return out
}

func schedulePlusKCandidate(in *[sha512.Size384]byte, pad byte) (out [sha512.Size384]byte) {
	for lane := range len(out) / 8 {
		word := binary.LittleEndian.Uint64(in[8*lane:]) - roundConstants[lane]
		binary.BigEndian.PutUint64(out[8*lane:], word)
		for i := range 8 {
			out[8*lane+i] ^= pad
		}
	}
	return out
}

func extractSchedulePlusKRootCandidate(in *[32]byte) (out [32]byte) {
	for lane := range len(out) / 8 {
		word := binary.LittleEndian.Uint64(in[8*lane:]) - roundConstants[lane]
		binary.BigEndian.PutUint64(out[8*lane:], word)
	}
	return out
}

func schedulePlusKCandidate32(in *[32]byte, pad byte) (out [32]byte) {
	for lane := range len(out) / 8 {
		word := binary.LittleEndian.Uint64(in[8*lane:]) - roundConstants[lane]
		binary.BigEndian.PutUint64(out[8*lane:], word)
		for i := range 8 {
			out[8*lane+i] ^= pad
		}
	}
	return out
}

func scheduleSigma0(x uint64) uint64 {
	return bits.RotateLeft64(x, -1) ^ bits.RotateLeft64(x, -8) ^ (x >> 7)
}

func scheduleSigma1(x uint64) uint64 {
	return bits.RotateLeft64(x, -19) ^ bits.RotateLeft64(x, -61) ^ (x >> 6)
}

func initialWordsFromScheduleWindow(window *[16]uint64, start int) (initial [16]uint64) {
	var words [80]uint64
	copy(words[start:start+len(window)], window[:])
	for round := start + len(window) - 1; round >= 16; round-- {
		words[round-16] = words[round] - scheduleSigma1(words[round-2]) - words[round-7] - scheduleSigma0(words[round-15])
	}
	copy(initial[:], words[:len(initial)])
	clear(words[:])
	return initial
}

func tryInitialScheduleWords(o *reconstructionOracle, words *[16]uint64, kind string, offset int) *reconstructionHit {
	rootForm := words[4] == 0x8000000000000000 && words[15] == uint64((sha512.BlockSize+32)*8)
	for i := 5; i < 15; i++ {
		rootForm = rootForm && words[i] == 0
	}
	if rootForm {
		var root [32]byte
		for i := range len(root) / 8 {
			binary.BigEndian.PutUint64(root[8*i:], words[i])
		}
		if hit := tryRootCandidate(o, &root, "root from "+kind, offset); hit != nil {
			return hit
		}
	}
	for _, pad := range []byte{0x36, 0x5c} {
		padWord := uint64(pad) * 0x0101010101010101
		padForm := true
		for i := sha512.Size384 / 8; i < len(words); i++ {
			padForm = padForm && words[i] == padWord
		}
		if !padForm {
			continue
		}
		var prk [sha512.Size384]byte
		for i := range len(prk) / 8 {
			binary.BigEndian.PutUint64(prk[8*i:], words[i])
			for j := range 8 {
				prk[8*i+j] ^= pad
			}
		}
		if hit := tryPRKCandidate(o, &prk, fmt.Sprintf("PRK from %s %02x pad", kind, pad), offset); hit != nil {
			return hit
		}
		if hit := tryCombinedCandidate(o, &prk, fmt.Sprintf("combined key from %s %02x pad", kind, pad), offset); hit != nil {
			return hit
		}

		inputForm := true
		for i := 32 / 8; i < len(words); i++ {
			inputForm = inputForm && words[i] == padWord
		}
		if !inputForm {
			continue
		}
		var input [32]byte
		for i := range len(input) / 8 {
			binary.BigEndian.PutUint64(input[8*i:], words[i])
			for j := range 8 {
				input[8*i+j] ^= pad
			}
		}
		if hit := tryInputCandidate(o, &input, fmt.Sprintf("rekey input from %s %02x pad", kind, pad), offset); hit != nil {
			return hit
		}
	}
	return nil
}

func reconstructFromLaterSchedules(dump []byte, o *reconstructionOracle) *reconstructionHit {
	stride := 8
	if bits.UintSize == 32 {
		stride = 4
	}
	for offset := 0; offset+16*8 <= len(dump); offset += stride {
		var raw [16][8]byte
		for i := range raw {
			for j := range raw[i] {
				raw[i][j] = rawDumpByte(dump, offset+8*i+j)
			}
		}
		for start := 0; start+len(raw) <= len(roundConstants); start++ {
			for _, form := range []struct {
				name   string
				little bool
				plusK  bool
			}{
				{name: "native later schedule", little: true},
				{name: "native later W+K schedule", little: true, plusK: true},
				{name: "big-endian later schedule"},
			} {
				var window [16]uint64
				for i := range window {
					if form.little {
						window[i] = binary.LittleEndian.Uint64(raw[i][:])
					} else {
						window[i] = binary.BigEndian.Uint64(raw[i][:])
					}
					if form.plusK {
						window[i] -= roundConstants[start+i]
					}
				}
				initial := initialWordsFromScheduleWindow(&window, start)
				if hit := tryInitialScheduleWords(o, &initial, form.name, offset); hit != nil {
					return hit
				}
			}
		}
	}
	return nil
}

func tryRootCandidate(o *reconstructionOracle, candidate *[32]byte, kind string, offset int) *reconstructionHit {
	if o.matchesRoot(candidate) {
		return &reconstructionHit{kind: kind, offset: offset}
	}
	return nil
}

func tryPRKCandidate(o *reconstructionOracle, candidate *[sha512.Size384]byte, kind string, offset int) *reconstructionHit {
	if o.matchesPRK(candidate) {
		return &reconstructionHit{kind: kind, offset: offset}
	}
	return nil
}

func tryInnerCandidate(o *reconstructionOracle, candidate *[sha512.Size384]byte, kind string, offset int) *reconstructionHit {
	if o.matchesExtractInner(candidate) {
		return &reconstructionHit{kind: kind, offset: offset}
	}
	return nil
}

func tryCombinedCandidate(o *reconstructionOracle, candidate *[sha512.Size384]byte, kind string, offset int) *reconstructionHit {
	if o.matchesCombinedKey(candidate) {
		return &reconstructionHit{kind: kind, offset: offset}
	}
	return nil
}

func tryInputCandidate(o *reconstructionOracle, candidate *[32]byte, kind string, offset int) *reconstructionHit {
	if o.matchesRekeyInput(candidate) {
		return &reconstructionHit{kind: kind, offset: offset}
	}
	return nil
}

// reconstructRekeyRoot scans only dump. Every candidate is accepted through
// the public confirmation; when the oracle has the separately supplied live
// carried secret, it also tests dump-derived rekey inputs through the combiner.
// dump is complemented, as scanDeadStack returns it.
func reconstructRekeyRoot(dump []byte, o *reconstructionOracle, pairHalves bool) *reconstructionHit {
	for offset := 0; offset+32 <= len(dump); offset++ {
		root := rawWindow32(dump, offset)
		if hit := tryRootCandidate(o, &root, "raw root", offset); hit != nil {
			return hit
		}
		if hit := tryInputCandidate(o, &root, "raw rekey input with active carried secret", offset); hit != nil {
			return hit
		}
		root = reverseWordLanes32(&root)
		if hit := tryRootCandidate(o, &root, "word-reversed root", offset); hit != nil {
			return hit
		}
		if hit := tryInputCandidate(o, &root, "word-reversed rekey input with active carried secret", offset); hit != nil {
			return hit
		}
		encoded := rawWindow32(dump, offset)
		for _, pad := range []byte{0x36, 0x5c} {
			input := xor32(&encoded, pad)
			if hit := tryInputCandidate(o, &input, fmt.Sprintf("rekey input from %02x pad with active carried secret", pad), offset); hit != nil {
				return hit
			}
			reversed := reverseWordLanes32(&encoded)
			input = xor32(&reversed, pad)
			if hit := tryInputCandidate(o, &input, fmt.Sprintf("rekey input from word-reversed %02x pad with active carried secret", pad), offset); hit != nil {
				return hit
			}
			input = schedulePlusKCandidate32(&encoded, pad)
			if hit := tryInputCandidate(o, &input, fmt.Sprintf("rekey input from W+K %02x schedule with active carried secret", pad), offset); hit != nil {
				return hit
			}
		}
		root = encoded
		root = extractSchedulePlusKRootCandidate(&root)
		if hit := tryRootCandidate(o, &root, "root from Extract W+K schedule", offset); hit != nil {
			return hit
		}
	}

	for offset := 0; offset+sha512.Size384 <= len(dump); offset++ {
		value := rawWindow48(dump, offset)
		if hit := tryPRKCandidate(o, &value, "raw PRK", offset); hit != nil {
			return hit
		}
		if hit := tryCombinedCandidate(o, &value, "raw combined key", offset); hit != nil {
			return hit
		}
		if hit := tryInnerCandidate(o, &value, "raw Extract inner digest", offset); hit != nil {
			return hit
		}

		reversed := reverseWordLanes48(&value)
		if hit := tryPRKCandidate(o, &reversed, "word-reversed PRK", offset); hit != nil {
			return hit
		}
		if hit := tryCombinedCandidate(o, &reversed, "word-reversed combined key", offset); hit != nil {
			return hit
		}
		if hit := tryInnerCandidate(o, &reversed, "word-reversed Extract inner digest", offset); hit != nil {
			return hit
		}

		for _, pad := range []byte{0x36, 0x5c} {
			candidate := xor48(&value, pad)
			if hit := tryPRKCandidate(o, &candidate, fmt.Sprintf("PRK from %02x pad", pad), offset); hit != nil {
				return hit
			}
			if hit := tryCombinedCandidate(o, &candidate, fmt.Sprintf("combined key from %02x pad", pad), offset); hit != nil {
				return hit
			}
			candidate = xor48(&reversed, pad)
			if hit := tryPRKCandidate(o, &candidate, fmt.Sprintf("PRK from word-reversed %02x pad", pad), offset); hit != nil {
				return hit
			}
			if hit := tryCombinedCandidate(o, &candidate, fmt.Sprintf("combined key from word-reversed %02x pad", pad), offset); hit != nil {
				return hit
			}
			candidate = schedulePlusKCandidate(&value, pad)
			if hit := tryPRKCandidate(o, &candidate, fmt.Sprintf("PRK from W+K %02x schedule", pad), offset); hit != nil {
				return hit
			}
			if hit := tryCombinedCandidate(o, &candidate, fmt.Sprintf("combined key from W+K %02x schedule", pad), offset); hit != nil {
				return hit
			}
		}
	}

	if !pairHalves {
		return reconstructFromLaterSchedules(dump, o)
	}
	// The selected stack window begins at a 16-byte-aligned address. Combine
	// aligned halves in both orders to catch a compiler splitting the root.
	for first := 0; first+16 <= len(dump); first += 16 {
		for second := 0; second+16 <= len(dump); second += 16 {
			if first == second {
				continue
			}
			var root [32]byte
			for i := range 16 {
				root[i] = rawDumpByte(dump, first+i)
				root[16+i] = rawDumpByte(dump, second+i)
			}
			if hit := tryRootCandidate(o, &root, "root from two aligned halves", first); hit != nil {
				return hit
			}
		}
	}
	return reconstructFromLaterSchedules(dump, o)
}

func complementDump(raw []byte) []byte {
	dump := make([]byte, len(raw))
	for i := range raw {
		dump[i] = ^raw[i]
	}
	return dump
}

func extractState(root *[32]byte) (inner, prk [sha512.Size384]byte) {
	var innerBlock [sha512.BlockSize + 32]byte
	var outerBlock [sha512.BlockSize + sha512.Size384]byte
	for i := range sha512.BlockSize {
		innerBlock[i] = 0x36
		outerBlock[i] = 0x5c
	}
	copy(innerBlock[sha512.BlockSize:], root[:])
	inner = sha512.Sum384(innerBlock[:])
	copy(outerBlock[sha512.BlockSize:], inner[:])
	prk = sha512.Sum384(outerBlock[:])
	clear(innerBlock[:])
	clear(outerBlock[:])
	return inner, prk
}

func scheduleEncoding(prk *[sha512.Size384]byte, pad byte, plusK bool) []byte {
	block := make([]byte, sha512.BlockSize)
	for i := range block {
		block[i] = pad
	}
	for i, b := range prk {
		block[i] ^= b
	}
	words := schedule(block)
	out := make([]byte, sha512.Size384)
	for i := range len(out) / 8 {
		word := words[i]
		if plusK {
			word += roundConstants[i]
		}
		binary.LittleEndian.PutUint64(out[8*i:], word)
	}
	clear(block)
	return out
}

func laterScheduleEncoding(block []byte, start int, plusK bool) []byte {
	words := schedule(block)
	out := make([]byte, 16*8)
	for i := range 16 {
		word := words[start+i]
		if plusK {
			word += roundConstants[start+i]
		}
		binary.LittleEndian.PutUint64(out[8*i:], word)
	}
	return out
}

func hmacPadBlock(key []byte, pad byte) (block [sha512.BlockSize]byte) {
	for i := range block {
		block[i] = pad
	}
	for i, b := range key {
		block[i] ^= b
	}
	return block
}

func initialSchedulePrefix(key []byte, pad byte, plusK bool) []byte {
	block := hmacPadBlock(key, pad)
	words := schedule(block[:])
	out := make([]byte, len(key))
	for i := range len(out) / 8 {
		word := words[i]
		if plusK {
			word += roundConstants[i]
		}
		binary.LittleEndian.PutUint64(out[8*i:], word)
	}
	clear(block[:])
	return out
}

func syntheticCombinerReconstructionControl(t *testing.T) {
	t.Helper()
	var carried, input [32]byte
	var binding ake.SessionBinding
	if _, err := rand.Read(carried[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(input[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(binding[:]); err != nil {
		t.Fatal(err)
	}
	trace := referenceCombiner(&carried, &input, binding, 13)
	tag, err := deriveRekeyConfirmation(&trace.epochRoot, binding, 13, 17, directionI2R)
	if err != nil {
		t.Fatal(err)
	}
	oracle := newReconstructionOracleWithCarried(t, binding, RekeyConfirmation{Epoch: 13, Attempt: 17, Tag: tag}, directionI2R, &carried)
	defer oracle.close()

	type control struct {
		name string
		data []byte
		want string
	}
	controls := []control{
		{name: "raw rekey input", data: append([]byte(nil), input[:]...), want: "rekey input"},
		{name: "word-reversed rekey input", data: func() []byte {
			reversed := reverseWordLanes32(&input)
			return append([]byte(nil), reversed[:]...)
		}(), want: "rekey input"},
		{name: "raw combined key", data: append([]byte(nil), trace.p[:]...), want: "combined key"},
		{name: "word-reversed combined key", data: func() []byte {
			reversed := reverseWordLanes48(&trace.p)
			return append([]byte(nil), reversed[:]...)
		}(), want: "combined key"},
	}
	for _, pad := range []byte{0x36, 0x5c} {
		inputPad := hmacPadBlock(input[:], pad)
		combinedPad := hmacPadBlock(trace.p[:], pad)
		controls = append(controls,
			control{name: fmt.Sprintf("rekey input %02x pad prefix", pad), data: append([]byte(nil), inputPad[:len(input)]...), want: "rekey input"},
			control{name: fmt.Sprintf("rekey input %02x schedule prefix", pad), data: initialSchedulePrefix(input[:], pad, false), want: "rekey input"},
			control{name: fmt.Sprintf("rekey input %02x W+K schedule prefix", pad), data: initialSchedulePrefix(input[:], pad, true), want: "rekey input"},
			control{name: fmt.Sprintf("combined key %02x pad prefix", pad), data: append([]byte(nil), combinedPad[:len(trace.p)]...), want: "combined key"},
			control{name: fmt.Sprintf("combined key %02x schedule prefix", pad), data: initialSchedulePrefix(trace.p[:], pad, false), want: "combined key"},
			control{name: fmt.Sprintf("combined key %02x W+K schedule prefix", pad), data: initialSchedulePrefix(trace.p[:], pad, true), want: "combined key"},
		)
		clear(inputPad[:])
		clear(combinedPad[:])
	}

	for i, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			raw := make([]byte, 384)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			copy(raw[5+i*3:], control.data)
			dump := complementDump(raw)
			hit := reconstructRekeyRoot(dump, oracle, false)
			if hit == nil {
				t.Fatal("the scanner did not recover its planted combiner control")
			} else if !strings.Contains(hit.kind, control.want) {
				t.Fatalf("scanner recovered planted %s through %s", control.want, hit.kind)
			}
			clear(raw)
			clear(dump)
		})
	}

	t.Run("later combiner schedules", func(t *testing.T) {
		for _, key := range []struct {
			name string
			data []byte
		}{
			{name: "rekey input", data: input[:]},
			{name: "combined key", data: trace.p[:]},
		} {
			for _, pad := range []byte{0x36, 0x5c} {
				block := hmacPadBlock(key.data, pad)
				for _, plusK := range []bool{false, true} {
					name := fmt.Sprintf("%s %02x later schedule", key.name, pad)
					if plusK {
						name += " W+K"
					}
					t.Run(name, func(t *testing.T) {
						raw := make([]byte, 512)
						if _, err := rand.Read(raw); err != nil {
							t.Fatal(err)
						}
						offset := 64
						if bits.UintSize == 32 {
							offset = 68
						}
						copy(raw[offset:], laterScheduleEncoding(block[:], 32, plusK))
						dump := complementDump(raw)
						hit := reconstructRekeyRoot(dump, oracle, false)
						if hit == nil {
							t.Fatal("the scanner did not recover its planted later combiner schedule")
						} else if !strings.Contains(hit.kind, key.name) {
							t.Fatalf("scanner recovered planted %s through %s", key.name, hit.kind)
						}
						clear(raw)
						clear(dump)
					})
				}
				clear(block[:])
			}
		}
	})
	clear(carried[:])
	clear(input[:])
	clear(trace.contextAAD)
	clear(trace.x[:])
	clear(trace.cq[:])
	clear(trace.ch[:])
	clear(trace.tq[:])
	clear(trace.th[:])
	clear(trace.p[:])
	clear(trace.epochRoot[:])
	clear(trace.nextRekeySecret[:])
}

func syntheticReconstructionControl(t *testing.T) {
	t.Helper()
	var root [32]byte
	var binding ake.SessionBinding
	if _, err := rand.Read(root[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(binding[:]); err != nil {
		t.Fatal(err)
	}
	tag, err := deriveRekeyConfirmation(&root, binding, 7, 11, directionI2R)
	if err != nil {
		t.Fatal(err)
	}
	confirmation := RekeyConfirmation{Epoch: 7, Attempt: 11, Tag: tag}
	oracle := newReconstructionOracle(t, binding, confirmation, directionI2R)
	defer oracle.close()
	inner, prk := extractState(&root)

	controls := []struct {
		name string
		data []byte
	}{
		{"raw root", append([]byte(nil), root[:]...)},
		{"word-reversed root", func() []byte {
			reversed := reverseWordLanes32(&root)
			return append([]byte(nil), reversed[:]...)
		}()},
		{"raw PRK", append([]byte(nil), prk[:]...)},
		{"word-reversed PRK", func() []byte {
			reversed := reverseWordLanes48(&prk)
			return append([]byte(nil), reversed[:]...)
		}()},
		{"raw Extract inner digest", append([]byte(nil), inner[:]...)},
		{"word-reversed Extract inner digest", func() []byte {
			reversed := reverseWordLanes48(&inner)
			return append([]byte(nil), reversed[:]...)
		}()},
		{"root Extract W+K schedule", func() []byte {
			out := make([]byte, len(root))
			for lane := range len(root) / 8 {
				word := binary.BigEndian.Uint64(root[8*lane:]) + roundConstants[lane]
				binary.LittleEndian.PutUint64(out[8*lane:], word)
			}
			return out
		}()},
	}
	for _, pad := range []byte{0x36, 0x5c} {
		padded := xor48(&prk, pad)
		controls = append(controls,
			struct {
				name string
				data []byte
			}{fmt.Sprintf("PRK %02x pad", pad), append([]byte(nil), padded[:]...)},
			struct {
				name string
				data []byte
			}{fmt.Sprintf("PRK %02x schedule", pad), scheduleEncoding(&prk, pad, false)},
			struct {
				name string
				data []byte
			}{fmt.Sprintf("PRK %02x W+K schedule", pad), scheduleEncoding(&prk, pad, true)},
		)
	}

	for i, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			raw := make([]byte, 257)
			if _, err := rand.Read(raw); err != nil {
				t.Fatal(err)
			}
			offset := 3 + i*7
			copy(raw[offset:], control.data)
			dump := complementDump(raw)
			if hit := reconstructRekeyRoot(dump, oracle, false); hit == nil {
				t.Fatal("the dump-only scanner did not recover its planted control")
			}
			clear(raw)
			clear(dump)
		})
	}

	t.Run("split root", func(t *testing.T) {
		raw := make([]byte, 512)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		copy(raw[64:80], root[:16])
		copy(raw[320:336], root[16:])
		dump := complementDump(raw)
		if hit := reconstructRekeyRoot(dump, oracle, true); hit == nil {
			t.Fatal("the dump-only scanner did not recover a root split into two aligned halves")
		}
		clear(raw)
		clear(dump)
	})

	t.Run("later schedule windows", func(t *testing.T) {
		var extractBlock [sha512.BlockSize]byte
		copy(extractBlock[:], root[:])
		extractBlock[len(root)] = 0x80
		binary.BigEndian.PutUint64(extractBlock[len(extractBlock)-8:], uint64((sha512.BlockSize+len(root))*8))
		var padBlock [sha512.BlockSize]byte
		for i := range padBlock {
			padBlock[i] = 0x36
		}
		for i, b := range prk {
			padBlock[i] ^= b
		}
		for _, control := range []struct {
			name string
			data []byte
		}{
			{name: "root later schedule", data: laterScheduleEncoding(extractBlock[:], 32, false)},
			{name: "root later W+K schedule", data: laterScheduleEncoding(extractBlock[:], 32, true)},
			{name: "PRK later schedule", data: laterScheduleEncoding(padBlock[:], 32, false)},
			{name: "PRK later W+K schedule", data: laterScheduleEncoding(padBlock[:], 32, true)},
		} {
			t.Run(control.name, func(t *testing.T) {
				raw := make([]byte, 512)
				if _, err := rand.Read(raw); err != nil {
					t.Fatal(err)
				}
				offset := 64
				if bits.UintSize == 32 {
					offset = 68
				}
				copy(raw[offset:], control.data)
				dump := complementDump(raw)
				if hit := reconstructRekeyRoot(dump, oracle, false); hit == nil {
					t.Fatal("the scanner did not recover a key from its planted later schedule window")
				}
				clear(raw)
				clear(dump)
			})
		}
		clear(extractBlock[:])
		clear(padBlock[:])
	})

	t.Run("wrong confirmation tag", func(t *testing.T) {
		wrong := confirmation
		wrong.Tag[0] ^= 1
		wrongOracle := newReconstructionOracle(t, binding, wrong, directionI2R)
		defer wrongOracle.close()
		raw := make([]byte, 257)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		copy(raw[31:], root[:])
		dump := complementDump(raw)
		if hit := reconstructRekeyRoot(dump, wrongOracle, false); hit != nil {
			t.Fatalf("scanner accepted planted root with the wrong public confirmation tag: %s", hit.kind)
		}
		clear(raw)
		clear(dump)
	})
	clear(root[:])
	clear(inner[:])
	clear(prk[:])
}

func TestRekeyRootReconstructionFromDeadStackDump(t *testing.T) {
	if ranInCopyWithoutAsyncPreemption(t) {
		return
	}
	runs := 3
	if testing.Short() || runtime.GOARCH == "386" {
		runs = 1
	}
	if value := os.Getenv("AKE_RECONSTRUCTION_RUNS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed <= 0 {
			t.Fatalf("AKE_RECONSTRUCTION_RUNS must be a positive integer, got %q", value)
		}
		runs = parsed
	}
	splitRuns := 1
	if testing.Short() || runtime.GOARCH == "386" {
		splitRuns = 0
	}
	if value := os.Getenv("AKE_RECONSTRUCTION_SPLIT_RUNS"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			t.Fatalf("AKE_RECONSTRUCTION_SPLIT_RUNS must be a non-negative integer, got %q", value)
		}
		splitRuns = parsed
	}
	if splitRuns > runs {
		splitRuns = runs
	}
	skipUnlessOptimized(t)
	syntheticReconstructionControl(t)
	syntheticCombinerReconstructionControl(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))

	for run := range runs {
		runtime.GC()
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		fa, fb := testSessions(t)
		binding := a.binding
		direction := a.sendDir
		var confirmation RekeyConfirmation
		var stageErr error
		dump, planted := scanDeadStack(t, func() { confirmation, stageErr = a.StageRekey(fa) })
		if stageErr != nil {
			t.Fatal(stageErr)
		}
		if !planted {
			t.Fatalf("run %d: the selected stack dump did not contain its planted control", run)
		}
		// The selected dump is already fixed. Give the scanner the carried
		// secret that remains intentionally live in the Channel so it can also
		// test whether a dump-derived residual rekey input reconstructs the
		// root. This is an upper-bound memory-compromise lane; it supplies no
		// expected root and cannot contaminate the captured bytes.
		carried := a.rekeySecret
		oracle := newReconstructionOracleWithCarried(t, binding, confirmation, direction, &carried)
		hit := reconstructRekeyRoot(dump, oracle, run < splitRuns)
		oracle.close()
		clear(carried[:])
		clear(dump)
		if hit != nil {
			t.Fatalf("run %d: reconstructed root-equivalent material from %s at dump offset %d", run, hit.kind, hit.offset)
		}

		// Only after the dump-only search, let the responder derive and retain
		// the root. This checks that the public oracle was formed correctly.
		if err := b.AddRekeyCandidate(fb); err != nil {
			t.Fatal(err)
		}
		root := b.candidates[0].root
		oracle = newReconstructionOracle(t, binding, confirmation, direction)
		if !oracle.matchesRoot(&root) {
			t.Fatalf("run %d: the responder's genuine root did not satisfy the public confirmation oracle", run)
		}
		oracle.close()
		clear(root[:])
		a.Zero()
		b.Zero()
	}
	t.Logf("no epoch root was reconstructed in the enumerated direct, confirmation-KDF, combined-key or active-carried-secret-plus-rekey-input forms from %d selected post-StageRekey dead-stack dumps; %d also tried aligned split halves; paired SHA-384 midstates and separated combiner-share combinations were not combined", runs, splitRuns)
}
