// SPDX-License-Identifier: Apache-2.0

// Package hextext is the text form of the module's fixed-size byte values:
// their bytes in order as lower-case hexadecimal, two characters for each
// byte, and nothing else. Some of those values are private keys, so both
// directions do the same work whatever the bytes are: no branch and no
// table lookup depends on a byte of the value or of an accepted text.
package hextext

import "fmt"

// shown is how many bytes of a refused text Refused quotes.
const shown = 32

// Append appends src to dst as lower-case hexadecimal and returns the
// extended slice.
func Append(dst, src []byte) []byte {
	for _, b := range src {
		dst = append(dst, digit(b>>4), digit(b&0x0f))
	}
	return dst
}

// String returns src as lower-case hexadecimal. The working buffer is
// cleared before it returns; the string it returns cannot be.
func String(src []byte) string {
	text := Append(make([]byte, 0, 2*len(src)), src)
	s := string(text)
	clear(text)
	return s
}

// Decode reads text into dst. It accepts exactly 2*len(dst) characters,
// each a digit or a letter from a to f in lower case, and nothing else:
// no upper-case letter, prefix, space or other length. It writes dst only
// when it accepts the whole text, and reports whether it did. The time it
// takes depends on the length of text and on whether it accepts it, not on
// which characters it holds.
func Decode(dst, text []byte) bool {
	if len(text) != 2*len(dst) {
		return false
	}
	var refused int32
	for _, c := range text {
		_, valid := nibble(c)
		refused |= ^valid
	}
	if refused != 0 {
		return false
	}
	for i := range dst {
		high, _ := nibble(text[2*i])
		low, _ := nibble(text[2*i+1])
		dst[i] = byte(high<<4 | low)
	}
	return true
}

// Refused describes a text that a text decoder refuses, for its error: the
// length of the text, and the text quoted when it is at most 32 bytes long,
// its first 32 bytes quoted when it is longer. The description stays short
// whatever the text was.
func Refused(text []byte) string {
	if len(text) <= shown {
		return fmt.Sprintf("of %d bytes, %q", len(text), text)
	}
	return fmt.Sprintf("of %d bytes, which begins %q", len(text), text[:shown])
}

// digit returns the lower-case hexadecimal digit for n, from 0 to 15.
func digit(n byte) byte {
	x := int32(n)
	// (9 - x) >> 31 is all ones for x above 9 and zero otherwise.
	return byte(x + '0' + (((9 - x) >> 31) & ('a' - '0' - 10)))
}

// nibble returns the value of the lower-case hexadecimal digit c, and a
// mask that is all ones when c is one and zero when it is not.
func nibble(c byte) (value, valid int32) {
	x := int32(c)
	// A difference is negative, so its top bit set, only outside the range.
	isDigit := ^(((x - '0') | ('9' - x)) >> 31)
	isLetter := ^(((x - 'a') | ('f' - x)) >> 31)
	return isDigit&(x-'0') | isLetter&(x-'a'+10), isDigit | isLetter
}
