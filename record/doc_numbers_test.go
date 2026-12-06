// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"edo.dev/ake"
)

// statedNumber is one place where a document states numbers that the code
// decides: a pattern that finds the sentence or the table row, with one
// capture group for each number, and what each group reads when the
// document agrees with the code. The pattern is matched against the
// document with every run of white space, and in a Go file every comment
// mark, folded into one space, so a sentence is found however it is
// wrapped.
type statedNumber struct {
	pattern string
	want    []string
}

// foldDocument returns the text of a document as statedNumber patterns see
// it. For a Go file that is the text of its comments.
func foldDocument(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.HasSuffix(path, ".go") {
		var comment []string
		for _, line := range strings.Split(text, "\n") {
			if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
				comment = append(comment, rest)
			}
		}
		text = strings.Join(comment, "\n")
	}
	return strings.Join(strings.Fields(text), " ")
}

// numberToken finds what counts as one number that a document states: a
// hexadecimal value, a power of two with or without something taken off
// it, or a decimal number. A match is not a stated number where it is part
// of a name, as in SHA-384, ML-KEM-1024, X25519, uint32be or a label's -v1.
var numberToken = regexp.MustCompile(`0x[0-9A-Fa-f]+|2\^\d+(?:-\d+)?|\d+(?:\.\d+)?`)

// statedNumbers returns the positions in text of the numbers it states.
func statedNumbers(text string) []int {
	alnum := func(b byte) bool {
		return b == '_' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
	}
	var at []int
	for _, span := range numberToken.FindAllStringIndex(text, -1) {
		start, end := span[0], span[1]
		switch {
		case start > 0 && (alnum(text[start-1]) || text[start-1] == '.'):
		case start > 1 && text[start-1] == '-' && alnum(text[start-2]):
		case end < len(text) && alnum(text[end]):
		default:
			at = append(at, start)
		}
	}
	return at
}

// checkStatedNumbers holds every row against the text of one document: the
// pattern is found at least once, and wherever it is found each group reads
// what the code gives. It reports how many numbers the document states and
// how many of them the rows read.
func checkStatedNumbers(t *testing.T, document, text string, rows []statedNumber) {
	t.Helper()
	stated := statedNumbers(text)
	held := map[int]bool{}
	for _, row := range rows {
		pattern := regexp.MustCompile(row.pattern)
		if pattern.NumSubexp() != len(row.want) {
			t.Fatalf("%s: the pattern %s has %d groups for %d values", document, row.pattern, pattern.NumSubexp(), len(row.want))
		}
		matches := pattern.FindAllStringSubmatchIndex(text, -1)
		if len(matches) == 0 {
			t.Errorf("%s: nothing has the form %s; where the sentence was reworded the pattern follows it, and where its number moved the document is wrong", document, row.pattern)
		}
		for _, match := range matches {
			for i, want := range row.want {
				start, end := match[2*i+2], match[2*i+3]
				if got := text[start:end]; got != want {
					t.Errorf("%s says %s where the implementation has %s, in %q", document, got, want, text[match[0]:match[1]])
				}
				for _, at := range stated {
					if start <= at && at < end {
						held[at] = true
					}
				}
			}
		}
	}
	t.Logf("%s states %d numbers; %d of them are read here and compared with the implementation", document, len(stated), len(held))
}

// decimal writes numbers as the documents do.
func decimal[N ~int | ~uint | ~uint32 | ~uint64 | ~uintptr](n N) string {
	return strconv.FormatUint(uint64(n), 10)
}

// grouped writes a large number as the documents do, its digits in groups
// of three separated by commas.
func grouped(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// hexByte writes a one-byte code as the documents do.
func hexByte[N ~byte | ~int](n N) string { return fmt.Sprintf("0x%02x", uint64(n)) }

// initialMessageFixedSize returns the size of an encoded InitialMessage
// without the bytes of its two party identifiers and of its AppInfo.
func initialMessageFixedSize(t *testing.T) int {
	t.Helper()
	a, b := newLinkParty(t, "alice", 0x61), newLinkParty(t, "bob", 0x62)
	record := b.prekey(t).Public()
	otk, err := record.Verify(b.bundle)
	if err != nil {
		t.Fatal(err)
	}
	session, initial, err := ake.Initiate(a.id, b.bundle, otk, ake.InitiateOptions{InitiatorID: a.name, AppInfo: linkTestAppInfo})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	wire, err := initial.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return len(wire) - len(a.name) - len(b.name) - len(linkTestAppInfo)
}

// The sizes, limits and defaults that the package documentation states are
// the implementation's: one that changes in the code changes in doc.go with
// it, and a number edited in doc.go alone fails here.
func TestPackageDocumentationNumbersAreTheImplementation(t *testing.T) {
	window, maxSkip, _ := ChannelOptions{}.defaults()
	fixed := initialMessageFixedSize(t)
	firstRecord := linkPurposeNonceSize + linkPurposeSize + linkPurposeTagSize
	if ake.MaxPartyIDLen != ake.MaxAppInfoLen {
		t.Fatalf("party identifiers hold %d bytes and AppInfo %d: doc.go states one limit for both", ake.MaxPartyIDLen, ake.MaxAppInfoLen)
	}
	checkStatedNumbers(t, "record/doc.go", foldDocument(t, "doc.go"), append([]statedNumber{
		{`The responder holds up to (\d+) candidates`, []string{decimal(maxRekeyCandidates)}},
		{`Its default MaxSkip is (\d+) even when`, []string{decimal(maxSkip)}},
		{`window \((\d+) by default\) behind the newest`, []string{decimal(window)}},
		{`more than MaxSkip \((\d+)\) ahead of the next one expected`, []string{decimal(maxSkip)}},
		{`An InitialMessage is (\d+) bytes plus the lengths`, []string{decimal(fixed)}},
		{`and of AppInfo, each 1 to (\d+) bytes`, []string{decimal(ake.MaxPartyIDLen)}},
		{
			`first record adds (\d+): the (\d+)-byte nonce, the (\d+)-byte purpose record and the record's (\d+)-byte tag`,
			[]string{decimal(firstRecord), decimal(linkPurposeNonceSize), decimal(linkPurposeSize), decimal(linkPurposeTagSize)},
		},
		// The smallest handshake names each party and AppInfo in one byte.
		{`A handshake is therefore at least (\d+) bytes`, []string{decimal(fixed + 3 + firstRecord)}},
		{`leaving (\d+) epoch bits`, []string{decimal(bits.Len32(maxEpoch))}},
		{
			`A record is the (\d+)-byte header, a (\d+)-byte IV, the ciphertext and a (\d+)-byte tag: (\d+) bytes more than its plaintext`,
			[]string{decimal(HeaderSize), decimal(recordIVSize), decimal(recordTagSize), decimal(recordOverhead)},
		},
		// The partition schedules (partitionFigures), on paths whose delay
		// is fixed (partitionRecoveryWith).
		{`one record a second sealed each way, on paths that delay every frame and every handshake by (\d+) milliseconds, after cuts of ten minutes and of an hour`,
			[]string{decimal(int(partitionPathDelay / time.Millisecond))}},
		{`records flow both ways again (\d+) seconds after the path is back where neither application probes`, []string{decimal(int(partitionFigures.never / time.Second))}},
		{`within (\d+) seconds where both applications probe after ten seconds of silence; and where only one probes, within (\d+) seconds as well, except where the cut stopped only what that application sent, where it is the (\d+) seconds of a pair that does not probe\.`,
			[]string{decimal(int(partitionFigures.within / time.Second)), decimal(int(partitionFigures.within / time.Second)), decimal(int(partitionFigures.never / time.Second))}},
		{`after a cut of an hour: (\d+ minutes? \d+ seconds?) where both applications probe and no request falls after the handshake path is back, (\d+) seconds where both probe and a request does fall after it, and (\d+) seconds where neither application probes\. Over the (\w+) jitter streams of the package's tests, a request fell after the handshake path was back on (\d+) for a cut of both directions and on (\d+) for a cut of one\.`,
			[]string{partitionMinutesAndSeconds(partitionFigures.lateProbing), decimal(int(partitionFigures.lateAnswered / time.Second)), decimal(int(partitionFigures.never / time.Second)),
				holdingStreamCountInWords(t), decimal(partitionFigures.lateAnsweredBoth), decimal(partitionFigures.lateAnsweredOne)}},
		{`Where only one application probes, the time depends on which sending the cut stopped and on the stream: over the same (\w+) streams, (\d+) seconds on (\d+) and (\d+) seconds on (\d+) for a cut of both directions, whichever application probed; (\d+) seconds on all (\d+) where the cut stopped only what the probing application sent; and where it stopped only what the other one sent, (\d+ minutes? \d+ seconds?) on (\d+) and (\d+) seconds on (\d+)\.`,
			[]string{holdingStreamCountInWords(t),
				decimal(int(partitionFigures.never / time.Second)), decimal(holdingStreamCount - partitionFigures.lateAloneBoth),
				decimal(int(partitionFigures.lateAnswered / time.Second)), decimal(partitionFigures.lateAloneBoth),
				decimal(int(partitionFigures.never / time.Second)), decimal(holdingStreamCount),
				partitionMinutesAndSeconds(partitionFigures.lateProbing), decimal(holdingStreamCount - partitionFigures.lateAloneOther),
				decimal(int(partitionFigures.lateAnswered / time.Second)), decimal(partitionFigures.lateAloneOther)}},
		// The run of TestLinkLossUnknownRunRaisesWhatTheDocumentationStates.
		lossUnknownRow(t),
		// A request step at its ceiling: the attempt and the mean delay.
		{`Later an attempt is in flight for one rekey timeout of the ([a-z-]+) or so between two requests`, []string{attemptShareInWords(t)}},
	}, holdingRows(t)...))
}

// holdingRows are the sentences that state the figures of an application
// that holds on a stall, which record/doc.go and SPEC.md section 13,
// "Limits", word alike, read against the table that the partition tests
// hold (holdingFigures), and the sentences on what such an application
// sends that those tests hold.
func holdingRows(t *testing.T) []statedNumber {
	h := holdingFigures
	span := func(r holdingRange) []string { return []string{decimal(r.least), decimal(r.most)} }
	// One figure is stated as one number: its least and its most are the
	// same over the streams.
	if h.sixtySlowest.least != h.sixtySlowest.most {
		t.Errorf("the longest time without an attempt was %d to %d seconds over the streams; the documents state one number", h.sixtySlowest.least, h.sixtySlowest.most)
	}
	return []statedNumber{
		{`[Ee]ach schedule below was run on (\d+) jitter streams`, []string{decimal(holdingStreamCount)}},
		{`Of sixty cuts of ten to seventy-six minutes, in steps of (\d+) seconds,`, []string{decimal(int((sixtyCut(1) - sixtyCut(0)) / time.Second))}},
		{`the channel was kept after (\d+) to (\d+) of the (\d+) shorter than four minutes and after (\d+) to (\d+) of the (\d+) of seven minutes or more`,
			[]string{decimal(h.shortKept.least), decimal(h.shortKept.most), decimal(h.short), decimal(h.longKept.least), decimal(h.longKept.most), decimal(h.long)}},
		{`depending on the stream, and in (\d+) to (\d+) of all those cuts an attempt started before the probes passed`, span(h.shortStarted)},
		{`an attempt was in flight at the end of (\d+) to (\d+), the channel was kept after (\d+) to (\d+) of those, and on those (\d+) streams the slowest of those took (\d+) to (\d+) seconds, depending on the stream, until records flowed both ways again; an attempt started before the probes passed in (\d+) to (\d+) more`,
			append(append(append(append(span(h.sixtyInFlight), span(h.sixtyKeptInFlight)...), decimal(holdingStreamCount)), span(h.sixtySlowestInFlight)...), span(h.sixtyStarted)...)},
		{`in all the others records flowed both ways again within (\d+) seconds of the path coming back`, []string{decimal(h.sixtySlowest.most)}},
		{`sends (?:its frame|its record) again once a second and the path loses nothing once it is back`, nil},
		// What the tests of an application that holds hold of the frame it
		// sends again and of what it kept.
		{`sends one (?:frame|record) that it had already sealed again, as the same bytes, at the interval at which it would have sealed a new one`, nil},
		{`(?:frame|record) sent only once is lost in the cut[:,] (?:so that )?nothing of the application's then arrives that the peer could open when the path is back`, nil},
		{"seals what it kept at (?:the pace that \"The two paths\" asks for, beside what it seals new|a pace that the record path keeps in order within `MaxSkip`)", nil},
		{"the backlog reaches a path that reorders as one burst[:,] (?:what arrives|the records that arrive) more than `?MaxSkip`? ahead (?:is|are) refused and lost, and a run of such refusals can stop the direction and cost the channel", nil},
		{`(?:frame|record) sent only in the first second of the hold, the channel was kept after (\d+) to (\d+) of the (\d+) to (\d+) of those cuts after which the (?:frame|record) sent every second kept it`,
			append(span(h.sixtyOnceKept), span(h.sixtyAgainKept)...)},
		{`a probe failed after the path came back in (\d+) to (\d+) of the sixty cuts with no attempt in the way; the channel was kept after (\d+) to (\d+) of those and replaced after (\d+) to (\d+), and kept with no probe failing after all the others`,
			append(append(span(h.lossyStalled), span(h.lossyKept)...), span(h.lossyReplaced)...)},
		{`On the streams on which such a probe failed, the slowest of those cuts took (\d+) to (\d+) seconds, depending on the stream, until records flowed both ways again`,
			span(h.lossyStalledSlowest)},
		{`one frame in ten lost and the others delayed by (\d+) to (\d+) milliseconds once the path was back`,
			[]string{decimal(int(partitionPathDelay / time.Millisecond)), decimal(int((partitionPathDelay + partitionJitter) / time.Millisecond))}},
	}
}

// partitionMinutesAndSeconds writes a time of partitionFigures as the
// documents do, as minutes and seconds, each in the singular where it is
// one.
func partitionMinutesAndSeconds(d time.Duration) string {
	plural := func(n time.Duration, unit string) string {
		if n == 1 {
			return fmt.Sprintf("%d %s", n, unit)
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	return plural(d/time.Minute, "minute") + " " + plural(d%time.Minute/time.Second, "second")
}

// The stock of one-time prekeys that the package documentation calls safe
// counts every peer: an endpoint can be the responder of all its channels.
// Its example follows from that formula. An endpoint that is the responder
// of three channels spends one prekey for each channel and one for each
// rekey of each, so a stock is used up when the rekeys of one period ask
// for more than is left.
func TestPrekeyStockExampleFollowsItsFormula(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	if !strings.Contains(doc, "N * (rekeys in that time + new-channel attempts) + envelopes") {
		t.Fatal("doc.go does not state the stock as N * (rekeys in that time + new-channel attempts) + envelopes")
	}
	match := regexp.MustCompile(`with (\d+) one-time prekeys that is the responder of three channels, each rekeyed every (\d+) seconds, has none left after (\d+) minutes`).FindStringSubmatch(doc)
	if match == nil {
		t.Fatal("doc.go does not give the example of an endpoint that is the responder of three channels")
	}
	number := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	const peers = 3
	stock, period, stated := number(match[1]), time.Duration(number(match[2]))*time.Second, number(match[3])
	// One attempt for each channel, then a rekey of each every period.
	covered := 0
	for used := peers; used+peers <= stock; used += peers {
		covered++
	}
	// The period after the last one the stock covers finds too few left.
	gone := time.Duration(covered+1) * period
	if minutes := int((gone + time.Minute - 1) / time.Minute); minutes != stated {
		t.Errorf("doc.go says a stock of %d is gone after %d minutes; with %d peers and a rekey of each every %v it covers %d periods and is gone in the next, %v after the start", stock, stated, peers, period, covered, gone)
	}
}

// specLinkSection returns the folded text of section 13 of SPEC.md.
func specLinkSection(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(raw), "\n## 13. Link\n")
	section, _, foundEnd := strings.Cut(rest, "\n## 14. ")
	if !found || !foundEnd {
		t.Fatal("SPEC.md has no section 13 followed by a section 14")
	}
	return strings.Join(strings.Fields(section), " ")
}

// minutesAndSeconds writes a duration as the documents do.
func minutesAndSeconds(d time.Duration) string {
	return fmt.Sprintf("%d minutes %d seconds", d/time.Minute, d%time.Minute/time.Second)
}

// NewLink's documentation states the longest RekeyTimeout it takes as a part
// of the longest time.Duration, and the documentation of RecordPosition and
// SPEC.md section 13 the width of a channel tag in bits. Each is what the
// implementation has.
func TestLinkLimitAndTagWidthWordsAreTheImplementation(t *testing.T) {
	width := decimal(8 * ChannelTagSize)
	checkStatedNumbers(t, "link.go", foldDocument(t, "link.go"), []statedNumber{
		{`when it is longer than (an? [a-z-]+) of the longest time\.Duration,`, []string{longestTimeoutFraction(t)}},
		{`\(tags are random (\d+)-bit values; a Link refuses only the all-zero tag and one equal to a tag it holds\)`, []string{width}},
	})
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), []statedNumber{
		{`\(tags are random (\d+)-bit values; a Link refuses only the all-zero tag and one equal to a tag it holds\)`, []string{width}},
	})
}

// longestTimeoutFraction returns in words the part of the longest
// time.Duration that is the longest RekeyTimeout NewLink takes, one part in
// twice the ceiling of the request step: NewLink takes a timeout at that
// part and refuses one just above it.
func longestTimeoutFraction(t *testing.T) string {
	t.Helper()
	parts := int64(2 * linkBackoffCap)
	words, found := map[int64]string{8: "an eighth", 16: "a sixteenth", 32: "a thirty-second"}[parts]
	if !found {
		t.Fatalf("no words for one part in %d", parts)
	}
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	build := func(timeout time.Duration) error {
		opts := linkTestOptions(alice, bob)
		opts.Driver.RekeyTimeout = timeout
		opts.Driver.ResendInterval = timeout / 16
		l, err := NewLink(opts)
		if err == nil {
			l.Zero()
		}
		return err
	}
	if err := build(time.Duration(math.MaxInt64 / parts / 16 * 16)); err != nil {
		t.Fatalf("NewLink refuses a RekeyTimeout of one part in %d of the longest time.Duration: %v", parts, err)
	}
	if err := build(time.Duration(math.MaxInt64/parts + 16)); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("NewLink takes a RekeyTimeout just above one part in %d of the longest time.Duration: %v", parts, err)
	}
	return words
}

// The quantities that section 13 of the specification states are the
// implementation's. Those of the rules are read against the constants a
// Link is built from, and against what follows from them: a ceiling of
// linkBackoffCap rekey timeouts, a delay drawn up to half as long again, a
// confirmation and a probe of half a rekey timeout. The figures of "Limits"
// are read against the tables that the tests of those schedules assert
// (linkFigures, holdingFigures, aheadFigures, probeCostFigures), so each is
// written once in the tests and has to be the document's.
//
// The rows read the sentences that state a quantity. A reference to a rule
// or a section by its number is not one, and the multiples of the rekey
// timeout that the reasoning repeats in passing are not all read.
func TestSpecificationLinkNumbersAreTheImplementation(t *testing.T) {
	window, maxSkip, _ := ChannelOptions{}.defaults()
	digest := LinkOptions{}.Digest()
	f := linkFigures
	ceiling := decimal(linkBackoffCap)
	// A delay is drawn from the step to one and a half times it.
	longest := decimal(linkBackoffCap * 3 / 2)
	half := decimal(linkBackoffCap / 2)
	// The options the figures are measured with.
	ratio := int(linkTimeout / linkResend)
	tries := (ratio + 1) / 2
	evict := decimal(linkEvictDivisor)
	candidates := decimal(maxLinkCandidates)
	firstRecord := linkPurposeSize + linkPurposeTagSize
	hour := int(time.Hour / linkTimeout)
	figure := func(g linkFigure) []string { return []string{decimal(g.stated), decimal(g.least), decimal(g.most)} }
	join := func(parts ...any) (out []string) {
		for _, part := range parts {
			switch part := part.(type) {
			case string:
				out = append(out, part)
			case []string:
				out = append(out, part...)
			case int:
				out = append(out, decimal(part))
			}
		}
		return out
	}
	wideAAD, narrowAAD := aadBoundShorts()
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), append([]statedNumber{
		// The associated data of a Link's records.
		{
			"The inner value is the Driver's `ChannelAAD` \\(section 12\\), (\\d+) bytes longer than the Link's, so a Link's `ChannelAAD` is at most 2\\^(\\d+) - (\\d+) bytes, " +
				"and 2\\^(\\d+) - (\\d+) on a platform whose lengths are signed (\\d+)-bit integers\\.",
			[]string{decimal(linkAADFraming), "32", decimal(wideAAD[2]), "31", decimal(narrowAAD[2]), "32"},
		},
		// The error NewLink's refusal wraps
		// (TestNewDriverAndNewLinkRefuseAnAADNoRecordCanCarry).
		{
			"A Link is not made with a longer one, which the implementation refuses as the caller's mistake \\(`ErrUsage`\\): " +
				"no channel of such a Link could be built, and it would spend a one-time prekey on every handshake\\.",
			nil,
		},
		// Options.
		{"`(\\d+) r <= T <= (\\d+) r`, `ceil\\(T / r\\) <= floor\\(MaxSkip / (\\d+)\\)` and `ceil\\(T / \\(2 r\\)\\) <= floor\\(MaxSkip / (\\d+)\\)` MUST hold",
			join(minLinkTimeoutRatio, maxLinkTimeoutRatio, linkEchoLimitShare, linkEchoResendShare)},
		{"`MaxSkip / (\\d+)` and `MaxSkip / (\\d+)` rounded down", join(linkEchoLimitShare, linkEchoResendShare)},
		{`a replay window and a rekey grace of at most (\d+)`, join(MaxReplayWindow)},
		// The longest T NewLink takes is the longest time.Duration divided
		// by the factor of the longest delay.
		{"a `T` longer than (an? [a-z-]+) of the longest `time\\.Duration`, so that the longest delay it computes, `(\\d+) T`, twice the ceiling of the request step, does not overflow",
			join(longestTimeoutFraction(t), 2*linkBackoffCap)},
		// Rule 13: a hint that comes soon after another was let bring a
		// request forward waits out its delay.
		{"where a hint or a record was let bring a request forward less than `(\\d+) T` before, the wait runs to its end", join(ceiling)},
		{`twice the number of tries each gets; below (\d+), loss alone`, join(minLinkTimeoutRatio)},
		{"a replay window of 0 means (\\d+), and a `MaxSkip` of 0 means the smaller of the replay window and (\\d+)", join(int(window), int(maxSkip))},
		// Derivations and frames.
		{`ChannelTag = Export\("ake-record-channel-tag-v1"\)\[0:(\d+)\]`, join(ChannelTagSize)},
		{`RefusalMAC = HMAC-SHA384\( RefusalKey, "ake-record-link-refusal-options-v1"\)\[0:(\d+)\]`, join(linkRefusalMACSize)},
		{"`Salt` is (\\d+) bytes that the responder draws", join(linkSaltSize)},
		{`With (\d+)-byte tags and at most ten held at once`, join(ChannelTagSize)},
		{`Frame = ChannelTag\((\d+)\) \|\| Kind\(1\) \|\| Body`, join(ChannelTagSize)},
		{`Kind (0x[0-9a-f]+) record Body = one Channel record, typed as for a Driver`, []string{hexByte(frameRecord)}},
		{`Kind (0x[0-9a-f]+) control Body = Direction\(1\) \|\| RekeyConfirmation\((\d+)\)`, []string{hexByte(frameControl), decimal(RekeyConfirmationSize)}},
		{`Kind (0x[0-9a-f]+) answer Body = Salt\((\d+)\) \|\| one Channel record`, []string{hexByte(frameAnswer), decimal(linkSaltSize)}},
		{`Kind (0x[0-9a-f]+) refusal Body = RefusalMAC\((\d+)\)`, []string{hexByte(frameRefusal), decimal(linkRefusalMACSize)}},
		{`Kinds (0x[0-9a-f]+) to 0xFF are reserved\. A frame shorter than (\d+) bytes is malformed`, []string{hexByte(frameInbandAnswer + 1), decimal(ChannelTagSize + 1)}},
		{`Kinds (0x[0-9a-f]+) and (0x[0-9a-f]+) are passed, without the tag`, []string{hexByte(frameRecord), hexByte(frameControl)}},
		{`Type (0x[0-9a-f]+) answer Payload = empty`, []string{hexByte(driverAnswer)}},
		{`Type (0x[0-9a-f]+) echo Payload = Nonce\((\d+)\)`, []string{hexByte(driverEcho), decimal(linkNonceSize)}},
		{`Type (0x[0-9a-f]+) ready Payload = Nonce\((\d+)\), that of the echo it answers`, []string{hexByte(driverReady), decimal(linkNonceSize)}},
		{`Type (0x[0-9a-f]+) abandoned Payload = empty`, []string{hexByte(driverAbandoned)}},
		{`only if its payload is exactly (\d+) bytes`, join(linkNonceSize)},
		{`A refusal frame is accepted only at exactly (\d+) bytes of body, and an answer frame needs more than (\d+)\.`, join(linkRefusalMACSize, linkSaltSize)},
		{`is always (\d+) bytes: .{0,12}Plaintext = Purpose\(1\) \|\| ChannelTag\((\d+)\) \|\| OptionsDigest\((\d+)\)`, join(linkPurposeSize, ChannelTagSize, len(digest[:]))},
		{"`Purpose` is (0x[0-9a-f]+) for a new channel, with a tag of eight zero bytes, and (0x[0-9a-f]+) for a rekey", []string{hexByte(PurposeNewChannel), hexByte(PurposeRekey)}},
		// State.
		{`at most (\d+) channel candidates`, []string{candidates}},
		{`It holds at most (\d+) accepted handshakes whose purpose record has not opened`, []string{candidates}},
		{`It remembers at most (\d+) digests`, join(maxLinkDigests)},
		// Rule 2.
		{"draws one unsigned (64)-bit number and sets the delay to the step plus that number modulo one more than half the step in nanoseconds, with the half rounded down\\. The delay is therefore from (1) to (1\\.5) times the step", []string{"64", "1", "1.5"}},
		{"it is \\*charged\\* once: the step doubles, up to `(\\d+) T`, when an attempt answers it", []string{ceiling}},
		{"The step starts at `r` for L and `(\\d+) r` for H", []string{"2"}},
		{"once for every whole `(\\d+) T` that has passed since the time of its next request", []string{ceiling}},
		{"that time is never `(\\d+) T` in the past", []string{ceiling}},
		// Rules 4 and 5.
		{"while it holds (\\d+) candidates of which the oldest is younger than `T / (\\d+)`", []string{candidates, evict}},
		{"If it holds (\\d+) candidates and the oldest is younger than `T / (\\d+)`, or if it has taken (\\d+) handshakes within the last `T / (\\d+)`",
			[]string{candidates, evict, decimal(maxLinkAdmissions), evict}},
		{`whose nonce is not (\d+) bytes or whose ciphertext is not (\d+) bytes, the (\d+) of a purpose record and the (\d+) of its authentication tag`,
			join(linkPurposeNonceSize, firstRecord, linkPurposeSize, linkPurposeTagSize)},
		{`It holds at most (\d+) such handshakes and gives up the oldest for a ninth`, []string{candidates}},
		{"if it already holds (\\d+) candidates it destroys the oldest, which rule 4 has found to be at least `T / (\\d+)` old, before keeping the new one", []string{candidates, evict}},
		// Rule 6.
		{"puts the request step at `(\\d+) T` and the next request `(\\d+) T` after that moment, with no draw", []string{ceiling, ceiling}},
		{"the one that the request which the attempt answered drew, up to `(\\d+) T` after that request", []string{longest}},
		{"The wait of rule 2 after an attempt destroyed unadopted is `(\\d+) T` here", []string{ceiling}},
		// Rule 9.
		{"drawn by the request's modulo calculation from (1) to (1\\.5) times the confirmation step, whatever the request step holds and also when a later time stood, and the confirmation step then doubles, up to `(\\d+) T`",
			[]string{"1", "1.5", ceiling}},
		{"halved once for every whole `(\\d+) T` that has passed since the channel given up before this one", []string{ceiling}},
		// Rule 12.
		{"which starts at `(\\d+) r` and doubles on each failure, up to `(\\d+) T`", []string{"2", ceiling}},
		{"once for every whole `(\\d+) T` that has passed since the probe that failed before it", []string{ceiling}},
		{"only while the count is below `floor\\(MaxSkip / (\\d+)\\)` and the unanswered echoes are below `floor\\(MaxSkip / (\\d+)\\)`", join(linkEchoResendShare, linkEchoLimitShare)},
		{"which \"Options\" keeps within `floor\\(MaxSkip / (\\d+)\\)`; a test that rule 15", join(linkEchoResendShare)},
		{"while the unanswered echoes are below `(\\d+) floor\\(MaxSkip / (\\d+)\\)`", join(linkEchoProbeEighths, 8)},
		{"At or past `(\\d+) floor\\(MaxSkip / (\\d+)\\)` it seals the first echo", join(linkEchoProbeEighths, 8)},
		{"never once the unanswered echoes have reached `floor\\(MaxSkip / (\\d+)\\)`", join(linkEchoLimitShare)},
		// The attempt's echoes after the one the peer adopted on, and those
		// of the confirmation.
		{"and (\\d+) with `MaxSkip` of (\\d+) and `T = (\\d+) r`", join(ratio-1+tries, int(maxSkip), ratio)},
		// Rule 13.
		{"keeps it from asking for up to `(\\d+) T`", []string{longest}},
		{"and began that seek `(\\d+) T` ago or more", []string{ceiling}},
		{"A hint brings a request forward at most once per `(\\d+) T`", []string{ceiling}},
		{"a request is brought forward at most once per `(\\d+) T`", []string{ceiling}},
		{"to the allowance, one request in `(\\d+) T`\\. The first is the age of the seek: beside a channel, a hint or record counts only in a seek that has lasted `(\\d+) T`", []string{ceiling, ceiling}},
		{"`(\\d+) T` after the seek began, which is `(\\d+) T` after that attempt ended", join(ceiling, linkBackoffCap-1)},
		{"less than `(\\d+) T` after such a hint or record was last let bring a request forward MUST NOT ask at once: its first request comes `(\\d+) T` after that hint or record, or earlier or later where another rule says so \\(rule (\\d+)\\), as where the peer's abandoned record gives the channel up meanwhile and rule (\\d+) sets the time in place of this one", []string{ceiling, ceiling, "2", "10"}},
		// Limits: an endpoint that cannot start a handshake. The delay is
		// drawn from one to one and a half times the confirmation step.
		{"(\\d+) to (\\d+) seconds where that step stood at (\\d+) seconds, and (\\d+) to (\\d+) minutes where it stood at `(\\d+) T`",
			join(16, 24, 16, int(linkBackoffCap*linkTimeout/time.Minute), int(linkBackoffCap*linkTimeout*3/2/time.Minute), ceiling)},
		// Limits: a direction stopped by a gap.
		{"where its seek is `(\\d+) T` old the record brings its next request forward", []string{ceiling}},
		{"up to `(\\d+) T` after its first attempt ended where earlier trouble left the request step high", join(linkBackoffCap - 1)},
		{"so the next one comes `(\\d+) T` to `(\\d+) T` after the attempt has ended", []string{ceiling, longest}},
		{"for the first `(\\d+) T` or so after the first probe failed", []string{ceiling}},
		{"Later an attempt lasts `T` of the ([a-z-]+) or so between two requests", []string{attemptShareInWords(t)}},
		{"The pair therefore begins to replace the channel about `([0-9.]+) T` after the first refusal", []string{stoppedDirectionStall(t)}},
		// Limits: a party on the path.
		{"brings one request forward per `(\\d+) T`, and never to before the end of the delay", []string{ceiling}},
		{"At an endpoint that has been seeking beside that channel for `(\\d+) T`, such a record and a hint each bring a request forward", []string{ceiling}},
		{"while the seek beside that channel has lasted `(\\d+) T`", []string{ceiling}},
		{"has the hint bring its next request forward only where that seek has lasted `(\\d+) T`", []string{ceiling}},
		{"begins wait until `(\\d+) T` after it", []string{ceiling}},
		{"one endpoint in `(\\d+) T`, measured with `r` of one second and `T` of thirty", join(int(linkFigureSpan / linkTimeout))},
		{`with the least and the most of (\d+) runs in brackets`, join(linkFigureStreams)},
		// The delays at the ceiling are the ceiling and half of it in turn.
		{"a channel is given up every `(\\d+) T` or so: the delays are `(\\d+) T` and `(\\d+) T` in turn", []string{ceiling, ceiling, half}},
		{`that is about (\d+) \((\d+) to (\d+) over the draws\)\. It is more when every other handshake is lost`, figure(f.confirmations)},
		{"a delay of `(\\d+) T` to `(\\d+) T` and a confirmation, about (\\d+) \\((\\d+) to (\\d+) over the draws\\)", join(ceiling, longest, figure(f.ladder))},
		{"it is one in about `11 T`, about (\\d+) \\((\\d+) to (\\d+) over the draws\\)", figure(f.lost)},
		{"options one in about `10 T`, the `(\\d+) T` to `(\\d+) T` that each request draws \\(rule 6\\), about (\\d+) \\((\\d+) to (\\d+) over the draws\\)\\. The second", join(ceiling, longest, figure(f.refused))},
		{`each of which begins a seek that asks at once, (\d+) with the short delays of the first failures`, join(f.probes.stated)},
		{"one request brought forward per `(\\d+) T`: (\\d+)\\.", join(ceiling, partyForward)},
		{`The three add up to (\d+) for one endpoint, and to twice that, (\d+), for a pair`, join(partyLadder+partyProbes+partyForward, 2*(partyLadder+partyProbes+partyForward))},
		{`while every handshake arrives: about (\d+) \((\d+) to (\d+) over the draws\) with both failing`, figure(f.hintedEveryInterval)},
		{`draws (\d+) with every confirmation failing and every other handshake lost, where without hints it draws about (\d+); (\d+) with every handshake lost, where it draws about (\d+); and about (\d+) \((\d+) to (\d+) over the draws\) against a peer that refuses, where it draws about (\d+)\.`,
			join(f.ladderHinted.stated, f.ladder.stated, f.lostHinted.stated, f.lost.stated, figure(f.refusedHinted), f.refused.stated)},
		{"moves a request that is at most `(\\d+) T` off, and draws one request per `(\\d+) T`", []string{half, ceiling}},
		{`beside a channel: (\d+) with every probe failing and every other handshake lost, where without such records it draws about (\d+) \((\d+) to (\d+) over the draws\)`,
			join(f.probesAhead.stated, figure(f.probesLost))},
		{`A forged hint in the record's place draws (\d+) there`, join(f.probesBeside.stated)},
		{`is about (\d+) \((\d+) to (\d+) over the draws\) from one endpoint, with confirmations and probes failing and the hint timed as above, and about (\d+) from a pair \((\d+) to (\d+) over the draws\), (\d+) and (\d+), with both endpoints worked`,
			join(figure(f.worst), figure(f.pair), f.pairFirst, f.pairNext)},
		// What probes cost: an echo and a ready for each resend interval of
		// half a rekey timeout, at each end.
		{"an idle pair seals (\\d+) records an hour at each end, at most (\\d+) within one `T`, where it seals (\\d+) on a path that holds nothing back", join(2*tries*hour, 2*tries, 2*hour)},
		{"an idle pair seals (\\d+) records an hour at each end, at most (\\d+) within one `T`, where it seals (\\d+) on a path that holds nothing back",
			join(int(probeCostFigures.held), int(probeCostFigures.heldWindow), int(probeCostFigures.prompt))},
		// The bound within one rekey timeout: two probes of an end overlap
		// it, and each makes the resend a record of the peer's draws once;
		// the peer's likewise.
		{"`(\\d+) ceil\\(T / \\(2 r\\)\\)` records, its own echoes and the readies for the peer's, which \"Options\" keeps within `(\\d+) floor\\(MaxSkip / (\\d+)\\)`, and (\\w+) more where the counts reach", join(2, 2, linkEchoResendShare, "four")},
		// With a MaxSkip whose quarter is the echoes of a probe, the same
		// schedule draws that resend.
		{"With a `MaxSkip` of (\\d+), whose quarter the (\\d+) echoes of a probe reach, the same schedule seals (\\d+) records an hour at each end, at most (\\d+) within one `T`, of the (\\d+) the bound allows",
			join(4*tries, tries, int(probeCostFigures.heldAtTheQuarter), int(probeCostFigures.heldAtTheQuarterWindow), 2*tries+4)},
		// What remains of a test answered last: at most a quarter.
		{"leaves a remainder of at most `floor\\(MaxSkip / (\\d+)\\)`", join(linkEchoResendShare)},
		// What the wait after a request brought forward costs an honest pair.
		{"whose next probe fails within `(\\d+) T` of it, makes the first request of that seek when those `(\\d+) T` are over", []string{ceiling, ceiling}},
		{`working channel (\d+ minutes \d+ seconds) after the restart; and where the path is cut for 70 seconds instead, (\d+ minutes \d+ seconds) after the end of that cut`,
			[]string{minutesAndSeconds(aheadFigures.afterRestart), minutesAndSeconds(aheadFigures.afterCut)}},
		// What the steps cost an honest pair.
		{"by half for every `(\\d+) T` \\(rules 2, 9 and 12\\)", []string{ceiling}},
		{"waits the step that the trouble left, a delay of up to `(\\d+) T`, and goes on paying until spells of `(\\d+) T` without a request due", []string{longest, ceiling}},
		{"probes failed until the step stood at `(\\d+) T`, the next probe waits out the delay that the last failure left, up to `(\\d+) T` from that failure", []string{ceiling, ceiling}},
		{"`(\\d+) T` when it comes less than `(\\d+) T` after the last failure of the outage, `(\\d+) T` when less than `(\\d+) T` after it, `(\\d+) T` when less than `(\\d+) T`, `T` when less than `(\\d+) T`",
			join(ceiling, ceiling, half, 2*linkBackoffCap, linkBackoffCap/4, 3*linkBackoffCap, 4*linkBackoffCap)},
		// The lost attempt, the longest delay, and one more attempt.
		{"drawn from (1) to (1\\.5) times a step of at most `(\\d+) T`", []string{"1", "1.5", ceiling}},
		{"comes back within `(\\d+) T` of the start of that handshake's attempt: the lost attempt, a delay of at most `(\\d+) T`", join(1+linkBackoffCap*3/2+1, longest)},
		// Limits: a peer that holds the keys.
		{"as fast as rule 4 admits handshakes: (\\d+) per `T / (\\d+)`", join(maxLinkAdmissions, evict)},
		// Limits: a direction stopped by a cut, with the handshake path back
		// late (partitionFigures).
		{`has records flowing both ways again after (\d+ minutes? \d+ seconds?) where no request falls after the handshake path is back and after (\d+) seconds where one does, and the pair whose applications did not after (\d+) seconds, the same as with both paths back together\. Over the (\w+) jitter streams of the implementation's tests, a request fell after the handshake path was back on (\d+) for a cut of both directions and on (\d+) for a cut of one\.`,
			[]string{partitionMinutesAndSeconds(partitionFigures.lateProbing), decimal(int(partitionFigures.lateAnswered / time.Second)), decimal(int(partitionFigures.never / time.Second)),
				holdingStreamCountInWords(t), decimal(partitionFigures.lateAnsweredBoth), decimal(partitionFigures.lateAnsweredOne)}},
	}, holdingRows(t)...))
}

// specOutsideTheLink returns the folded text of SPEC.md without section 13,
// whose numbers TestSpecificationLinkNumbersAreTheImplementation holds.
func specOutsideTheLink(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	before, rest, found := strings.Cut(string(raw), "\n## 13. Link\n")
	_, after, foundEnd := strings.Cut(rest, "\n## 14. ")
	if !found || !foundEnd {
		t.Fatal("SPEC.md has no section 13 followed by a section 14")
	}
	return strings.Join(strings.Fields(before+"\n## 14. "+after), " ")
}

// The sizes, limits, defaults and codes of the record layer that the
// specification states outside section 13 and outside the registry's
// tables of sizes and timers, which have tests of their own, are the
// implementation's.
func TestSpecificationRecordNumbersAreTheImplementation(t *testing.T) {
	var c Channel
	attemptBits := 8 * int(unsafe.Sizeof(c.attempt))
	sequenceBits := 8 * int(unsafe.Sizeof(c.sendSeq))
	if maxEpoch != 1<<bits.Len32(maxEpoch)-1 {
		t.Fatalf("the largest epoch, %d, is not one below a power of two", maxEpoch)
	}
	confirmation := decimal(RekeyConfirmationSize)
	wideAAD, narrowAAD := aadBoundShorts()
	checkStatedNumbers(t, "SPEC.md outside section 13, record layer", specOutsideTheLink(t), []statedNumber{
		// Section 2.
		{`(\d+)-byte value the initiator sends to name its staged transition`, []string{confirmation}},
		// Section 10.
		{`The authenticated (\d+)-byte header is:`, []string{decimal(HeaderSize)}},
		{`Header = (0x[0-9a-f]+) \|\| Direction`, []string{hexByte(wireVersion)}},
		{`Direction = (0x[0-9a-f]+) for initiator-to-responder Direction = (0x[0-9a-f]+) for responder-to-initiator`, []string{hexByte(directionI2R), hexByte(directionR2I)}},
		{"Epoch is limited to `\\[0, 2\\^(\\d+)-1\\]`", []string{decimal(bits.Len32(maxEpoch))}},
		{"Sequence is limited to `\\[0, 2\\^(\\d+)-2\\]`", []string{decimal(sequenceBits)}},
		{`IV = (\d+) bytes drawn at random for this record`, []string{decimal(recordIVSize)}},
		{"returns the ciphertext followed by the (\\d+)-byte tag", []string{decimal(recordTagSize)}},
		{`Open takes the IV from bytes (\d+) to (\d+) of the record`, []string{decimal(HeaderSize), decimal(HeaderSize + recordIVSize - 1)}},
		{`two IVs drawn at random are equal with probability 2\^-(\d+)`, []string{decimal(8 * recordIVSize)}},
		{
			`the shortest record is the (\d+)-byte header, the (\d+)-byte IV and the (\d+)-byte tag, (\d+) bytes, and a record is (\d+) bytes longer than its plaintext`,
			[]string{decimal(HeaderSize), decimal(recordIVSize), decimal(recordTagSize), decimal(recordOverhead), decimal(recordOverhead)},
		},
		{
			"One AES-GCM encryption carries at most `2\\^(\\d+) - (\\d+)` blocks of (\\d+) bytes \\(NIST SP 800-38D, section 5\\.2\\.1\\.1\\), ([\\d,]+) bytes",
			[]string{"32", "2", "16", grouped(gcmMaxPlaintext)},
		},
		{
			"`CallerAAD` is a field of `EffectiveAAD`, at most 2\\^(\\d+) - (\\d+) bytes \\(section 2\\), and `EffectiveAAD` must be a length the implementation can represent, " +
				"which bounds `CallerAAD` at 2\\^(\\d+) - (\\d+) bytes where lengths are signed (\\d+)-bit integers\\.",
			[]string{"32", decimal(wideAAD[0]), "31", decimal(narrowAAD[0]), "32"},
		},
		// What the refusals of a long CallerAAD leave, as
		// TestChannelRefusesAnAADLongerThanItFramesAndStaysAsItWas holds, and
		// when a Driver and a Link refuse their own, as
		// TestNewDriverAndNewLinkRefuseAnAADNoRecordCanCarry holds.
		{
			"Seal refuses a longer `CallerAAD`, and Open one given with a record, as caller misuse before either derives a key, and neither refusal changes any state\\. " +
				"A Driver and a Link frame their own associated data into `CallerAAD` and refuse, when they are made, one too long for it \\(sections 12 and 13\\)\\.",
			nil,
		},
		{`The replay window is (\d+) sequence numbers when the application sets none, and at most (\d+)\.`, []string{decimal(DefaultReplayWindow), decimal(MaxReplayWindow)}},
		{"`MaxSkip` is the smaller of the replay window and (\\d+) when", []string{decimal(DefaultReplayWindow)}},
		// Section 11.
		{"when `2\\^(\\d+)-1` has been used the initiator's `StageRekey` fails", []string{decimal(attemptBits)}},
		{"`(0x[0-9a-f]+)` for the channel initiator and `(0x[0-9a-f]+)` for the responder", []string{hexByte(directionI2R), hexByte(directionR2I)}},
		{"(\\d+) bytes as `uint32be\\(E\\+1\\) \\|\\| uint32be\\(N\\) \\|\\| RekeyConfirmation`", []string{confirmation}},
		{"is (\\d+), and a Channel is not constructed with a `RekeyGrace` above (\\d+)", []string{decimal(DefaultRekeyGrace), decimal(MaxReplayWindow)}},
		{`the responder keeps at most (\d+),`, []string{decimal(maxRekeyCandidates)}},
		{`thus costs (\d+) bytes and one failed call`, []string{confirmation}},
		// Section 12.
		{`Kind (0x[0-9a-f]+) record Body`, []string{hexByte(frameRecord)}},
		{`Kind (0x[0-9a-f]+) control frame Body = Direction\(1\) \|\| RekeyConfirmation\((\d+)\)`, []string{hexByte(frameControl), confirmation}},
		{`Direction (0x[0-9a-f]+) = confirmation, from the initiator Direction (0x[0-9a-f]+) = reply, from the responder`, []string{hexByte(controlConfirmation), hexByte(controlReply)}},
		{`Kinds (0x[0-9a-f]+) and (0x[0-9a-f]+) belong to the Link`, []string{hexByte(frameAnswer), hexByte(frameRefusal)}},
		{`(0x[0-9a-f]+) to 0xFF are reserved\. A control frame is (\d+) bytes`, []string{hexByte(frameInbandAnswer + 1), decimal(controlFrameSize)}},
		{`Type (0x[0-9a-f]+) application data`, []string{hexByte(driverData)}},
		{`Type (0x[0-9a-f]+) epoch opener`, []string{hexByte(driverEpoch)}},
		{`application records \(type (0x[0-9a-f]+)\)`, []string{hexByte(driverData)}},
		{
			"`ChannelAAD` is at most 2\\^(\\d+) - (\\d+) bytes, so that `AAD`, (\\d+) bytes longer, is a `CallerAAD` section 10 accepts; " +
				"on a platform whose lengths are signed (\\d+)-bit integers the bound is 2\\^(\\d+) - (\\d+) bytes\\.",
			[]string{"32", decimal(wideAAD[1]), decimal(driverAADFraming), "32", "31", decimal(narrowAAD[1])},
		},
		// The error NewDriver's refusal wraps
		// (TestNewDriverAndNewLinkRefuseAnAADNoRecordCanCarry).
		{"A Driver is not made with a longer `ChannelAAD`, which the implementation refuses as the caller's mistake \\(`ErrUsage`\\), so every Driver it makes can seal its records\\.", nil},
		// The Channel NewDriver takes
		// (TestNewDriverRefusesAChannelPastEpochZeroOrMidRekey).
		{"The implementation refuses any other live Channel as the caller's mistake \\(`ErrUsage`\\): a Driver could not finish a rekey the Channel began without it, and it expects an epoch opener \\(below\\) in every epoch after (\\d+)\\.", []string{decimal(initialEpoch)}},
		{`Types (0x[0-9a-f]+) to (0x[0-9a-f]+) belong to the Link`, []string{hexByte(driverAnswer), hexByte(driverAbandoned)}},
		// The reserved types are the ones between and after those in use.
		{`Types (0x[0-9a-f]+), (0x[0-9a-f]+) and (0x[0-9a-f]+) to 0xFF are reserved`, []string{hexByte(driverData + 1), hexByte(driverEpoch - 1), hexByte(driverAbandoned + 1)}},
		{"\\| `(0x[0-9a-f]+)`, `(0x[0-9a-f]+)`, `(0x[0-9a-f]+)` to `0xFF` \\| reserved \\|", []string{hexByte(driverData + 1), hexByte(driverEpoch - 1), hexByte(driverAbandoned + 1)}},
		{`An epoch opener whose payload is not (\d+) bytes`, []string{decimal(epochCountSize)}},
		{`a control frame that is not (\d+)`, []string{decimal(controlFrameSize)}},
		{`Purpose\(1\) (0x[0-9a-f]+) new channel, (0x[0-9a-f]+) rekey`, []string{hexByte(PurposeNewChannel), hexByte(PurposeRekey)}},
		// Section 14.
		{`and the (\d+)-byte encoding of`, []string{confirmation}},
		{`which give whole frames, the (\d+) bytes after the record's header`, []string{decimal(recordIVSize)}},
		{`the Link's (\d+)-byte record`, []string{decimal(linkPurposeSize)}},
		// Appendix A: the record header, the frame kinds, the record types
		// and the handshake purposes.
		{"\\| Version \\| `(0x[0-9a-f]+)` \\|", []string{hexByte(wireVersion)}},
		{"\\| Direction \\| `(0x[0-9a-f]+)` initiator to responder, `(0x[0-9a-f]+)` responder to initiator \\|", []string{hexByte(directionI2R), hexByte(directionR2I)}},
		{`\| Header size \| (\d+) bytes \|`, []string{decimal(HeaderSize)}},
		{"\\| `(0x[0-9a-f]+)` \\| record \\|", []string{hexByte(frameRecord)}},
		{
			"\\| `(0x[0-9a-f]+)` \\| control frame, (\\d+) bytes; direction `(0x[0-9a-f]+)` confirmation, `(0x[0-9a-f]+)` reply \\|",
			[]string{hexByte(frameControl), decimal(controlFrameSize), hexByte(controlConfirmation), hexByte(controlReply)},
		},
		{"\\| `(0x[0-9a-f]+)` \\| answer, a Link's only \\|", []string{hexByte(frameAnswer)}},
		{"\\| `(0x[0-9a-f]+)` \\| refusal, a Link's only \\|", []string{hexByte(frameRefusal)}},
		{"\\| `(0x[0-9a-f]+)` to `0xFF` \\| reserved \\| \\|", []string{hexByte(frameInbandAnswer + 1)}},
		{"\\| `(0x[0-9a-f]+)` \\| application data \\|", []string{hexByte(driverData)}},
		{"\\| `(0x[0-9a-f]+)` \\| epoch opener \\| (\\d+)-byte count \\|", []string{hexByte(driverEpoch), decimal(epochCountSize)}},
		{"\\| `(0x[0-9a-f]+)` \\| answer \\| empty \\|", []string{hexByte(driverAnswer)}},
		{"\\| `(0x[0-9a-f]+)` \\| echo \\| (\\d+)-byte nonce \\|", []string{hexByte(driverEcho), decimal(linkNonceSize)}},
		{"\\| `(0x[0-9a-f]+)` \\| ready \\| (\\d+)-byte nonce \\|", []string{hexByte(driverReady), decimal(linkNonceSize)}},
		{"\\| `(0x[0-9a-f]+)` \\| abandoned \\| empty \\|", []string{hexByte(driverAbandoned)}},
		{"\\| `(0x[0-9a-f]+)` \\| new channel \\|", []string{hexByte(PurposeNewChannel)}},
		{"\\| `(0x[0-9a-f]+)` \\| rekey \\|", []string{hexByte(PurposeRekey)}},
		{`for a Driver or a Channel and (\d+) bytes for a`, []string{decimal(linkPurposeSize)}},
		{"`ake-record-link-purpose-v1` \\| the (\\d+)-byte purpose record \\|", []string{decimal(linkPurposeSize)}},
	})
}

// timerQuantities returns what a row of the registry's timer table states
// as quantities, in the order it states them: every expression in
// backticks, and every number written outside them. A reference to a rule
// by its number is not a quantity.
func timerQuantities(value string) []string {
	value = regexp.MustCompile(`\(rules? [^)]*\)`).ReplaceAllString(value, "")
	return regexp.MustCompile("`[^`]+`|\\d+(?:\\.\\d+)?").FindAllString(value, -1)
}

// Every row of the registry's timer table states the quantities the
// implementation has, in the order given here, and the table has no row
// that is not listed here: a row that is added, removed or renamed, and a
// multiple of the resend interval r or of the rekey timeout T that is
// edited in any row, fails. The wording around the quantities is free.
//
// A multiple that the implementation holds as a constant is written from
// that constant. The others are what the code computes in place: one r or
// one T where it adds the interval or the timeout itself, the two starting
// steps of Link.baseStep and Link.baseProbeStep, the bounds of Link.jitter,
// and the half of the timeout that a confirmation and a probe last, which
// TestRegistryConfirmationAndProbeLifeIsWhatALinkDoes holds against what a
// Link does.
func TestRegistryTimerRowsStateTheImplementationsQuantities(t *testing.T) {
	const r, timeout = "`r`", "`T`"
	twoR := "`2 r`"
	evict := fmt.Sprintf("`T / %d`", linkEvictDivisor)
	ceiling := fmt.Sprintf("`%d T`", linkBackoffCap)
	jitter := []string{"1", "1.5"}
	join := func(parts ...any) (out []string) {
		for _, part := range parts {
			switch part := part.(type) {
			case string:
				out = append(out, part)
			case []string:
				out = append(out, part...)
			}
		}
		return out
	}
	want := map[string][]string{
		"retransmission of a confirmation, an epoch opener, a handshake": {r},
		"an echo, sealed anew each time":                                 {r},
		"a repeated reply":                                               {r},
		"a rekey attempt before the initiator aborts it":                 {timeout},
		"an epoch opener kept by the responder":                          {timeout},
		"unnamed rekey candidates before the responder destroys them":    {timeout},
		"loss reported as unknown":                                       {timeout},
		"retransmission of an in-band offer":                             {r},
		"a repeated in-band answer":                                      {r},
		"a new in-band answer":                                           {r},
		"in-band signatures that fail verification":                      {decimal(maxInbandFailures), r},
		"an in-band attempt, from its offer to its reply":                {timeout},
		"a call to the in-band signer":                                   {timeout},
		"the next in-band attempt after an aborted one":                  {"`RekeyInterval`"},
		"`RekeyInterval`":                                                {decimal(int(defaultRekeyInterval / time.Minute))},
		"`RekeyAfterRecords`":                                            {fmt.Sprintf("`2^%d`", bits.Len(defaultRekeyAfterRecords)-1)},
		"`IdentityInterval`":                                             {decimal(int(defaultIdentityInterval / time.Hour)), strconv.FormatFloat(float64(identityWait(4, false))/4, 'f', -1, 64)},
		"`MaxKeyAge`":                                                    {decimal(int(defaultMaxKeyAge / time.Hour))},
		"a replaced channel kept for receiving":                          {timeout},
		"a channel attempt, from its start to its adoption":              {timeout},
		"a channel candidate's life":                                     {timeout},
		"eviction of the oldest candidate from a full table":             {evict},
		"handshakes admitted":                                            {decimal(maxLinkAdmissions), evict},
		"an accepted handshake held unopened":                            {timeout},
		"a remembered handshake digest":                                  {timeout},
		"a confirmation, a probe":                                        {"`T / 2`"},
		"probes started":                                                 {timeout},
		"request step":                                                   join(r, twoR, ceiling, jitter, ceiling),
		"confirmation step":                                              join(r, ceiling, r, jitter, ceiling),
		"probe step":                                                     join(twoR, ceiling, twoR, ceiling),
		"the request after a refusal":                                    {ceiling, ceiling},
		"a hint's request without a channel":                             {ceiling},
		"a hint's request after a channel given up":                      nil,
		"a request brought forward by a record refused as too far ahead": {ceiling, ceiling},
		"the first request of a seek that a failed probe begins":         {ceiling},
		"an attempt started with no request standing":                    nil,
	}
	table := specRegistryTable(t, "Timers")
	delete(table, "Timer")
	for name, value := range table {
		quantities, listed := want[name]
		if !listed {
			t.Errorf("the timer table has the row %q, which this test does not hold: add its quantities", name)
			continue
		}
		if got := timerQuantities(value); !slices.Equal(got, quantities) {
			t.Errorf("the timer row %q states %v, the implementation has %v", name, got, quantities)
		}
	}
	for name := range want {
		if _, found := table[name]; !found {
			t.Errorf("the timer table has no row %q", name)
		}
	}
}

// A probe may start once in every rekey timeout, as the registry's row
// "probes started" says: after a probe has started, the next is refused
// with ErrProbeLimited until the stated multiple of T has passed since that
// start, and is allowed from then on.
func TestRegistryProbeAllowanceIsWhatALinkDoes(t *testing.T) {
	const row = "probes started"
	value, found := specRegistryTable(t, "Timers")[row]
	if !found {
		t.Fatalf("Timers: the registry has no row %q", row)
	}
	match := regexp.MustCompile("^at most one per `(?:(\\d+) )?T`$").FindStringSubmatch(value)
	if match == nil {
		t.Fatalf("Timers, row %q: the value %q does not have the form at most one per `n T`", row, value)
	}
	multiple := 1
	if match[1] != "" {
		multiple, _ = strconv.Atoi(match[1])
	}
	allowance := time.Duration(multiple) * linkTimeout

	n := upLinkSim(t)
	started := n.now
	out, err := n.a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	// The peer answers, so the probe ends well and leaves a working channel.
	n.run(2 * linkResend)
	if s := n.a.l.Status(); s.Probing || !s.Up {
		t.Fatalf("after an answered probe: %s", statusString(s))
	}
	n.now = started.Add(allowance - time.Nanosecond)
	if _, err := n.a.l.Probe(n.now); err == nil {
		t.Errorf("the registry says %s, and a second probe started one nanosecond before %v had passed", value, allowance)
	}
	n.now = started.Add(allowance)
	if _, err := n.a.l.Probe(n.now); err != nil {
		t.Errorf("the registry says %s, and a probe %v after the one before is refused: %v", value, allowance, err)
	}
}

// The fractions of the rekey timeout that the specification writes are the
// two the implementation has, wherever they are written, section 13
// included: the age at which a candidate may be evicted, and the time a
// confirmation and a probe last, which the sentences that give it state as
// the registry's row does.
func TestSpecificationTimeoutFractionsAreTheRegistrys(t *testing.T) {
	raw, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := strings.Join(strings.Fields(string(raw)), " ")
	life := specRegistryTable(t, "Timers")["a confirmation, a probe"]
	allowed := []string{life, fmt.Sprintf("`T / %d`", linkEvictDivisor)}
	fractions := regexp.MustCompile("`T / \\d+`").FindAllString(spec, -1)
	if len(fractions) < 10 {
		t.Fatalf("SPEC.md writes a fraction of T %d times: the search does not read it", len(fractions))
	}
	for _, fraction := range fractions {
		if !slices.Contains(allowed, fraction) {
			t.Errorf("SPEC.md writes %s, and the fractions of T it defines are %v", fraction, allowed)
		}
	}
	for _, sentence := range []string{
		"A confirmation and a probe last (`T / \\d+`)",
		"Not confirmed within (`T / \\d+`), the endpoint",
		"gives its channel up within (`T / \\d+`)",
	} {
		match := regexp.MustCompile(sentence).FindStringSubmatch(spec)
		if match == nil {
			t.Errorf("SPEC.md has no sentence of the form %s", sentence)
			continue
		}
		if match[1] != life {
			t.Errorf("SPEC.md says %q, and the registry gives a confirmation and a probe %s", match[0], life)
		}
	}
}

// The package documentation writes five of the Link's delays in words, in
// rekey timeouts and in minutes: the longest delay to a request, which is
// one and a half times the ceiling of the request step; the allowance of a
// hint or a record that brought a request forward beside a channel, which
// is the ceiling; the delay a failed probe leaves once the probe step has
// reached its ceiling, halved once for every whole ceiling since the
// failure before; the longest wait after a refusal, in rekey timeouts and
// in minutes for the RekeyTimeout it names; and, in both places that state
// it, the time from the start of a handshake whose refusal was lost to the
// request after it. Each follows from the implementation's ceiling.
func TestPackageDocumentationDelaysInWordsAreTheImplementation(t *testing.T) {
	ones := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
		"eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"}
	word := func(n int) string {
		switch {
		case n < 0 || n >= 40:
			t.Fatalf("no word for %d", n)
		case n >= 20 && n%10 == 0:
			return []string{"twenty", "thirty"}[n/10-2]
		case n >= 20:
			return []string{"twenty", "thirty"}[n/10-2] + "-" + ones[n%10]
		}
		return ones[n]
	}
	doc := foldDocument(t, "doc.go")
	find := func(pattern string) []string {
		t.Helper()
		match := regexp.MustCompile(pattern).FindStringSubmatch(doc)
		if match == nil {
			t.Fatalf("doc.go has nothing of the form %s; where the sentence was reworded the pattern follows it", pattern)
		}
		return match[1:]
	}
	require := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("doc.go, %s: it says %q, and the implementation gives %q", what, got, want)
		}
	}
	const longest = linkBackoffCap + linkBackoffCap/2
	require("the longest delay to a request",
		find(`its next request for a handshake, which can be ([a-z-]+) rekey timeouts away`), word(longest))

	// The allowance of a hint or a record that brings a request forward
	// beside a channel, as the restart behind a slow preparation meets it.
	require("the wait after a hint or a record that brought a request forward beside a channel",
		find(`except within ([a-z-]+) rekey timeouts of a hint or a record that was let bring a request of the peer's forward beside a channel: the first request of the seek that the failed probe begins then waits until ([a-z-]+) rekey timeouts after that hint or record`),
		word(linkBackoffCap), word(linkBackoffCap))

	// The probe step at its ceiling, as a probe finds it that fails just
	// short of one, two, three and four ceilings after the one before.
	ceiling := linkBackoffCap * linkTimeout
	var want []string
	for k := 1; k <= 4; k++ {
		step := halved(ceiling, 2*linkResend, ceiling, time.Duration(k)*ceiling-time.Nanosecond)
		if step%linkTimeout != 0 {
			t.Fatalf("a probe step of %v is no whole number of rekey timeouts", step)
		}
		want = append(want, word(int(step/linkTimeout)), word(k*linkBackoffCap))
	}
	require("the delay after a probe that fails once the step is at its ceiling",
		find(`the delay after that failure: ([a-z-]+) rekey timeouts when it comes within ([a-z-]+) of the last one, ([a-z-]+) within ([a-z-]+), ([a-z-]+) within ([a-z-]+) and ([a-z-]+) within ([a-z-]+), after which`), want...)

	refusal := find(`which can be up to ([a-z-]+) rekey timeouts after the refusal, ([a-z-]+) minutes with a RekeyTimeout of (\d+) seconds, or ([a-z-]+) after the start of a handshake whose refusal was lost`)
	seconds, err := strconv.Atoi(refusal[2])
	if err != nil {
		t.Fatal(err)
	}
	wait := longest * time.Duration(seconds) * time.Second
	if wait%time.Minute != 0 {
		t.Fatalf("doc.go names a RekeyTimeout of %d seconds, and %d of them are no whole number of minutes", seconds, longest)
	}
	require("the longest wait after a refusal", refusal, word(longest), word(int(wait/time.Minute)), refusal[2], word(longest+1))

	// An attempt whose refusal is lost lasts one rekey timeout, and the
	// request after it waits the longest delay from the end of that attempt.
	require("the request after an attempt whose refusal was lost",
		find(`an attempt whose refusal is lost lasts its rekey timeout, and the request after it can come ([a-z-]+) rekey timeouts after that handshake was started`), word(longest+1))
}

// The documentation of LinkOptions states the least MaxSkip a Link can have,
// and why, and NewLink's repeats it: below it NewLink refuses every rekey
// timeout the bounds allow, and at it accepts the shortest. The numbers
// follow from the least ratio of rekey timeout to resend interval and the
// share of MaxSkip that half a rekey timeout may resend.
func TestLinkLeastMaxSkipIsWhatNewLinkAccepts(t *testing.T) {
	doc := foldDocument(t, "link.go")
	match := regexp.MustCompile(`A MaxSkip below (\d+) admits no RekeyTimeout at all: half of the shortest one, (\d+) resend intervals, is (\d+) of them, a quarter of (\d+)\.`).FindStringSubmatch(doc)
	if match == nil {
		t.Fatal("link.go does not state the least MaxSkip of a Link in the documentation of LinkOptions")
	}
	if !regexp.MustCompile(`refuses every RekeyTimeout where MaxSkip is below ` + match[1] + `\)`).MatchString(doc) {
		t.Errorf("the documentation of NewLink does not state the least MaxSkip that LinkOptions states, %s", match[1])
	}
	half := (minLinkTimeoutRatio + 1) / 2
	if want := []string{decimal(half * linkEchoResendShare), decimal(minLinkTimeoutRatio), decimal(half), decimal(half * linkEchoResendShare)}; !slices.Equal(match[1:], want) {
		t.Errorf("link.go says %q, and the implementation gives %q", match[1:], want)
	}
	least, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatal(err)
	}
	n := newLinkSim(t)
	opts := linkTestOptions(n.a.party, n.b.party)
	opts.Channel.ReplayWindow = 64
	for timeout := minLinkTimeoutRatio * linkResend; timeout <= maxLinkTimeoutRatio*linkResend; timeout += linkResend / 8 {
		opts.Driver.RekeyTimeout = timeout
		opts.Channel.MaxSkip = uint(least - 1)
		if _, err := NewLink(opts); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("a rekey timeout of %v with MaxSkip %d: %v, want ake.ErrUsage", timeout, least-1, err)
		}
	}
	opts.Driver.RekeyTimeout = minLinkTimeoutRatio * linkResend
	opts.Channel.MaxSkip = uint(least)
	if _, err := NewLink(opts); err != nil {
		t.Errorf("the shortest rekey timeout with MaxSkip %d: %v", least, err)
	}
}

// A node that comes back under the same name with another identity key
// goes on starting handshakes that its peer refuses, each after an attempt
// of one rekey timeout and a delay drawn from the request step, which
// doubles from its start to its ceiling. The package documentation states
// how many that is in the first hour and in every later hour for the
// options it names; the numbers follow from the step's start, its ceiling
// and the mean of the delay Link.jitter draws, 1.25 steps.
func TestReplacedNodeHandshakeRateIsWhatTheStepsGive(t *testing.T) {
	doc := foldDocument(t, "doc.go")
	match := regexp.MustCompile(`With a ResendInterval of one second and a RekeyTimeout of (\d+) seconds that is about (\d+) of that peer's one-time prekeys in the first hour and about (\d+) an hour after\.`).FindStringSubmatch(doc)
	if match == nil {
		t.Fatal("doc.go does not state the handshakes a replaced node starts in the first hour and in an hour after, with the options that holds for")
	}
	number := func(s string) int {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	resend, timeout := time.Second, time.Duration(number(match[1]))*time.Second
	if timeout < minLinkTimeoutRatio*resend || timeout > maxLinkTimeoutRatio*resend {
		t.Fatalf("doc.go names a RekeyTimeout of %v with a ResendInterval of %v, which no Link accepts", timeout, resend)
	}
	ceiling := linkBackoffCap * timeout
	firstHour := func(start time.Duration) (count int) {
		step := start
		for at := time.Duration(0); at < time.Hour; at += timeout + step*5/4 {
			count++
			step = min(2*step, ceiling)
		}
		return count
	}
	// The two ends of a pair start from one and from two resend intervals.
	low, high := firstHour(2*resend), firstHour(resend)
	if stated := number(match[2]); stated < low || stated > high {
		t.Errorf("doc.go says about %d handshakes in the first hour, and the steps give %d to %d", stated, low, high)
	}
	later := int(math.Round(float64(time.Hour) / float64(timeout+ceiling*5/4)))
	if stated := number(match[3]); stated != later {
		t.Errorf("doc.go says about %d handshakes an hour after the first, and one in %v is %d an hour", stated, timeout+ceiling*5/4, later)
	}
}
