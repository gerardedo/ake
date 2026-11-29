// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The figures that the documentation of DeliveryUnacknowledged, the
// documentation of Delivery and the README of this package state as
// measured, for a cut, for an idle hour, for the rate and for a path that
// reorders. The tables below, and deliveryLostInTurn and
// deliveryLostAtOnce beside their tests, are the one place in the tests
// where they are written; the figures of a
// stall whose Ticks are late and of a Tick before the queue are beside
// their tests (deliveryLateTickReports, deliveryTickBeforeQueueReplaced).
// The tests that run the
// schedules hold what they measure to these rows, and
// TestDeliveryDocumentsStateTheMeasuredFigures holds the documents to the
// same rows, so a figure edited in a document, or a rule changed so that a
// schedule measures another, fails one of the two. Every schedule draws its
// delays and losses from a seed, and measures the same in every run.

// deliverySeedSet returns the set of seeds the tests that measure the
// documents' figures draw from, which AKE_DELIVERY_SEED_SET names: 0, the
// default, 1 or 2. A figure the documents state over three sets of seeds
// is the least and the most the three sets measured. The figures of a path
// that reorders (deliveryReorderingFigures) and of Deliveries lost at the
// two ends in turn (deliveryLostInTurn) are what set 0 measured, and the
// documents say that other seeds give figures outside them: sets 1 and 2
// do. A run of set 0 that is not short holds what it measures to these
// figures. A run of another set logs what it measures and holds the
// invariants of each run alone: it is how the ranges are measured again.
func deliverySeedSet(t *testing.T) uint64 {
	t.Helper()
	switch set := os.Getenv("AKE_DELIVERY_SEED_SET"); set {
	case "", "0":
		return 0
	case "1":
		return 1
	case "2":
		return 2
	default:
		t.Fatalf("AKE_DELIVERY_SEED_SET is %q, want 0, 1 or 2", set)
		return 0
	}
}

// deliverySeedOffset is what a test that measures a figure adds to each of
// its seeds: nothing for set 0, and for the others a distance no test's own
// seeds reach.
func deliverySeedOffset(t *testing.T) uint64 {
	t.Helper()
	return 100000 * deliverySeedSet(t)
}

// holdsFigures reports whether the run holds what it measures to the
// documents' figures: a run of set 0 that is not short.
func holdsFigures(t *testing.T) bool {
	t.Helper()
	if testing.Short() {
		return false
	}
	return deliverySeedSet(t) == 0
}

// deliveryRange is the least and the most a figure measured over the three
// sets of seeds.
type deliveryRange [2]time.Duration

// holds reports whether d is within the range.
func (r deliveryRange) holds(d time.Duration) bool { return d >= r[0] && d <= r[1] }

// secondsRange writes a range as the documents do, in seconds: the figure
// when the sets measured the same, and otherwise the least and the most.
func secondsRange(r deliveryRange) string {
	if r[0] == r[1] {
		return seconds(r[0])
	}
	return seconds(r[0]) + " to " + seconds(r[1])
}

// thousandsRange writes a range of counts as the documents do, with a
// comma before every three digits.
func thousandsRange(r [2]int) string {
	if r[0] == r[1] {
		return thousands(uint64(r[0]))
	}
	return thousands(uint64(r[0])) + " to " + thousands(uint64(r[1]))
}

// countRange writes a range of counts as the documents do.
func countRange(r [2]int) string {
	if r[0] == r[1] {
		return strconv.Itoa(r[0])
	}
	return strconv.Itoa(r[0]) + " to " + strconv.Itoa(r[1])
}

// deliveryCutRuns is the number of runs each length of cut is measured
// over: seeds times directions, in a run that is not short.
const deliveryCutRuns = 8

// deliveryCutResendWait is the longest wait before a frame that is not
// acknowledged is sent again, with the default ResendInterval: sixteen
// times it. The time to the first message after a cut depends on where in
// this wait the path returns, so it has this period in the length of the
// cut.
const deliveryCutResendWait = 4 * time.Second

// Each figure below that is a range, but for those of
// deliveryReorderingFigures, is the least and the most the three sets of
// seeds measured (deliverySeedSet), each set the latest of its runs where
// the figure is a time.

// deliveryCutWaitFirstEven is how soon after the path's return the first
// message was handed over, at the latest, to ends that waited, in the eight
// runs of each length the documents tabulate: a minute, ten minutes and an
// hour, each a multiple of deliveryCutResendWait. Each end of the range is
// that of the three rows of deliveryCutFigures. Ends that waited performed
// no handshake and kept their channel in every run, which the test requires
// of each run by itself.
var deliveryCutWaitFirstEven = deliveryRange{1100 * time.Millisecond, 2100 * time.Millisecond}

// deliveryCutWaitFirst is the same over cuts of every length: the latest of
// the deliveryCutSweepRuns runs of
// TestDeliveryFirstMessageAfterACutFollowsTheResendWait, whose cuts are the
// three lengths with parts of deliveryCutResendWait added, toward either end
// and of both directions.
var deliveryCutWaitFirst = deliveryRange{2400 * time.Millisecond, 3800 * time.Millisecond}

const deliveryCutSweepRuns = 440

// deliveryCutWaitFirstEvenAll is the latest of the runs of that test whose
// cuts are a multiple of deliveryCutResendWait long: the lengths the
// documents tabulate, cut toward either end and of both directions, where
// the table has no cut toward the first end.
var deliveryCutWaitFirstEvenAll = deliveryRange{1100 * time.Millisecond, 2500 * time.Millisecond}

// deliveryCutLoss is what
// TestDeliveryFirstMessageAfterACutUnderLossAndOtherResendIntervals
// measures over paths that lose two and three tenths, with the default
// ResendInterval: its runs in each set, and the latest first message.
var deliveryCutLoss = struct {
	runs  int
	first deliveryRange
}{runs: 972, first: deliveryRange{3200 * time.Millisecond, 4800 * time.Millisecond}}

// deliveryCutHeavyLoss is what the same test measures over a path that
// loses the fraction loss of its frames, with the default ResendInterval:
// its runs in each set, how many of them were handed the first message
// later than sixteen times ResendInterval plus the path's longest delay
// each way, and the latest.
var deliveryCutHeavyLoss = struct {
	loss  float64
	runs  int
	over  [2]int
	first deliveryRange
}{loss: 0.6, runs: 246, over: [2]int{0, 17}, first: deliveryRange{4400 * time.Millisecond, 9400 * time.Millisecond}}

// deliveryCutClean is what
// TestDeliveryFirstMessageAfterACutOnAPathThatLosesNothingAfterIt measures
// on a path that loses nothing after the cut: its runs in each set, over
// three ResendIntervals, each of which stayed within sixteen times its
// interval plus the path's longest delay each way, and the latest of those
// with the default interval.
var deliveryCutClean = struct {
	runs  int
	first deliveryRange
}{runs: 450, first: deliveryRange{2300 * time.Millisecond, 3200 * time.Millisecond}}

// deliveryCutScale is what
// TestDeliveryFirstMessageAfterACutUnderLossAndOtherResendIntervals
// measures on the path that loses a tenth with a ResendInterval of 100 ms
// (fast) and of 1 s (slow): the runs of each in each set, and the latest
// first message of each.
var deliveryCutScale = struct {
	runs       int
	fast, slow deliveryRange
}{runs: 198, fast: deliveryRange{1100 * time.Millisecond, 1400 * time.Millisecond}, slow: deliveryRange{15 * time.Second, 19 * time.Second}}

// deliveryCutFigure is what the ends measured through cuts of one length:
// those that waited, which performed no handshake and kept their channel
// in every run, and those that probed at every report.
type deliveryCutFigure struct {
	cut        time.Duration
	wait       deliveryRange // ends that waited: the first message after the path's return, at the latest
	handshakes [2]int        // ends that probed: a run, from the start of the cut, rounded
	kept       [2]int        // runs of deliveryCutRuns that ended on the channel they began on
	first      deliveryRange // the first message after the path's return, at the latest
}

var deliveryCutFigures = []deliveryCutFigure{
	{cut: time.Minute, wait: deliveryRange{1100 * time.Millisecond, 1800 * time.Millisecond}, handshakes: [2]int{2, 2}, kept: [2]int{0, 0}, first: deliveryRange{1500 * time.Millisecond, 1800 * time.Millisecond}},
	{cut: 10 * time.Minute, wait: deliveryRange{600 * time.Millisecond, 2100 * time.Millisecond}, handshakes: [2]int{15, 15}, kept: [2]int{2, 6}, first: deliveryRange{1800 * time.Millisecond, 2600 * time.Millisecond}},
	{cut: time.Hour, wait: deliveryRange{800 * time.Millisecond, 1900 * time.Millisecond}, handshakes: [2]int{32, 33}, kept: [2]int{6, 8}, first: deliveryRange{1800 * time.Millisecond, 3300 * time.Millisecond}},
}

// deliveryNeverArrives is what
// TestDeliveryFrameThatNeverArrivesIsSentForPositionsOnceAnInterval
// measures in five minutes with a party that lets everything through but
// the first unacknowledged frame: how often that frame went out, and the
// frames the end's Delivery sent.
var deliveryNeverArrives = struct{ sends, frames [2]int }{sends: [2]int{1210, 1213}, frames: [2]int{5584, 5641}}

// deliveryIdleFigure is what the two ends of an idle pair measured in an
// hour under one party on the path, the first end and then the second:
// sequence numbers used, how many of them by the Link's records, and how
// many by the Delivery's.
type deliveryIdleFigure struct {
	drawn, link, sealed [2]uint64
}

// deliveryIdleFigures has the rows by the name of the party in
// TestDeliveryIdleUnderProbesDrawnByAParty.
var deliveryIdleFigures = map[string]deliveryIdleFigure{
	"unknown tag 1/s": {drawn: [2]uint64{258, 259}, link: [2]uint64{240, 240}, sealed: [2]uint64{18, 19}},
	"unknown tag 1/s, genuine frames held 3.5 s":    {drawn: [2]uint64{1832, 1832}, link: [2]uint64{1680, 1680}, sealed: [2]uint64{152, 152}},
	"unknown tag 1/s, genuine frames held 7.2 s":    {drawn: [2]uint64{3907, 3907}, link: [2]uint64{3601, 3601}, sealed: [2]uint64{306, 306}},
	"applications probe, genuine frames held 7.2 s": {drawn: [2]uint64{2467, 2459}, link: [2]uint64{2309, 2301}, sealed: [2]uint64{158, 158}},
}

// deliveryRates is what TestDeliveryRateAndBacklogAreTheFiguresTheDocumentsState
// measures with one end sending as fast as its queue takes messages, over
// two minutes: the messages a second handed over, the lowest and the
// highest of three runs in each of the three sets, on a path that loses
// nothing and delays by 10 to 50 ms (clean), on one that delays by 1 ms
// (short), on one that loses a tenth of the frames and delays them by 10
// to 250 ms (lossy), and on one that loses a fifth and delays by 10 to
// 400 ms (rough).
var deliveryRates = struct{ clean, short, lossy, rough [2]int }{
	clean: [2]int{112, 113}, short: [2]int{157, 157}, lossy: [2]int{28, 30}, rough: [2]int{16, 18},
}

// deliveryBacklogs is what the same test measures for a backlog of one
// hour of messages offered at ten a second into a cut: the time in which
// it drained, one run in each set, on the clean, the lossy and the rough
// path.
var deliveryBacklogs = struct{ clean, lossy, rough deliveryRange }{
	clean: deliveryRange{5*time.Minute + 20*time.Second, 5*time.Minute + 22*time.Second},
	lossy: deliveryRange{20*time.Minute + 22*time.Second, 20*time.Minute + 38*time.Second},
	rough: deliveryRange{34*time.Minute + 50*time.Second, 35*time.Minute + 23*time.Second},
}

// deliveryReorderingFigure is what
// TestDeliveryReorderingCostIsTheFiguresTheDocumentsState measures on a
// path that loses nothing and delays each frame by 10 ms and a part, drawn
// at random, of spread, over two minutes of ten messages a second each way:
// the frames the first end's Delivery sent, a frame sent again included,
// for each message its peer was handed, in hundredths: the lowest and the
// highest of the eight seeds of deliveryReorderingSeeds in set 0, and of
// the first two of those seeds.
type deliveryReorderingFigure struct {
	interval time.Duration // ResendInterval; zero for the default
	spread   time.Duration
	frames   [2]int
	two      [2]int
}

// deliveryReorderingSeeds are the seeds of each row of
// deliveryReorderingFigures in set 0. Each spread gives a range of figures
// across seeds, and the documents state the range over these eight.
var deliveryReorderingSeeds = []uint64{44000, 44001, 720000000, 720000001, 720000002, 720000003, 720000004, 720000005}

// deliveryReorderingFigures has the rows with the default ResendInterval
// first, then those with a ResendInterval of 1 s, each by its spread.
var deliveryReorderingFigures = []deliveryReorderingFigure{
	{spread: 240 * time.Millisecond, frames: [2]int{108, 111}, two: [2]int{109, 111}},
	{spread: 500 * time.Millisecond, frames: [2]int{135, 145}, two: [2]int{135, 142}},
	{spread: time.Second, frames: [2]int{220, 239}, two: [2]int{229, 232}},
	{spread: 2 * time.Second, frames: [2]int{468, 524}, two: [2]int{475, 512}},
	{interval: time.Second, spread: 0, frames: [2]int{100, 100}, two: [2]int{100, 100}},
	{interval: time.Second, spread: 100 * time.Millisecond, frames: [2]int{100, 100}, two: [2]int{100, 100}},
	{interval: time.Second, spread: 240 * time.Millisecond, frames: [2]int{100, 100}, two: [2]int{100, 100}},
	{interval: time.Second, spread: 300 * time.Millisecond, frames: [2]int{100, 100}, two: [2]int{100, 100}},
	{interval: time.Second, spread: 500 * time.Millisecond, frames: [2]int{100, 100}, two: [2]int{100, 100}},
	{interval: time.Second, spread: time.Second, frames: [2]int{149, 157}, two: [2]int{149, 157}},
	{interval: time.Second, spread: 2 * time.Second, frames: [2]int{318, 341}, two: [2]int{333, 341}},
}

// hundredthsRange writes a range of figures in hundredths as the documents
// do: the figure when both ends of the range are the same, and otherwise
// the lower and the higher.
func hundredthsRange(r [2]int) string {
	hundredths := func(n int) string { return fmt.Sprintf("%d.%02d", n/100, n%100) }
	if r[0] == r[1] {
		return hundredths(r[0])
	}
	return hundredths(r[0]) + " to " + hundredths(r[1])
}

// spreadText writes a spread as the documents do: in milliseconds below a
// second, and in seconds from one.
func spreadText(d time.Duration) string {
	if d < time.Second {
		return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
	}
	return seconds(d) + " s"
}

// minutesRange writes a range of durations as the documents do, in minutes
// and seconds.
func minutesRange(r deliveryRange) string {
	if r[0] == r[1] {
		return minutes(r[0])
	}
	return minutes(r[0]) + " to " + minutes(r[1])
}

// perSecond writes a rate as the documents do: the figure when every run
// measured the same, and otherwise the lowest and the highest.
func perSecond(rates [2]int) string {
	if rates[0] == rates[1] {
		return strconv.Itoa(rates[0])
	}
	return strconv.Itoa(rates[0]) + " to " + strconv.Itoa(rates[1])
}

// minutes writes a duration as the documents do, in minutes and seconds.
func minutes(d time.Duration) string {
	return fmt.Sprintf("%d m %d s", int(d.Minutes()), int(d.Seconds())%60)
}

// thousands writes n as the documents do, with a comma before every three
// digits.
func thousands(n uint64) string {
	digits := strconv.FormatUint(n, 10)
	for at := len(digits) - 3; at > 0; at -= 3 {
		digits = digits[:at] + "," + digits[at:]
	}
	return digits
}

// span writes what the two ends measured as the documents do: the figure
// when both measured the same, and otherwise the lower and the higher.
func span(ends [2]uint64) string {
	if ends[0] == ends[1] {
		return thousands(ends[0])
	}
	return thousands(min(ends[0], ends[1])) + " to " + thousands(max(ends[0], ends[1]))
}

// seconds writes a duration as the documents do, in seconds.
func seconds(d time.Duration) string {
	return strconv.FormatFloat(d.Seconds(), 'f', -1, 64)
}

// foldedDocument returns a file of this package as one line of words: the
// comment markers of a Go file are taken out, and every run of white space
// is one space, so that a sentence can be looked for wherever its lines
// break.
func foldedDocument(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var words []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasSuffix(name, ".go") {
			line = strings.TrimPrefix(strings.TrimSpace(line), "//")
		}
		words = append(words, strings.Fields(line)...)
	}
	return strings.Join(words, " ")
}

// The README counts the decisions of a Delivery that it lists as easy to
// miss, and the count is the number of items the list has: the lines that
// begin an item at the left margin, up to the paragraph after the list.
func TestReadmeCountsTheDecisionsItLists(t *testing.T) {
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	const opening = " of them are easy to miss in a layer written from scratch:"
	before, list, found := strings.Cut(string(data), opening)
	if !found {
		t.Fatalf("README.md has no sentence ending %q", opening)
	}
	words := strings.Fields(before)
	stated := slices.Index([]string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}, words[len(words)-1])
	if stated < 0 {
		t.Fatalf("README.md counts its list as %q, which is no number word up to ten", words[len(words)-1])
	}
	items := 0
	for _, line := range strings.Split(strings.TrimLeft(list, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "- "):
			items++
		case line == "" || strings.HasPrefix(line, "  "):
		default:
			// The first line at the left margin that begins no item ends
			// the list.
			if items != stated {
				t.Errorf("README.md says %d decisions are easy to miss and lists %d", stated, items)
			}
			return
		}
	}
	t.Fatal("README.md ends inside the list of decisions")
}

// The documents state counts that the code and the tests have: the
// fractions of MaxSkip that a Delivery counts in, with the Link's default
// MaxSkip and with one of 63, each taken as Delivery takes it
// (TestDeliveryCountsItsFractionsOfMaxSkipWithoutTheRemainder holds what a
// Delivery does at 63); how many messages a Delivery made with the defaults
// seals and leaves unacknowledged at once; and how many runs the grid of
// slow readers has, and of how many runs each cell of the README's table
// of it is. An edit of one of these in a document fails here.
func TestDeliveryDocumentsStateTheCountsTheCodeHas(t *testing.T) {
	h := newDeliveryByHand(t, 619, time.Second)
	d := h.a.d
	readme, godoc, pkg := foldedDocument(t, "README.md"), foldedDocument(t, "delivery.go"), foldedDocument(t, "doc.go")
	stated := func(document, name, sentence string) {
		t.Helper()
		if !strings.Contains(document, sentence) {
			t.Errorf("%s does not state: %s", name, sentence)
		}
	}

	// A quarter, three quarters, an eighth, seven eighths and a half.
	fractions := func(maxSkip uint64) [5]uint64 {
		return [5]uint64{maxSkip / 4, maxSkip / 4 * 3, maxSkip / 8, maxSkip / 8 * 7, maxSkip / 2}
	}
	const odd = 63
	def, other := fractions(d.maxSkip), fractions(odd)
	stated(readme, "README.md", fmt.Sprintf("which is %d and %d with the default of %d, and %d and %d with a `MaxSkip` of %d",
		def[1], def[3], d.maxSkip, other[1], other[3], odd))
	stated(godoc, "delivery.go", fmt.Sprintf("With the default of %d they are %d, %d, %d, %d and %d, and with a MaxSkip of %d they are %d, %d, %d, %d and %d",
		d.maxSkip, def[0], def[1], def[2], def[3], def[4], odd, other[0], other[1], other[2], other[3], other[4]))

	// Sealed and unacknowledged at once.
	if uint64(d.inFlight) != def[0] {
		t.Fatalf("a Delivery made with the defaults seals %d messages unacknowledged at once, and a quarter of its MaxSkip of %d is %d", d.inFlight, d.maxSkip, def[0])
	}
	stated(pkg, "doc.go", fmt.Sprintf("states the rate (%d unacknowledged messages at a time;", d.inFlight))

	// How often the frame that asks for the peer's position goes out
	// (TestDeliveryAsksFiveTimesAndAgainWhenARecordOfThePeersOpens), and
	// which positions a receiver keeps
	// (TestDeliveryKeepsAPositionOnlyPastTheOneItHolds,
	// TestDeliveryIgnoresAPositionPastWhatItSealed,
	// TestDeliveryTakesNoPositionFromAFrameThatOpenedOnAnotherChannel).
	words := []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"}
	if deliveryBackoffCap+1 >= len(words) {
		t.Fatalf("the frame that asks goes out %d times, which has no number word here", deliveryBackoffCap+1)
	}
	asks := "it goes out " + words[deliveryBackoffCap+1] + " times, the wait doubling, and then again whenever a record of the peer's opens"
	stated(readme, "README.md", asks)
	stated(godoc, "delivery.go", asks)
	stated(readme, "README.md", "takes a position only when the frame opened on the channel whose numbering it keeps (the `RecordPosition.Tag` of `LinkOutput.OpenedAt`)")
	stated(godoc, "delivery.go", "takes it only when the frame opened on the channel whose numbering it keeps (the RecordPosition.Tag of LinkOutput.OpenedAt)")
	stated(readme, "README.md", "the position is past the one it holds and no more than its `NextSequence`")
	stated(godoc, "delivery.go", "the position is past the one it holds and no more than its NextSequence")

	// The grid of slow readers.
	cell := deliveryDrainCellRuns()
	runs := len(deliveryDrainPaths) * len(deliveryDrainMultiples) * cell
	if len(deliveryDrainPaths) != 3 {
		t.Fatal("the sentences below are written for three paths")
	}
	stated(readme, "README.md", fmt.Sprintf("the reader stopped once for 2, 20 and 90 seconds, %d runs in each of three sets of seeds", runs))
	stated(godoc, "delivery.go", fmt.Sprintf("once for 2, 20 and 90 seconds, on three paths, %d runs in each of three sets of seeds", runs))
	stated(readme, "README.md", fmt.Sprintf("a reader of twice the messages on the first path had its queue back in 0 or 1 of %d runs.", cell))
	data, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, found := strings.Cut(string(data), "| Reader, in messages a second offered |")
	if !found {
		t.Fatal("README.md has no table of slow readers")
	}
	table, _, _ = strings.Cut(table, "\n\n")
	counted := 0
	for _, field := range strings.Split(table, "|") {
		words := strings.Fields(field)
		for i := 0; i+1 < len(words); i++ {
			if words[i] != "of" {
				continue
			}
			counted++
			if n, err := strconv.Atoi(words[i+1]); err != nil || n != cell {
				t.Errorf("a cell of the README's table of slow readers reads %q: want runs counted of %d, the runs of one reader on one path", strings.TrimSpace(field), cell)
			}
		}
	}
	if counted == 0 {
		t.Fatal("the README's table of slow readers counts no runs")
	}
}

// The documents state the figures of the two tables, in the words they use
// for them: the README in its two tables and the sentence after the second,
// and the documentation of DeliveryUnacknowledged and of Delivery in
// sentences. A sentence that is reworded has to be reworded here as well;
// a figure that is changed in a document alone, or in a table alone, fails.
func TestDeliveryDocumentsStateTheMeasuredFigures(t *testing.T) {
	if deliveryCutRuns != 8 || len(deliveryCutFigures) != 3 {
		t.Fatal("the sentences below are written for eight runs of three lengths of cut")
	}
	readme, godoc := foldedDocument(t, "README.md"), foldedDocument(t, "delivery.go")
	stated := func(document, name, sentence string) {
		t.Helper()
		if !strings.Contains(document, sentence) {
			t.Errorf("%s does not state: %s", name, sentence)
		}
	}

	// The rate and the backlog.
	clean, short, lossy, rough := perSecond(deliveryRates.clean), perSecond(deliveryRates.short), perSecond(deliveryRates.lossy), perSecond(deliveryRates.rough)
	stated(godoc, "delivery.go", fmt.Sprintf("over two minutes, three runs in each of three sets of seeds: %s messages a second on a path that loses nothing and delays by 10 to 50 ms, %s a second with a delay of 1 ms, %s a second on a path that loses a tenth of the frames and delays them by 10 to 250 ms, and %s a second on one that loses a fifth and delays them by 10 to 400 ms.", clean, short, lossy, rough))
	stated(readme, "README.md", fmt.Sprintf("over two minutes, three runs in each of three sets of seeds: %s messages a second on a path that loses nothing and delays by 10 to 50 ms; %s a second with a delay of 1 ms; %s a second on a path that loses a tenth of the frames and delays them by 10 to 250 ms; %s a second on one that loses a fifth and delays them by 10 to 400 ms.", clean, short, lossy, rough))
	stated(foldedDocument(t, "doc.go"), "doc.go", fmt.Sprintf("%s messages a second measured on a path that loses nothing and delays by 10 to 50 ms", clean))
	drained := fmt.Sprintf("drained, one run in each set, in %s on the first of these paths, in %s on the one that loses a tenth, and in %s on the one that loses a fifth",
		minutesRange(deliveryBacklogs.clean), minutesRange(deliveryBacklogs.lossy), minutesRange(deliveryBacklogs.rough))
	stated(godoc, "delivery.go", drained)
	stated(readme, "README.md", drained)

	// A stall whose Ticks are late, and a Tick before the queue.
	if len(deliveryLateTickReports) != 5 || deliveryLateTickReports[0].late != 0 || deliveryLateTickReports[2].late != 251*time.Millisecond ||
		deliveryLateTickReports[3].late != 5*time.Second || deliveryLateTickReports[4].late != 31*time.Second {
		t.Fatal("the sentences below are written for Ticks on time and 251 ms, 5 s and 31 s late, in that order after the second row of deliveryLateTickReports")
	}
	late := deliveryLateTickReports
	stated(godoc, "delivery.go", fmt.Sprintf("%d reports with Ticks on time, %d with Ticks 251 ms late, %d with 5 s and %d with 31 s", late[0].reports, late[2].reports, late[3].reports, late[4].reports))
	stated(readme, "README.md", fmt.Sprintf("%d reports with `Tick`s on time, %d with `Tick`s 251 ms late, %d with 5 s and %d with 31 s", late[0].reports, late[2].reports, late[3].reports, late[4].reports))
	stated(godoc, "delivery.go", fmt.Sprintf("the pair ended on another channel in %d of the 36, against %d with the whole queue passed before Tick", deliveryTickBeforeQueueReplaced, deliveryQueueBeforeTickReplaced))
	stated(readme, "README.md", fmt.Sprintf("the pair ended on another channel in %d of the 36, against %d with the whole queue passed before `Tick`", deliveryTickBeforeQueueReplaced, deliveryQueueBeforeTickReplaced))

	// A cut.
	wait := secondsRange(deliveryCutWaitFirstEven)
	stated(godoc, "delivery.go", "eight runs of each length in each of three sets of seeds: the ends that waited performed no handshake from the start of the cut, kept their channel in every run, and were handed the first message within "+wait+" seconds of the path's return")
	stated(readme, "README.md", "eight runs of each length in each of three sets of seeds")
	// The same over cuts of other lengths: the wait the time depends on, the
	// runs, the path's delay and the figure.
	if deliveryBackoffCap != 4 {
		t.Fatal("the sentences below are written for a longest wait of sixteen intervals")
	}
	delay := fmt.Sprintf("%d to %d ms", deliveryCutPath.MinDelay.Milliseconds(), deliveryCutPath.MaxDelay.Milliseconds())
	stated(godoc, "delivery.go", "sent again once every sixteen ResendIntervals, "+seconds(deliveryCutResendWait)+" seconds with the default")
	stated(readme, "README.md", "sent again once every sixteen `ResendInterval`s, "+seconds(deliveryCutResendWait)+" seconds with the default")
	stated(godoc, "delivery.go", fmt.Sprintf("with nothing to %s seconds added in steps of a quarter of a second", seconds(deliveryCutResendWait)))
	stated(readme, "README.md", fmt.Sprintf("with nothing to %s seconds added in steps of a quarter of a second", seconds(deliveryCutResendWait)))
	stated(godoc, "delivery.go", fmt.Sprintf("%d runs in each of three sets of seeds on a path that delays by %s: no handshake, the channel kept in every run, and the first message within %s seconds of the path's return",
		deliveryCutSweepRuns, delay, secondsRange(deliveryCutWaitFirst)))
	stated(readme, "README.md", fmt.Sprintf("%d runs in each of three sets of seeds on a path that delays by %s: no handshake, the channel kept in every run, and the first message within %s s of the path's return",
		deliveryCutSweepRuns, delay, secondsRange(deliveryCutWaitFirst)))
	// The lengths the table has, cut toward the first end as well; paths
	// that lose more; and other intervals.
	stated(godoc, "delivery.go", fmt.Sprintf("cut toward the first end as well, the latest run of the same lengths took %s seconds in the runs below", secondsRange(deliveryCutWaitFirstEvenAll)))
	stated(readme, "README.md", fmt.Sprintf("cut toward the first end as well, the latest run of the same lengths took %s s in the runs below", secondsRange(deliveryCutWaitFirstEvenAll)))
	stated(godoc, "delivery.go", fmt.Sprintf("in steps of 50 ms, toward either end and of both directions, %d runs in each set: no handshake, the channel kept in every run, and the first message within %s seconds of the path's return.",
		deliveryCutLoss.runs, secondsRange(deliveryCutLoss.first)))
	stated(readme, "README.md", fmt.Sprintf("in steps of 50 ms, %d runs in each set, the first message came within %s s.",
		deliveryCutLoss.runs, secondsRange(deliveryCutLoss.first)))
	// Sixteen intervals plus the path's longest delay each way: no bound
	// under loss, which the path that loses six tenths shows, and a bound on
	// a path that loses nothing after its return.
	bound := seconds(deliveryCutResendWait + 2*deliveryCutPath.MaxDelay)
	if deliveryCutHeavyLoss.loss != 0.6 {
		t.Fatal("the sentences below are written for a path that loses six tenths")
	}
	stated(godoc, "delivery.go", fmt.Sprintf("On a path that loses six tenths from its return on, %d runs in each set, it came within %s seconds, and later than %s seconds in %s runs.",
		deliveryCutHeavyLoss.runs, secondsRange(deliveryCutHeavyLoss.first), bound, countRange(deliveryCutHeavyLoss.over)))
	stated(readme, "README.md", fmt.Sprintf("On a path that loses six tenths from its return on, %d runs in each set, it came within %s s, and later than %s s in %s runs.",
		deliveryCutHeavyLoss.runs, secondsRange(deliveryCutHeavyLoss.first), bound, countRange(deliveryCutHeavyLoss.over)))
	stated(godoc, "delivery.go", "The "+bound+" seconds are sixteen times ResendInterval plus the path's longest delay each way, and on a path that loses nothing after its return that is a bound, for ends that both hold a message sealed and unacknowledged when the path returns.")
	stated(readme, "README.md", "The "+bound+" s are sixteen times `ResendInterval` plus the path's longest delay each way, and on a path that loses nothing after its return that is a bound, for ends that both hold a message sealed and unacknowledged when the path returns:")
	stated(godoc, "delivery.go", fmt.Sprintf("with a ResendInterval of 100 ms, of 250 ms and of 1 s, %d runs in each set: every run within sixteen times its interval plus the delays, and the first message within %s seconds with the default interval",
		deliveryCutClean.runs, secondsRange(deliveryCutClean.first)))
	stated(readme, "README.md", fmt.Sprintf("with a `ResendInterval` of 100 ms, of 250 ms and of 1 s, %d runs in each set: every run within sixteen times its interval plus the delays, and the first message within %s s with the default interval",
		deliveryCutClean.runs, secondsRange(deliveryCutClean.first)))
	stated(godoc, "delivery.go", fmt.Sprintf("%d runs of each in each set, the first message came within %s seconds with a ResendInterval of 100 ms and within %s seconds with one of 1 s",
		deliveryCutScale.runs, secondsRange(deliveryCutScale.fast), secondsRange(deliveryCutScale.slow)))
	stated(readme, "README.md", fmt.Sprintf("%d runs of each in each set, the first message came within %s s with a `ResendInterval` of 100 ms and within %s s with one of 1 s",
		deliveryCutScale.runs, secondsRange(deliveryCutScale.fast), secondsRange(deliveryCutScale.slow)))
	m, x, h := deliveryCutFigures[0], deliveryCutFigures[1], deliveryCutFigures[2]
	replaced := func(f deliveryCutFigure) string {
		return countRange([2]int{deliveryCutRuns - f.kept[1], deliveryCutRuns - f.kept[0]})
	}
	stated(godoc, "delivery.go", fmt.Sprintf(
		"performed %s handshakes a run through a cut of a minute, %s through ten minutes and %s through an hour, ended on another channel in %s, %s and %s of the eight runs, and were handed the first message within %s, %s and %s seconds, against %s, %s and %s for the ends that waited.",
		countRange(m.handshakes), countRange(x.handshakes), countRange(h.handshakes),
		replaced(m), replaced(x), replaced(h),
		secondsRange(m.first), secondsRange(x.first), secondsRange(h.first),
		secondsRange(m.wait), secondsRange(x.wait), secondsRange(h.wait)))
	latest := time.Duration(0)
	for i, length := range []string{"1 minute", "10 minutes", "1 hour"} {
		f := deliveryCutFigures[i]
		latest = max(latest, f.wait[1])
		if f.wait[1] > deliveryCutWaitFirstEven[1] {
			t.Errorf("the ends that waited through a cut of %s were handed the first message within %v, and deliveryCutWaitFirstEven states %v as the latest of the three lengths", length, f.wait, deliveryCutWaitFirstEven)
		}
		stated(readme, "README.md", fmt.Sprintf("| %s | wait | 0 | %d of %d | %s s |", length, deliveryCutRuns, deliveryCutRuns, secondsRange(f.wait)))
		stated(readme, "README.md", fmt.Sprintf("| %s | probe at every report | %s | %s of %d | %s s |", length, countRange(f.handshakes), countRange(f.kept), deliveryCutRuns, secondsRange(f.first)))
	}
	if latest != deliveryCutWaitFirstEven[1] {
		t.Errorf("the rows of deliveryCutFigures have %v as the latest of the ends that waited, and deliveryCutWaitFirstEven states %v", latest, deliveryCutWaitFirstEven[1])
	}
	never := fmt.Sprintf("the frame went out %s times, and the end's Delivery sent %s frames where the traffic by itself takes 3,000",

		thousandsRange(deliveryNeverArrives.sends), thousandsRange(deliveryNeverArrives.frames))
	stated(godoc, "delivery.go", never)

	// An idle hour.
	unknown := deliveryIdleFigures["unknown tag 1/s"]
	held3 := deliveryIdleFigures["unknown tag 1/s, genuine frames held 3.5 s"]
	held7 := deliveryIdleFigures["unknown tag 1/s, genuine frames held 7.2 s"]
	probing := deliveryIdleFigures["applications probe, genuine frames held 7.2 s"]
	if len(deliveryIdleFigures) != 4 || unknown.drawn[0] == 0 || held3.drawn[0] == 0 || held7.drawn[0] == 0 || probing.drawn[0] == 0 {
		t.Fatal("the sentences below are written for four rows of deliveryIdleFigures, by their names")
	}
	stated(godoc, "delivery.go", fmt.Sprintf(
		"Measured per end over an idle hour: with frames under an unknown tag at one a second, %s sequence numbers, %s of them the Link's records and %s the Delivery's; with every genuine frame held 3.5 seconds as well, %s, of them %s and %s; held 7.2 seconds, %s, of them %s and %s; and with no such frame, a hold of 7.2 seconds and applications that probe after ten seconds of silence, %s, of them %s and %s.",
		span(unknown.drawn), span(unknown.link), span(unknown.sealed),
		span(held3.drawn), span(held3.link), span(held3.sealed),
		span(held7.drawn), span(held7.link), span(held7.sealed),
		span(probing.drawn), span(probing.link), span(probing.sealed)))
	for schedule, f := range map[string]deliveryIdleFigure{
		"frames under an unknown tag, one a second":                                                   unknown,
		"the same, every genuine frame held 3.5 s":                                                    held3,
		"the same, every genuine frame held 7.2 s":                                                    held7,
		"no such frame, genuine frames held 7.2 s, applications probing after ten seconds of silence": probing,
	} {
		stated(readme, "README.md", fmt.Sprintf("| %s | %s | %s | %s |", schedule, span(f.drawn), span(f.link), span(f.sealed)))
	}
	// One record of the Delivery for so many of the Link's, at the least
	// and at the most over the rows and their ends, each rounded.
	least, most := math.Inf(1), 0.0
	for _, f := range deliveryIdleFigures {
		for end := range 2 {
			ratio := float64(f.link[end]) / float64(f.sealed[end])
			least, most = min(least, ratio), max(most, ratio)
		}
	}
	ratio := fmt.Sprintf("for every %.0f to %.0f of the Link's", math.Round(least), math.Round(most))
	stated(godoc, "delivery.go", "one record of the Delivery's "+ratio)
	stated(readme, "README.md", "one record of the `Delivery` "+ratio)

	// Deliveries lost at the two ends in turn.
	lp := deliveryLostInTurnPath
	if lp.Loss != 0.10 || lp.Dup != 0.30 {
		t.Fatal("the sentences below are written for a path that loses a tenth and duplicates three tenths")
	}
	turn := deliveryLostInTurn
	if turn.runs != 2*2*int(turn.longest/turn.step) {
		t.Fatalf("deliveryLostInTurn states %d runs, and its schedule has %d: two orders, two kinds of Link, a gap every %v up to %v",
			turn.runs, 2*2*int(turn.longest/turn.step), turn.step, turn.longest)
	}
	inTurn := func(delivery string) string {
		return fmt.Sprintf("Measured on a path that loses a tenth of the frames, duplicates three tenths and delays them by %d to %d ms, "+
			"with ten messages a second each way throughout: %s seconds of traffic, then one end made its new %s and the other made its own %s to %s seconds later in steps of %s s, "+
			"then %s seconds more of traffic; either end first, half the runs with a new Link at each loss and half over the Link in use, %d runs. Up to %d messages ",
			lp.MinDelay.Milliseconds(), lp.MaxDelay.Milliseconds(), seconds(turn.before), delivery, seconds(turn.step), seconds(turn.longest), seconds(turn.step),
			seconds(turn.after), turn.runs, turn.twice)
	}
	// The figure is set 0's alone (deliverySeedSet).
	oneSet := " The runs draw from one set of seeds; other seeds give other counts, higher ones as well."
	stated(readme, "README.md", inTurn("`Delivery`")+"a run were handed over twice, every one of them counted as `Unconfirmed` by its sender."+oneSet)
	stated(godoc, "delivery.go", inTurn("Delivery")+"were handed over twice in a run, every one of them among those an output of its sender counted as Unconfirmed."+oneSet)

	// Deliveries lost at the two ends at the same instant.
	stated(godoc, "delivery.go", fmt.Sprintf("Measured: none in %d such runs.", deliveryLostAtOnce.runs))
	stated(readme, "README.md", fmt.Sprintf("(none in %d such runs)", deliveryLostAtOnce.runs))

	// A path that reorders.
	fig := deliveryReorderingFigures
	if len(fig) != 11 || fig[0].interval != 0 || fig[3].interval != 0 || fig[4].interval != time.Second || fig[4].spread != 0 ||
		fig[8].spread != 500*time.Millisecond || fig[9].spread != time.Second || fig[10].spread != 2*time.Second {
		t.Fatal("the sentences below are written for four spreads with the default ResendInterval, then seven with one of 1 s from no spread to 2 s, the fifth of them 500 ms")
	}
	even := fig[4].frames
	for _, f := range fig[4:9] {
		if f.frames != even {
			t.Errorf("with a ResendInterval of 1 s and a spread of %v the figure is %s, and the documents state %s for every spread up to %v",
				f.spread, hundredthsRange(f.frames), hundredthsRange(even), fig[8].spread)
		}
	}
	r := func(i int) string { return hundredthsRange(fig[i].frames) }
	s := func(i int) string { return spreadText(fig[i].spread) }
	byDefault := fmt.Sprintf("with a spread of %s, %s with %s, %s with %s and %s with %s;", s(0), r(1), s(1), r(2), s(2), r(3), s(3))
	byOneSecond := fmt.Sprintf("%s, %s with %s and %s with %s.", s(8), r(9), s(9), r(10), s(10))
	if len(deliveryReorderingSeeds) != 8 {
		t.Fatal("the sentences below are written for eight seeds")
	}
	stated(readme, "README.md", "the lowest and the highest over eight seeds, an end sent "+r(0)+" frames for each message handed over "+byDefault+
		" with a `ResendInterval` of 1 s, "+hundredthsRange(even)+" up to "+byOneSecond+" Other seeds can give figures outside these ranges.")
	stated(godoc, "delivery.go", "the lowest and the highest over eight seeds: with the default ResendInterval an end sent "+r(0)+" frames for each message its peer was handed "+byDefault+
		" with a ResendInterval of 1 s, "+hundredthsRange(even)+" up to a spread of "+byOneSecond+" Other seeds can give figures outside these ranges.")
	// The rule measured against another over the first two seeds.
	stated(godoc, "delivery.go", fmt.Sprintf("over the first two of those seeds, 2.04 to 2.35 and 4.40 to 5.13 frames a message with spreads of %s and %s, against %s and %s;",
		strings.TrimSuffix(s(2), " s"), s(3), hundredthsRange(fig[2].two), hundredthsRange(fig[3].two)))
}
