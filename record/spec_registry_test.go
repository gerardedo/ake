// SPDX-License-Identifier: Apache-2.0

package record

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// specRegistrySection returns the text under one heading of the registry
// appendix of SPEC.md, up to the next heading.
func specRegistrySection(t *testing.T, heading string) string {
	t.Helper()
	spec, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	_, registry, found := strings.Cut(string(spec), "\n## Appendix A. Registry\n")
	if !found {
		t.Fatal("SPEC.md has no registry appendix")
	}
	_, section, found := strings.Cut(registry, "\n### "+heading+"\n")
	if !found {
		t.Fatalf("the registry has no section %q", heading)
	}
	if next := strings.Index(section, "\n## "); next >= 0 {
		section = section[:next]
	}
	if next := strings.Index(section, "\n### "); next >= 0 {
		section = section[:next]
	}
	return section
}

// specRegistryTable returns the rows of the table in a section of the
// registry, the first column of each mapped to the second.
func specRegistryTable(t *testing.T, heading string) map[string]string {
	t.Helper()
	rows := map[string]string{}
	for _, line := range strings.Split(specRegistrySection(t, heading), "\n") {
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

// The sizes, limits and timers that the registry of the specification states
// and this package holds as constants are those constants: one that changes
// in the code changes in the specification with it. A value is read from its
// row by a pattern, so a row that is reworded fails here until the pattern
// follows it.
func TestRegistrySizesAndTimersAreTheConstants(t *testing.T) {
	digest := LinkOptions{}.Digest()
	wideAAD, narrowAAD := aadBoundShorts()
	type row struct {
		name    string
		pattern string
		want    []int
	}
	for heading, rows := range map[string][]row{
		"Sizes and limits": {
			{"a Channel record", `^its plaintext and (\d+) bytes: the (\d+)-byte header, the (\d+)-byte IV and the (\d+)-byte tag$`, []int{recordOverhead, HeaderSize, recordIVSize, recordTagSize}},
			// The bounds of recordAADBounds, as 2^32 and 2^31 less a number.
			{"a Channel record's associated data", `^at most 2\^(\d+) - (\d+) bytes, 2\^(\d+) - (\d+) where lengths are (\d+)-bit$`, []int{32, wideAAD[0], 31, narrowAAD[0], 32}},
			{"a Driver's `ChannelAAD`", `^at most 2\^(\d+) - (\d+) bytes, 2\^(\d+) - (\d+) where lengths are (\d+)-bit$`, []int{32, wideAAD[1], 31, narrowAAD[1], 32}},
			{"a Link's `ChannelAAD`", `^at most 2\^(\d+) - (\d+) bytes, 2\^(\d+) - (\d+) where lengths are (\d+)-bit$`, []int{32, wideAAD[2], 31, narrowAAD[2], 32}},
			{"rekey confirmation and reply", `^(\d+) bytes$`, []int{RekeyConfirmationSize}},
			{"rekey candidates a responder holds", `^at most (\d+)$`, []int{maxRekeyCandidates}},
			// The in-band rekey: its two messages, their frames, and the
			// bounds a Driver and a Link put on it.
			{"the core of an in-band offer or answer", `^(\d+) bytes$`, []int{inbandCoreSize}},
			{"the signature of an in-band offer or answer", `^(\d+) bytes$`, []int{inbandSignedBodySize - inbandCoreSize}},
			{"in-band offer, in-band answer", `^(\d+) bytes each: the core, the signature and the (\d+)-byte admission tag$`, []int{InbandOfferSize, InbandOfferSize - inbandSignedBodySize}},
			{"a Driver in-band frame", `^(\d+) bytes: `, []int{inbandDriverFrameSize}},
			{"a Link in-band frame", `^(\d+) bytes: the channel tag and the Driver's (\d+)-byte in-band frame$`, []int{inbandLinkFrameSize, inbandDriverFrameSize}},
			{"rekeys aborted in a row, with an in-band signer", `^(\d+), of either kind`, []int{maxConsecutiveAborts}},
			{"replaced channels a Link keeps for receiving, with an in-band signer", `^at most (\d+)$`, []int{maxLinkCandidates}},
			{"replay window", `^default (\d+), at most (\d+)$`, []int{DefaultReplayWindow, MaxReplayWindow}},
			{"`MaxSkip`", `^default the smaller of the replay window and (\d+)\b`, []int{DefaultReplayWindow}},
			{"`RekeyGrace`", `^default (\d+), at most (\d+)$`, []int{DefaultRekeyGrace, MaxReplayWindow}},
			{"channel tag", `^(\d+) bytes$`, []int{ChannelTagSize}},
			{"salt, echo nonce", `^(\d+) bytes each$`, []int{linkSaltSize}},
			{"salt, echo nonce", `^(\d+) bytes each$`, []int{linkNonceSize}},
			{"refusal code", `^(\d+) bytes$`, []int{linkRefusalMACSize}},
			{"options digest", `^(\d+) bytes$`, []int{len(digest[:])}},
			{"channel candidates a Link holds", `^at most (\d+)$`, []int{maxLinkCandidates}},
			// A Link holds as many unopened handshakes as candidates.
			{"accepted handshakes a Link holds unopened", "^at most (\\d+), each for `T`$", []int{maxLinkCandidates}},
			{"handshake digests a Link remembers", `^at most (\d+)$`, []int{maxLinkDigests}},
			// The three sources of what a party on the path draws are the
			// figures the tests of that party hold it to (linkFigures), and
			// they are stated for the rekey timeout those tests run with.
			// The row states a sum that no schedule tried exceeds, and not
			// a bound.
			{
				"handshakes a party on the path draws from one Link endpoint in `1000 T`",
				"^the sum of three sources, which no schedule tried exceeds, measured with `T = (\\d+) r`: about (\\d+) by the request step and the confirmation step, (\\d+) by the probe step and (\\d+) by requests brought forward$",
				[]int{int(linkTimeout / linkResend), partyLadder, partyProbes, partyForward},
			},
		},
		"Timers": {
			{"eviction of the oldest candidate from a full table", "^once it is `T / (\\d+)` old$", []int{linkEvictDivisor}},
			{"handshakes admitted", "^at most (\\d+) per `T / (\\d+)`$", []int{maxLinkAdmissions, linkEvictDivisor}},
			{"request step", "doubling with each request to `(\\d+) T`", []int{linkBackoffCap}},
			// The time that takes one halving off the step is its ceiling.
			{"request step", "halved, down to its start, once for every `(\\d+) T`", []int{linkBackoffCap}},
			{"confirmation step", "doubling to `(\\d+) T`$", []int{linkBackoffCap}},
			{"confirmation step", "halved once for every `(\\d+) T`", []int{linkBackoffCap}},
			{"probe step", "doubling to `(\\d+) T`$", []int{linkBackoffCap}},
			{"probe step", "halved once for every `(\\d+) T` since the probe that failed before", []int{linkBackoffCap}},
			{"the request after a refusal", "^`(\\d+) T` after the refusal, with the request step put at `(\\d+) T`; a later time that stood is kept$", []int{linkBackoffCap, linkBackoffCap}},
			{"a hint's request without a channel", "^at most one per `(\\d+) T`$", []int{linkBackoffCap}},
			// A record refused as too far ahead draws on the hint's
			// allowance, in a seek as old as that allowance is long, and
			// holds the next seek of a failed probe back as long again.
			{"a request brought forward by a record refused as too far ahead", "^at most one per `(\\d+) T`, .* that has lasted `(\\d+) T`$", []int{linkBackoffCap, linkBackoffCap}},
			{"the first request of a seek that a failed probe begins", "no earlier than `(\\d+) T` after a record refused as too far ahead", []int{linkBackoffCap}},
		},
	} {
		table := specRegistryTable(t, heading)
		for _, r := range rows {
			value, found := table[r.name]
			if !found {
				t.Errorf("%s: the registry has no row %q", heading, r.name)
				continue
			}
			match := regexp.MustCompile(r.pattern).FindStringSubmatch(value)
			if match == nil {
				t.Errorf("%s, row %q: the value %q does not have the form %s", heading, r.name, value, r.pattern)
				continue
			}
			for i, want := range r.want {
				if got, err := strconv.Atoi(match[i+1]); err != nil || got != want {
					t.Errorf("%s, row %q says %s, the implementation has %d", heading, r.name, match[i+1], want)
				}
			}
		}
	}

	// The bounds on the rekey timeout are stated above the timer table.
	bounds := regexp.MustCompile("`(\\d+) r <= T <= (\\d+) r`").FindStringSubmatch(specRegistrySection(t, "Timers"))
	if bounds == nil {
		t.Fatal("the timers section does not state the bounds on the rekey timeout")
	}
	if low, _ := strconv.Atoi(bounds[1]); low != minLinkTimeoutRatio {
		t.Errorf("the registry says T is at least %s r, the implementation has %d", bounds[1], minLinkTimeoutRatio)
	}
	if high, _ := strconv.Atoi(bounds[2]); high != maxLinkTimeoutRatio {
		t.Errorf("the registry says T is at most %s r, the implementation has %d", bounds[2], maxLinkTimeoutRatio)
	}
}

// The registry states the shares of MaxSkip that bound a Link's unanswered
// echoes in words, and they are the shares the implementation holds as
// constants: the half past which no echo is sealed, the quarter below which
// one is resent, and the three eighths below which every probe seals one,
// each wherever the row names it. The time for which an attempt's echoes are
// past what the peer opened is the life of a confirmation, as the timer
// table states it.
func TestRegistryEchoSharesAreTheConstants(t *testing.T) {
	const row = "echoes a Link leaves unanswered on a channel, in one sending epoch"
	value, found := specRegistryTable(t, "Sizes and limits")[row]
	if !found {
		t.Fatalf("Sizes and limits: the registry has no row %q", row)
	}
	// The fractions the registry has a word for.
	words := map[[2]int]string{{1, 2}: "half", {1, 4}: "quarter", {3, 8}: "three eighths"}
	share := func(what string, numerator, denominator int) string {
		t.Helper()
		word, found := words[[2]int{numerator, denominator}]
		if !found {
			t.Fatalf("%s is %d/%d of MaxSkip, and this test has no word for that fraction", what, numerator, denominator)
		}
		return word
	}
	limit := share("the limit on unanswered echoes", 1, linkEchoLimitShare)
	resend := share("the share below which an echo is resent", 1, linkEchoResendShare)
	probe := share("the share below which every probe seals an echo", linkEchoProbeEighths, 8)
	const form = "^at most ([a-z ]+) of `MaxSkip`: resent only below a ([a-z ]+), and a running probe's once more past it when a record of the peer's opens, one for each probe below ([a-z ]+), " +
		"then one for each probe that follows a record of the peer's; .* stay counted toward the ([a-z ]+) and the ([a-z ]+), " +
		"and not toward the ([a-z ]+); .* past what the peer opened for `T / (\\d+)` at most$"
	match := regexp.MustCompile(form).FindStringSubmatch(value)
	if match == nil {
		t.Fatalf("Sizes and limits, row %q: the value %q does not have the form %s", row, value, form)
	}
	for i, want := range []string{limit, resend, probe, probe, limit, resend} {
		if got := match[i+1]; got != want {
			t.Errorf("Sizes and limits, row %q: share %d of the row reads %q, the implementation has %q", row, i+1, got, want)
		}
	}
	life := specRegistryTable(t, "Timers")["a confirmation, a probe"]
	if want := "`T / " + match[7] + "`"; life != want {
		t.Errorf("Sizes and limits, row %q says an attempt's echoes are ahead for %s at most; the timer table gives a confirmation %s", row, want, life)
	}
}

// The registry's label table describes each label that this package defines
// by what it separates and names the section that defines it: a description
// that moves to another label's row, or a section that changes, fails here
// until the table and this list agree again.
func TestRegistryDescribesTheLabelsOfThisPackage(t *testing.T) {
	type cells struct{ separates, section string }
	table := map[string]cells{}
	for _, line := range strings.Split(specRegistrySection(t, "Labels"), "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		row := strings.Split(strings.Trim(line, "|"), "|")
		if len(row) != 3 {
			t.Fatalf("label table: row with %d columns: %q", len(row), line)
		}
		table[strings.Trim(strings.TrimSpace(row[0]), "`")] = cells{strings.TrimSpace(row[1]), strings.TrimSpace(row[2])}
	}
	for label, want := range map[string]cells{
		rekeyChainLabel:       {"the initial rekey secret", "section 10"},
		i2rLabel:              {"a record epoch's initiator-to-responder chain", "section 10"},
		r2iLabel:              {"a record epoch's responder-to-initiator chain", "section 10"},
		messageLabel:          {"a record's message key", "section 10"},
		nextLabel:             {"the next chain key", "section 10"},
		aadLabel:              {"a record's effective associated data", "section 10"},
		rekeyContextLabel:     {"the public context of a rekey", "section 11"},
		rekeyCQLabel:          {"the carried secret's commitment", "section 11"},
		rekeyCHLabel:          {"the rekey input's commitment", "section 11"},
		rekeyTQLabel:          {"the carried secret's share", "section 11"},
		rekeyTHLabel:          {"the rekey input's share", "section 11"},
		rekeyERLabel:          {"the next epoch root", "section 11"},
		rekeyRSLabel:          {"the next rekey secret", "section 11"},
		rekeySXLabel:          {"a rekey's public HMAC after the shares", "section 11"},
		rekeyConfirmLabel:     {"a rekey confirmation's tag", "section 11"},
		channelInstanceLabel:  {"a channel's instance identifier", "section 11"},
		driverAADLabel:        {"the associated data of a Driver's records", "section 12"},
		handshakePurposeLabel: {"the 1-byte purpose record", "section 12"},
		linkSaltedRootLabel:   {"the channel root under the responder's salt", "section 13"},
		linkOptionsLabel:      {"the options digest, and a Link's record associated data", "section 13"},
		linkPurposeLabel:      {"the 57-byte purpose record", "section 13"},
		linkRefusalMACLabel:   {"the refusal code", "section 13"},
	} {
		got, found := table[label]
		if !found {
			t.Errorf("the label table has no row for %s", label)
			continue
		}
		if got != want {
			t.Errorf("the label table says %s separates %q and is defined in %q; it separates %q and is defined in %q", label, got.separates, got.section, want.separates, want.section)
		}
	}
}

// registryFraction returns whole divided by a number read from the registry.
func registryFraction[D ~int64](whole D, divisor int) D { return whole / D(divisor) }

// A confirmation and a probe last the fraction of the rekey timeout that the
// registry's timer table states, to the nanosecond: each is still running
// one nanosecond before that time has passed since it started, and has
// failed once it has passed. The implementation holds no constant for the
// fraction, so the row is held against what a Link does.
func TestRegistryConfirmationAndProbeLifeIsWhatALinkDoes(t *testing.T) {
	const row = "a confirmation, a probe"
	value, found := specRegistryTable(t, "Timers")[row]
	if !found {
		t.Fatalf("Timers: the registry has no row %q", row)
	}
	match := regexp.MustCompile("^`T / (\\d+)`$").FindStringSubmatch(value)
	if match == nil {
		t.Fatalf("Timers, row %q: the value %q does not have the form `T / n`", row, value)
	}
	divisor, err := strconv.Atoi(match[1])
	if err != nil || divisor < 1 {
		t.Fatalf("Timers, row %q: %q is not a divisor", row, match[1])
	}
	life := registryFraction(linkTimeout, divisor)
	// One nanosecond, the unit of the clock a Link is given.
	instant := life - (life - 1)

	// A probe that nobody answers.
	n := upLinkSim(t)
	n.fate = loseEverything
	started := n.now
	out, err := n.a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(n.a, out)
	n.now = started.Add(life - instant)
	n.tick(n.a)
	if s := n.a.l.Status(); !s.Probing {
		t.Errorf("the registry says a probe lasts %s, and one ended earlier: %s", value, statusString(s))
	}
	n.now = started.Add(life)
	n.tick(n.a)
	if s := n.a.l.Status(); s.Probing || n.a.count(LinkStalled) != 1 {
		t.Errorf("the registry says a probe lasts %s, and one is still running after it: %s; events %v", value, statusString(s), n.a.events)
	}

	// A responder's confirmation that the initiator never answers.
	n = newLinkSim(t)
	n.b.canInitiate = false
	held := n.capture()
	n.start()
	n.arrive(take(t, held, "handshake", handshakeFrom(n.a)))
	n.arrive(take(t, held, "answer", answerFrom(n.b)))
	n.arrive(take(t, held, "echo", recordFrom(n.a)))
	l := n.b.l
	if s := l.Status(); !s.Up || !s.Confirming {
		t.Fatalf("responder after the echo: %s", statusString(s))
	}
	n.now = linkStart.Add(life - instant)
	n.tick(n.b)
	if s := l.Status(); !s.Up || !s.Confirming {
		t.Errorf("the registry says a confirmation lasts %s, and one ended earlier: %s", value, statusString(s))
	}
	n.now = linkStart.Add(life)
	n.tick(n.b)
	if s := l.Status(); s.Up || s.Confirming || n.b.count(LinkDown) != 1 {
		t.Errorf("the registry says a confirmation lasts %s, and one is still running after it: %s; events %v", value, statusString(s), n.b.events)
	}
}
