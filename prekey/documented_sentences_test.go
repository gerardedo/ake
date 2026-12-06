// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

// foldedComments returns the comments of a Go file of this package as one
// line of text, so that a sentence is found however it is wrapped.
func foldedComments(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var comment []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, found := strings.CutPrefix(strings.TrimSpace(line), "//"); found {
			comment = append(comment, rest)
		}
	}
	return strings.Join(strings.Fields(strings.Join(comment, "\n")), " ")
}

// documentedErrors are the errors a sentence of the documentation may name.
var documentedErrors = map[string]error{
	"ErrRestoreState": ErrRestoreState, "ErrEpochFuture": ErrEpochFuture, "ErrEpochRollback": ErrEpochRollback,
	"ErrInvalidState": ErrInvalidState, "ErrBusy": ErrBusy, "ErrClosed": ErrClosed,
	"ake.ErrZeroed": ake.ErrZeroed, "ake.ErrUsage": ake.ErrUsage,
}

// matchesExactly reports whether err matches every error of want and none of
// the other errors the documentation may name.
func matchesExactly(err error, want ...string) bool {
	for name, sentinel := range documentedErrors {
		wanted := false
		for _, w := range want {
			wanted = wanted || w == name
		}
		if errors.Is(err, sentinel) != wanted {
			return false
		}
	}
	return true
}

// The documentation of RestoreManager and of NewManager says what a signed
// prekey that was scrubbed with Zero is answered with: the checks of the
// state's Context and PartyID, of the published id and of the clock alone
// run before the key of Current is used, in that order, so a state whose
// Context and PartyID no signed prekey can carry, and one whose
// PublishedID does not name Current, are inconsistent restored state, also
// for a Current too far ahead of the clock, and one too far ahead of the
// clock matches ErrRestoreState and ErrEpochFuture; the floor check, the
// check of Current's context and party against the state's and the checks
// of Previous run after the key is used, so any other, a Current older
// than the floor or of another context than the state's and a Previous of
// another context, party or later timestamp among them, is ake.ErrZeroed
// and not restored state. The errors expected here are the ones the
// sentences name.
func TestRestoreOfAScrubbedSignedPreKeyReturnsWhatTheDocumentationSays(t *testing.T) {
	text := foldedComments(t, "manager.go")
	names := func(pattern string) [][]string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("manager.go has no sentence of the form %s", pattern)
		}
		var sets [][]string
		for _, group := range found[1:] {
			sets = append(sets, regexp.MustCompile(`(?:ake\.)?Err\w+`).FindAllString(group, -1))
		}
		return sets
	}
	// Each group is the errors a clause says the error matches; the ones it
	// says the error does not match are checked by matchesExactly.
	restore := names(`Three checks alone run before the key of Current is used: that the Context and PartyID of the state, ` +
		`when it gives either, are given together and are ones ake\.Identity\.NewSignedPreKey takes, that PublishedID names Current, ` +
		`and that the timestamp of Current is not more than MaxEpochFutureSkew ahead of the clock\. ` +
		`A scrubbed Current in a state that fails the first or the second returns an error matching (ErrRestoreState) and not ake\.ErrZeroed, ` +
		`and one that fails the third an error matching (ErrRestoreState and ErrEpochFuture) and not ake\.ErrZeroed\. ` +
		`The check of Current against TimestampFloor, the check of its context and party against those of the state, ` +
		`and the checks of Previous, run after the key they compare is used, ` +
		`so any other scrubbed Current, one older than TimestampFloor among them, and a scrubbed Previous beside a Current that passed its checks, ` +
		`return an error that matches (ake\.ErrZeroed), names the epoch and does not match ErrRestoreState`)
	initial := names(`An initial that was scrubbed with Zero keeps its timestamp: one more than MaxEpochFutureSkew ahead of the clock returns ` +
		`an error matching (ErrRestoreState and ErrEpochFuture) and not ake\.ErrZeroed, ` +
		`and any other scrubbed initial returns (ake\.ErrZeroed) in an error that does not match ErrRestoreState`)

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	now := testEpochBase.Add(time.Hour)
	clock := WithClock(func() time.Time { return now })
	keyOf := func(context, party string, at time.Time, scrub bool) *ake.SignedPreKeyPair {
		t.Helper()
		spk, err := owner.NewSignedPreKey(ake.SignParams{Context: context, PartyID: party, Timestamp: at})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(spk.Zero)
		if scrub {
			spk.Zero()
		}
		return spk
	}
	key := func(at time.Time, scrub bool) *ake.SignedPreKeyPair {
		t.Helper()
		return keyOf("prekey-manager-test", "bob", at, scrub)
	}
	ahead := now.Add(MaxEpochFutureSkew + time.Second)
	other := key(now, false)
	for _, c := range []struct {
		name  string
		state RestoreState
		want  []string
		words string
	}{
		{"a scrubbed Current in a state that gives a Context and no PartyID", func() RestoreState {
			spk := key(now, true)
			return RestoreState{Current: spk, PublishedID: spk.ID(), Context: "prekey-manager-test"}
		}(), restore[0], "stored context and party"},
		{"a scrubbed Current ahead of the clock in a state whose Context is not valid UTF-8", func() RestoreState {
			spk := key(ahead, true)
			return RestoreState{Current: spk, PublishedID: other.ID(), Context: "prekey-\xff", PartyID: "bob"}
		}(), restore[0], "stored context and party"},
		{"a scrubbed Current of another context than the state's", func() RestoreState {
			spk := key(now, true)
			return RestoreState{Current: spk, PublishedID: spk.ID(), Context: "prekey-manager-other", PartyID: "bob"}
		}(), restore[2], "current signed prekey"},
		{"a scrubbed Current that PublishedID does not name", func() RestoreState {
			return RestoreState{Current: key(now, true), PublishedID: other.ID()}
		}(), restore[0], "published id does not name current epoch"},
		{"a scrubbed Current that PublishedID does not name and that is ahead of the clock", func() RestoreState {
			return RestoreState{Current: key(ahead, true), PublishedID: other.ID()}
		}(), restore[0], "published id does not name current epoch"},
		{"a scrubbed Current ahead of the clock", func() RestoreState {
			spk := key(ahead, true)
			return RestoreState{Current: spk, PublishedID: spk.ID()}
		}(), restore[1], "current epoch timestamp"},
		{"a scrubbed Current", func() RestoreState {
			spk := key(now, true)
			return RestoreState{Current: spk, PublishedID: spk.ID()}
		}(), restore[2], "current signed prekey"},
		{"a scrubbed Current older than the floor", func() RestoreState {
			spk := key(now.Add(-time.Minute), true)
			return RestoreState{Current: spk, PublishedID: spk.ID(), TimestampFloor: now}
		}(), restore[2], "current signed prekey"},
		{"a scrubbed Previous", func() RestoreState {
			return RestoreState{Current: other, PublishedID: other.ID(), Previous: key(now.Add(-time.Minute), true)}
		}(), restore[2], "previous signed prekey"},
		{"a scrubbed Previous that is later than Current", func() RestoreState {
			return RestoreState{Current: other, PublishedID: other.ID(), Previous: key(now.Add(time.Minute), true)}
		}(), restore[2], "previous signed prekey"},
		{"a scrubbed Previous of another context", func() RestoreState {
			return RestoreState{Current: other, PublishedID: other.ID(), Previous: keyOf("prekey-manager-other", "bob", now.Add(-time.Minute), true)}
		}(), restore[2], "previous signed prekey"},
		{"a scrubbed Previous of another party", func() RestoreState {
			return RestoreState{Current: other, PublishedID: other.ID(), Previous: keyOf("prekey-manager-test", "carol", now.Add(-time.Minute), true)}
		}(), restore[2], "previous signed prekey"},
	} {
		m, err := RestoreManager(owner, new(memoryBackend), c.state, clock)
		if m != nil || !matchesExactly(err, c.want...) || !strings.Contains(err.Error(), c.words) {
			t.Errorf("RestoreManager with %s = %v; the documentation says it matches %v and no other, and the error names %q", c.name, err, c.want, c.words)
		}
	}
	for _, c := range []struct {
		name string
		at   time.Time
		want []string
	}{
		{"a scrubbed initial ahead of the clock", ahead, initial[0]},
		{"a scrubbed initial", now, initial[1]},
	} {
		m, err := NewManager(owner, new(memoryBackend), key(c.at, true), clock)
		if m != nil || !matchesExactly(err, c.want...) {
			t.Errorf("NewManager with %s = %v; the documentation says it matches %v and no other", c.name, err, c.want)
		}
	}
	// The same keys before they are scrubbed are restored.
	live := key(now, false)
	if _, err := RestoreManager(owner, new(memoryBackend), RestoreState{Current: live, PublishedID: live.ID()}, clock); err != nil {
		t.Fatalf("RestoreManager with a live Current = %v", err)
	}
}

// The package documentation gives the way on from a backup that is older
// than the stored floor: the refusal it quotes, a RestoreState that holds
// the floor alone, the refusal it quotes for one that still names the
// retired epoch as published, and the error of a PrepareRotation that is not
// later than the floor. Followed as written, each step gives what is quoted.
func TestBackupOlderThanTheFloorIsRecoveredAsThePackageDocumentationSays(t *testing.T) {
	text := foldedComments(t, "doc.go")
	read := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("doc.go has no sentence of the form %s", pattern)
		}
		return found[1:]
	}
	refused := read(`RestoreManager refuses it with an error matching (\w+) and (\w+), "([^"]+)"\.`)
	order := read(`Every refusal of restored state matches (\w+), so a caller checks (\w+) first, then (\w+), which the next paragraph describes, and (\w+) last\.`)
	floorAlone := read(`calls RestoreManager with a RestoreState that holds the floor and the Context and PartyID kept beside it, and nothing else: ` +
		`Current and Previous nil and PublishedID unset as well, ` +
		`since a PublishedID that still names the retired epoch is refused with (\w+), "([^"]+)"\.`)
	prepare := read(`PrepareRotation with a timestamp at or before it returns (\w+), and so does PrepareRotation with another context or party, as while an epoch is current\.`)

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	old, err := owner.NewSignedPreKey(testParams(1))
	if err != nil {
		t.Fatal(err)
	}
	defer old.Zero()
	floor := testParams(5).Timestamp
	quoted := func(err error, name, words string) bool {
		return err != nil && matchesExactly(err, name) && err.Error() == documentedErrors[name].Error()+": "+words
	}

	_, err = RestoreManager(owner, new(memoryBackend), RestoreState{Current: old, PublishedID: old.ID(), TimestampFloor: floor})
	if err == nil || !matchesExactly(err, refused[0], refused[1]) || !strings.HasSuffix(err.Error(), ": "+refused[2]) {
		t.Errorf("RestoreManager with a current epoch older than the floor = %v; the documentation quotes %s and %s, %q", err, refused[0], refused[1], refused[2])
	}
	// The order the documentation gives tells the refusals apart: a check
	// of each error in turn stops at the one that names the cause.
	if want := []string{"ErrRestoreState", "ErrEpochFuture", "ErrEpochRollback", "ErrRestoreState"}; strings.Join(order, " ") != strings.Join(want, " ") {
		t.Fatalf("doc.go gives the order %v, want %v", order, want)
	}
	future := testParams(0)
	future.Timestamp = time.Now().Add(time.Hour)
	_, ahead := RestoreManager(owner, new(memoryBackend), RestoreState{TimestampFloor: future.Timestamp})
	firstMatch := func(err error) string {
		for _, name := range order[1:] {
			if errors.Is(err, documentedErrors[name]) {
				return name
			}
		}
		return ""
	}
	if got := firstMatch(ahead); got != "ErrEpochFuture" || !errors.Is(ahead, documentedErrors[order[0]]) {
		t.Errorf("a floor ahead of the clock, checked in the documented order, reads as %s: %v", got, ahead)
	}
	if got := firstMatch(err); got != "ErrEpochRollback" {
		t.Errorf("a current epoch older than the floor, checked in the documented order, reads as %s: %v", got, err)
	}
	kept := testParams(0)
	_, err = RestoreManager(owner, new(memoryBackend), RestoreState{PublishedID: old.ID(), TimestampFloor: floor, Context: kept.Context, PartyID: kept.PartyID})
	if !quoted(err, floorAlone[0], floorAlone[1]) {
		t.Errorf("RestoreManager with the floor and the PublishedID of the retired epoch = %v; the documentation quotes %s, %q", err, floorAlone[0], floorAlone[1])
	}
	m, err := RestoreManager(owner, new(memoryBackend), RestoreState{TimestampFloor: floor, Context: kept.Context, PartyID: kept.PartyID})
	if err != nil {
		t.Fatalf("RestoreManager with the floor, the context and the party = %v", err)
	}
	for _, second := range []int{4, 5} {
		if r, err := m.PrepareRotation(testParams(second), 1); r != nil || !matchesExactly(err, prepare[0]) {
			t.Errorf("PrepareRotation %d s after the base with the floor at 5 s = %v; the documentation says %s", second, err, prepare[0])
		}
	}
	for what, params := range map[string]ake.SignParams{
		"another context": {Context: "prekey-manager-other", PartyID: kept.PartyID, Timestamp: testParams(6).Timestamp},
		"another party":   {Context: kept.Context, PartyID: "carol", Timestamp: testParams(6).Timestamp},
	} {
		if r, err := m.PrepareRotation(params, 1); r != nil || !matchesExactly(err, prepare[0]) {
			t.Errorf("PrepareRotation later than the floor for %s = %v; the documentation says %s", what, err, prepare[0])
		}
	}
	r, err := m.PrepareRotation(testParams(6), 1)
	if err != nil {
		t.Fatalf("PrepareRotation later than the floor = %v", err)
	}
	if err := r.Abort(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// Section 16 of the specification gives how far ahead of the clock an epoch
// or a floor may be, and on which side of that bound the bound itself lies.
// The number is MaxEpochFutureSkew, and a PrepareRotation, a restored current
// epoch and a restored floor exactly that far ahead are answered as the
// sentence says, and one second further the other way.
func TestSpecificationStatesTheFutureSkewAndItsBound(t *testing.T) {
	raw, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := strings.Join(strings.Fields(string(raw)), " ")
	found := regexp.MustCompile(`a restored floor more than (\w+) minutes ahead of the system clock MUST be rejected before it can advance the durable floor\. ` +
		`The two times are compared in whole seconds, and one exactly (\w+) minutes ahead is (accepted|refused)\.`).FindStringSubmatch(spec)
	if found == nil {
		t.Fatal("section 16 does not give the future skew and its bound in the form this test reads")
	}
	minutes := map[time.Duration]string{5 * time.Minute: "five"}[MaxEpochFutureSkew]
	if minutes == "" || found[1] != minutes || found[2] != minutes {
		t.Errorf("section 16 gives %s and %s minutes, and MaxEpochFutureSkew is %s", found[1], found[2], MaxEpochFutureSkew)
	}

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	now := testEpochBase.Add(time.Hour)
	clock := WithClock(func() time.Time { return now.Add(999 * time.Millisecond) })
	params := func(at time.Time) ake.SignParams {
		return ake.SignParams{Context: "prekey-manager-test", PartyID: "bob", Timestamp: at}
	}
	// attempts returns the errors of the three ways a time enters a Manager.
	attempts := func(at time.Time) map[string]error {
		t.Helper()
		errs := map[string]error{}
		m, err := NewManager(owner, new(memoryBackend), nil, clock)
		if err != nil {
			t.Fatal(err)
		}
		r, err := m.PrepareRotation(params(at), 1)
		errs["PrepareRotation"] = err
		if r != nil {
			if err := r.Abort(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		spk, err := owner.NewSignedPreKey(params(at))
		if err != nil {
			t.Fatal(err)
		}
		defer spk.Zero()
		_, errs["a restored current epoch"] = RestoreManager(owner, new(memoryBackend), RestoreState{Current: spk, PublishedID: spk.ID()}, clock)
		_, errs["a restored floor"] = RestoreManager(owner, new(memoryBackend), RestoreState{TimestampFloor: at}, clock)
		return errs
	}
	for name, err := range attempts(now.Add(MaxEpochFutureSkew)) {
		if accepted := err == nil; accepted != (found[3] == "accepted") {
			t.Errorf("%s exactly %s ahead of the clock = %v, and section 16 says it is %s", name, MaxEpochFutureSkew, err, found[3])
		}
	}
	for name, err := range attempts(now.Add(MaxEpochFutureSkew + time.Second)) {
		if !errors.Is(err, ErrEpochFuture) {
			t.Errorf("%s one second more than %s ahead of the clock = %v, want ErrEpochFuture", name, MaxEpochFutureSkew, err)
		}
	}
}

// Section 16 of the specification says what a restore from stored values
// refuses of a context and a party, and how the Context and the ID_B kept
// beside the floor are given. Restoring a key with a context or a party
// that is empty, overlong or not valid UTF-8 is refused, as it is required
// to be, and so is a RestoreState whose Context or PartyID is overlong or
// not valid UTF-8. A RestoreState that gives neither is restored, one that
// gives both is restored, and one that gives one without the other, or a
// Current signed for another context than the one it gives, is refused
// with the error the section names.
func TestSpecificationStatesWhatARestoreRefusesOfTheContextAndParty(t *testing.T) {
	raw, err := os.ReadFile("../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := strings.Join(strings.Fields(string(raw)), " ")
	read := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindAllStringSubmatch(spec, -1)
		if len(found) != 1 {
			t.Fatalf("SPEC.md has %d sentences of the form %s, want one", len(found), pattern)
		}
		return found[0][1:]
	}
	refusal := read("An implementation that restores a key, or the `Context` and the `ID_B` kept beside the timestamp floor \\(below\\), " +
		"from stored values (\\w+) refuse a `Context` or an `ID_B` that is not valid UTF-8, as it refuses an empty or overlong one\\.")
	if refusal[0] != "MUST" {
		t.Errorf("section 16 says a restore %s refuse a context or a party that is not valid UTF-8; every restore here refuses it, and an implementation is required to", refusal[0])
	}
	together := read("The two are optional and are given together or not at all: the prekey package's `RestoreManager` refuses one given without the other with " +
		"`(\\w+)`, as it refuses a current epoch signed for another context or party than the two it is given\\.")

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	params := testParams(0)
	spk, err := owner.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	private, err := spk.Private()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	public, signature := spk.Public()
	restore := func(change func(*ake.SignParams)) error {
		p := ake.SignedPreKeyRestoreParams{SignParams: params, ExpectedX25519Public: public, X25519Private: private, Signature: signature, ExpectedID: spk.ID()}
		defer clear(p.X25519Private[:])
		change(&p.SignParams)
		restored, err := owner.SignedPreKeyFromPrivate(p)
		if restored != nil {
			restored.Zero()
		}
		return err
	}
	if err := restore(func(*ake.SignParams) {}); err != nil {
		t.Fatalf("SignedPreKeyFromPrivate with the stored values as signed = %v", err)
	}
	overlongContext := strings.Repeat("c", ake.MaxContextLen+1)
	overlongParty := strings.Repeat("p", ake.MaxPartyIDLen+1)
	for what, change := range map[string]func(*ake.SignParams){
		"an empty context":                  func(p *ake.SignParams) { p.Context = "" },
		"an overlong context":               func(p *ake.SignParams) { p.Context = overlongContext },
		"a context that is not valid UTF-8": func(p *ake.SignParams) { p.Context = "prekey-\xff" },
		"an empty party":                    func(p *ake.SignParams) { p.PartyID = "" },
		"an overlong party":                 func(p *ake.SignParams) { p.PartyID = overlongParty },
		"a party that is not valid UTF-8":   func(p *ake.SignParams) { p.PartyID = "b\xffb" },
	} {
		if err := restore(change); !errors.Is(err, ake.ErrUsage) {
			t.Errorf("SignedPreKeyFromPrivate with %s = %v, want it refused with ake.ErrUsage", what, err)
		}
	}

	floor := params.Timestamp
	for _, c := range []struct {
		what  string
		state RestoreState
		want  string
	}{
		{"neither a Context nor a PartyID", RestoreState{TimestampFloor: floor}, ""},
		{"a Context and a PartyID", RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: params.PartyID}, ""},
		{"an overlong Context", RestoreState{TimestampFloor: floor, Context: overlongContext, PartyID: params.PartyID}, "ErrRestoreState"},
		{"an overlong PartyID", RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: overlongParty}, "ErrRestoreState"},
		{"a Context that is not valid UTF-8", RestoreState{TimestampFloor: floor, Context: "prekey-\xff", PartyID: params.PartyID}, "ErrRestoreState"},
		{"a PartyID that is not valid UTF-8", RestoreState{TimestampFloor: floor, Context: params.Context, PartyID: "b\xffb"}, "ErrRestoreState"},
		{"a Context without a PartyID", RestoreState{TimestampFloor: floor, Context: params.Context}, together[0]},
		{"a PartyID without a Context", RestoreState{TimestampFloor: floor, PartyID: params.PartyID}, together[0]},
		{"a Current of another context than the Context", RestoreState{Current: spk, PublishedID: spk.ID(), Context: "prekey-manager-other", PartyID: params.PartyID}, together[0]},
	} {
		m, err := RestoreManager(owner, new(memoryBackend), c.state)
		if c.want == "" {
			if err != nil {
				t.Errorf("RestoreManager with %s = %v, want it restored", c.what, err)
				continue
			}
			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if m != nil || err == nil || !matchesExactly(err, c.want) {
			t.Errorf("RestoreManager with %s = %v, want it refused with %s and no other error", c.what, err, c.want)
		}
	}
}

// The package documentation names the errors a restored floor or current
// epoch too far ahead of the clock is refused with, and the bound. Each is
// refused with those two errors and no other the documentation names.
func TestRestoreAheadOfTheClockMatchesTheErrorsThePackageDocumentationNames(t *testing.T) {
	text := foldedComments(t, "doc.go")
	sentence := regexp.MustCompile(`RestoreManager refuses a state whose timestamp floor, or whose current epoch's timestamp, is more than (\w+) ahead of the Manager's clock, ` +
		`with an error that matches both (\w+) and (\w+)\.`)
	found := sentence.FindAllStringSubmatch(text, -1)
	if len(found) != 1 {
		t.Fatalf("doc.go has %d sentences that name the errors of a restore ahead of the clock, want one", len(found))
	}
	bound, names := found[0][1], found[0][2:]
	if bound != "MaxEpochFutureSkew" {
		t.Fatalf("doc.go bounds a restore by %s, and the Manager by MaxEpochFutureSkew", bound)
	}

	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	ahead := time.Now().Add(MaxEpochFutureSkew + time.Minute)
	params := testParams(0)
	params.Timestamp = ahead
	spk, err := owner.NewSignedPreKey(params)
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	for what, state := range map[string]RestoreState{
		"a timestamp floor":           {TimestampFloor: ahead},
		"a current epoch's timestamp": {Current: spk, PublishedID: spk.ID()},
	} {
		m, err := RestoreManager(owner, new(memoryBackend), state)
		if m != nil || err == nil || !matchesExactly(err, names...) {
			t.Errorf("RestoreManager with %s a minute more than %s ahead of the clock = %v; the documentation says it matches %v and no other", what, MaxEpochFutureSkew, err, names)
		}
	}
}

// The package documentation gives the two steps of a rotation in their
// order, and how many previous signed prekeys the Manager keeps. The step
// it names second is refused before the one it names first and reaches no
// backend; the two in that order call the backend in that order and make
// the candidate current. After a second rotation the Manager keeps as many
// previous epochs as the sentence says, serves each, and refuses a further
// rotation with ErrGraceActive until RetirePrevious has ended it.
func TestRotationStepsAndGraceEpochsAreThoseThePackageDocumentationGives(t *testing.T) {
	text := foldedComments(t, "doc.go")
	steps := regexp.MustCompile(`A rotation has two externally visible steps\. (\w+) first gives a Backend the complete private epoch\. (\w+) then makes that epoch public\.`).FindStringSubmatch(text)
	kept := regexp.MustCompile(`keeps at most (\w+) previous signed prekeys? for in-flight handshakes, and refuses another rotation until that grace epoch is safely retired`).FindStringSubmatch(text)
	if steps == nil || kept == nil {
		t.Fatal("doc.go does not give the steps of a rotation and the previous signed prekeys kept in the form this test reads")
	}
	previous := map[string]int{"one": 1, "two": 2, "three": 3}[kept[1]]
	if previous == 0 {
		t.Fatalf("doc.go keeps %q previous signed prekeys, which this test does not read as a count", kept[1])
	}
	ctx := context.Background()
	_, backend, m := newTestManager(t)
	stepOf := func(r *Rotation, name string) func(context.Context) error {
		t.Helper()
		call := map[string]func(context.Context) error{"Stage": r.Stage, "Publish": r.Publish}[name]
		if call == nil {
			t.Fatalf("doc.go names the step %q, which this test does not know", name)
		}
		return call
	}
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	before := backendCalls(backend)
	if err := stepOf(r, steps[2])(ctx); err == nil {
		t.Errorf("%s before %s succeeded; doc.go names %s first", steps[2], steps[1], steps[1])
	}
	if backendCalls(backend) != before {
		t.Errorf("%s before %s reached the backend", steps[2], steps[1])
	}
	for _, step := range steps[1:] {
		if err := stepOf(r, step)(ctx); err != nil {
			t.Fatalf("%s in the order doc.go gives = %v", step, err)
		}
	}
	id := r.Public().ID
	backend.mu.Lock()
	events := strings.Join(backend.events[before:], " ")
	backend.mu.Unlock()
	if want := strings.ToLower(steps[1]) + ":" + id.String() + " " + strings.ToLower(steps[2]) + ":" + id.String(); events != want || m.CurrentID() != id {
		t.Errorf("the steps in the order doc.go gives called the backend %q and made %s current, want %q and %s", events, m.CurrentID(), want, id)
	}

	published := []ake.SignedPreKeyID{id}
	for second := 1; ; second++ {
		r, err := m.PrepareRotation(testParams(second), 1)
		if errors.Is(err, ErrGraceActive) {
			break
		}
		if err != nil {
			t.Fatalf("rotation %d: PrepareRotation = %v", second+1, err)
		}
		if err := r.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		if err := r.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		published = append(published, r.Public().ID)
		if second > previous+1 {
			t.Fatalf("the Manager took %d rotations without refusing one with ErrGraceActive", second+1)
		}
	}
	if got := len(published) - 1; got != previous {
		t.Errorf("the Manager keeps %d previous signed prekeys before it refuses a rotation, and doc.go says at most %s", got, kept[1])
	}
	for _, id := range published {
		if err := m.WithSignedPreKey(id, func(*ake.SignedPreKeyPair) error { return nil }); err != nil {
			t.Errorf("WithSignedPreKey of published epoch %s = %v, want it served", id, err)
		}
	}
	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatal(err)
	}
	r, err = m.PrepareRotation(testParams(len(published)), 1)
	if err != nil {
		t.Fatalf("PrepareRotation after RetirePrevious = %v", err)
	}
	if err := r.Abort(ctx); err != nil {
		t.Fatal(err)
	}
}

// The package documentation names the error a caller treats as a failed
// authentication when it answers a peer. Manager.WithSignedPreKey returns
// it, and none of the other errors of the package, for every id it does
// not hold: one never published, the candidate of a rotation that is
// staged and not published, and the grace epoch once it is retired.
func TestEpochThatIsNotHeldReturnsTheErrorThePackageDocumentationNames(t *testing.T) {
	found := regexp.MustCompile(`Treat (\w+) as a failed authentication when answering the peer\.`).FindStringSubmatch(foldedComments(t, "doc.go"))
	if found == nil {
		t.Fatal("doc.go does not name the error to treat as a failed authentication in the form this test reads")
	}
	sentinels := map[string]error{
		"ErrRotationPending": ErrRotationPending, "ErrGraceActive": ErrGraceActive, "ErrInvalidState": ErrInvalidState,
		"ErrEpochUnavailable": ErrEpochUnavailable, "ErrEpochInUse": ErrEpochInUse, "ErrEpochRollback": ErrEpochRollback,
		"ErrEpochFuture": ErrEpochFuture, "ErrClosed": ErrClosed, "ErrBusy": ErrBusy, "ErrRestoreState": ErrRestoreState,
		"ErrReplenishmentPending": ErrReplenishmentPending, "ErrNotPublished": ErrNotPublished, "ErrNotReplenished": ErrNotReplenished,
	}
	if sentinels[found[1]] == nil {
		t.Fatalf("doc.go names %s, which is no error of this package", found[1])
	}
	ctx := context.Background()
	_, _, m := newTestManager(t)
	_, first := stageAndPublish(t, m, testParams(0), 1)
	_, _ = stageAndPublish(t, m, testParams(1), 1)
	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatal(err)
	}
	candidate, err := m.PrepareRotation(testParams(2), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := candidate.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	never, err := ake.ParseSignedPreKeyID("11111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	for what, id := range map[string]ake.SignedPreKeyID{
		"an id never published": never, "a staged candidate": candidate.Public().ID, "a retired grace epoch": first.ID,
	} {
		called := false
		err := m.WithSignedPreKey(id, func(*ake.SignedPreKeyPair) error { called = true; return nil })
		if called {
			t.Errorf("WithSignedPreKey of %s ran the callback", what)
		}
		for name, sentinel := range sentinels {
			if errors.Is(err, sentinel) != (name == found[1]) {
				t.Errorf("WithSignedPreKey of %s = %v; doc.go names %s, and it matches %s: %v", what, err, found[1], name, errors.Is(err, sentinel))
			}
		}
	}
	if err := candidate.Abort(ctx); err != nil {
		t.Fatal(err)
	}
}

// The documentation of Rotation.Abort names the error by which a caller
// learns, from the call that was valid before, that Backend.Discard was
// called. Stage and Publish return that error after an Abort whose Discard
// reported the context, and not after one that never reached the backend.
func TestAbortDocumentationNamesTheErrorThatSaysDiscardWasCalled(t *testing.T) {
	found := regexp.MustCompile(`tries the call that was valid before, Stage or Publish: (\w+) from it means that Discard was called, so only Abort remains`).
		FindStringSubmatch(foldedComments(t, "manager.go"))
	if found == nil {
		t.Fatal("the documentation of Rotation.Abort does not name the error that says Discard was called")
	}
	staged := func() (*memoryBackend, *Rotation) {
		t.Helper()
		_, backend, m := newTestManager(t)
		r, err := m.PrepareRotation(testParams(0), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Stage(context.Background()); err != nil {
			t.Fatal(err)
		}
		return backend, r
	}
	backend, r := staged()
	backend.discardErr = context.Canceled
	if err := r.Abort(context.Background()); err != context.Canceled {
		t.Fatalf("Abort whose Discard reported the context = %v", err)
	}
	for name, call := range map[string]func(context.Context) error{"Stage": r.Stage, "Publish": r.Publish} {
		if err := call(context.Background()); !matchesExactly(err, found[1]) {
			t.Errorf("%s after an Abort whose Discard was called = %v; the documentation names %s", name, err, found[1])
		}
	}
	_, r = staged()
	if err := r.Abort(cancelledContext()); err != context.Canceled {
		t.Fatalf("Abort with a done context = %v", err)
	}
	if err := r.Publish(context.Background()); err != nil {
		t.Errorf("Publish after an Abort that did not reach the backend = %v, want nil", err)
	}
}

// The package documentation says what may follow a Publish that failed in
// a way other than ErrNotPublished: the call it names again until it
// succeeds, while the call it names as refused returns the error it names
// and leaves the Rotation pending with the backend not called.
func TestWayOnAfterAnAmbiguousPublishIsTheOneThePackageDocumentationGives(t *testing.T) {
	found := regexp.MustCompile(`a Publish that reached the backend and failed other than with ErrNotPublished: from then on, (\w+) again until it succeeds; (\w+) is refused with (\w+) because the candidate may be public;`).
		FindStringSubmatch(foldedComments(t, "doc.go"))
	if found == nil {
		t.Fatal("doc.go does not say what may follow a Publish that reached the backend and failed other than with ErrNotPublished in the form this test reads")
	}
	ctx := context.Background()
	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func(context.Context) error{"Stage": r.Stage, "Publish": r.Publish, "Abort": r.Abort}
	retry, refused := calls[found[1]], calls[found[2]]
	if retry == nil || refused == nil || documentedErrors[found[3]] == nil {
		t.Fatalf("doc.go names %s, %s and %s, which this test does not know", found[1], found[2], found[3])
	}
	backend.mu.Lock()
	backend.publishErr = errors.New("the reply was lost")
	backend.mu.Unlock()
	if err := r.Publish(ctx); err == nil {
		t.Fatal("Publish with a backend that fails returned nil")
	}
	before := backendCalls(backend)
	if err := refused(ctx); !matchesExactly(err, found[3]) {
		t.Errorf("%s after an ambiguous Publish = %v; doc.go says it is refused with %s", found[2], err, found[3])
	}
	if backendCalls(backend) != before || m.PendingRotation() != r {
		t.Errorf("the refused %s reached the backend or ended the Rotation", found[2])
	}
	backend.mu.Lock()
	backend.publishErr = nil
	backend.mu.Unlock()
	if err := retry(ctx); err != nil || m.CurrentID() != r.Public().ID {
		t.Errorf("%s again after an ambiguous Publish = %v; doc.go says it succeeds", found[1], err)
	}
}

// The documentation of Rotation.Stage names the error it returns on a copy
// of the Rotation, after a Stage that succeeded and after an Abort that was
// accepted, and the one it returns while another call on the Rotation is
// running. Each case returns the error named, and none of them calls the
// backend.
func TestStageReturnsTheErrorsItsDocumentationNames(t *testing.T) {
	found := regexp.MustCompile(`Stage returns (\w+), and changes nothing, on a copy of the Rotation and once a Stage has succeeded or an Abort has been accepted, and (\w+) while another call on this Rotation is running\.`).
		FindStringSubmatch(foldedComments(t, "manager.go"))
	if found == nil {
		t.Fatal("the documentation of Rotation.Stage does not name its errors in the form this test reads")
	}
	ctx := context.Background()
	prepared := func() (*memoryBackend, *Rotation) {
		t.Helper()
		_, backend, m := newTestManager(t)
		r, err := m.PrepareRotation(testParams(0), 1)
		if err != nil {
			t.Fatal(err)
		}
		return backend, r
	}
	refused := func(when string, backend *memoryBackend, r *Rotation, want string) {
		t.Helper()
		before := backendCalls(backend)
		if err := r.Stage(ctx); !matchesExactly(err, want) {
			t.Errorf("Stage %s = %v; its documentation names %s", when, err, want)
		}
		if backendCalls(backend) != before {
			t.Errorf("Stage %s called the backend", when)
		}
	}

	backend, r := prepared()
	refused("on a copy of the Rotation", backend, copyOf(r), found[1])
	if err := r.Stage(ctx); err != nil {
		t.Fatalf("Stage on the original after Stage on its copy = %v", err)
	}
	refused("after a Stage that succeeded", backend, r, found[1])

	backend, r = prepared()
	if err := r.Stage(ctx); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.discardErr = errors.New("the backend is unreachable")
	backend.mu.Unlock()
	if err := r.Abort(ctx); err == nil {
		t.Fatal("Abort with a backend whose Discard fails returned nil")
	}
	refused("after an Abort that was accepted", backend, r, found[1])

	backend, r = prepared()
	entered, release := make(chan struct{}), make(chan struct{})
	backend.stageHook = func() {
		close(entered)
		<-release
	}
	returned := make(chan error)
	go func() { returned <- r.Stage(ctx) }()
	<-entered
	if err := r.Stage(ctx); !matchesExactly(err, found[2]) {
		t.Errorf("Stage while another Stage is running = %v; its documentation names %s", err, found[2])
	}
	close(release)
	if err := <-returned; err != nil {
		t.Fatalf("the Stage that was running = %v", err)
	}
}

// The documentation of Backend names the parts of the PrivateEpoch handed
// to Stage that the Manager zeroes in the value once the call returns, and
// the public parts it leaves as they are. The test reads both lists, which
// together name every part once, and holds each against the value a
// backend kept without copying it: the parts of the first list hold zeros,
// a seed slice included, and those of the second are the bytes the backend
// was handed.
func TestStageZeroesThePartsTheBackendDocumentationNamesAndNoOthers(t *testing.T) {
	text := foldedComments(t, "manager.go")
	list := func(pattern string) []string {
		t.Helper()
		found := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if found == nil {
			t.Fatalf("the documentation of Backend has no sentence of the form %s", pattern)
		}
		var names []string
		for _, name := range strings.Split(strings.ReplaceAll(found[1], " and ", ", "), ", ") {
			names = append(names, strings.TrimPrefix(name, "the "))
		}
		return names
	}
	zeroed := list(`the manager zeroes the (.+?) in the value immediately after the call`)
	kept := list(`The public parts, the (.+?), the manager leaves as they are`)

	parts := map[string]func(*PrivateEpoch) [][]byte{
		"private X25519 scalars": func(p *PrivateEpoch) [][]byte {
			out := [][]byte{p.SignedPreKeyPrivate[:]}
			for i := range p.OneTimePreKeys {
				out = append(out, p.OneTimePreKeys[i].X25519Private[:])
			}
			return out
		},
		"ML-KEM seeds": func(p *PrivateEpoch) [][]byte {
			var out [][]byte
			for i := range p.OneTimePreKeys {
				out = append(out, p.OneTimePreKeys[i].MLKEMSeed)
			}
			return out
		},
		"signatures": func(p *PrivateEpoch) [][]byte {
			out := [][]byte{p.SignedPreKeySignature}
			for i := range p.OneTimePreKeys {
				out = append(out, p.OneTimePreKeys[i].Record.Signature)
			}
			return out
		},
		"public keys": func(p *PrivateEpoch) [][]byte {
			out := [][]byte{p.SignedPreKeyPublic[:]}
			for i := range p.OneTimePreKeys {
				record := &p.OneTimePreKeys[i].Record
				out = append(out, record.X25519[:], record.MLKEM[:])
			}
			return out
		},
		"identifiers": func(p *PrivateEpoch) [][]byte {
			out := [][]byte{[]byte(p.ID.String())}
			for i := range p.OneTimePreKeys {
				record := &p.OneTimePreKeys[i].Record
				out = append(out, []byte(record.ID.String()), []byte(record.SignedPreKeyID.String()))
			}
			return out
		},
	}
	named := map[string]int{}
	for _, name := range append(append([]string(nil), zeroed...), kept...) {
		if parts[name] == nil {
			t.Fatalf("the documentation of Backend names the part %q, which this test does not know", name)
		}
		named[name]++
	}
	for name := range parts {
		if named[name] != 1 {
			t.Errorf("the documentation of Backend names the %s %d times in its two lists, want once", name, named[name])
		}
	}

	_, backend, m := newTestManager(t)
	r, err := m.PrepareRotation(testParams(0), 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	seen, handed := backend.seenStage, backend.staged[r.Public().ID]
	backend.mu.Unlock()
	nonZero := func(b []byte) bool { return len(b) > 0 && !bytes.Equal(b, make([]byte, len(b))) }
	for _, name := range zeroed {
		for i, part := range parts[name](seen) {
			if !nonZero(parts[name](&handed)[i]) {
				t.Fatalf("the %s handed to Stage hold no bytes to zero", name)
			}
			if nonZero(part) {
				t.Errorf("the %s of the value handed to Stage are not zeroed when Stage returns", name)
			}
		}
	}
	for _, name := range kept {
		for i, part := range parts[name](seen) {
			if want := parts[name](&handed)[i]; !nonZero(want) || !bytes.Equal(part, want) {
				t.Errorf("the %s of the value handed to Stage are not left as they were", name)
			}
		}
	}
}
