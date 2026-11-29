// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// formalExpectations returns, for every model under formal/proverif, the results its
// "(* expect: ... *)" line records, in order.
func formalExpectations(t *testing.T) map[string][]string {
	t.Helper()
	models, err := filepath.Glob(filepath.Join("formal", "proverif", "*.pv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(models) == 0 {
		t.Fatal("formal/proverif holds no model")
	}
	expect := regexp.MustCompile(`(?m)^\(\* expect:((?: (?:true|false))+) \*\)$`)
	expectations := map[string][]string{}
	for _, path := range models {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := expect.FindAllStringSubmatch(string(source), -1)
		if len(lines) != 1 || strings.Count(string(source), "expect:") != 1 {
			t.Fatalf("%s has %d well-formed expect lines and names \"expect:\" %d times, want one line", path, len(lines), strings.Count(string(source), "expect:"))
		}
		expectations[filepath.Base(path)] = strings.Fields(lines[0][1])
	}
	return expectations
}

// formal/proverif/check.sh runs every model that the tests here and the ci workflow
// find: the loop that runs ProVerif takes every *.pv file of the folder, as
// formalExpectations does, and not a list written by hand, from which a new
// model could be left out. Before anything runs, the script requires
// MODEL-SHA256SUMS and refuses a *.pv file the manifest does not list, by
// the test the ci workflow makes, so every model it runs has a recorded
// hash. Its other loops over models walk the two lists whose shared blocks
// it compares.
func TestCheckScriptRunsEveryModel(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("formal", "proverif", "check.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	const call = `"$pv" -lib ake `
	run := strings.Index(script, call)
	if run < 0 || strings.Count(script, `"$pv"`) != 1 {
		t.Fatalf("formal/proverif/check.sh does not run ProVerif in exactly one place, as %q", call)
	}
	// The loop that runs ProVerif is the last to begin before the call.
	runs := ""
	for _, loop := range regexp.MustCompile(`(?m)^for model in (.*); do$`).FindAllStringSubmatchIndex(script, -1) {
		list := script[loop[2]:loop[3]]
		if loop[0] < run {
			runs = list
		}
		if list != "*.pv" && list != "$link_models" && list != "$envelope_models" {
			t.Errorf("formal/proverif/check.sh loops over the models %q, a list written by hand", list)
		}
	}
	if runs != "*.pv" {
		t.Errorf("formal/proverif/check.sh runs ProVerif on the models %q, want *.pv", runs)
	}
	missing := strings.Index(script, "if [ ! -f MODEL-SHA256SUMS ]; then\n\techo \"ERROR: MODEL-SHA256SUMS is missing\"\n\texit 2\n")
	unlisted := strings.Index(script, "for model in *.pv; do\n\tif ! grep -q \"  $model\\$\" MODEL-SHA256SUMS; then\n\t\techo \"ERROR: $model is not in MODEL-SHA256SUMS\"\n\t\texit 2\n")
	if missing < 0 || unlisted < 0 || missing > unlisted || unlisted > run {
		t.Error("formal/proverif/check.sh does not require MODEL-SHA256SUMS and refuse a *.pv file the manifest does not list, in that order, before it runs a model")
	}
}

// statedCount reads a count as the documents about the models write one: in
// digits, or in words up to ninety-nine.
func statedCount(word string) (int, bool) {
	if n, err := strconv.Atoi(word); err == nil {
		return n, true
	}
	small := []string{
		"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
		"eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
	}
	tens := map[string]int{"twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90}
	word = strings.ToLower(word)
	head, tail, compound := strings.Cut(word, "-")
	for n, name := range small {
		if word == name {
			return n, true
		}
		if compound && tail == name && 0 < n && n < 10 && tens[head] != 0 {
			return tens[head] + n, true
		}
	}
	if n := tens[word]; n != 0 {
		return n, true
	}
	return 0, false
}

// The documents state how many models there are, how many security queries
// and reachability guards they contain, and how many of the queries hold
// and how many find an attack. Those totals are the ones the models' expect
// lines give: every true is a query that holds, and every false is an
// expected attack or a reachability guard. An expect line does not say
// which of the two a false is, so the attacks and the guards are held by
// their sum. RESULTS.md has one row for each model, with exactly its
// expect line.
func TestDocumentsStateTheCountsOfTheFormalModels(t *testing.T) {
	expectations := formalExpectations(t)
	holds, fails := 0, 0
	for _, results := range expectations {
		for _, result := range results {
			if result == "true" {
				holds++
			} else {
				fails++
			}
		}
	}

	count := func(document, word string) int {
		t.Helper()
		n, ok := statedCount(word)
		if !ok {
			t.Fatalf("%s states a count as %q, which this test does not read", document, word)
		}
		return n
	}
	modelsStated := regexp.MustCompile(`(\S+) models (?:contain|were checked)\b`)
	contentsStated := regexp.MustCompile(`(\S+) security queries and (\S+) reachability guards`)
	outcomesStated := regexp.MustCompile(`Of the security queries, (\S+) (?:are expected to hold|hold) and (\S+) deliberately find attacks`)
	holdsStated := regexp.MustCompile(`(\S+) (?:of the )?holds are .*? leaving (\S+) independent positive security results`)
	loose := regexp.MustCompile(`(\S+) (security queries|reachability guards)\b`)
	for document, states := range map[string]bool{
		filepath.Join("formal", "proverif", "README.md"):  true,
		filepath.Join("formal", "proverif", "RESULTS.md"): true,
		"SPEC.md":   false,
		"README.md": false,
	} {
		text := foldDocument(t, document)
		found := map[string]int{}
		queries := -1
		for _, match := range modelsStated.FindAllStringSubmatch(text, -1) {
			got, numbered := statedCount(match[1])
			if !numbered {
				continue
			}
			found["models"]++
			if got != len(expectations) {
				t.Errorf("%s says %q, and formal/proverif holds %d models", document, match[0], len(expectations))
			}
		}
		for _, match := range contentsStated.FindAllStringSubmatch(text, -1) {
			found["contents"]++
			queries = count(document, match[1])
			if guards := count(document, match[2]); queries+guards != holds+fails {
				t.Errorf("%s says %q, %d results together, and the expect lines hold %d", document, match[0], queries+guards, holds+fails)
			} else if queries < holds || guards > fails {
				t.Errorf("%s says %q, and the expect lines hold %d true results and %d false ones", document, match[0], holds, fails)
			}
		}
		for _, match := range outcomesStated.FindAllStringSubmatch(text, -1) {
			found["outcomes"]++
			held, attacks := count(document, match[1]), count(document, match[2])
			if held != holds {
				t.Errorf("%s says %q, and the expect lines hold %d true results", document, match[0], holds)
			}
			if queries >= 0 && held+attacks != queries {
				t.Errorf("%s says %q, which is not the %d security queries it states", document, match[0], queries)
			}
			if queries >= 0 && attacks+(holds+fails-queries) != fails {
				t.Errorf("%s says %q: its attacks and its guards are not the %d false results of the expect lines", document, match[0], fails)
			}
		}
		for _, match := range holdsStated.FindAllStringSubmatch(text, -1) {
			found["holds"]++
			if named, independent := count(document, match[1]), count(document, match[2]); named+independent != holds {
				t.Errorf("%s divides the holds into %d and %d, and the expect lines hold %d true results", document, named, independent, holds)
			}
		}
		// A count of queries or of guards anywhere else in the document
		// would be one that nothing here compares.
		numbered := map[string]int{}
		for _, match := range loose.FindAllStringSubmatch(text, -1) {
			if _, ok := statedCount(match[1]); ok {
				numbered[match[2]]++
			}
		}
		if numbered["security queries"] != found["contents"] || numbered["reachability guards"] != found["contents"] {
			t.Errorf("%s states a number of security queries or of reachability guards outside the sentence that states both", document)
		}
		if states {
			for _, what := range []string{"models", "contents", "outcomes", "holds"} {
				if found[what] == 0 {
					t.Errorf("%s does not state the %s of the formal models in the form this test reads; where the sentence was reworded the pattern follows it", document, what)
				}
			}
		}
	}

	results, err := os.ReadFile(filepath.Join("formal", "proverif", "RESULTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+\\.pv)` \\| `([^`]*)` \\| match \\| match \\|$")
	rows := map[string]string{}
	for _, match := range row.FindAllStringSubmatch(string(results), -1) {
		if _, twice := rows[match[1]]; twice {
			t.Errorf("formal/proverif/RESULTS.md has two rows for %s", match[1])
		}
		rows[match[1]] = match[2]
	}
	if strings.Count(string(results), ".pv` | `") != len(rows) {
		t.Errorf("formal/proverif/RESULTS.md has a model row that is not a name, an expectation and two matches")
	}
	for model, expected := range expectations {
		got, found := rows[model]
		if !found {
			t.Errorf("formal/proverif/RESULTS.md has no row for %s", model)
		} else if want := strings.Join(expected, " "); got != want {
			t.Errorf("formal/proverif/RESULTS.md records %q for %s, and the model expects %q", got, model, want)
		}
	}
	for model := range rows {
		if _, found := expectations[model]; !found {
			t.Errorf("formal/proverif/RESULTS.md has a row for %s, and formal/proverif holds no such model", model)
		}
	}
}

// independentFormalResults lists the queries the documents count as
// independent positive security results: stated for the protocol's own
// roles in unbounded sessions, and neither a structural assertion, a
// bounded check, nor a specialization of a query of another model. Every
// other query that holds is one of the named checks.
var independentFormalResults = map[string][]int{
	"auth.pv":           {1, 3, 4, 5, 7},
	"secrecy.pv":        {1, 2},
	"fs.pv":             {1},
	"fs_x25519.pv":      {1},
	"hndl.pv":           {1},
	"insider.pv":        {1},
	"envelope.pv":       {1, 2},
	"envelopesecret.pv": {1},
}

// The documents divide the queries that hold into the named structural,
// bounded and specialization checks and the independent results. The
// division they state is the one the table of formal/proverif/README.md gives when
// its rows are counted against the list above, and the two rows whose
// standing depends on another query say so: the agreement of the rollback
// model is a specialization of the handshake model's, and what the
// injective envelope query adds to the plain one holds by shape.
func TestDocumentsDivideTheFormalHoldsAsTheTableDoes(t *testing.T) {
	expectations := formalExpectations(t)
	raw, err := os.ReadFile(filepath.Join("formal", "proverif", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| (?:`([a-z_0-9]+\\.pv)`)? ?\\| (\\d+)(?:–(\\d+))? \\| (.*) \\| (holds|attack|reachable) \\|$")
	model := ""
	held := map[string]map[int]string{}
	listed := map[string]int{}
	for _, match := range row.FindAllStringSubmatch(string(raw), -1) {
		if match[1] != "" {
			model = match[1]
		}
		first, _ := strconv.Atoi(match[2])
		last := first
		if match[3] != "" {
			last, _ = strconv.Atoi(match[3])
		}
		for query := first; query <= last; query++ {
			listed[model]++
			if query > len(expectations[model]) {
				t.Errorf("formal/proverif/README.md has a row for query %d of %s, which has %d", query, model, len(expectations[model]))
				continue
			}
			if want := expectations[model][query-1] == "true"; want != (match[5] == "holds") {
				t.Errorf("formal/proverif/README.md says query %d of %s %s, and the model expects %s", query, model, match[5], expectations[model][query-1])
			}
			if match[5] == "holds" {
				if held[model] == nil {
					held[model] = map[int]string{}
				}
				held[model][query] = match[4]
			}
		}
	}
	for name, results := range expectations {
		if listed[name] != len(results) {
			t.Errorf("the table of formal/proverif/README.md has %d queries of %s, and the model has %d", listed[name], name, len(results))
		}
	}

	independent, named := 0, 0
	for name, queries := range held {
		for query := range queries {
			counted := false
			for _, candidate := range independentFormalResults[name] {
				counted = counted || candidate == query
			}
			if counted {
				independent++
			} else {
				named++
			}
		}
	}
	for name, queries := range independentFormalResults {
		for _, query := range queries {
			if _, holds := held[name][query]; !holds {
				t.Errorf("query %d of %s is listed as an independent result, and the table of formal/proverif/README.md has no such query that holds", query, name)
			}
		}
	}
	stated := regexp.MustCompile(`(\S+) (?:of the )?holds are .*? leaving (\S+) independent positive security results`)
	for _, document := range []string{filepath.Join("formal", "proverif", "README.md"), filepath.Join("formal", "proverif", "RESULTS.md")} {
		match := stated.FindStringSubmatch(foldDocument(t, document))
		if match == nil {
			t.Errorf("%s does not divide the holds in the form this test reads", document)
			continue
		}
		gotNamed, _ := statedCount(match[1])
		gotIndependent, _ := statedCount(match[2])
		if gotNamed != named || gotIndependent != independent {
			t.Errorf("%s divides the holds into %d named checks and %d independent results, and the table gives %d and %d", document, gotNamed, gotIndependent, named, independent)
		}
	}
	// RESULTS.md refers to the named checks by their number once more.
	listedAgain := regexp.MustCompile(`lists the (\S+) and says what "independent" means`)
	if match := listedAgain.FindStringSubmatch(foldDocument(t, filepath.Join("formal", "proverif", "RESULTS.md"))); match == nil {
		t.Error("formal/proverif/RESULTS.md does not refer to the list of named checks in the form this test reads")
	} else if n, _ := statedCount(match[1]); n != named {
		t.Errorf("formal/proverif/RESULTS.md says %q, and the table gives %d named checks", match[0], named)
	}
	// README.md lists the named checks in a parenthesis, a query or a group
	// of queries to each item. An item names a model's queries by number,
	// or is a group with its size in words, or is one query. The items add
	// up to the named checks, so that one dropped from the list fails here.
	parenthesis := regexp.MustCompile(`holds are named structural, bounded or specialization checks \(([^()]*)\)`)
	byNumber := regexp.MustCompile(`^(?:and )?[a-z]+ quer(?:y|ies) (\d+(?: and \d+)*)$`)
	group := regexp.MustCompile(`^(?:and )?the (\S+) .*\bqueries\b`)
	single := regexp.MustCompile(`^(?:and )?the .*\bquery$`)
	if match := parenthesis.FindStringSubmatch(foldDocument(t, filepath.Join("formal", "proverif", "README.md"))); match == nil {
		t.Error("formal/proverif/README.md does not list the named checks in the form this test reads")
	} else {
		listedChecks := 0
		for _, item := range strings.Split(match[1], ", ") {
			// A clause that says what the item before it restates.
			if strings.HasPrefix(item, "which is ") {
				continue
			}
			if numbers := byNumber.FindStringSubmatch(item); numbers != nil {
				listedChecks += len(strings.Split(numbers[1], " and "))
			} else if sized := group.FindStringSubmatch(item); sized != nil {
				n, ok := statedCount(sized[1])
				if !ok {
					t.Errorf("formal/proverif/README.md lists %q among the named checks, a group whose size this test does not read", item)
				}
				listedChecks += n
			} else if single.MatchString(item) {
				listedChecks++
			} else {
				t.Errorf("formal/proverif/README.md lists %q among the named checks, which this test does not read", item)
			}
		}
		if listedChecks != named {
			t.Errorf("the list of named checks in formal/proverif/README.md adds up to %d queries, and the table gives %d named checks", listedChecks, named)
		}
		for _, item := range []string{
			"insider query 2, which is the trust-wiring assertion of auth query 6",
			"rollback query 2, which is the agreement of auth query 4",
		} {
			if !strings.Contains(match[1], item) {
				t.Errorf("the list of named checks in formal/proverif/README.md does not have %q", item)
			}
		}
	}
	// Every other number of independent results a document states is the
	// same one.
	again := regexp.MustCompile(`that the (\S+) are independent of one another`)
	if match := again.FindStringSubmatch(foldDocument(t, filepath.Join("formal", "proverif", "README.md"))); match == nil {
		t.Error("formal/proverif/README.md does not say what independent does not mean in the form this test reads")
	} else if n, _ := statedCount(match[1]); n != independent {
		t.Errorf("formal/proverif/README.md says %q, and the table gives %d independent results", match[0], independent)
	}

	if claim := held["rollback.pv"][2]; !strings.HasPrefix(claim, "Named specialization of `auth.pv` query 4") {
		t.Errorf("the table says of rollback.pv query 2 %q, which does not name the query it restates", claim)
	}
	if claim := held["envelope.pv"][2]; !strings.Contains(claim, "already follows from query 1") || !strings.Contains(claim, "holds by shape") {
		t.Errorf("the table says of envelope.pv query 2 %q, which does not say what follows from query 1 and what holds by shape", claim)
	}
}
