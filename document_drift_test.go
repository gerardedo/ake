// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// AGENTS.md gives the test commands the continuous integration runs, flag
// for flag: the race run with -short, the full run with its own time limit,
// and the short run for a 32-bit target. A flag that is dropped from
// AGENTS.md, or changed in the workflow alone, fails here. CONTRIBUTING.md
// deliberately gives contributors a short local check and points to CI for
// the complete gate.
func TestDocumentsGiveTheTestCommandsOfTheWorkflow(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	// stepBody returns the lines of a step after its name.
	stepBody := func(step string) string {
		_, body, named := strings.Cut(workflow, "- name: "+step+"\n")
		if !named {
			t.Fatalf("the ci workflow has no step %q", step)
		}
		// The step ends where the next one begins.
		body, _, _ = strings.Cut(body, "- name: ")
		return body
	}
	// command returns the root module's command of a step and, where the
	// step also runs one in the conformance module, that one.
	command := func(step string) (root, conformance string) {
		found := regexp.MustCompile(`(?m)^\s+run: (\S.*)$`).FindStringSubmatch(stepBody(step))
		if found == nil {
			t.Fatalf("the step %q of the ci workflow has no one-line command", step)
		}
		root, conformance, _ = strings.Cut(found[1], " && (cd conformance && ")
		return root, strings.TrimSuffix(conformance, ")")
	}
	race, raceConformance := command("test (race, short)")
	full, fullConformance := command("test (full)")
	narrow, _ := command("test (32-bit, short)")
	for _, rule := range []struct {
		name string
		has  bool
	}{
		{"the race run -short", strings.Contains(race, "-race -short ") && strings.Contains(raceConformance, "-race -short ")},
		{"the full run a time limit of its own", strings.Contains(full, " -timeout 60m ") && strings.Contains(fullConformance, " -timeout 60m ")},
		{"the full run neither -race nor -short", !strings.Contains(full, "-race") && !strings.Contains(full, "-short")},
		{"the 32-bit run GOARCH=386 and -short", strings.HasPrefix(narrow, "GOARCH=386 go test -short ") && strings.Contains(narrow, " -timeout ")},
		{"every run the whole module", strings.HasSuffix(race, " ./...") && strings.HasSuffix(full, " ./...") && strings.HasSuffix(narrow, " ./...")},
		{"the conformance runs the whole module", strings.HasSuffix(raceConformance, " ./...") && strings.HasSuffix(fullConformance, " ./...")},
	} {
		if !rule.has {
			t.Errorf("the test steps of the ci workflow do not give %s: %q, %q, %q", rule.name, race, full, narrow)
		}
	}
	// The race run and the full run set the variable that turns the Python
	// cross-check on, in the environment of the step itself.
	crossCheck := regexp.MustCompile(`(?m)^\s+env:\n\s+AKE_CROSSCHECK: "1"\n\s+run: `)
	for _, step := range []string{"test (race, short)", "test (full)"} {
		if !crossCheck.MatchString(stepBody(step)) {
			t.Errorf("the step %q of the ci workflow does not set AKE_CROSSCHECK to 1 for its command", step)
		}
	}
	// The documents give each command on a line of its own: the two of the
	// root module with the variable that turns the Python cross-check on,
	// as the workflow sets it, the two of the conformance module together,
	// and the 32-bit run.
	want := []string{
		"AKE_CROSSCHECK=1 " + race,
		"AKE_CROSSCHECK=1 " + full,
		"(cd conformance && " + raceConformance + " && " + fullConformance + ")",
		narrow,
	}
	for _, document := range []string{"AGENTS.md"} {
		text, err := os.ReadFile(document)
		if err != nil {
			t.Fatal(err)
		}
		lines := map[string]bool{}
		for _, line := range strings.Split(string(text), "\n") {
			lines[strings.TrimSpace(line)] = true
		}
		for _, line := range want {
			if !lines[line] {
				t.Errorf("%s has no line %q, which is what the ci workflow runs", document, line)
			}
		}
		// Outside those lines, a sentence that speaks of the race detector
		// says that its run is the -short one, or that the full sizes run
		// without it: none promises the full suite under the race detector.
		prose := foldDocument(t, document)
		for _, line := range want {
			prose = strings.ReplaceAll(prose, line, "")
		}
		sentences := 0
		for _, sentence := range strings.SplitAfter(prose, ". ") {
			if !strings.Contains(sentence, "race detector") {
				continue
			}
			sentences++
			if !strings.Contains(sentence, "-short") && !strings.Contains(sentence, "without the race detector") {
				t.Errorf("%s speaks of the race detector without saying that its run uses -short: %q", document, strings.TrimSpace(sentence))
			}
		}
		if sentences == 0 {
			t.Errorf("%s does not say which run uses the race detector", document)
		}
	}
}

// AGENTS.md gives the fuzz and vulnerability commands of the continuous
// integration as the workflow runs them: govulncheck at the version the
// workflow installs, in both modules; a fuzz target the workflow names,
// with the workflow's -fuzztime and -fuzzminimizetime; and the fuzz time
// in words as the workflow gives it in seconds.
func TestAgentsGuideGivesTheFuzzAndVulnerabilityCommandsOfTheWorkflow(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	workflow := string(raw)
	agentsRaw, err := os.ReadFile("AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	agents := string(agentsRaw)

	installed := regexp.MustCompile(`go install golang\.org/x/vuln/cmd/govulncheck@(\S+)`).FindAllStringSubmatch(workflow, -1)
	if len(installed) != 1 {
		t.Fatalf("the ci workflow installs govulncheck %d times, want once", len(installed))
	}
	version := installed[0][1]
	for _, line := range []string{
		"go run golang.org/x/vuln/cmd/govulncheck@" + version + " ./...",
		"(cd conformance && go run golang.org/x/vuln/cmd/govulncheck@" + version + " ./...)",
	} {
		if !hasLine(agents, line) {
			t.Errorf("AGENTS.md has no line %q, which is what the ci workflow runs", line)
		}
	}
	if named := regexp.MustCompile(`govulncheck@(\S+)`).FindAllStringSubmatch(agents, -1); len(named) == 0 {
		t.Error("AGENTS.md does not give the govulncheck command")
	} else {
		for _, at := range named {
			if at[1] != version {
				t.Errorf("AGENTS.md runs govulncheck@%s, and the ci workflow installs %s", at[1], version)
			}
		}
	}

	fuzz := regexp.MustCompile(`-fuzztime (\d+)s -fuzzminimizetime (\S+)`).FindAllStringSubmatch(workflow, -1)
	if len(fuzz) != 1 {
		t.Fatalf("the ci workflow gives -fuzztime %d times, want once", len(fuzz))
	}
	seconds, minimize := fuzz[0][1], fuzz[0][2]
	guide := regexp.MustCompile(`(?m)^\s*go test (\S+) -run '\^\$' -fuzz '\^(\w+)\$' -fuzztime (\d+)s -fuzzminimizetime (\S+)$`).FindAllStringSubmatch(agents, -1)
	if len(guide) == 0 {
		t.Fatal("AGENTS.md gives no fuzz command")
	}
	for _, line := range guide {
		pkg, target := line[1], line[2]
		if !regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(pkg) + ` ` + target + `$`).MatchString(workflow) {
			t.Errorf("AGENTS.md fuzzes %s in %s, which the ci workflow does not name", target, line[1])
		}
		if line[3] != seconds || line[4] != minimize {
			t.Errorf("AGENTS.md fuzzes with -fuzztime %ss -fuzzminimizetime %s, and the ci workflow with -fuzztime %ss -fuzzminimizetime %s",
				line[3], line[4], seconds, minimize)
		}
	}
	words := map[string]string{"ten": "10", "twenty": "20", "thirty": "30", "sixty": "60"}
	said := readSentence(t, "AGENTS.md", foldDocument(t, "AGENTS.md"), `fuzzes each target named in the workflow for (\w+) seconds`)
	if words[said[0]] != seconds {
		t.Errorf("AGENTS.md says the workflow fuzzes each target for %s seconds, and it gives -fuzztime %ss", said[0], seconds)
	}
}

// hasLine reports whether text has line, without its indentation, as a line
// of its own.
func hasLine(text, line string) bool {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == line {
			return true
		}
	}
	return false
}

// Every ML-KEM parameter set a document names is the one of the suite.
func TestDocumentsNameTheParameterSetOfTheSuite(t *testing.T) {
	suite := regexp.MustCompile(`ML-KEM-\d+`).FindString(Suite)
	if suite == "" {
		t.Fatalf("the suite %q names no ML-KEM parameter set", Suite)
	}
	named := regexp.MustCompile(`ML-KEM-\d+`)
	for _, document := range []string{"README.md", "doc.go", "SPEC.md", "SECURITY.md", "AGENTS.md", "CONTRIBUTING.md", "prekey/doc.go", "record/doc.go"} {
		for _, name := range named.FindAllString(foldDocument(t, document), -1) {
			if name != suite {
				t.Errorf("%s names %s, and the suite is of %s", document, name, suite)
			}
		}
	}
	for _, document := range []string{"README.md", "doc.go", "SPEC.md"} {
		if !named.MatchString(foldDocument(t, document)) {
			t.Errorf("%s names no ML-KEM parameter set", document)
		}
	}
}

// Two sentences of the package documentation name an identifier that
// another identifier of the package could stand in for without the
// documentation ceasing to compile or to name existing API: the bound on an
// envelope's application info, which is not the bound on a handshake's, and
// the error after which a caller keeps its rollback floor, which is the one
// Bundle.Verify returns for a bundle below that floor.
func TestPackageDocumentationNamesTheEnvelopeBoundAndTheRollbackError(t *testing.T) {
	text := foldDocument(t, "doc.go")
	for _, row := range []struct {
		pattern, want, why string
	}{
		{`An envelope's application info is therefore at most (\w+) bytes`, "MaxEnvelopeAppInfoLen", "the bound SealEnvelope and OpenEnvelope apply"},
		{`Preserve the rollback floor when fetching a new bundle after (\w+)\.`, "ErrStaleBundle", "the error Bundle.Verify returns below the floor"},
	} {
		found := regexp.MustCompile(row.pattern).FindStringSubmatch(text)
		if found == nil {
			t.Errorf("doc.go has no sentence of the form %s", row.pattern)
			continue
		}
		if found[1] != row.want {
			t.Errorf("doc.go names %s where %s is %s", found[1], row.why, row.want)
		}
	}

	// What the two sentences say is what the code does.
	f := newProtocolFixture(t)
	if _, err := SealEnvelope(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: strings.Repeat("x", MaxEnvelopeAppInfoLen+1)}, nil, nil); err == nil {
		t.Error("SealEnvelope takes an application info longer than MaxEnvelopeAppInfoLen")
	}
	if MaxEnvelopeAppInfoLen >= MaxAppInfoLen {
		t.Error("MaxEnvelopeAppInfoLen is not below MaxAppInfoLen")
	}
	_, err := f.bundle.Verify(VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: f.b.Public(),
		Now: f.now.Add(time.Second), MaxAge: time.Hour, MinTimestamp: f.now.Add(time.Second),
	})
	if !errors.Is(err, ErrStaleBundle) || errors.Is(err, ErrInvalidMessage) {
		t.Errorf("Verify of a bundle below the rollback floor = %v, want ErrStaleBundle", err)
	}
}
