// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The package documentation says which calls that print a key, a seed or a
// restore or stored form raw go vet's printf check reports. The test writes
// each of those calls into a module of its own that requires this one, runs
// go vet's printf check on it, and compares every report, and every call
// left unreported, with what the documentation says.
func TestGoVetReportsThePrintCallsTheDocumentationSays(t *testing.T) {
	text := foldDocument(t, "doc.go")
	values := readSentence(t, "doc.go", text,
		`go vet's printf check (reports|does not report) %w with any of these values, and %p with a restore or stored form, `+
			`and (reports|does not report) %p with an X25519PrivateKey or an array that holds an MLKEMSeed\.`)
	pointers := readSentence(t, "doc.go", text,
		`go vet's printf check (reports|does not report) such a call for a slice of these pointers, and (not for|for) an \[\]any\.`)
	formsReported, keyReported := values[0] == "reports", values[1] == "reports"
	pointerSliceReported, anySliceReported := pointers[0] == "reports", pointers[1] == "for"

	// Each call is one line of the probe, with what the documentation says
	// go vet does with it.
	calls := []struct {
		call     string
		reported bool
	}{
		{`fmt.Errorf("%w", key)`, formsReported},
		{`fmt.Errorf("%w", seed)`, formsReported},
		{`fmt.Errorf("%w", seeds)`, formsReported},
		{`fmt.Errorf("%w", spk)`, formsReported},
		{`fmt.Errorf("%w", otk)`, formsReported},
		{`fmt.Errorf("%w", epoch)`, formsReported},
		{`fmt.Errorf("%w", oneTime)`, formsReported},
		{`fmt.Errorf("%w", replenishment)`, formsReported},
		{`fmt.Sprintf("%p", spk)`, formsReported},
		{`fmt.Sprintf("%p", otk)`, formsReported},
		{`fmt.Sprintf("%p", epoch)`, formsReported},
		{`fmt.Sprintf("%p", oneTime)`, formsReported},
		{`fmt.Sprintf("%p", replenishment)`, formsReported},
		{`fmt.Sprintf("%p", key)`, keyReported},
		{`fmt.Sprintf("%p", seeds)`, keyReported},
		{`fmt.Sprintf("%s", []*ake.SignedPreKeyRestoreParams{&spk})`, pointerSliceReported},
		{`fmt.Sprintf("%s", []*prekey.PrivateEpoch{&epoch})`, pointerSliceReported},
		{`fmt.Sprintf("%s", []any{&spk})`, anySliceReported},
		{`fmt.Sprintf("%s", []any{&epoch})`, anySliceReported},
	}
	var probe strings.Builder
	probe.WriteString(`package probe

import (
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

func Calls(key ake.X25519PrivateKey, seed ake.MLKEMSeed, seeds [1]ake.MLKEMSeed,
	spk ake.SignedPreKeyRestoreParams, otk ake.OneTimePreKeyRestoreParams,
	epoch prekey.PrivateEpoch, oneTime prekey.PrivateOneTimePreKey, replenishment prekey.PrivateReplenishment) []any {
	return []any{
`)
	callAt := map[int]int{} // line of the probe → index in calls
	line := strings.Count(probe.String(), "\n")
	for i, c := range calls {
		line++
		callAt[line] = i
		probe.WriteString("\t\t" + c.call + ",\n")
	}
	probe.WriteString("\t}\n}\n")

	tool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go tool is not on the path, so go vet cannot be asked")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile("go.sum")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go.mod":   "module probe\n\ngo 1.26.0\n\nrequire edo.dev/ake v0.0.0\n\nreplace edo.dev/ake => " + strconv.Quote(root) + "\n",
		"go.sum":   string(sums),
		"probe.go": probe.String(),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// Only the printf check runs, and only its own wording counts as a
	// report: a type error or another check's diagnostic on a line of the probe
	// fails the test instead of standing in for one.
	vet := exec.CommandContext(ctx, tool, "vet", "-printf", ".")
	vet.Dir = dir
	// The probe's go.mod names this module alone; -mod=mod lets the go tool
	// add the modules it requires, whose sums go.sum holds.
	vet.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	output, err := vet.CombinedOutput()
	reports := regexp.MustCompile(`(?m)probe\.go:(\d+):\d+: (.*)$`).FindAllStringSubmatch(string(output), -1)
	if err != nil && len(reports) == 0 {
		t.Fatalf("go vet: %v\n%s", err, output)
	}
	printfReport := regexp.MustCompile(`^(fmt\.(?:Errorf|Sprintf)) format (%\w) has arg \S.* of wrong type `)
	reported := make([]string, len(calls))
	for _, report := range reports {
		at, _ := strconv.Atoi(report[1])
		i, isCall := callAt[at]
		if !isCall {
			t.Fatalf("go vet reports line %d of the probe, which holds no call: %s\n%s", at, report[2], output)
		}
		// The report names the function and the verb of the call on its line.
		printf := printfReport.FindStringSubmatch(report[2])
		if printf == nil || !strings.HasPrefix(calls[i].call, printf[1]+`("`+printf[2]+`"`) {
			t.Fatalf("go vet writes, for line %d of the probe, %s, which is not the printf check's report on %s\n%s", at, report[2], calls[i].call, output)
		}
		reported[i] = report[2]
	}
	for i, c := range calls {
		if got := reported[i] != ""; got != c.reported {
			t.Errorf("go vet reports %s: %v, and the documentation says %v %s", c.call, got, c.reported, reported[i])
		}
	}
	t.Logf("go vet reports %d of %d calls", len(reports), len(calls))
}
