// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Go 1.27 enables JSON v2 by default. The full CI run exercises that default
// on every release in the matrix, and one minimum-line run retains coverage
// of the documented JSON v1 behavior.
func TestTheWorkflowRunsBothJSONImplementations(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, jobs := readCIWorkflow(t, string(raw))
	var fullRuns, v1Runs int
	for _, job := range jobs {
		for _, step := range job.steps {
			if step["name"] == "test (jsonv2, short)" {
				t.Error("CI still has a separate step for the Go 1.26 JSON experiment")
			}
			if step["name"] != "test (full)" {
				if step["name"] == "test (encoding/json v1)" {
					v1Runs++
					if step["if"] != "matrix.go == '1.27'" || !strings.Contains(step["run"], "GOEXPERIMENT=nojsonv2 go test -short -count=1 -timeout 30m ./...") {
						t.Errorf("the JSON v1 run is not the minimum-line root suite: if=%q run=%q", step["if"], step["run"])
					}
				}
				continue
			}
			fullRuns++
			if step["if"] != "" || strings.Contains(step["env"]+step["run"], "GOEXPERIMENT") {
				t.Error("the full suite must exercise the default JSON implementation on every release in the matrix")
			}
			if !strings.Contains(step["run"], "go test -count=1 -timeout 60m ./...") {
				t.Errorf("the full run does not exercise all packages: %s", step["run"])
			}
		}
	}
	if fullRuns != 1 {
		t.Errorf("found %d full CI runs, want one", fullRuns)
	}
	if v1Runs != 1 {
		t.Errorf("found %d encoding/json v1 CI runs, want one", v1Runs)
	}
}
