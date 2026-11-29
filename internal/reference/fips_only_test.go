// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"crypto/fips140"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// fipsOnlyCopy names the environment variable that marks a copy of the
// test binary that TestReferenceRunsInFIPS140OnlyMode runs.
const fipsOnlyCopy = "AKE_TEST_REFERENCE_FIPS140_ONLY_COPY"

// The lines of the FIPS 140-only test: fipsOnlyRefused is what its copy
// fails with where fips140.Enforced() reports false, fipsOnlyEnforced what
// the copy logs as the last statement of the test function, which it
// reaches only where that check passed, no return or t.Fatal stopped the
// function before it, and fipsExercises.require found that each exercise
// reached its call of done as often as the test requires (an early return
// elsewhere, in a closure of the test function, in a helper an exercise
// calls or after done, is not seen), and fipsOnlyHeld, which names this
// package, what the test logs once both of its copies did as
// runFIPSOnlyCopies requires. The ci steps that run the FIPS 140-only tests
// require exactly one line that ends in fipsOnlyHeld for each package that
// has such a test.
const (
	fipsOnlyRefused  = "GODEBUG=fips140=only did not enforce FIPS 140-only mode"
	fipsOnlyEnforced = "fips140.Enforced() reported true in this copy, and the copy ran to its end"
	fipsOnlyHeld     = "FIPS 140-only mode held in edo.dev/ake/internal/reference: enforced in one copy, refused in a copy with fips140=on"
)

// runFIPSOnlyCopies runs the test name in two copies of the test binary,
// each marked by the environment variable copyVar. The copy run with
// GODEBUG=fips140=only reports no "--- SKIP: " line, so neither the test
// nor a subtest of it skipped, passes, and logs fipsOnlyEnforced, which the
// copy's test function logs as its last statement, after its check and its
// exercises: a copy whose test function returns or stops before that logs
// no such line, and the test fails. The copy run with GODEBUG=fips140=on, a
// FIPS mode that is enabled and refuses nothing, fails with fipsOnlyRefused,
// the message of the copy's Enforced check, and logs no fipsOnlyEnforced,
// so that check is what stops a copy in which the mode is not enforced. The
// test logs fipsOnlyHeld only where the control failed at that check, and
// fails otherwise: a control that is not run, or that fails at another
// check, as a copy run without FIPS mode fails at the Enabled check, leaves
// the package without the line the ci steps require.
func runFIPSOnlyCopies(t *testing.T, name, copyVar string) {
	t.Helper()
	run := func(godebug string) (string, error) {
		copied := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.count=1", "-test.v")
		copied.Env = append(os.Environ(), godebug, copyVar+"=1")
		output, err := copied.CombinedOutput()
		return string(output), err
	}
	output, err := run("GODEBUG=fips140=only")
	var skipped []string
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "--- SKIP: ") {
			skipped = append(skipped, strings.TrimSpace(line))
		}
	}
	if len(skipped) > 0 {
		t.Fatalf("the copy of the test in FIPS 140-only mode skipped: %s\n%s", strings.Join(skipped, "; "), output)
	}
	if err != nil || !strings.Contains(output, "--- PASS: "+name) || !strings.Contains(output, fipsOnlyEnforced) {
		t.Fatalf("the copy of the test in FIPS 140-only mode did not pass after logging %q: %v\n%s", fipsOnlyEnforced, err, output)
	}
	output, err = run("GODEBUG=fips140=on")
	if err != nil && strings.Contains(output, fipsOnlyRefused) && !strings.Contains(output, fipsOnlyEnforced) {
		t.Log(fipsOnlyHeld)
		return
	}
	t.Fatalf("the copy of the test in FIPS 140 mode without enforcement did not fail with %q: %v\n%s", fipsOnlyRefused, err, output)
}

// The Delivery over two Links and the group layer of a Cluster run in FIPS
// 140-only mode. The mode is set when a process starts, so the test runs a
// copy of itself with GODEBUG=fips140=only and checks the calls there.
// The two subtests are its exercises: each calls done as its last
// statement, and the copy requires each to have reached it; it then logs
// fipsOnlyEnforced as its last statement, after its check found the mode
// enforced. runFIPSOnlyCopies holds only that this copy skips nothing,
// passes and logs that line, and that a copy run with GODEBUG=fips140=on
// fails at the check.
//
// Two parties, each with a Link and a Delivery, open a channel, exchange
// messages both ways, rekey at the end that started the channel, and go on
// in the new epoch: every message is handed over once and in order (act
// checks each one), both ends complete the rekey and seal in epoch 1, and
// nothing is left queued. Three members join a Cluster over pairwise
// sessions, and a group message sealed under the current epoch and one
// sealed under the initial key open at the other members.
func TestReferenceRunsInFIPS140OnlyMode(t *testing.T) {
	if os.Getenv(fipsOnlyCopy) == "" {
		runFIPSOnlyCopies(t, "TestReferenceRunsInFIPS140OnlyMode", fipsOnlyCopy)
		return
	}
	if !fips140.Enabled() {
		t.Fatal("GODEBUG=fips140=only did not set FIPS 140 mode")
	}
	// Enabled alone holds for fips140=on as well, which refuses nothing:
	// the copy has to run where the mode is enforced.
	if !fips140.Enforced() {
		t.Fatal(fipsOnlyRefused)
	}
	exercises := fipsExercises{}
	const delivery, cluster = "a Delivery through a rekey", "a Cluster's group messages"
	t.Run(delivery, func(t *testing.T) {
		path := deliveryPath{Loss: 0.05, Dup: 0.02, MinDelay: 10 * time.Millisecond, MaxDelay: 100 * time.Millisecond}
		n := newDeliveryNet(t, 140, DeliveryOptions{}, path)
		n.traffic(10*time.Second, [2]int{10, 10}, nil)
		initiator, err := n.rekey()
		if err != nil {
			t.Fatal(err)
		}
		n.traffic(DriverRekeyTimeout+10*time.Second, [2]int{10, 10}, nil)
		n.drain(time.Minute, "after the rekey")
		for i, e := range n.ends {
			status := e.link.Status()
			if got := e.count(record.LinkRekeyCompleted); got != 1 || status.Epoch != 1 {
				t.Errorf("end %d (initiator %d) completed %d rekeys and seals in epoch %d: want one and epoch 1", i, initiator, got, status.Epoch)
			}
			if e.got == 0 || e.got != n.ends[1-i].sent || e.d.Status().Queued != 0 {
				t.Errorf("end %d was handed %d of the peer's %d messages with %d queued: want every one and none queued", i, e.got, n.ends[1-i].sent, e.d.Status().Queued)
			}
		}
		exercises.done(delivery)
	})
	t.Run(cluster, func(t *testing.T) {
		c := newTestCluster(t)
		ids := []string{"n1", "n2", "n3"}
		for _, id := range ids {
			if _, err := c.Join(id); err != nil {
				t.Fatalf("join %s: %v", id, err)
			}
		}
		sender, _ := c.Member(ids[0])
		current, err := sender.GroupSeal([]byte("current epoch"))
		if err != nil {
			t.Fatal(err)
		}
		fallback, err := sender.GroupSealFallback([]byte("initial key"))
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids[1:] {
			m, _ := c.Member(id)
			for _, want := range []struct {
				message   *GroupMessage
				plaintext string
			}{{current, "current epoch"}, {fallback, "initial key"}} {
				if pt, err := m.GroupOpen(want.message); err != nil || !bytes.Equal(pt, []byte(want.plaintext)) {
					t.Errorf("member %s opened %q, %v: want %q", id, pt, err, want.plaintext)
				}
			}
		}
		exercises.done(cluster)
	})
	exercises.require(t, map[string]int{delivery: 1, cluster: 1})
	// Logged last, so that the line says the test function reached its end.
	t.Log(fipsOnlyEnforced)
}

// fipsExercises counts, by name, how often each exercise of a FIPS 140-only
// copy reached its call of done. An exercise is a function of this file
// that calls done, after its last cryptographic call, as its last statement
// before it returns. done records only that the exercise reached that call:
// an early return in a helper the exercise calls, or in code after done, is
// not seen.
type fipsExercises map[string]int

// done records that the exercise name reached its call of done.
func (e fipsExercises) done(name string) { e[name]++ }

// require fails the test, naming each exercise that reached its call of
// done other than as often as want gives, and each that reached it and is
// not in want.
func (e fipsExercises) require(t *testing.T, want map[string]int) {
	t.Helper()
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if e[name] != want[name] {
			t.Errorf("the exercise %s reached its call of done %d times, want %d", name, e[name], want[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(e)) {
		if _, ok := want[name]; !ok {
			t.Errorf("the exercise %s reached its call of done %d times and is not in want", name, e[name])
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}
