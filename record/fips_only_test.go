// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"crypto/fips140"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// recordFIPSOnlyCopy names the environment variable that marks a copy of
// the test binary that TestRecordLayerWorksInFIPS140OnlyMode runs.
const recordFIPSOnlyCopy = "AKE_RECORD_TEST_FIPS140_ONLY_COPY"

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
	fipsOnlyHeld     = "FIPS 140-only mode held in edo.dev/ake/record: enforced in one copy, refused in a copy with fips140=on"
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

// In FIPS 140-only mode the record layer works through its API as it does
// everywhere else: that mode refuses AES-GCM under an IV the caller gives,
// and every record is sealed under an IV drawn by Go's cryptographic module
// (its SP 800-90A DRBG in FIPS mode, the operating system's generator
// otherwise), never from crypto/rand.Reader.
// The mode is set when a process starts, so the test runs a copy of itself
// with GODEBUG=fips140=only, and there a Channel pair exchanges a record
// each way, a Driver pair carries out a rekey and exchanges a record each
// way on the new epoch, and a Link pair settles on a channel from a
// handshake and exchanges a record each way, the hybrid seams of the
// in-band rekey agree on an X25519 and an ML-KEM-1024 shared secret and
// verify an identity's signatures on an offer and an answer, and a
// Channel pair carries out an in-band rekey and exchanges a record each way
// on the new epoch. The five subtests, fipsOnlyChannel, fipsOnlyDriver,
// fipsOnlyLink, fipsOnlySeam and fipsOnlyInband, are its exercises: each
// calls done as its last statement, and the copy requires each to have
// reached it; it then logs fipsOnlyEnforced as its last statement, after
// its check found the mode enforced. runFIPSOnlyCopies holds only that this
// copy skips nothing, passes and logs that line, and that a copy run with
// GODEBUG=fips140=on fails at the check.
func TestRecordLayerWorksInFIPS140OnlyMode(t *testing.T) {
	if os.Getenv(recordFIPSOnlyCopy) == "" {
		runFIPSOnlyCopies(t, "TestRecordLayerWorksInFIPS140OnlyMode", recordFIPSOnlyCopy)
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
	t.Run("Channel", func(t *testing.T) { fipsOnlyChannel(t, exercises) })
	t.Run("Driver", func(t *testing.T) { fipsOnlyDriver(t, exercises) })
	t.Run("Link", func(t *testing.T) { fipsOnlyLink(t, exercises) })
	t.Run("Seam", func(t *testing.T) { fipsOnlySeam(t, exercises) })
	t.Run("Inband", func(t *testing.T) { fipsOnlyInband(t, exercises) })
	exercises.require(t, map[string]int{"fipsOnlyChannel": 1, "fipsOnlyDriver": 1, "fipsOnlyLink": 1, "fipsOnlySeam": 1, "fipsOnlyInband": 1})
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

func fipsOnlyChannel(t *testing.T, exercises fipsExercises) {
	aliceSession, bobSession, cleanup, err := exampleSessionPair("record-fips/channel")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	for _, c := range []struct {
		name     string
		from, to *record.Channel
	}{{"alice to bob", alice, bob}, {"bob to alice", bob, alice}} {
		sealed, err := c.from.Seal([]byte(c.name), []byte("aad"))
		if err != nil {
			t.Fatalf("%s: Seal: %v", c.name, err)
		}
		opened, err := c.to.Open(sealed, []byte("aad"))
		if err != nil || string(opened) != c.name {
			t.Fatalf("%s: Open = %q, %v", c.name, opened, err)
		}
	}
	exercises.done("fipsOnlyChannel")
}

func fipsOnlyDriver(t *testing.T, exercises fipsExercises) {
	aliceIdentity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer aliceIdentity.Zero()
	bobIdentity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bobIdentity.Zero()
	const appInfo = "record-fips/driver"
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	opts := record.DriverOptions{ResendInterval: 2 * time.Second, RekeyTimeout: time.Minute}
	newDriver := func(session *ake.Session) *record.Driver {
		channel, err := record.NewChannel(session, record.ChannelOptions{})
		if err != nil {
			t.Fatal(err)
		}
		driver, err := record.NewDriver(channel, opts)
		if err != nil {
			t.Fatal(err)
		}
		return driver
	}
	alice, bob := newDriver(aliceSession), newDriver(bobSession)
	defer alice.Zero()
	defer bob.Zero()
	now := time.Unix(1_800_000_000, 0)
	var delivered []string
	deliver := func(to *record.Driver, frames [][]byte) [][]byte {
		t.Helper()
		var reply [][]byte
		for _, frame := range frames {
			out, err := to.Receive(now, frame)
			if err != nil {
				t.Fatal(err)
			}
			if out.Dropped != nil {
				t.Fatalf("a frame was dropped: %v", out.Dropped)
			}
			if out.Delivered {
				delivered = append(delivered, string(out.Plaintext))
			}
			reply = append(reply, out.Send...)
		}
		return reply
	}

	aliceNext, bobNext, nextCleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, appInfo)
	if err != nil {
		t.Fatal(err)
	}
	defer nextCleanup()
	added, err := bob.AddHandshake(now, bobNext)
	if err != nil {
		t.Fatal(err)
	}
	deliver(alice, added.Send)
	started, err := alice.StartRekey(now, aliceNext)
	if err != nil {
		t.Fatal(err)
	}
	// The confirmation, the reply, and the opener of the new epoch in each
	// direction.
	deliver(alice, deliver(bob, deliver(alice, deliver(bob, started.Send))))
	for _, d := range []*record.Driver{alice, bob} {
		if epoch, err := d.Epoch(); err != nil || epoch != 1 || d.Rekeying() {
			t.Fatalf("after the rekey: epoch %d, %v, rekeying %v; want epoch 1 and the rekey over", epoch, err, d.Rekeying())
		}
	}
	for _, c := range []struct {
		name     string
		from, to *record.Driver
	}{{"alice to bob", alice, bob}, {"bob to alice", bob, alice}} {
		frame, err := c.from.Seal([]byte(c.name))
		if err != nil {
			t.Fatalf("%s: Seal: %v", c.name, err)
		}
		deliver(c.to, [][]byte{frame})
	}
	if want := []string{"alice to bob", "bob to alice"}; !slices.Equal(delivered, want) {
		t.Fatalf("delivered %q, want %q", delivered, want)
	}
	exercises.done("fipsOnlyDriver")
}

func fipsOnlyLink(t *testing.T, exercises fipsExercises) {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()
	now := linkExampleStart
	up := func(e *linkExampleEnd) bool {
		s := e.link.Status()
		return s.Up && !s.Seeking && !s.Attempt && !s.Confirming
	}
	for range 20 {
		if up(alice) && up(bob) && alice.link.Status().Tag == bob.link.Status().Tag {
			break
		}
		now = now.Add(time.Second)
		alice.step(now)
		bob.step(now)
	}
	if !up(alice) || !up(bob) || alice.link.Status().Tag != bob.link.Status().Tag {
		t.Fatalf("the pair did not settle on one channel: alice %+v, bob %+v", alice.link.Status(), bob.link.Status())
	}
	for _, c := range []struct {
		name     string
		from, to *linkExampleEnd
	}{{"alice to bob", alice, bob}, {"bob to alice", bob, alice}} {
		frame, err := c.from.link.Seal([]byte(c.name))
		if err != nil {
			t.Fatalf("%s: Seal: %v", c.name, err)
		}
		c.to.frames = append(c.to.frames, frame)
		now = now.Add(time.Second)
		c.to.step(now)
		if !slices.Contains(c.to.delivered, c.name) {
			t.Fatalf("%s: delivered %q", c.name, c.to.delivered)
		}
	}
	exercises.done("fipsOnlyLink")
}
