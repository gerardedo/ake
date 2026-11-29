// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"edo.dev/ake"
)

// directionOf is the direction of the records an endpoint seals, from
// whether it started the channel.
func directionOf(initiator bool) Direction {
	if initiator {
		return InitiatorToResponder
	}
	return ResponderToInitiator
}

// The direction of a record's position is the sealer's role on the
// channel, the same at both ends: each end of a Link pair seals records
// whose Direction follows from its LinkStatus.Initiator, the peer's
// OpenedAt holds that same Direction, and the two ends' directions differ.
func TestRecordPositionDirectionIsTheSealersRoleAtBothEnds(t *testing.T) {
	n := upLinkSim(t)
	seen := map[Direction]bool{}
	for _, e := range []*simEnd{n.a, n.b} {
		for i := range 3 {
			frame, pos, err := e.l.SealNumbered([]byte(fmt.Sprintf("%s %d", e.name, i)))
			if err != nil {
				t.Fatal(err)
			}
			if want := directionOf(e.l.Status().Initiator); pos.Direction != want {
				t.Fatalf("%s, which started the channel: %v, sealed in direction %v", e.name, e.l.Status().Initiator, pos.Direction)
			}
			out, err := e.peer.l.Receive(n.now, frame)
			if err != nil || !out.Delivered || out.OpenedAt != pos {
				t.Fatalf("%s's record sealed at %+v opened at %+v (delivered %v, %v)", e.name, pos, out.OpenedAt, out.Delivered, err)
			}
			n.handle(e.peer, out)
			seen[pos.Direction] = true
		}
	}
	if len(seen) != 2 {
		t.Fatalf("the two ends sealed in the directions %v", seen)
	}
}

// The positions of a Link tell its records apart across its channels unless
// two of them have equal tags: the records a Link seals before and after its
// channel is replaced, which are numbered from zero again, all have
// positions of their own, and those with the same numbers differ in Tag,
// as two tags drawn for ideal outputs differ except with probability 2^-64.
// The positions of a Driver tell apart the records of that Driver only: the
// first record each of two Drivers seals in one direction has the same
// position, the zero tag, that direction, epoch 0 and sequence number 0,
// and a map keyed by the Driver and the position tells them apart.
// RecordPosition's documentation says so, and it and SPEC.md section 13
// name both tags a Link refuses: the all-zero tag, which it refuses for a
// channel, and one it holds.
func TestRecordPositionsTellApartTheRecordsOfALinkAndOfOneDriver(t *testing.T) {
	n := upLinkSim(t)
	byNumbers := map[[2]uint64][]RecordPosition{}
	seen := map[RecordPosition]bool{}
	seal := func(stage string) {
		t.Helper()
		for i := range 3 {
			frame, pos, err := n.a.l.SealNumbered([]byte(fmt.Sprintf("%s %d", stage, i)))
			if err != nil {
				t.Fatal(err)
			}
			if seen[pos] {
				t.Fatalf("%s: the Link gave two records the position %+v", stage, pos)
			}
			seen[pos] = true
			key := [2]uint64{uint64(pos.Epoch), pos.Sequence}
			byNumbers[key] = append(byNumbers[key], pos)
			out, err := n.b.l.Receive(n.now, frame)
			if err != nil {
				t.Fatal(err)
			}
			n.handle(n.b, out)
		}
	}
	seal("the first channel")
	first := n.a.l.Status().Tag
	n.rebuild(n.a)
	for i := 0; i < 200 && (n.a.l.Status().Tag == first || !n.settled()); i++ {
		n.run(linkResend)
	}
	if n.a.l.Status().Tag == first || !n.settled() {
		t.Fatalf("the channel was not replaced: %s", n.describe())
	}
	seal("the channel that replaced the first")
	for _, positions := range byNumbers {
		if len(positions) == 2 {
			if p, q := positions[0], positions[1]; p.Tag == q.Tag {
				t.Fatalf("records with the same numbers on two channels at %+v and %+v", p, q)
			}
		}
	}

	type keyed struct {
		driver *Driver
		pos    RecordPosition
	}
	byDriver := map[keyed]bool{}
	var firsts []RecordPosition
	for range 2 {
		a, _ := testDrivers(t)
		_, pos, err := a.SealNumbered([]byte("first"))
		if err != nil {
			t.Fatal(err)
		}
		firsts = append(firsts, pos)
		byDriver[keyed{a, pos}] = true
	}
	if want := (RecordPosition{Direction: InitiatorToResponder}); firsts[0] != want || firsts[1] != want {
		t.Fatalf("the first records of two Drivers are at %+v and %+v, want both at %+v", firsts[0], firsts[1], want)
	}
	if len(byDriver) != 2 {
		t.Fatal("keyed by the Driver as well, the two first records are not told apart")
	}
	const scope = "A Driver has no tag, and a new Driver, as for a rebuilt channel, numbers from zero again: a Driver's positions tell apart the records of that Driver only, every Driver's first record of each direction has the same position, and a layer that keys records by position across Drivers keys them by the Driver as well."
	if !strings.Contains(foldDocument(t, "link.go"), scope) {
		t.Errorf("the documentation of RecordPosition does not say: %s", scope)
	}
	refused := []statedNumber{{
		`a Link refuses only (the all-zero tag and one|one) equal to a tag it holds`,
		[]string{map[string]string{"refuses": "the all-zero tag and one", "accepts": "one"}[zeroTagFrame(t)]},
	}}
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), refused)
	checkStatedNumbers(t, "SPEC.md section 13", specLinkSection(t), refused)
}

// Direction's text form is its name, and Direction(n) for a value without
// one; UnmarshalText reads back every value MarshalText writes, refuses
// other text with ErrMalformed and a nil receiver with ake.ErrUsage, and
// leaves the direction as it was when it refuses.
func TestDirectionTextForm(t *testing.T) {
	for d, name := range map[Direction]string{
		NoDirection:          "none",
		InitiatorToResponder: "initiator to responder",
		ResponderToInitiator: "responder to initiator",
		Direction(3):         "Direction(3)",
		Direction(255):       "Direction(255)",
	} {
		if d.String() != name {
			t.Errorf("Direction %d is written %q, want %q", uint8(d), d.String(), name)
		}
	}
	for n := range 256 {
		d := Direction(n)
		text, err := d.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Direction
		if err := back.UnmarshalText(text); err != nil || back != d {
			t.Fatalf("Direction %d written as %q reads back as %d, %v", n, text, back, err)
		}
		var numbered Direction
		if err := numbered.UnmarshalText([]byte(fmt.Sprintf("Direction(%d)", n))); err != nil || numbered != d {
			t.Fatalf("Direction(%d) reads as %d, %v", n, numbered, err)
		}
	}
	for _, text := range []string{"", "Initiator to responder", "Direction(256)", "Direction(01)", "Direction(-1)", "sent"} {
		d := ResponderToInitiator
		if err := d.UnmarshalText([]byte(text)); !errors.Is(err, ErrMalformed) || d != ResponderToInitiator {
			t.Errorf("UnmarshalText(%q) = %v and leaves %v, want ErrMalformed and the direction unchanged", text, err, d)
		}
	}
	if err := (*Direction)(nil).UnmarshalText([]byte("none")); !errors.Is(err, ake.ErrUsage) {
		t.Errorf("UnmarshalText on a nil Direction = %v, want ake.ErrUsage", err)
	}
}

// Driver.SealNumbered seals as Seal does and returns the position its
// record header carries, with the zero tag; DriverOutput.OpenedAt at the
// peer holds that position, in the epoch a rekey leads to as well, and the
// two ends seal in different directions, the initiator's from the
// initiator to the responder. Records sealed one after another with
// nothing between take consecutive sequence numbers.
func TestDriverSealNumberedPositionIsTheHeadersAndThePeersOpenedAt(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	check := func(stage string, epoch uint32) {
		t.Helper()
		for _, c := range []struct {
			name      string
			from, to  *Driver
			direction Direction
		}{{"the initiator", a, b, InitiatorToResponder}, {"the responder", b, a, ResponderToInitiator}} {
			var last RecordPosition
			for i := range 3 {
				message := fmt.Sprintf("%s %s %d", stage, c.name, i)
				frame, pos, err := c.from.SealNumbered([]byte(message))
				if err != nil {
					t.Fatalf("%s: %s seals: %v", stage, c.name, err)
				}
				if got := driverHeaderPosition(t, frame); got != pos {
					t.Fatalf("%s: %s's SealNumbered returned %+v for a record whose header holds %+v", stage, c.name, pos, got)
				}
				if pos.Tag != (ChannelTag{}) || pos.Direction != c.direction || pos.Epoch != epoch {
					t.Fatalf("%s: %s sealed at %+v; want the zero tag, direction %v and epoch %d", stage, c.name, pos, c.direction, epoch)
				}
				if i > 0 && pos != (RecordPosition{Direction: last.Direction, Epoch: last.Epoch, Sequence: last.Sequence + 1}) {
					t.Fatalf("%s: %s sealed at %+v after %+v with nothing between", stage, c.name, pos, last)
				}
				last = pos
				out := receive(t, stage, c.to, now, frame)
				if !out.Delivered || string(out.Plaintext) != message || !out.Opened || out.OpenedAt != pos {
					t.Fatalf("%s: the record %s sealed at %+v opened with OpenedAt %+v, opened %v, delivered %v", stage, c.name, pos, out.OpenedAt, out.Opened, out.Delivered)
				}
			}
		}
	}
	check("epoch 0", 0)
	freshA, freshB := testSessions(t)
	driveRekey(t, a, b, now, freshA, freshB)
	check("after a rekey", 1)
}

// DriverOutput.OpenedAt holds the position of every record that sets
// Opened, not only of application data: the record that opens a new
// epoch, a record of a type the Driver does not know and a record without
// a type, the last two dropped with ErrDriverRecord.
func TestDriverOpenedAtIsSetForEveryRecordThatOpens(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	sealed := func(kind []byte) []byte {
		t.Helper()
		a.sealMu.Lock()
		defer a.sealMu.Unlock()
		wire, err := a.ch.Seal(kind, a.aad)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte{frameRecord}, wire...)
	}
	for _, c := range []struct {
		what  string
		frame []byte
	}{
		{"a record of an unknown type", sealed([]byte{0x7f, 'x'})},
		{"a record without a type", sealed(nil)},
	} {
		out, err := b.Receive(now, c.frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Opened || !errors.Is(out.Dropped, ErrDriverRecord) || out.OpenedAt != driverHeaderPosition(t, c.frame) {
			t.Fatalf("%s: opened %v at %+v, dropped %v; want it opened at %+v and dropped with ErrDriverRecord", c.what, out.Opened, out.OpenedAt, out.Dropped, driverHeaderPosition(t, c.frame))
		}
	}

	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	replied := receive(t, "confirmation", b, now, one(t, "StartRekey", started))
	activated := receive(t, "reply", a, now, one(t, "confirmation", replied))
	opener := one(t, "reply", activated)
	followed := receive(t, "the record that opens epoch 1", b, now, opener)
	if want := driverHeaderPosition(t, opener); !followed.Opened || followed.Delivered || followed.OpenedAt != want || want.Epoch != 1 {
		t.Fatalf("the record that opens epoch 1: opened %v, delivered %v, at %+v; want it opened at %+v", followed.Opened, followed.Delivered, followed.OpenedAt, want)
	}
}

// DriverOutput.OpenedAt is the zero position whenever Opened is false: a
// record that does not open, as a replay does not, a control frame, which is
// not sealed, and a frame too short to be one. Driver.SealNumbered returns
// what Seal returns, and the zero position with it, after Zero and on a nil
// Driver.
func TestDriverOpenedAtIsZeroWheneverOpenedIsFalseAndSealNumberedRefusesWhatSealRefuses(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	frame, pos, err := a.SealNumbered([]byte("once"))
	if err != nil {
		t.Fatal(err)
	}
	if out := receive(t, "the record", b, now, frame); out.OpenedAt != pos {
		t.Fatalf("the record opened at %+v, sealed at %+v", out.OpenedAt, pos)
	}
	freshA, freshB := testSessions(t)
	if _, err := b.AddHandshake(now, freshB); err != nil {
		t.Fatal(err)
	}
	started, err := a.StartRekey(now, freshA)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what  string
		frame []byte
	}{
		{"the record again", frame},
		{"a control frame", one(t, "StartRekey", started)},
		{"an empty frame", nil},
		{"a frame of one byte", []byte{frameRecord}},
	} {
		out, err := b.Receive(now, c.frame)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if out.Opened || out.OpenedAt != (RecordPosition{}) {
			t.Errorf("%s: opened %v at %+v; want the zero position whenever Opened is false", c.what, out.Opened, out.OpenedAt)
		}
	}

	a.Zero()
	if _, sealErr := a.Seal([]byte("after Zero")); !errors.Is(sealErr, ErrClosed) {
		t.Fatalf("Seal after Zero = %v", sealErr)
	}
	frame, pos, err = a.SealNumbered([]byte("after Zero"))
	if !errors.Is(err, ErrClosed) || frame != nil || pos != (RecordPosition{}) {
		t.Fatalf("SealNumbered after Zero = %d bytes at %+v, %v; want ErrClosed and the zero position", len(frame), pos, err)
	}
	var nilDriver *Driver
	if _, pos, err := nilDriver.SealNumbered(nil); !errors.Is(err, ake.ErrUsage) || pos != (RecordPosition{}) {
		t.Fatalf("SealNumbered on a nil Driver = %+v, %v; want ake.ErrUsage and the zero position", pos, err)
	}
}

// Driver.SealNumbered called from several goroutines at once, beside Seal,
// gives every record a position of its own, each the one in the header of
// the record it returned. The race detector checks the calls.
func TestDriverSealNumberedConcurrentCallsGiveDistinctPositions(t *testing.T) {
	a, _ := testDrivers(t)
	const goroutines, each = 8, 50
	positions := make(chan RecordPosition, goroutines*each)
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				if g%2 == 1 && i%2 == 1 {
					if _, err := a.Seal([]byte("unnumbered")); err != nil {
						t.Error(err)
						return
					}
				}
				frame, pos, err := a.SealNumbered([]byte("numbered"))
				if err != nil {
					t.Error(err)
					return
				}
				if got := driverHeaderPosition(t, frame); got != pos {
					t.Errorf("SealNumbered returned %+v for a record whose header holds %+v", pos, got)
				}
				positions <- pos
			}
		}()
	}
	wg.Wait()
	close(positions)
	seen := map[RecordPosition]bool{}
	for pos := range positions {
		if seen[pos] {
			t.Fatalf("two records were given the position %+v", pos)
		}
		seen[pos] = true
	}
	if len(seen) != goroutines*each {
		t.Fatalf("%d positions for %d records", len(seen), goroutines*each)
	}
}

// Link.Options returns the options NewLink was given, with a copy of the
// associated data, nil or empty as it was given, that the caller may change
// without changing the Link,
// and Link.Identities the two identity keys among them. Both are zero on a
// nil Link and after Zero, and the race detector checks them beside the
// Link's other calls.
func TestLinkOptionsAndIdentitiesAreWhatNewLinkWasGiven(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	given := linkTestOptions(alice, bob)
	given.Channel = ChannelOptions{ReplayWindow: 128, MaxSkip: 96}
	given.Rand = newStreamReader("options")
	l, err := NewLink(given)
	if err != nil {
		t.Fatal(err)
	}
	opts := l.Options()
	if opts.Local != given.Local || opts.Peer != given.Peer || opts.Channel != given.Channel || opts.Rand != given.Rand ||
		opts.Driver.ResendInterval != given.Driver.ResendInterval || opts.Driver.RekeyTimeout != given.Driver.RekeyTimeout ||
		!bytes.Equal(opts.Driver.AAD, given.Driver.AAD) || opts.Digest() != given.Digest() {
		t.Fatalf("Options = %+v; NewLink was given %+v", opts, given)
	}
	opts.Driver.AAD[0] ^= 0xff
	if again := l.Options(); !bytes.Equal(again.Driver.AAD, given.Driver.AAD) {
		t.Fatalf("changing the AAD Options returned changed the Link's: %q", again.Driver.AAD)
	}
	if local, peer := l.Identities(); local != alice.id.Public() || peer != bob.id.Public() {
		t.Fatalf("Identities = %x, %x; want alice's and bob's", local, peer)
	}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = l.Identities() }); allocs != 0 {
		t.Fatalf("Identities allocates %.1f times; it must not copy Driver.AAD", allocs)
	}
	for _, aad := range [][]byte{nil, {}} {
		given := linkTestOptions(alice, bob)
		given.Driver.AAD = aad
		other, err := NewLink(given)
		if err != nil {
			t.Fatal(err)
		}
		if got := other.Options().Driver.AAD; (got == nil) != (aad == nil) || len(got) != 0 {
			t.Errorf("NewLink given the AAD %#v: Options returns %#v", aad, got)
		}
		other.Zero()
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = l.Options()
				_, _ = l.Identities()
				_ = l.Status()
			}
		}()
	}
	wg.Wait()

	l.Zero()
	var nilLink *Link
	for name, link := range map[string]*Link{"after Zero": l, "on a nil Link": nilLink} {
		opts := link.Options()
		local, peer := link.Identities()
		if opts.Local != (ake.PublicIdentity{}) || opts.Peer != (ake.PublicIdentity{}) || opts.Driver.AAD != nil || opts.Rand != nil ||
			local != (ake.PublicIdentity{}) || peer != (ake.PublicIdentity{}) {
			t.Fatalf("%s: Options %+v, Identities %x, %x; want zero", name, opts, local, peer)
		}
	}
}
