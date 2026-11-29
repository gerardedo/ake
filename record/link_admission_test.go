// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
)

// The admission limit is eight handshakes within a quarter of a rekey
// timeout. The numbers are written out here, not taken from the constants
// the code uses, and the window is tried one nanosecond before it ends.
func TestLinkAdmissionLimitIsEightPerQuarterTimeout(t *testing.T) {
	const limit, quarter = 8, linkTimeout / 4
	n := upLinkSim(t)
	n.run(quarter)
	e := n.b
	take := func() (spent int) {
		for range 3 * limit {
			session, h := newLinkHandshake(t, n.a.party, e.party, PurposeRekey, ChannelTag{9}, e.l.optDigest)
			session.Zero()
			if _, offerErr, _ := offer(t, n, e, h); offerErr == nil {
				spent++
			} else if !errors.Is(offerErr, ErrNotAdmitted) || h.spent {
				t.Fatalf("offer: %v, spent=%v", offerErr, h.spent)
			}
		}
		return spent
	}
	if spent := take(); spent != limit {
		t.Fatalf("%d handshakes taken at one instant, want %d", spent, limit)
	}
	n.now = n.now.Add(quarter - time.Nanosecond)
	if spent := take(); spent != 0 {
		t.Fatalf("%d handshakes taken one nanosecond before a quarter timeout had passed", spent)
	}
	n.now = n.now.Add(time.Nanosecond)
	if spent := take(); spent != limit {
		t.Fatalf("%d handshakes taken a quarter timeout later, want %d", spent, limit)
	}
}

// Every handshake that ake.Accept took counts toward the limit and is known
// afterwards, whatever its first record turned out to be: one that does not
// open, and one that opens under the Link's label and is not a purpose
// record. A peer that holds the keys cannot spend more one-time prekeys with
// either than with well-formed handshakes.
func TestLinkCountsAndKnowsEveryHandshakeItAccepted(t *testing.T) {
	type spoiler func(t *testing.T, session *ake.Session, h *linkHandshake)
	for name, tc := range map[string]struct {
		spoil spoiler
		want  error // what AcceptHandshake returns for it
	}{
		"a first record that does not open": {func(_ *testing.T, _ *ake.Session, h *linkHandshake) {
			h.ciphertext[0] ^= 1
		}, ake.ErrAuthentication},
		"a first record that is not a purpose record": {func(t *testing.T, session *ake.Session, h *linkHandshake) {
			bad := make([]byte, linkPurposeSize)
			bad[0] = 0x7f
			nonce, ciphertext, err := session.Seal(bad, []byte(linkPurposeLabel))
			if err != nil {
				t.Fatal(err)
			}
			h.nonce, h.ciphertext = nonce, ciphertext
		}, ErrMalformed},
	} {
		spoil, want := tc.spoil, tc.want
		t.Run(name, func(t *testing.T) {
			n := upLinkSim(t)
			n.run(linkTimeout / 4)
			e := n.b
			var taken []*linkHandshake
			for i := range 40 {
				session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
				spoil(t, session, h)
				session.Zero()
				_, offerErr, acceptErr := offer(t, n, e, h)
				switch {
				case offerErr == nil && errors.Is(acceptErr, want) && h.spent:
					taken = append(taken, h)
				case !errors.Is(offerErr, ErrNotAdmitted) || h.spent:
					t.Fatalf("handshake %d: %v, %v, spent=%v", i, offerErr, acceptErr, h.spent)
				}
			}
			if len(taken) != 8 {
				t.Fatalf("%d one-time prekeys spent at one instant, want 8", len(taken))
			}
			// Each of them is known: none is accepted a second time.
			for i, h := range taken {
				out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
				if err != nil || !out.Known || len(out.Send) != 0 {
					t.Fatalf("handshake %d again: known=%v, %d frames, %v", i, out.Known, len(out.Send), err)
				}
			}
			if s := e.l.Status(); s.Candidates != 0 || !s.Up {
				t.Fatalf("status: %s", statusString(s))
			}
			n.exchange("after the spoiled handshakes")
		})
	}
}

// A handshake whose first record arrived damaged is held, and a later copy
// with its record intact is taken through OfferHandshake without a second
// ake.Accept: one damaged copy does not cost the attempt or a second
// one-time prekey.
func TestLinkTakesALaterCopyOfAHandshakeWhoseFirstRecordWasDamaged(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	damaged := append([]byte(nil), h.ciphertext...)
	damaged[len(damaged)-1] ^= 1

	if out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, damaged); err != nil || out.Known {
		t.Fatalf("first offer: known=%v, %v", out.Known, err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, damaged); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a damaged first record: consumed=%v, %v", consumed, err)
	}
	// Another damaged copy changes nothing and is not accepted again.
	out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, damaged)
	if err != nil || !out.Known || !errors.Is(out.Dropped, ake.ErrAuthentication) || len(out.Send) != 0 {
		t.Fatalf("a second damaged copy: known=%v, dropped %v, %v", out.Known, out.Dropped, err)
	}
	// The intact copy makes the candidate and its answer.
	out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 1 || out.Send[0][ChannelTagSize] != frameAnswer {
		t.Fatalf("the intact copy: known=%v, dropped %v, %d frames, %v", out.Known, out.Dropped, len(out.Send), err)
	}
	if s := e.l.Status(); s.Candidates != 1 {
		t.Fatalf("status: %s", statusString(s))
	}
	// From here it is a candidate like any other: its answer is given again.
	n.now = n.now.Add(linkResend)
	out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || len(out.Send) != 1 {
		t.Fatalf("the copy after that: known=%v, %d frames, %v", out.Known, len(out.Send), err)
	}
}

// A held handshake is kept for one rekey timeout, neither longer nor
// shorter, and at most eight are held: a ninth takes the place of the
// oldest. One that is given up stays known.
func TestLinkHoldsDamagedHandshakesForABoundedTimeAndNumber(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	hold := func() *linkHandshake {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, []byte("not the record")); !consumed || !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("consumed=%v, %v", consumed, err)
		}
		return h
	}
	intact := func(h *linkHandshake) LinkOutput {
		out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil || !out.Known {
			t.Fatalf("a held or remembered handshake: known=%v, %v", out.Known, err)
		}
		return out
	}

	first := hold()
	n.now = n.now.Add(linkTimeout - time.Nanosecond)
	late := hold()
	if out := intact(first); len(out.Send) != 1 {
		t.Fatalf("one nanosecond before its time was up: %d frames", len(out.Send))
	}
	n.now = n.now.Add(linkTimeout)
	if out := intact(late); len(out.Send) != 0 {
		t.Fatalf("a held handshake past its time made %d frames", len(out.Send))
	}

	n.now = n.now.Add(linkTimeout)
	var held []*linkHandshake
	for len(held) < 9 {
		if len(held) == 8 {
			// The ninth within the admission limit's next window.
			n.now = n.now.Add(linkTimeout / 4)
		}
		held = append(held, hold())
	}
	if len(e.l.held) != 8 {
		t.Fatalf("%d handshakes held, want 8", len(e.l.held))
	}
	if out := intact(held[0]); len(out.Send) != 0 {
		t.Fatalf("the handshake given up for the ninth made %d frames", len(out.Send))
	}
	if out := intact(held[8]); len(out.Send) != 1 {
		t.Fatalf("the ninth: %d frames", len(out.Send))
	}
	e.l.Zero()
	if len(e.l.held) != 0 {
		t.Fatal("Zero left held handshakes")
	}
}

// A held handshake whose later copy opens and is not a purpose record is
// over and stays known, and the pending session of one given up for a ninth
// is destroyed.
func TestLinkEndsHeldHandshakesForGood(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	hold := func() (*ake.Session, *linkHandshake, *ake.PendingSession) {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, []byte("not the record")); !consumed || !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("consumed=%v, %v", consumed, err)
		}
		return session, h, pending
	}
	session, h, _ := hold()
	bad := make([]byte, linkPurposeSize)
	bad[0] = 0x7f
	nonce, ciphertext, err := session.Seal(bad, []byte(linkPurposeLabel))
	session.Zero()
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.l.OfferHandshake(n.now, h.digest, nonce, ciphertext)
	if err != nil || !out.Known || !errors.Is(out.Dropped, ErrMalformed) || len(e.l.held) != 0 {
		t.Fatalf("a copy that is not a purpose record: known=%v, dropped %v, %d held, %v", out.Known, out.Dropped, len(e.l.held), err)
	}
	out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || len(out.Send) != 0 {
		t.Fatalf("the intact copy after that: known=%v, %d frames, %v", out.Known, len(out.Send), err)
	}

	n.now = n.now.Add(linkTimeout / 4)
	var firstShake *linkHandshake
	var firstPending *ake.PendingSession
	for i := range 9 {
		if i == 8 {
			n.now = n.now.Add(linkTimeout / 4)
		}
		session, h, pending := hold()
		session.Zero()
		if i == 0 {
			firstShake, firstPending = h, pending
		}
	}
	if _, _, err := firstPending.Open(firstShake.nonce, firstShake.ciphertext, []byte(linkPurposeLabel)); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the pending session given up for a ninth opening its record: %v, want it closed", err)
	}
}

// The time a held handshake is given up is a time Wake reports, so that its
// keys are destroyed then and not when the Link is next called for another
// reason.
func TestLinkWakesToGiveUpAHeldHandshake(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, []byte("not the record")); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("consumed=%v, %v", consumed, err)
	}
	if wake := e.l.Wake(); !wake.Equal(n.now.Add(linkTimeout)) {
		t.Fatalf("Wake in %v, want one rekey timeout", wake.Sub(n.now))
	}
	n.now = n.now.Add(linkTimeout)
	n.tick(e)
	if len(e.l.held) != 0 {
		t.Fatal("the held handshake outlived its time")
	}
	if _, _, err := pending.Open(h.nonce, h.ciphertext, []byte(linkPurposeLabel)); !errors.Is(err, ake.ErrSessionClosed) {
		t.Fatalf("the pending session of a handshake given up opening its record: %v, want it closed", err)
	}
}

// An intact copy of a held handshake that arrives while the candidate table
// has no room is not opened, since opening uses the held state up: it is
// taken once there is room.
func TestLinkKeepsAHeldHandshakeWhileTheTableIsFull(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, []byte("not the record")); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("consumed=%v, %v", consumed, err)
	}
	// The table fills in the next admission window.
	n.now = n.now.Add(linkTimeout / 4)
	for range 8 {
		other, o := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		other.Zero()
		if _, offerErr, acceptErr := offer(t, n, e, o); offerErr != nil || acceptErr != nil {
			t.Fatalf("filling the table: %v, %v", offerErr, acceptErr)
		}
	}
	out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || !errors.Is(out.Dropped, ErrNotAdmitted) || len(out.Send) != 0 || len(e.l.held) != 1 {
		t.Fatalf("with a full table: known=%v, dropped %v, %d held, %v", out.Known, out.Dropped, len(e.l.held), err)
	}
	n.now = n.now.Add(linkTimeout / 4)
	out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 1 || len(e.l.held) != 0 {
		t.Fatalf("once the oldest candidate aged: known=%v, dropped %v, %d frames, %v", out.Known, out.Dropped, len(out.Send), err)
	}
}

// wrongSizes are first records that cannot be a purpose record whatever
// they hold: the nonce is not twelve bytes or the ciphertext is not 73.
func wrongSizes(h *linkHandshake) map[string][2][]byte {
	return map[string][2][]byte{
		"a nonce one byte short":      {h.nonce[:len(h.nonce)-1], h.ciphertext},
		"a nonce one byte long":       {append(append([]byte(nil), h.nonce...), 0), h.ciphertext},
		"no nonce":                    {nil, h.ciphertext},
		"a ciphertext one byte short": {h.nonce, h.ciphertext[:len(h.ciphertext)-1]},
		"a ciphertext one byte long":  {h.nonce, append(append([]byte(nil), h.ciphertext...), 0)},
		"no ciphertext":               {h.nonce, nil},
		"a ciphertext of 4 MiB":       {h.nonce, make([]byte, 4<<20)},
	}
}

// A purpose record has one size: a nonce of twelve bytes and a ciphertext of
// 73. A first record of any other size is treated as one that does not
// open. At AcceptHandshake the handshake is held, like one whose record
// arrived damaged, and a copy with the record intact is taken later. At
// OfferHandshake, for a handshake that is held, the copy is dropped and the
// handshake stays held.
func TestLinkTreatsAFirstRecordOfAnotherSizeAsOneThatDoesNotOpen(t *testing.T) {
	n := upLinkSim(t)
	e := n.b
	fresh := func() *linkHandshake {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		return h
	}
	if h := fresh(); len(h.nonce) != 12 || len(h.ciphertext) != 73 {
		t.Fatalf("a purpose record has a nonce of %d bytes and a ciphertext of %d", len(h.nonce), len(h.ciphertext))
	}
	names := make([]string, 0, 7)
	for name := range wrongSizes(fresh()) {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		// Each handshake in an admission window of its own.
		n.run(linkTimeout / 4)
		h := fresh()
		record := wrongSizes(h)[name]
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, record[0], record[1])
		if !consumed || !errors.Is(err, ake.ErrAuthentication) || len(out.Send) != 0 || len(out.Events) != 0 {
			t.Fatalf("%s at AcceptHandshake: consumed=%v, %d frames, events %v, %v", name, consumed, len(out.Send), out.Events, err)
		}
		// The handshake is held: every copy of another size is dropped, and
		// none of them ends the holding.
		for _, again := range names {
			record := wrongSizes(h)[again]
			out, err := e.l.OfferHandshake(n.now, h.digest, record[0], record[1])
			if err != nil || !out.Known || !errors.Is(out.Dropped, ake.ErrAuthentication) || len(out.Send) != 0 {
				t.Fatalf("held after %s, a copy with %s: known=%v, dropped %v, %d frames, %v", name, again, out.Known, out.Dropped, len(out.Send), err)
			}
		}
		out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 1 || out.Send[0][ChannelTagSize] != frameAnswer {
			t.Fatalf("held after %s, the intact copy: known=%v, dropped %v, %d frames, %v", name, out.Known, out.Dropped, len(out.Send), err)
		}
	}
	n.exchange("after the first records of other sizes")
}

// A first record of another size is refused before the pending session is
// touched: a held handshake is offered records by anyone who knows its
// digest, and is not made to authenticate megabytes for each.
//
// The test tells an attempt to open from none by what the pending session
// allows afterwards. A PendingSession on which an Open has failed refuses
// ExportUnconfirmed for good, and one that was never asked to open anything
// still grants it. The pending session is the Link's once AcceptHandshake
// has taken it; the test keeps its pointer only to ask that question.
func TestLinkOpensNoFirstRecordOfAnotherSize(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	fresh := func() (*linkHandshake, *ake.PendingSession) {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		return h, pending
	}
	const label = "record-link-test-export-v1"

	// Held through a record of another size, and offered every other size
	// several times: no Open was tried on it.
	h, pending := fresh()
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, make([]byte, 4<<20)); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a first record of 4 MiB: consumed=%v, %v", consumed, err)
	}
	for range 3 {
		for name, record := range wrongSizes(h) {
			out, err := e.l.OfferHandshake(n.now, h.digest, record[0], record[1])
			if err != nil || !out.Known || !errors.Is(out.Dropped, ake.ErrAuthentication) {
				t.Fatalf("a copy with %s: known=%v, dropped %v, %v", name, out.Known, out.Dropped, err)
			}
		}
	}
	if key, err := pending.ExportUnconfirmed(label); err != nil {
		t.Fatalf("the pending session of a handshake offered only records of other sizes: %v; an Open was tried on it", err)
	} else {
		clear(key[:])
	}

	// The same question has the other answer for a record of the right size
	// that does not open, at either call.
	h, pending = fresh()
	damaged := append([]byte(nil), h.ciphertext...)
	damaged[0] ^= 1
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, damaged); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a damaged first record: consumed=%v, %v", consumed, err)
	}
	if _, err := pending.ExportUnconfirmed(label); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("the pending session after a damaged record at AcceptHandshake: %v, want the refusal that follows a failed Open", err)
	}
	h, pending = fresh()
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, nil); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a first record with no ciphertext: consumed=%v, %v", consumed, err)
	}
	damaged = append([]byte(nil), h.ciphertext...)
	damaged[len(damaged)-1] ^= 1
	if out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, damaged); err != nil || !out.Known || !errors.Is(out.Dropped, ake.ErrAuthentication) {
		t.Fatalf("a damaged copy of a held handshake: known=%v, dropped %v, %v", out.Known, out.Dropped, err)
	}
	if _, err := pending.ExportUnconfirmed(label); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("the pending session after a damaged copy at OfferHandshake: %v, want the refusal that follows a failed Open", err)
	}
	// And the held handshake is still taken with its intact copy.
	if out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext); err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 1 {
		t.Fatalf("the intact copy: known=%v, dropped %v, %d frames, %v", out.Known, out.Dropped, len(out.Send), err)
	}
}

// A held handshake whose intact copy opens and is then refused says why in
// Dropped, as AcceptHandshake would have in its error, and is over: from
// then on it is known and not held.
func TestLinkReportsWhyAHeldHandshakeWasRefusedOnceItsRecordOpened(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	// A rekey handshake for a channel this Link does not hold.
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeRekey, ChannelTag{9}, e.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), h.ciphertext...)
	damaged[3] ^= 1
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, damaged); !consumed || !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("a damaged first record: consumed=%v, %v", consumed, err)
	}
	out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || !errors.Is(out.Dropped, ErrNoChannel) || len(out.Send) != 0 || len(out.Events) != 0 {
		t.Fatalf("the intact copy of a rekey handshake for another channel: known=%v, dropped %v, %d frames, events %v, %v",
			out.Known, out.Dropped, len(out.Send), out.Events, err)
	}
	if len(e.l.held) != 0 {
		t.Fatal("the handshake is still held")
	}
	out, err = e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 0 {
		t.Fatalf("the same copy again: known=%v, dropped %v, %d frames, %v", out.Known, out.Dropped, len(out.Send), err)
	}
	if s := e.l.Status(); s.Rekeying || s.Candidates != 0 {
		t.Fatalf("status: %s, rekeying %v", statusString(s), s.Rekeying)
	}
}

// A candidate whose time is up is destroyed, and its handshake stays known
// for one rekey timeout more: its one-time prekey is spent, and a copy that
// arrives late is not passed to ake.Accept, which would refuse it as a
// failed authentication.
func TestLinkKnowsTheHandshakeOfAnExpiredCandidate(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	if _, offerErr, acceptErr := offer(t, n, e, h); offerErr != nil || acceptErr != nil {
		t.Fatalf("the handshake: %v, %v", offerErr, acceptErr)
	}
	made := n.now
	again := func() LinkOutput {
		t.Helper()
		out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// A nanosecond before its time is up it is a candidate, and its answer
	// is given again.
	n.now = made.Add(linkTimeout - time.Nanosecond)
	if out := again(); !out.Known || len(out.Send) != 1 || e.l.Status().Candidates != 1 {
		t.Fatalf("a nanosecond before the candidate's time was up: known=%v, %d frames, %d candidates", out.Known, len(out.Send), e.l.Status().Candidates)
	}
	// The Tick at that time destroys it.
	if wake := e.l.Wake(); !wake.Equal(made.Add(linkTimeout)) {
		t.Fatalf("Wake %v after the candidate was made, want one rekey timeout", wake.Sub(made))
	}
	n.now = made.Add(linkTimeout)
	n.tick(e)
	if got := e.l.Status().Candidates; got != 0 {
		t.Fatalf("%d candidates at the time the candidate's time was up", got)
	}
	if out := again(); !out.Known || len(out.Send) != 0 {
		t.Fatalf("the handshake of the expired candidate: known=%v, %d frames", out.Known, len(out.Send))
	}
	n.now = made.Add(2*linkTimeout - time.Nanosecond)
	if out := again(); !out.Known || len(out.Send) != 0 {
		t.Fatalf("a nanosecond under one rekey timeout after it expired: known=%v, %d frames", out.Known, len(out.Send))
	}
	n.now = made.Add(2 * linkTimeout)
	if out := again(); out.Known {
		t.Fatal("the handshake is still known one rekey timeout after its candidate expired")
	}
}

// Zero destroys the pending sessions of the handshakes a Link holds: the
// keys of a handshake whose first record never opened do not outlive the
// Link.
func TestLinkZeroDestroysTheHandshakesItHolds(t *testing.T) {
	n := upLinkSim(t)
	n.run(linkTimeout / 4)
	e := n.b
	var shakes []*linkHandshake
	var pendings []*ake.PendingSession
	for range 3 {
		session, h := newLinkHandshake(t, n.a.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
		session.Zero()
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		damaged := append([]byte(nil), h.ciphertext...)
		damaged[0] ^= 1
		if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, damaged); !consumed || !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("a damaged first record: consumed=%v, %v", consumed, err)
		}
		shakes, pendings = append(shakes, h), append(pendings, pending)
	}
	e.l.Zero()
	for i, pending := range pendings {
		session, _, err := pending.Open(shakes[i].nonce, shakes[i].ciphertext, []byte(linkPurposeLabel))
		if !errors.Is(err, ake.ErrSessionClosed) {
			if session != nil {
				session.Zero()
			}
			t.Fatalf("held handshake %d after Zero, opening its record: %v, want it closed", i, err)
		}
	}
}

// A probe fails during an outage while this endpoint cannot start a
// handshake. When the path works again the Link probes once more, because
// the peer's records still open on the channel, and stops seeking: it does
// not hold a working channel and ask for another one for good.
func TestLinkStopsSeekingWhenTheChannelAnswersAgain(t *testing.T) {
	n := upLinkSim(t)
	a := n.a
	tag := a.l.Status().Tag
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if s := a.l.Status(); !s.Seeking || !s.Up || a.count(LinkStalled) != 1 {
		t.Fatalf("after the probe failed: %s; events %v", statusString(s), a.events)
	}
	if after := a.l.Status().ProbeAfter; !after.After(n.now) {
		t.Fatalf("ProbeAfter %v is not after now", after.Sub(n.now))
	}

	n.fate = nil
	n.run(2 * linkTimeout)
	s := a.l.Status()
	if s.Seeking || s.Probing || !s.Up || s.Tag != tag || a.count(LinkStalled) != 1 || a.count(LinkRecovered) != 1 {
		t.Fatalf("two rekey timeouts of honest network later: %s; events %v", statusString(s), a.events)
	}
	if b := n.b.l.Status(); b.Seeking || b.Tag != tag {
		t.Fatalf("the peer: %s", statusString(b))
	}
	hints := a.hints
	n.run(10 * linkTimeout)
	if a.hints != hints {
		t.Fatalf("%d hints sent by an endpoint that stopped seeking", a.hints-hints)
	}
	n.exchange("on the channel that answered again")
	// It can be probed again, and a probe that fails is reported again.
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	if out, err = a.l.Probe(n.now); err != nil {
		t.Fatalf("Probe after the seek ended: %v", err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if a.count(LinkStalled) != 2 {
		t.Fatalf("a second failed probe: events %v", a.events)
	}
}

// A probe that fails while the Link already seeks is reported like any
// other, and the peer staying silent leaves the Link seeking.
func TestLinkReportsEveryFailedProbeWhileSeeking(t *testing.T) {
	n := upLinkSim(t)
	a := n.a
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	for want := 1; want <= 3; want++ {
		for {
			out, err := a.l.Probe(n.now)
			if err == nil {
				n.handle(a, out)
				break
			}
			// Only the limit on probes is waited out.
			if !errors.Is(err, ErrProbeLimited) {
				t.Fatal(err)
			}
			n.now = a.l.Status().ProbeAfter
		}
		n.run(linkTimeout/2 + 2*linkResend)
		if s := a.l.Status(); !s.Seeking || !s.Up || a.count(LinkStalled) != want {
			t.Fatalf("failed probe %d: %s; events %v", want, statusString(s), a.events)
		}
	}
}

// A seek the application asked for is not ended by a probe that passes: it
// wants another channel, not an answer on this one.
func TestLinkRebuildIsNotEndedByAPassedProbe(t *testing.T) {
	n := upLinkSim(t)
	a := n.a
	a.canInitiate = false
	if _, err := a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	out, err := a.l.Probe(n.now)
	if err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout)
	if s := a.l.Status(); !s.Seeking || s.Probing || a.count(LinkStalled) != 0 || a.count(LinkRecovered) != 0 {
		t.Fatalf("after a probe that passed: %s; events %v", statusString(s), a.events)
	}

	// The same after a probe had failed first and the application then
	// asked: the seek the failed probe began is the application's from then
	// on.
	n = upLinkSim(t)
	a = n.a
	a.canInitiate = false
	n.fate = func(*simFrame) (bool, time.Duration) { return true, 0 }
	if out, err = a.l.Probe(n.now); err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(linkTimeout/2 + 2*linkResend)
	if s := a.l.Status(); !s.Seeking || a.count(LinkStalled) != 1 {
		t.Fatalf("after the probe failed: %s; events %v", statusString(s), a.events)
	}
	if _, err := a.l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	n.fate = nil
	n.run(a.l.Status().ProbeAfter.Sub(n.now))
	if out, err = a.l.Probe(n.now); err != nil {
		t.Fatal(err)
	}
	n.handle(a, out)
	n.run(2 * linkResend)
	if s := a.l.Status(); !s.Seeking || s.Probing || a.count(LinkStalled) != 1 || a.count(LinkRecovered) != 0 {
		t.Fatalf("after a probe that passed: %s; events %v", statusString(s), a.events)
	}
	// Nor do the probes the peer's records ask for.
	n.run(4 * linkTimeout)
	if s := a.l.Status(); !s.Seeking || a.count(LinkStalled) != 1 || a.count(LinkRecovered) != 0 {
		t.Fatalf("a seek the application asked for ended: %s; events %v", statusString(s), a.events)
	}
}

// The handshake a responder's current channel was made from is known for as
// long as that channel is in use, long after the digests the Link remembers
// for a time are forgotten: its one-time prekey is spent, and ake.Accept
// would refuse it as a failed authentication.
func TestLinkKnowsTheHandshakeOfItsCurrentChannel(t *testing.T) {
	n := newLinkSim(t)
	n.b.canInitiate = false
	n.start()
	n.settleWithin("first channel", linkTimeout)
	if len(n.shakes) != 1 || n.b.l.Status().Initiator {
		t.Fatalf("%d handshakes; %s", len(n.shakes), n.describe())
	}
	h := n.shakes[0]
	n.run(3 * linkTimeout)
	out, err := n.b.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !out.Known || out.Dropped != nil || len(out.Send) != 0 {
		t.Fatalf("the current channel's handshake again: known=%v, dropped %v, %d frames, %v", out.Known, out.Dropped, len(out.Send), err)
	}
	n.requireSettled("after the handshake was offered again")
	n.exchange("after the handshake was offered again")
}

// A rekey timeout so long that the delays computed from it would overflow is
// refused.
func TestNewLinkRefusesATimeoutWhoseDelaysOverflow(t *testing.T) {
	n := newLinkSim(t)
	opts := linkTestOptions(n.a.party, n.b.party)
	opts.Driver.RekeyTimeout = math.MaxInt64/16 + 16
	opts.Driver.ResendInterval = opts.Driver.RekeyTimeout / 16
	if _, err := NewLink(opts); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("a rekey timeout past the bound: %v", err)
	}
	opts.Driver.RekeyTimeout = math.MaxInt64 / 16 / 16 * 16
	opts.Driver.ResendInterval = opts.Driver.RekeyTimeout / 16
	l, err := NewLink(opts)
	if err != nil {
		t.Fatalf("a rekey timeout at the bound: %v", err)
	}
	defer l.Zero()
	if l.ceiling() <= 0 || 2*l.ceiling() <= 0 {
		t.Fatalf("ceiling %v", l.ceiling())
	}
}

// A rekey handshake that the responder took is remembered: a copy of it
// offered again, as the initiator resends it every ResendInterval until the
// rekey is confirmed, is reported Known, so that the application does not
// call ake.Accept for it and draw a refusal of its spent one-time prekey.
// That holds while the rekey runs and after it completed.
func TestLinkRemembersARekeyHandshakeItTook(t *testing.T) {
	n := upLinkSim(t)
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	r := e.peer
	if err := n.rekey(); err != nil {
		t.Fatal(err)
	}
	h := n.shakes[len(n.shakes)-1]
	if out, err := r.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext); err != nil || out.Known {
		t.Fatalf("the rekey handshake offered the first time: known %v, %v", out.Known, err)
	}
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	taken, consumed, err := r.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext)
	if err != nil || !consumed || taken.Dropped != nil {
		t.Fatalf("the rekey handshake accepted: consumed %v, dropped %v, %v", consumed, taken.Dropped, err)
	}
	again, err := r.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext)
	if err != nil || !again.Known {
		t.Fatalf("the rekey handshake offered again while the rekey runs: known %v, %v", again.Known, err)
	}

	n.handle(r, taken)
	n.handle(r, again)
	n.run(5 * linkResend)
	if a, b := e.l.Status(), r.l.Status(); a.Epoch != 1 || b.Epoch != 1 || a.Rekeying || b.Rekeying {
		t.Fatalf("the rekey did not complete: %s and %s", statusString(a), statusString(b))
	}
	if out, err := r.l.OfferHandshake(n.now, h.digest, h.nonce, h.ciphertext); err != nil || !out.Known {
		t.Fatalf("the rekey handshake offered again after the rekey: known %v, %v", out.Known, err)
	}
}
