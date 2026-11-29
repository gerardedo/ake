// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"container/heap"
	"math/rand/v2"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// deliveryIdleParty is what a party on the path does to an idle pair: it
// hands each end frames under a tag no channel has, which anyone can make,
// unknown a second, and holds every genuine frame back by held.
type deliveryIdleParty struct {
	name    string
	unknown int
	held    time.Duration
	probe   bool // the applications probe after ten seconds of silence
}

// idleUnderParty runs an idle pair for d under the party and returns what
// each end did. It fails when the pair does not deliver afterwards.
func idleUnderParty(t *testing.T, seed uint64, d time.Duration, party deliveryIdleParty) [2]deliveryIdleRun {
	t.Helper()
	n := newDeliveryNet(t, seed, DeliveryOptions{}, deliveryPath{MinDelay: 10 * time.Millisecond, MaxDelay: 50 * time.Millisecond})
	n.probe = party.probe
	rng := rand.New(rand.NewPCG(seed, 0x69646c65))
	n.traffic(5*time.Second, [2]int{10, 10}, nil)
	n.drain(time.Minute, "before idling")
	n.advance(30 * time.Second)
	if party.held > 0 {
		n.hold = func(to int, kind linkItemKind, data []byte) bool {
			if kind != linkItemFrame {
				return true
			}
			n.sentN++
			heap.Push(&n.packets, deliveryPacket{at: n.now.Add(party.held), n: n.sentN, to: to, kind: kind, data: data})
			return false
		}
	}
	var refuse func(int)
	if party.unknown > 0 {
		refuse = func(k int) {
			for range party.unknown*(k+1)/10 - party.unknown*k/10 {
				for i := range n.ends {
					frame := make([]byte, 40)
					frame[0], frame[1] = 0xee, byte(rng.Uint32())
					n.receive(i, deliveryPacket{to: i, kind: linkItemFrame, data: frame})
				}
			}
		}
	}
	run := n.idleWithRefusedFrames(d, 100*time.Millisecond, refuse)
	n.hold = nil
	n.offer(0)
	n.offer(1)
	n.drain(10*time.Minute, "one message each way after the idle stretch under "+party.name)
	return run
}

// The bound of deliveryRefusedRecords is on what frames refused under the
// tag of the channel in use draw from a Delivery. It is not a bound on the
// sequence numbers an idle pair uses: a party that makes the Links probe,
// with frames under a tag no channel has, and holds the genuine frames back
// so that every echo is sent again, has each Link seal hundreds to
// thousands of records in an hour, and so does a hold alone under
// applications that probe. Those records are the Link's, and its limit is
// the one SPEC section 13 states under "Limits".
//
// What a Delivery adds to them is its exchange of positions. The Link's
// records raise the distance it counts; from half of MaxSkip it asks for the
// peer's position with one record, the peer answers with one, and the peer
// asks in turn: two records of an end's Delivery for every half of MaxSkip
// its Link seals, when nothing is held. A held frame that asks is sent again
// before its answer is back, as the same bytes, which uses no number, and
// the Link seals on meanwhile. The test holds each end's Delivery to one
// record for every MaxSkip/8 of its Link's, twice that rate, and to the
// deliveryRefusedRecords that the frames sent again may draw as replays.
//
// Each schedule draws from a seed and measures the same in every run. The
// test holds each end to the sequence numbers, the Link's records and the
// Delivery's records that the documents state for its schedule, which are
// the rows of deliveryIdleFigures, and the log has them.
func TestDeliveryIdleUnderProbesDrawnByAParty(t *testing.T) {
	const idle = time.Hour
	const eighth = record.DefaultReplayWindow / 8
	checked := 0
	for _, party := range []deliveryIdleParty{
		{name: "nothing"},
		{name: "unknown tag 1/s", unknown: 1},
		{name: "unknown tag 1/s, genuine frames held 3.5 s", unknown: 1, held: 3500 * time.Millisecond},
		{name: "unknown tag 1/s, genuine frames held 7.2 s", unknown: 1, held: 7200 * time.Millisecond},
		{name: "applications probe, genuine frames held 7.2 s", held: 7200 * time.Millisecond, probe: true},
	} {
		run := idleUnderParty(t, 78, idle, party)
		for i, end := range run {
			link := end.drawn - uint64(end.sealed)
			most := link/eighth + deliveryRefusedRecords
			t.Logf("%-46s %v idle, end %d: %4d sequence numbers, %4d of them the Link's records and %3d the Delivery's (bound %d); the Delivery sent %d frames",
				party.name, idle, i, end.drawn, link, end.sealed, most, end.sent)
			if uint64(end.sealed) > most {
				t.Errorf("%s, end %d: the Delivery sealed %d records in %v beside %d of the Link's: want at most %d, one for every %d of the Link's and %d more",
					party.name, i, end.sealed, idle, link, most, eighth, deliveryRefusedRecords)
			}
			figure, measured := deliveryIdleFigures[party.name]
			if !measured {
				// With no party the pair uses no sequence number at all.
				if end.drawn != 0 {
					t.Errorf("%s, end %d: %d sequence numbers in %v with nothing arriving and nothing to send, want none", party.name, i, end.drawn, idle)
				}
				continue
			}
			checked++
			if end.drawn != figure.drawn[i] || link != figure.link[i] || uint64(end.sealed) != figure.sealed[i] {
				t.Errorf("%s, end %d: %d sequence numbers, %d of them the Link's records and %d the Delivery's; the documents state %d, %d and %d (deliveryIdleFigures)",
					party.name, i, end.drawn, link, end.sealed, figure.drawn[i], figure.link[i], figure.sealed[i])
			}
		}
	}
	if want := 2 * len(deliveryIdleFigures); checked != want {
		t.Errorf("%d ends were held to a row of deliveryIdleFigures, want %d: a row names no party of this test", checked, want)
	}
}
