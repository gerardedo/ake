// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// A frame of the channel in use that the Link refuses as too old is
// answered as one refused as a replay is: its sender may be sending it
// again because the last acknowledgement did not arrive, and the numbering
// may have left the frame the replay window behind meanwhile, which the
// Link reports as too old where it reported a replay before.
//
// Here the first end seals a frame that is held back, and then a replay
// window of records that the second end opens. The second end's last frame
// is an acknowledgement the first end never opened. Handed the held frame,
// the second end's Link refuses it as too old, and its Delivery sends that
// acknowledgement again AckDelay later and counts one answer. In the second
// before the held frame arrives it sends nothing.
func TestDeliveryAnswersAFrameRefusedAsTooOld(t *testing.T) {
	h := newDeliveryByHand(t, 642, 2*time.Second)
	a, b := h.a, h.b
	h.unreportedAcknowledgement()
	last := string(b.d.last)

	held := h.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
	for range record.DefaultReplayWindow + 1 {
		h.opens(1)
	}
	h.caught = [2][][]byte{}
	own := b.own
	h.advance(time.Second)
	if sent := b.own - own; sent != 0 || !b.d.repeatAt.IsZero() || b.d.repeats != 0 {
		t.Fatalf("before the held frame arrives the second end sent %d frames, with an answer to a refused frame due at %v and %d counted: want none", sent, b.d.repeatAt, b.d.repeats)
	}

	out, err := b.d.Receive(h.now, held)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(out.Link.Dropped, record.ErrTooOld) || out.Link.Opened {
		t.Fatalf("the Link made of the held frame: opened %v, dropped %v; want it refused as too old", out.Link.Opened, out.Link.Dropped)
	}
	h.act(1, out)
	if want := h.now.Add(b.d.opts.AckDelay); !b.d.repeatAt.Equal(want) {
		t.Fatalf("a frame refused as too old made an answer due at %v, want AckDelay later, at %v", b.d.repeatAt, want)
	}
	h.advance(b.d.opts.AckDelay + 10*time.Millisecond)
	if sent := b.own - own; sent != 1 || b.d.repeats != 1 || len(h.caught[0]) != 1 || string(h.caught[0][0]) != last {
		t.Fatalf("AckDelay after a frame refused as too old the second end has sent %d frames and counts %d answers, %d caught on the way to the first end: want its last frame once, as the same bytes, and one answer",
			sent, b.d.repeats, len(h.caught[0]))
	}
}

// deliveryMoved is everything of a Delivery that a frame of the peer's can
// move: the streams, the message numbers and the positions; the limits it
// counts with; the messages it holds ahead of a missing one, each by its
// number and its bytes; the channel the accounting is for and the last
// frame sealed on it; and the timers and counters: when the
// acknowledgement, the answer to a frame of another stream, the answer to a
// refused frame and the next asking are due and how often each was made,
// when the next stall is reported, and of every message that waits how
// often its frame was sent and when it is sent again. NextSequence is left
// out: it is the Link's, which seals records of its own.
type deliveryMoved struct {
	stream, peerStream               uint64
	delivered, handed, acked, nextID uint64
	peerNext, recvNext               uint64
	recvEpoch                        uint32
	recvAny                          bool
	queue, held                      int
	holding                          string // of each message held: its number and its bytes
	maxSkip, window                  uint64
	inFlight                         int

	up                              bool
	tag                             record.ChannelTag
	epoch                           uint32
	base, lastSeq, unopened         uint64
	last                            string
	stale, lastAsks, blocked, owed  bool
	unheard, nudges, tells, repeats uint
	stallAt, ackAt, nudgeAt         time.Time
	stallOff                        time.Duration
	tellAt, tellAfter               time.Time
	repeatAt, repeatAfter           time.Time
	waiting                         string // of each message: its number, frame, tries and next sending
}

func movedOf(d *Delivery) deliveryMoved {
	var waiting strings.Builder
	for _, m := range d.queue {
		fmt.Fprintf(&waiting, "%d: frame %x at %d, sent %d times, again at %d, sealed for the stream %v, out %d times in all, last at %d with the numbering at %d; ", m.id, m.frame, m.seq, m.tries, m.at.UnixNano(), m.sealed, m.sends, m.out.UnixNano(), m.since)
	}
	var holding strings.Builder
	for _, id := range slices.Sorted(maps.Keys(d.held)) {
		fmt.Fprintf(&holding, "%d: %x; ", id, *d.held[id])
	}
	return deliveryMoved{
		stream: d.stream, peerStream: d.peerStream,
		delivered: d.delivered, handed: d.handed, acked: d.acked, nextID: d.nextID,
		peerNext: d.peerNext, recvNext: d.recvNext, recvEpoch: d.recvEpoch, recvAny: d.recvAny,
		queue: len(d.queue), held: len(d.held), holding: holding.String(),
		maxSkip: d.maxSkip, window: d.window, inFlight: d.inFlight,

		up: d.up, tag: d.tag, epoch: d.epoch,
		base: d.base, lastSeq: d.lastSeq, unopened: d.unopened,
		last:  fmt.Sprintf("%x", d.last),
		stale: d.stale, lastAsks: d.lastAsks, blocked: d.blocked, owed: d.owed,
		unheard: d.unheard, nudges: d.nudges, tells: d.tells, repeats: d.repeats,
		stallAt: d.stallAt, ackAt: d.ackAt, nudgeAt: d.nudgeAt, stallOff: d.stallOff,
		tellAt: d.tellAt, tellAfter: d.tellAfter,
		repeatAt: d.repeatAt, repeatAfter: d.repeatAfter,
		waiting: waiting.String(),
	}
}

// changes lists the fields of m that differ in to, each with both values.
func (m deliveryMoved) changes(to deliveryMoved) string {
	var out strings.Builder
	from, after := reflect.ValueOf(m), reflect.ValueOf(to)
	for i := range from.NumField() {
		if a, b := fmt.Sprint(from.Field(i)), fmt.Sprint(after.Field(i)); a != b {
			fmt.Fprintf(&out, "\n%s: %s, then %s", from.Type().Field(i).Name, a, b)
		}
	}
	return out.String()
}

// A Delivery takes its streams, its message numbers, its positions, its
// timers and its counters from what its Link authenticated and from nothing
// else. Passed straight to Receive, none of these moves any of them or
// hands a message over:
//
//   - a genuine frame with any one bit changed, cut short at any length, or
//     with a byte added;
//   - a genuine frame a second time, after it opened;
//   - record frames made up under the tag of the channel in use, for either
//     direction, this epoch and the next, at sequence numbers behind, at,
//     just past and far past the one expected, each with a ciphertext that
//     is valid at another position;
//   - frames sealed on a channel that a rebuild has replaced since, one that
//     opened there and one that never arrived, as they are and under the tag
//     of the channel in its place.
//
// One thing a frame that does not open may change, and the test allows that
// and nothing else: a frame under the tag of the channel in use that the
// Link refuses as a replay or as too old makes the answer to a refused
// frame due, AckDelay later and not before the wait since the answer
// before it is over, when none is due already.
//
// The second end holds a message of its own through all of it, whose frames
// do not arrive and which it has sent more than twice, so that a frame which
// hurried what waits, as a record of the peer's that opens does, would show
// in how often that frame was sent and when it is sent again. The genuine
// frame, when it opens, does hurry it.
//
// The damaged copies and the repeated frame are passed twice more while
// the second end has things due and counted: once with an answer to a frame
// of another stream made and the next due, and once with a message held
// ahead of a missing one and its acknowledgement due; both times with a
// message the distance stops, an asking counted and due, and the answer to
// a refused frame due. A frame that dropped what is held, or cancelled,
// postponed or reset one of those, would show; the repeated frame arrives
// at five moments while the answer to it is due, which stays due when it
// was. And no output of all these calls holds a frame of the Delivery's
// own.
//
// And the damaged copies use nothing up: the genuine frame opens after all
// of them, and a message goes each way at the end.
func TestDeliveryIsMovedByNoForgedReplayedOrReplacedChannelFrame(t *testing.T) {
	n := newDeliveryNet(t, 9101, DeliveryOptions{}, deliveryEvenPath)
	n.traffic(2*time.Second, [2]int{5, 5}, nil)
	n.drain(time.Minute, "before the frames")
	n.advance(5 * time.Second)
	a, b := n.ends[0], n.ends[1]
	b.records = map[string]struct{}{}
	// lost loses the frames of the second end's Delivery on their way to
	// the first end. The Link's own records pass.
	lost := func(to int, kind linkItemKind, data []byte) bool {
		_, own := b.records[string(data)]
		return to != 0 || kind != linkItemFrame || !own
	}
	// wait leaves the second end with a message that waits, sent more than
	// twice, and with nothing due at this moment.
	wait := func(when string) {
		t.Helper()
		n.hold = lost
		if len(b.d.queue) == 0 {
			n.offer(1)
		}
		n.advance(3 * time.Second)
		if len(b.d.queue) != 1 || b.d.queue[0].frame == nil || b.d.queue[0].tries < 3 || !b.d.queue[0].at.After(n.now) {
			t.Fatalf("%s: the second end does not hold one message sent more than twice and due later: %s", when, movedOf(b.d).waiting)
		}
	}
	answers := 0
	feed := func(what string, frame []byte) {
		t.Helper()
		want := movedOf(b.d)
		out, err := b.d.Receive(n.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Delivered) != 0 || out.PeerRestarted || out.Link.Opened {
			t.Fatalf("%s: the Link opened a record %v, and the Delivery handed over %d messages, peer restarted %v: want nothing of it", what, out.Link.Opened, len(out.Delivered), out.PeerRestarted)
		}
		// Nothing of the Delivery's is due at this moment, so every frame
		// of the output is the Link's.
		if len(out.Send) != out.linkFrames || out.Stalled != DeliveryNotStalled {
			t.Fatalf("%s, which the Link dropped as %v: the output holds %d frames, %d of them the Link's, and reports the stall %q: want no frame of the Delivery's and no report",
				what, out.Link.Dropped, len(out.Send), out.linkFrames, out.Stalled)
		}
		refused := errors.Is(out.Link.Dropped, record.ErrReplay) || errors.Is(out.Link.Dropped, record.ErrTooOld)
		if refused && want.up && len(frame) >= record.ChannelTagSize && record.ChannelTag(frame[:record.ChannelTagSize]) == want.tag && want.repeatAt.IsZero() {
			want.repeatAt = n.now.Add(b.d.opts.AckDelay)
			if want.repeatAt.Before(want.repeatAfter) {
				want.repeatAt = want.repeatAfter
			}
			answers++
		}
		if got := movedOf(b.d); got != want {
			t.Fatalf("%s, which the Link dropped as %v, moved the Delivery:%s", what, out.Link.Dropped, want.changes(got))
		}
		// The limits are compared with the Link's and not only with what
		// they were before the frame: the frames of a handshake, which
		// arrived before the first frame here, open no record either.
		if st := b.link.Status(); want.maxSkip != uint64(st.MaxSkip) || want.window != uint64(st.ReplayWindow) || want.inFlight != int(st.MaxSkip/4) {
			t.Fatalf("%s: the Delivery counts with a MaxSkip of %d, a ReplayWindow of %d and %d messages sealed at once at the most: want its Link's %d and %d, and a quarter of the first",
				what, want.maxSkip, want.window, want.inFlight, st.MaxSkip, st.ReplayWindow)
		}
		n.act(1, out)
	}

	wait("before the damaged frames")
	genuine := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
	before := movedOf(b.d)
	flips := 0
	for i := range genuine {
		for bit := range 8 {
			damaged := append([]byte(nil), genuine...)
			damaged[i] ^= 1 << bit
			feed(fmt.Sprintf("a genuine frame with bit %d of byte %d changed", bit, i), damaged)
			flips++
		}
	}
	for cut := range len(genuine) {
		feed("a genuine frame cut short", genuine[:cut])
	}
	feed("a genuine frame with a byte added", append(append([]byte(nil), genuine...), 0))

	sentBefore := b.d.queue[0].tries
	out, err := b.d.Receive(n.now, genuine)
	if err != nil {
		t.Fatal(err)
	}
	n.act(1, out)
	if opened := movedOf(b.d); !out.Link.Opened || opened.recvNext == before.recvNext {
		t.Fatalf("the genuine frame did not open after %d damaged copies of it: opened %v, dropped %v, the Delivery at %+v", flips, out.Link.Opened, out.Link.Dropped, opened)
	}
	if m := b.d.queue[0]; m.tries != 1 || !m.at.Equal(n.now.Add(b.d.opts.ResendInterval)) {
		t.Fatalf("the genuine frame opened, and the message that waits, sent %d times before, counts %d and is sent again at %v: want it sent at once and counted from one", sentBefore, m.tries, m.at)
	}
	wait("before the genuine frame a second time")
	drawn := answers
	for range 5 {
		feed("a genuine frame a second time", genuine)
	}
	if answers == drawn {
		t.Fatal("the genuine frame a second time made no answer to a refused frame due: the test does not see the one thing such a frame may change")
	}

	// The same frames while the second end has things due and counted,
	// none of which is set above: a message held ahead of a missing one; an
	// acknowledgement and the answer to a frame sealed for another stream
	// due later, with one such answer made and counted; a message that the
	// distance does not allow to be sealed, and the asking that follows
	// from it counted and due again; and the answer to a refused frame due.
	// A frame that cancelled, hurried, postponed or reset any of them, or
	// dropped what is held, shows here.
	//
	// take hands the second end a frame that opens.
	take := func(what string, frame []byte) {
		t.Helper()
		out, err := b.d.Receive(n.now, frame)
		if err != nil {
			t.Fatal(err)
		}
		if !out.Link.Opened {
			t.Fatalf("%s did not open: the Link dropped it as %v", what, out.Link.Dropped)
		}
		n.act(1, out)
	}
	// The second end's own records take the distance to three quarters of
	// MaxSkip, and the message offered then is not sealed.
	for b.link.Status().NextSequence-b.d.peerNext < b.d.maxSkip/4*3 {
		if _, err := b.link.Seal([]byte("not a delivery record")); err != nil {
			t.Fatal(err)
		}
	}
	n.offer(1)
	// A frame of the first end's sealed for another stream than the second
	// end's is answered, AckDelay later; the asking is made a
	// ResendInterval after the message was offered; and the second such
	// frame makes the next answer due.
	other := b.d.stream + 1
	if other == 0 {
		other = 2
	}
	elsewhere := func() []byte {
		return n.seal(0, deliveryAck, a.d.stream, other, 0, a.d.acked+1, a.d.delivered)
	}
	// passed hands the second end, as it is at this moment, the damaged
	// copies of a genuine frame that it has not opened, and then a frame it
	// opened before at five moments, a twentieth of AckDelay apart, while
	// the answer to it is due: a refused frame makes that answer due no
	// later.
	pending := 0
	passed := func(when string) {
		t.Helper()
		feed(when+", a genuine frame a second time", genuine)
		unopened := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
		for i := range unopened {
			for bit := range 8 {
				damaged := append([]byte(nil), unopened...)
				damaged[i] ^= 1 << bit
				feed(fmt.Sprintf("%s, a genuine frame with bit %d of byte %d changed", when, bit, i), damaged)
				pending++
			}
		}
		for cut := range len(unopened) {
			feed(when+", a genuine frame cut short", unopened[:cut])
		}
		for range 5 {
			due := movedOf(b.d)
			n.advance(b.d.opts.AckDelay / 20)
			if now := movedOf(b.d); now.repeatAt.IsZero() || now.ackAt != due.ackAt || now.tellAt != due.tellAt || now.nudgeAt != due.nudgeAt {
				t.Fatalf("%s, a twentieth of AckDelay on, what was due is not as it was:%s", when, due.changes(now))
			}
			feed(when+", a genuine frame a second time while the answer to one is due", genuine)
		}
	}
	take("a frame sealed for another stream", elsewhere())
	n.advance(b.d.opts.AckDelay + b.d.opts.ResendInterval + 50*time.Millisecond)
	take("a second frame sealed for another stream", elsewhere())
	if d := b.d; d.tellAt.IsZero() || d.tellAfter.IsZero() || d.tells == 0 || !d.blocked || d.nudgeAt.IsZero() || d.nudges == 0 || len(d.queue) != 2 || d.queue[1].frame != nil {
		t.Fatalf("the second end does not have an answer to a frame of another stream due and one counted, an asking due and one counted, and a message the distance stops: %+v", movedOf(d))
	}
	passed("with an answer to a frame of another stream counted and due")

	// Two messages of the first end's, of which the second arrives alone.
	// A frame sealed for the second end's stream starts the answers to
	// frames of another one over, so a third such frame follows it.
	var ahead [][]byte
	n.hold = func(to int, kind linkItemKind, data []byte) bool {
		if to == 1 && kind == linkItemFrame {
			ahead = append(ahead, data)
			return false
		}
		return lost(to, kind, data)
	}
	n.offer(0)
	n.offer(0)
	if len(ahead) != 2 {
		t.Fatalf("two messages offered at the first end put %d frames on the path, want one each", len(ahead))
	}
	got := b.got
	take("a message ahead of a missing one", ahead[1])
	take("a third frame sealed for another stream", elsewhere())
	if d := b.d; len(d.held) != 1 || b.got != got || d.ackAt.IsZero() || d.tellAt.IsZero() || !d.blocked || d.nudgeAt.IsZero() || d.nudges == 0 || len(d.queue) != 2 || d.queue[1].frame != nil {
		t.Fatalf("the second end does not hold one message ahead of a missing one, with an acknowledgement, an answer to a frame of another stream and an asking due, an asking counted, and a message the distance stops: %+v", movedOf(d))
	}
	passed("with a message held and an acknowledgement due")
	take("the message that was missing", ahead[0])
	if b.got != got+2 || len(b.d.held) != 0 {
		t.Fatalf("handed the missing message, the second end has been handed %d messages and holds %d: want both handed over and none held", b.got-got, len(b.d.held))
	}
	n.hold = lost

	// Record frames made up under the tag in use. After the tag: the kind
	// of a record frame, then the record's header of version, direction,
	// epoch word and sequence number, then the body of the genuine frame.
	status := a.link.Status()
	tag := status.Tag
	forged := 0
	for _, direction := range []byte{0, 1} {
		for _, epoch := range []uint32{status.Epoch, status.Epoch + 1} {
			for _, seq := range []uint64{0, 1, status.NextSequence - 1, status.NextSequence, status.NextSequence + 1, status.NextSequence + 1000, 1 << 40, ^uint64(0)} {
				frame := append([]byte(nil), tag[:]...)
				frame = append(frame, 0x00, 1, direction)
				word := epoch
				if direction == 1 {
					word |= 1 << 31
				}
				frame = binary.BigEndian.AppendUint32(frame, word)
				frame = binary.BigEndian.AppendUint64(frame, seq)
				frame = append(frame, genuine[record.ChannelTagSize+1+record.HeaderSize:]...)
				if len(frame) != len(genuine) {
					t.Fatalf("a made-up record frame has %d bytes and a genuine one %d: the layout the test assumes is not the Link's", len(frame), len(genuine))
				}
				feed("a made-up record frame", frame)
				forged++
			}
		}
	}
	if b.link.Status().Tag != tag {
		t.Fatal("the made-up record frames replaced the channel")
	}

	// A frame sealed on this channel that never arrives, and a rebuild.
	kept := n.seal(0, deliveryAck, a.d.stream, b.d.stream, 0, a.d.acked+1, a.d.delivered)
	n.hold = nil
	n.rebuild(0)
	for i := 0; i < 600 && (a.link.Status().Tag == tag || b.link.Status().Tag == tag || !a.link.Status().Up || !b.link.Status().Up); i++ {
		n.advance(100 * time.Millisecond)
	}
	n.offer(0)
	n.drain(time.Minute, "one message over the new channel")
	n.advance(5 * time.Second)
	newTag := b.link.Status().Tag
	if newTag == tag || a.link.Status().Tag != newTag {
		t.Fatalf("the rebuild left the ends on channels %s and %s, and the one before was %s: want both on a new one", a.link.Status().Tag, newTag, tag)
	}
	wait("before the frames of the channel that was replaced")
	for _, old := range [][]byte{kept, genuine} {
		feed("a frame of the channel that was replaced", old)
		feed("a frame of the channel that was replaced, under the tag of the one in its place", append(append([]byte(nil), newTag[:]...), old[record.ChannelTagSize:]...))
	}
	n.hold = nil
	n.offer(0)
	n.offer(1)
	n.drain(time.Minute, "one message each way after all of them")
	t.Logf("%d one-bit changes of a genuine frame, %d more with things due at the second end, %d made-up record frames, the genuine frame again and frames of the replaced channel: none moved the Delivery but for %d answers to a refused frame made due, and the genuine frame opened after its damaged copies", flips, pending, forged, answers)
}
