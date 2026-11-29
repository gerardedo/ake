// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake/record"
)

// Another goroutine of each application has the Link seal records of its
// own, while the Deliveries take ten messages a second each way over a
// path that loses, duplicates and reorders, and no lock is held between
// that goroutine and the calls of the Delivery: its records may take a
// number at any moment of a Delivery's call, between the status the
// Delivery reads and its seal included. The records reach nobody. Each
// goroutine seals two records in each tenth of a second of the schedule,
// three where its count crosses the step's, so that the numbers they take,
// which count as records the peer did not open, stay well under what the
// peer's Link accepts. Every message is
// handed over once and in order (act), both queues are empty within a
// minute of the last message, and neither Delivery counts a record in
// NotFrames: a frame keeps the position of its record whatever was sealed
// beside it. Run it with -race.
//
// The Delivery numbers what it seals from the position Link.SealNumbered
// returns, and the test holds that in two ways. Before the traffic each end
// has a record sealed between the status its Delivery reads and the
// Delivery's seal, which is the moment the goroutines may hit, and the
// frame the Delivery seals then is numbered past that record. Through the
// traffic, after every call, the last frame the Delivery sealed is numbered
// as the header of its record states.
func TestDeliveryDeliversWithRecordsSealedBesideItFromAnotherGoroutine(t *testing.T) {
	n := newDeliveryNet(t, 4417, DeliveryOptions{}, deliveryPath{Loss: 0.05, Dup: 0.1, MinDelay: 5 * time.Millisecond, MaxDelay: 200 * time.Millisecond})
	n.advance(5 * time.Second)
	for i, e := range n.ends {
		d := e.d
		d.sync(n.now)
		if !d.up {
			t.Fatalf("end %d holds no channel after five seconds", i)
		}
		_, beside, err := e.link.SealNumbered([]byte{0, 'b', 'e', 's', 'i', 'd', 'e'})
		if err != nil {
			t.Fatal(err)
		}
		frame := d.seal(&DeliveryOutput{}, deliveryAck, 0, nil)
		if frame == nil {
			t.Fatalf("end %d: the Delivery sealed nothing", i)
		}
		if epoch, seq := linkFramePosition(frame); epoch != beside.Epoch || seq != beside.Sequence+1 || d.lastSeq != seq || d.next != seq+1 {
			t.Fatalf("end %d: the frame sealed after a record at %+v is at epoch %d, sequence %d, and the Delivery counts it at %d with %d next: want the sequence after that record's, as the Link numbered it", i, beside, epoch, seq, d.lastSeq, d.next)
		}
		n.transmit(1-i, linkItemFrame, frame)
	}
	n.seen = func(i int, _ DeliveryOutput) {
		if d := n.ends[i].d; d.last != nil {
			if _, seq := linkFramePosition(d.last); seq != d.lastSeq {
				t.Errorf("end %d: the last frame sealed is at sequence %d and the Delivery counts it at %d", i, seq, d.lastSeq)
			}
		}
	}
	var budget [2]atomic.Int64
	var sealed [2]atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, e := range n.ends {
		link := e.link
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if budget[i].Add(-1) < 0 {
					budget[i].Add(1)
					runtime.Gosched()
					continue
				}
				// A record of the application's: its first byte is no kind
				// of a frame. A Link without a channel refuses it, which
				// costs nothing.
				if _, err := link.Seal([]byte{0, 'b', 'e', 's', 'i', 'd', 'e'}); err == nil {
					sealed[i].Add(1)
				}
			}
		}()
	}
	// Each step allows two records, and what a goroutine did not use is not
	// kept: a goroutine that was not scheduled for some steps does not
	// seal the records of all of them at once, which would carry the
	// numbering past what the peer accepts whoever sealed them.
	first := true
	n.traffic(20*time.Second, [2]int{10, 10}, func() {
		budget[0].Store(2)
		budget[1].Store(2)
		// With one processor the goroutines run only when this one yields.
		runtime.Gosched()
		// The traffic takes a few tens of milliseconds, and on a loaded
		// machine the other goroutines can get no processor in all that
		// time: the first step waits until each has sealed a record, so
		// that records are sealed beside the Deliveries however the
		// goroutines are scheduled. The steps after it do not wait.
		for first && (sealed[0].Load() == 0 || sealed[1].Load() == 0) {
			runtime.Gosched()
		}
		first = false
	})
	close(stop)
	wg.Wait()
	took := n.drain(time.Minute, "after the traffic")
	for i, e := range n.ends {
		if status := e.d.Status(); status.Queued != 0 || status.NotFrames != 0 || e.got != n.ends[1-i].sent {
			t.Fatalf("end %d: %+v, handed %d of the peer's %d messages: want every one, nothing queued and no record counted as no frame", i, status, e.got, n.ends[1-i].sent)
		}
	}
	if sealed[0].Load() == 0 || sealed[1].Load() == 0 {
		t.Fatalf("the other goroutines sealed %d and %d records: the test shows nothing", sealed[0].Load(), sealed[1].Load())
	}
	t.Logf("records sealed beside the Deliveries: %d and %d; drained %v after the last message", sealed[0].Load(), sealed[1].Load(), took)
}

// Of the calls an application makes on the Link beside its Delivery, the
// documentation of Delivery names Probe and ReceiveHint, and a handshake
// call that refuses a handshake for its options, as the ones besides a Seal
// that take a sequence number of the channel, since the echo each sends is
// a record, and CannotInitiate and ResetBackoff as calls that seal nothing.
// On each end of a pair that holds a channel, ReceiveHint sends one frame
// and moves NextSequence by one, and CannotInitiate and ResetBackoff send
// nothing and leave it where it was. On a second pair, each end in turn is
// passed a handshake of its peer's sealed for other options: AcceptHandshake
// reports LinkOptionsMismatch, sends the refusal and one frame besides it,
// and moves NextSequence by one.
func TestDeliveryDocumentsTheLinkCallsBesideItThatTakeASequenceNumber(t *testing.T) {
	godoc := foldedDocument(t, "delivery.go")
	for _, sentence := range []string{
		"Probe, ReceiveHint, CannotInitiate, ResetBackoff, StartRekey, Rebuild, the handshake calls and a Seal of its own, may come from other goroutines",
		"these take a sequence number of the channel: Seal or SealNumbered, for a record of the application's, and Probe or ReceiveHint, whose echo is a record, as is that of OfferHandshake or AcceptHandshake when it refuses a handshake for its options (LinkOptionsMismatch) and tests the channel as a hint does.",
		"CannotInitiate and ResetBackoff seal nothing",
	} {
		if !strings.Contains(godoc, sentence) {
			t.Errorf("delivery.go does not state: %s", sentence)
		}
	}
	n := newDeliveryNet(t, 4418, DeliveryOptions{}, deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	n.advance(40 * time.Second)
	for i, e := range n.ends {
		before := e.link.Status()
		if !before.Up {
			t.Fatalf("end %d holds no channel after forty seconds", i)
		}
		for _, c := range []struct {
			name   string
			call   func(time.Time) (record.LinkOutput, error)
			frames int
		}{
			{"CannotInitiate", e.link.CannotInitiate, 0},
			{"ResetBackoff", e.link.ResetBackoff, 0},
			{"ReceiveHint", e.link.ReceiveHint, 1},
		} {
			out, err := c.call(n.now)
			if err != nil {
				t.Fatalf("end %d: %s: %v", i, c.name, err)
			}
			after := e.link.Status()
			if len(out.Send) != c.frames || after.NextSequence != before.NextSequence+uint64(c.frames) {
				t.Errorf("end %d: %s sent %d frames and moved NextSequence from %d to %d: want %d frames and as many numbers taken",
					i, c.name, len(out.Send), before.NextSequence, after.NextSequence, c.frames)
			}
			before = after
		}
	}

	// A handshake sealed for other options than the Links were made with.
	var other record.LinkOptionsDigest
	for k := range other {
		other[k] = 0xff
	}
	m := newDeliveryNet(t, 4419, DeliveryOptions{}, deliveryPath{MinDelay: 5 * time.Millisecond, MaxDelay: 20 * time.Millisecond})
	m.advance(40 * time.Second)
	for i, e := range m.ends {
		peer := m.ends[1-i]
		before := e.link.Status()
		if !before.Up {
			t.Fatalf("end %d of the second pair holds no channel after forty seconds", i)
		}
		session, initial, err := peer.party.initiateSession(e.party.ID, m.appInfo)
		if err != nil {
			t.Fatal(err)
		}
		nonce, ciphertext, err := record.SealLinkPurpose(session, record.PurposeNewChannel, record.ChannelTag{}, other)
		session.Zero()
		if err != nil {
			t.Fatal(err)
		}
		digest, err := initial.Digest()
		if err != nil {
			t.Fatal(err)
		}
		pending, err := e.party.acceptSession(initial, m.appInfo)
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := e.link.AcceptHandshake(m.now, pending, digest, nonce, ciphertext)
		if !consumed {
			pending.Zero()
		}
		if err != nil {
			t.Fatalf("end %d: AcceptHandshake: %v", i, err)
		}
		after := e.link.Status()
		if !slices.Contains(out.Events, record.LinkOptionsMismatch) || len(out.Send) != 2 || after.NextSequence != before.NextSequence+1 {
			t.Errorf("end %d: a handshake for other options: events %v, %d frames, NextSequence from %d to %d: want LinkOptionsMismatch, the refusal and one frame besides it, and one number taken",
				i, out.Events, len(out.Send), before.NextSequence, after.NextSequence)
		}
	}
}

// linkFramePosition reads the epoch and the sequence number of the record in
// a frame a Link sealed, from the record's header after the channel tag and
// the Driver's kind byte.
func linkFramePosition(frame []byte) (epoch uint32, seq uint64) {
	h := frame[record.ChannelTagSize+1:]
	return binary.BigEndian.Uint32(h[2:6]) &^ (1 << 31), binary.BigEndian.Uint64(h[6:record.HeaderSize])
}
