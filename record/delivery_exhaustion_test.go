// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

func TestDeliveryKeepsQueuedMessageUntilExhaustedChannelIsReplaced(t *testing.T) {
	var shakes []linkExampleHandshake
	sender, receiver, now := newLinkExamplePair(&shakes)
	if !sender.link.Status().Initiator {
		sender, receiver = receiver, sender
	}
	deliveries := make(map[*linkExampleEnd]*reference.Delivery)
	for _, e := range []*linkExampleEnd{sender, receiver} {
		t.Cleanup(e.link.Zero)
		d, err := reference.NewDelivery(e.link, reference.DeliveryOptions{})
		if err != nil {
			t.Fatal(err)
		}
		deliveries[e] = d
	}
	// The example handles the handshake path. Every record and timer goes
	// through its Delivery, including the Link's probe and rekey frames.
	handle := func(e *linkExampleEnd, out reference.DeliveryOutput) {
		e.handle(now, out.Link)
		e.peer.frames = append(e.peer.frames, out.Send...)
		for _, message := range out.Delivered {
			e.delivered = append(e.delivered, string(message))
		}
	}
	until := func(what string, done func() bool) {
		t.Helper()
		for range 200 {
			now = now.Add(100 * time.Millisecond)
			for _, e := range []*linkExampleEnd{sender, receiver} {
				if e.preparing != 0 {
					e.initiate(now)
				}
				for _, frame := range e.frames {
					out, err := deliveries[e].Receive(now, frame)
					if err != nil {
						t.Fatal(err)
					}
					handle(e, out)
				}
				e.frames = nil
				for _, h := range e.handshakes {
					e.accept(now, shakes[h[0]])
				}
				e.handshakes = nil
				out, err := deliveries[e].Tick(now)
				if err != nil {
					t.Fatal(err)
				}
				handle(e, out)
			}
			if done() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	d := deliveries[sender]
	checkQueued := func(out reference.DeliveryOutput, err error) {
		t.Helper()
		s := d.Status()
		if err != nil || !errors.Is(out.SealError, record.ErrExhausted) || len(out.Send) != 0 ||
			s.Sent != 1 || s.Queued != 1 || s.InFlight != 0 || s.Acknowledged != 0 || len(receiver.delivered) != 0 {
			t.Fatalf("exhausted send: error %v, seal %v, %d frames, status %+v, peer delivered %q",
				err, out.SealError, len(out.Send), s, receiver.delivered)
		}
	}
	const message = "queued once"
	oldTag := sender.link.Status().Tag
	record.ExhaustDriverSendForTest(sender.link)
	checkQueued(d.Send(now, []byte(message)))

	probe, err := sender.link.Probe(now)
	if err != nil || !sender.link.Status().Probing {
		t.Fatalf("starting probe: %v, probing %v", err, sender.link.Status().Probing)
	}
	sender.handle(now, probe)
	until("probe reply", func() bool { return !sender.link.Status().Probing })
	if sender.link.Status().Seeking || slices.Contains(sender.events, record.LinkStalled) {
		t.Fatal("probe failed")
	}
	checkQueued(d.Tick(now))

	session, initial := sender.handshake(now)
	nonce, ciphertext, tag, err := sender.link.SealPurpose(session, record.PurposeRekey)
	if err != nil {
		session.Zero()
		t.Fatal(err)
	}
	shakes = append(shakes, linkExampleHandshake{initial, nonce, ciphertext})
	rekey, err := sender.link.StartRekey(now, session, tag, []byte{byte(len(shakes) - 1)})
	if err != nil {
		session.Zero()
		t.Fatal(err)
	}
	sender.handle(now, rekey)
	until("rekey at both endpoints", func() bool {
		return slices.Contains(sender.events, record.LinkRekeyCompleted) && slices.Contains(receiver.events, record.LinkRekeyCompleted)
	})
	if sender.link.Status().Tag != oldTag {
		t.Fatal("rekey replaced the channel")
	}
	checkQueued(d.Tick(now))

	rebuild, err := sender.link.Rebuild(now)
	if err != nil {
		t.Fatal(err)
	}
	sender.handle(now, rebuild)
	until("acknowledgment after replacement", func() bool { return d.Status().Acknowledged == 1 })
	if current := sender.link.Status().Tag; current == oldTag || current != receiver.link.Status().Tag {
		t.Fatal("message acknowledged without a fresh channel at both ends")
	}
	if s := d.Status(); s.Queued != 0 || s.InFlight != 0 || s.Sent != 1 || !slices.Equal(receiver.delivered, []string{message}) {
		t.Fatalf("after acknowledgment: status %+v, peer delivered %q", s, receiver.delivered)
	}
}
