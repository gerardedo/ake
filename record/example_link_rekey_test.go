// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"fmt"
	"slices"
	"time"

	"edo.dev/ake/record"
)

// newLinkExamplePair returns two endpoints of the Link example that hold one
// channel, and the time they reached it. The caller zeroes both.
func newLinkExamplePair(shakes *[]linkExampleHandshake) (alice, bob *linkExampleEnd, now time.Time) {
	alice = newLinkExampleEnd("alice", shakes)
	made := false
	defer func() {
		if !made {
			alice.zero()
			bob.zero()
		}
	}()
	bob = newLinkExampleEnd("bob", shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	now = linkExampleStart
	settleLinkExample(&now, alice, bob)
	made = true
	return alice, bob, now
}

// A rekey of a Link's channel is started by the endpoint that started the
// channel, LinkStatus.Initiator. It runs a fresh handshake toward the peer
// as for a new channel, has SealPurpose state its purpose, PurposeRekey,
// and gives StartRekey the Session with the tag SealPurpose returned and
// what it sends on the handshake path. The peer takes the handshake as any
// other, and its Link passes it to the channel's Driver. Both Links report
// LinkRekeyCompleted and seal in the next epoch.
//
// StartRekey needs Status to show Up and Initiator, and no Attempt. This
// example also waits while Rekeying shows, which the settled pair here does
// not: that is a scheduling policy and not a rule of the Link, which
// refuses while a rekey from a handshake runs, or an in-band one that has
// activated, and withdraws an in-band attempt that has not activated, which
// the handshake replaces. A schedule reads that Status just before it
// reserves the peer's one-time prekey, as here, and after LinkRekeyAborted
// waits before it tries again, longer after each abort in a row, since a
// Link applies no backoff to rekeys ("Rekeys" in the package
// documentation).
func ExampleLink_StartRekey() {
	var shakes []linkExampleHandshake
	alice, bob, now := newLinkExamplePair(&shakes)
	defer alice.zero()
	defer bob.zero()
	initiator, responder := alice, bob
	if !alice.link.Status().Initiator {
		initiator, responder = bob, alice
	}
	initiator.events, responder.events = nil, nil
	if s := initiator.link.Status(); !s.Up || !s.Initiator || s.Rekeying || s.Attempt {
		panic("not ready to start a rekey")
	}

	session, initial := initiator.handshake(now)
	nonce, ciphertext, tag, err := initiator.link.SealPurpose(session, record.PurposeRekey)
	if err != nil {
		session.Zero()
		panic(err)
	}
	shakes = append(shakes, linkExampleHandshake{initial, nonce, ciphertext})
	out, err := initiator.link.StartRekey(now, session, tag, []byte{byte(len(shakes) - 1)})
	if err != nil {
		// The Session is still the caller's.
		session.Zero()
		panic(err)
	}
	initiator.handle(now, out)

	completed := func(e *linkExampleEnd) bool { return slices.Contains(e.events, record.LinkRekeyCompleted) }
	for range 20 {
		if completed(initiator) && completed(responder) {
			break
		}
		now = now.Add(time.Second)
		initiator.step(now)
		responder.step(now)
	}
	fmt.Println("initiator:", initiator.events, "responder:", responder.events)
	fmt.Println("epochs:", initiator.link.Status().Epoch, responder.link.Status().Epoch)

	// Output:
	// initiator: [rekey completed] responder: [rekey completed]
	// epochs: 1 1
}

// SealNumbered returns, with the frame, the position of the record it
// sealed, and the peer's LinkOutput.OpenedAt reports the same position when
// that record opens: an acknowledgement can name the record by it, without
// the frame stating its own number.
func ExampleLink_SealNumbered() {
	var shakes []linkExampleHandshake
	alice, bob, now := newLinkExamplePair(&shakes)
	defer alice.zero()
	defer bob.zero()

	frame, sealed, err := alice.link.SealNumbered([]byte("numbered"))
	if err != nil {
		panic(err)
	}
	out, err := bob.link.Receive(now, frame)
	if err != nil {
		panic(err)
	}
	fmt.Println("delivered:", out.Delivered, string(out.Plaintext))
	fmt.Println("opened at the position sealed:", out.OpenedAt == sealed)
	fmt.Println("on the channel both hold:", sealed.Tag == alice.link.Status().Tag && sealed.Tag == bob.link.Status().Tag)

	// Output:
	// delivered: true numbered
	// opened at the position sealed: true
	// on the channel both hold: true
}
