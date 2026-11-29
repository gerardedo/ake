// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// ExampleDriver_Tick shows the timer an application runs for a Driver. The
// link loses the initiator's confirmation. The application reads Wake after
// each call, calls Tick when that time comes, and sends what Tick returns:
// the same confirmation again.
func ExampleDriver_Tick() {
	aliceIdentity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer aliceIdentity.Zero()
	bobIdentity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer bobIdentity.Zero()
	// exampleSessionPairWithIdentities runs the confirmed handshake shown in
	// the package example, between two identities the caller keeps.
	pair := func() (*ake.Session, *ake.Session, func()) {
		a, b, cleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/tick")
		if err != nil {
			panic(err)
		}
		return a, b, cleanup
	}
	newDriver := func(session *ake.Session) *record.Driver {
		channel, err := record.NewChannel(session, record.ChannelOptions{})
		if err != nil {
			panic(err)
		}
		driver, err := record.NewDriver(channel, record.DriverOptions{ResendInterval: 2 * time.Second, RekeyTimeout: time.Minute})
		if err != nil {
			panic(err)
		}
		return driver
	}
	aliceSession, bobSession, cleanup := pair()
	defer cleanup()
	alice, bob := newDriver(aliceSession), newDriver(bobSession)
	defer alice.Zero()
	defer bob.Zero()

	// A virtual clock: the example jumps to each wake time instead of
	// sleeping until it.
	start := time.Unix(1_800_000_000, 0)
	now := start

	// receive is the application's receive path for one endpoint. A frame
	// that was dropped is no reason to skip the output.
	receive := func(name string, to *record.Driver, frames [][]byte) (send [][]byte) {
		for _, frame := range frames {
			out, err := to.Receive(now, frame)
			if err != nil {
				panic(err)
			}
			if out.Event != record.DriverNoEvent {
				fmt.Printf("+%v %s: %v\n", now.Sub(start), name, out.Event)
			}
			send = append(send, out.Send...)
		}
		return send
	}

	aliceNext, bobNext, nextCleanup := pair()
	defer nextCleanup()
	// AddHandshake's output holds the reply where the confirmation came
	// before the handshake, and it is sent like any other.
	added, err := bob.AddHandshake(now, bobNext)
	if err != nil {
		panic(err)
	}
	receive("alice", alice, added.Send)
	if _, err := alice.StartRekey(now, aliceNext); err != nil {
		panic(err)
	}
	// The output held the confirmation. This link loses it.
	fmt.Printf("confirmation lost; timer set for +%v\n", alice.Wake().Sub(start))

	// One timer per Driver, set from Wake. The zero time means none is
	// needed. A real application sets it again after every Receive,
	// StartRekey, AddHandshake and Tick.
	for wake := alice.Wake(); !wake.IsZero(); wake = alice.Wake() {
		now = wake // the timer fires
		out, err := alice.Tick(now)
		if err != nil {
			panic(err)
		}
		fmt.Printf("+%v tick: %d frame to send again\n", now.Sub(start), len(out.Send))
		// This time the link delivers, both ways, until it is quiet.
		toBob := out.Send
		for len(toBob) > 0 {
			toBob = receive("alice", alice, receive("bob", bob, toBob))
		}
	}
	// Bob has a timer of his own: he keeps the first record of the new
	// epoch for one RekeyTimeout, in case Alice asks for it again.
	fmt.Printf("alice needs a timer: %v; bob's next tick: +%v\n", !alice.Wake().IsZero(), bob.Wake().Sub(start))

	// Output:
	// confirmation lost; timer set for +2s
	// +2s tick: 1 frame to send again
	// +2s bob: rekey completed
	// +2s alice: rekey completed
	// alice needs a timer: false; bob's next tick: +1m2s
}
