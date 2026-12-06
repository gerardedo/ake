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
	// newDriver makes a Driver of a Channel made from session. A Session
	// that NewChannel refuses, and a Channel that NewDriver refuses, are
	// still the caller's, so each is zeroed here.
	newDriver := func(session *ake.Session) *record.Driver {
		channel, err := record.NewChannel(session, record.ChannelOptions{})
		if err != nil {
			session.Zero()
			panic(err)
		}
		driver, err := record.NewDriver(channel, record.DriverOptions{ResendInterval: 2 * time.Second, RekeyTimeout: time.Minute})
		if err != nil {
			channel.Zero()
			panic(err)
		}
		return driver
	}
	aliceSession, bobSession, cleanup := pair()
	defer cleanup()
	alice := newDriver(aliceSession)
	defer alice.Zero()
	bob := newDriver(bobSession)
	defer bob.Zero()

	// A virtual clock: the example jumps to each wake time instead of
	// sleeping until it.
	start := time.Unix(1_800_000_000, 0)
	now := start

	// handle acts on one output of an endpoint's Driver, whichever call made
	// it, Receive, AddHandshake, StartRekey or Tick, and returns the frames
	// to send to the peer. A frame that was dropped is no reason to skip the
	// output.
	handle := func(name string, out record.DriverOutput) [][]byte {
		switch out.Event {
		case record.DriverNoEvent:
		case record.DriverRebuildRequired:
			// The pair cannot go on; the example stops if it ever happens.
			panic("the Driver pair must be rebuilt")
		default:
			fmt.Printf("+%v %s: %v\n", now.Sub(start), name, out.Event)
		}
		return out.Send
	}
	// receive is the application's receive path for one endpoint.
	receive := func(name string, to *record.Driver, frames [][]byte) (send [][]byte) {
		for _, frame := range frames {
			out, err := to.Receive(now, frame)
			if err != nil {
				panic(err)
			}
			send = append(send, handle(name, out)...)
		}
		return send
	}
	// exchange carries frames both ways until neither endpoint has any to
	// send.
	exchange := func(toBob, toAlice [][]byte) {
		for len(toBob) > 0 || len(toAlice) > 0 {
			toAlice, toBob = receive("bob", bob, toBob), receive("alice", alice, toAlice)
		}
	}

	aliceNext, bobNext, nextCleanup := pair()
	defer nextCleanup()
	// AddHandshake's output holds the reply where the confirmation came
	// before the handshake, and it is sent like any other.
	added, err := bob.AddHandshake(now, bobNext)
	if err != nil {
		panic(err)
	}
	exchange(nil, handle("bob", added))
	started, err := alice.StartRekey(now, aliceNext)
	if err != nil {
		panic(err)
	}
	// The output holds the confirmation. This link loses it.
	lost := handle("alice", started)
	fmt.Printf("%d confirmation lost; timer set for +%v\n", len(lost), alice.Wake().Sub(start))

	// One timer per Driver, set from Wake. The zero time means none is
	// needed. A real application sets it again after every Receive,
	// StartRekey, AddHandshake and Tick.
	for wake := alice.Wake(); !wake.IsZero(); wake = alice.Wake() {
		now = wake // the timer fires
		out, err := alice.Tick(now)
		if err != nil {
			panic(err)
		}
		toBob := handle("alice", out)
		fmt.Printf("+%v tick: %d frame to send again\n", now.Sub(start), len(toBob))
		// This time the link delivers, both ways, until it is quiet.
		exchange(toBob, nil)
	}
	// Bob has a timer of his own: he keeps the first record of the new
	// epoch for one RekeyTimeout, in case Alice asks for it again.
	fmt.Printf("alice needs a timer: %v; bob's next tick: +%v\n", !alice.Wake().IsZero(), bob.Wake().Sub(start))

	// Output:
	// 1 confirmation lost; timer set for +2s
	// +2s tick: 1 frame to send again
	// +2s bob: rekey completed
	// +2s alice: rekey completed
	// alice needs a timer: false; bob's next tick: +1m2s
}
