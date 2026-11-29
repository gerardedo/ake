// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// ExampleDriver shows a rekey run by two Drivers. The application passes
// every record that arrives to Receive, sends what each call returns, and
// calls Tick when the time that Wake reports comes; the Drivers do the rest.
// Here nothing is lost, so the rekey takes four records and no timer fires.
func ExampleDriver() {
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
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/driver")
	if err != nil {
		panic(err)
	}
	defer cleanup()

	opts := record.DriverOptions{
		ResendInterval: 2 * time.Second,
		RekeyTimeout:   time.Minute,
		AAD:            []byte("channel-7"),
	}
	newDriver := func(session *ake.Session) *record.Driver {
		channel, err := record.NewChannel(session, record.ChannelOptions{})
		if err != nil {
			panic(err)
		}
		driver, err := record.NewDriver(channel, opts)
		if err != nil {
			panic(err)
		}
		return driver
	}
	alice, bob := newDriver(aliceSession), newDriver(bobSession)
	defer alice.Zero()
	defer bob.Zero()
	now := time.Now()

	// deliver hands records to one endpoint and returns what it wants sent
	// back. A real application does this in its receive loop. An error
	// means the Driver can no longer be used. A record that was not
	// accepted is not an error: it is reported in Dropped, and the rest of
	// the output is acted on all the same, because it may hold a record to
	// send.
	deliver := func(name string, to *record.Driver, records [][]byte) [][]byte {
		var reply [][]byte
		for _, wire := range records {
			out, err := to.Receive(now, wire)
			if err != nil {
				panic(err)
			}
			if out.Dropped != nil {
				fmt.Printf("%s dropped a record: %v\n", name, out.Dropped)
			}
			if out.Delivered {
				fmt.Printf("%s received %q\n", name, out.Plaintext)
			}
			if out.Event != record.DriverNoEvent {
				fmt.Printf("%s: %v\n", name, out.Event)
			}
			reply = append(reply, out.Send...)
		}
		return reply
	}

	hello, err := alice.Seal([]byte("hello"))
	if err != nil {
		panic(err)
	}
	deliver("bob", bob, [][]byte{hello})

	// A rekey starts from a fresh handshake between the same identities for
	// the same channel. An application marks it as a rekey in its first
	// record, as the SealHandshakePurpose example shows; the helper used
	// here leaves that out. Each side gives its Session to its Driver.
	aliceNext, bobNext, nextCleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/driver")
	if err != nil {
		panic(err)
	}
	defer nextCleanup()
	// AddHandshake's output holds the reply where the confirmation came
	// before the handshake, and it is sent like any other.
	added, err := bob.AddHandshake(now, bobNext)
	if err != nil {
		panic(err)
	}
	deliver("alice", alice, added.Send)
	started, err := alice.StartRekey(now, aliceNext)
	if err != nil {
		panic(err)
	}

	// Confirmation to Bob, reply to Alice, then the first record of the new
	// epoch in each direction.
	toAlice := deliver("bob", bob, started.Send)
	toBob := deliver("alice", alice, toAlice)
	toAlice = deliver("bob", bob, toBob)
	deliver("alice", alice, toAlice)

	epoch, err := alice.Epoch()
	if err != nil {
		panic(err)
	}
	after, err := bob.Seal([]byte("hello on the new epoch"))
	if err != nil {
		panic(err)
	}
	deliver("alice", alice, [][]byte{after})
	// The transport delivers that record a second time.
	deliver("alice", alice, [][]byte{after})
	fmt.Println("epoch:", epoch, "rekeying:", alice.Rekeying(), "timer needed:", !alice.Wake().IsZero())

	// Output:
	// bob received "hello"
	// bob: rekey completed
	// alice: rekey completed
	// alice received "hello on the new epoch"
	// alice dropped a record: ake/record: replayed record
	// epoch: 1 rekeying: false timer needed: false
}

// SealNumbered returns, with the frame, the position of the record it
// sealed, and the peer's DriverOutput.OpenedAt reports the same position
// when that record opens. A Driver has no channel tag; the direction is the
// sealer's role in the handshake that made the channel, the same at both
// ends.
func ExampleDriver_SealNumbered() {
	aliceSession, bobSession, cleanup, err := exampleSessionPair("record-example/driver-numbered")
	if err != nil {
		panic(err)
	}
	defer cleanup()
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
	alice, bob := newDriver(aliceSession), newDriver(bobSession)
	defer alice.Zero()
	defer bob.Zero()

	frame, sealed, err := alice.SealNumbered([]byte("numbered"))
	if err != nil {
		panic(err)
	}
	out, err := bob.Receive(time.Now(), frame)
	if err != nil {
		panic(err)
	}
	fmt.Println("delivered:", out.Delivered, string(out.Plaintext))
	fmt.Println("opened at the position sealed:", out.OpenedAt == sealed)
	fmt.Println("sealed:", sealed.Direction, "epoch", sealed.Epoch, "sequence", sealed.Sequence)

	// Output:
	// delivered: true numbered
	// opened at the position sealed: true
	// sealed: initiator to responder epoch 0 sequence 0
}
