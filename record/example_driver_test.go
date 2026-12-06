// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// ExampleDriver shows two Drivers made from one handshake and rekeyed from a
// second. The application has three paths, and the Drivers do the rest:
//
//   - every handshake that arrives goes to one dispatcher, which acts on
//     the purpose that the initiator stated in the handshake's first record
//     and that the handshake's own key authenticated;
//   - every record that arrives goes to Receive;
//   - the output of every call, Receive, AddHandshake, StartRekey and Tick,
//     goes to one handler, which acts on the event and sends the frames,
//     and Tick is called when the time that Wake reports comes.
//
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

	opts := record.DriverOptions{
		ResendInterval: 2 * time.Second,
		RekeyTimeout:   time.Minute,
		AAD:            []byte("channel-7"),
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
		driver, err := record.NewDriver(channel, opts)
		if err != nil {
			channel.Zero()
			panic(err)
		}
		return driver
	}
	var alice, bob *record.Driver
	defer func() {
		alice.Zero()
		bob.Zero()
	}()
	now := time.Now()

	// handle acts on one output of an endpoint's Driver, whichever call made
	// it, and returns the frames to send to the peer. A frame that was not
	// accepted is not an error: it is reported in Dropped, and the rest of
	// the output is acted on all the same, because it may hold a frame to
	// send.
	handle := func(name string, out record.DriverOutput) [][]byte {
		if out.Dropped != nil {
			fmt.Printf("%s dropped a record: %v\n", name, out.Dropped)
		}
		if out.Delivered {
			fmt.Printf("%s received %q\n", name, out.Plaintext)
		}
		switch out.Event {
		case record.DriverNoEvent:
		case record.DriverRebuildRequired:
			// The pair cannot go on: zero both Drivers and make a new pair
			// from a handshake marked PurposeNewChannel. Nothing is lost
			// here, so the example stops if it ever happens.
			panic("the Driver pair must be rebuilt")
		default:
			fmt.Printf("%s: %v\n", name, out.Event)
		}
		return out.Send
	}
	// exchange is the receive loop of both endpoints: it passes every frame
	// to Receive and hands the output to handle, until neither endpoint has
	// anything to send. An error means the Driver can no longer be used.
	exchange := func(toBob, toAlice [][]byte) {
		for len(toBob) > 0 || len(toAlice) > 0 {
			var nextBob, nextAlice [][]byte
			for _, frame := range toBob {
				out, err := bob.Receive(now, frame)
				if err != nil {
					panic(err)
				}
				nextAlice = append(nextAlice, handle("bob", out)...)
			}
			for _, frame := range toAlice {
				out, err := alice.Receive(now, frame)
				if err != nil {
					panic(err)
				}
				nextBob = append(nextBob, handle("alice", out)...)
			}
			toBob, toAlice = nextBob, nextAlice
		}
	}
	// handshake is Bob's dispatcher for the handshakes that arrive. Bob has
	// accepted the handshake (pending); he opens its first record through the
	// PendingSession, which also confirms Alice, and acts on the purpose that
	// the record states, never on anything the transport says. It returns
	// the frames to send to Alice.
	handshake := func(pending *ake.PendingSession, nonce, ciphertext []byte) [][]byte {
		session, purpose, err := record.OpenHandshakePurpose(pending, nonce, ciphertext)
		if err != nil {
			// The record did not open, or did not state a purpose: drop
			// the handshake.
			return nil
		}
		switch purpose {
		case record.PurposeNewChannel:
			if bob != nil {
				// A handshake proves who made it and not when, so one that
				// arrives never destroys a working Driver: a delayed or
				// repeated one would. Replacing a channel safely is what a
				// Link does (ExampleLink); this example keeps its Driver.
				session.Zero()
				return nil
			}
			fmt.Println("bob: handshake for a new channel")
			bob = newDriver(session)
			return nil
		case record.PurposeRekey:
			fmt.Println("bob: handshake for a rekey")
			if bob == nil {
				session.Zero()
				return nil
			}
			out, err := bob.AddHandshake(now, session)
			if err != nil {
				// The Session is still Bob's. He tells nobody, and Alice's
				// attempt ends at her RekeyTimeout.
				session.Zero()
				return nil
			}
			return handle("bob", out)
		default:
			session.Zero()
			return nil
		}
	}

	// The first handshake makes the channel. examplePendingPairWithIdentities
	// runs the handshake shown in the package example of package ake up to
	// Bob's Accept. Alice states its purpose in its first record before her
	// Session goes to her Driver, and sends that record with it.
	aliceSession, bobPending, cleanup, err := examplePendingPairWithIdentities(aliceIdentity, bobIdentity, "record-example/driver")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	nonce, ciphertext, err := record.SealHandshakePurpose(aliceSession, record.PurposeNewChannel)
	if err != nil {
		panic(err)
	}
	alice = newDriver(aliceSession)
	exchange(nil, handshake(bobPending, nonce, ciphertext))

	hello, err := alice.Seal([]byte("hello"))
	if err != nil {
		panic(err)
	}
	exchange([][]byte{hello}, nil)

	// Without an in-band signer, a rekey starts from a fresh handshake
	// between the same identities for the same channel; with one, the
	// Drivers also rekey by themselves (ExampleDriver_inbandRekey). Alice
	// marks this handshake as a rekey and starts the rekey with her Session;
	// the confirmation that StartRekey returns travels on the record path,
	// and here the handshake reaches Bob first. AddHandshake's output holds
	// the reply where the confirmation came before the handshake.
	aliceNext, bobNextPending, nextCleanup, err := examplePendingPairWithIdentities(aliceIdentity, bobIdentity, "record-example/driver")
	if err != nil {
		panic(err)
	}
	defer nextCleanup()
	nonce, ciphertext, err = record.SealHandshakePurpose(aliceNext, record.PurposeRekey)
	if err != nil {
		panic(err)
	}
	started, err := alice.StartRekey(now, aliceNext)
	if err != nil {
		panic(err)
	}
	toBob := handle("alice", started)
	toAlice := handshake(bobNextPending, nonce, ciphertext)
	// Confirmation to Bob, reply to Alice, then the first record of the new
	// epoch in each direction.
	exchange(toBob, toAlice)

	epoch, err := alice.Epoch()
	if err != nil {
		panic(err)
	}
	after, err := bob.Seal([]byte("hello on the new epoch"))
	if err != nil {
		panic(err)
	}
	exchange(nil, [][]byte{after})
	// The transport delivers that record a second time.
	exchange(nil, [][]byte{after})
	fmt.Println("epoch:", epoch, "rekeying:", alice.Rekeying(), "timer needed:", !alice.Wake().IsZero())

	// Output:
	// bob: handshake for a new channel
	// bob received "hello"
	// bob: handshake for a rekey
	// bob: rekey completed
	// alice: rekey completed
	// alice received "hello on the new epoch"
	// alice dropped a record: ake/record: replayed record
	// epoch: 1 rekeying: false timer needed: false
}

// ExampleDriver_inbandRekey shows Drivers whose Channels have in-band
// signers: each endpoint's own identity, which its Session authenticated.
// They change keys by themselves while records flow, without a handshake:
// the initiator's Tick at the due time sends a signed offer, and the frames
// that follow are passed on like any others. The output of every Receive
// and of every Tick goes through one handler, as in ExampleDriver. The clock
// here is simulated.
func ExampleDriver_inbandRekey() {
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
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/driver-inband")
	if err != nil {
		panic(err)
	}
	defer cleanup()

	opts := record.DriverOptions{
		ResendInterval: 2 * time.Second,
		RekeyTimeout:   time.Minute,
		RekeyInterval:  2 * time.Minute,
	}
	newDriver := func(session *ake.Session, signer *ake.Identity) *record.Driver {
		channel, err := record.NewChannel(session, record.ChannelOptions{Signer: signer})
		if err != nil {
			// The Session is still the caller's.
			session.Zero()
			panic(err)
		}
		driver, err := record.NewDriver(channel, opts)
		if err != nil {
			// The Channel is still the caller's.
			channel.Zero()
			panic(err)
		}
		return driver
	}
	alice := newDriver(aliceSession, aliceIdentity)
	defer alice.Zero()
	bob := newDriver(bobSession, bobIdentity)
	defer bob.Zero()
	now := time.Unix(1_800_000_000, 0)

	// handle acts on one output, whichever call made it, and returns the
	// frames to send to the peer.
	handle := func(name string, out record.DriverOutput) [][]byte {
		if out.Dropped != nil {
			fmt.Printf("%s dropped a frame: %v\n", name, out.Dropped)
		}
		if out.Delivered {
			fmt.Printf("%s received %q\n", name, out.Plaintext)
		}
		switch out.Event {
		case record.DriverNoEvent:
		case record.DriverRebuildRequired:
			// The pair cannot go on; the example stops if it ever happens.
			panic("the Driver pair must be rebuilt")
		default:
			fmt.Printf("%s: %v\n", name, out.Event)
		}
		return out.Send
	}
	// deliver passes frames to one endpoint's Receive and returns the frames
	// its output has for the peer. The output is acted on before the error:
	// a Driver that became unusable while it had an in-band offer signed
	// returns, with the error, an application record it delivered.
	deliver := func(name string, to *record.Driver, frames [][]byte) [][]byte {
		var reply [][]byte
		for _, frame := range frames {
			out, err := to.Receive(now, frame)
			reply = append(reply, handle(name, out)...)
			if err != nil {
				panic(err)
			}
		}
		return reply
	}
	// exchange passes frames both ways until neither endpoint has anything
	// to send, so that every frame an output holds reaches the peer.
	exchange := func(toBob, toAlice [][]byte) {
		for len(toBob) > 0 || len(toAlice) > 0 {
			nextAlice := deliver("bob", bob, toBob)
			nextBob := deliver("alice", alice, toAlice)
			toBob, toAlice = nextBob, nextAlice
		}
	}
	// tick runs Alice's timers, as her timer from Wake would, and hands the
	// output to handle like any other.
	tick := func() [][]byte {
		out, err := alice.Tick(now)
		reply := handle("alice", out)
		if err != nil {
			panic(err)
		}
		return reply
	}

	// The initiator has a timer from the start, and its first Tick gives it
	// the time the schedule counts from.
	exchange(tick(), nil)
	hello, err := alice.Seal([]byte("hello"))
	if err != nil {
		panic(err)
	}
	exchange([][]byte{hello}, nil)

	// When the interval has passed, with records sent since, the rekey is
	// due and the Tick sends the offer.
	now = alice.Wake()
	toBob := tick()
	fmt.Println("offer:", len(toBob[0]), "bytes")
	exchange(toBob, nil)

	epoch, err := alice.Epoch()
	if err != nil {
		panic(err)
	}
	fmt.Println("epoch:", epoch, "next check:", alice.Wake().Sub(now))

	// Output:
	// bob received "hello"
	// offer: 6332 bytes
	// bob: in-band rekey completed
	// alice: in-band rekey completed
	// epoch: 1 next check: 2m0s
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
			// The Session is still the caller's.
			session.Zero()
			panic(err)
		}
		driver, err := record.NewDriver(channel, record.DriverOptions{ResendInterval: 2 * time.Second, RekeyTimeout: time.Minute})
		if err != nil {
			// The Channel is still the caller's.
			channel.Zero()
			panic(err)
		}
		return driver
	}
	alice := newDriver(aliceSession)
	defer alice.Zero()
	bob := newDriver(bobSession)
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
