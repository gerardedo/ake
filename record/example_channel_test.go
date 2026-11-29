// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"errors"
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// ExampleChannel_Open shows bounded out-of-order delivery and replay
// rejection. Delivery errors are local control flow and must not be reflected
// verbatim to an unauthenticated peer.
func ExampleChannel_Open() {
	// exampleSessionPair runs the confirmed handshake shown in the package example.
	aliceSession, bobSession, cleanup, err := exampleSessionPair("record-example/reordering")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer bob.Zero()

	first, err := alice.Seal([]byte("first"), nil)
	if err != nil {
		panic(err)
	}
	second, err := alice.Seal([]byte("second"), nil)
	if err != nil {
		panic(err)
	}
	secondPlaintext, err := bob.Open(second, nil)
	if err != nil {
		panic(err)
	}
	firstPlaintext, err := bob.Open(first, nil)
	if err != nil {
		panic(err)
	}
	_, replayErr := bob.Open(second, nil)
	fmt.Println(string(secondPlaintext), string(firstPlaintext))
	fmt.Println("replay:", errors.Is(replayErr, record.ErrReplay))

	// Output:
	// second first
	// replay: true
}

// ExampleChannel_StageRekey shows the rekey message flow. Alice, the channel
// initiator, decides: she sends her confirmation, verifies Bob's reply,
// activates and sends the first record of the new epoch. Bob, the responder,
// releases his reply only after checking her confirmation and activates only
// after her first new-epoch record has authenticated. The application tells
// its control messages apart with its own message type, here the record AAD.
func ExampleChannel_StageRekey() {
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
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/rekey")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{})
	if err != nil {
		panic(err)
	}
	defer bob.Zero()

	aliceNext, bobNext, nextCleanup, err := exampleSessionPairWithIdentities(aliceIdentity, bobIdentity, "record-example/rekey")
	if err != nil {
		panic(err)
	}
	defer nextCleanup()
	aliceConfirmation, err := alice.StageRekey(aliceNext)
	if err != nil {
		panic(err)
	}
	// The responder adds the handshake as a candidate and has nothing to send
	// yet.
	if err := bob.AddRekeyCandidate(bobNext); err != nil {
		panic(err)
	}
	// transfer carries one confirmation or reply on the still-active epoch,
	// sealed in a record, which keeps the example to two Channels. A record
	// does not cross a direction that has stopped (ErrTooFarAhead), so an
	// application that is to rekey across one sends the Marshal bytes
	// outside the record sequence, as a Driver does.
	transfer := func(from, to *record.Channel, kind string, value record.RekeyConfirmation) record.RekeyConfirmation {
		sealed, err := from.Seal(value.Marshal(), []byte(kind))
		if err != nil {
			panic(err)
		}
		plaintext, err := to.Open(sealed, []byte(kind))
		if err != nil {
			panic(err)
		}
		received, err := record.UnmarshalRekeyConfirmation(plaintext)
		if err != nil {
			panic(err)
		}
		return received
	}

	// 1. Alice's confirmation goes out. Bob checks it and is then committed.
	reply, err := bob.AcceptRekeyConfirmation(transfer(alice, bob, "rekey-confirm", aliceConfirmation))
	if err != nil {
		// record.ErrRekeyUnmatched: no handshake Bob holds matches, perhaps
		// because the confirmation overtook its handshake. He keeps it,
		// unless he already keeps one with a higher attempt number, and
		// offers it again after his next AddRekeyCandidate.
		// record.ErrRekeyConfirmation: it can never apply and he drops it.
		// Neither is a reason to abort.
		panic(err)
	}
	fmt.Println("attempt:", aliceConfirmation.Attempt, reply.Attempt)
	// 2. Bob's reply comes back. Alice verifies it, or gives up on a timeout.
	if err := alice.VerifyRekeyConfirmation(transfer(bob, alice, "rekey-reply", reply)); err != nil {
		// No matching reply in time: Alice withdraws the attempt and has
		// nothing to send. The old epoch stays in use, and Bob stays
		// committed until the confirmation of her next attempt, which carries
		// a higher attempt number, supersedes that commitment.
		if abortErr := alice.AbortRekey(); abortErr != nil {
			panic(abortErr)
		}
		panic("rekey attempt withdrawn")
	}
	// 3. Alice activates first.
	aliceEpoch, err := alice.ActivateRekey()
	if err != nil {
		panic(err)
	}
	_, err = bob.ActivateRekey()
	fmt.Println("bob before alice's first record:", errors.Is(err, record.ErrRekeyState))
	// 4. Her first record on the new epoch lets Bob follow.
	toBob, err := alice.Seal([]byte("ready"), nil)
	if err != nil {
		panic(err)
	}
	if _, err := bob.Open(toBob, nil); err != nil {
		panic(err)
	}
	bobEpoch, err := bob.ActivateRekey()
	if err != nil {
		panic(err)
	}
	fmt.Println(aliceEpoch, bobEpoch)

	// Alice authenticates a new-epoch record from Bob before either attempts
	// another rekey.
	toAlice, err := bob.Seal([]byte("ready"), nil)
	if err != nil {
		panic(err)
	}
	if _, err := alice.Open(toAlice, nil); err != nil {
		panic(err)
	}
	// The liveness check Alice runs on her own timer after activating: the
	// transition has completed once her receiving epoch has caught up.
	aliceReceiveEpoch, err := alice.ReceiveEpoch()
	if err != nil {
		panic(err)
	}
	fmt.Println("completed:", aliceReceiveEpoch == aliceEpoch)

	// Output:
	// attempt: 1 1
	// bob before alice's first record: true
	// 1 1
	// completed: true
}
