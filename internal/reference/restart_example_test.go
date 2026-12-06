// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/internal/reference"
)

// Example_restart restarts both parties from what they stored, and shows
// that what refuses replayed and rolled-back material after a restart is
// what was committed before it. Each party's durable state is exported
// (Party.Export) as values a deployment keeps apart from its process: the
// stored form of its identity, its peers' pins, the floors of the bundles it
// verified, its one-time prekey tombstones and its prekey store. Then both
// parties are closed, which zeroes their identities and backends, and
// RestoreParty builds a new Party from each export. Nothing of a closed
// Party is used: the handshakes it had seen and retained are lost, as a
// process loses its memory.
//
// After the restart the directory serves Bob's bundle from before his
// rotation again. It is young enough for MaxAge and signed by the identity
// Alice trusts, and she refuses it all the same, because it is older than
// the bundle she verified before the restart (ake.ErrStaleBundle). A first
// message Alice made before Bob rotated, and that arrives only now, opens:
// Bob's grace epoch was restored. A copy of Alice's first envelope names
// that same epoch, and Bob refuses it (ake.ErrAuthentication): its one-time
// prekey was consumed before the export, so the export holds no private
// record of it, and the restored tombstone names it. With the current
// bundle served again, the two go on.
func Example_restart() {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = alice.Close() }()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = bob.Close() }()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		panic(err)
	}
	// Each publishes before it exports: RestoreParty refuses the state of a
	// party that has not.
	if err := alice.Publish(8); err != nil {
		panic(err)
	}
	if err := bob.Publish(8); err != nil {
		panic(err)
	}
	// What the directory serves now, kept to be served again later. Fetching
	// reserves a one-time prekey, which is never used.
	staleBundle, _, err := dir.FetchForHandshake("bob")
	if err != nil {
		panic(err)
	}

	first, err := alice.Send("bob", []byte("first"))
	if err != nil {
		panic(err)
	}
	if _, err := bob.Receive(first); err != nil {
		panic(err)
	}
	// A first message toward the same epoch, which the transport holds
	// until after the restart.
	delayed, err := alice.Send("bob", []byte("delayed past the restart"))
	if err != nil {
		panic(err)
	}
	// Bob rotates his signed prekey, and Alice's next Send verifies the
	// newer bundle, which raises her floor for Bob.
	if err := bob.RotateSignedPreKey(); err != nil {
		panic(err)
	}
	second, err := alice.Send("bob", []byte("second"))
	if err != nil {
		panic(err)
	}
	if _, err := bob.Receive(second); err != nil {
		panic(err)
	}
	currentBundle, _, err := dir.FetchForHandshake("bob")
	if err != nil {
		panic(err)
	}

	// Each process stores its state and stops.
	aliceState, err := alice.Export()
	if err != nil {
		panic(err)
	}
	defer aliceState.Zero()
	bobState, err := bob.Export()
	if err != nil {
		panic(err)
	}
	defer bobState.Zero()
	if err := errors.Join(alice.Close(), bob.Close()); err != nil {
		panic(err)
	}

	// Each starts again from what it stored.
	alice, err = reference.RestoreParty(dir, aliceState)
	if err != nil {
		panic(err)
	}
	bob, err = reference.RestoreParty(dir, bobState)
	if err != nil {
		panic(err)
	}

	dir.Publish("bob", staleBundle)
	_, err = alice.Send("bob", []byte("to a rolled-back bundle"))
	fmt.Println("stale bundle refused:", errors.Is(err, ake.ErrStaleBundle))

	plaintext, err := bob.Receive(delayed)
	if err != nil {
		panic(err)
	}
	fmt.Println("grace epoch restored:", string(plaintext))
	_, err = bob.Receive(first)
	fmt.Println("spent one-time prekey refused:", errors.Is(err, ake.ErrAuthentication))

	dir.Publish("bob", currentBundle)
	third, err := alice.Send("bob", []byte("after the restart"))
	if err != nil {
		panic(err)
	}
	plaintext, err = bob.Receive(third)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))

	// Output:
	// stale bundle refused: true
	// grace epoch restored: delayed past the restart
	// spent one-time prekey refused: true
	// after the restart
}
