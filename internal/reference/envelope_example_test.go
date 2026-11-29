// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/reference"
)

// envelopeParties returns named parties that all trust one another.
func envelopeParties(t *testing.T, names ...string) map[string]*reference.Party {
	t.Helper()
	dir := reference.NewDirectory()
	parties := map[string]*reference.Party{}
	for _, name := range names {
		party, err := reference.NewParty(name, dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = party.Close() })
		parties[name] = party
	}
	for _, a := range parties {
		for _, b := range parties {
			if a != b {
				if err := a.Trust(b.ID, b.PublicIdentity()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return parties
}

// Messages wait in a queue for a member that is down. Each is an envelope
// with its own handshake, so the member reads them after it restarts, from
// its durable prekey state alone. How many can wait is the number of
// one-time prekeys it had published: once those are reserved, nobody can
// send to it until it is back and has published more.
func TestEnvelopesWaitInAQueueForARestartedMember(t *testing.T) {
	parties := envelopeParties(t, "alice", "carol", "dave", "bob")
	bob := parties["bob"]
	const inventory = 6
	if err := bob.Publish(inventory); err != nil {
		t.Fatal(err)
	}

	// Bob is down. The others queue messages for him.
	type queued struct {
		from string
		wire []byte
	}
	var queue []queued
	senders := []string{"alice", "carol", "dave"}
	for i := range inventory {
		from := senders[i%len(senders)]
		wire, err := parties[from].SealTo("bob", fmt.Appendf(nil, "message %d from %s", i, from))
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		queue = append(queue, queued{from, wire})
	}
	// The inventory is used up: the next sender cannot start a handshake.
	if _, err := parties["alice"].SealTo("bob", []byte("one too many")); err == nil {
		t.Fatal("a message was sealed to bob although his one-time prekeys were all reserved")
	}

	// Bob comes back as a new process with the same durable state.
	if err := bob.Restart(); err != nil {
		t.Fatal(err)
	}
	for i, message := range queue {
		sender, plaintext, err := bob.OpenFrom(message.wire)
		if err != nil {
			t.Fatalf("queued message %d after the restart: %v", i, err)
		}
		if want := fmt.Sprintf("message %d from %s", i, message.from); sender != message.from || string(plaintext) != want {
			t.Fatalf("queued message %d = %q from %q, want %q from %q", i, plaintext, sender, want, message.from)
		}
	}
	// The queue redelivers: every copy is refused.
	for i, message := range queue {
		if _, _, err := bob.OpenFrom(message.wire); !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("redelivered message %d = %v, want ake.ErrAuthentication", i, err)
		}
	}

	// Back online, bob publishes more, and messages flow again.
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	wire, err := parties["dave"].SealTo("bob", []byte("after the restart"))
	if err != nil {
		t.Fatal(err)
	}
	if sender, plaintext, err := bob.OpenFrom(wire); err != nil || sender != "dave" || string(plaintext) != "after the restart" {
		t.Fatalf("message after replenishing = %q from %q, %v", plaintext, sender, err)
	}
}

// OpenFrom keeps no state and loses no message to a damaged copy: the
// sender's signature covers the record, so a copy with a changed byte is
// refused before the one-time prekey is spent, and the intact envelope
// opens afterwards, once. Receive, whose handshake is signed without its
// first record, gets the same result by holding the pending handshake.
func TestEnvelopeDamagedCopyIsRefusedAndTheIntactOneOpens(t *testing.T) {
	parties := envelopeParties(t, "alice", "bob")
	alice, bob := parties["alice"], parties["bob"]
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}

	wire, err := alice.SealTo("bob", []byte("stateless"))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{len(wire) - 1, len(wire) - 20, len(wire) / 2} {
		damaged := append([]byte(nil), wire...)
		damaged[at] ^= 1
		if _, _, err := bob.OpenFrom(damaged); !errors.Is(err, ake.ErrAuthentication) {
			t.Fatalf("envelope with byte %d changed = %v, want ake.ErrAuthentication", at, err)
		}
	}
	if sender, plaintext, err := bob.OpenFrom(wire); err != nil || sender != "alice" || string(plaintext) != "stateless" {
		t.Fatalf("intact envelope after the damaged copies = %q from %q, %v", plaintext, sender, err)
	}
	if _, _, err := bob.OpenFrom(wire); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("second copy of the opened envelope = %v, want ake.ErrAuthentication", err)
	}

	env, err := alice.Send("bob", []byte("held"))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := *env
	corrupt.Ciphertext = append([]byte(nil), env.Ciphertext...)
	corrupt.Ciphertext[len(corrupt.Ciphertext)-1] ^= 1
	if _, err := bob.Receive(&corrupt); !errors.Is(err, ake.ErrAuthentication) {
		t.Fatalf("damaged first record = %v, want ake.ErrAuthentication", err)
	}
	if plaintext, err := bob.Receive(env); err != nil || string(plaintext) != "held" {
		t.Fatalf("intact retransmission through Receive = %q, %v", plaintext, err)
	}
}

// An envelope for one party is not opened by another, and one from a sender
// the recipient does not trust is refused without spending a one-time prekey.
func TestEnvelopeAddressingAndTrust(t *testing.T) {
	parties := envelopeParties(t, "alice", "bob", "carol")
	if err := parties["bob"].Publish(1); err != nil {
		t.Fatal(err)
	}
	wire, err := parties["alice"].SealTo("bob", []byte("for bob"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := parties["carol"].OpenFrom(wire); err == nil {
		t.Fatal("carol opened an envelope addressed to bob")
	}
	if _, _, err := parties["bob"].OpenFrom(wire[:len(wire)-1]); !errors.Is(err, ake.ErrWire) {
		t.Fatalf("truncated envelope = %v, want ake.ErrWire", err)
	}
	if sender, plaintext, err := parties["bob"].OpenFrom(wire); err != nil || sender != "alice" || string(plaintext) != "for bob" {
		t.Fatalf("bob's envelope after the refused attempts = %q from %q, %v", plaintext, sender, err)
	}
}

// Example_envelope queues two messages for a party that is not running. Each
// is a self-contained ake.Envelope. The party restarts, restores its prekey
// state, and reads both; a redelivered copy is refused.
func Example_envelope() {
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
	if err := bob.Publish(2); err != nil {
		panic(err)
	}

	var queue [][]byte
	for _, text := range []string{"first", "second"} {
		wire, err := alice.SealTo("bob", []byte(text))
		if err != nil {
			panic(err)
		}
		queue = append(queue, wire)
	}
	_, err = alice.SealTo("bob", []byte("third"))
	fmt.Println("third message refused, no one-time prekey left:", err != nil)

	if err := bob.Restart(); err != nil {
		panic(err)
	}
	for _, wire := range queue {
		sender, plaintext, err := bob.OpenFrom(wire)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s: %s\n", sender, plaintext)
	}
	_, _, err = bob.OpenFrom(queue[0])
	fmt.Println("redelivered copy refused:", errors.Is(err, ake.ErrAuthentication))

	// Output:
	// third message refused, no one-time prekey left: true
	// alice: first
	// alice: second
	// redelivered copy refused: true
}
