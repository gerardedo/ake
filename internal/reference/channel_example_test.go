// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"
	"testing"

	"edo.dev/ake/internal/reference"
	"edo.dev/ake/record"
)

func TestChannelIDBindsRecordRekey(t *testing.T) {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	aliceRecords, bobRecords, _, err := reference.EstablishRecordChannels(alice, bob, "channel-a")
	if err != nil {
		t.Fatal(err)
	}
	defer aliceRecords.Zero()
	defer bobRecords.Zero()
	aliceOther, bobOther, _, err := reference.EstablishConfirmedSessions(alice, bob, "channel-b")
	if err != nil {
		t.Fatal(err)
	}
	defer aliceOther.Zero()
	defer bobOther.Zero()
	if _, err := aliceRecords.StageRekey(aliceOther); !errors.Is(err, record.ErrSessionBinding) {
		t.Fatalf("StageRekey from another channel = %v, want ErrSessionBinding", err)
	}
}

func TestRekeyRecordChannelsSupportsConsecutiveRekeys(t *testing.T) {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		t.Fatal(err)
	}
	if err := bob.Publish(4); err != nil {
		t.Fatal(err)
	}
	aliceRecords, bobRecords, _, err := reference.EstablishRecordChannels(alice, bob, "successive-rekeys")
	if err != nil {
		t.Fatal(err)
	}
	defer aliceRecords.Zero()
	defer bobRecords.Zero()
	for wantEpoch := uint32(1); wantEpoch <= 2; wantEpoch++ {
		epoch, err := reference.RekeyRecordChannels(alice, bob, aliceRecords, bobRecords, "successive-rekeys")
		if err != nil {
			t.Fatalf("rekey %d: %v", wantEpoch, err)
		}
		if epoch != wantEpoch {
			t.Fatalf("rekey epoch = %d, want %d", epoch, wantEpoch)
		}
	}
}

// Example_recordChannel demonstrates a confirmed, channel-bound handshake;
// multiple ordered and reordered records; replay rejection; staged rekey; and
// rebuilding a process-lifetime record channel after the receiver restarts.
func Example_recordChannel() {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := alice.Close(); err != nil {
			panic(err)
		}
	}()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := bob.Close(); err != nil {
			panic(err)
		}
	}()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Publish(8); err != nil {
		panic(err)
	}

	aliceRecords, bobRecords, aad, err := reference.EstablishRecordChannels(alice, bob, "channel-7")
	if err != nil {
		panic(err)
	}
	defer aliceRecords.Zero()
	defer bobRecords.Zero()
	firstRecord, err := aliceRecords.Seal([]byte("one"), aad)
	if err != nil {
		panic(err)
	}
	secondRecord, err := aliceRecords.Seal([]byte("two"), aad)
	if err != nil {
		panic(err)
	}
	second, err := bobRecords.Open(secondRecord, aad)
	if err != nil {
		panic(err)
	}
	first, err := bobRecords.Open(firstRecord, aad)
	if err != nil {
		panic(err)
	}
	_, replayErr := bobRecords.Open(secondRecord, aad)
	fmt.Println(string(second), string(first), errors.Is(replayErr, record.ErrReplay))

	replyRecord, err := bobRecords.Seal([]byte("reply"), aad)
	if err != nil {
		panic(err)
	}
	reply, err := aliceRecords.Open(replyRecord, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(reply))

	epoch, err := reference.RekeyRecordChannels(alice, bob, aliceRecords, bobRecords, "channel-7")
	if err != nil {
		panic(err)
	}
	afterRekey, err := aliceRecords.Seal([]byte("new epoch"), aad)
	if err != nil {
		panic(err)
	}
	afterRekeyPlaintext, err := bobRecords.Open(afterRekey, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println("rekeyed:", epoch, string(afterRekeyPlaintext))

	// Record channels are intentionally process-lifetime state. A restart
	// restores Bob's identity, managed prekeys, tombstones, and rollback floor,
	// then the peers perform a fresh authenticated handshake for new channels.
	aliceRecords.Zero()
	bobRecords.Zero()
	if err := bob.Restart(); err != nil {
		panic(err)
	}
	aliceAfterRestart, bobAfterRestart, restartAAD, err := reference.EstablishRecordChannels(alice, bob, "channel-7")
	if err != nil {
		panic(err)
	}
	defer aliceAfterRestart.Zero()
	defer bobAfterRestart.Zero()
	restartedRecord, err := aliceAfterRestart.Seal([]byte("after restart"), restartAAD)
	if err != nil {
		panic(err)
	}
	restarted, err := bobAfterRestart.Open(restartedRecord, restartAAD)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(restarted))

	// Output:
	// two one true
	// reply
	// rekeyed: 1 new epoch
	// after restart
}

// Example_recordChannelInband demonstrates in-band rekeys of a record
// channel pair whose parties' identities are its in-band signers
// (EstablishInbandRecordChannels). RekeyRecordChannelsInband rekeys it from
// a signed exchange inside the channel, with no handshake, so Bob's one
// one-time prekey, spent on the handshake that made the channel, is all
// the pair needs: a rekey by handshake now finds none. The helper keeps
// none of the limits on in-band work that a caller of a Channel without a
// Driver keeps, so it bounds no work and is not to be copied as it is: the
// two rekeys below run one right after the other.
// ExampleChannel_inbandRekey in package record keeps the limits, and
// record.Driver keeps them by itself.
func Example_recordChannelInband() {
	alice, bob, closeBoth := newExamplePair(1)
	defer closeBoth()
	aliceRecords, bobRecords, aad, err := reference.EstablishInbandRecordChannels(alice, bob, "channel-inband")
	if err != nil {
		panic(err)
	}
	defer aliceRecords.Zero()
	defer bobRecords.Zero()

	for range 2 {
		epoch, err := reference.RekeyRecordChannelsInband(aliceRecords, bobRecords)
		if err != nil {
			panic(err)
		}
		fmt.Println("rekeyed in-band:", epoch)
	}
	sealed, err := aliceRecords.Seal([]byte("on the new epoch"), aad)
	if err != nil {
		panic(err)
	}
	opened, err := bobRecords.Open(sealed, aad)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(opened))
	_, err = reference.RekeyRecordChannels(alice, bob, aliceRecords, bobRecords, "channel-inband")
	fmt.Println("a rekey by handshake:", err)

	// Output:
	// rekeyed in-band: 1
	// rekeyed in-band: 2
	// on the new epoch
	// a rekey by handshake: reference: no one-time prekey available for "bob"
}
