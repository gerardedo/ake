// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"errors"
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/internal/reference"
	"edo.dev/ake/prekey"
)

// newExamplePair returns two mutually trusting parties; bob has published
// otks one-time prekeys. Each party is in closeBoth from the moment it is
// made, and a step that fails afterwards closes what was made before it.
func newExamplePair(otks int) (alice, bob *reference.Party, closeBoth func()) {
	var made []*reference.Party
	closeBoth = func() {
		var errs []error
		for _, p := range made {
			errs = append(errs, p.Close())
		}
		if err := errors.Join(errs...); err != nil {
			panic(err)
		}
	}
	done := false
	defer func() {
		if !done {
			// The step's panic goes on; an error of Close would hide it.
			for _, p := range made {
				_ = p.Close()
			}
		}
	}()
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		panic(err)
	}
	made = append(made, alice)
	bob, err = reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	made = append(made, bob)
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Publish(otks); err != nil {
		panic(err)
	}
	done = true
	return alice, bob, closeBoth
}

// verifiedPrekeys fetches peerID's bundle with one reserved one-time prekey and
// verifies both against the independently trusted identity, as Party.Send does.
func verifiedPrekeys(dir *reference.Directory, peerID string, trusted ake.PublicIdentity) (*ake.VerifiedBundle, *ake.VerifiedOneTimePreKey, error) {
	bundleWire, otkWire, err := dir.FetchForHandshake(peerID)
	if err != nil {
		return nil, nil, err
	}
	bundle, err := ake.UnmarshalBundle(bundleWire)
	if err != nil {
		return nil, nil, err
	}
	verified, err := bundle.Verify(ake.VerifyOptions{
		Context:          reference.SignContext,
		ExpectedPartyID:  peerID,
		ExpectedIdentity: trusted,
		Now:              time.Now(),
		MaxAge:           24 * time.Hour,
		MaxFutureSkew:    time.Minute,
	})
	if err != nil {
		return nil, nil, err
	}
	otk, err := ake.UnmarshalOneTimePreKey(otkWire)
	if err != nil {
		return nil, nil, err
	}
	verifiedOTK, err := otk.Verify(verified)
	if err != nil {
		return nil, nil, err
	}
	return verified, verifiedOTK, nil
}

// Example_duplicateDelivery shows the receiver's reaction to
// ake.ErrAuthentication. An envelope the transport delivers twice, and
// one whose one-time prekey was retired with its signed-prekey epoch while it
// was in flight, both name a key the receiver no longer holds. The receiver
// cannot and need not tell these apart: it drops the envelope without
// releasing anything. A sender that receives no application acknowledgement
// first retransmits the original envelope unchanged, which needs no new
// one-time prekey (Example_oneTimeKeySpent). When it sends the content again
// under a fresh handshake, which reserves a fresh one-time prekey, the
// receiver may already have acted on the first copy: the content carries a
// stable application operation identifier that the receiver deduplicates in
// the same transaction as its effect, unless acting on it twice is harmless.
func Example_duplicateDelivery() {
	alice, bob, closeBoth := newExamplePair(4)
	defer closeBoth()

	env, err := alice.Send("bob", []byte("hello"))
	if err != nil {
		panic(err)
	}
	first, err := bob.Receive(env)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(first))
	_, err = bob.Receive(env) // the transport redelivers the same envelope
	fmt.Println("duplicate:", errors.Is(err, ake.ErrAuthentication))

	late, err := alice.Send("bob", []byte("late"))
	if err != nil {
		panic(err)
	}
	if err := bob.RotateSignedPreKey(); err != nil {
		panic(err)
	}
	if err := bob.DropPreviousSignedPreKey(); err != nil {
		panic(err)
	}
	_, err = bob.Receive(late) // its key was retired with the grace epoch
	fmt.Println("retired:", errors.Is(err, ake.ErrAuthentication))

	resent, err := alice.Send("bob", []byte("late"))
	if err != nil {
		panic(err)
	}
	opened, err := bob.Receive(resent)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(opened))

	// Output:
	// hello
	// duplicate: true
	// retired: true
	// late
}

// Example_oneTimeKeySpent shows the initiator's reaction to
// ake.ErrOneTimePreKeySpent. A verified one-time prekey authorizes exactly one
// Initiate, because the receiver can accept at most one handshake against it.
// After a timeout the tempting retry, initiating again with the same verified
// key, is refused. The correct retry retransmits the original initial message
// and first ciphertext unchanged; the receiver accepts the first copy that
// arrives and reports later copies as duplicates (see Example_duplicateDelivery).
func Example_oneTimeKeySpent() {
	dir := reference.NewDirectory()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := bob.Close(); err != nil {
			panic(err)
		}
	}()
	if err := bob.Publish(2); err != nil {
		panic(err)
	}
	// alice integrates ake directly rather than through Party.
	alice, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	if err := bob.Trust("alice", alice.Public()); err != nil {
		panic(err)
	}

	bundle, otk, err := verifiedPrekeys(dir, "bob", bob.PublicIdentity())
	if err != nil {
		panic(err)
	}
	session, msg, err := ake.Initiate(alice, bundle, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: reference.SessionInfo})
	if err != nil {
		panic(err)
	}
	defer session.Zero()
	// The reference Envelope binds both party names as associated data.
	aad, err := ake.BuildAAD([]byte("alice"), []byte("bob"))
	if err != nil {
		panic(err)
	}
	nonce, ciphertext, err := session.Seal([]byte("hello"), aad)
	if err != nil {
		panic(err)
	}
	wire, err := msg.Marshal()
	if err != nil {
		panic(err)
	}

	// No reply arrives in time.
	_, _, err = ake.Initiate(alice, bundle, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: reference.SessionInfo})
	fmt.Println("re-initiate:", errors.Is(err, ake.ErrOneTimePreKeySpent))

	plaintext, err := bob.Receive(&reference.Envelope{
		SenderID:       "alice",
		RecipientID:    "bob",
		InitialMessage: wire,
		Nonce:          nonce,
		Ciphertext:     ciphertext,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("retransmitted:", string(plaintext))

	// Output:
	// re-initiate: true
	// retransmitted: hello
}

// Example_keyMismatch shows the reaction to ake.ErrKeyMismatch: refuse, and
// do not retry blindly. The bundle or message names a different peer,
// identity or channel than the caller expects. Bundle.Verify and Accept
// compare those names before they verify a signature, so the mismatching
// material is not authenticated and is no reason to change a pin: drop it
// and keep the pin. Adopting whatever the bundle or message claims would
// discard exactly the binding the check enforces. Where a local
// configuration fault is suspected, investigate it with evidence obtained
// independently of the refused material.
func Example_keyMismatch() {
	dir := reference.NewDirectory()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := bob.Close(); err != nil {
			panic(err)
		}
	}()
	if err := bob.Publish(2); err != nil {
		panic(err)
	}
	alice, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	if err := bob.Trust("alice", alice.Public()); err != nil {
		panic(err)
	}

	// alice has pinned a different identity for bob than the bundle carries.
	pinned, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer pinned.Zero()
	_, _, err = verifiedPrekeys(dir, "bob", pinned.Public())
	fmt.Println("initiator refuses bundle:", errors.Is(err, ake.ErrKeyMismatch))

	// alice names a channel (AppInfo) that bob does not expect. Accept refuses
	// before consuming the one-time prekey.
	bundle, otk, err := verifiedPrekeys(dir, "bob", bob.PublicIdentity())
	if err != nil {
		panic(err)
	}
	session, msg, err := ake.Initiate(alice, bundle, otk, ake.InitiateOptions{InitiatorID: "alice", AppInfo: "another-application-v1"})
	if err != nil {
		panic(err)
	}
	defer session.Zero()
	wire, err := msg.Marshal()
	if err != nil {
		panic(err)
	}
	_, err = bob.Receive(&reference.Envelope{SenderID: "alice", RecipientID: "bob", InitialMessage: wire})
	fmt.Println("receiver refuses channel:", errors.Is(err, ake.ErrKeyMismatch))

	// Output:
	// initiator refuses bundle: true
	// receiver refuses channel: true
}

// Example_sessionExports shows what a confirmed Session hands to the layer
// above it:
//
//   - Export derives a key for a caller-named purpose; both ends derive the
//     same value. The built-in record layer's label is reserved and refused.
//   - Binding names the authenticated peers and channel rather than one
//     handshake. Compare it to check that a fresh Session belongs to an
//     existing channel.
//   - ConsumeExport derives the same kind of key and closes the Session: a
//     one-shot handoff to state that must never be initialized twice.
func Example_sessionExports() {
	alice, bob, closeBoth := newExamplePair(4)
	defer closeBoth()
	aliceSession, bobSession, _, err := reference.EstablishConfirmedSessions(alice, bob, "files")
	if err != nil {
		panic(err)
	}
	defer aliceSession.Zero()
	defer bobSession.Zero()

	aliceKey, err := aliceSession.Export("example-file-key-v1")
	if err != nil {
		panic(err)
	}
	defer clear(aliceKey[:])
	bobKey, err := bobSession.Export("example-file-key-v1")
	if err != nil {
		panic(err)
	}
	defer clear(bobKey[:])
	fmt.Println("same key on both ends:", aliceKey == bobKey)
	_, err = aliceSession.Export("ake-record-root-v1")
	fmt.Println("reserved label refused:", errors.Is(err, ake.ErrUsage))

	again, againPeer, _, err := reference.EstablishConfirmedSessions(alice, bob, "files")
	if err != nil {
		panic(err)
	}
	defer again.Zero()
	defer againPeer.Zero()
	other, otherPeer, _, err := reference.EstablishConfirmedSessions(alice, bob, "other-channel")
	if err != nil {
		panic(err)
	}
	defer other.Zero()
	defer otherPeer.Zero()
	binding, err := aliceSession.Binding()
	if err != nil {
		panic(err)
	}
	againBinding, err := again.Binding()
	if err != nil {
		panic(err)
	}
	otherBinding, err := other.Binding()
	if err != nil {
		panic(err)
	}
	fmt.Println("same channel:", binding == againBinding, "other channel:", binding == otherBinding)

	handoff, err := bobSession.ConsumeExport("example-handoff-v1")
	if err != nil {
		panic(err)
	}
	defer clear(handoff[:])
	_, _, err = bobSession.Seal([]byte("after handoff"), nil)
	fmt.Println("closed after handoff:", errors.Is(err, ake.ErrSessionClosed))

	// Output:
	// same key on both ends: true
	// reserved label refused: true
	// same channel: true other channel: false
	// closed after handoff: true
}

// Example_graceActive shows a busy prekey manager. While the previous signed
// prekey is retained for in-flight handshakes, another rotation is refused with
// prekey.ErrGraceActive. Treat it as "retry later", not as a failure: end the
// grace window on its schedule with DropPreviousSignedPreKey, then rotate. An
// outstanding rotation or replenishment reports prekey.ErrRotationPending or
// prekey.ErrReplenishmentPending: settle the pending value, then retry. What
// settles it depends on how it failed, as the package documentation of
// prekey states: after a failed Stage, Stage again or Abort; after a Publish
// that failed with prekey.ErrNotPublished and no Publish before it that
// reached the backend and failed in another way, Publish again or Abort;
// after a Publish that reached the backend and failed in another way, only
// Publish again, since the epoch may be public and Abort is refused; after a
// Publish that returned before calling the backend, whatever was valid
// before it; after a failed
// Commit, Commit again or Abort. A caller that did not keep that value gets
// it again from prekey.Manager.PendingRotation or
// prekey.Manager.PendingReplenishment.
func Example_graceActive() {
	_, bob, closeBoth := newExamplePair(4)
	defer closeBoth()

	if err := bob.RotateSignedPreKey(); err != nil {
		panic(err)
	}
	err := bob.RotateSignedPreKey()
	fmt.Println("rotate during grace:", errors.Is(err, prekey.ErrGraceActive))
	if err := bob.DropPreviousSignedPreKey(); err != nil {
		panic(err)
	}
	fmt.Println("rotate after grace:", bob.RotateSignedPreKey())

	// Output:
	// rotate during grace: true
	// rotate after grace: <nil>
}
