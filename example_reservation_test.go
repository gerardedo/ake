// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
)

// exampleDirectory stands in for the untrusted directory a receiver
// publishes to. It serves the signed bundle by itself, so that an initiator
// verifies it before it reserves anything, and it reserves each one-time
// prekey record for one initiator: reserve hands a record out once, under
// its lock, and never again. It authenticates nothing; the initiator
// verifies what it serves against the identity it trusts.
type exampleDirectory struct {
	mu      sync.Mutex
	bundle  []byte   // the encoded bundle
	records [][]byte // the encoded one-time prekey records not reserved yet
}

// fetchBundle returns a copy of the encoded bundle.
func (d *exampleDirectory) fetchBundle() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]byte(nil), d.bundle...)
}

// reserve removes one encoded one-time prekey record and returns it, or
// returns false when none is left.
func (d *exampleDirectory) reserve() ([]byte, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.records) == 0 {
		return nil, false
	}
	record := d.records[0]
	d.records = d.records[1:]
	return record, true
}

// Example_concurrentAccept follows one handshake from the directory to the
// receiver's store when the transport delivers its first message several
// times at once. The initiator fetches the bundle and verifies it against
// the identity it trusts before it reserves anything; the directory then
// reserves one one-time prekey record for it alone, which it verifies
// against that bundle before Initiate. At the receiver the copies reach
// Accept on goroutines of their own. The store's take commits once, and
// every other copy is refused in one of two ways, by when it reaches the
// store: a copy whose Lookup ran before the take committed authenticates
// and loses the take, with ErrOneTimePreKeyUnavailable, and one whose
// Lookup runs after it finds the tombstone and is refused with the opaque
// ErrAuthentication, as a forgery is. Which copies meet which depends on the
// schedule: all of them can meet either. A copy that arrives later is
// refused with ErrAuthentication.
func Example_concurrentAccept() {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0).UTC()
	sessionInfo := "example-session-v1"

	alice, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer bob.Zero()
	bobSPK, err := bob.NewSignedPreKey(ake.SignParams{Context: "example-spk-v1", PartyID: "bob", Timestamp: now})
	if err != nil {
		panic(err)
	}
	defer bobSPK.Zero()
	bobOTKs, err := bob.NewOneTimePreKeys(bobSPK, 2)
	if err != nil {
		panic(err)
	}
	defer func() {
		for _, key := range bobOTKs {
			key.Zero()
		}
	}()

	// Bob publishes his bundle and the records of his one-time prekeys, and
	// keeps their private halves in his store.
	bundle, err := ake.NewBundle(bob, bobSPK)
	if err != nil {
		panic(err)
	}
	dir := &exampleDirectory{}
	if dir.bundle, err = bundle.Marshal(); err != nil {
		panic(err)
	}
	store := &exampleStore{
		keys: make(map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair),
		dead: make(map[ake.OneTimePreKeyID]struct{}),
	}
	for _, key := range bobOTKs {
		record := key.Public()
		wire, err := record.Marshal()
		if err != nil {
			panic(err)
		}
		dir.records = append(dir.records, wire)
		store.keys[key.ID()] = key
	}

	// Alice verifies the bundle first. A bundle that does not verify, such
	// as one of an identity she does not trust, then costs Bob no prekey.
	fetched, err := ake.UnmarshalBundle(dir.fetchBundle())
	if err != nil {
		panic(err)
	}
	verified, err := fetched.Verify(ake.VerifyOptions{
		Context: "example-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
		Now: now.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	// Only then does she reserve a one-time prekey, which the directory
	// hands to no one else, and verify it against the bundle she verified.
	reservedWire, ok := dir.reserve()
	if !ok {
		panic("no one-time prekey left")
	}
	reserved, err := ake.UnmarshalOneTimePreKey(reservedWire)
	if err != nil {
		panic(err)
	}
	verifiedOTK, err := reserved.Verify(verified)
	if err != nil {
		panic(err)
	}
	session, initial, err := ake.Initiate(alice, verified, verifiedOTK, ake.InitiateOptions{InitiatorID: "alice", AppInfo: sessionInfo})
	if err != nil {
		panic(err)
	}
	defer session.Zero()
	nonce, ciphertext, err := session.Seal([]byte("hello"), nil)
	if err != nil {
		panic(err)
	}
	wire, err := initial.Marshal()
	if err != nil {
		panic(err)
	}
	nextWire, _ := dir.reserve()
	next, err := ake.UnmarshalOneTimePreKey(nextWire)
	if err != nil {
		panic(err)
	}
	fmt.Println("the next initiator gets another prekey:", next.ID != reserved.ID)

	// The transport delivers the first message four times at once.
	accept := func() (*ake.PendingSession, error) {
		msg, err := ake.UnmarshalInitialMessage(wire)
		if err != nil {
			return nil, err
		}
		return ake.Accept(ctx, bob, bobSPK, store, msg, ake.AcceptOptions{
			ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: sessionInfo,
		})
	}
	const copies = 4
	pendings := make([]*ake.PendingSession, copies)
	errs := make([]error, copies)
	var wg sync.WaitGroup
	for i := range copies {
		wg.Go(func() { pendings[i], errs[i] = accept() })
	}
	wg.Wait()
	var winner *ake.PendingSession
	refused := 0
	for i := range copies {
		switch err := errs[i]; {
		case err == nil:
			if winner != nil {
				panic("a one-time prekey was taken twice")
			}
			winner = pendings[i]
			defer winner.Zero()
		case errors.Is(err, ake.ErrOneTimePreKeyUnavailable), errors.Is(err, ake.ErrAuthentication):
			refused++
		default:
			panic(err)
		}
	}
	fmt.Println("accepted:", winner != nil, "refused:", refused)

	// A copy that arrives after the take misses in Lookup.
	_, err = accept()
	fmt.Println("later copy:", errors.Is(err, ake.ErrAuthentication))

	// The copy that was accepted goes on as any other: its first record
	// confirms Alice.
	bobSession, plaintext, err := winner.Open(nonce, ciphertext, nil)
	if err != nil {
		panic(err)
	}
	defer bobSession.Zero()
	fmt.Println(string(plaintext))

	// Output:
	// the next initiator gets another prekey: true
	// accepted: true refused: 3
	// later copy: true
	// hello
}
