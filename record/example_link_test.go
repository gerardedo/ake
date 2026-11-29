// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// linkExampleStore holds an endpoint's one-time prekeys for this example. A
// production store commits each consumption durably, as the
// ake.OneTimePreKeyStore contract requires.
type linkExampleStore map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair

func (s linkExampleStore) Lookup(_ context.Context, id ake.OneTimePreKeyID) (ake.OneTimePreKey, error) {
	key := s[id]
	if key == nil {
		return ake.OneTimePreKey{}, ake.ErrOneTimePreKeyUnavailable
	}
	return key.Public(), nil
}

func (s linkExampleStore) TakeAndTombstone(_ context.Context, id ake.OneTimePreKeyID, expected ake.OneTimePreKeyDigest) (*ake.OneTimePreKeyPair, error) {
	key := s[id]
	if key == nil {
		return nil, ake.ErrOneTimePreKeyUnavailable
	}
	if public := key.Public(); public.Digest() != expected {
		return nil, errors.New("one-time prekey changed before consumption")
	}
	delete(s, id)
	return key, nil
}

// linkExampleHandshake is what travels on the handshake path: the
// InitialMessage and the handshake's first record. An application sends
// their encodings; the example passes the values and names each handshake by
// one byte.
type linkExampleHandshake struct {
	initial           *ake.InitialMessage
	nonce, ciphertext []byte
}

// linkExampleEnd is one endpoint: its identity and prekeys, which outlive a
// restart, and its Link, which does not.
type linkExampleEnd struct {
	name      string
	peer      *linkExampleEnd
	identity  *ake.Identity
	spk       *ake.SignedPreKeyPair
	bundle    *ake.Bundle
	store     linkExampleStore
	published []ake.OneTimePreKey // what a directory would hand out
	link      *record.Link
	options   record.LinkOptions

	frames     [][]byte // record path, to be passed to Receive
	handshakes [][]byte // handshake path
	hints      int      // hints that arrived, on any path
	preparing  uint64   // Request that began the handshake being prepared; zero: none
	shakes     *[]linkExampleHandshake

	events    []record.LinkEvent
	delivered []string
}

const (
	linkExampleContext = "example-spk-v1"
	linkExampleAppInfo = "example-link-v1"
)

var linkExampleStart = time.Unix(1_800_000_000, 0).UTC()

func newLinkExampleEnd(name string, shakes *[]linkExampleHandshake) *linkExampleEnd {
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	spk, err := identity.NewSignedPreKey(ake.SignParams{Context: linkExampleContext, PartyID: name, Timestamp: linkExampleStart})
	if err != nil {
		panic(err)
	}
	bundle, err := ake.NewBundle(identity, spk)
	if err != nil {
		panic(err)
	}
	e := &linkExampleEnd{name: name, identity: identity, spk: spk, bundle: bundle, store: linkExampleStore{}, shakes: shakes}
	otks, err := identity.NewOneTimePreKeys(spk, 4)
	if err != nil {
		panic(err)
	}
	for _, otk := range otks {
		e.store[otk.ID()] = otk
		e.published = append(e.published, otk.Public())
	}
	return e
}

// start gives the endpoint a new Link, as at its start and after a restart.
func (e *linkExampleEnd) start() {
	e.options = record.LinkOptions{
		Driver: record.DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second},
		Local:  e.identity.Public(),
		Peer:   e.peer.identity.Public(),
	}
	link, err := record.NewLink(e.options)
	if err != nil {
		panic(err)
	}
	e.link.Zero()
	e.link = link
	e.frames, e.handshakes, e.hints, e.preparing = nil, nil, 0, 0
}

// initiate answers NeedHandshake: fetch the peer's bundle, reserve one of
// its one-time prekeys, run the handshake, state its purpose, and give the
// Session to the Link.
//
// Fetching takes time in a deployment, and here it takes until the
// endpoint's next step. NeedHandshake only records its Request in
// preparing (handle), and an endpoint prepares one handshake at a time: a
// NeedHandshake that arrives while one is being prepared is a request the
// preparation answers, and a second handshake for it would be refused with
// its one-time prekey spent. The preparation ends here, however it ends,
// and preparing is cleared with it.
func (e *linkExampleEnd) initiate(now time.Time) {
	e.preparing = 0
	peer := e.peer
	// Read the status just before reserving a prekey. The Link may have
	// stopped wanting a channel while the handshake was being prepared, or
	// put its next start later: a handshake made then is refused, and the
	// prekey reserved for it is spent for nothing.
	if s := e.link.Status(); !s.Seeking || s.Attempt || s.StartAfter.After(now) {
		return
	}
	if len(peer.published) == 0 {
		out, err := e.link.CannotInitiate(now)
		if err != nil {
			panic(err)
		}
		e.handle(now, out)
		return
	}
	session, initial := e.handshake()
	nonce, ciphertext, _, err := e.link.SealPurpose(session, record.PurposeNewChannel)
	if err != nil {
		panic(err)
	}
	*e.shakes = append(*e.shakes, linkExampleHandshake{initial, nonce, ciphertext})
	out, err := e.link.StartChannel(now, session, []byte{byte(len(*e.shakes) - 1)})
	if err != nil {
		// The Link stopped wanting a channel between the status read and
		// this call. The Session was not taken.
		session.Zero()
		return
	}
	e.handle(now, out)
}

// handshake reserves one of the peer's one-time prekeys and runs a
// handshake toward the peer, for a new channel and for a rekey alike.
func (e *linkExampleEnd) handshake() (*ake.Session, *ake.InitialMessage) {
	peer := e.peer
	verified, err := peer.bundle.Verify(ake.VerifyOptions{
		Context: linkExampleContext, ExpectedPartyID: peer.name, ExpectedIdentity: peer.identity.Public(),
		Now: linkExampleStart.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		panic(err)
	}
	reserved := peer.published[0]
	peer.published = peer.published[1:]
	otk, err := reserved.Verify(verified)
	if err != nil {
		panic(err)
	}
	session, initial, err := ake.Initiate(e.identity, verified, otk, ake.InitiateOptions{InitiatorID: e.name, AppInfo: linkExampleAppInfo})
	if err != nil {
		panic(err)
	}
	return session, initial
}

// settleLinkExample advances now one second at a time until both ends hold
// one channel and neither has anything in progress.
func settleLinkExample(now *time.Time, alice, bob *linkExampleEnd) {
	idle := func(e *linkExampleEnd) bool {
		s := e.link.Status()
		return s.Up && !s.Seeking && !s.Attempt && !s.Confirming && !s.Rekeying
	}
	for range 20 {
		*now = now.Add(time.Second)
		alice.step(*now)
		bob.step(*now)
		if idle(alice) && idle(bob) && alice.link.Status().Tag == bob.link.Status().Tag {
			return
		}
	}
	panic("the pair did not settle")
}

// accept handles a handshake that arrived: ask the Link, accept only if it
// says so, and pass it the pending session with the first record.
func (e *linkExampleEnd) accept(now time.Time, h linkExampleHandshake) {
	digest, err := h.initial.Digest()
	if err != nil {
		return
	}
	out, err := e.link.OfferHandshake(now, digest, h.nonce, h.ciphertext)
	e.handle(now, out)
	if err != nil || out.Known {
		return // no room for it now, or taken before
	}
	// The example has one signed prekey for its whole run and passes it
	// here. A deployment rotates its signed prekey, and a handshake built
	// before a rotation names the one before: it selects the key by
	// h.initial.SignedPreKeyID and runs ake.Accept inside
	// prekey.Manager.WithSignedPreKey, which also refuses a retired epoch.
	// ExampleManager_WithSignedPreKey in package prekey shows it; that
	// needs a prekey.Backend, which this example leaves out.
	pending, err := ake.Accept(context.Background(), e.identity, e.spk, e.store, h.initial, ake.AcceptOptions{
		ExpectedInitiatorID: e.peer.name, ExpectedIdentity: e.peer.identity.Public(), ExpectedAppInfo: linkExampleAppInfo,
	})
	if err != nil {
		return // a forgery, or a one-time prekey already consumed
	}
	out, consumed, err := e.link.AcceptHandshake(now, pending, digest, h.nonce, h.ciphertext)
	if !consumed {
		pending.Zero()
	}
	if err == nil {
		e.handle(now, out)
	}
}

// handle carries out what the Link asked for.
func (e *linkExampleEnd) handle(now time.Time, out record.LinkOutput) {
	e.events = append(e.events, out.Events...)
	if out.Delivered {
		e.delivered = append(e.delivered, string(out.Plaintext))
	}
	e.peer.frames = append(e.peer.frames, out.Send...)
	e.peer.handshakes = append(e.peer.handshakes, out.SendHandshake...)
	if out.SendHint {
		// The Link could not be given a handshake (CannotInitiate) and asks
		// the peer to start one. A hint carries nothing.
		e.peer.hints++
	}
	if out.NeedHandshake && e.preparing == 0 {
		// One handshake at a time, and the Request that began it kept. A
		// NeedHandshake that finds one being prepared begins nothing: with
		// the same Request it is that request asked again, and with another
		// it is a request made since, as every one after a CannotInitiate
		// is, which the preparation answers. A new number never begins a
		// second preparation.
		e.preparing = out.Request
	}
}

// step finishes the handshake that an earlier step began to prepare, takes
// what arrived, frames first, and then runs the timer when the time Wake
// reports has come, which for a Link just made is at once.
func (e *linkExampleEnd) step(now time.Time) {
	if e.preparing != 0 {
		e.initiate(now)
	}
	frames, handshakes, hints := e.frames, e.handshakes, e.hints
	e.frames, e.handshakes, e.hints = nil, nil, 0
	for _, frame := range frames {
		out, err := e.link.Receive(now, frame)
		if err != nil {
			panic(err)
		}
		// A dropped frame is in out.Dropped. Act on the output either way.
		e.handle(now, out)
	}
	for _, name := range handshakes {
		e.accept(now, (*e.shakes)[name[0]])
	}
	for range hints {
		out, err := e.link.ReceiveHint(now)
		if err != nil {
			panic(err)
		}
		e.handle(now, out)
	}
	if wake := e.link.Wake(); !wake.IsZero() && !wake.After(now) {
		out, err := e.link.Tick(now)
		if err != nil {
			panic(err)
		}
		e.handle(now, out)
	}
}

// A Link at each of two endpoints keeps one channel between them. The
// endpoints start, settle on a channel and exchange a message. Then one of
// them restarts: it has lost the channel, the other is told nothing, and
// the pair comes back because the restarted endpoint starts a new channel
// and the other gives the old one up once the new one is seen to work.
//
// The application's part is everything in linkExampleEnd: the two paths,
// the handshakes its Link asks for, and the timer.
func ExampleLink() {
	var shakes []linkExampleHandshake
	alice, bob := newLinkExampleEnd("alice", &shakes), newLinkExampleEnd("bob", &shakes)
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()
	defer alice.link.Zero()
	defer bob.link.Zero()

	now := linkExampleStart
	run := func() { settleLinkExample(&now, alice, bob) }
	send := func(from *linkExampleEnd, message string) {
		frame, err := from.link.Seal([]byte(message))
		if err != nil {
			panic(err)
		}
		from.peer.frames = append(from.peer.frames, frame)
		now = now.Add(time.Second)
		from.peer.step(now)
	}

	run()
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	send(alice, "hello bob")
	fmt.Println("bob received:", bob.delivered)

	// Bob restarts. His identity and prekeys are durable; his Link is not.
	alice.events, bob.events = nil, nil
	bob.start()
	_, err := bob.link.Seal([]byte("too early"))
	fmt.Println("bob has no channel:", errors.Is(err, record.ErrNoChannel))
	run()
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	send(bob, "back again")
	fmt.Println("alice received:", alice.delivered)

	// Output:
	// alice: [up] bob: [up]
	// bob received: [hello bob]
	// bob has no channel: true
	// alice: [replaced] bob: [up]
	// alice received: [back again]
}
