// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// linkExampleHandshake is what travels on the handshake path: the
// InitialMessage and the handshake's first record. An application sends
// their encodings; the example passes the values and names each handshake by
// one byte.
type linkExampleHandshake struct {
	initial           *ake.InitialMessage
	nonce, ciphertext []byte
}

// linkExampleEnd is one endpoint: its identity and prekeys, which outlive a
// restart, and its Link, which does not. Its store is the one every example
// of this package uses (exampleOneTimeStore).
type linkExampleEnd struct {
	name      string
	peer      *linkExampleEnd
	identity  *ake.Identity
	spk       *ake.SignedPreKeyPair
	bundle    *ake.Bundle
	store     *exampleOneTimeStore
	published []ake.OneTimePreKey // what a directory would hand out
	link      *record.Link
	options   record.LinkOptions
	configure func(*record.LinkOptions) // sets the options beyond the defaults, if not nil

	frames     [][]byte // record path, to be passed to Receive
	handshakes [][]byte // handshake path
	hints      int      // hints that arrived, on any path
	preparing  uint64   // Request that began the handshake being prepared; zero: none
	shakes     *[]linkExampleHandshake

	// loseHandshakes is how many of the handshakes this endpoint sends next
	// the handshake path loses on the way to the peer. sentHandshakes keeps
	// a copy of each handshake it sent, lost or not.
	loseHandshakes int
	sentHandshakes [][]byte

	events    []record.LinkEvent
	delivered []string
	// lost counts the application records the peer sealed and this
	// endpoint never opened, as the Link's outputs report them
	// (LinkOutput.Lost); an application reports them as it reports events.
	lost uint64
}

const (
	linkExampleContext = "example-spk-v1"
	linkExampleAppInfo = "example-link-v1"
)

var linkExampleStart = time.Unix(1_800_000_000, 0).UTC()

// newLinkExampleEnd makes an endpoint with four one-time prekeys and no
// Link yet. Its keys are the endpoint's until zero destroys them.
func newLinkExampleEnd(name string, shakes *[]linkExampleHandshake) *linkExampleEnd {
	e := &linkExampleEnd{name: name, store: newExampleOneTimeStore(), shakes: shakes}
	made := false
	defer func() {
		if !made {
			e.zero()
		}
	}()
	identity, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	e.identity = identity
	spk, err := identity.NewSignedPreKey(ake.SignParams{Context: linkExampleContext, PartyID: name, Timestamp: linkExampleStart})
	if err != nil {
		panic(err)
	}
	e.spk = spk
	bundle, err := ake.NewBundle(identity, spk)
	if err != nil {
		panic(err)
	}
	e.bundle = bundle
	otks, err := identity.NewOneTimePreKeys(spk, 4)
	if err != nil {
		panic(err)
	}
	e.store.add(otks...)
	for _, otk := range otks {
		e.published = append(e.published, otk.Public())
	}
	made = true
	return e
}

// zero destroys everything of the endpoint that holds a key: the Link it has
// now, which start may have replaced since the endpoint was made, the
// one-time prekeys its store still holds, its signed prekey and its
// identity. It reads each at the time of the call, so a deferred
// e.zero() reaches the Link that a restart installed.
func (e *linkExampleEnd) zero() {
	if e == nil {
		return
	}
	e.link.Zero()
	e.store.Zero()
	e.spk.Zero()
	e.identity.Zero()
}

// start gives the endpoint a new Link, as at its start and after a restart.
func (e *linkExampleEnd) start() {
	e.options = record.LinkOptions{
		Driver: record.DriverOptions{ResendInterval: time.Second, RekeyTimeout: 30 * time.Second},
		Local:  e.identity.Public(),
		Peer:   e.peer.identity.Public(),
	}
	if e.configure != nil {
		e.configure(&e.options)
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
	session, initial := e.handshake(now)
	nonce, ciphertext, _, err := e.link.SealPurpose(session, record.PurposeNewChannel)
	if err != nil {
		// The Session is still the caller's. For a new channel SealPurpose
		// refuses only a misuse, a closed Link and what Session.Seal
		// returns, none of which happens here; the example stops on it.
		session.Zero()
		panic(err)
	}
	*e.shakes = append(*e.shakes, linkExampleHandshake{initial, nonce, ciphertext})
	out, err := e.link.StartChannel(now, session, []byte{byte(len(*e.shakes) - 1)})
	if err != nil {
		// On every error the Session was not taken and is the caller's.
		session.Zero()
		if errors.Is(err, record.ErrNotSeeking) || errors.Is(err, record.ErrAttemptPending) ||
			errors.Is(err, record.ErrStartEarly) {
			// An expected race: between the status read and this call the
			// Link stopped wanting a channel, began an attempt or put its
			// next start later. The prekey reserved for it is spent, and the
			// next NeedHandshake begins a new preparation.
			return
		}
		// An operational failure of this endpoint: ErrClosed; a handshake
		// whose channel tag is zero or names a channel, an attempt or a
		// candidate the Link holds (ErrTagInUse), which is a handshake given
		// twice or a collision of eight bytes of key material and no race,
		// though it also matches ErrLinkState; a Session that is not
		// between the Link's two identity keys (ErrSessionBinding), for
		// which the application compares the keys it configured; or a
		// misuse (ake.ErrUsage, ake.ErrSessionClosed). It is reported and
		// its cause fixed; the example stops on it.
		panic(err)
	}
	e.handle(now, out)
}

// handshake reserves one of the peer's one-time prekeys and runs a
// handshake toward the peer, for a new channel and for a rekey alike. It
// verifies the peer's bundle at now, the time of the step that makes the
// handshake. The endpoints sign their bundles once, at linkExampleStart,
// and rotate nothing, so MaxAge is a day: a run that went on longer would
// find each bundle too old, as a deployment that stopped rotating would.
func (e *linkExampleEnd) handshake(now time.Time) (*ake.Session, *ake.InitialMessage) {
	peer := e.peer
	verified, err := peer.bundle.Verify(ake.VerifyOptions{
		Context: linkExampleContext, ExpectedPartyID: peer.name, ExpectedIdentity: peer.identity.Public(),
		Now: now, MaxAge: 24 * time.Hour, MaxFutureSkew: time.Minute,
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
		// Nothing goes back to the sender in any case: what it would learn
		// from a reply is what the refusals keep from it.
		switch {
		case errors.Is(err, ake.ErrOneTimePreKeyUnavailable):
			// An expected race: the handshake authenticated, and another
			// Accept of the same handshake took its one-time prekey first.
		case errors.Is(err, ake.ErrStore), errors.Is(err, context.Canceled),
			errors.Is(err, context.DeadlineExceeded), errors.Is(err, ake.ErrUsage),
			errors.Is(err, ake.ErrZeroed), errors.Is(err, ake.ErrInvalidSignature):
			// An operational failure of this endpoint: its store failed,
			// its context ended, the call was misused, or its own signed
			// prekey does not verify under its identity
			// (ake.ErrInvalidSignature), which means its local state is
			// inconsistent. It is reported and its cause fixed; the peer's
			// Link sends the handshake again while its attempt lasts. An
			// ake.ErrStore leaves it unknown whether the one-time prekey
			// was consumed. Where it was not, a copy that arrives later is
			// accepted if its own Accept succeeds, which the store failing
			// again, or another Accept taking the key first, prevents.
			// Where it was, by the failed call or by another, the copy is
			// refused with ake.ErrAuthentication where the store's Lookup
			// reports the key unavailable, and with ake.ErrStore where the
			// Lookup fails. ake.ErrAuthentication does not say which call
			// consumed the key, and a forgery draws it too. The example
			// stops on an operational failure.
			panic(err)
		default:
			// An authentication drop: a forgery, a copy whose one-time
			// prekey is spent, input made for another party or channel
			// (ake.ErrKeyMismatch) or malformed. Drop it silently.
		}
		return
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
	if e.lost += out.Lost; e.lost < out.Lost {
		e.lost = math.MaxUint64 // the count stops at the largest number
	}
	if out.Delivered {
		e.delivered = append(e.delivered, string(out.Plaintext))
	}
	e.peer.frames = append(e.peer.frames, out.Send...)
	for _, handshake := range out.SendHandshake {
		e.sentHandshakes = append(e.sentHandshakes, bytes.Clone(handshake))
		if e.loseHandshakes > 0 {
			e.loseHandshakes-- // the handshake path loses it
			continue
		}
		e.peer.handshakes = append(e.peer.handshakes, handshake)
	}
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
		// The output is acted on before the error: a Tick that closes its
		// Link returns the last events and loss count with ErrExhausted.
		e.handle(now, out)
		switch {
		case err == nil:
		case errors.Is(err, record.ErrExhausted):
			// The Link used up its request numbers and closed itself. A new
			// Link takes its place, and a preparation for the old one is
			// dropped (start).
			e.start()
		default:
			panic(err)
		}
	}
}

// A Link at each of two endpoints keeps one channel between them. The
// endpoints start, settle on a channel and exchange a message. Then one of
// them restarts: it has lost the channel, the other is told nothing, and
// the pair comes back because the restarted endpoint starts a new channel
// and the other gives the old one up once the new one is seen to work.
//
// The application's part is everything in linkExampleEnd: the two paths,
// the handshakes its Link asks for, and the timer. Its zero, deferred, reads
// the endpoint's Link when it runs, so it reaches the Link that Bob's
// restart installs.
//
// These Links have no LinkOptions.Signer, so their channels rekey only when
// the application calls StartRekey, and they have neither the identity
// check nor the key age limit. ExampleLink_inbandRekey gives each Link its
// endpoint's identity as its Signer. Both endpoints have one or neither:
// whether a Link has one is part of its options digest, and a handshake
// between two Links that differ in it is refused with ErrOptionsMismatch.
func ExampleLink() {
	var shakes []linkExampleHandshake
	alice := newLinkExampleEnd("alice", &shakes)
	defer alice.zero()
	bob := newLinkExampleEnd("bob", &shakes)
	defer bob.zero()
	alice.peer, bob.peer = bob, alice
	alice.start()
	bob.start()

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

// With a Signer, each Link's channels rekey in-band by themselves while they
// carry traffic, and the Link of the endpoint whose identity key is the
// lower one asks for a new channel once its channel is IdentityInterval
// old, so that a fresh handshake authenticates both identity keys again.
// The application answers that NeedHandshake as any other; the new channel
// is built beside the old one, which carries the traffic until both ends
// have replaced it.
func ExampleLinkOptions_identityInterval() {
	var shakes []linkExampleHandshake
	alice := newLinkExampleEnd("alice", &shakes)
	defer alice.zero()
	bob := newLinkExampleEnd("bob", &shakes)
	defer bob.zero()
	alice.peer, bob.peer = bob, alice
	for _, e := range []*linkExampleEnd{alice, bob} {
		e.configure = func(o *record.LinkOptions) {
			o.Signer = e.identity
			o.IdentityInterval = 10 * time.Minute
		}
		e.start()
	}

	now := linkExampleStart
	settleLinkExample(&now, alice, bob)
	first := alice.link.Status().Tag
	fmt.Println("alice:", alice.events, "bob:", bob.events)

	alice.events, bob.events = nil, nil
	for range 11 * 60 {
		now = now.Add(time.Second)
		alice.step(now)
		bob.step(now)
	}
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	a, b := alice.link.Status(), bob.link.Status()
	fmt.Println("another channel:", a.Tag != first, "held by both:", a.Tag == b.Tag)

	// Output:
	// alice: [up] bob: [up]
	// alice: [replaced] bob: [replaced]
	// another channel: true held by both: true
}

// With a Signer, a Link stops sealing on a channel whose keys neither a
// rekey it completed nor a new channel has replaced for MaxKeyAge. Here the
// channel carries nothing, so no in-band rekey runs, and Alice's limit is
// ten minutes while Bob's stays at its default. Once her keys are that old,
// her Seal returns ErrKeyAge and her Link asks for a new channel. The
// application keeps the plaintext, answers that NeedHandshake as any other,
// and seals the plaintext once the new channel has replaced the old one.
func ExampleLinkOptions_maxKeyAge() {
	var shakes []linkExampleHandshake
	alice := newLinkExampleEnd("alice", &shakes)
	defer alice.zero()
	bob := newLinkExampleEnd("bob", &shakes)
	defer bob.zero()
	alice.peer, bob.peer = bob, alice
	for _, e := range []*linkExampleEnd{alice, bob} {
		e.configure = func(o *record.LinkOptions) {
			o.Signer = e.identity
			if e == alice {
				o.MaxKeyAge = 10 * time.Minute
			}
		}
		e.start()
	}

	now := linkExampleStart
	settleLinkExample(&now, alice, bob)
	first := alice.link.Status().Tag
	fmt.Println("alice:", alice.events, "bob:", bob.events)

	// Time passes with no traffic until Alice's Link applies the limit, at
	// the first call given a time at which her keys are that old, and seeks
	// a new channel.
	alice.events, bob.events = nil, nil
	for second := 0; !alice.link.Status().Seeking; second++ {
		if second == 11*60 {
			panic("the key age limit was not applied")
		}
		now = now.Add(time.Second)
		alice.step(now)
		bob.step(now)
	}
	message := []byte("kept for the new channel")
	_, err := alice.link.Seal(message)
	fmt.Println("key age:", errors.Is(err, record.ErrKeyAge))

	// The steps answer her Link's NeedHandshake, and the new channel
	// replaces the old one at both ends.
	settleLinkExample(&now, alice, bob)
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	fmt.Println("another channel:", alice.link.Status().Tag != first)
	frame, err := alice.link.Seal(message)
	if err != nil {
		panic(err)
	}
	bob.frames = append(bob.frames, frame)
	now = now.Add(time.Second)
	bob.step(now)
	fmt.Println("bob received:", bob.delivered)

	// Output:
	// alice: [up] bob: [up]
	// key age: true
	// alice: [replaced] bob: [replaced]
	// another channel: true
	// bob received: [kept for the new channel]
}

// With a Signer at both endpoints, the channel rekeys in-band by itself
// while it carries traffic: once records have passed for
// Driver.RekeyInterval, the endpoint that started the channel sends a
// signed offer from the first call that finds the rekey due, a Tick or the
// Receive of an application record, the frames that follow travel on the
// record path like any others, and each Link reports
// LinkInbandRekeyCompleted. No handshake is made and no one-time prekey is
// spent. The record path loses one of Alice's records before the rekey,
// and Bob's Link counts it in LinkOutput.Lost when the record that opens
// the new epoch, which states how many Alice sealed, arrives.
func ExampleLink_inbandRekey() {
	var shakes []linkExampleHandshake
	alice := newLinkExampleEnd("alice", &shakes)
	defer alice.zero()
	bob := newLinkExampleEnd("bob", &shakes)
	defer bob.zero()
	alice.peer, bob.peer = bob, alice
	for _, e := range []*linkExampleEnd{alice, bob} {
		e.configure = func(o *record.LinkOptions) {
			o.Signer = e.identity
			o.Driver.RekeyInterval = time.Minute
		}
		e.start()
	}

	now := linkExampleStart
	settleLinkExample(&now, alice, bob)
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	prekeys := len(alice.published) + len(bob.published)

	// A record each way every second for a little more than one interval.
	// The record path loses Alice's tenth.
	alice.events, bob.events = nil, nil
	for second := range 75 {
		for _, e := range []*linkExampleEnd{alice, bob} {
			frame, err := e.link.Seal([]byte("tick"))
			if err != nil {
				panic(err)
			}
			if e == alice && second == 9 {
				continue
			}
			e.peer.frames = append(e.peer.frames, frame)
		}
		now = now.Add(time.Second)
		alice.step(now)
		bob.step(now)
	}
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	a, b := alice.link.Status(), bob.link.Status()
	fmt.Println("epochs:", a.Epoch, b.Epoch, "prekeys spent:", prekeys-len(alice.published)-len(bob.published))
	fmt.Println("records lost: alice", alice.lost, "bob", bob.lost)

	// Output:
	// alice: [up] bob: [up]
	// alice: [in-band rekey completed] bob: [in-band rekey completed]
	// epochs: 1 1 prekeys spent: 0
	// records lost: alice 0 bob 1
}

// The handshake path can lose a handshake as the record path loses records,
// and nothing new is needed to recover. The Link that started the attempt
// keeps the bytes the application gave StartChannel and returns them in
// SendHandshake again, unchanged, from its Tick every ResendInterval until
// the peer has answered, and the application sends them as they are, as it
// sent the first. The peer offers every copy to OfferHandshake before it
// accepts one, and a copy of a handshake its Link has taken is Known and
// spends no second one-time prekey. Both Links seek a channel from their
// start, so each endpoint makes one handshake, and the pair settles on one
// channel. Here the handshake path loses the first copy that each endpoint
// sends: each sends its handshake again, unchanged, and no endpoint
// reserves a second one-time prekey of its peer or has a second one taken.
func ExampleLink_lostHandshake() {
	var shakes []linkExampleHandshake
	alice := newLinkExampleEnd("alice", &shakes)
	defer alice.zero()
	bob := newLinkExampleEnd("bob", &shakes)
	defer bob.zero()
	alice.peer, bob.peer = bob, alice
	alice.loseHandshakes, bob.loseHandshakes = 1, 1
	alice.start()
	bob.start()
	published := len(alice.published)

	now := linkExampleStart
	settleLinkExample(&now, alice, bob)
	fmt.Println("alice:", alice.events, "bob:", bob.events)
	for _, e := range []*linkExampleEnd{alice, bob} {
		unchanged := true
		for _, sent := range e.sentHandshakes {
			unchanged = unchanged && bytes.Equal(sent, e.sentHandshakes[0])
		}
		fmt.Printf("%s: sent %d times, %d lost, unchanged: %v; prekeys reserved: %d, taken by %s: %d\n",
			e.name, len(e.sentHandshakes), 1-e.loseHandshakes, unchanged,
			published-len(e.peer.published), e.peer.name, len(e.peer.store.dead))
	}

	// Output:
	// alice: [up] bob: [up]
	// alice: sent 2 times, 1 lost, unchanged: true; prekeys reserved: 1, taken by bob: 1
	// bob: sent 2 times, 1 lost, unchanged: true; prekeys reserved: 1, taken by alice: 1
}
