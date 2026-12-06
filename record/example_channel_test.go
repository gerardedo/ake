// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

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
		// No error occurs here, so the example stops on one. An application
		// goes on: record.ErrRekeyUnmatched means no handshake Bob holds
		// matches, perhaps because the confirmation overtook its handshake.
		// He keeps it, unless he already keeps one with a higher attempt
		// number, and offers it again after his next AddRekeyCandidate.
		// record.ErrRekeyConfirmation means it can never apply, and he
		// drops it. Neither is a reason to abort.
		panic(err)
	}
	fmt.Println("attempt:", aliceConfirmation.Attempt, reply.Attempt)

	// 2. Alice waits for a reply that verifies until her deadline, which she
	// set when she sent the confirmation. Two things can happen, and they
	// are handled apart. A reply arrives: she verifies it, and one that does
	// not verify is dropped while she keeps waiting, since a stale, foreign
	// or reflected value, or one of another attempt, says nothing about this
	// one. Or the deadline comes first: only then does she withdraw. Here
	// the reply arrives.
	inbox := []record.RekeyConfirmation{transfer(bob, alice, "rekey-reply", reply)}
	// next stands in for her wait: the next reply that arrives, or false
	// when her deadline comes first.
	next := func() (record.RekeyConfirmation, bool) {
		if len(inbox) == 0 {
			return record.RekeyConfirmation{}, false
		}
		received := inbox[0]
		inbox = inbox[1:]
		return received, true
	}
	for {
		received, arrived := next()
		if !arrived {
			// The deadline: no reply verified in time. Alice withdraws the
			// attempt and has nothing to send. The old epoch stays in use,
			// and Bob stays committed until the confirmation of her next
			// attempt, which carries a higher attempt number, supersedes
			// that commitment. The example stops here, since its reply
			// arrives.
			if err := alice.AbortRekey(); err != nil {
				panic(err)
			}
			panic("rekey attempt withdrawn at the deadline")
		}
		err := alice.VerifyRekeyConfirmation(received)
		if err == nil {
			break
		}
		if errors.Is(err, record.ErrRekeyConfirmation) || errors.Is(err, record.ErrRekeyState) {
			// Not a reply to this attempt, or nothing is staged: drop it
			// and keep waiting.
			continue
		}
		panic(err)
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

// inbandGuard keeps the two limits that a caller of the in-band methods of
// one Channel keeps when it uses no Driver (SPEC.md section 11, "What the
// caller bounds"). It makes the calls one at a time, so that each result is
// counted before the next call is admitted, and counts over a window of one
// resend interval that slides with the time. While as many calls as limit
// have failed with record.ErrInbandSignature within the window, it makes no
// in-band call; and while an AnswerInbandRekey charged with an
// encapsulation lies within the window, it makes no AnswerInbandRekey, not
// even for a repeat of an offer already answered. Make one with
// newInbandGuard, one for each Channel.
type inbandGuard struct {
	mu     sync.Mutex
	clock  func() time.Time // read as a call is admitted
	window time.Duration    // the resend interval
	limit  int              // the failed verifications a window may hold

	failed       []time.Time // calls that failed with record.ErrInbandSignature
	answeredAt   time.Time   // the last answer call charged with an encapsulation
	answered     bool        // whether answeredAt is set
	lastAnswered []byte      // a copy of the last answer the Channel returned
}

// newInbandGuard returns a guard whose window is one resend interval and
// which holds every in-band call back while limit calls in the window have
// failed their verification. It panics on a nil clock, a window that is not
// above zero, under which neither limit would ever hold, and a limit below
// one, under which no call would ever be made.
func newInbandGuard(clock func() time.Time, window time.Duration, limit int) *inbandGuard {
	if clock == nil || window <= 0 || limit < 1 {
		panic("inbandGuard: a clock, a window above zero and a limit of one or more")
	}
	return &inbandGuard{clock: clock, window: window, limit: limit}
}

// errInbandHeld is the guard's refusal of a call: drop the message.
var errInbandHeld = errors.New("in-band limit reached: message dropped")

// call makes one in-band call, unless a limit holds it back. answer says the
// call is AnswerInbandRekey, for which f returns the answer's bytes. The
// time of the call is read once the call holds the guard's lock, as it is
// admitted: a call that waited for the lock is counted when it runs.
func (g *inbandGuard) call(answer bool, f func() ([]byte, error)) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	g.failed = slices.DeleteFunc(g.failed, func(at time.Time) bool { return now.Sub(at) >= g.window })
	if len(g.failed) >= g.limit || answer && g.answered && now.Sub(g.answeredAt) < g.window {
		return nil, errInbandHeld
	}
	// An answer call that leaves f other than by returning is charged on the
	// way out, and whatever ended it goes on to the caller: a panic of any
	// value, panic(nil) under GODEBUG=panicnil=1 included, which recover
	// does not tell from no panic, and runtime.Goexit. Such an end can come
	// before the encapsulation, as a panic of the caller's ctx can, or after
	// it, as a panic of the signer, or of a method of the error it returned,
	// does, and nothing tells the two apart.
	returned := false
	if answer {
		defer func() {
			if !returned {
				g.answeredAt, g.answered = now, true
			}
		}()
	}
	out, err := f()
	returned = true
	if errors.Is(err, record.ErrInbandSignature) {
		g.failed = append(g.failed, now)
	}
	if answer && (errors.Is(err, record.ErrInbandEncapsulated) || err == nil && !bytes.Equal(out, g.lastAnswered)) {
		// A new answer, or a failure after the encapsulation; a repeated
		// offer gets the same bytes again and costs nothing.
		g.answeredAt, g.answered = now, true
	}
	if answer && err == nil {
		// A copy: the caller may reuse the bytes it was given.
		g.lastAnswered = bytes.Clone(out)
	}
	return out, err
}

// ExampleChannel_inbandRekey shows a rekey whose input comes from an
// exchange inside the channel instead of from a handshake: no bundle is
// fetched and no one-time prekey is spent. Alice, the channel initiator,
// offers fresh X25519 and ML-KEM-1024 keys, Bob answers, and from Alice's
// completion on the procedure is that of ExampleChannel_StageRekey. Each
// Channel signs its message with its identity, given as
// ChannelOptions.Signer, and checks the other's against the identity the
// handshake authenticated. The offer and the answer are public and carry a
// tag under the current epoch's admission key, so they travel as they are,
// outside the record sequence. Each endpoint makes its in-band calls
// through an inbandGuard, which keeps the limits that a Driver would keep.
func ExampleChannel_inbandRekey() {
	aliceID, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer aliceID.Zero()
	bobID, err := ake.NewIdentity()
	if err != nil {
		panic(err)
	}
	defer bobID.Zero()
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceID, bobID, "record-example/inband-rekey")
	if err != nil {
		panic(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{Signer: aliceID})
	if err != nil {
		panic(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{Signer: bobID})
	if err != nil {
		panic(err)
	}
	defer bob.Zero()
	ctx := context.Background()
	// Each endpoint guards its own calls: one resend interval as the window
	// and four failed verifications in it at most, as a Driver allows. The
	// guard reads the clock as it admits each call.
	aliceGuard := newInbandGuard(time.Now, time.Second, 4)
	bobGuard := newInbandGuard(time.Now, time.Second, 4)

	// 1. Alice's offer goes out, and she resends the same bytes until an
	// answer completes it or she withdraws it with AbortRekey.
	offerWire, err := aliceGuard.call(false, func() ([]byte, error) {
		offer, err := alice.OfferInbandRekey(ctx)
		return offer.Marshal(), err
	})
	if err != nil {
		// No error occurs here, so the example stops on one. An application
		// acts on it and goes on. errInbandHeld: offer later. An error of the
		// signer can match any sentinel but record.ErrInbandSignature and
		// record.ErrInbandEncapsulated, and never equals one, hence the ==
		// tests below. err == record.ErrRekeyState: an offer or a transition
		// is unfinished, and she completes or aborts it first; or, after her
		// ActivateRekey, Bob's first record of the new epoch has not arrived,
		// and she waits for it, since AbortRekey refuses then; or her
		// AbortRekey withdrew this offer while it was signed, and she offers
		// again. err == record.ErrExhausted: rebuild the Channel pair.
		// err == record.ErrClosed: use a fresh Channel. An error wrapping
		// ake.ErrUsage: fix the cause, a responder Channel, no signer, a nil
		// ctx, a signature of the wrong length or a misuse the signer
		// reported. Any other error, of ctx, of a draw or of the signer, made
		// no offer: offer again later. One of a draw or of the signer has
		// used up the attempt number, as every failure after the reservation
		// does.
		panic(err)
	}
	received, err := record.UnmarshalInbandOffer(offerWire)
	if err != nil {
		panic(err)
	}
	// 2. Bob answers and holds the new epoch as a candidate. The same offer
	// again gets the same answer, but not within the window of this one:
	// the guard holds back every answer call until the window has passed.
	answerWire, err := bobGuard.call(true, func() ([]byte, error) {
		answer, err := bob.AnswerInbandRekey(ctx, received)
		if err != nil {
			return nil, err
		}
		return answer.Marshal(), nil
	})
	if err != nil {
		// No error occurs here, so the example stops on one. An application
		// drops the offer and goes on: errInbandHeld,
		// record.ErrAuthentication, record.ErrInbandSignature,
		// record.ErrRekeyConfirmation and every other error leave Bob's
		// Channel as it was, and the guard has counted what the call cost.
		panic(err)
	}
	returned, err := record.UnmarshalInbandAnswer(answerWire)
	if err != nil {
		panic(err)
	}
	// 3. Alice completes the exchange, which stages the new epoch, and the
	// confirmations follow as after StageRekey.
	var confirmation record.RekeyConfirmation
	_, err = aliceGuard.call(false, func() ([]byte, error) {
		var err error
		confirmation, err = alice.CompleteInbandRekey(returned)
		return nil, err
	})
	if err != nil {
		// No error occurs here, so the example stops on one.
		// record.ErrClosed needs a fresh Channel, and an error wrapping
		// ake.ErrUsage, of a responder Channel or one with no signer, a fix
		// of its cause. record.ErrRekeyState means that no signed offer
		// awaits the answer: it is late or repeated, or the offer was
		// withdrawn or is still being signed. She drops it, and a transition
		// already staged goes on: she keeps resending its confirmation and
		// aborts it only at her timeout. On any other error an application
		// drops the answer and keeps waiting for another until its timeout:
		// errInbandHeld, record.ErrInbandSignature, which the guard counts,
		// and the other refusals leave her offer as it was. A fault of the
		// derivation, which a valid answer does not cause, has withdrawn the
		// offer instead, and no answer completes it: her AbortRekey at the
		// timeout then returns record.ErrRekeyState, and she offers anew.
		panic(err)
	}
	reply, err := bob.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		panic(err)
	}
	if err := alice.VerifyRekeyConfirmation(reply); err != nil {
		panic(err)
	}
	fmt.Println("attempt:", confirmation.Attempt, reply.Attempt)
	// 4. Alice activates first; her first record lets Bob follow, and his
	// lets her receiving direction follow.
	aliceEpoch, err := alice.ActivateRekey()
	if err != nil {
		panic(err)
	}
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
	toAlice, err := bob.Seal([]byte("ready"), nil)
	if err != nil {
		panic(err)
	}
	if _, err := alice.Open(toAlice, nil); err != nil {
		panic(err)
	}
	aliceReceiveEpoch, err := alice.ReceiveEpoch()
	if err != nil {
		panic(err)
	}
	fmt.Println("epochs:", aliceEpoch, bobEpoch, aliceReceiveEpoch)

	// Output:
	// attempt: 1 1
	// epochs: 1 1 1
}
