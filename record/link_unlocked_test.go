// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"edo.dev/ake"
)

// This file holds the tests of what a Link with a Signer does around the one
// thing it does without its lock, the call of its signer: what the other
// calls made meanwhile leave of the step that waited, the channels it keeps
// for receiving after a replacement, and the identity check and the key age
// limit at the edges.

// signerGate holds the in-band offers of the gatedSigners that share it
// while hold is set, and their answers while holdAnswers is, until release
// is closed or the signer's context ends, and says so on entered; while fail
// is set, their offers fail. While stubborn is set, a message that is held
// waits for release whatever becomes of its context; while panics is set,
// their offers panic; and while failure holds an error, their offers and
// their answers fail with it. signed counts the signatures of full length
// their offers and answers returned with no error.
type signerGate struct {
	hold, holdAnswers, fail atomic.Bool
	stubborn, panics        atomic.Bool
	failure                 atomic.Pointer[callingError]
	signed                  atomic.Int64
	entered                 chan struct{}
	release                 chan struct{}
}

// callingError is a signer's error whose every method calls called first: a
// signer's error can be of any type, and its methods can do anything.
type callingError struct{ called func() }

func (e *callingError) Error() string {
	e.called()
	return "the signer's error calls back"
}

func (e *callingError) Is(error) bool {
	e.called()
	return false
}

func (e *callingError) Unwrap() error {
	e.called()
	return nil
}

func newSignerGate() *signerGate {
	return &signerGate{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

// gatedSigner is an in-band signer whose offers its gate controls, and which
// counts the calls of its Public.
type gatedSigner struct {
	*ake.Identity
	gate    *signerGate
	publics *atomic.Int64
}

func (s gatedSigner) Public() ake.PublicIdentity {
	if s.publics != nil {
		s.publics.Add(1)
	}
	return s.Identity.Public()
}

func (s gatedSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	if s.gate.hold.Load() {
		select {
		case s.gate.entered <- struct{}{}:
		default:
		}
		if s.gate.stubborn.Load() {
			<-s.gate.release
		} else {
			select {
			case <-s.gate.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if s.gate.fail.Load() {
		return nil, errors.New("the signer is not available")
	}
	if s.gate.panics.Load() {
		panic("the signer panics")
	}
	if failure := s.gate.failure.Load(); failure != nil {
		return nil, failure
	}
	signature, err := s.Identity.SignInbandOffer(ctx, binding, instance, offer)
	if err == nil && len(signature) == ake.SignatureSize {
		s.gate.signed.Add(1)
	}
	return signature, err
}

func (s gatedSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	if s.gate.holdAnswers.Load() {
		select {
		case s.gate.entered <- struct{}{}:
		default:
		}
		if s.gate.stubborn.Load() {
			<-s.gate.release
		} else {
			select {
			case <-s.gate.release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	if failure := s.gate.failure.Load(); failure != nil {
		return nil, failure
	}
	if s.gate.stubborn.Load() {
		// A signature is made whatever became of the context meanwhile.
		ctx = context.Background()
	}
	signature, err := s.Identity.SignInbandAnswer(ctx, binding, instance, offer, answer)
	if err == nil && len(signature) == ake.SignatureSize {
		s.gate.signed.Add(1)
	}
	return signature, err
}

// afterSigner has f run once, in the next call of a Link that has its signer
// sign: after the signer has returned and before the Link holds its lock
// again. It returns a func that reports whether f ran.
func afterSigner(t *testing.T, f func()) func() bool {
	t.Helper()
	ran := false
	linkAfterSigner = func() {
		linkAfterSigner = nil
		ran = true
		f()
	}
	t.Cleanup(func() { linkAfterSigner = nil })
	return func() bool { return ran }
}

// gatedSim returns a simulation whose Links have gated signers of their
// identities, with change applied to the options of each where it is given,
// started and settled on a channel.
func gatedSim(t *testing.T, gate *signerGate, publics *atomic.Int64, change func(LinkOptions) LinkOptions) *linkSim {
	t.Helper()
	n := newLinkSim(t)
	for _, e := range []*simEnd{n.a, n.b} {
		e.options = func(o LinkOptions) LinkOptions {
			o.Signer = gatedSigner{Identity: e.party.id, gate: gate, publics: publics}
			if change != nil {
				o = change(o)
			}
			return o
		}
	}
	n.start()
	n.settleWithin("first channel", linkTimeout)
	return n
}

// rekeyAfterOneRecord makes an in-band rekey due after one application
// record.
func rekeyAfterOneRecord(o LinkOptions) LinkOptions {
	o.Driver.RekeyAfterRecords = 1
	return o
}

// waitEntered waits for a gated signer to be called.
func waitEntered(t *testing.T, gate *signerGate) {
	t.Helper()
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the signer was not called")
	}
}

// hasInbandFrame reports whether frames hold an in-band offer or answer.
func hasInbandFrame(frames [][]byte) bool {
	for _, f := range frames {
		if len(f) > ChannelTagSize && (f[ChannelTagSize] == frameInbandOffer || f[ChannelTagSize] == frameInbandAnswer) {
			return true
		}
	}
	return false
}

// newCandidate has the peer of e start a new-channel handshake that e takes
// directly, so that e holds a candidate, and returns it.
func newCandidate(t *testing.T, n *linkSim, e *simEnd) *linkChannel {
	t.Helper()
	session, h := newLinkHandshake(t, e.peer.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, h.ciphertext); !consumed || err != nil {
		t.Fatalf("AcceptHandshake: %v, %v", consumed, err)
	}
	var c *linkChannel
	withLock(e.l, func() { c = e.l.candidates[len(e.l.candidates)-1] })
	return c
}

// answeredAttempt has the lower end of n start an attempt toward the higher
// one and holds every record the higher end then seals on the new channel
// after its answer, so that the higher end has adopted the new channel and
// the lower end's attempt waits, answered. It returns the two ends, the new
// channel's tag and the records held, the first of them the ready.
func answeredAttempt(t *testing.T, n *linkSim) (low, high *simEnd, tag ChannelTag, held *[]*simFrame) {
	t.Helper()
	low, high = n.lower()
	held = new([]*simFrame)
	holding := false
	var newTag ChannelTag
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from != high || f.kind != pathRecord || len(f.data) <= ChannelTagSize {
			return false, 0
		}
		if f.data[ChannelTagSize] == frameAnswer {
			copy(newTag[:], f.data)
			holding = true
			return false, 0
		}
		if holding && bytes.Equal(f.data[:ChannelTagSize], newTag[:]) {
			*held = append(*held, f)
			return true, 0
		}
		return false, 0
	}
	n.rebuild(low)
	n.run(linkResend / 2)
	if high.l.Status().Tag != newTag || low.l.Status().Tag == newTag || !low.l.Status().Answered || len(*held) == 0 {
		t.Fatalf("the higher end has not adopted the attempt alone: %s, %d records held", n.describe(), len(*held))
	}
	return low, high, newTag, held
}

// eventCount returns how often event is in events.
func eventCount(events []LinkEvent, event LinkEvent) (n int) {
	for _, e := range events {
		if e == event {
			n++
		}
	}
	return n
}

// A rekey from a handshake that the application starts while a Tick or a
// Receive waits for the signer of an in-band offer withdraws that offer: the
// call gives out no in-band frame and reports nothing of the attempt, which
// was not aborted, the Channel holds no offer, and the handshake of the rekey
// started meanwhile stays to be sent again until that rekey completes.
func TestLinkStartRekeyWhileTheOfferIsSigned(t *testing.T) {
	for _, c := range []string{"an offer in Tick", "an offer in Receive"} {
		t.Run(c, func(t *testing.T) {
			gate := newSignerGate()
			n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
			initiator, responder := n.initiatorOf()
			tag := initiator.l.Status().Tag
			now := n.now
			drv := driverOf(initiator)
			var rekeyOut LinkOutput
			var rekeyErr error
			ran := afterSigner(t, func() {
				session, h := newLinkHandshake(t, initiator.party, responder.party, PurposeRekey, tag, initiator.l.optDigest)
				if rekeyOut, rekeyErr = initiator.l.StartRekey(now, session, tag, handshakeName(len(n.shakes))); rekeyErr != nil {
					session.Zero()
					return
				}
				n.shakes = append(n.shakes, h)
			})
			var out LinkOutput
			var err error
			switch c {
			case "an offer in Receive":
				frame, sealErr := responder.l.Seal([]byte("makes a rekey due"))
				if sealErr != nil {
					t.Fatal(sealErr)
				}
				out, err = initiator.l.Receive(now, frame)
				if !out.Delivered {
					t.Fatalf("the record that made the rekey due was not delivered: %v", out.Dropped)
				}
			default:
				if _, sealErr := initiator.l.Seal([]byte("makes a rekey due")); sealErr != nil {
					t.Fatal(sealErr)
				}
				out, err = initiator.l.Tick(now)
			}
			if err != nil || !ran() || rekeyErr != nil {
				t.Fatalf("the call: %v; the rekey started beside it: %v, %v", err, ran(), rekeyErr)
			}
			if hasInbandFrame(out.Send) {
				t.Fatal("the output gives out an in-band frame of an attempt the rekey withdrew")
			}
			if eventCount(out.Events, LinkInbandRekeyAborted) != 0 || eventCount(out.Events, LinkRekeyAborted) != 0 {
				t.Fatalf("the withdrawn offer was reported as an abort: events %v", out.Events)
			}
			var kept bool
			withLock(initiator.l, func() { kept = initiator.l.rekeyHS != nil })
			if !kept || !initiator.l.Status().Rekeying {
				t.Fatalf("the rekey started beside the call: handshake kept %v, %s", kept, statusString(initiator.l.Status()))
			}
			drv.mu.Lock()
			phase, inband, step := drv.phase, drv.attemptInband, drv.op
			drv.mu.Unlock()
			if phase != driverAwaitingReply || inband || step != nil {
				t.Fatalf("the Driver after the call: phase %v, in-band %v, a step outstanding %v", phase, inband, step != nil)
			}
			drv.ch.rekeyMu.Lock()
			offer := drv.ch.offer
			drv.ch.rekeyMu.Unlock()
			if offer != nil {
				t.Fatal("the Channel still holds the offer the rekey withdrew")
			}
			n.fate = nil
			n.handle(initiator, rekeyOut)
			n.handle(initiator, out)
			n.run(linkTimeout)
			if initiator.count(LinkRekeyCompleted) != 1 {
				t.Fatalf("the rekey started beside the call did not complete: events %v", initiator.events)
			}
		})
	}
}

// A record of application data that adopts the Link's attempt and makes an
// in-band rekey due adopts it before the offer's signer is called: a ready
// that arrives while the signer waits finds the channel in use and replaces
// nothing, and its output, the first the Link makes after the adoption,
// reports the adoption. The signer then fails, and that abort, the third in
// a row, is reported once, by the call that waited, which does not report
// the adoption again, and has the Link seek a new channel beside this one,
// once.
func TestLinkAdoptionComesBeforeTheSigner(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, high, tag, held := answeredAttempt(t, n)
	n.fate = nil
	ready := (*held)[0].data
	var drv *Driver
	withLock(low.l, func() { drv = low.l.attempt.ch.drv })
	drv.mu.Lock()
	drv.aborts = maxConsecutiveAborts - 1
	drv.mu.Unlock()
	frame, err := high.l.Seal([]byte("beside the adoption"))
	if err != nil {
		t.Fatal(err)
	}
	gate.hold.Store(true)
	gate.fail.Store(true)
	done := make(chan LinkOutput, 1)
	go func() {
		out, err := low.l.Receive(n.now, frame)
		if err != nil {
			t.Errorf("Receive: %v", err)
		}
		done <- out
	}()
	waitEntered(t, gate)
	if s := low.l.Status(); s.Tag != tag || s.Seeking {
		t.Fatalf("while the signer waits: %s; want the attempt's channel adopted and no seek", statusString(s))
	}
	first, err := low.l.Receive(n.now, ready)
	if err != nil || !slices.Equal(first.Events, []LinkEvent{LinkReplaced}) || first.Dropped != nil {
		t.Fatalf("the ready beside the signer: %v, events %v, dropped %v; want the adoption that the waiting call made", err, first.Events, first.Dropped)
	}
	n.handle(low, first)
	close(gate.release)
	var second LinkOutput
	select {
	case second = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Receive that waited for the signer did not return")
	}
	if !second.Delivered || string(second.Plaintext) != "beside the adoption" {
		t.Fatalf("the record that adopted: delivered %v %q, dropped %v", second.Delivered, second.Plaintext, second.Dropped)
	}
	if !slices.Equal(second.Events, []LinkEvent{LinkInbandRekeyAborted}) || !low.l.Status().Seeking || !low.l.Status().Up {
		t.Fatalf("the abort the record carried: events %v, %s", second.Events, statusString(low.l.Status()))
	}
	if hasInbandFrame(second.Send) {
		t.Fatal("the call whose signer failed gave out an in-band frame")
	}
	n.handle(low, second)
	drv.mu.Lock()
	aborts := drv.aborts
	drv.mu.Unlock()
	if aborts != 0 {
		t.Fatalf("after the third abort the Driver counts %d aborts in a row, want the count started again", aborts)
	}
}

// driverOf returns the Driver of the channel e uses.
func driverOf(e *simEnd) (d *Driver) {
	withLock(e.l, func() { d = e.l.current.drv })
	return d
}

// An in-band attempt that another Tick aborts at its timeout while the
// offer's signer waits is reported once, by the Tick that aborted it: the
// call that waited gives out no in-band frame and reports nothing. Where
// that abort is the third in a row, the Link seeks a new channel beside this
// one, and the call that waited changes nothing of it. An offer whose attempt
// lasts is sent, also where a ready arrived on its channel meanwhile.
func TestLinkOfferOfAnAttemptEndedMeanwhileIsNotSent(t *testing.T) {
	for _, c := range []struct{ receive, third bool }{{false, false}, {false, true}, {true, false}, {true, true}} {
		third := c.third
		name := fmt.Sprintf("signed in Tick, aborted by another Tick at its timeout, the third in a row %v", third)
		if c.receive {
			name = fmt.Sprintf("signed in Receive, aborted by a Tick at its timeout, the third in a row %v", third)
		}
		t.Run(name, func(t *testing.T) {
			gate := newSignerGate()
			n := gatedSim(t, gate, nil, func(o LinkOptions) LinkOptions {
				o.IdentityInterval, o.MaxKeyAge, o.Driver.RekeyAfterRecords = -1, -1, 1
				return o
			})
			ini, resp := n.initiatorOf()
			drv := driverOf(ini)
			if third {
				drv.mu.Lock()
				drv.aborts = maxConsecutiveAborts - 1
				drv.mu.Unlock()
			}
			now := n.now
			var aborted LinkOutput
			var abortErr error
			ran := afterSigner(t, func() { aborted, abortErr = ini.l.Tick(now.Add(linkTimeout)) })
			var out LinkOutput
			var err error
			if c.receive {
				frame, sealErr := resp.l.Seal([]byte("makes a rekey due"))
				if sealErr != nil {
					t.Fatal(sealErr)
				}
				if out, err = ini.l.Receive(now, frame); !out.Delivered {
					t.Fatalf("the record that made the rekey due was not delivered: %v", out.Dropped)
				}
			} else {
				if _, sealErr := ini.l.Seal([]byte("makes a rekey due")); sealErr != nil {
					t.Fatal(sealErr)
				}
				out, err = ini.l.Tick(now)
			}
			if err != nil || !ran() || abortErr != nil {
				t.Fatalf("the call: %v; the Tick beside it: %v, %v", err, ran(), abortErr)
			}
			if eventCount(aborted.Events, LinkInbandRekeyAborted) != 1 || hasInbandFrame(aborted.Send) {
				t.Fatalf("the Tick at the attempt's timeout: events %v, %d frames", aborted.Events, len(aborted.Send))
			}
			if hasInbandFrame(out.Send) || len(out.Events) != 0 {
				t.Fatalf("the call that waited for the signer: %d frames, events %v; want nothing of the aborted attempt", len(out.Send), out.Events)
			}
			if aborted.NeedHandshake != third || out.NeedHandshake || ini.l.Status().Seeking != third || !ini.l.Status().Up {
				t.Fatalf("the third abort in a row %v: the aborting Tick asks %v, the waiting one %v, %s",
					third, aborted.NeedHandshake, out.NeedHandshake, statusString(ini.l.Status()))
			}
			drv.mu.Lock()
			phase, step := drv.phase, drv.op
			drv.mu.Unlock()
			drv.ch.rekeyMu.Lock()
			offer := drv.ch.offer
			drv.ch.rekeyMu.Unlock()
			if phase != driverIdle || step != nil || offer != nil {
				t.Fatalf("after both Ticks: phase %v, a step outstanding %v, an offer held %v", phase, step != nil, offer != nil)
			}
		})
	}
	t.Run("an offer, across a ready on its channel", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		low, high, tag, held := answeredAttempt(t, n)
		n.fate = nil
		ready := (*held)[0].data
		frame, err := high.l.Seal([]byte("beside the adoption"))
		if err != nil {
			t.Fatal(err)
		}
		gate.hold.Store(true)
		done := make(chan LinkOutput, 1)
		go func() {
			out, err := low.l.Receive(n.now, frame)
			if err != nil {
				t.Errorf("Receive: %v", err)
			}
			done <- out
		}()
		waitEntered(t, gate)
		first, err := low.l.Receive(n.now, ready)
		if err != nil || eventCount(first.Events, LinkReplaced) != 1 || low.l.Status().Tag != tag {
			t.Fatalf("the ready beside the signer: %v, events %v, %s", err, first.Events, statusString(low.l.Status()))
		}
		n.handle(low, first)
		gate.hold.Store(false)
		close(gate.release)
		var second LinkOutput
		select {
		case second = <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("the Receive that waited for the signer did not return")
		}
		sent := false
		for _, f := range second.Send {
			sent = sent || (bytes.Equal(f[:ChannelTagSize], tag[:]) && f[ChannelTagSize] == frameInbandOffer)
		}
		if !second.Delivered || !sent || eventCount(second.Events, LinkReplaced) != 0 {
			t.Fatalf("the record that adopted: delivered %v, the offer sent %v, events %v", second.Delivered, sent, second.Events)
		}
		n.handle(low, second)
		n.run(linkResend)
		if low.count(LinkInbandRekeyCompleted) == 0 {
			t.Fatalf("the offer sent after the ready did not complete a rekey: events %v", low.events)
		}
	})
}

// A rekey that completes in a call given an older time than the latest one
// the Link was given counts the key age from that older time: where the
// limit had passed at the latest time, Seal stays refused, and the Link
// seeks a new channel for it.
func TestLinkLateCompletionKeepsTheKeysTooOld(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval, o.MaxKeyAge, o.Driver.RekeyAfterRecords = -1, 10*time.Minute, 1
		return o
	})
	ini, resp := n.initiatorOf()
	var opener []byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if _, _, word, _, ok := recordHeader(f.data); ok && f.from == ini && word&^(1<<31) >= 1 {
			if opener == nil {
				opener = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	n.run(linkResend)
	if opener == nil || ini.l.Status().Epoch != 1 {
		t.Fatalf("the initiator has not activated the in-band rekey: %s", n.describe())
	}
	early := n.now
	late := early.Add(11 * time.Minute)
	// Another goroutine's call, given the later time, runs first.
	if _, err := resp.l.ResetBackoff(late); err != nil {
		t.Fatal(err)
	}
	if !keyAgedOf(resp) || !resp.l.Status().Seeking {
		t.Fatalf("past the limit: aged %v, %s", keyAgedOf(resp), statusString(resp.l.Status()))
	}
	out, err := resp.l.Receive(early, opener)
	if err != nil || !slices.Contains(out.Events, LinkInbandRekeyCompleted) {
		t.Fatalf("the opener: %v, events %v", err, out.Events)
	}
	if _, err := resp.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) {
		t.Fatalf("Seal after a completion older than the limit: %v", err)
	}
	if !resp.l.Status().Seeking {
		t.Fatalf("after a completion older than the limit the Link does not seek: %s", statusString(resp.l.Status()))
	}
}

// A channel adopted in a call given an older time than the latest one the
// Link was given, where the key age limit had passed already at the latest
// time, has keys that are too old: Seal is refused, and the Link seeks a new
// channel for the limit, although the adoption ended the seek before it. With
// the identity check off, nothing else would.
func TestLinkStaleAdoptionKeepsSeekingForTheKeyAge(t *testing.T) {
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval, o.MaxKeyAge = -1, 10*time.Minute
		return o
	})
	e, _ := n.initiatorOf()
	early := n.now
	late := early.Add(11 * time.Minute)
	if _, err := e.l.ResetBackoff(late); err != nil {
		t.Fatal(err)
	}
	if !keyAgedOf(e) || !e.l.Status().Seeking {
		t.Fatalf("past the limit: aged %v, %s", keyAgedOf(e), statusString(e.l.Status()))
	}
	// The peer's new channel is adopted by a call given the older time.
	withLock(e.l, func() { e.l.admitted = nil })
	cand := newCandidate(t, n, e)
	out := quietly(e.l, func() { e.l.adopt(early, cand) })
	if !slices.Contains(out.Events, LinkReplaced) || e.l.Status().Tag != cand.tag {
		t.Fatalf("the adoption: events %v, %s", out.Events, statusString(e.l.Status()))
	}
	if _, err := e.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) {
		t.Fatalf("Seal on a channel adopted at a time older than the limit: %v", err)
	}
	var byAge bool
	withLock(e.l, func() { byAge = e.l.ageSeek })
	if !e.l.Status().Seeking || !byAge {
		t.Fatalf("after the adoption: %s, seeking for the key age %v; want a seek the limit began", statusString(e.l.Status()), byAge)
	}
	tick, err := e.l.Tick(late)
	if err != nil || !tick.NeedHandshake {
		t.Fatalf("the Tick after the adoption: %v, asks for a handshake %v", err, tick.NeedHandshake)
	}
	// A channel adopted at the latest time has new keys.
	withLock(e.l, func() { e.l.admitted = nil })
	next := newCandidate(t, n, e)
	quietly(e.l, func() { e.l.adopt(late, next) })
	if _, err := e.l.Seal([]byte("new keys")); err != nil || e.l.Status().Seeking {
		t.Fatalf("after an adoption at the latest time: Seal %v, %s", err, statusString(e.l.Status()))
	}
}

// An attempt whose seek a completed rekey ended, and which then dies, is
// followed by no seek, and by everything else an attempt that dies brings:
// the lower end destroys its candidates and notes when the attempt died.
func TestLinkUnsoughtAttemptStillPurgesCandidates(t *testing.T) {
	n := newLinkSim(t)
	signWith(n, func(o LinkOptions) LinkOptions {
		o.IdentityInterval, o.MaxKeyAge, o.Driver.RekeyAfterRecords = -1, -1, 1
		if bytes.Compare(o.Local[:], o.Peer[:]) < 0 {
			o.MaxKeyAge = 30 * time.Minute
		}
		return o
	})
	n.start()
	n.settleWithin("first channel", linkTimeout)
	low, high := n.lower()
	old := low.l.Status().Tag
	// The lower end's echoes on its attempt's channel are lost: the attempt
	// is answered and is never adopted.
	n.fate = func(f *simFrame) (bool, time.Duration) {
		return f.from == low && f.kind == pathRecord && len(f.data) >= ChannelTagSize && !bytes.Equal(f.data[:ChannelTagSize], old[:]), 0
	}
	n.run(31 * time.Minute)
	for i := 0; !low.l.Status().Answered; i++ {
		if i > 100 {
			t.Fatalf("the lower end's attempt was not answered: %s", statusString(low.l.Status()))
		}
		n.run(linkResend)
	}
	newCandidate(t, n, low)
	frame, err := high.l.Seal([]byte("makes a rekey due"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(high, pathRecord, frame)
	n.run(linkResend)
	if s := low.l.Status(); s.Seeking || !s.Attempt || s.Candidates == 0 {
		t.Fatalf("after the rekey: %s, %d candidates", statusString(s), s.Candidates)
	}
	// Run to just past the attempt's end, before the candidate, made later,
	// would expire by itself.
	var deadline time.Time
	withLock(low.l, func() { deadline = low.l.attempt.deadline })
	n.run(deadline.Add(time.Millisecond).Sub(n.now))
	var died time.Time
	withLock(low.l, func() { died = low.l.attemptDied })
	if s := low.l.Status(); s.Seeking || s.Attempt || s.Candidates != 0 || died.IsZero() {
		t.Fatalf("after the attempt died: %s, %d candidates, died at %v", statusString(s), s.Candidates, died)
	}
}

// The loss report of an epoch opener is taken from a channel kept for
// receiving after a replacement, and the opener is not reported as dropped;
// its Driver activates no sending epoch. A record of one of a Link's own
// types on such a channel, which asks something of the channel in use, is
// dropped with ErrNoChannel.
func TestLinkLossOfReplacedChannels(t *testing.T) {
	n := inbandSim(t, rekeyAfterOneRecord)
	ini, resp := n.initiatorOf()
	old := resp.l.Status().Tag
	// Three records the initiator seals are lost.
	for range 3 {
		if _, err := ini.l.Seal([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	var opener []byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if _, _, word, _, ok := recordHeader(f.data); ok && f.from == ini && word&^(1<<31) >= 1 {
			if opener == nil {
				opener = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	n.run(linkResend)
	if opener == nil {
		t.Fatalf("no opener of the new epoch: %s", n.describe())
	}
	// An echo and the last record of the channel, as the initiator's Link
	// seals them on it.
	var echo, abandoned LinkOutput
	withLock(ini.l, func() {
		ini.l.sendInner(ini.l.current, driverEcho, bytes.Repeat([]byte{7}, linkNonceSize), &echo)
		ini.l.sendInner(ini.l.current, driverAbandoned, nil, &abandoned)
	})
	if len(echo.Send) != 1 || len(abandoned.Send) != 1 {
		t.Fatalf("the initiator sealed %d echoes and %d last records", len(echo.Send), len(abandoned.Send))
	}
	cand := newCandidate(t, n, resp)
	drv := driverOf(resp)
	quietly(resp.l, func() { resp.l.adopt(n.now, cand) })
	out, err := resp.l.Receive(n.now, opener)
	if err != nil || out.Lost != 3 || out.Dropped != nil {
		t.Fatalf("the opener: lost %d, dropped %v, %v", out.Lost, out.Dropped, err)
	}
	if epoch, _ := drv.Epoch(); epoch != 0 {
		t.Fatalf("the retired channel activated its sending epoch %d", epoch)
	}
	for name, frame := range map[string][]byte{"an echo": echo.Send[0], "the last record": abandoned.Send[0]} {
		out, err := resp.l.Receive(n.now, frame)
		if err != nil || !errors.Is(out.Dropped, ErrNoChannel) || out.Opened || out.Delivered || len(out.Send) != 0 || len(out.Events) != 0 {
			t.Fatalf("%s on a replaced channel: dropped %v, opened %v, %d frames, events %v, %v; want ErrNoChannel and nothing else",
				name, out.Dropped, out.Opened, len(out.Send), out.Events, err)
		}
	}
	if s := resp.l.Status(); s.Tag != cand.tag || !s.Up || s.Tag == old {
		t.Fatalf("after the records on the replaced channel: %s", statusString(s))
	}
}

// Where the peer's new-channel handshake held the higher end's identity check
// back and its candidate dies unadopted, and the lower end cannot start
// another, the higher end asks one rekey timeout after the candidate died.
func TestLinkIdentityFallbackComesBackWhenTheCandidateDies(t *testing.T) {
	n := inbandSim(t, nil)
	low, high := n.lower()
	due := identityDueOf(high)
	asked := len(high.asked)
	answering := false
	n.answers = func(e *simEnd) bool { return e != low || answering }
	n.run(due.Add(-4 * time.Second).Sub(n.now))
	// The lower end's handshake makes a candidate at the higher end, and the
	// lower end's echoes on that candidate are lost.
	var cand ChannelTag
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from == high && f.isAnswer() {
			copy(cand[:], f.data)
		}
		return f.from == low && f.kind == pathRecord && cand != (ChannelTag{}) && bytes.Equal(f.data[:ChannelTagSize], cand[:]), 0
	}
	answering = true
	n.resetBackoff(low)
	n.run(time.Second)
	answering, low.canInitiate = false, false
	if high.l.Status().Candidates == 0 {
		t.Fatal("the lower end's handshake made no candidate")
	}
	n.run(5 * time.Second)
	if len(high.asked) != asked {
		t.Fatalf("the higher end asked while the candidate lived: %v", high.asked[asked:])
	}
	n.run(2*linkTimeout + 2*linkResend)
	if len(high.asked) == asked {
		t.Fatalf("the higher end did not ask after the candidate died: %s", statusString(high.l.Status()))
	}
}

// Where the candidate of the peer's new-channel handshake dies unadopted a
// little before the higher end's identity check is due, and the lower end
// cannot start another, the higher end does not ask at its check: it asks one
// rekey timeout after the candidate died, as it does when the candidate
// outlives the check.
func TestLinkIdentityFallbackWaitsAfterACandidateThatDiesBeforeTheCheck(t *testing.T) {
	n := inbandSim(t, nil)
	low, high := n.lower()
	due := identityDueOf(high)
	asked := len(high.asked)
	answering := false
	n.answers = func(e *simEnd) bool { return e != low || answering }
	// The lower end's handshake makes a candidate at the higher end about 45
	// seconds before the check; the lower end's echoes on it are lost, so it
	// expires unadopted one rekey timeout later, about 15 seconds before the
	// check.
	n.run(due.Add(-46 * time.Second).Sub(n.now))
	var cand ChannelTag
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from == high && f.isAnswer() {
			copy(cand[:], f.data)
		}
		return f.from == low && f.kind == pathRecord && cand != (ChannelTag{}) && bytes.Equal(f.data[:ChannelTagSize], cand[:]), 0
	}
	answering = true
	n.resetBackoff(low)
	n.run(time.Second)
	answering, low.canInitiate = false, false
	if high.l.Status().Candidates == 0 {
		t.Fatal("the lower end's handshake made no candidate")
	}
	var expires time.Time
	withLock(high.l, func() { expires = high.l.candidates[0].expires })
	if !expires.Before(due) || !due.Before(expires.Add(linkTimeout)) {
		t.Fatalf("the candidate expires at %v, not within one rekey timeout before the check at %v", expires, due)
	}
	n.run(due.Add(-time.Second).Sub(n.now))
	if s := high.l.Status(); s.Candidates != 0 {
		t.Fatalf("the candidate lived to the check: %s", statusString(s))
	}
	if len(high.asked) != asked {
		t.Fatalf("the higher end asked before its check: %v", high.asked[asked:])
	}
	n.run(2 * time.Second)
	if len(high.asked) != asked {
		t.Fatalf("the higher end asked at its check, within one rekey timeout of the candidate's end: %v", high.asked[asked:])
	}
	n.run(linkTimeout)
	if len(high.asked) == asked {
		t.Fatalf("the higher end did not ask one rekey timeout after the candidate died: %s", statusString(high.l.Status()))
	}
	want := expires.Add(linkTimeout)
	if got := high.asked[asked]; got.Before(want) || got.After(want.Add(linkResend)) {
		t.Fatalf("the higher end asked at %v, want one rekey timeout after the candidate died, at %v", got, want)
	}
}

// A channel whose Driver cannot be used is destroyed when it is replaced,
// not kept for receiving.
func TestLinkUnusableChannelIsNotKept(t *testing.T) {
	n := inbandSim(t, nil)
	ini, _ := n.initiatorOf()
	cand := newCandidate(t, n, ini)
	drv := driverOf(ini)
	drv.mu.Lock()
	drv.fail()
	drv.mu.Unlock()
	quietly(ini.l, func() { ini.l.adopt(n.now, cand) })
	var kept int
	withLock(ini.l, func() { kept = len(ini.l.retired) })
	if kept != 0 || !drv.closed.Load() {
		t.Fatalf("a channel whose Driver failed: %d retired, destroyed %v", kept, drv.closed.Load())
	}
}

// The retired channels whose time has come are destroyed before a Tick has
// its signer called without the lock, and by ResetBackoff and Rebuild; each
// retired channel goes at its own time, counted from the latest time the
// Link was given where the call that replaced it was given an older one;
// and the Link keeps at most as many as it holds candidates, destroying the
// one whose time comes first.
func TestLinkRetiredChannelsGoAtTheirOwnTime(t *testing.T) {
	retiredTags := func(e *simEnd) (tags []ChannelTag) {
		withLock(e.l, func() {
			for _, r := range e.l.retired {
				tags = append(tags, r.ch.tag)
			}
		})
		return tags
	}
	t.Run("each at its own time", func(t *testing.T) {
		n := inbandSim(t, nil)
		ini, _ := n.initiatorOf()
		first := ini.l.Status().Tag
		at := n.now
		c1 := newCandidate(t, n, ini)
		quietly(ini.l, func() { ini.l.adopt(at, c1) })
		c2 := newCandidate(t, n, ini)
		quietly(ini.l, func() { ini.l.adopt(at.Add(10*time.Second), c2) })
		if tags := retiredTags(ini); len(tags) != 2 || tags[0] != first || tags[1] != c1.tag {
			t.Fatalf("retired %v", tags)
		}
		if _, err := ini.l.ResetBackoff(at.Add(linkTimeout + time.Second)); err != nil {
			t.Fatal(err)
		}
		if tags := retiredTags(ini); len(tags) != 1 || tags[0] != c1.tag {
			t.Fatalf("one rekey timeout after the first replacement the Link keeps %v, want only the second channel", tags)
		}
		if _, err := ini.l.Rebuild(at.Add(linkTimeout + 11*time.Second)); err != nil {
			t.Fatal(err)
		}
		if tags := retiredTags(ini); len(tags) != 0 {
			t.Fatalf("after both times the Link keeps %v", tags)
		}
	})
	t.Run("before the Driver's timers", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		// The lower end adopts its own attempt, of whose channel it is the
		// initiator, and keeps the channel it replaced for receiving.
		low, _, _, held := answeredAttempt(t, n)
		n.fate = nil
		at := n.now
		if out, err := low.l.Receive(at, (*held)[0].data); err != nil || !slices.Contains(out.Events, LinkReplaced) {
			t.Fatalf("the ready: %v, events %v", err, out.Events)
		}
		if tags := retiredTags(low); len(tags) != 1 {
			t.Fatalf("after the replacement the Link keeps %v", tags)
		}
		if _, err := low.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		gate.hold.Store(true)
		done := make(chan error, 1)
		go func() {
			_, err := low.l.Tick(at.Add(linkTimeout + time.Second))
			done <- err
		}()
		waitEntered(t, gate)
		if tags := retiredTags(low); len(tags) != 0 {
			t.Errorf("while the Tick's signer waited the Link kept %v past its time", tags)
		}
		close(gate.release)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the Tick did not return")
		}
	})
	t.Run("at most as many as candidates", func(t *testing.T) {
		n := inbandSim(t, nil)
		ini, _ := n.initiatorOf()
		var tags []ChannelTag
		for range maxLinkCandidates + 2 {
			tags = append(tags, ini.l.Status().Tag)
			// The limit on admissions is not what this tests.
			withLock(ini.l, func() { ini.l.admitted = nil })
			cand := newCandidate(t, n, ini)
			quietly(ini.l, func() { ini.l.adopt(n.now, cand) })
		}
		if got := retiredTags(ini); !slices.Equal(got, tags[2:]) {
			t.Fatalf("the Link keeps %d retired channels, %v, want the last %d", len(got), got, maxLinkCandidates)
		}
	})
	t.Run("the one whose time comes first goes first", func(t *testing.T) {
		n := inbandSim(t, nil)
		ini, _ := n.initiatorOf()
		var tags []ChannelTag
		adoptNext := func() {
			tags = append(tags, ini.l.Status().Tag)
			withLock(ini.l, func() { ini.l.admitted = nil })
			cand := newCandidate(t, n, ini)
			quietly(ini.l, func() { ini.l.adopt(n.now, cand) })
		}
		for range maxLinkCandidates {
			adoptNext()
		}
		// The third of them is given the earliest time.
		withLock(ini.l, func() { ini.l.retired[2].until = ini.l.retired[2].until.Add(-time.Second) })
		adoptNext()
		want := slices.Concat(tags[:2], tags[3:])
		if got := retiredTags(ini); !slices.Equal(got, want) {
			t.Fatalf("the Link keeps %v, want all but the one whose time came first, %v", got, want)
		}
	})
	t.Run("counted from the latest time given", func(t *testing.T) {
		n := inbandSim(t, nil)
		ini, _ := n.initiatorOf()
		first := ini.l.Status().Tag
		early := n.now
		late := early.Add(time.Hour)
		cand := newCandidate(t, n, ini)
		// Another goroutine's call, given the later time, runs first.
		if _, err := ini.l.ResetBackoff(late); err != nil {
			t.Fatal(err)
		}
		quietly(ini.l, func() { ini.l.adopt(early, cand) })
		var until time.Time
		withLock(ini.l, func() {
			if len(ini.l.retired) == 1 {
				until = ini.l.retired[0].until
			}
		})
		if want := late.Add(linkTimeout); !until.Equal(want) {
			t.Fatalf("a channel replaced by a call given %v, after one given %v, is kept until %v, want %v", early, late, until, want)
		}
		// A call given an older time destroys nothing early and keeps nothing
		// late: the latest time decides.
		if _, err := ini.l.ResetBackoff(late.Add(linkTimeout - time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := ini.l.ResetBackoff(early); err != nil {
			t.Fatal(err)
		}
		if tags := retiredTags(ini); len(tags) != 1 || tags[0] != first {
			t.Fatalf("before its time the Link keeps %v, want the replaced channel", tags)
		}
		if _, err := ini.l.ResetBackoff(late.Add(linkTimeout)); err != nil {
			t.Fatal(err)
		}
		if tags := retiredTags(ini); len(tags) != 0 {
			t.Fatalf("at its time the Link keeps %v", tags)
		}
	})
}

// The key age limit is applied first by every call that is given the time,
// those that return early included, so that a Seal after any of them, or
// beside a Tick whose signer waits, is refused once the limit has passed.
func TestLinkMaxKeyAgeLatchedByEveryEntry(t *testing.T) {
	stranger := newLinkParty(t, "carol", 0xc7)
	for name, call := range map[string]func(t *testing.T, n *linkSim, e *simEnd, at time.Time){
		"Tick": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) { _, _ = e.l.Tick(at) },
		"Receive": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			_, _ = e.l.Receive(at, []byte{1})
		},
		"ReceiveHint":  func(t *testing.T, n *linkSim, e *simEnd, at time.Time) { _, _ = e.l.ReceiveHint(at) },
		"ResetBackoff": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) { _, _ = e.l.ResetBackoff(at) },
		"Rebuild":      func(t *testing.T, n *linkSim, e *simEnd, at time.Time) { _, _ = e.l.Rebuild(at) },
		"CannotInitiate": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			_, _ = e.l.CannotInitiate(at)
		},
		"Probe": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) { _, _ = e.l.Probe(at) },
		"OfferHandshake": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			_, _ = e.l.OfferHandshake(at, ake.InitialMessageDigest{1}, nil, nil)
		},
		"AcceptHandshake, returning early": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			session, h := newLinkHandshake(t, stranger, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			session.Zero()
			pending, err := h.accept()
			if err != nil {
				t.Fatal(err)
			}
			if _, consumed, err := e.l.AcceptHandshake(at, pending, h.digest, h.nonce, h.ciphertext); consumed || !errors.Is(err, ErrSessionBinding) {
				t.Fatalf("AcceptHandshake of another pair: %v, %v", consumed, err)
			}
			pending.Zero()
		},
		"StartChannel": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			_, _ = e.l.StartChannel(at, nil, nil)
		},
		"StartRekey": func(t *testing.T, n *linkSim, e *simEnd, at time.Time) {
			_, _ = e.l.StartRekey(at, nil, ChannelTag{}, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := inbandSim(t, func(o LinkOptions) LinkOptions {
				o.IdentityInterval = -1
				return o
			})
			e := n.a
			var until time.Time
			withLock(e.l, func() { until = e.l.keyedUntil })
			n.run(until.Add(-time.Second).Sub(n.now))
			call(t, n, e, until.Add(time.Second))
			if _, err := e.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) {
				t.Fatalf("Seal after %s past the limit: %v", name, err)
			}
		})
	}
	t.Run("Seal beside a Tick whose signer waits", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, func(o LinkOptions) LinkOptions {
			o.IdentityInterval, o.Driver.RekeyAfterRecords = -1, 1
			return o
		})
		initiator, _ := n.initiatorOf()
		var until time.Time
		withLock(initiator.l, func() { until = initiator.l.keyedUntil })
		n.run(until.Add(-time.Minute).Sub(n.now))
		gate.hold.Store(true)
		if _, err := initiator.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := initiator.l.Tick(until.Add(time.Second))
			done <- err
		}()
		waitEntered(t, gate)
		returnsWithin(t, "Seal", func() {
			if _, err := initiator.l.Seal([]byte("too old")); !errors.Is(err, ErrKeyAge) {
				t.Errorf("Seal beside the Tick past the limit: %v", err)
			}
		})
		close(gate.release)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the Tick did not return")
		}
	})
}

// A Link keeps every channel it replaced for receiving until that channel's
// own time, also through a second replacement: a record of the peer's that
// was on its way on the first channel is delivered and counted there, and
// one that arrives after the channel's time is refused.
func TestLinkRetiredChannelsKeepTheirOwnTime(t *testing.T) {
	n := inbandSim(t, nil)
	low, high := n.lower()
	first := low.l.Status().Tag
	late, later := []byte(nil), []byte(nil)
	var err error
	if late, err = high.l.Seal([]byte("late on the first channel")); err != nil {
		t.Fatal(err)
	}
	if later, err = high.l.Seal([]byte("after the first channel's time")); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		n.rebuild(low)
		n.run(linkResend)
		if low.count(LinkReplaced) != i+1 || high.count(LinkReplaced) != i+1 {
			t.Fatalf("replacement %d: alice's events %v, bob's %v", i+1, n.a.events, n.b.events)
		}
	}
	var retired []ChannelTag
	var drv *Driver
	withLock(low.l, func() {
		for _, r := range low.l.retired {
			retired = append(retired, r.ch.tag)
		}
		if c := low.l.retiredBy(first); c != nil {
			drv = c.drv
		}
	})
	if len(retired) != 2 || drv == nil {
		t.Fatalf("after two replacements the lower end keeps %v, want both replaced channels", retired)
	}
	drv.mu.Lock()
	opened := drv.appOpened
	drv.mu.Unlock()
	out := n.receive(low, late)
	if !out.Delivered || out.OpenedAt.Tag != first {
		t.Fatalf("the late record on the first channel: delivered %v at %v, dropped %v", out.Delivered, out.OpenedAt.Tag, out.Dropped)
	}
	drv.mu.Lock()
	counted := drv.appOpened - opened
	drv.mu.Unlock()
	if counted != 1 {
		t.Fatalf("the retired channel counted %d records, want 1", counted)
	}
	n.run(linkTimeout)
	out = n.receive(low, later)
	if out.Delivered || !errors.Is(out.Dropped, ErrNoChannel) {
		t.Fatalf("a record after the retired channel's time: delivered %v, dropped %v", out.Delivered, out.Dropped)
	}
}

// A channel retired while a Tick had its Driver's in-band offer signed
// without the lock seals nothing and sends nothing: the offer is not given
// out, its Channel holds none, its Driver refuses to seal, and its timers do
// nothing.
func TestLinkRetiredChannelNeverSends(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	initiator, _ := n.initiatorOf()
	c := newCandidate(t, n, initiator)
	var drv *Driver
	withLock(initiator.l, func() { drv = initiator.l.current.drv })
	if _, err := initiator.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	gate.hold.Store(true)
	done := make(chan LinkOutput, 1)
	now := n.now
	go func() {
		out, err := initiator.l.Tick(now)
		if err != nil {
			t.Errorf("Tick: %v", err)
		}
		done <- out
	}()
	waitEntered(t, gate)
	quietly(initiator.l, func() { initiator.l.adopt(now, c) })
	close(gate.release)
	var out LinkOutput
	select {
	case out = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Tick did not return")
	}
	if hasInbandFrame(out.Send) {
		t.Fatal("the Tick gave out an in-band frame of the channel it retired")
	}
	if _, err := drv.Seal([]byte("on a retired channel")); !errors.Is(err, errReceiveOnly) {
		t.Fatalf("Seal on the retired Driver: %v", err)
	}
	if d, err := drv.Tick(now.Add(linkTimeout)); err != nil || len(d.Send) != 0 || d.Event != DriverNoEvent {
		t.Fatalf("Tick on the retired Driver: %d frames, %v, %v", len(d.Send), d.Event, err)
	}
	if drv.Rekeying() {
		t.Fatal("the retired Driver still has a rekey under way")
	}
	drv.mu.Lock()
	step := drv.op
	drv.mu.Unlock()
	drv.ch.rekeyMu.Lock()
	offer := drv.ch.offer
	drv.ch.rekeyMu.Unlock()
	if step != nil || offer != nil {
		t.Fatalf("the retired Driver: a step outstanding %v, an offer held %v", step != nil, offer != nil)
	}
}

// answerSignerHeld has the responder of a pair receive an in-band offer and
// holds the signer of its answer. While the signer waits, it checks that
// Seal, the Receive of a record, Status and Wake return, and then, with
// replace, has the responder's channel replaced by a candidate, which ends
// the context the signer waits on. It returns the gate, the responder, the
// Driver of the channel the offer was for, and where the Receive that waits
// delivers its result.
func answerSignerHeld(t *testing.T, replace bool) (*signerGate, *simEnd, *Driver, chan answerResult) {
	t.Helper()
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	ini, resp := n.initiatorOf()
	old := resp.l.Status().Tag
	// The initiator's offer, held back from the responder.
	var offer []byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from == ini && isInband(f) {
			if offer == nil {
				offer = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	n.run(linkResend / 2)
	if offer == nil {
		t.Fatalf("no in-band offer: %s", n.describe())
	}
	cand := newCandidate(t, n, resp)
	drv := driverOf(resp)
	record, err := ini.l.Seal([]byte("arrives beside the signer"))
	if err != nil {
		t.Fatal(err)
	}
	now := n.now
	gate.holdAnswers.Store(true)
	done := make(chan answerResult, 1)
	go func() {
		out, err := resp.l.Receive(now, offer)
		done <- answerResult{out, err}
	}()
	waitEntered(t, gate)
	returnsWithin(t, "Seal", func() {
		if _, err := resp.l.Seal([]byte("beside the signer")); err != nil {
			t.Errorf("Seal beside the answer's signer: %v", err)
		}
	})
	returnsWithin(t, "Receive", func() {
		out, err := resp.l.Receive(now, record)
		if err != nil || !out.Delivered {
			t.Errorf("Receive beside the answer's signer: delivered %v, dropped %v, %v", out.Delivered, out.Dropped, err)
		}
	})
	returnsWithin(t, "Status and Wake", func() {
		if s := resp.l.Status(); !s.Up || s.Tag != old {
			t.Errorf("status beside the answer's signer: %s", statusString(s))
		}
		resp.l.Wake()
	})
	if replace {
		returnsWithin(t, "the replacement", func() {
			quietly(resp.l, func() { resp.l.adopt(now, cand) })
		})
	}
	return gate, resp, drv, done
}

// answerResult is what the Receive that answerSignerHeld leaves waiting
// returns.
type answerResult struct {
	out LinkOutput
	err error
}

// A channel replaced while a Receive had its Driver's answer to an in-band
// offer signed without the lock answers nothing: the answer is not given out
// and not kept as a candidate, and the offer's frame is dropped with
// ErrNoChannel. Seal, the Receive of a record, Status and Wake do not wait
// for the answer's signer, and neither does Zero, after which the call that
// waited returns ErrClosed.
func TestLinkAnswerOfAChannelReplacedMeanwhileIsNotSent(t *testing.T) {
	t.Run("zeroed", func(t *testing.T) {
		_, resp, drv, done := answerSignerHeld(t, false)
		returnsWithin(t, "Zero", resp.l.Zero)
		select {
		case r := <-done:
			if !errors.Is(r.err, ErrClosed) || len(r.out.Send) != 0 || r.out.Dropped != nil {
				t.Fatalf("after Zero the Receive that waited returned %v, %d frames, dropped %v", r.err, len(r.out.Send), r.out.Dropped)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the Receive that waited for the answer's signer did not return after Zero")
		}
		if stepOutstanding(drv) {
			t.Fatal("the step of the zeroed Link is still outstanding")
		}
	})
	t.Run("released, the answer is sent", func(t *testing.T) {
		gate, resp, drv, done := answerSignerHeld(t, false)
		gate.holdAnswers.Store(false)
		close(gate.release)
		select {
		case r := <-done:
			answers := 0
			for _, f := range r.out.Send {
				if len(f) == inbandLinkFrameSize && f[ChannelTagSize] == frameInbandAnswer {
					answers++
				}
			}
			if r.err != nil || r.out.Dropped != nil || answers != 1 || len(r.out.Send) != 1 {
				t.Fatalf("the offer whose answer was signed: %d answers in %d frames, dropped %v, %v", answers, len(r.out.Send), r.out.Dropped, r.err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the Receive that waited for the answer's signer did not return once released")
		}
		drv.ch.rekeyMu.Lock()
		kept := drv.ch.inband
		drv.ch.rekeyMu.Unlock()
		if kept == nil || stepOutstanding(drv) || !resp.l.Status().Up {
			t.Fatalf("after the answer: a candidate kept %v, a step outstanding %v, %s", kept != nil, stepOutstanding(drv), statusString(resp.l.Status()))
		}
	})
	gate, _, drv, done := answerSignerHeld(t, true)
	gate.holdAnswers.Store(false)
	close(gate.release)
	var r answerResult
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Receive that waited for the answer's signer did not return")
	}
	if r.err != nil || !errors.Is(r.out.Dropped, ErrNoChannel) || len(r.out.Send) != 0 || len(r.out.Events) != 0 {
		t.Fatalf("the offer of a channel replaced while its answer was signed: dropped %v, %d frames, events %v, %v",
			r.out.Dropped, len(r.out.Send), r.out.Events, r.err)
	}
	drv.mu.Lock()
	step := drv.op
	drv.mu.Unlock()
	drv.ch.rekeyMu.Lock()
	kept, answering := drv.ch.inband, drv.ch.answering
	drv.ch.rekeyMu.Unlock()
	if step != nil || kept != nil || answering != nil {
		t.Fatalf("the retired Driver: a step outstanding %v, a candidate kept %v, an answer being made %v",
			step != nil, kept != nil, answering != nil)
	}
}

// A record that the end which adopts last sealed on the channel in use
// after the other end had moved, between the echo and the ready, opens on
// the channel the other end keeps for receiving, and one held back past that
// channel's time is refused.
func TestLinkRetiredChannelTakesWhatCrossedTheReplacement(t *testing.T) {
	n := inbandSim(t, nil)
	n.delayToA, n.delayToB = 300*time.Millisecond, 300*time.Millisecond
	low, high := n.lower()
	old := low.l.Status().Tag
	n.rebuild(low)
	for i := 0; high.l.Status().Tag == old; i++ {
		if i > 200 {
			t.Fatal("the higher end did not adopt the new channel")
		}
		n.run(50 * time.Millisecond)
	}
	if low.l.Status().Tag != old {
		t.Fatal("the lower end adopted before the higher one")
	}
	crossing, err := low.l.Seal([]byte("crossed the replacement"))
	if err != nil {
		t.Fatal(err)
	}
	held, err := low.l.Seal([]byte("held back past the time"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(low, pathRecord, crossing)
	n.run(time.Second)
	if !slices.Contains(high.delivered, "crossed the replacement") || low.l.Status().Tag == old {
		t.Fatalf("the record sealed between the echo and the ready: delivered %v, %s", high.delivered, n.describe())
	}
	n.run(linkTimeout)
	out := n.receive(high, held)
	if out.Delivered || !errors.Is(out.Dropped, ErrNoChannel) {
		t.Fatalf("a record past the retired channel's time: delivered %v, dropped %v", out.Delivered, out.Dropped)
	}
}

// A Tick or a Receive whose channel is replaced, given up or destroyed with
// the Link while its signer is called without the lock gives out none of
// what the signer signed: the record the Receive opened is delivered, as it
// was taken before the signer was called, the call changes nothing of what
// the call made meanwhile left, and after Zero it returns ErrClosed with an
// empty output.
func TestLinkStaleOutputOfAChannelReplacedOrGivenUp(t *testing.T) {
	const replaced, givenUp, zeroed = "replaced", "given up", "zeroed"
	for _, c := range []struct {
		receive bool
		how     string
	}{
		{false, replaced}, {false, givenUp}, {false, zeroed},
		{true, replaced}, {true, givenUp}, {true, zeroed},
	} {
		name := "Tick, " + c.how
		if c.receive {
			name = "Receive, " + c.how
		}
		t.Run(name, func(t *testing.T) {
			gate := newSignerGate()
			n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
			initiator, responder := n.initiatorOf()
			cand := newCandidate(t, n, initiator)
			old := initiator.l.Status().Tag
			drv := driverOf(initiator)
			now := n.now
			var between LinkOutput
			ran := afterSigner(t, func() {
				switch c.how {
				case replaced:
					between = quietly(initiator.l, func() { initiator.l.adopt(now, cand) })
				case givenUp:
					between = quietly(initiator.l, func() { initiator.l.lost(now) })
				default:
					initiator.l.Zero()
				}
			})
			var out LinkOutput
			var err error
			if c.receive {
				frame, sealErr := responder.l.Seal([]byte("opened on the channel that went"))
				if sealErr != nil {
					t.Fatal(sealErr)
				}
				out, err = initiator.l.Receive(now, frame)
			} else {
				if _, sealErr := initiator.l.Seal([]byte("makes a rekey due")); sealErr != nil {
					t.Fatal(sealErr)
				}
				out, err = initiator.l.Tick(now)
			}
			if !ran() {
				t.Fatal("the call had no signer called")
			}
			drv.mu.Lock()
			step := drv.op
			drv.mu.Unlock()
			drv.ch.rekeyMu.Lock()
			offer := drv.ch.offer
			drv.ch.rekeyMu.Unlock()
			if step != nil || offer != nil {
				t.Fatalf("the Driver of the channel that went: a step outstanding %v, an offer held %v", step != nil, offer != nil)
			}
			if c.how == zeroed {
				if !errors.Is(err, ErrClosed) || out.Delivered || len(out.Send) != 0 || len(out.Events) != 0 {
					t.Fatalf("after Zero: %v, delivered %v, %d frames, events %v; want ErrClosed and an empty output", err, out.Delivered, len(out.Send), out.Events)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.receive && (!out.Delivered || out.OpenedAt.Tag != old) {
				t.Fatalf("the record: delivered %v at %v, dropped %v", out.Delivered, out.OpenedAt.Tag, out.Dropped)
			}
			for _, f := range out.Send {
				if bytes.Equal(f[:ChannelTagSize], old[:]) {
					t.Fatalf("a frame of the channel that went was given out: kind %#x", f[ChannelTagSize])
				}
			}
			// The change made meanwhile stands in for a call that returned
			// and so reported it: the test took its reports off the Link's
			// queue (quietly). The call that waited reports none of them a
			// second time, and undoes nothing of the change.
			for _, event := range []LinkEvent{LinkReplaced, LinkDown, LinkInbandRekeyAborted} {
				if slices.Contains(out.Events, event) {
					t.Fatalf("the call that waited reports %v, which was reported already: %v", event, between.Events)
				}
			}
			s := initiator.l.Status()
			if s.Tag == old || s.Up != (c.how == replaced) || (c.how == replaced && s.Tag != cand.tag) || (c.how == givenUp && !s.Seeking) {
				t.Fatalf("after the call: %s", statusString(s))
			}
		})
	}
}

// The higher end's identity check stops at the longest duration and comes
// at least a nanosecond after the lower end's.
func TestLinkIdentityWaitSaturates(t *testing.T) {
	for _, c := range []struct {
		every       time.Duration
		lower, want time.Duration
	}{
		{1, 1, 2},
		{2, 2, 3},
		{3, 3, 4},
		{4, 4, 5},
		{time.Hour, time.Hour, 75 * time.Minute},
		{math.MaxInt64 - 5, math.MaxInt64 - 5, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
	} {
		if got := identityWait(c.every, true); got != c.lower {
			t.Errorf("identityWait(%v, lower) = %v, want %v", c.every, got, c.lower)
		}
		if got := identityWait(c.every, false); got != c.want {
			t.Errorf("identityWait(%v, higher) = %v, want %v", c.every, got, c.want)
		}
	}
	n := inbandSim(t, func(o LinkOptions) LinkOptions {
		o.IdentityInterval = math.MaxInt64 - 5
		return o
	})
	low, high := n.lower()
	if !identityDueOf(high).After(identityDueOf(low)) {
		t.Fatalf("with an interval near the longest the higher end is due at %v and the lower at %v", identityDueOf(high), identityDueOf(low))
	}
}

// While a new-channel handshake of the lower end's is under way at the
// higher end, the higher end's identity check asks for nothing: the
// handshake that is under way replaces the channel.
func TestLinkIdentityFallbackLeavesItToThePeer(t *testing.T) {
	n := inbandSim(t, nil)
	low, high := n.lower()
	due := identityDueOf(high)
	asked := len(high.asked)
	// The lower end's application answers its request only four seconds
	// before the higher end's check, over a path that takes three seconds
	// each way: the lower end's handshake is a candidate at the higher end
	// when its check comes, and is adopted after it.
	answering := false
	n.answers = func(e *simEnd) bool { return e != low || answering }
	n.run(due.Add(-4 * time.Second).Sub(n.now))
	if !low.l.Status().Seeking {
		t.Fatalf("the lower end's identity check has not begun: %s", statusString(low.l.Status()))
	}
	n.delayToA, n.delayToB = 3*time.Second, 3*time.Second
	answering = true
	// The application starts the request step over, and answers the
	// request the next Tick makes, at once.
	n.resetBackoff(low)
	n.run(20 * time.Second)
	if len(high.asked) != asked {
		t.Fatalf("the higher end asked at %v while the lower end's handshake was under way", high.asked[asked:])
	}
	n.settleWithin("the lower end's handshake", 15*linkTimeout)
	if len(high.asked) != asked || high.count(LinkReplaced) != 1 {
		t.Fatalf("the higher end: requests %v, events %v", high.asked[asked:], high.events)
	}
}

// A rekey that completes ends a seek only the key age limit began even with
// an attempt of that seek in flight: the attempt is left to end, and where it
// fails the Link does not seek again.
func TestLinkKeyAgeSeekEndsWithAnAttemptInFlight(t *testing.T) {
	n := newLinkSim(t)
	signWith(n, func(o LinkOptions) LinkOptions {
		o.IdentityInterval, o.MaxKeyAge, o.Driver.RekeyAfterRecords = -1, -1, 1
		if bytes.Compare(o.Local[:], o.Peer[:]) < 0 {
			o.MaxKeyAge = 30 * time.Minute
		}
		return o
	})
	n.start()
	n.settleWithin("first channel", linkTimeout)
	low, high := n.lower()
	// No handshake gets through: the attempt of the lower end's seek stays
	// in flight until it ends.
	n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind == pathHandshake, 0 }
	n.run(31 * time.Minute)
	if !keyAgedOf(low) || !low.l.Status().Seeking {
		t.Fatalf("the lower end past its limit: aged %v, %s", keyAgedOf(low), statusString(low.l.Status()))
	}
	for i := 0; !low.l.Status().Attempt; i++ {
		if i > 100 {
			t.Fatal("the lower end started no attempt")
		}
		n.run(linkResend)
	}
	// The higher end seals, and the in-band rekey that record makes due
	// completes at both ends.
	completed := low.count(LinkInbandRekeyCompleted)
	frame, err := high.l.Seal([]byte("makes a rekey due"))
	if err != nil {
		t.Fatal(err)
	}
	n.send(high, pathRecord, frame)
	n.run(linkResend)
	if low.count(LinkInbandRekeyCompleted) == completed {
		t.Fatalf("no in-band rekey completed: events %v", low.events)
	}
	asked := len(low.asked)
	if s := low.l.Status(); s.Seeking || !s.Attempt || keyAgedOf(low) {
		t.Fatalf("after the rekey: %s", statusString(s))
	}
	n.run(linkTimeout + linkResend)
	if s := low.l.Status(); s.Seeking || s.Attempt || len(low.asked) != asked {
		t.Fatalf("after the attempt ended: %s, requests %v", statusString(s), low.asked[asked:])
	}
}

// An in-band frame for the Link's answered attempt, at a Link without a
// Signer, is refused as a Link without in-band rekeys refuses it: as a frame
// of a kind it does not know.
func TestLinkWithoutSignerRefusesInbandFramesForTheAttempt(t *testing.T) {
	n := upLinkSim(t)
	low, _, tag, _ := answeredAttempt(t, n)
	frame := make([]byte, ChannelTagSize+inbandDriverFrameSize)
	copy(frame, tag[:])
	frame[ChannelTagSize] = frameInbandOffer
	out, err := low.l.Receive(n.now, frame)
	if err != nil || out.Dropped == nil || !strings.Contains(out.Dropped.Error(), "unknown frame kind") {
		t.Fatalf("an in-band frame for the attempt: %v, %v", out.Dropped, err)
	}
}

// A record of application data that the peer seals in place of the answer
// that begins the channel of the Link's attempt starts no in-band rekey and
// has no signer called, so that nothing waits for one with the lock held:
// Seal and Zero go on.
func TestLinkRecordInPlaceOfTheAnswerCallsNoSigner(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, high := n.lower()
	n.fate = func(f *simFrame) (bool, time.Duration) { return f.kind == pathHandshake, 0 }
	n.rebuild(low)
	n.run(linkResend / 2)
	var base linkBase
	var tag ChannelTag
	withLock(low.l, func() {
		a := low.l.attempt
		if a == nil {
			t.Fatal("the lower end started no attempt")
		}
		base = linkBase{key: a.base.key, role: ake.RoleResponder, binding: a.base.binding}
		tag = a.tag
	})
	salt := bytes.Repeat([]byte{0x3c}, linkSaltSize)
	responder, err := high.l.saltedDriver(&base, salt)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := responder.Seal([]byte("data in place of the answer"))
	responder.Zero()
	if err != nil {
		t.Fatal(err)
	}
	frame := append(append(append(tag[:len(tag):len(tag)], frameAnswer), salt...), wire[1:]...)
	gate.hold.Store(true)
	returnsWithin(t, "Receive", func() {
		out, err := low.l.Receive(n.now, frame)
		if err != nil || out.Delivered || out.Dropped == nil {
			t.Errorf("the record in place of the answer: delivered %v, dropped %v, %v", out.Delivered, out.Dropped, err)
		}
	})
	select {
	case <-gate.entered:
		t.Fatal("a record in place of the answer had the signer called")
	default:
	}
	returnsWithin(t, "Seal", func() { _, _ = low.l.Seal([]byte("beside")) })
	returnsWithin(t, "Zero", low.l.Zero)
}

// A Link calls its signer's Public once, in NewLink, and never again: the
// channels it builds, as a handshake of either end is taken and an answer
// opens, use what NewLink made of it.
func TestLinkCallsPublicOnce(t *testing.T) {
	var publics atomic.Int64
	n := gatedSim(t, newSignerGate(), &publics, nil)
	if got := publics.Load(); got != 2 {
		t.Fatalf("the two Links called Public %d times, want once each", got)
	}
	low, _ := n.lower()
	for i := range 2 {
		n.rebuild(low)
		n.settleWithin(fmt.Sprintf("replacement %d", i+1), 15*linkTimeout)
	}
	n.exchange("after two replacements")
	if got := publics.Load(); got != 2 {
		t.Fatalf("Public was called %d times after NewLink", got-2)
	}
}

// heldBackOffer has the initiator of n start an in-band rekey whose offer
// does not reach the responder, and returns that offer's frame.
func heldBackOffer(t *testing.T, n *linkSim, ini *simEnd) []byte {
	t.Helper()
	var offer []byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if f.from == ini && isInband(f) {
			if offer == nil {
				offer = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	n.run(linkResend / 2)
	if offer == nil {
		t.Fatalf("no in-band offer: %s", n.describe())
	}
	return offer
}

// lockProbe returns what a callingError calls for the Link of e and the
// Driver of its channel: it counts the calls, and those made while the
// Link's lock or the Driver's is held, and where neither is held it calls
// the Link and the Driver, as a signer's error that reports their state in
// its text would.
func lockProbe(e *simEnd, drv *Driver) (called func(), calls, held *int) {
	calls, held = new(int), new(int)
	return func() {
		*calls++
		if !e.l.mu.TryLock() {
			*held++
			return
		}
		e.l.mu.Unlock()
		if !drv.mu.TryLock() {
			*held++
			return
		}
		drv.mu.Unlock()
		e.l.Status()
		drv.Wake()
	}, calls, held
}

// A Link calls no method of an error its signer returned while it holds its
// lock, or its Driver's: the error is read once, when the signer returns,
// and an error whose Error, Is and Unwrap call the Link and the Driver holds
// nothing up. The offer's attempt is aborted, the offer answered with a
// failed signature is dropped with the signer's error, and both calls return.
func TestLinkCallsNoMethodOfTheSignersErrorUnderItsLock(t *testing.T) {
	t.Run("the offer's signer", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		ini, _ := n.initiatorOf()
		called, calls, held := lockProbe(ini, driverOf(ini))
		if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		gate.failure.Store(&callingError{called: called})
		var out LinkOutput
		var err error
		returnsWithin(t, "Tick", func() { out, err = ini.l.Tick(n.now) })
		if err != nil || eventCount(out.Events, LinkInbandRekeyAborted) != 1 || hasInbandFrame(out.Send) {
			t.Fatalf("the Tick whose signer failed: %v, events %v", err, out.Events)
		}
		if *calls == 0 || *held != 0 {
			t.Fatalf("the signer's error had %d calls of its methods, %d of them with a lock of the Link's held", *calls, *held)
		}
	})
	t.Run("the answer's signer", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		ini, resp := n.initiatorOf()
		offer := heldBackOffer(t, n, ini)
		called, calls, held := lockProbe(resp, driverOf(resp))
		gate.failure.Store(&callingError{called: called})
		var out LinkOutput
		var err error
		returnsWithin(t, "Receive", func() { out, err = resp.l.Receive(n.now, offer) })
		if err != nil || out.Dropped == nil || len(out.Send) != 0 {
			t.Fatalf("the offer whose answer's signer failed: dropped %v, %d frames, %v", out.Dropped, len(out.Send), err)
		}
		if *calls == 0 || *held != 0 {
			t.Fatalf("the signer's error had %d calls of its methods, %d of them with a lock of the Link's held", *calls, *held)
		}
		// The caller, which holds no lock, finds the signer's error in what
		// the Link reports, with the text it had when the signer returned.
		var signers *callingError
		if !errors.Is(out.Dropped, errInbandSigner) || !errors.As(out.Dropped, &signers) || !strings.Contains(out.Dropped.Error(), "the signer's error calls back") {
			t.Fatalf("the Link reports %v, want the signer's error", out.Dropped)
		}
	})
}

// On a Link, an answer whose step expired while it was signed is not kept:
// the responder takes a rekey handshake with a later deadline while the
// answer's signer waits, a Tick finds the step's timeout passed, and the
// signer then returns a valid signature. The Driver destroys the answer's
// reservation with the next epoch it holds, keeps no in-band candidate and
// sends nothing; the handshake's candidate stays.
func TestLinkExpiredAnswerIsNotKept(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	ini, resp := n.initiatorOf()
	tag := resp.l.Status().Tag
	offer := heldBackOffer(t, n, ini)
	drv := driverOf(resp)
	now := n.now
	gate.holdAnswers.Store(true)
	gate.stubborn.Store(true)
	done := make(chan answerResult, 1)
	go func() {
		out, err := resp.l.Receive(now, offer)
		done <- answerResult{out, err}
	}()
	waitEntered(t, gate)
	session, h := newLinkHandshake(t, ini.party, resp.party, PurposeRekey, tag, ini.l.optDigest)
	session.Zero()
	pending, err := h.accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, consumed, err := resp.l.AcceptHandshake(now.Add(5*time.Second), pending, h.digest, h.nonce, h.ciphertext); !consumed || err != nil {
		t.Fatalf("the rekey handshake: %v, %v", consumed, err)
	}
	if _, err := resp.l.Tick(now.Add(linkTimeout)); err != nil {
		t.Fatal(err)
	}
	drv.mu.Lock()
	expired := drv.op != nil && drv.op.expired
	drv.mu.Unlock()
	drv.ch.rekeyMu.Lock()
	answering := drv.ch.answering
	drv.ch.rekeyMu.Unlock()
	if !expired || answering == nil || candidatesOf(drv.ch) != 1 {
		t.Fatalf("after the Tick at the step's timeout: the step expired %v, an answer being made %v, %d handshake candidates",
			expired, answering != nil, candidatesOf(drv.ch))
	}
	close(gate.release)
	var r answerResult
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Receive that waited for the answer's signer did not return")
	}
	if r.err != nil || !errors.Is(r.out.Dropped, errInbandWithheld) || len(r.out.Send) != 0 || len(r.out.Events) != 0 {
		t.Fatalf("the offer whose answer's step expired: dropped %v, %d frames, events %v, %v", r.out.Dropped, len(r.out.Send), r.out.Events, r.err)
	}
	drv.mu.Lock()
	withheld := drv.answerWithheld
	drv.mu.Unlock()
	drv.ch.rekeyMu.Lock()
	kept, answering := drv.ch.inband, drv.ch.answering
	drv.ch.rekeyMu.Unlock()
	if kept != nil || answering != nil || withheld || stepOutstanding(drv) || candidatesOf(drv.ch) != 1 {
		t.Fatalf("after the expired answer: a candidate kept %v, an answer being made %v, withheld %v, a step outstanding %v, %d handshake candidates",
			kept != nil, answering != nil, withheld, stepOutstanding(drv), candidatesOf(drv.ch))
	}
}

// A Receive whose record adopted the Link's attempt, and so made a ready or
// an echo for the new channel, gives out none of those frames where the
// channel is given up while the call's signer runs: the record is delivered,
// and no frame of the channel the Link has left is sent. What gave the
// channel up returned no output, so the call that waited reports both
// changes when it returns, in the order they were made: the adoption it made
// before it waited, then the end of the channel.
func TestLinkFramesOfAChannelGivenUpMeanwhileAreNotSent(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, high, tag, _ := answeredAttempt(t, n)
	n.fate = nil
	frame, err := high.l.Seal([]byte("adopts the attempt"))
	if err != nil {
		t.Fatal(err)
	}
	now := n.now
	queued := 0
	ran := afterSigner(t, func() {
		withLock(low.l, func() {
			if low.l.current != nil && low.l.current.tag == tag && low.l.confirming {
				queued++
			}
			low.l.lost(now)
		})
	})
	out, err := low.l.Receive(now, frame)
	if err != nil || !ran() || queued != 1 {
		t.Fatalf("Receive: %v; the signer was called %v, the adopted channel was being confirmed %v", err, ran(), queued == 1)
	}
	if !out.Delivered || string(out.Plaintext) != "adopts the attempt" {
		t.Fatalf("the record that adopted: delivered %v, dropped %v", out.Delivered, out.Dropped)
	}
	for _, f := range out.Send {
		if bytes.Equal(f[:ChannelTagSize], tag[:]) {
			t.Fatalf("a frame of the channel given up while the signer ran was given out: kind %#x of %d frames", f[ChannelTagSize], len(out.Send))
		}
	}
	if s := low.l.Status(); s.Up || !s.Seeking {
		t.Fatalf("after the call: %s", statusString(s))
	}
	if !slices.Equal(out.Events, []LinkEvent{LinkReplaced, LinkDown}) {
		t.Fatalf("the call that waited reports %v, want the adoption and then the end of the channel", out.Events)
	}
}

// recovered runs f and returns what it panicked with, or nil.
func recovered(f func()) (panicked any) {
	defer func() { panicked = recover() }()
	f()
	return nil
}

// A signer's panic that the application recovers loses no report: the events
// the call had taken before its signer was called, the loss that is not
// known and the abort of a rekey from a handshake, are given out by the next
// call that returns an output, once, and Wake says a Tick is due.
func TestLinkSignerPanicLosesNoReport(t *testing.T) {
	t.Run("a Tick that reports an unknown loss", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		ini, _ := n.initiatorOf()
		drv := driverOf(ini)
		now := n.now
		drv.mu.Lock()
		drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
		drv.mu.Unlock()
		if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		gate.panics.Store(true)
		if p := recovered(func() { _, _ = ini.l.Tick(now) }); p == nil {
			t.Fatal("the signer's panic did not end the Tick")
		}
		gate.panics.Store(false)
		if stepOutstanding(drv) {
			t.Fatal("the step whose signer panicked is still outstanding")
		}
		// Due at once: the latest time given, which is no time before the
		// zero time.
		if wake := ini.l.Wake(); !wake.Equal(now) || wake.Before(time.Time{}) {
			t.Fatalf("with a report that no output has given out, Wake is %v, want the latest time given, %v", wake, now)
		}
		out, err := ini.l.Tick(now)
		if err != nil || eventCount(out.Events, LinkLossUnknown) != 1 {
			t.Fatalf("the Tick after the panic: %v, events %v; want the unknown loss once", err, out.Events)
		}
		if out, err = ini.l.Tick(now); err != nil || eventCount(out.Events, LinkLossUnknown) != 0 {
			t.Fatalf("the second Tick after the panic: %v, events %v", err, out.Events)
		}
	})
	t.Run("the second run of the timers after a rekey from a handshake aborted", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		ini, resp := n.initiatorOf()
		tag := ini.l.Status().Tag
		now := n.now
		session, _ := newLinkHandshake(t, ini.party, resp.party, PurposeRekey, tag, ini.l.optDigest)
		if _, err := ini.l.StartRekey(now, session, tag, []byte("never arrives")); err != nil {
			session.Zero()
			t.Fatal(err)
		}
		if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		at := now.Add(linkTimeout)
		gate.panics.Store(true)
		if p := recovered(func() { _, _ = ini.l.Tick(at) }); p == nil {
			t.Fatal("the signer's panic did not end the Tick")
		}
		gate.panics.Store(false)
		out, err := ini.l.Receive(at, []byte{1})
		if err != nil || eventCount(out.Events, LinkRekeyAborted) != 1 {
			t.Fatalf("the Receive after the panic: %v, events %v; want the rekey's abort once", err, out.Events)
		}
		if out, err = ini.l.Tick(at); err != nil || eventCount(out.Events, LinkRekeyAborted) != 0 {
			t.Fatalf("the Tick after that: %v, events %v", err, out.Events)
		}
	})
}

// lossUnknownKept has the initiator of a new simulation with gated signers
// take the report that a loss is not known in a Tick whose signer panics, so
// that the Link keeps that report for the next call. It returns the
// simulation, the initiator and the time of that Tick.
func lossUnknownKept(t *testing.T) (*linkSim, *simEnd, time.Time) {
	t.Helper()
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	ini, _ := n.initiatorOf()
	drv := driverOf(ini)
	now := n.now
	drv.mu.Lock()
	drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
	drv.mu.Unlock()
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	gate.panics.Store(true)
	if p := recovered(func() { _, _ = ini.l.Tick(now) }); p == nil {
		t.Fatal("the signer's panic did not end the Tick")
	}
	gate.panics.Store(false)
	return n, ini, now
}

// Every call that returns an output gives out the reports the Link keeps
// from a call its signer's panic ended, before its own, and the next call
// has none of them: a kept report does not wait for a Tick behind the report
// of something that happened later. A rekey from a handshake started after a
// kept abort has that abort first in its own output.
func TestLinkEveryCallGivesOutKeptReports(t *testing.T) {
	for name, call := range map[string]func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error){
		"ResetBackoff":   func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.ResetBackoff(at) },
		"Rebuild":        func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.Rebuild(at) },
		"CannotInitiate": func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.CannotInitiate(at) },
		"Probe":          func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.Probe(at) },
		"ReceiveHint":    func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.ReceiveHint(at) },
		"StartChannel": func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) {
			// The Link seeks, with its request due, so that a start is
			// accepted; nothing is reported for that.
			withLock(e.l, func() { e.l.seek(at) })
			session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			out, err := e.l.StartChannel(at, session, []byte("a handshake"))
			if err != nil {
				session.Zero()
			} else if len(out.SendHandshake) != 1 {
				t.Errorf("StartChannel returned %d handshakes to send", len(out.SendHandshake))
			}
			return out, err
		},
		"OfferHandshake": func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) {
			return e.l.OfferHandshake(at, ake.InitialMessageDigest{1}, nil, nil)
		},
		"AcceptHandshake": func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) {
			session, h := newLinkHandshake(t, e.peer.party, e.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
			session.Zero()
			pending, err := h.accept()
			if err != nil {
				t.Fatal(err)
			}
			out, consumed, err := e.l.AcceptHandshake(at, pending, h.digest, h.nonce, h.ciphertext)
			if !consumed {
				t.Fatalf("AcceptHandshake: %v", err)
			}
			return out, err
		},
		"Receive": func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.Receive(at, []byte{1}) },
		"Tick":    func(t *testing.T, e *simEnd, at time.Time) (LinkOutput, error) { return e.l.Tick(at) },
	} {
		t.Run(name, func(t *testing.T) {
			_, e, at := lossUnknownKept(t)
			out, err := call(t, e, at)
			if err != nil || len(out.Events) == 0 || out.Events[0] != LinkLossUnknown || eventCount(out.Events, LinkLossUnknown) != 1 {
				t.Fatalf("%s after the panic: %v, events %v; want the kept report first, once", name, err, out.Events)
			}
			if next, err := e.l.Tick(at); err != nil || eventCount(next.Events, LinkLossUnknown) != 0 {
				t.Fatalf("the Tick after %s: %v, events %v", name, err, next.Events)
			}
			if wake := e.l.Wake(); !wake.IsZero() && !wake.After(at) {
				t.Fatalf("with nothing left to report, after a Tick, Wake is still %v", wake)
			}
		})
	}
	t.Run("StartRekey after a kept abort", func(t *testing.T) {
		gate := newSignerGate()
		n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
		ini, resp := n.initiatorOf()
		tag := ini.l.Status().Tag
		now := n.now
		start := func(at time.Time) (LinkOutput, error) {
			session, _ := newLinkHandshake(t, ini.party, resp.party, PurposeRekey, tag, ini.l.optDigest)
			out, err := ini.l.StartRekey(at, session, tag, []byte("never arrives"))
			if err != nil {
				session.Zero()
			}
			return out, err
		}
		if _, err := start(now); err != nil {
			t.Fatal(err)
		}
		if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
			t.Fatal(err)
		}
		at := now.Add(linkTimeout)
		gate.panics.Store(true)
		if p := recovered(func() { _, _ = ini.l.Tick(at) }); p == nil {
			t.Fatal("the signer's panic did not end the Tick")
		}
		gate.panics.Store(false)
		// The next rekey from a handshake: its start comes after the abort of
		// the one before.
		out, err := start(at)
		if err != nil || len(out.Events) != 1 || out.Events[0] != LinkRekeyAborted || len(out.Send) == 0 || len(out.SendHandshake) != 1 {
			t.Fatalf("the rekey started after the panic: %v, events %v, %d frames, %d handshakes; want the kept abort and the rekey's start",
				err, out.Events, len(out.Send), len(out.SendHandshake))
		}
		if next, err := ini.l.Tick(at); err != nil || eventCount(next.Events, LinkRekeyAborted) != 0 {
			t.Fatalf("the Tick after that: %v, events %v", err, next.Events)
		}
	})
}

// The reports of three calls that overlap and whose signers all panic are
// given out in the order in which the changes were made, whichever signer
// panics first: a Tick takes the report of an unknown loss and waits for its
// signer; meanwhile a Receive adopts another channel, and its signer panics
// at once; then a Tick on the adopted channel takes another unknown loss,
// and its signer panics; and the first Tick's signer panics last. The next
// call that returns an output reports the three changes in that order, and
// the one after it nothing.
func TestLinkReportsOfOverlappingPanicsComeInOrder(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, _ := n.lower()
	// The lower end starts the channel in use, so that its Driver starts the
	// in-band rekeys.
	n.rebuild(low)
	n.settleWithin("the lower end's channel", 15*linkTimeout)
	if !low.l.Status().Initiator {
		t.Fatalf("the lower end did not start the channel in use: %s", statusString(low.l.Status()))
	}
	low, high, _, _ := answeredAttempt(t, n)
	n.fate = nil
	adopting, err := high.l.Seal([]byte("adopts the attempt"))
	if err != nil {
		t.Fatal(err)
	}
	drv := driverOf(low)
	now := n.now
	drv.mu.Lock()
	drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
	drv.mu.Unlock()
	if _, err := low.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	gate.hold.Store(true)
	gate.stubborn.Store(true)
	first := make(chan any, 1)
	go func() { first <- recovered(func() { _, _ = low.l.Tick(now) }) }()
	waitEntered(t, gate)
	// The second call's signer panics while the first one's still waits.
	gate.hold.Store(false)
	gate.panics.Store(true)
	if p := recovered(func() { _, _ = low.l.Receive(now, adopting) }); p == nil {
		t.Fatal("the signer's panic did not end the Receive that adopted")
	}
	var queued []LinkEvent
	withLock(low.l, func() { queued = slices.Clone(low.l.pending.events) })
	if want := []LinkEvent{LinkLossUnknown, LinkReplaced}; !slices.Equal(queued, want) {
		t.Fatalf("after the second call's panic the Link has %v to report, want %v", queued, want)
	}
	// A third call, on the channel just adopted, whose signer panics too:
	// that channel's Driver, its attempt ended and an interval gone by, has
	// an unknown loss to report and an in-band rekey due.
	second := driverOf(low)
	if out, err := second.Tick(now.Add(linkTimeout)); err != nil || out.Event != DriverInbandRekeyAborted {
		t.Fatalf("the adopted channel's Driver at its attempt's timeout: event %v, %v", out.Event, err)
	}
	late := now.Add(linkTimeout).Add(second.interval)
	second.mu.Lock()
	second.openerPending, second.unknownRaised, second.openerDeadline = true, false, late
	second.mu.Unlock()
	if p := recovered(func() { _, _ = low.l.Tick(late) }); p == nil {
		t.Fatal("the signer's panic did not end the Tick on the adopted channel")
	}
	if wake := low.l.Wake(); !wake.Equal(late) {
		t.Fatalf("with reports that no output has given out, Wake is %v, want the latest time given, %v", wake, late)
	}
	// The first call's signer panics last.
	close(gate.release)
	select {
	case p := <-first:
		if p == nil {
			t.Fatal("the signer's panic did not end the Tick")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the Tick that waited for its signer did not return")
	}
	gate.panics.Store(false)
	out, err := low.l.ResetBackoff(late)
	if err != nil {
		t.Fatal(err)
	}
	if want := []LinkEvent{LinkLossUnknown, LinkReplaced, LinkLossUnknown}; !slices.Equal(out.Events, want) {
		t.Fatalf("after three calls ended by their signers' panics the next output reports %v, want %v, the changes in the order they were made", out.Events, want)
	}
	if next, err := low.l.ResetBackoff(late); err != nil || len(next.Events) != 0 || next.Lost != 0 {
		t.Fatalf("the call after that: %v, lost %d, events %v", err, next.Lost, next.Events)
	}
}

// A call that waited for its signer reports, in the output it makes after
// the wait, also what other calls changed meanwhile and no output has
// reported, in the order of the changes: a Tick takes the report of an
// unknown loss, which its channel's Driver makes once, and waits; a Receive
// adopts another channel and is ended by its signer's panic; the Tick's
// signer then signs, for a channel that was replaced, and the Tick reports
// the unknown loss and then the replacement, and gives out no frame of the
// channel it began on.
func TestLinkWaitingCallReportsWhatChangedMeanwhile(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, _ := n.lower()
	n.rebuild(low)
	n.settleWithin("the lower end's channel", 15*linkTimeout)
	low, high, _, _ := answeredAttempt(t, n)
	n.fate = nil
	adopting, err := high.l.Seal([]byte("adopts the attempt"))
	if err != nil {
		t.Fatal(err)
	}
	drv := driverOf(low)
	now := n.now
	drv.mu.Lock()
	drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
	drv.mu.Unlock()
	if _, err := low.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	gate.hold.Store(true)
	gate.stubborn.Store(true)
	type result struct {
		out LinkOutput
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := low.l.Tick(now)
		done <- result{out, err}
	}()
	waitEntered(t, gate)
	gate.hold.Store(false)
	gate.panics.Store(true)
	if p := recovered(func() { _, _ = low.l.Receive(now, adopting) }); p == nil {
		t.Fatal("the signer's panic did not end the Receive that adopted")
	}
	gate.panics.Store(false)
	close(gate.release)
	var r result
	select {
	case r = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Tick that waited for its signer did not return")
	}
	if want := []LinkEvent{LinkLossUnknown, LinkReplaced}; r.err != nil || !slices.Equal(r.out.Events, want) {
		t.Fatalf("the Tick that waited returned %v, events %v; want %v", r.err, r.out.Events, want)
	}
	if hasInbandFrame(r.out.Send) {
		t.Fatal("the Tick gave out the offer of the channel replaced meanwhile")
	}
	drv.mu.Lock()
	raised := drv.unknownRaised
	drv.mu.Unlock()
	if !raised {
		t.Fatal("the Driver of the channel the Tick began on did not make the report")
	}
	if wake := low.l.Wake(); !wake.IsZero() && !wake.After(now) {
		t.Fatalf("after the Tick, with nothing left to report, Wake is %v", wake)
	}
}

// An offer that its signer has signed is not sent where its channel was
// replaced between the signer's return and the Link's lock: a Tick takes the
// report of an unknown loss and has its offer signed; right after the signer
// returns the signature, a Receive adopts another channel and is ended by
// its own signer's panic. The Tick reports the unknown loss and then the
// replacement, each once, and gives out no frame of any kind of the channel
// it began on.
func TestLinkSignedOfferOfAChannelReplacedMeanwhileIsNotSent(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	low, _ := n.lower()
	n.rebuild(low)
	n.settleWithin("the lower end's channel", 15*linkTimeout)
	low, high, tag, _ := answeredAttempt(t, n)
	n.fate = nil
	old := low.l.Status().Tag
	adopting, err := high.l.Seal([]byte("adopts the attempt"))
	if err != nil {
		t.Fatal(err)
	}
	drv := driverOf(low)
	now := n.now
	drv.mu.Lock()
	drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
	drv.mu.Unlock()
	if _, err := low.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	var panicked any
	var signedFirst int64
	ran := afterSigner(t, func() {
		// The Tick's offer is signed. The Receive that adopts has its own
		// offer's signer panic, so that it returns no output.
		signedFirst = gate.signed.Load()
		gate.panics.Store(true)
		panicked = recovered(func() { _, _ = low.l.Receive(now, adopting) })
		gate.panics.Store(false)
	})
	out, err := low.l.Tick(now)
	if err != nil || !ran() || panicked == nil {
		t.Fatalf("Tick: %v; its signer returned %v, the Receive beside it was ended by a panic %v", err, ran(), panicked != nil)
	}
	// The Tick's signer returned a signature, and no other signer did: the
	// offer the Tick does not send was signed.
	if signedFirst != 1 || gate.signed.Load() != 1 {
		t.Fatalf("when the Tick's signer returned, the signers had returned %d signatures, and %d by the end; want 1 and 1", signedFirst, gate.signed.Load())
	}
	if s := low.l.Status(); s.Tag != tag {
		t.Fatalf("after the Tick: %s; want the attempt's channel in use", statusString(s))
	}
	if want := []LinkEvent{LinkLossUnknown, LinkReplaced}; !slices.Equal(out.Events, want) {
		t.Fatalf("the Tick whose channel was replaced after its offer was signed reports %v, want %v", out.Events, want)
	}
	for _, f := range out.Send {
		if bytes.Equal(f[:ChannelTagSize], old[:]) {
			t.Fatalf("a frame of the channel replaced meanwhile was given out: kind %#x of %d frames", f[ChannelTagSize], len(out.Send))
		}
	}
	drv.mu.Lock()
	step := drv.op
	drv.mu.Unlock()
	drv.ch.rekeyMu.Lock()
	offer := drv.ch.offer
	drv.ch.rekeyMu.Unlock()
	if step != nil || offer != nil {
		t.Fatalf("the Driver of the replaced channel: a step outstanding %v, an offer held %v", step != nil, offer != nil)
	}
	if next, err := low.l.ResetBackoff(now); err != nil || len(next.Events) != 0 || next.Lost != 0 {
		t.Fatalf("the output after the Tick's: events %v, lost %d, %v; want nothing reported twice", next.Events, next.Lost, err)
	}
}

// The Link itself discards what a finished step gives for a channel that is
// not the one in use when the step is finished, whatever that channel's
// Driver made of the step. Every way a Link takes a channel out of use keeps
// its Driver from installing the offer: a replacement retires the Driver,
// which withdraws the offer's reservation and expires the step, and giving
// the channel up closes the Driver, which releases the reservation without
// marking the step expired; either way the step can stay outstanding until
// its signer returns. So the test takes the channel out of use from inside,
// between the signer's return and the Link's lock, and leaves its Driver as
// it was: the Driver installs the signed offer and gives its frame, and the
// Tick sends none of it.
func TestLinkDiscardsTheFinishedStepOfAChannelNotInUse(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	ini, _ := n.initiatorOf()
	cand := newCandidate(t, n, ini)
	old := ini.l.Status().Tag
	drv := driverOf(ini)
	t.Cleanup(drv.Zero)
	now := n.now
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	ran := afterSigner(t, func() {
		withLock(ini.l, func() {
			// The candidate is put in use in place of the channel, whose
			// Driver is neither retired nor closed.
			ini.l.candidates = slices.DeleteFunc(ini.l.candidates, func(c *linkChannel) bool { return c == cand })
			ini.l.current = cand
		})
	})
	out, err := ini.l.Tick(now)
	if err != nil || !ran() || gate.signed.Load() != 1 {
		t.Fatalf("Tick: %v; its signer returned %v, signatures %d", err, ran(), gate.signed.Load())
	}
	// The Driver finished the step as if nothing had happened: it holds the
	// signed offer and waits for its answer.
	drv.mu.Lock()
	phase, frame, step := drv.phase, drv.offerFrame, drv.op
	drv.mu.Unlock()
	if phase != driverAwaitingAnswer || frame == nil || step != nil {
		t.Fatalf("the Driver of the channel taken out of use: phase %v, an offer to send %v, a step outstanding %v; want the offer installed",
			phase, frame != nil, step != nil)
	}
	for _, f := range out.Send {
		if bytes.Equal(f[:ChannelTagSize], old[:]) {
			t.Fatalf("the Tick gave out a frame of the channel taken out of use: kind %#x of %d frames", f[ChannelTagSize], len(out.Send))
		}
	}
	if hasInbandFrame(out.Send) || len(out.Events) != 0 {
		t.Fatalf("the Tick gave out an in-band frame %v, events %v; want neither", hasInbandFrame(out.Send), out.Events)
	}
}

// While a Link has reports that no output has given out, Wake is no time
// before the zero time: one nanosecond after the zero time while no call has
// given the Link a time after the zero time, also where it was given times
// before it, and the latest time given from then on, before the first Tick
// as after it. A call that returns only an error leaves the reports, the
// next call that makes an output gives them out, and Zero drops them.
func TestLinkWakeAndErrorsWhileReportsArePending(t *testing.T) {
	n := upLinkSim(t)
	opts := n.a.l.Options()
	l, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Zero)
	withLock(l, func() { l.report(LinkStalled) })
	if wake := l.Wake(); !wake.Equal(untickedWake) || wake.Before(time.Time{}) {
		t.Fatalf("with a report and no time given, Wake is %v, want %v", wake, untickedWake)
	}
	// Times before the zero time, and the zero time itself, are not times
	// after it: with only such times given, Wake stays one nanosecond after
	// the zero time.
	for _, early := range []time.Time{time.Time{}.Add(-time.Hour), time.Time{}.Add(-time.Nanosecond), {}} {
		if out, err := l.StartRekey(early, nil, ChannelTag{}, nil); !errors.Is(err, ake.ErrUsage) || !reflect.DeepEqual(out, LinkOutput{}) {
			t.Fatalf("StartRekey without a session at %v: %+v, %v", early, out, err)
		}
		if wake := l.Wake(); !wake.Equal(untickedWake) {
			t.Fatalf("with a report and only %v and earlier times given, Wake is %v, want %v", early, wake, untickedWake)
		}
	}
	// A call that returns only an error is given the time and reports
	// nothing.
	at := n.now
	out, err := l.StartRekey(at, nil, ChannelTag{}, nil)
	if !errors.Is(err, ake.ErrUsage) || !reflect.DeepEqual(out, LinkOutput{}) {
		t.Fatalf("StartRekey without a session: %+v, %v", out, err)
	}
	if wake := l.Wake(); !wake.Equal(at) {
		t.Fatalf("with a report, before the first Tick, Wake is %v, want the latest time given, %v", wake, at)
	}
	if out, err = l.Probe(at); !errors.Is(err, ErrNoChannel) || !reflect.DeepEqual(out, LinkOutput{}) {
		t.Fatalf("Probe without a channel: %+v, %v", out, err)
	}
	out, err = l.Tick(at)
	if err != nil || !slices.Equal(out.Events, []LinkEvent{LinkStalled}) {
		t.Fatalf("the first Tick: %v, events %v; want the report left for it", err, out.Events)
	}
	if wake := l.Wake(); wake.IsZero() || !wake.After(at) {
		t.Fatalf("after the Tick that gave the report out, Wake is %v", wake)
	}
	// A Link that has been ticked, and was given only times before the zero
	// time: whatever its Wake is with nothing to report, with a report that
	// no output has given out it is one nanosecond after the zero time.
	ticked, err := NewLink(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ticked.Zero)
	before := time.Time{}.Add(-time.Hour)
	if _, err := ticked.Tick(before); err != nil {
		t.Fatal(err)
	}
	if wake := ticked.Wake(); wake.Equal(untickedWake) {
		t.Fatalf("a Link ticked at %v with nothing to report: Wake is %v, the value of a Link not ticked", before, wake)
	}
	withLock(ticked, func() { ticked.report(LinkStalled) })
	if wake := ticked.Wake(); !wake.Equal(untickedWake) {
		t.Fatalf("a Link ticked at %v with a report: Wake is %v, want %v", before, wake, untickedWake)
	}
	// Zero drops what no output has given out.
	withLock(l, func() {
		l.report(LinkStalled)
		l.pending.lost = 5
	})
	l.Zero()
	var events int
	var lost uint64
	withLock(l, func() { events, lost = len(l.pending.events), l.pending.lost })
	if events != 0 || lost != 0 || !l.Wake().IsZero() {
		t.Fatalf("after Zero the Link holds %d events and a loss count of %d to report, Wake %v", events, lost, l.Wake())
	}
}

// A loss count that a Driver reported, and that the call which took it did
// not return, is in the next output once, with its sum, and in none after
// it. No call of the Link can take a loss count and then wait for a signer,
// so the test takes the count as Receive does, from the record that opens an
// epoch on a channel kept for receiving, and returns nothing, as a call
// ended by a panic would.
func TestLinkLossCountLeftForTheNextOutputIsReportedOnce(t *testing.T) {
	n := inbandSim(t, rekeyAfterOneRecord)
	ini, resp := n.initiatorOf()
	old := resp.l.Status().Tag
	for range 3 {
		if _, err := ini.l.Seal([]byte("lost")); err != nil {
			t.Fatal(err)
		}
	}
	var opener []byte
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if _, _, word, _, ok := recordHeader(f.data); ok && f.from == ini && word&^(1<<31) >= 1 {
			if opener == nil {
				opener = bytes.Clone(f.data)
			}
			return true, 0
		}
		return false, 0
	}
	n.run(linkResend)
	if opener == nil {
		t.Fatalf("no opener of the new epoch: %s", n.describe())
	}
	cand := newCandidate(t, n, resp)
	quietly(resp.l, func() { resp.l.adopt(n.now, cand) })
	now := n.now
	withLock(resp.l, func() {
		resp.l.receiveRetired(now, resp.l.retiredBy(old), opener[ChannelTagSize:], &LinkOutput{})
	})
	if wake := resp.l.Wake(); wake.IsZero() || wake.After(now) {
		t.Fatalf("with a loss count that no output has given out, Wake is %v, after %v", wake, now)
	}
	out, err := resp.l.ResetBackoff(now)
	if err != nil || out.Lost != 3 {
		t.Fatalf("the next output: lost %d, %v; want the Driver's count of 3", out.Lost, err)
	}
	if out, err = resp.l.Tick(now); err != nil || out.Lost != 0 {
		t.Fatalf("the output after it: lost %d, %v", out.Lost, err)
	}
}

// A signer's panic clears nothing the Link has to report: a loss count and
// an event that no output has given out when a Tick's signer panics, with
// what that Tick itself reported, are all in the next output, the count
// once.
func TestLinkSignerPanicKeepsThePendingLossCount(t *testing.T) {
	gate := newSignerGate()
	n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
	ini, _ := n.initiatorOf()
	drv := driverOf(ini)
	now := n.now
	drv.mu.Lock()
	drv.openerPending, drv.unknownRaised, drv.openerDeadline = true, false, now
	drv.mu.Unlock()
	if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
		t.Fatal(err)
	}
	// What a call that returned nothing left: a loss count and an event.
	withLock(ini.l, func() {
		ini.l.lossFrom(DriverOutput{Lost: 5})
		ini.l.report(LinkLossAnomaly)
	})
	gate.panics.Store(true)
	if p := recovered(func() { _, _ = ini.l.Tick(now) }); p == nil {
		t.Fatal("the signer's panic did not end the Tick")
	}
	gate.panics.Store(false)
	if stepOutstanding(drv) {
		t.Fatal("the step whose signer panicked is still outstanding")
	}
	out, err := ini.l.ResetBackoff(now)
	if want := []LinkEvent{LinkLossAnomaly, LinkLossUnknown}; err != nil || out.Lost != 5 || !slices.Equal(out.Events, want) {
		t.Fatalf("the output after the panic: lost %d, events %v, %v; want 5 and %v", out.Lost, out.Events, err, want)
	}
	if out, err = ini.l.Tick(now); err != nil || out.Lost != 0 || len(out.Events) != 0 {
		t.Fatalf("the output after that: lost %d, events %v, %v", out.Lost, out.Events, err)
	}
}

// The Tick that closes the Link because its request numbers are used up
// returns, with ErrExhausted, the reports no output has given out: no later
// call of that Link returns an output.
func TestLinkExhaustionReturnsThePendingReports(t *testing.T) {
	n := upLinkSim(t)
	l := n.a.l
	withLock(l, func() { l.requestNumber = math.MaxUint64 - 1 })
	if _, err := l.Rebuild(n.now); err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{n.now, n.now.Add(l.ceiling() * 2)} {
		if out, err := l.Tick(now); err != nil || out.Request != math.MaxUint64 {
			t.Fatalf("the last request and its repeat: request %d, %v", out.Request, err)
		}
	}
	now := n.now.Add(l.ceiling() * 2)
	if _, err := l.ResetBackoff(now); err != nil {
		t.Fatal(err)
	}
	withLock(l, func() {
		l.report(LinkLossUnknown)
		l.pending.lost = 7
	})
	out, err := l.Tick(now)
	if !errors.Is(err, ErrExhausted) || eventCount(out.Events, LinkLossUnknown) != 1 || out.Lost != 7 {
		t.Fatalf("the Tick at exhaustion: %v, events %v, lost %d; want ErrExhausted with the reports", err, out.Events, out.Lost)
	}
	if out.NeedHandshake || len(out.Send) != 0 || len(out.SendHandshake) != 0 || out.Delivered {
		t.Fatalf("the Tick at exhaustion returned more than the reports: %+v", out)
	}
	if out, err = l.Tick(now); !errors.Is(err, ErrClosed) || !reflect.DeepEqual(out, LinkOutput{}) {
		t.Fatalf("the Tick after exhaustion: %+v, %v", out, err)
	}
}

// While the signer of an offer waits inside a Tick, each other call of the
// Link returns by itself, whichever comes first: the Receive of a record,
// Status, Wake and Zero, as Seal does.
func TestLinkOfferSignerInTickHoldsUpNoOtherCall(t *testing.T) {
	for name, call := range map[string]func(t *testing.T, ini, resp *simEnd, now time.Time){
		"Seal": func(t *testing.T, ini, resp *simEnd, now time.Time) {
			if _, err := ini.l.Seal([]byte("beside the signer")); err != nil {
				t.Errorf("Seal beside the signer: %v", err)
			}
		},
		"Receive of a record": func(t *testing.T, ini, resp *simEnd, now time.Time) {
			frame, err := resp.l.Seal([]byte("arrives beside the signer"))
			if err != nil {
				t.Error(err)
				return
			}
			if out, err := ini.l.Receive(now, frame); err != nil || !out.Delivered {
				t.Errorf("Receive beside the signer: delivered %v, dropped %v, %v", out.Delivered, out.Dropped, err)
			}
		},
		"Status": func(t *testing.T, ini, resp *simEnd, now time.Time) {
			if s := ini.l.Status(); !s.Up || !s.Rekeying {
				t.Errorf("status beside the signer: %s, rekeying %v", statusString(s), s.Rekeying)
			}
		},
		"Wake": func(t *testing.T, ini, resp *simEnd, now time.Time) {
			if wake := ini.l.Wake(); wake.IsZero() {
				t.Error("Wake beside the signer reports no timer")
			}
		},
		"Zero": func(t *testing.T, ini, resp *simEnd, now time.Time) { ini.l.Zero() },
	} {
		t.Run(name, func(t *testing.T) {
			gate := newSignerGate()
			n := gatedSim(t, gate, nil, rekeyAfterOneRecord)
			ini, resp := n.initiatorOf()
			now := n.now
			if _, err := ini.l.Seal([]byte("makes a rekey due")); err != nil {
				t.Fatal(err)
			}
			gate.hold.Store(true)
			done := make(chan error, 1)
			go func() {
				_, err := ini.l.Tick(now)
				done <- err
			}()
			waitEntered(t, gate)
			returnsWithin(t, name, func() { call(t, ini, resp, now) })
			close(gate.release)
			select {
			case err := <-done:
				if (name == "Zero") != errors.Is(err, ErrClosed) || (name != "Zero" && err != nil) {
					t.Fatalf("the Tick that waited for the signer returned %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the Tick that waited for the signer did not return")
			}
		})
	}
}
