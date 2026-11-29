// SPDX-License-Identifier: Apache-2.0

package record

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"sync/atomic"
	"testing"

	"edo.dev/ake"
)

// A randomized model of two endpoints that follow the documented rekey
// procedure over an unreliable network.
//
//	Initiator: stages, sends its confirmation and releases the handshake.
//	   Activates on a verified reply and sends a record. Aborts on its own
//	   timeout, when no matching reply arrived in time, and sends nothing
//	   about it; a reply that does not verify is dropped. Its next attempt
//	   is a fresh handshake.
//	Responder: passes every handshake to AddRekeyCandidate as it arrives; on
//	   an error it zeroes the Session. Passes every confirmation to
//	   AcceptRekeyConfirmation: on success it sends the reply, on
//	   ErrRekeyState it keeps the confirmation and offers it again after its
//	   next successful AddRekeyCandidate, and on ErrRekeyConfirmation it discards
//	   it. Activates only after a staged-epoch record authenticated. Never
//	   aborts and has no timer.
//
// The scheduler reorders, holds back and drops records, delays handshakes
// past later attempts and epochs, corrupts handshakes and lets the initiator
// abandon a handshake before staging it. After the network heals, the
// initiator keeps following the same procedure, and the pair must complete a
// further rekey, end on a common epoch with nothing pending, and carry
// records both ways.
const (
	modelData byte = iota
	modelConfirmation
	modelReply
	modelHandshake // outside the record channel; carries only the attempt
)

type modelMessage struct {
	toResponder bool
	kind        byte
	wire        []byte // nil for a handshake
	attempt     int
}

type modelEndpoint struct {
	name      string
	channel   *Channel
	current   int // initiator: attempt staged now; responder: attempt committed to; 0 for none
	staged    map[int]bool
	activated map[int]bool
	left      map[int]bool // responder: attempts whose commitment was superseded
	sessions  map[int]*ake.Session
	kept      []RekeyConfirmation // responder: confirmations that matched nothing yet
}

type modelConfig struct {
	name            string
	reorder         bool
	dropData        bool
	dropControl     bool // also lose confirmations and replies
	corrupt         bool // one handshake in three never yields a responder Session
	abandon         bool // one handshake in four is given up by the initiator before staging
	timeouts        bool // the initiator also times out at random, long before its timer
	holdControl     bool // hold back initiator confirmations
	delayHandshakes bool // hold back handshakes, past later attempts and epochs
	steps           int
}

type modelResult struct {
	violation   string
	wedge       string
	activations int
	aborts      int
	superseded  int // responder commitments released by a later attempt's confirmation
	trace       []string
}

var modelConfigs = []modelConfig{
	{name: "in-order", steps: 120},
	{name: "in-order/corrupt-handshakes", corrupt: true, steps: 120},
	{name: "in-order/drop-data/corrupt-handshakes", corrupt: true, dropData: true, steps: 120},
	{name: "reorder", reorder: true, steps: 120},
	{name: "reorder/corrupt-handshakes", reorder: true, corrupt: true, steps: 120},
	{name: "hold-control", holdControl: true, steps: 120},
	{name: "hold-control/corrupt-handshakes", holdControl: true, corrupt: true, steps: 120},
	{name: "in-order/timeouts", timeouts: true, steps: 120},
	{name: "reorder/hold-control/corrupt-handshakes/timeouts", reorder: true, holdControl: true, corrupt: true, timeouts: true, steps: 200},
	{name: "reorder/corrupt-handshakes/timeouts/long", reorder: true, corrupt: true, timeouts: true, steps: 400},
	{name: "hold-control/corrupt-handshakes/timeouts/long", holdControl: true, corrupt: true, timeouts: true, steps: 400},
	{name: "reorder/drop-all/corrupt-handshakes/timeouts/long", reorder: true, dropData: true, dropControl: true, corrupt: true, timeouts: true, steps: 400},
	{name: "in-order/abandoned-handshakes", abandon: true, steps: 120},
	{name: "reorder/abandoned-handshakes/timeouts", reorder: true, abandon: true, timeouts: true, steps: 200},
	{name: "reorder/drop-all/abandoned-handshakes/corrupt-handshakes/timeouts/long", reorder: true, dropData: true, dropControl: true, abandon: true, corrupt: true, timeouts: true, steps: 400},
	{name: "delayed-handshakes/timeouts", delayHandshakes: true, timeouts: true, steps: 200},
	{name: "reorder/delayed-handshakes/hold-control/timeouts/long", reorder: true, delayHandshakes: true, holdControl: true, timeouts: true, steps: 400},
	{name: "reorder/drop-all/delayed-handshakes/abandoned-handshakes/timeouts/long", reorder: true, dropData: true, dropControl: true, delayHandshakes: true, abandon: true, timeouts: true, steps: 400},
}

const (
	modelMaxAttempts = 8
	// modelTimeout is the initiator's timer, in scheduler steps.
	modelTimeout = 30
)

func runRekeyModel(t *testing.T, seed uint64, cfg modelConfig) modelResult {
	t.Helper()
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	newEndpoint := func(name string, c *Channel) *modelEndpoint {
		return &modelEndpoint{
			name: name, channel: c,
			staged: map[int]bool{}, activated: map[int]bool{}, left: map[int]bool{},
			sessions: map[int]*ake.Session{},
		}
	}
	initiator, responder := newEndpoint("initiator", a), newEndpoint("responder", b)
	var res modelResult
	logf := func(format string, args ...any) { res.trace = append(res.trace, fmt.Sprintf(format, args...)) }
	violate := func(format string, args ...any) {
		if res.violation == "" {
			res.violation = fmt.Sprintf(format, args...)
		}
	}
	var network []modelMessage
	attempts := 0
	healing := false

	send := func(from *modelEndpoint, kind byte, body []byte, attempt int) {
		plaintext := append([]byte{kind}, body...)
		plaintext = binary.BigEndian.AppendUint32(plaintext, uint32(attempt))
		wire, err := from.channel.Seal(plaintext, nil)
		if err != nil {
			t.Fatalf("%s Seal: %v", from.name, err)
		}
		network = append(network, modelMessage{toResponder: from == initiator, kind: kind, wire: wire, attempt: attempt})
	}
	transitionPending := func(c *Channel) bool { return c.pendingSendLive && c.pendingRecv != nil }
	idle := func(c *Channel) bool {
		return !c.pendingSendLive && c.pendingRecv == nil && c.sendEpoch == c.recv.epoch
	}

	// Initiator steps.
	step, stagedAt := 0, 0
	var lastNumber uint32
	attemptOf := map[RekeyConfirmation]int{} // ground truth: the attempt a confirmation belongs to
	abortInitiator := func(why string) {
		if err := a.AbortRekey(); err != nil {
			t.Fatalf("initiator AbortRekey before activation (%s) = %v", why, err)
		}
		logf("initiator aborts attempt %d (%s)", initiator.current, why)
		res.aborts++
		initiator.current = 0
	}
	startAttempt := func() {
		attempts++
		attempt := attempts
		sessionA, sessionB := testSessions(t)
		responder.sessions[attempt] = sessionB
		if cfg.abandon && !healing && r.IntN(4) == 0 {
			// The handshake reply never reaches the initiator, which gives up
			// before staging. The responder still receives the handshake.
			sessionA.Zero()
			logf("initiator abandons handshake %d", attempt)
			network = append(network, modelMessage{toResponder: true, kind: modelHandshake, attempt: attempt})
			return
		}
		confirmation, err := a.StageRekey(sessionA)
		if err != nil {
			t.Fatalf("idle initiator StageRekey = %v", err)
		}
		if confirmation.Attempt <= lastNumber || confirmation.Epoch != a.sendEpoch+1 {
			violate("attempt %d carries number %d after %d, for epoch %d", attempt, confirmation.Attempt, lastNumber, confirmation.Epoch)
		}
		lastNumber = confirmation.Attempt
		attemptOf[confirmation] = attempt
		initiator.current, initiator.staged[attempt] = attempt, true
		stagedAt = step
		logf("initiator stages attempt %d", attempt)
		send(initiator, modelConfirmation, confirmation.Marshal(), attempt)
		network = append(network, modelMessage{toResponder: true, kind: modelHandshake, attempt: attempt})
	}
	onReply := func(reply RekeyConfirmation) {
		err := a.VerifyRekeyConfirmation(reply)
		switch {
		case err == nil:
		case errors.Is(err, ErrRekeyConfirmation), errors.Is(err, ErrRekeyState):
			return // not for the staged transition: drop
		default:
			t.Fatalf("VerifyRekeyConfirmation = %v", err)
		}
		if _, err := a.ActivateRekey(); err != nil {
			t.Fatalf("initiator ActivateRekey after a verified reply = %v", err)
		}
		attempt := initiator.current
		logf("initiator activates attempt %d", attempt)
		res.activations++
		initiator.activated[attempt] = true
		initiator.current = 0
		if !responder.staged[attempt] {
			violate("initiator activated attempt %d, which the responder never staged", attempt)
		}
		if responder.current != attempt || responder.left[attempt] {
			violate("initiator activated attempt %d while the responder is committed to %d (left it: %v)",
				attempt, responder.current, responder.left[attempt])
		}
		send(initiator, modelData, []byte("first"), 0)
	}

	// Responder steps. offer reports whether the confirmation is finished
	// with: answered, or stale and discarded. Otherwise it is kept.
	offer := func(confirmation RekeyConfirmation) bool {
		before := responder.current
		reply, err := b.AcceptRekeyConfirmation(confirmation)
		switch {
		case err == nil:
			attempt := attemptOf[confirmation]
			if attempt == 0 {
				violate("responder accepted a confirmation the initiator never issued")
			}
			if before != 0 && before != attempt {
				if initiator.activated[before] {
					violate("responder left attempt %d, which the initiator activated", before)
				}
				if attempt < before {
					violate("attempt %d superseded the later attempt %d", attempt, before)
				}
				logf("responder's commitment to attempt %d is superseded by attempt %d", before, attempt)
				res.superseded++
				responder.left[before] = true
			}
			responder.current = attempt
			logf("responder answers attempt %d", attempt)
			send(responder, modelReply, reply.Marshal(), attempt)
			return true
		case errors.Is(err, ErrRekeyConfirmation):
			return true
		case errors.Is(err, ErrRekeyState):
			return false
		default:
			t.Fatalf("AcceptRekeyConfirmation = %v", err)
			return false
		}
	}
	onHandshake := func(attempt int) {
		session := responder.sessions[attempt]
		delete(responder.sessions, attempt)
		if cfg.corrupt && !healing && r.IntN(3) == 0 {
			logf("handshake %d corrupted", attempt)
			session.Zero()
			return
		}
		committed, pending := responder.current, b.pendingRecv
		err := b.AddRekeyCandidate(session)
		if err != nil {
			// The responder follows as soon as its receiving direction
			// promotes, so AddRekeyCandidate never meets a half-entered
			// transition.
			violate("AddRekeyCandidate of attempt %d = %v", attempt, err)
			session.Zero()
			return
		}
		if committed != 0 && (b.pendingRecv != pending || !transitionPending(b)) {
			violate("staging attempt %d disturbed the commitment to attempt %d", attempt, committed)
		}
		responder.staged[attempt] = true
		logf("responder stages attempt %d", attempt)
		kept := responder.kept[:0]
		for _, confirmation := range responder.kept {
			if !offer(confirmation) {
				kept = append(kept, confirmation)
			}
		}
		responder.kept = kept
	}
	follow := func() {
		if !b.pendingSendLive || b.pendingRecv != nil {
			return
		}
		if _, err := b.ActivateRekey(); err != nil {
			t.Fatalf("responder ActivateRekey after receive promotion = %v", err)
		}
		attempt := responder.current
		logf("responder activates attempt %d", attempt)
		res.activations++
		responder.activated[attempt] = true
		responder.current = 0
		if !initiator.activated[attempt] {
			violate("responder activated attempt %d before the initiator", attempt)
		}
	}

	receive := func(m modelMessage) {
		if m.kind == modelHandshake {
			onHandshake(m.attempt)
			return
		}
		to := initiator
		if m.toResponder {
			to = responder
		}
		plaintext, err := to.channel.Open(m.wire, nil)
		if err != nil {
			return // every Open error: drop the record
		}
		kind := plaintext[0]
		body := plaintext[1 : len(plaintext)-4]
		var value RekeyConfirmation
		if kind == modelConfirmation || kind == modelReply {
			if value, err = UnmarshalRekeyConfirmation(body); err != nil {
				t.Fatal(err)
			}
		}
		switch {
		case to == initiator && kind == modelReply:
			onReply(value)
		case to == responder && kind == modelConfirmation:
			// A confirmation that overtook its handshake is kept for the
			// next successful AddRekeyCandidate.
			if !offer(value) {
				if len(responder.kept) == 8 {
					responder.kept = responder.kept[1:]
				}
				responder.kept = append(responder.kept, value)
			}
		}
		if to == responder {
			follow()
		}
	}
	timeout := func() {
		if transitionPending(a) {
			abortInitiator("timeout")
		}
	}

	for step = 0; step < cfg.steps; step++ {
		switch r.IntN(6) {
		case 0:
			if idle(a) && attempts < modelMaxAttempts {
				startAttempt()
			}
		case 1:
			send(initiator, modelData, []byte("i"), 0)
		case 2:
			send(responder, modelData, []byte("r"), 0)
		default:
			if len(network) == 0 {
				continue
			}
			i := 0
			if cfg.reorder {
				i = r.IntN(min(len(network), 8))
			}
			held := cfg.holdControl && network[i].kind == modelConfirmation ||
				cfg.delayHandshakes && network[i].kind == modelHandshake
			if held && len(network) > 1 && r.IntN(4) != 0 {
				i = len(network) - 1
			}
			m := network[i]
			network = append(network[:i], network[i+1:]...)
			if m.kind == modelHandshake {
				receive(m)
			} else if drop := cfg.dropData && m.kind == modelData || cfg.dropControl && m.kind != modelData; !drop || r.IntN(4) != 0 {
				receive(m)
			}
		}
		if cfg.timeouts && r.IntN(40) == 0 || step-stagedAt > modelTimeout {
			timeout()
		}
		if len(b.candidates) > maxRekeyCandidates {
			violate("responder holds %d candidates", len(b.candidates))
		}
		if res.violation != "" {
			return res
		}
	}

	// Heal: delivery becomes reliable and in order, handshakes are neither
	// corrupted nor abandoned, and both sides keep sending. The endpoints
	// keep following the same procedure: the initiator's timeout fires for an
	// attempt that got no answer, and it starts new attempts until one rekey
	// begun after the heal has completed. A responder left with unnamed
	// candidates, or committed to an attempt the initiator withdrew, must not
	// need anything else to get there.
	healing = true
	drain := func() {
		for len(network) != 0 && res.violation == "" {
			m := network[0]
			network = network[1:]
			receive(m)
		}
	}
	healedFrom := -1
	for round := 0; round < 12 && res.violation == ""; round++ {
		drain()
		if transitionPending(a) {
			timeout()
		}
		send(initiator, modelData, []byte("heal"), 0)
		send(responder, modelData, []byte("heal"), 0)
		drain()
		if !idle(a) {
			continue
		}
		if healedFrom >= 0 && a.sendEpoch > uint32(healedFrom) {
			break
		}
		if healedFrom < 0 {
			healedFrom = int(a.sendEpoch)
		}
		startAttempt()
	}
	if res.violation != "" {
		return res
	}
	for _, session := range responder.sessions {
		session.Zero()
	}
	if healedFrom < 0 || a.sendEpoch <= uint32(healedFrom) || !rekeyIdle(a) || !rekeyIdle(b) || a.sendEpoch != b.sendEpoch {
		res.wedge = fmt.Sprintf("no rekey completed after the heal (from epoch %d): initiator send=%d receive=%d staged=%v/%v, responder send=%d receive=%d staged=%v/%v committed=%v",
			healedFrom, a.sendEpoch, a.recv.epoch, a.pendingSendLive, a.pendingRecv != nil,
			b.sendEpoch, b.recv.epoch, b.pendingSendLive, b.pendingRecv != nil, b.peerConfirmationVerified)
		return res
	}
	for _, pair := range [][2]*Channel{{a, b}, {b, a}} {
		for range DefaultRekeyGrace + 6 {
			wire, err := pair[0].Seal([]byte("probe"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pair[1].Open(wire, nil); err != nil {
				res.wedge = fmt.Sprintf("records do not flow on epoch %d: %v", a.sendEpoch, err)
				return res
			}
		}
	}
	return res
}

// TestRekeyProcedureModel runs the model for a fixed set of seeds per network
// configuration. AKE_REKEY_MODEL_SEEDS raises the number of seeds, and -short
// lowers it; every seed is checked in full either way.
func TestRekeyProcedureModel(t *testing.T) {
	seeds := 16
	if testing.Short() {
		seeds = 4
	}
	if value, err := strconv.Atoi(os.Getenv("AKE_REKEY_MODEL_SEEDS")); err == nil && value > 0 {
		seeds = value
	}
	var runs, wedges, violations, activations, aborts, superseded atomic.Int64
	t.Run("configurations", func(t *testing.T) {
		for _, cfg := range modelConfigs {
			t.Run(cfg.name, func(t *testing.T) {
				t.Parallel()
				var cfgWedges, cfgViolations, cfgActivations, cfgAborts, cfgSuperseded int
				for seed := 1; seed <= seeds; seed++ {
					res := runRekeyModel(t, uint64(seed), cfg)
					cfgActivations += res.activations
					cfgAborts += res.aborts
					cfgSuperseded += res.superseded
					if res.violation != "" {
						cfgViolations++
						t.Errorf("seed %d: safety violation: %s\n%s", seed, res.violation, traceText(res.trace))
					}
					if res.wedge != "" {
						cfgWedges++
						t.Errorf("seed %d: wedged: %s\n%s", seed, res.wedge, traceText(res.trace))
					}
				}
				t.Logf("%s: runs=%d activations=%d aborts=%d superseded=%d wedges=%d violations=%d",
					cfg.name, seeds, cfgActivations, cfgAborts, cfgSuperseded, cfgWedges, cfgViolations)
				runs.Add(int64(seeds))
				activations.Add(int64(cfgActivations))
				aborts.Add(int64(cfgAborts))
				superseded.Add(int64(cfgSuperseded))
				wedges.Add(int64(cfgWedges))
				violations.Add(int64(cfgViolations))
			})
		}
	})
	t.Logf("%d configurations, %d runs, %d activations, %d aborts, %d superseded commitments, %d wedges, %d safety violations",
		len(modelConfigs), runs.Load(), activations.Load(), aborts.Load(), superseded.Load(), wedges.Load(), violations.Load())
}

func traceText(trace []string) string {
	text := ""
	for _, line := range trace {
		text += "  " + line + "\n"
	}
	return text
}
