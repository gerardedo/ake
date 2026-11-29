// SPDX-License-Identifier: Apache-2.0

package record

// A second randomized two-endpoint model of the rekey procedure, written
// independently of rekey_model_test.go and scheduled differently: messages
// carry release times, handshakes can be held for hundreds of steps or travel
// inside the record channel, records are duplicated, and the initiator runs
// on step-counted timers. The endpoints decide only from the exported API,
// doing what SPEC.md section 11 tells each role to do and nothing more;
// internal fields are read only for ground-truth safety checks.
//
// The second half runs the same model with one application mistake each. The
// mistakes the API prevents must stay harmless, and none of the others may
// break safety or leave the pair unable to rekey: an initiator that never
// resends anything converges on its next attempt, and a responder that drops
// a confirmation which overtook its handshake only loses that attempt.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"edo.dev/ake"
)

const (
	literalData byte = iota + 1
	literalConfirmation
	literalReply
	literalHandshake
)

type literalMessage struct {
	toResponder bool
	kind        byte
	wire        []byte // nil for an out-of-band handshake
	handshake   int
	release     int
}

type literalConfig struct {
	name            string
	inBandHandshake bool // the handshake travels in the record channel
	reorder         int  // reorder window among released messages (1 = in order)
	drop            int  // percent of record messages dropped before the heal
	duplicate       int  // percent of record messages delivered twice
	longHandshake   int  // percent of handshakes held for 40 to 400 steps
	abandon         int  // percent of handshakes the initiator gives up before staging
	timeout         int  // the initiator's abort timeout, in steps
	steps           int

	// Application mistakes.
	neverResend           bool // the initiator never resends its confirmation; it only times out
	dropEarlyConfirmation bool // the responder drops a confirmation that matched no candidate
	responderTimeout      bool // the responder calls AbortRekey on a timeout, committed or not
	replyEarly            bool // the responder sends a zero confirmation as its reply on adding a candidate
	mismatchIsAbort       bool // both sides call AbortRekey on a value that does not match
}

type literalResult struct {
	violation   string
	wedge       string
	activations int
	aborts      int
	superseded  int
	stalled     int
	trace       []string
}

func runLiteralModel(t *testing.T, seed uint64, cfg literalConfig) (res literalResult) {
	r := rand.New(rand.NewPCG(seed, seed*0x9e3779b97f4a7c15+1))
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	logf := func(format string, args ...any) {
		if len(res.trace) < 400 {
			res.trace = append(res.trace, fmt.Sprintf(format, args...))
		}
	}
	violate := func(format string, args ...any) {
		if res.violation == "" {
			res.violation = fmt.Sprintf(format, args...)
		}
	}
	step := 0
	healing := false
	var network []literalMessage

	// Ground truth, never consulted for a decision.
	responderSessions := map[int]*ake.Session{}
	truthCommitted := 0 // handshake the responder is committed to now
	handshakeOf := map[RekeyConfirmation]int{}
	initiatorActivated := map[int]bool{}
	responderActivated := map[int]bool{}
	responderLeft := map[int]bool{}
	var lastNumber uint32

	// Initiator application state.
	current, stagedAt, verified := 0, 0, false
	confirmations := map[int]RekeyConfirmation{}
	// Responder application state.
	responderStagedAt := 0
	var kept []RekeyConfirmation
	handshakes := 0

	send := func(fromInitiator bool, kind byte, body []byte, handshake int) {
		c := b
		if fromInitiator {
			c = a
		}
		plaintext := append([]byte{kind}, body...)
		plaintext = binary.BigEndian.AppendUint32(plaintext, uint32(handshake))
		wire, err := c.Seal(plaintext, nil)
		if err != nil {
			violate("Seal: %v", err)
			return
		}
		delay := r.IntN(6)
		if healing {
			delay = 0
		}
		network = append(network, literalMessage{toResponder: fromInitiator, kind: kind, wire: wire, handshake: handshake, release: step + delay})
	}
	sendConfirmation := func(handshake int) {
		send(true, literalConfirmation, confirmations[handshake].Marshal(), handshake)
	}

	// The initiator withdraws and sends nothing about it.
	initiatorAbort := func(why string) {
		if err := a.AbortRekey(); err != nil {
			violate("initiator AbortRekey before activation (%s): %v", why, err)
			return
		}
		logf("%d initiator aborts handshake %d (%s)", step, current, why)
		res.aborts++
		current, verified = 0, false
	}
	initiatorStart := func() {
		handshakes++
		handshake := handshakes
		sessionA, sessionB := testSessions(t)
		responderSessions[handshake] = sessionB
		abandon := !healing && r.IntN(100) < cfg.abandon
		if abandon {
			sessionA.Zero()
			logf("%d initiator abandons handshake %d before staging", step, handshake)
		} else {
			confirmation, err := a.StageRekey(sessionA)
			if err != nil {
				violate("idle initiator StageRekey: %v", err)
				return
			}
			if confirmation.Attempt <= lastNumber {
				violate("handshake %d carries attempt number %d after %d", handshake, confirmation.Attempt, lastNumber)
			}
			lastNumber = confirmation.Attempt
			current, stagedAt, verified = handshake, step, false
			confirmations[handshake] = confirmation
			handshakeOf[confirmation] = handshake
			logf("%d initiator stages handshake %d", step, handshake)
		}
		// The handshake goes first, then the confirmation.
		delay := r.IntN(6)
		if !healing && r.IntN(100) < cfg.longHandshake {
			delay = 40 + r.IntN(360)
		}
		if healing {
			delay = 0
		}
		if cfg.inBandHandshake {
			plaintext := binary.BigEndian.AppendUint32([]byte{literalHandshake}, uint32(handshake))
			wire, err := a.Seal(plaintext, nil)
			if err != nil {
				violate("Seal: %v", err)
				return
			}
			network = append(network, literalMessage{toResponder: true, kind: literalHandshake, wire: wire, handshake: handshake, release: step + delay})
		} else {
			network = append(network, literalMessage{toResponder: true, kind: literalHandshake, handshake: handshake, release: step + delay})
		}
		if !abandon {
			sendConfirmation(handshake)
		}
	}
	initiatorOnReply := func(reply RekeyConfirmation) {
		err := a.VerifyRekeyConfirmation(reply)
		switch {
		case err == nil:
		case errors.Is(err, ErrRekeyConfirmation):
			if cfg.mismatchIsAbort && current != 0 {
				initiatorAbort("mismatching reply")
			}
			return
		case errors.Is(err, ErrRekeyState):
			return
		default:
			violate("VerifyRekeyConfirmation: %v", err)
			return
		}
		verified = true
		if truthCommitted != current {
			violate("initiator verified handshake %d while the responder is committed to handshake %d", current, truthCommitted)
		}
		epoch, err := a.ActivateRekey()
		if err != nil {
			violate("ActivateRekey after a verified reply: %v", err)
			return
		}
		if truthCommitted != current || responderLeft[current] {
			violate("initiator activated handshake %d; responder committed to %d, left=%v", current, truthCommitted, responderLeft[current])
		}
		initiatorActivated[current] = true
		res.activations++
		logf("%d initiator activates handshake %d, epoch %d", step, current, epoch)
		current, verified = 0, false
		send(true, literalData, []byte("first"), 0)
	}
	responderOffer := func(confirmation RekeyConfirmation) error {
		reply, err := b.AcceptRekeyConfirmation(confirmation)
		if err != nil {
			return err
		}
		handshake := handshakeOf[confirmation]
		if handshake == 0 {
			violate("responder accepted a confirmation the initiator never issued")
		}
		if truthCommitted != handshake {
			if truthCommitted != 0 {
				if initiatorActivated[truthCommitted] {
					violate("responder left handshake %d, which the initiator activated", truthCommitted)
				}
				if handshake < truthCommitted {
					violate("handshake %d superseded the later handshake %d", handshake, truthCommitted)
				}
				logf("%d responder's commitment to handshake %d is superseded", step, truthCommitted)
				responderLeft[truthCommitted] = true
				res.superseded++
			}
			logf("%d responder commits to handshake %d", step, handshake)
			truthCommitted = handshake
		}
		send(false, literalReply, reply.Marshal(), handshake)
		return nil
	}
	responderAbort := func(why string) {
		err := b.AbortRekey()
		switch {
		case err == nil:
			if truthCommitted != 0 {
				violate("a responder committed to handshake %d withdrew on its own", truthCommitted)
			}
			logf("%d responder drops its candidates (%s)", step, why)
			res.aborts++
		case errors.Is(err, ErrRekeyCommitted):
			if truthCommitted == 0 {
				violate("ErrRekeyCommitted on an uncommitted responder")
			}
		case errors.Is(err, ErrRekeyState):
		default:
			violate("responder AbortRekey: %v", err)
		}
	}
	responderOnHandshake := func(handshake int) {
		session := responderSessions[handshake]
		delete(responderSessions, handshake)
		if session == nil {
			return // a duplicate of an in-band handshake
		}
		committedTo, pending := b.peerConfirmation, b.pendingRecv
		err := b.AddRekeyCandidate(session)
		if b.peerConfirmation != committedTo || b.pendingRecv != pending {
			violate("AddRekeyCandidate of handshake %d disturbed the commitment to handshake %d", handshake, truthCommitted)
		}
		if err != nil {
			// The responder zeroes the Session and tells nobody; the
			// initiator's timeout covers it.
			session.Zero()
			logf("%d responder cannot stage handshake %d: %v", step, handshake, err)
			if !errors.Is(err, ErrRekeyState) {
				violate("AddRekeyCandidate: %v", err)
			}
			return
		}
		responderStagedAt = step
		logf("%d responder stages handshake %d", step, handshake)
		if cfg.replyEarly {
			send(false, literalReply, RekeyConfirmation{}.Marshal(), handshake)
		}
		// Offer the kept confirmations again; one that is answered or has
		// become stale is finished with.
		remaining := kept[:0]
		for _, confirmation := range kept {
			if err := responderOffer(confirmation); err != nil && !errors.Is(err, ErrRekeyConfirmation) {
				remaining = append(remaining, confirmation)
			}
		}
		kept = remaining
	}
	responderOnConfirmation := func(confirmation RekeyConfirmation) {
		err := responderOffer(confirmation)
		switch {
		case err == nil:
			return
		case errors.Is(err, ErrRekeyConfirmation):
			if cfg.mismatchIsAbort {
				responderAbort("stale confirmation")
			}
			return // stale: discard
		case errors.Is(err, ErrRekeyState):
			if cfg.mismatchIsAbort {
				responderAbort("unmatched confirmation")
			}
			if cfg.dropEarlyConfirmation {
				logf("%d responder drops a confirmation that matched no candidate", step)
				return
			}
		default:
			violate("AcceptRekeyConfirmation: %v", err)
			return
		}
		// It may have overtaken its handshake: keep it for the next stage.
		for _, have := range kept {
			if have == confirmation {
				return
			}
		}
		if len(kept) == 16 {
			kept = kept[1:]
		}
		kept = append(kept, confirmation)
	}
	responderFollow := func() {
		receiveEpoch, _ := b.ReceiveEpoch()
		sendEpoch, _ := b.Epoch()
		if receiveEpoch <= sendEpoch {
			return
		}
		epoch, err := b.ActivateRekey()
		if err != nil {
			violate("responder ActivateRekey after promotion: %v", err)
			return
		}
		if !initiatorActivated[truthCommitted] {
			violate("responder activated handshake %d before the initiator", truthCommitted)
		}
		responderActivated[truthCommitted] = true
		res.activations++
		logf("%d responder follows handshake %d, epoch %d", step, truthCommitted, epoch)
		truthCommitted = 0
		send(false, literalData, []byte("follow"), 0)
	}

	deliver := func(m literalMessage) {
		if m.kind == literalHandshake && m.wire == nil {
			responderOnHandshake(m.handshake)
			return
		}
		to := a
		if m.toResponder {
			to = b
		}
		plaintext, err := to.Open(m.wire, nil)
		if err != nil {
			switch {
			case errors.Is(err, ErrAuthentication):
				violate("ErrAuthentication on an unmodified record: the keys of one epoch number differ")
			case errors.Is(err, ErrRekeyStalled):
				res.stalled++
			}
			if m.kind == literalHandshake {
				if session := responderSessions[m.handshake]; session != nil {
					session.Zero()
					delete(responderSessions, m.handshake)
				}
			}
			return
		}
		kind := plaintext[0]
		handshake := int(binary.BigEndian.Uint32(plaintext[len(plaintext)-4:]))
		body := plaintext[1 : len(plaintext)-4]
		var confirmation RekeyConfirmation
		if kind == literalConfirmation || kind == literalReply {
			if confirmation, err = UnmarshalRekeyConfirmation(body); err != nil {
				violate("UnmarshalRekeyConfirmation: %v", err)
				return
			}
		}
		switch {
		case m.toResponder && kind == literalHandshake:
			responderOnHandshake(handshake)
		case m.toResponder && kind == literalConfirmation:
			responderOnConfirmation(confirmation)
		case !m.toResponder && kind == literalReply:
			initiatorOnReply(confirmation)
		}
		if m.toResponder {
			responderFollow()
		}
	}
	timers := func() {
		if current != 0 && step-stagedAt > cfg.timeout {
			initiatorAbort("timeout")
		}
		// A lost confirmation or reply is recovered by sending the
		// confirmation again.
		if !cfg.neverResend && current != 0 && !verified && (step-stagedAt)%20 == 19 {
			sendConfirmation(current)
		}
		if cfg.responderTimeout && step-responderStagedAt > cfg.timeout {
			responderAbort("timeout")
			responderStagedAt = step
		}
	}
	initiatorIdle := func() bool {
		sendEpoch, _ := a.Epoch()
		receiveEpoch, _ := a.ReceiveEpoch()
		return current == 0 && !a.pendingSendLive && sendEpoch == receiveEpoch
	}
	checkGlobal := func() {
		if b.sendEpoch > a.sendEpoch {
			violate("responder epoch %d is ahead of the initiator's %d", b.sendEpoch, a.sendEpoch)
		}
		if a.recv.epoch > a.sendEpoch {
			violate("initiator receives on epoch %d before sending on it", a.recv.epoch)
		}
		if verified && a.pendingSendLive && !a.peerConfirmationVerified {
			violate("the initiator's authorization was lost")
		}
	}

	pick := func() (int, bool) {
		var ready []int
		for i, m := range network {
			if m.release <= step {
				ready = append(ready, i)
			}
		}
		if len(ready) == 0 {
			return 0, false
		}
		window := cfg.reorder
		if healing || window < 1 {
			window = 1
		}
		return ready[r.IntN(min(window, len(ready)))], true
	}
	takeAndDeliver := func() bool {
		i, ok := pick()
		if !ok {
			return false
		}
		m := network[i]
		network = append(network[:i], network[i+1:]...)
		if m.wire != nil && !healing {
			if r.IntN(100) < cfg.drop && m.kind != literalHandshake {
				return true
			}
			if r.IntN(100) < cfg.duplicate {
				again := m
				again.release = step + r.IntN(20)
				network = append(network, again)
			}
		}
		deliver(m)
		return true
	}

	const maxAttempts = 10
	for step = 0; step < cfg.steps; step++ {
		switch x := r.IntN(10); {
		case x == 0:
			if initiatorIdle() && handshakes < maxAttempts {
				initiatorStart()
			}
		case x == 1:
			send(true, literalData, []byte("i"), 0)
		case x == 2:
			send(false, literalData, []byte("r"), 0)
		default:
			takeAndDeliver()
		}
		timers()
		checkGlobal()
		if res.violation != "" {
			return res
		}
	}

	// Heal: delivery becomes reliable and in order, the timers keep running,
	// both sides keep sending, and the initiator wants one more completed
	// rekey.
	healing = true
	startEpoch := a.sendEpoch
	reached := false
	extra := 0
	for round := 0; round < 4000; round++ {
		step++
		if !takeAndDeliver() {
			if a.sendEpoch > startEpoch && a.sendEpoch == b.sendEpoch && initiatorIdle() && !b.pendingSendLive && b.recv.epoch == b.sendEpoch {
				reached = true
				break
			}
			if initiatorIdle() && extra < 12 {
				extra++
				initiatorStart()
			}
			send(true, literalData, []byte("heal"), 0)
			send(false, literalData, []byte("heal"), 0)
		}
		timers()
		checkGlobal()
		if res.violation != "" {
			return res
		}
	}
	for _, session := range responderSessions {
		session.Zero()
	}
	if !reached {
		res.wedge = fmt.Sprintf("no further rekey after the heal: initiator send=%d receive=%d staged=%v; responder send=%d receive=%d staged=%v committed=%v candidates=%d",
			a.sendEpoch, a.recv.epoch, a.pendingSendLive, b.sendEpoch, b.recv.epoch, b.pendingSendLive, b.peerConfirmationVerified, len(b.candidates))
		return res
	}
	// The keys agree in both directions on the final epoch.
	for _, pair := range [][2]*Channel{{a, b}, {b, a}} {
		wire, err := pair[0].Seal([]byte("final"), nil)
		if err != nil {
			violate("final Seal: %v", err)
		} else if _, err := pair[1].Open(wire, nil); err != nil {
			violate("final Open: %v", err)
		}
	}
	for handshake := range responderActivated {
		if !initiatorActivated[handshake] {
			violate("responder activated handshake %d, which the initiator never activated", handshake)
		}
	}
	return res
}

// literalProcedureConfigs follow the documented procedure exactly, including
// handshakes delayed past later attempts and epochs, handshakes the initiator
// abandons, and initiator timeouts shorter than the network's delays.
var literalProcedureConfigs = []literalConfig{
	{name: "in-order/out-of-band", reorder: 1, timeout: 60, steps: 400},
	{name: "reorder/out-of-band", reorder: 6, timeout: 60, steps: 400},
	{name: "reorder/drop/duplicate/out-of-band", reorder: 6, drop: 15, duplicate: 10, timeout: 60, steps: 400},
	{name: "reorder/drop/duplicate/in-band", inBandHandshake: true, reorder: 6, drop: 15, duplicate: 10, timeout: 60, steps: 400},
	{name: "reorder/drop/long-handshakes/in-band", inBandHandshake: true, reorder: 6, drop: 15, longHandshake: 25, timeout: 60, steps: 600},
	{name: "reorder/drop/long-handshakes/out-of-band", reorder: 6, drop: 15, longHandshake: 25, timeout: 60, steps: 600},
	{name: "in-order/abandoned-handshakes/out-of-band", reorder: 1, abandon: 20, timeout: 60, steps: 400},
	{name: "reorder/drop/abandoned-handshakes/out-of-band", reorder: 6, drop: 15, abandon: 20, timeout: 60, steps: 400},
	{name: "reorder/drop/abandoned-handshakes/in-band", inBandHandshake: true, reorder: 6, drop: 15, abandon: 20, timeout: 60, steps: 400},
	{name: "short-timeout/reorder/drop/out-of-band", reorder: 6, drop: 20, timeout: 12, steps: 400},
	{name: "short-timeout/reorder/drop/long-handshakes/out-of-band", reorder: 6, drop: 20, longHandshake: 25, timeout: 12, steps: 600},
	{name: "short-timeout/reorder/drop/long-handshakes/abandoned-handshakes/in-band", inBandHandshake: true, reorder: 6, drop: 20, longHandshake: 25, abandon: 20, timeout: 12, steps: 600},
	{name: "reorder/mostly-long-handshakes/abandoned-handshakes/out-of-band", reorder: 8, longHandshake: 60, abandon: 20, timeout: 25, steps: 800},
}

// literalMistakeConfigs each add one departure from the documented procedure.
var literalMistakeConfigs = []literalConfig{
	// The API refuses the abort of a committed responder; an uncommitted one
	// only loses candidates, which costs the attempt that needed them.
	{name: "responder aborts on its own timeout", responderTimeout: true, reorder: 6, drop: 15, timeout: 25, steps: 400},
	// The zero confirmation verifies nowhere.
	{name: "responder replies with a zero confirmation on adding a candidate", replyEarly: true, reorder: 6, drop: 15, timeout: 25, steps: 400},
	{name: "mismatch treated as abort", mismatchIsAbort: true, reorder: 6, drop: 15, timeout: 25, steps: 400},
	{name: "mismatch treated as abort/long-handshakes", mismatchIsAbort: true, reorder: 6, drop: 15, longHandshake: 25, timeout: 25, steps: 600},
	// A responder left committed by a lost reply is superseded by the next
	// attempt, so the pair converges without any resend.
	{name: "initiator never resends anything", neverResend: true, reorder: 6, drop: 15, timeout: 25, steps: 400},
	{name: "initiator never resends anything/long-handshakes", neverResend: true, reorder: 6, drop: 15, longHandshake: 25, timeout: 25, steps: 600},
	// The documentation says to keep a confirmation that matched no
	// candidate. Dropping it leaves the handshake that arrives later as a
	// candidate nothing names: that attempt is lost unless the initiator's
	// resent confirmation arrives before its timeout, and the next attempt
	// is unaffected.
	{name: "responder drops a confirmation that overtook its handshake", dropEarlyConfirmation: true, reorder: 6, drop: 15, timeout: 25, steps: 400},
	{name: "responder drops a confirmation that overtook its handshake/long-handshakes", dropEarlyConfirmation: true, reorder: 6, drop: 15, longHandshake: 25, timeout: 25, steps: 600},
}

func literalModelSeeds() int {
	if value, err := strconv.Atoi(os.Getenv("AKE_REKEY_MODEL_SEEDS")); err == nil && value > 0 {
		return value
	}
	return 8
}

func runLiteralConfigs(t *testing.T, cfgs []literalConfig) {
	seeds := literalModelSeeds()
	for _, cfg := range cfgs {
		t.Run(cfg.name, func(t *testing.T) {
			t.Parallel()
			var blocked, violations, activations, aborts, superseded, stalled int
			shapes := map[string]int{}
			for i := range seeds {
				seed := uint64(i)*7919 + 17
				res := runLiteralModel(t, seed, cfg)
				activations += res.activations
				aborts += res.aborts
				superseded += res.superseded
				stalled += res.stalled
				if res.violation != "" {
					violations++
					t.Errorf("seed %d: safety violation: %s\n%s", seed, res.violation, traceText(res.trace))
					continue
				}
				if res.wedge == "" {
					continue
				}
				blocked++
				shapes[res.wedge]++
				t.Errorf("seed %d: blocked: %s\n%s", seed, res.wedge, traceText(res.trace))
			}
			t.Logf("%s: runs=%d activations=%d aborts=%d superseded=%d stalled-records=%d blocked=%d violations=%d",
				cfg.name, seeds, activations, aborts, superseded, stalled, blocked, violations)
			keys := make([]string, 0, len(shapes))
			for shape := range shapes {
				keys = append(keys, shape)
			}
			sort.Strings(keys)
			for _, shape := range keys {
				t.Logf("  %d x %s", shapes[shape], strings.TrimSpace(shape))
			}
		})
	}
}

// TestRekeyProcedureLiteralModel requires every configuration that follows
// the documented procedure to complete a further rekey after the network
// heals, with no safety violation. AKE_REKEY_MODEL_SEEDS raises the number of
// seeds.
func TestRekeyProcedureLiteralModel(t *testing.T) {
	runLiteralConfigs(t, literalProcedureConfigs)
}

// TestRekeyProcedureApplicationMistakes runs the same model with one
// application mistake per configuration. None may break safety and none may
// leave the pair unable to rekey once the network has healed: a mistake
// costs attempts, never the Channel pair.
func TestRekeyProcedureApplicationMistakes(t *testing.T) {
	runLiteralConfigs(t, literalMistakeConfigs)
}
