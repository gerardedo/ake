// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
)

// This file is the explicit, asynchronous form of the group-key rotation
// that Cluster.rekey performs synchronously. Where rekey collapses the
// acknowledgement into a synchronous delivery and commits locally, here
// each phase is a distinct control message carried over a pairwise ake
// session, and the coordinator collects acknowledgements concurrently with
// a real deadline. A pluggable per-member link fault lets the timeout,
// quorum-fallback, abort, and partition paths actually run rather than
// merely be described.
//
// Protocol (leader-driven prepare / ack / commit):
//
//  1. PREPARE: the coordinator mints a candidate epoch and sends it, sealed
//     as the first payload of a handshake, to every member, under the
//     offline-delivery policy the Cluster documentation states. A member
//     stages it as pending (not active) and replies with a sealed ACK.
//  2. The coordinator collects ACKs until every member has replied (fast
//     path) or a deadline elapses. It then decides on a quorum (itself plus
//     the members whose ACKs it opened before it stopped collecting). The
//     deadline is a timer started once every PREPARE has been dispatched,
//     and "in time" is approximate: where an ACK and the deadline are both
//     ready, the coordinator takes either, so an ACK that arrived just
//     before the deadline can go uncounted and one that arrived just after
//     it, while the coordinator was opening another, can be counted.
//  3. COMMIT or ABORT: on a quorum the coordinator tells the ACKed members
//     to activate the pending epoch; otherwise it tells them to discard it,
//     and every member keeps its current key.
//
// Security boundary: this is an honest-coordinator, single-process failure
// illustration, not a consensus or Byzantine-fault-tolerant protocol. ACK and
// decision messages name only the candidate epoch. A production protocol must
// bind them to one canonical proposal (cluster, transition slot, leader term,
// configuration, previous epoch, roster and key commitment), persist
// vote/decision state, and obtain the decision from a consensus log or a
// suitable quorum proof. A proposal digest by itself does not stop a malicious
// coordinator from issuing different proposals to different members. See
// internal/reference/README.md.
//
// A member reached too late to be counted (a slow link) stages a pending
// epoch that is never committed. On an aborted rotation the coordinator sweeps
// that candidate from every member before returning, so none is left staged.
// On a committed rotation the late member is a straggler and clears its pending
// candidate when it Recovers (or on its next rotation).

// linkFault models how the simulated network treats one member's exchange, so
// a test can drive the protocol's failure paths deterministically.
type linkFault int

const (
	linkOK             linkFault = iota // delivered promptly; the member ACKs in time
	linkSlow                            // delivered after the deadline; the ACK is too late to count
	linkDrop                            // never delivered; the member never stages or ACKs
	linkCommitDrop                      // PREPARE delivered and ACKed, but COMMIT to it is lost
	linkSlowInvalidACK                  // delivered late, then its ACK ciphertext is corrupted (test seam)
)

// AsyncRotator runs an explicit prepare/ack/commit rotation over a
// Cluster's members. Defaults: a 200ms ACK deadline and a 1s "slow" delay
// (comfortably past the deadline). Tests may shorten both.
type AsyncRotator struct {
	c        *Cluster
	AckWait  time.Duration
	SlowWait time.Duration
	faults   map[string]linkFault
}

// NewAsyncRotator returns a rotator over the cluster with default timings.
func (c *Cluster) NewAsyncRotator() *AsyncRotator {
	return &AsyncRotator{
		c:        c,
		AckWait:  200 * time.Millisecond,
		SlowWait: 1 * time.Second,
		faults:   make(map[string]linkFault),
	}
}

// setFault configures the link to a member. The setting persists across
// Rotate calls until changed (pass linkOK to clear it). Unexported: its
// linkFault argument is unexported, so it is a test seam, not caller API.
func (r *AsyncRotator) setFault(memberID string, f linkFault) { r.faults[memberID] = f }

// Rotate runs one prepare/ack/commit rotation. It distinguishes the
// DECISION from CONVERGENCE:
//
//   - committed reports whether a quorum was reached and the coordinator
//     committed the new epoch. Once true, the decision is final (as in any
//     two-phase commit); a member that later fails to receive the COMMIT
//     does not undo it.
//   - stragglers lists the members that are NOT on the committed epoch:
//     those that never ACKed (dropped or slow) and those that ACKed but
//     whose COMMIT delivery failed. They have not activated the newly
//     committed epoch and still hold their prior active epoch; they MUST
//     be fenced from confidential sends and Recover before they rejoin.
//     A production coordinator records the decision durably and re-delivers
//     or answers recovery queries; here the caller is expected to Recover
//     each straggler. Recovery also requires 4DH: if a straggler's bundle was
//     withdrawn or lists no one-time key, it must first publish a bundle with
//     at least one one-time key. Low-watermark replenishment runs only after a
//     successful reservation, so it cannot restore an absent or empty bundle.
//
// stragglers is empty on an aborted rotation (nothing moved). A non-nil error
// can accompany committed=true when post-decision ACK cleanup or OTK
// replenishment fails; committed remains the authoritative decision.
func (r *AsyncRotator) Rotate() (committed bool, stragglers []string, err error) {
	c := r.c
	if c.coordinator == "" {
		return false, nil, fmt.Errorf("reference: empty cluster")
	}
	members := c.Members()
	coord := c.members[c.coordinator]
	if coord == nil {
		return false, nil, fmt.Errorf("reference: coordinator %q is not in the cluster", c.coordinator)
	}
	if err := coord.checkOpen(); err != nil {
		return false, nil, err
	}
	others := make([]string, 0, len(members)-1)
	for _, id := range members {
		if id != c.coordinator {
			others = append(others, id)
		}
	}
	// Every successfully delivered PREPARE can prompt a reverse 4DH ACK
	// before the collector below has opened an ACK and replenished the
	// coordinator. Provision the full possible ACK fan-in up front so a
	// healthy rotation cannot depend on goroutine scheduling once the roster
	// grows beyond the normal fixed replenishment batch.
	if len(others) > 0 {
		available, err := c.dir.OneTimeKeyCount(coord.ID)
		if err != nil {
			return false, nil, fmt.Errorf("reference: count coordinator one-time keys: %w", err)
		}
		if shortfall := len(others) - available; shortfall > 0 {
			if err := coord.Publish(shortfall); err != nil {
				return false, nil, fmt.Errorf("reference: provision coordinator ACK one-time keys: %w", err)
			}
		}
	}

	keyID, key, err := newGroupKey()
	if err != nil {
		return false, nil, err
	}
	defer zeroBytes(key)

	// PREPARE. The coordinator seals each PREPARE sequentially (its own
	// Party is single-goroutine), then dispatches delivery + the member's
	// staging + ACK to a per-member goroutine. ACK envelopes come back on
	// ackCh; the coordinator opens them on its own goroutine.
	coord.stagePendingKey(keyID, key) // coordinator's self-prepare
	type ack struct {
		env   *Envelope
		otkID ake.OneTimePreKeyID
	}
	ackCh := make(chan ack, len(others))
	var wg sync.WaitGroup
	// Once all workers have stopped, authenticate any envelopes left buffered
	// after collection ended solely to retire the coordinator OTKs they
	// reserved. They are deliberately not added to acked: the collection window
	// has closed because of a deadline, a completed round, or a maintenance
	// error. Receive also scrubs and deletes each private OTK.
	drainLateACKs := func() error {
		wg.Wait()
		close(ackCh)
		var firstErr error
		for a := range ackCh {
			if _, err := coord.Receive(a.env); err != nil {
				// This process created the reservation carried by a, so a failed
				// late delivery may retire it without giving an untrusted sender
				// a generic key-burning primitive.
				coord.retireOneTimeKey(a.otkID)
				if firstErr == nil {
					firstErr = fmt.Errorf("reference: authenticate late ACK from %q: %w", a.env.SenderID, err)
				}
			}
		}
		return firstErr
	}
	dispatched := 0
	for _, mid := range others {
		m := c.members[mid]
		prepare := encodeCtrl(ctrlPrepare, keyID, key)
		prep, sendErr := c.sendControl(coord, m, prepare)
		zeroBytes(prepare) // the encoded PREPARE carries the candidate key
		if sendErr != nil {
			continue // e.g. a withdrawn bundle — treat as unreachable
		}
		dispatched++
		fault := r.faults[mid]
		wg.Add(1)
		go func(m *Party, prep *Envelope, fault linkFault) {
			defer wg.Done()
			switch fault {
			case linkDrop:
				return
			case linkSlow, linkSlowInvalidACK:
				time.Sleep(r.SlowWait) // arrives after the coordinator's deadline
			}
			payload, err := m.Receive(prep)
			if err != nil {
				return
			}
			kind, eid, k, err := decodeCtrl(payload)
			zeroBytes(payload) // decodeCtrl copied the candidate key out
			if err != nil || kind != ctrlPrepare {
				return
			}
			m.stagePendingKey(eid, k)
			zeroBytes(k)
			// The coordinator replenishes its own pool on the single receive
			// goroutine below; doing that here would mutate its private pool
			// concurrently with Receive.
			ackEnv, err := m.sendFourDH(coord.ID, encodeCtrl(ctrlAck, eid, nil))
			if err != nil {
				return
			}
			ackMsg, err := ake.UnmarshalInitialMessage(ackEnv.InitialMessage)
			if err != nil {
				return // sendFourDH always emits a valid message; defensive only
			}
			if fault == linkSlowInvalidACK && len(ackEnv.Ciphertext) > 0 {
				ackEnv.Ciphertext[0] ^= 0x01
			}
			ackCh <- ack{env: ackEnv, otkID: ackMsg.OneTimePreKeyID}
		}(m, prep, fault)
	}

	// Collect ACKs until every successfully dispatched PREPARE replies (fast
	// path) or the deadline elapses. A PREPARE that could not be sent is
	// unreachable, not an outstanding ACK, so it must not force an otherwise
	// complete round to wait out AckWait. Dropped and slow deliveries were
	// dispatched and therefore still exercise the deadline path.
	acked := make(map[string]struct{})
	var replenishErr error
	deadline := time.After(r.AckWait)
collect:
	for len(acked) < dispatched {
		select {
		case a := <-ackCh:
			payload, recvErr := coord.Receive(a.env)
			if recvErr != nil {
				coord.retireOneTimeKey(a.otkID)
			}
			if err := c.replenishOTKs(coord); err != nil {
				replenishErr = err
				break collect
			}
			if recvErr != nil {
				continue
			}
			kind, eid, _, decodeErr := decodeCtrl(payload)
			if decodeErr == nil && kind == ctrlAck && eid == keyID {
				acked[a.env.SenderID] = struct{}{}
			}
		case <-deadline:
			break collect
		}
	}
	if replenishErr != nil {
		lateAckErr := drainLateACKs()
		for _, mid := range members {
			c.members[mid].abortPending(keyID)
		}
		return false, nil, errors.Join(replenishErr, lateAckErr)
	}

	// DECIDE on a quorum (coordinator + in-time ACKs).
	committed = 1+len(acked) >= quorum(len(members))
	kind := ctrlCommit
	if committed {
		coord.commitPending(keyID)
		c.committedGroupKeyID = keyID
	} else {
		coord.abortPending(keyID)
		kind = ctrlAbort
	}
	// Tell each ACKed member to activate or discard its pending epoch. The
	// decision names the epoch, and commitPending/abortPending only act on
	// a matching pending candidate — so a delayed or reordered decision for
	// a superseded proposal is ignored. Track which members actually
	// converged on the committed epoch.
	converged := map[string]bool{c.coordinator: committed}
	for mid := range acked {
		if r.faults[mid] == linkCommitDrop {
			continue // ACKed, but the decision never reaches it → straggler
		}
		m := c.members[mid]
		env, sendErr := c.sendControl(coord, m, encodeCtrl(kind, keyID, nil))
		if sendErr != nil {
			continue // COMMIT undeliverable → this member is a straggler
		}
		payload, recvErr := m.Receive(env)
		if recvErr != nil {
			continue
		}
		if msgKind, eid, _, decErr := decodeCtrl(payload); decErr == nil {
			switch msgKind {
			case ctrlCommit:
				converged[mid] = m.commitPending(eid)
			case ctrlAbort:
				m.abortPending(eid)
			}
		}
	}

	lateAckErr := drainLateACKs()

	// A member reached by a late (linkSlow) PREPARE stages the candidate after
	// the decision, so it is not in `acked` and never got the abort above. On
	// an aborted rotation, sweep the stale candidate from every member so none
	// is left staged until recovery or a later rotation; abortPending(keyID) is
	// a no-op unless that exact candidate is staged. (On commit, a non-
	// converged member is a straggler and clears its pending during Recover.)
	if !committed {
		for _, mid := range others {
			c.members[mid].abortPending(keyID)
		}
	}

	if committed {
		for _, mid := range members {
			if !converged[mid] {
				stragglers = append(stragglers, mid)
			}
		}
	}
	// The collector and late-ACK drain consumed every reserved coordinator key;
	// restore the advertised pool to its normal low-watermark policy.
	replenishErr = c.replenishOTKs(coord)
	return committed, stragglers, errors.Join(lateAckErr, replenishErr)
}

// ---- control-message framing (carried as pairwise ake plaintext) ----

type ctrlKind byte

const (
	ctrlPrepare ctrlKind = 1
	ctrlAck     ctrlKind = 2
	ctrlCommit  ctrlKind = 3
	ctrlAbort   ctrlKind = 4
)

// encodeCtrl frames a control message: kind | u16(len epochID) | epochID
// | key(32, PREPARE only).
func encodeCtrl(kind ctrlKind, epochID string, key []byte) []byte {
	out := make([]byte, 0, 1+2+len(epochID)+len(key))
	out = append(out, byte(kind))
	out = binary.BigEndian.AppendUint16(out, uint16(len(epochID)))
	out = append(out, epochID...)
	if kind == ctrlPrepare {
		out = append(out, key...)
	}
	return out
}

func decodeCtrl(b []byte) (ctrlKind, string, []byte, error) {
	if len(b) < 3 {
		return 0, "", nil, fmt.Errorf("reference: short control message")
	}
	kind := ctrlKind(b[0])
	switch kind {
	case ctrlPrepare, ctrlAck, ctrlCommit, ctrlAbort:
	default:
		return 0, "", nil, fmt.Errorf("reference: unknown control kind %d", kind)
	}
	n := int(binary.BigEndian.Uint16(b[1:3]))
	if len(b) < 3+n {
		return 0, "", nil, fmt.Errorf("reference: truncated control message")
	}
	epochID := string(b[3 : 3+n])
	rest := b[3+n:]
	if kind == ctrlPrepare {
		if len(rest) != GroupKeyLen {
			return 0, "", nil, fmt.Errorf("reference: bad prepare key length")
		}
		return kind, epochID, append([]byte(nil), rest...), nil
	}
	if len(rest) != 0 {
		return 0, "", nil, fmt.Errorf("reference: %d trailing bytes in control message", len(rest))
	}
	return kind, epochID, nil, nil
}
