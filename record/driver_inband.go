// SPDX-License-Identifier: Apache-2.0

package record

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The bounds a Driver puts on in-band rekeys: the aborted attempts in a row,
// of either kind, after which it reports DriverRebuildRequired, and the
// signatures a resend interval that may fail verification at either end.
const (
	maxConsecutiveAborts = 3
	maxInbandFailures    = 4
)

// driverDueAtOnce is what Wake reports for a timer that is due at the zero
// time itself, and for the first check of the in-band schedule of a Driver
// that has not been given the time yet: the earliest time after the zero
// time, which Wake keeps for no timer.
var driverDueAtOnce = time.Time{}.Add(time.Nanosecond)

// setCandidateTimer sets the responder's candidate timer at deadline. The
// timer is set or not by candidateArmed, whatever time it holds: a simulated
// clock can give a deadline at the zero time or before it. The caller holds
// mu.
func (d *Driver) setCandidateTimer(deadline time.Time) {
	d.candidateDeadline, d.candidateArmed = deadline, true
}

// keepCandidatesUntil sets the candidate timer at deadline unless it is set
// at that time or later already. The caller holds mu.
func (d *Driver) keepCandidatesUntil(deadline time.Time) {
	if !d.candidateArmed || deadline.After(d.candidateDeadline) {
		d.setCandidateTimer(deadline)
	}
}

// clearCandidateTimer leaves the responder without a candidate timer. The
// caller holds mu.
func (d *Driver) clearCandidateTimer() {
	d.candidateDeadline, d.candidateArmed = time.Time{}, false
}

// errInbandLimited reports an in-band frame dropped unverified by the limits
// on in-band work: after maxInbandFailures signatures that failed
// verification in one resend interval, and, on the responder, a new offer
// in the resend interval of the last encapsulation.
var errInbandLimited = fmt.Errorf("%w: the limits on in-band work hold this frame back", ErrRekeyState)

// errInbandWithheld reports an answer the responder made after its step's
// rekey timeout, which it does not send, and a repeat of its offer, which
// gets no answer from the cache while that answer's candidate lasts.
var errInbandWithheld = fmt.Errorf("%w: the answer was made after its step's rekey timeout and is withheld", ErrRekeyState)

// errInbandBusy reports an in-band frame dropped unverified because another
// in-band message is being signed or verified.
var errInbandBusy = fmt.Errorf("%w: another in-band message is being signed or verified", ErrRekeyState)

// driverInbandSignal is what a Driver call tells a Link that owns it about
// in-band rekeys, beside DriverOutput.Event: the Link reacts to an in-band
// rekey's end differently from a handshake rekey's.
type driverInbandSignal uint8

const (
	driverInbandNone driverInbandSignal = iota
	// driverInbandCompleted: this endpoint completed an in-band rekey.
	driverInbandCompleted
	// driverInbandAborted: the initiator aborted an in-band attempt. The
	// Event is DriverInbandRekeyAborted, or DriverRebuildRequired when it
	// was the last of maxConsecutiveAborts in a row on a Driver that no Link
	// owns.
	driverInbandAborted
	// driverInbandFollowTimeout: the responder did not follow an in-band
	// transition within RekeyTimeout of its activation, and the Event is
	// DriverRebuildRequired.
	driverInbandFollowTimeout
	// driverInbandEscalate: on a Driver a Link owns, the attempt this call
	// aborted, of either kind, was the last of maxConsecutiveAborts in a
	// row. The Event is the abort's, the Driver stays usable and counts
	// again from zero, and the Link seeks a new channel beside this one.
	driverInbandEscalate
)

// inbandOp is the in-band step a Driver call runs without mu, through both
// its phases where it has a message signed (inbandJob): the context its
// signer gets, and the time at which a Tick ends that context. expired is set
// once the step's attempt has ended, or a Tick has found its deadline
// passed. The initiator then discards what the step returns. The responder
// of a Driver used by itself, whose Channel installs the answer before the
// Driver holds mu again, keeps a candidate the Channel installed but does
// not send its answer, from the cache either, and its candidate timer
// destroys it; the responder of a Driver a Link owns finds the step expired
// before anything is installed, destroys the answer's reservation and keeps
// no candidate of it (finishStep). No second step
// starts while an expired one is outstanding: on the initiator each due time
// that passes meanwhile counts as an aborted attempt, and on the responder
// the candidate timer runs as if no step were outstanding: the Tick that
// expires the step sets it at the step's deadline, unless a handshake
// candidate's deadline is later, so that this Tick, or that later one,
// destroys the reservation and the candidates no confirmation has named.
type inbandOp struct {
	ctx      context.Context
	cancel   context.CancelFunc
	deadline time.Time
	expired  bool
}

// inbandDriverSchedule is the initiator's in-band schedule. It starts at the
// first call that gives the Driver the time (scheduled). A rekey is due at
// due once an application record has passed since the last completed rekey,
// or at once when afterRecords have, but never before notBefore, which an
// abort puts one RekeyInterval on. exhausted stops the schedule.
type inbandDriverSchedule struct {
	scheduled bool
	due       time.Time
	notBefore time.Time
	exhausted bool
}

// inbandDriverLimits are the limits on in-band work: the times of the last
// failed signature verifications, up to maxInbandFailures of them
// (failures, oldest first), and the time of the last answer that cost an
// encapsulation.
type inbandDriverLimits struct {
	failures         []time.Time
	encapsulated     time.Time
	encapsulatedLive bool
}

// inbandDriverResponder is the responder's record of its last in-band
// answer: when the answer was last sent. commitmentInband records, when the
// responder commits, whether the candidate the Channel committed to is its
// in-band one, as the Channel reports it; repeats of the confirmation do not
// change it. answerWithheld is set while the in-band candidate is one
// whose answer was made after its step expired, and is not sent: the
// candidate timer's discard, the responder's activation and a later answer
// clear it, and a commitment that destroys that candidate leaves nothing in
// the cache for it to hold back. Only a Driver used by itself sets it: a
// Driver a Link owns keeps no candidate of an answer whose step expired
// (finishStep).
type inbandDriverResponder struct {
	answerSent       time.Time
	commitmentInband bool
	answerWithheld   bool
}

// unlocked runs step without mu, which the caller holds, and holds it again
// before it returns, a panic included.
func (d *Driver) unlocked(step func()) {
	d.mu.Unlock()
	defer d.mu.Lock()
	step()
}

// beginOp records an in-band step about to run without mu, whose signer's
// context ends at Zero, at deadline as a Tick sees it, and when the step
// ends. For a step that calls the signer, signs is set, and the context also
// ends at most RekeyTimeout of real time after beginOp makes it, as the step
// begins, which is after the call has taken mu: an application that runs its
// timers on the goroutine the signer holds up has no Tick to end it. That
// timeout is the one place a Driver reads the clock; the context's timer runs
// its callback on a goroutine of its own. The caller holds mu.
func (d *Driver) beginOp(deadline time.Time, signs bool) *inbandOp {
	op := &inbandOp{deadline: deadline}
	if signs {
		op.ctx, op.cancel = context.WithTimeout(d.ctx, d.timeout)
	} else {
		op.ctx, op.cancel = context.WithCancel(d.ctx)
	}
	d.op = op
	return op
}

// expireOp ends the context of the step running without mu, if any, and
// marks it expired. The caller holds mu.
func (d *Driver) expireOp() {
	if d.op != nil {
		d.op.cancel()
		d.op.expired = true
	}
}

// endOp ends the step that beginOp recorded. The caller holds mu.
func (d *Driver) endOp(op *inbandOp) {
	op.cancel()
	if d.op == op {
		d.op = nil
	}
}

// startSchedule starts the initiator's in-band schedule at the first call
// that gives the Driver the time. The caller holds mu.
func (d *Driver) startSchedule(now time.Time) {
	if d.inband && d.initiator && !d.scheduled {
		d.scheduled = true
		d.due = now.Add(d.interval)
		d.notBefore = now
	}
}

// scheduleWake passes the time of the idle initiator's next schedule check
// to earliest, also while a step of an attempt that has ended still runs
// without mu: that check then counts an aborted attempt and moves on (see
// startDue). A Driver that has not been given the time yet has its first
// check due at once, which is passed as driverDueAtOnce. A time that is the
// zero time, which a simulated clock can give, is passed as it is: wake
// reports it as driverDueAtOnce. The caller holds mu.
func (d *Driver) scheduleWake(earliest func(time.Time)) {
	if !d.inband || d.exhausted {
		return
	}
	if !d.scheduled {
		earliest(driverDueAtOnce)
		return
	}
	earliest(d.due)
	if d.traffic.Load() >= d.afterRecords {
		earliest(d.notBefore)
	}
}

// inbandDue reports whether an in-band rekey is due on the idle initiator at
// now. The caller holds mu.
func (d *Driver) inbandDue(now time.Time) bool {
	if !d.inband || !d.initiator || !d.scheduled || d.exhausted || d.preAnswer || d.phase != driverIdle || now.Before(d.notBefore) {
		return false
	}
	traffic := d.traffic.Load()
	return traffic >= d.afterRecords || (traffic > 0 && !now.Before(d.due))
}

// setPreAnswer sets or clears preAnswer: a Link sets it on the Driver of its
// own attempt before the answer is opened, and clears it once the answer
// has opened, so that a record that is not the answer, opened in its place,
// starts no in-band rekey and has no signer called.
func (d *Driver) setPreAnswer(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.preAnswer = on
}

// retire puts a Driver that a Link owns, of a channel the Link replaced, in
// receive-only mode for the rest of its life: Receive opens records of the
// peer, counts them and delivers application data, and follows the peer's
// sending epoch as its Channel does, but sends nothing, seals nothing,
// starts and answers no rekey and activates no sending epoch; Seal refuses.
// The attempt in progress, if any, is withdrawn, the candidates no
// confirmation has named are destroyed, the kept first record of an epoch
// is erased, and a step running without mu is expired, so that whatever it
// returns is discarded.
func (d *Driver) retire() {
	d.mu.Lock()
	defer d.mu.Unlock()
	// Set holding mu and sealMu, so that a call that holds either finds it
	// set or finishes first: activate and seal check it under sealMu, and
	// Receive under mu, right before following the peer.
	d.sealMu.Lock()
	d.receiveOnly.Store(true)
	d.sealMu.Unlock()
	d.exhausted = true
	d.expireOp()
	if d.initiator {
		if d.phase != driverIdle {
			_ = d.ch.AbortRekey()
			d.endAttempt()
		}
	} else {
		if d.inband {
			_ = d.ch.DiscardRekeyCandidates()
		} else {
			_ = d.ch.AbortRekey()
		}
		d.answerWithheld, d.keptLive = false, false
		d.clearCandidateTimer()
	}
	clear(d.first)
	d.first = nil
}

// errReceiveOnly is the refusal of a Driver in receive-only mode (retire)
// to seal or to send.
var errReceiveOnly = fmt.Errorf("%w: the Driver of a replaced channel only receives", ErrClosed)

// idleCheck moves the idle initiator's schedule check one interval on when
// it has come and no application record has passed: nothing is due, and
// nothing is sent. The caller holds mu.
func (d *Driver) idleCheck(now time.Time) {
	if d.inband && d.scheduled && !d.exhausted && !now.Before(d.due) && d.traffic.Load() == 0 {
		d.due = now.Add(d.interval)
	}
}

// inbandJob is an in-band step of a Driver between its two phases. The first
// phase, inside tickStep or receiveStep, reserved the step in the Channel
// and built the core of its message: an offer's attempt is reserved and its
// keys are drawn, or an offer of the peer's is verified, the exchange made
// and the next epoch derived into the answer's reservation. What is left is
// the signature. sign calls the signer and nothing else; finishStep, the
// second phase, installs the signed message where the reservation still
// stands and discards it where it does not. A Driver has one job at a time
// (op), and a job is finished or abandoned exactly once.
//
// now is the time the step's call was given and attempt the count of ended
// attempts when an offer's step began. signature and err are what the signer
// returned. discarded says, once the step is finished, why it installed
// nothing, and is nil where it installed its message.
type inbandJob struct {
	op        *inbandOp
	now       time.Time
	attempt   uint64
	offer     *offerSigning
	answer    *answerSigning
	signature []byte
	err       error
	discarded error
}

// errInbandWithdrawn is why a step installed nothing where it was ended
// while its message was to be signed: an offer whose attempt was withdrawn
// or aborted meanwhile, and a step of either kind abandoned unsigned.
var errInbandWithdrawn = fmt.Errorf("%w: the in-band step ended before its message was signed and kept", ErrRekeyState)

// sign has the job's message signed. It is the one part of an in-band step
// that runs without any lock of the Driver's owner: it calls the signer with
// the step's context and reads and writes nothing but the job, which no
// other call touches until finishStep. A signer's error is read here, once,
// and kept as signingError makes it: from then on j.err is not nil exactly
// where the signer failed, and nothing that holds a lock calls a method of
// the signer's error or looks through j.err for another.
func (j *inbandJob) sign() {
	if j.offer != nil {
		j.signature, j.err = j.offer.sign(j.op.ctx)
		return
	}
	j.signature, j.err = j.answer.sign(j.op.ctx)
}

// finishStep is the second phase of the step j, whose signer has returned.
// The Channel installs the signed message after checking that the step's
// reservation still stands, which a withdrawal, a retirement, a commitment
// that supersedes it and Zero end, and then, holding mu, the Driver takes
// the result as the rest of the step: for an offer, the frame to send, or
// the abort of its attempt; for an answer, the frame to send, or why the
// offer is dropped. A step whose attempt ended meanwhile gives nothing: its
// end was reported by the call that ended it. The output holds only what
// this phase adds. It returns the error of a Driver that cannot be used,
// with an empty output.
//
// On a Driver a Link owns, an answer whose step expired while it was signed
// is not installed: holding mu, the Driver finds the step expired, destroys
// its reservation with the next epoch it holds, and drops the offer. Every
// call of such a Driver is made under its Link's lock, so nothing comes
// between that check and the installation. A Driver used by itself installs
// before it holds mu again, keeps the candidate and withholds the answer
// (inbandOp).
func (d *Driver) finishStep(j *inbandJob) (DriverOutput, error) {
	var out DriverOutput
	if j.offer != nil {
		offer, err := d.ch.finishOffer(j.offer, j.signature, j.err)
		d.mu.Lock()
		defer d.mu.Unlock()
		defer d.endOp(j.op)
		withdrawn := d.attempts != j.attempt
		if unusable := d.offerEnded(j.now, j.attempt, offer, err, j.err != nil, &out); unusable != nil {
			j.discarded = unusable
			return DriverOutput{}, unusable
		}
		if j.discarded = err; withdrawn {
			j.discarded = errInbandWithdrawn
		}
		return out, nil
	}
	var answer InbandAnswer
	var err error
	if !d.link {
		answer, err = d.ch.finishAnswer(j.answer, j.signature, j.err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	defer d.endOp(j.op)
	if d.link {
		if j.op.expired {
			d.ch.dropAnswering(j.answer.res)
			if unusable := d.usable(); unusable != nil {
				j.discarded = unusable
				return DriverOutput{}, unusable
			}
			out.Dropped, j.discarded = errInbandWithheld, errInbandWithheld
			return out, nil
		}
		answer, err = d.ch.finishAnswer(j.answer, j.signature, j.err)
	}
	out, unusable := d.answerEnded(j.now, j.op, answer, err, j.err != nil)
	if j.discarded = unusable; unusable == nil {
		j.discarded = out.Dropped
	}
	return out, unusable
}

// abandonStep ends the step j without its signature: its reservation is
// withdrawn from the Channel, if it still stands, and the step is over. It
// is for a step whose signer panicked, and for one whose channel its owner
// gave up before the signer was called. An offer's attempt is left to its
// timeout, as one whose signer failed to return a signature in time.
func (d *Driver) abandonStep(j *inbandJob) {
	if j.offer != nil {
		d.ch.dropReservation(j.offer.held)
	} else {
		d.ch.dropAnswering(j.answer.res)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	j.discarded = errInbandWithdrawn
	d.endOp(j.op)
}

// completeStep runs the rest of the step that out waits for, if any, for a
// call of the Driver itself: the signer without mu, then finishStep, whose
// output it adds to out. A signer's panic, which the application may
// recover, does not leave the step outstanding.
func (d *Driver) completeStep(out *DriverOutput) error {
	j := out.job
	out.job = nil
	if j == nil {
		return nil
	}
	finished := false
	defer func() {
		if !finished {
			d.abandonStep(j)
		}
	}()
	j.sign()
	more, err := d.finishStep(j)
	finished = true
	out.add(more)
	return err
}

// add takes into o what the second phase of an in-band step added to its
// call's output: the frames, the event with its signal, and why the frame
// was dropped.
func (o *DriverOutput) add(more DriverOutput) {
	o.Send = append(o.Send, more.Send...)
	if more.Event != DriverNoEvent {
		o.Event, o.inband = more.Event, more.inband
	}
	if more.Dropped != nil {
		o.Dropped = more.Dropped
	}
}

// startDue starts an in-band attempt if one is due at now, and reports
// whether it did: it reserves the attempt and draws its keys, and leaves
// the offer's signature to the second phase of the step, which out then
// waits for (out.job). It returns the error of a Driver that became unusable
// while the keys were drawn. The caller holds mu, which this call releases
// while the keys are drawn. The attempt's deadline and first resend, and the
// next attempt's earliest time after a failed signing, are measured from
// now, the time the call was given: a signer that takes long uses up part
// of the attempt, at most RekeyTimeout of real time (beginOp).
//
// While a step of an ended attempt is still outstanding, which a signer or
// a key draw that does not return leaves, no second step starts: the due
// time instead counts as an aborted attempt, with no signer call, so that a
// step that never returns leads to DriverRebuildRequired after the aborts in
// a row, as a peer that never answers does.
func (d *Driver) startDue(now time.Time, out *DriverOutput) (bool, error) {
	if !d.inbandDue(now) {
		return false, nil
	}
	d.phase = driverAwaitingAnswer
	d.attemptInband = true
	d.offerFrame = nil
	if d.op != nil {
		d.attemptAborted(now, out)
		return true, nil
	}
	d.deadline = now.Add(d.timeout)
	d.nextResend = now.Add(d.resend)
	j := &inbandJob{op: d.beginOp(d.deadline, true), now: now, attempt: d.attempts}
	var err error
	func() {
		// The step ends here where nothing is left to sign, a panic of the
		// draw included, and in its second phase otherwise.
		defer func() {
			if j.offer == nil {
				d.endOp(j.op)
			}
		}()
		// The step's context is the Driver's own, which the Channel reads
		// under its locks, so that a Tick that ends the step before the
		// reservation is made leaves none (contextState).
		d.unlocked(func() { j.offer, err = d.ch.prepareOffer(j.op.ctx, true) })
	}()
	if j.offer == nil {
		return true, d.offerEnded(now, j.attempt, InbandOffer{}, err, false, out)
	}
	out.job = j
	return true, nil
}

// offerEnded takes the end of the step that made the offer of the attempt
// that began when attempt attempts had ended: offer, or the error err of
// the Channel or of the signer; signer says err is the signer's, which is
// then not looked into, since the caller holds mu. It returns the error of a
// Driver that cannot be used.
func (d *Driver) offerEnded(now time.Time, attempt uint64, offer InbandOffer, err error, signer bool, out *DriverOutput) error {
	if err := d.usable(); err != nil {
		return err
	}
	if d.attempts != attempt {
		// Withdrawn by StartRekey, or aborted at its timeout by a Tick, which
		// reported it, while the step ran. The Channel released the offer
		// then.
		return nil
	}
	switch {
	case !signer && errors.Is(err, ErrExhausted):
		// No epoch or attempt number is left for an in-band rekey: the
		// schedule stops. Only a new channel goes on rekeying. A signer's
		// error that wraps ErrExhausted is the signer's, and is an abort.
		d.exhausted = true
		d.endAttempt()
	case err != nil:
		// The signer failed, or its context ended: the attempt is over.
		d.attemptAborted(now, out)
	default:
		d.offerFrame = append([]byte{frameInbandOffer}, offer.frame[:]...)
		out.Send = append(out.Send, append([]byte(nil), d.offerFrame...))
	}
	return nil
}

// endAttempt ends the initiator's attempt in progress, completed, aborted or
// withdrawn. The caller holds mu.
func (d *Driver) endAttempt() {
	d.phase = driverIdle
	d.attemptInband = false
	d.offerFrame = nil
	d.attempts++
	d.expireOp()
}

// withdrawInband ends the initiator's in-band attempt for StartRekey, which
// has withdrawn it from the Channel or is about to. It is not an abort.
func (d *Driver) withdrawInband() {
	d.endAttempt()
}

// attemptAborted ends the initiator's attempt that the Channel has aborted
// and reports it in out. An in-band abort puts the next in-band attempt one
// whole RekeyInterval on. With a signer, the last of maxConsecutiveAborts
// aborts in a row makes the Driver unusable and reports
// DriverRebuildRequired instead; attemptAborted then returns true. A Driver
// a Link owns stays usable: it reports the abort with driverInbandEscalate,
// and the Link seeks a new channel beside it. The caller holds mu.
func (d *Driver) attemptAborted(now time.Time, out *DriverOutput) bool {
	inband := d.attemptInband
	d.endAttempt()
	out.Event = DriverRekeyAborted
	if inband {
		out.Event = DriverInbandRekeyAborted
		out.inband = driverInbandAborted
		d.due = now.Add(d.interval)
		d.notBefore = d.due
	}
	if !d.inband {
		return false
	}
	d.aborts++
	if d.aborts < maxConsecutiveAborts {
		return false
	}
	if d.link {
		d.aborts = 0
		out.inband = driverInbandEscalate
		return false
	}
	d.fail()
	out.Event = DriverRebuildRequired
	return true
}

// rekeyCompleted reports in out that this endpoint completed a rekey, an
// in-band one if inband is set. On the initiator it ends the attempt, starts
// the count of aborts in a row again, and starts the in-band schedule from
// now. The caller holds mu.
func (d *Driver) rekeyCompleted(now time.Time, inband bool, out *DriverOutput) {
	out.Event = DriverRekeyCompleted
	if inband {
		out.Event = DriverInbandRekeyCompleted
		out.inband = driverInbandCompleted
	}
	if !d.initiator {
		return
	}
	d.endAttempt()
	d.aborts = 0
	if d.inband {
		d.traffic.Store(0)
		d.due = now.Add(d.interval)
		d.notBefore = now
	}
}

// heldBack returns why an in-band frame that passed the Channel's checks
// before the signature is dropped without its verification, or nil: another
// in-band step running without mu, expired or not; maxInbandFailures failed
// verifications within the last resend interval, counted over a sliding
// window; or, for a frame that would cost an encapsulation, one within the
// last resend interval. The caller holds mu.
func (d *Driver) heldBack(now time.Time, encapsulates bool) error {
	if d.op != nil {
		return errInbandBusy
	}
	if len(d.failures) == maxInbandFailures && now.Before(d.failures[0].Add(d.resend)) {
		return errInbandLimited
	}
	if encapsulates && d.encapsulatedLive && now.Before(d.encapsulated.Add(d.resend)) {
		return errInbandLimited
	}
	return nil
}

// countFailure counts a signature that failed verification at now, keeping
// the times of the last maxInbandFailures. The caller holds mu.
func (d *Driver) countFailure(now time.Time) {
	if len(d.failures) == maxInbandFailures {
		d.failures = append(d.failures[:0], d.failures[1:]...)
	}
	d.failures = append(d.failures, now)
}

// answerCostsEncapsulation reports whether an AnswerInbandRekey that
// returned err encapsulated to the offer's key: it succeeded, or the Channel
// marked its error as one after the encapsulation (ErrInbandEncapsulated),
// whatever refused it then. A refusal before that, the signature's, the
// offer's public keys', or the Channel's checks before the work, costs none.
func answerCostsEncapsulation(err error) bool {
	return err == nil || errors.Is(err, ErrInbandEncapsulated)
}

// inbandIn takes an in-band frame, on a Driver that runs in-band rekeys.
// The caller holds mu, which this call may release while a signature is
// verified and the exchange made; it then returns the error of a Driver that
// became unusable meanwhile, with an empty output. An answer still to be
// signed is left to the second phase of the step (out.job).
func (d *Driver) inbandIn(now time.Time, frame []byte) (DriverOutput, error) {
	var out DriverOutput
	if len(frame) != inbandDriverFrameSize {
		out.Dropped = fmt.Errorf("%w: in-band frame of the wrong length", ErrMalformed)
		return out, nil
	}
	body := [InbandOfferSize]byte(frame[1:])
	if frame[0] == frameInbandOffer {
		if d.initiator {
			out.Dropped = fmt.Errorf("%w: in-band offer sent to the initiator", ErrMalformed)
			return out, nil
		}
		return d.answerOffer(now, &body)
	}
	if !d.initiator {
		out.Dropped = fmt.Errorf("%w: in-band answer sent to the responder", ErrMalformed)
		return out, nil
	}
	return d.completeAnswer(now, &body)
}

// answerOffer is the responder's handling of an offer. While an answer is
// being made without mu, every offer is dropped, a repeat too: the answer
// in the making is not yet the one a repeat would get. Then the Channel's
// checks before the signature, holding mu: the tag, the epoch and the
// attempt, and an exact repeat, which gets the cached answer. Then the
// limits, and only then the verification and the encapsulation, without mu.
// The signature of the answer is left to the second phase of the step,
// which the output then waits for (out.job).
func (d *Driver) answerOffer(now time.Time, body *[InbandOfferSize]byte) (DriverOutput, error) {
	var out DriverOutput
	if d.op != nil {
		out.Dropped = errInbandBusy
		return out, nil
	}
	offer := InbandOffer{frame: *body}
	_, cached, err := d.ch.admitOffer(d.ctx, &offer)
	switch {
	case err != nil:
		out.Dropped = err
		return out, nil
	case cached != nil:
		if d.answerWithheld {
			// The answer was made after its step expired and is not to be
			// sent, from the cache either, until the candidate timer has
			// destroyed it.
			out.Dropped = errInbandWithheld
			return out, nil
		}
		// Anyone who saw the offer can repeat it, so its answer goes out
		// again at most once per resend interval, as a reply does.
		if now.Before(d.answerSent.Add(d.resend)) {
			return out, nil
		}
		d.answerSent = now
		out.Send = append(out.Send, append([]byte{frameInbandAnswer}, cached.frame[:]...))
		return out, nil
	}
	if out.Dropped = d.heldBack(now, true); out.Dropped != nil {
		return out, nil
	}
	j := &inbandJob{op: d.beginOp(now.Add(d.timeout), true), now: now}
	func() {
		// A panic of this work, which the application may recover, unwinds
		// past the charge below: it is charged here instead, and not
		// recovered. The step ends here where nothing is left to sign, and in
		// its second phase otherwise.
		returned := false
		defer func() {
			if !returned {
				d.encapsulated, d.encapsulatedLive = now, true
			}
			if j.answer == nil {
				d.endOp(j.op)
			}
		}()
		// The Driver's own context, read under the Channel's locks, as for
		// an offer (startDue).
		d.unlocked(func() { cached, j.answer, err = d.ch.prepareAnswer(j.op.ctx, true, &offer) })
		returned = true
	}()
	if j.answer != nil {
		// The encapsulation is made, whatever becomes of the answer: a
		// signer's panic unwinds past everything after it.
		d.encapsulated, d.encapsulatedLive = now, true
		out.job = j
		return out, nil
	}
	var answer InbandAnswer
	if cached != nil {
		answer = *cached
	}
	return d.answerEnded(now, j.op, answer, err, false)
}

// answerEnded takes the end of the step that answered an offer at now:
// answer, which the Channel keeps as its in-band candidate, or the error err
// of the Channel or of the signer; signer says err is the signer's, which
// comes after the encapsulation and is then not looked into, since the
// caller holds mu. It returns the output of the step, and the error of a
// Driver that cannot be used with an empty one.
// An answer whose step expired while it was made is kept by the Channel and
// withheld here, which is the path of a Driver used by itself; for a Driver
// a Link owns, finishStep ends such a step before it is installed and does
// not come here with it.
func (d *Driver) answerEnded(now time.Time, op *inbandOp, answer InbandAnswer, err error, signer bool) (DriverOutput, error) {
	var out DriverOutput
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	if !signer && errors.Is(err, ErrInbandSignature) {
		d.countFailure(now)
	}
	if signer || answerCostsEncapsulation(err) {
		d.encapsulated, d.encapsulatedLive = now, true
	}
	if err != nil {
		out.Dropped = err
		return out, nil
	}
	if op.expired {
		// On a Driver used by itself, whose Channel installed the answer
		// before mu was held again; a Driver a Link owns has destroyed the
		// reservation of such a step before anything was installed
		// (finishStep). A Tick found the step's deadline passed while it
		// ran, and did not destroy the reservation at once because a
		// handshake candidate's deadline was later, or the Channel installed
		// the answer as that Tick ran. The candidate is not announced, now or
		// from the cache,
		// and the candidate timer destroys it: at the step's deadline, or
		// at that later handshake candidate's deadline. A resend of the
		// offer after that gets a new answer.
		d.answerWithheld = true
		d.keepCandidatesUntil(op.deadline)
		out.Dropped = errInbandWithheld
		return out, nil
	}
	d.answerWithheld = false
	// The candidate is destroyed if no confirmation names it within the
	// rekey timeout of now, beside a commitment too. A handshake added while
	// the answer was made may have set a later deadline, which stays.
	d.keepCandidatesUntil(now.Add(d.timeout))
	d.answerSent = now
	out.Send = append(out.Send, append([]byte{frameInbandAnswer}, answer.frame[:]...))
	return out, nil
}

// completeAnswer is the initiator's handling of an answer. An answer when
// none is awaited is ignored. The Channel's checks before the signature
// come first, holding mu: the tag, and the epoch and attempt of the offer.
// Then the limits, and only then the verification and the decapsulation,
// without mu. The confirmation goes out as StartRekey's does, and the
// attempt keeps the deadline its offer started.
func (d *Driver) completeAnswer(now time.Time, body *[InbandOfferSize]byte) (DriverOutput, error) {
	var out DriverOutput
	if d.phase != driverAwaitingAnswer || d.offerFrame == nil {
		return out, nil
	}
	answer := InbandAnswer{frame: *body}
	if _, _, err := d.ch.admitAnswer(&answer); err != nil {
		out.Dropped = err
		return out, nil
	}
	if out.Dropped = d.heldBack(now, false); out.Dropped != nil {
		return out, nil
	}
	attempt := d.attempts
	// CompleteInbandRekey calls no signer and takes no context: its step
	// gets no timer of real time.
	op := d.beginOp(d.deadline, false)
	defer d.endOp(op)
	var confirmation RekeyConfirmation
	var err error
	d.unlocked(func() { confirmation, err = d.ch.CompleteInbandRekey(answer) })
	if err := d.usable(); err != nil {
		return DriverOutput{}, err
	}
	// A failed verification counts whatever happened to the attempt
	// meanwhile.
	if errors.Is(err, ErrInbandSignature) {
		d.countFailure(now)
	}
	if d.attempts != attempt {
		// Withdrawn by StartRekey, or aborted at its timeout by a Tick,
		// meanwhile: the Channel's offer, or the transition the answer
		// staged, went with it.
		out.Dropped = err
		if err == nil {
			out.Dropped = ErrRekeyState
		}
		return out, nil
	}
	switch {
	case err != nil:
		// No refusal is a reason to abort: the attempt waits for another
		// answer or its timeout.
		out.Dropped = err
	default:
		d.phase = driverAwaitingReply
		d.offerFrame = nil
		d.confirmation = confirmation
		d.nextResend = now.Add(d.resend)
		out.Send = append(out.Send, controlFrame(controlConfirmation, confirmation))
	}
	return out, nil
}
