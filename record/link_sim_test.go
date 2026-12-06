// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"edo.dev/ake"
)

// This file is the harness of the Link tests: two endpoints, each with one
// Link, joined by a record path and a handshake path in virtual time. Frames
// are delayed, lost, held and replayed as a test asks. Handshakes are real.

const (
	linkResend  = time.Second
	linkTimeout = 30 * time.Second
)

var linkStart = time.Unix(1_800_000_000, 0)

// streamReader is a deterministic byte stream, for the jitter of a Link.
type streamReader struct {
	seed    [32]byte
	counter uint64
	buf     []byte
}

func newStreamReader(label string) *streamReader {
	return &streamReader{seed: sha256.Sum256([]byte(label))}
}

func (r *streamReader) Read(p []byte) (int, error) {
	for i := range p {
		if len(r.buf) == 0 {
			var c [8]byte
			binary.BigEndian.PutUint64(c[:], r.counter)
			r.counter++
			sum := sha256.Sum256(append(r.seed[:], c[:]...))
			r.buf = sum[:]
		}
		p[i] = r.buf[0]
		r.buf = r.buf[1:]
	}
	return len(p), nil
}

// linkParty is one identity with what a handshake toward it needs.
type linkParty struct {
	name   string
	id     *ake.Identity
	params ake.SignParams
	spk    *ake.SignedPreKeyPair
	bundle *ake.VerifiedBundle
	otks   []*ake.OneTimePreKeyPair
}

func newLinkParty(t testing.TB, name string, seed byte) *linkParty {
	t.Helper()
	id := testIdentityFromByte(t, seed)
	t.Cleanup(id.Zero)
	p := &linkParty{name: name, id: id}
	var err error
	p.params = ake.SignParams{Context: "record-test-v1", PartyID: name, Timestamp: linkStart.UTC()}
	if p.spk, err = id.NewSignedPreKey(p.params); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.spk.Zero)
	bundle, err := ake.NewBundle(id, p.spk)
	if err != nil {
		t.Fatal(err)
	}
	p.bundle, err = bundle.Verify(ake.VerifyOptions{
		Context: p.params.Context, ExpectedPartyID: name, ExpectedIdentity: id.Public(),
		Now: p.params.Timestamp.Add(time.Second), MaxAge: time.Hour, MaxFutureSkew: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// prekey returns a fresh one-time prekey of p.
func (p *linkParty) prekey(t testing.TB) *ake.OneTimePreKeyPair {
	t.Helper()
	if len(p.otks) == 0 {
		otks, err := p.id.NewOneTimePreKeys(p.spk, 16)
		if err != nil {
			t.Fatal(err)
		}
		p.otks = otks
	}
	otk := p.otks[0]
	p.otks = p.otks[1:]
	return otk
}

// linkHandshake is one handshake in flight. On the handshake path it is
// named by its number. accept stands for the responder's ake.Accept and
// fails, as that does, once the one-time prekey has been consumed.
type linkHandshake struct {
	digest            ake.InitialMessageDigest
	nonce, ciphertext []byte
	spent             bool
	accept            func() (*ake.PendingSession, error)
	// restore puts the one-time prekey back, as a store that was rolled
	// back to an earlier state would.
	restore func()
}

const linkTestAppInfo = "record-link-test-v1"

// newLinkHandshake starts a handshake from one party to the other and seals
// its purpose record with the options digest given.
func newLinkHandshake(t testing.TB, from, to *linkParty, purpose HandshakePurpose, tag ChannelTag, options LinkOptionsDigest) (*ake.Session, *linkHandshake) {
	t.Helper()
	pair := to.prekey(t)
	record := pair.Public()
	otk, err := record.Verify(to.bundle)
	if err != nil {
		t.Fatal(err)
	}
	x25519, kemSeed, err := pair.Private()
	if err != nil {
		t.Fatal(err)
	}
	spkPublic, _ := to.spk.Public()
	session, initial, err := ake.Initiate(from.id, to.bundle, otk, ake.InitiateOptions{InitiatorID: from.name, AppInfo: linkTestAppInfo})
	if err != nil {
		t.Fatal(err)
	}
	h := &linkHandshake{}
	if h.digest, err = initial.Digest(); err != nil {
		t.Fatal(err)
	}
	if h.nonce, h.ciphertext, err = SealLinkPurpose(session, purpose, tag, options); err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{pair.ID(): pair}}
	h.accept = func() (*ake.PendingSession, error) {
		pending, err := ake.Accept(context.Background(), to.id, to.spk, store, initial, ake.AcceptOptions{
			ExpectedInitiatorID: from.name, ExpectedIdentity: from.id.Public(), ExpectedAppInfo: linkTestAppInfo,
		})
		if err == nil {
			h.spent = true
		}
		return pending, err
	}
	h.restore = func() {
		restored, err := to.id.OneTimePreKeyFromPrivate(ake.OneTimePreKeyRestoreParams{
			SignParams: to.params, SignedPreKeyPublic: spkPublic, ID: record.ID,
			ExpectedX25519Public: record.X25519, ExpectedMLKEMPublic: record.MLKEM,
			X25519Private: x25519, MLKEMSeed: kemSeed, Signature: record.Signature,
		})
		if err != nil {
			t.Fatal(err)
		}
		store.mu.Lock()
		store.keys[restored.ID()] = restored
		store.mu.Unlock()
		h.spent = false
	}
	return session, h
}

type pathKind uint8

const (
	pathRecord pathKind = iota
	pathHandshake
	pathHint
)

// simFrame is one frame in flight.
type simFrame struct {
	at   time.Time
	seq  int
	from *simEnd
	to   *simEnd
	kind pathKind
	data []byte
}

// isAnswer reports whether a record-path frame is an answer frame.
func (f *simFrame) isAnswer() bool {
	return f.kind == pathRecord && len(f.data) > ChannelTagSize && f.data[ChannelTagSize] == frameAnswer
}

// simEnd is one endpoint of the simulation.
type simEnd struct {
	name        string
	party       *linkParty
	peer        *simEnd
	l           *Link
	lives       int
	canInitiate bool
	noTagProbe  bool
	options     func(LinkOptions) LinkOptions
	// rebuilt says the simulation called Rebuild on this end since the end
	// last adopted a channel: its application wants another one.
	rebuilt bool
	// pausedUntil stops the end until then, as a process that is not
	// scheduled: it is given no frames and is not ticked. What arrives
	// meanwhile is passed in when the pause ends, in the order it arrived,
	// and the end is ticked after that.
	pausedUntil time.Time
	// owed is when the Link made the request that the application of this
	// end has not answered yet, neither with a handshake nor with its word
	// that it cannot start one, and zero when it has answered. answerAt is
	// when an application that did not answer at once does, and zero while
	// it has no answer in mind. asked holds the times of the requests the
	// Links of this end made, repeats among them.
	owed, answerAt time.Time
	asked          []time.Time

	delivered  []string
	events     []LinkEvent
	dropped    []error
	handshakes int // new-channel handshakes started
	hints      int // hints sent
	opened     int // outputs with Opened set
	lost       uint64

	// What the simulation saw of this life of the end, kept apart from
	// anything the Link says about its own timers, so that the Link can be
	// held to the rules by it.
	//
	// attemptSince, probeSince and confirmSince are when the simulation
	// first saw the attempt, the probe and the confirmation that are
	// running, and zero when none is. An attempt that a start of the
	// application began with no request standing is seen at that start
	// (starts), also where the same call destroyed the attempt before it,
	// so that no status showed the end without one. probeLate and confirmLate say that
	// the test's deadline was found more than a rekey timeout overdue and
	// given its one further resend interval, which ends at the time held.
	attemptSince, probeSince, confirmSince time.Time
	probeLate, confirmLate                 time.Time
	// taken is when ake.Accept took each of the peer's handshakes that this
	// life of the end admitted.
	taken []time.Time
	// probeStep is the delay a failed probe puts on the next one, as the
	// rules give it: it starts at two resend intervals, doubles with each
	// probe that fails up to eight rekey timeouts, and is halved, when a
	// probe fails, once for every whole eight rekey timeouts since the
	// probe that failed before it, probeFailedAt. Nothing else changes it:
	// no probe that passes, no hint and no adoption. The simulation keeps
	// it only when it is strict.
	//
	// probeHeld is the time until which the last probe that failed holds
	// the next one back. A record of the peer's sets it aside for one
	// probe, which then starts before it, and it holds the probe after
	// that one.
	//
	// tooFarAt is when the first record of the channel in use was refused as
	// too far ahead, with none opened since.
	probeStep     time.Duration
	probeFailedAt time.Time
	probeHeld     time.Time
	tooFarAt      time.Time
	// lastProbe is when the last probe started, running or not. lifted says
	// a record of the peer's has set probeHeld aside for one probe, which
	// has not started yet and for which the seek has not ended. probeAsked
	// says a probe was asked for, by a hint or by such a record, and waits
	// for the limit on probes. seekStalled says the end seeks because a
	// probe failed and for no other reason.
	lastProbe   time.Time
	lifted      bool
	probeAsked  bool
	seekStalled bool

	// The requests for a handshake, as the rules give them from what the
	// simulation saw. It keeps these only when it is strict.
	//
	// reqStep is the request step: the step the next request draws its
	// delay from. The draw itself the simulation does not see, so it holds
	// the times that depend on one as intervals. needLo and needHi bound
	// the time of the next request as the rules last set it, and are zero
	// for a Link that has not asked yet, which asks at its first Tick.
	// needRule names the rule that set them. drawLo and drawHi bound the
	// delay drawn at the last request, which is what the next request waits
	// after the attempt that request started is destroyed unadopted. drawn
	// is the delay that the last request a Tick made showed, by the time the
	// Link set for the next one at that Tick: the repeats of that request
	// come at it.
	// kickAt is when a hint, or a record refused as too far ahead, last
	// brought a request forward.
	// wanted says the Link asked for a handshake and the application has
	// started none since, in a seek that still lasts and in which the
	// channel in use was not given up since: the next start answers that
	// request, whenever it comes. With no request standing, a
	// start is accepted only once the time of the next request has come,
	// and is then charged as that request.
	// charged says the request that stands has doubled the request step,
	// which the application's word that it cannot start a handshake does:
	// until then a Tick at the time of the next request repeats the one
	// that stands, and the start that answers it doubles the step.
	reqStep        time.Duration
	needLo, needHi time.Time
	needRule       string
	drawLo, drawHi time.Duration
	drawn          time.Duration
	kickAt         time.Time
	wanted         bool
	charged        bool
	// heldLo and heldHi bound the end of the delay that a channel given up
	// put on the next request, which a hint does not cut short. They are
	// zero when a seek has begun since, or the application started the
	// request step over.
	heldLo, heldHi time.Time
	// seekAt is when the simulation saw the end begin to seek beside a
	// channel: on a failed probe, or because its application asked.
	// besideAt is when a hint, or a record of the channel in use that was
	// refused as too far ahead, last brought a request forward at an end
	// that seeks beside its channel, which counts for kickAt as well, since
	// hints and such records share one allowance.
	seekAt, besideAt time.Time
	// held says the end held a channel after the last call the simulation
	// made on it, which is what tells LinkUp from LinkReplaced at the next
	// adoption.
	held bool
	// confStep is the confirmation step and givenUpAt when a channel was
	// last given up: on a failed confirmation, or on the peer's abandoned
	// record on the current channel or on an attempt.
	confStep  time.Duration
	givenUpAt time.Time

	// The echoes of this end on the channel in use that its peer is not
	// known to have opened, counted from the frames the simulation carried
	// and not read from the Link (linkSim.echoes). They are those of the
	// channel echoTag in the sending epoch echoEpoch: echoSent since a ready
	// last answered a test of this end, echoTest of them in the test that
	// runs, and echoCarried what the test answered last left behind, which
	// is every echo it sealed but one. echoHeard says a record of the peer's
	// has opened on that channel since this end last sealed the first echo of
	// a test, which is what lets it seal one more first echo once three
	// eighths of MaxSkip are unanswered (echoRoom). echoBeyond says the
	// probe that runs has sealed the one repeat past a quarter of MaxSkip
	// that a record of the peer's draws (echoBeyondDue). echoDue is when the test
	// that runs next repeats its echo: one resend interval after its first
	// echo, and after every Tick that found a repeat due. repeats says the
	// Tick being followed found one due. test names the probe or
	// confirmation this end started last, and heard is the frame of the
	// record path that the call being followed was given.
	echoTag                         ChannelTag
	echoEpoch                       uint32
	echoSent, echoTest, echoCarried uint64
	echoHeard, echoBeyond           bool
	echoDue                         time.Time
	repeats                         bool
	test                            int
	heard                           []byte
	// echoNonce is the nonce that the first echo of the test that runs
	// carried, as the peer's keys read it (peekEcho), and nil where the
	// peer did not hold the channel to read it with.
	echoNonce []byte
	// The rekeys of the channel in use, as the control frames this end sent
	// and its events show them, and not as the Link reports them
	// (linkSim.rekeys). A control frame is not sealed: it shows whether it is
	// a confirmation or a reply, and the epoch and the number of the attempt
	// it is for, which a simRekey holds.
	//
	// On the end that started the channel: rekeyOffered is the attempt whose
	// confirmation it sent last, and rekeyAborted the attempts it withdrew,
	// each noted when LinkRekeyAborted was raised, since a rekey of the
	// channel last completed. rekeySince is when the simulation had it start
	// the rekey that still awaits its reply, by the simulation's account,
	// rekeyTag the channel and rekeyEpoch the sending epoch it started in;
	// rekeySince is zero when there is none. It is set from that start
	// until the end raises LinkRekeyAborted or LinkRekeyCompleted or the
	// channel changes, and a strict simulation holds the Rekeying of the
	// end's status to it. rekeyVerified is when the reply to that rekey
	// verified, which the simulation takes from the frames the end sent:
	// the first record it sent on that channel in the epoch after
	// rekeyEpoch, which its Driver seals in the call that verifies the
	// reply. It is zero until then. From that moment the end awaits no
	// reply, withdraws nothing, and gives its peer one rekey timeout to
	// follow (rebuildDue).
	//
	// On the other end: rekeyReplied is the attempt it sent a reply for
	// last, and rekeyCommitted says it has not followed into a new epoch
	// since. A responder is committed to the attempt it last replied to,
	// from that reply until it follows, and to no other.
	rekeyOffered, rekeyReplied simRekey
	rekeyAborted               []simRekey
	rekeyCommitted             bool
	rekeySince, rekeyVerified  time.Time
	rekeyTag                   ChannelTag
	rekeyEpoch                 uint32
	// What the end that started a rekey sends again while the rekey runs,
	// by the frames the simulation carried for it. rekeySent is when it last
	// sent the confirmation of the rekey that awaits its reply: in the call
	// that started the rekey, and in every Tick since whose output held the
	// confirmation. rekeyFirst is the frame of the first record it sent in
	// the epoch after rekeyEpoch, as bytes, and rekeyFirstSent when it last
	// sent that frame. A strict simulation holds the timers to both (tick):
	// section 12 has the confirmation sent again at the timers that run one
	// resend interval after it was last sent, or later, and at no others,
	// until the reply verifies or the rekey is withdrawn, and the first
	// record of the epoch likewise, as the same bytes, until the peer has
	// followed or the channel ends.
	rekeySent, rekeyFirstSent time.Time
	rekeyFirst                []byte
}

// simRekey names one rekey attempt as a control frame shows it: the epoch
// the rekey leads to and the number of the attempt, as they are encoded.
type simRekey [8]byte

// keepsWithdrawnRekey reports whether e, by the simulation's own record of
// the control frames and events, is committed to an attempt that its peer
// has withdrawn: it sent the reply for that attempt, has not followed into
// a new epoch since, and the peer raised LinkRekeyAborted for exactly that
// attempt, with no rekey of the channel completed since. That is the one
// state in which an end goes on reporting a rekey on a channel at rest.
func (e *simEnd) keepsWithdrawnRekey() bool {
	return e.rekeyCommitted && slices.Contains(e.peer.rekeyAborted, e.rekeyReplied)
}

// rekeysForgotten starts the simulation's record of the rekeys of e over,
// for another channel and for none.
func (e *simEnd) rekeysForgotten() {
	e.rekeyOffered, e.rekeyReplied, e.rekeyAborted = simRekey{}, simRekey{}, nil
	e.rekeyCommitted, e.rekeySince, e.rekeyVerified = false, time.Time{}, time.Time{}
	e.rekeySent, e.rekeyFirstSent, e.rekeyFirst = time.Time{}, time.Time{}, nil
}

// simEcho names an echo by the end that sealed it and the test it belongs
// to, and a ready by the echo it answers. Test 0 is the echo of an attempt,
// which no count holds.
type simEcho struct {
	from *simEnd
	test int
}

// recordHeader reads what a frame of the record path shows of the record it
// carries without a key: the channel tag, the word that holds the direction
// and the epoch, and the sequence number. key names the record among all
// that the simulation carries. ok is false for a frame that is not a record.
func recordHeader(frame []byte) (key string, tag ChannelTag, word uint32, sequence uint64, ok bool) {
	if len(frame) < ChannelTagSize+1+HeaderSize || frame[ChannelTagSize] != frameRecord {
		return "", tag, 0, 0, false
	}
	copy(tag[:], frame)
	h := frame[ChannelTagSize+1:]
	return string(frame[:ChannelTagSize+1+HeaderSize]), tag, binary.BigEndian.Uint32(h[2:6]), binary.BigEndian.Uint64(h[6:14]), true
}

// unanswered is the simulation's count of the echoes of e that its peer is
// not known to have opened, on the channel and in the sending epoch that s
// shows: none where e has sealed no echo there.
func (e *simEnd) unanswered(s LinkStatus) uint64 {
	if !s.Up || s.Tag != e.echoTag || s.Epoch != e.echoEpoch {
		return 0
	}
	return e.echoCarried + e.echoSent
}

// echoRoom reports whether rule 12 lets e seal one more echo on the channel
// and in the sending epoch that s shows, by the simulation's own count
// (linkSim.echoes) and the three shares of MaxSkip the rule names. The echo
// that repeats the one of a running test is sealed only while the echoes
// since the last answer are below a quarter of MaxSkip and the unanswered
// ones below half. The first echo of a test is sealed while the unanswered
// ones are below three eighths; at or past that only if a record of the
// peer's has opened on the channel since the last first echo, and never at
// half. On a channel or in an epoch in which e has sealed no echo, nothing
// is counted.
func (e *simEnd) echoRoom(s LinkStatus, first bool) bool {
	skip := uint64(s.MaxSkip)
	var count, unanswered uint64
	heard := false
	if s.Up && s.Tag == e.echoTag && s.Epoch == e.echoEpoch {
		count, unanswered, heard = e.echoSent, e.echoCarried+e.echoSent, e.echoHeard
	}
	if !first {
		return count < skip/4 && unanswered < skip/2
	}
	return unanswered < 3*(skip/8) || (heard && unanswered < skip/2)
}

// echoBeyondDue reports whether rule 12 has e repeat the echo of the probe
// that runs in a call in which a record of the peer's opened on the channel
// that s shows: the repeats of that probe are refused at a quarter of
// MaxSkip, fewer than half are unanswered, and the probe has not sealed
// such a repeat before.
func (e *simEnd) echoBeyondDue(s LinkStatus) bool {
	skip := uint64(s.MaxSkip)
	if !s.Up || !s.Probing || s.Tag != e.echoTag || s.Epoch != e.echoEpoch || e.echoBeyond {
		return false
	}
	return e.echoSent >= skip/4 && e.echoCarried+e.echoSent < skip/2
}

// linkUnanswered reads the Link's own count of the same echoes, and the half
// of MaxSkip that it may not pass. A count the Link keeps from an earlier
// sending epoch is one it starts over at the next echo, and is read as none.
func (e *simEnd) linkUnanswered() (count, half uint64) {
	l := e.l
	l.mu.Lock()
	defer l.mu.Unlock()
	half = l.maxSkip / 2
	if l.current == nil {
		return 0, half
	}
	if epoch, err := l.current.drv.Epoch(); err != nil || epoch != l.echoEpoch {
		return 0, half
	}
	return l.echoesCarried + l.echoes, half
}

// attemptTag reads the tag of the attempt of the Link, to tell the echoes of
// an attempt from those of the channel in use.
func (e *simEnd) attemptTag() (tag ChannelTag, pending bool) {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	if e.l.attempt == nil {
		return tag, false
	}
	return e.l.attempt.tag, true
}

// reset forgets what the simulation saw of an end's Link, for a new one.
func (e *simEnd) reset() {
	e.attemptSince, e.probeSince, e.confirmSince = time.Time{}, time.Time{}, time.Time{}
	e.probeLate, e.confirmLate = time.Time{}, time.Time{}
	e.taken = nil
	e.probeStep, e.probeFailedAt, e.probeHeld = 2*linkResend, time.Time{}, time.Time{}
	e.tooFarAt = time.Time{}
	e.lastProbe, e.lifted, e.probeAsked, e.seekStalled = time.Time{}, false, false, false
	e.reqStep, e.needLo, e.needHi, e.needRule = e.baseStep(), time.Time{}, time.Time{}, ""
	e.drawLo, e.drawHi, e.drawn, e.kickAt, e.wanted, e.charged = 0, 0, 0, time.Time{}, false, false
	e.heldLo, e.heldHi = time.Time{}, time.Time{}
	e.seekAt, e.besideAt, e.held = time.Time{}, time.Time{}, false
	e.confStep, e.givenUpAt = e.l.resend(), time.Time{}
	e.owed, e.answerAt = time.Time{}, time.Time{}
	e.echoTag, e.echoEpoch = ChannelTag{}, 0
	e.echoSent, e.echoTest, e.echoCarried = 0, 0, 0
	e.echoHeard, e.echoBeyond, e.echoDue, e.repeats = false, false, time.Time{}, false
	e.test, e.heard = 0, nil
	e.rekeysForgotten()
}

// owes reports whether the application of e has a request before it that
// it has not answered, in a seek that still lasts.
func (e *simEnd) owes() bool { return e.wanted && !e.owed.IsZero() }

// baseStep is where the request step starts: one resend interval for the end
// with the lower identity key and two for the other.
func (e *simEnd) baseStep() time.Duration {
	local, peer := e.party.id.Public(), e.peer.party.id.Public()
	if bytes.Compare(local[:], peer[:]) < 0 {
		return e.l.resend()
	}
	return 2 * e.l.resend()
}

// steps reads the request step and the confirmation step of the Link, which
// the simulation compares with its own.
func (e *simEnd) steps() (request, confirmation time.Duration) {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	return e.l.step, e.l.confStep
}

// probeStepOf reads the probe step of the Link, which the simulation
// compares with its own likewise. The delay that a failed probe puts on the
// next one shows the step only once it is longer than the limit of one
// probe per rekey timeout leaves, which takes four failures in a row; the
// step itself shows at once what a probe that passed, a hint or an adoption
// did to it.
func (e *simEnd) probeStepOf() time.Duration {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	return e.l.probeStep
}

// probeLimit is the time before which the rules allow no probe: one rekey
// timeout after the last probe started, and not before the time a failed
// probe holds probes back until, unless a record of the peer's has set that
// time aside. It is the zero time for a Link that has started no probe.
func (e *simEnd) probeLimit() time.Time {
	if e.lastProbe.IsZero() {
		return time.Time{}
	}
	limit := e.lastProbe.Add(e.l.timeout())
	if !e.lifted && e.probeHeld.After(limit) {
		limit = e.probeHeld
	}
	return limit
}

// besideWait is the time before which a seek that a failed probe begins
// makes no request: eight rekey timeouts after a hint, or a record of the
// channel in use refused as too far ahead, last brought a request forward
// beside a channel. It is the zero time when none has.
func (e *simEnd) besideWait() time.Time {
	if e.besideAt.IsZero() {
		return time.Time{}
	}
	return e.besideAt.Add(linkBackoffCap * e.l.timeout())
}

// rebuildDue reports whether the Driver of the channel in use requires a
// rebuild at a Tick run at the time given: the reply to its rekey verified
// one rekey timeout before it or more, and the peer has not followed. A Tick that then ends
// the channel begins a seek at once, where one that ends it on a failed
// confirmation makes the request wait.
//
// Both are the simulation's own record and not the Driver's phase or its
// deadline. The reply verified when the end first sent a record of the next
// epoch (rekeyVerified), and the peer has followed when the end raised
// LinkRekeyCompleted, which clears that time (rekeys). A Driver that gives
// its peer another time to follow than one rekey timeout from the reply
// therefore ends the channel at a Tick for which this says otherwise, and
// the Tick is held to it (tick, asks).
func (e *simEnd) rebuildDue(now time.Time) bool {
	return !e.rekeyVerified.IsZero() && !now.Before(e.rekeyVerified.Add(e.l.timeout()))
}

// later returns the later of two times.
func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// halved returns a step halved once for every whole ceiling in idle, and not
// below base.
func halved(step, base, ceiling, idle time.Duration) time.Duration {
	for ; idle >= ceiling && step > base; idle -= ceiling {
		step = max(step/2, base)
	}
	return step
}

func (e *simEnd) count(event LinkEvent) int {
	n := 0
	for _, got := range e.events {
		if got == event {
			n++
		}
	}
	return n
}

// linkSim joins two ends.
type linkSim struct {
	t      testing.TB
	now    time.Time
	a, b   *simEnd
	queue  []*simFrame
	seq    int
	shakes []*linkHandshake
	// delay is the one-way delay toward each end, on both paths.
	delayToA, delayToB time.Duration
	// fate decides what happens to a frame when it is sent. It returns
	// whether the frame is lost and how much longer than the path's delay
	// it takes. Nil delivers everything.
	fate func(f *simFrame) (lost bool, extra time.Duration)
	// sent is called for every frame that is sent, lost or not.
	sent func(f *simFrame)
	// damage says whether the first record of a handshake that arrives is
	// damaged on this arrival. Nil damages none.
	damage func() bool
	// damageOf does the same for a test that chooses by the handshake: it
	// is given the handshake's number on the handshake path.
	damageOf func(index int) bool
	// label begins every failure the simulation itself reports: a seeded
	// run puts its seed there.
	label string
	// stream names the jitter stream of both ends: every Link the
	// simulation makes draws its delays from a stream of its own, and
	// another name gives every one of them other draws.
	stream string
	// strict makes the simulation hold the Links to what it saw itself: how
	// long an attempt, a probe and a confirmation may last; when a request
	// for a handshake may be made and by when it is due, with the request
	// step and the confirmation step the rules give; where the limit on
	// probes ends, what delay a failed probe puts on the next, and when a
	// probe that was asked for starts. It is for a run in which every call
	// on a Link goes through the simulation and every option is the test's
	// own: a test that calls a Link directly, or moves the time by hand,
	// leaves the simulation with times that are not the Link's.
	strict bool
	// unasked counts what became of the starts the application made without
	// being asked at that moment (starts).
	unasked unaskedStarts
	// forwarded counts the requests that records refused as too far ahead
	// brought forward, and hintedBeside those that hints brought forward at
	// an end that seeks beside its channel, by the simulation's own account
	// of the rule.
	forwarded, hintedBeside int
	// atDeath counts the hints that arrived at the moment an attempt was
	// destroyed unadopted (hintsAtDeath).
	atDeath hintsAtDeath
	// answers is the application's choice at a request of the Link of e,
	// repeats included: true answers it at once, with a handshake or with
	// its word that it cannot start one (initiate). An application that
	// returns false may set e.answerAt, and answers then (answer); one that
	// sets nothing leaves the request standing. Nil answers every request
	// at once.
	answers func(e *simEnd) bool
	// lateUnasked has an answer that comes at e.answerAt and finds no
	// request standing start a handshake all the same, where the end can:
	// a start nobody asked for at that moment (starts).
	lateUnasked bool
	// repeats counts the Ticks that a strict simulation followed as the
	// repeat of a request that stood unanswered (requested).
	repeats int
	// waited is the time that has passed with a request before the
	// application of either end that it had not answered: what the
	// applications, and not the Links, took. settledWaited is that time
	// between the start of the last call of staysSettled and the moment the
	// pair settled in it.
	waited, settledWaited time.Duration
	// echoOf holds the echoes a strict simulation saw sealed and readyOf the
	// readies that answer them, each by the header of its record
	// (recordHeader). tests numbers the probes and confirmations of both
	// ends, so that no two share a name across a restart.
	echoOf, readyOf map[string]simEcho
	tests           int
	// rests has a pair count as settled while one end is up and seeking
	// with its share of echoes used up (spent), and excused counts the times
	// the pair was found settled for that reason: whoever sets rests holds
	// each of them to what follows from that state.
	rests   bool
	excused int
	// beyondChecked counts the repeats past a quarter of MaxSkip that a
	// record of the peer's drew whose nonce the simulation read and held
	// to the nonce of the probe's first echo (echoes), and beyondUnread
	// those it could not hold so, because the peer's keys read neither the
	// repeat nor the probe's first echo, or not both.
	beyondChecked, beyondUnread int
}

// peekEcho reads the nonce that an echo frame sealed on the channel tag
// carries, with the keys of the peer's current channel, and leaves those
// keys as they were: nothing is opened on the peer's Channel. It reports
// false where the peer does not hold that channel, the record is of an
// epoch the peer does not receive in, or it is not an echo.
func peekEcho(peer *simEnd, tag ChannelTag, frame []byte) (nonce []byte, ok bool) {
	if peer.l == nil || peer.l.linkState == nil || peer.l.current == nil || peer.l.current.tag != tag || len(frame) < ChannelTagSize+1+recordOverhead {
		return nil, false
	}
	d := peer.l.current.drv
	c := d.ch
	record := frame[ChannelTagSize+1:]
	h := record[:HeaderSize]
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if !c.recvLive || h[1] != c.recvDir || binary.BigEndian.Uint32(h[2:6]) != epochWord(c.recvDir, c.recv.epoch) {
		return nil, false
	}
	sequence := binary.BigEndian.Uint64(h[6:14])
	var message [32]byte
	switch state := &c.recv; {
	case sequence < state.next:
		key, found := state.skipped[sequence]
		if !found {
			return nil, false
		}
		message = *key
	case sequence-state.next > 1<<12:
		return nil, false
	default:
		chain := state.chain
		for at := state.next; at <= sequence; at++ {
			var next [32]byte
			ratchetStep(&chain, &message, &next)
			chain = next
		}
	}
	effective, err := effectiveAAD(h, d.aad)
	if err != nil {
		return nil, false
	}
	g, err := makeAEAD(message[:])
	if err != nil {
		return nil, false
	}
	plaintext, err := g.Open(nil, nil, record[HeaderSize:], effective)
	if err != nil || len(plaintext) != 1+linkNonceSize || plaintext[0] != driverEcho {
		return nil, false
	}
	return plaintext[1:], true
}

// hintsAtDeath counts the hints that found an attempt at its deadline, so
// that the call which took the hint destroyed the attempt first: arrived is
// all of them, and forwarded those that the end, holding no channel, let
// bring its next request forward, which is the request the destruction had
// just put a delay on.
type hintsAtDeath struct{ arrived, forwarded int }

// unaskedStarts counts the starts that the Link did not ask for at the
// moment they came: those refused as early, those that answered a request
// which still stood, and those accepted as the request whose time had come.
// lapsed counts the accepted ones that found the attempt of the end past its
// deadline before the timers had run, so that the call destroyed that attempt
// and began another.
type unaskedStarts struct{ early, answered, charged, lapsed int }

// fatalf fails the test with the simulation's label before the message.
func (n *linkSim) fatalf(format string, args ...any) {
	n.t.Helper()
	n.t.Fatalf(n.label+format, args...)
}

func newLinkSim(t testing.TB) *linkSim {
	t.Helper()
	n := &linkSim{t: t, now: linkStart}
	// Preserve the order of the simulation identities. The Link breaks ties
	// by comparing public keys, and its virtual-time schedules depend on
	// which endpoint wins simultaneous handshakes.
	n.a = &simEnd{name: "alice", party: newLinkParty(t, "alice", 0xb2), canInitiate: true}
	n.b = &simEnd{name: "bob", party: newLinkParty(t, "bob", 0xa1), canInitiate: true}
	n.a.peer, n.b.peer = n.b, n.a
	t.Cleanup(func() {
		n.a.l.Zero()
		n.b.l.Zero()
	})
	return n
}

// linkTestOptions are the options of a test Link from one party to another.
func linkTestOptions(local, peer *linkParty) LinkOptions {
	return LinkOptions{
		Driver: DriverOptions{ResendInterval: linkResend, RekeyTimeout: linkTimeout, AAD: []byte("link-test")},
		Local:  local.id.Public(),
		Peer:   peer.id.Public(),
	}
}

// boot gives e a new Link, as at a start or a restart, and ticks it once.
func (n *linkSim) boot(e *simEnd) {
	n.t.Helper()
	if e.l != nil {
		e.l.Zero()
	}
	e.lives++
	opts := linkTestOptions(e.party, e.peer.party)
	opts.Rand = newStreamReader(n.stream + e.name + string(rune('0'+e.lives%10)) + string(rune('a'+e.lives/10%26)))
	if e.options != nil {
		opts = e.options(opts)
	}
	l, err := NewLink(opts)
	if err != nil {
		n.fatalf("%s: NewLink: %v", e.name, err)
	}
	l.noUnknownTagProbe = e.noTagProbe
	e.l = l
	e.rebuilt = false
	e.reset()
	n.tick(e)
}

// rebuild has the application of e ask for another channel.
func (n *linkSim) rebuild(e *simEnd) {
	n.t.Helper()
	before := e.l.Status()
	out, err := e.l.Rebuild(n.now)
	if err != nil {
		n.fatalf("%s: Rebuild: %v", e.name, err)
	}
	// A Link that did not seek asks at its next Tick, which is due now.
	if wake := e.l.Wake(); !before.Seeking && (wake.IsZero() || wake.After(n.now)) {
		n.fatalf("%s: after Rebuild on a Link that did not seek, the first request is due in %v", e.name, wake.Sub(n.now))
	}
	e.rebuilt = true
	// Asked while the Link does not seek, the request step starts over, no
	// delay drawn before applies, and the seek that begins asks at once.
	// Asked while it seeks, neither the step nor the time of the next
	// request changes; a probe that passes does not end the seek from then
	// on, and a record of the peer's asks for no probe.
	if !before.Seeking {
		e.reqStep, e.drawLo, e.drawHi = e.baseStep(), 0, 0
		e.needLo, e.needHi, e.needRule = n.now, n.now, "rule 2, by which a seek that begins asks at once"
		e.heldLo, e.heldHi = time.Time{}, time.Time{}
		e.seekAt = n.now
	}
	e.seekStalled = false
	n.handle(e, out)
}

// probes has the application of e ask whether the peer still holds the
// channel, and returns what Probe returned for the caller to act on. A call
// refused for the echoes is held, in a strict simulation, to the
// simulation's own count of them: the refusal is right only where rule 12
// leaves no room for the first echo of a probe (echoRoom). A probe that
// starts is held to the same count when its output is handled (echoes).
func (n *linkSim) probes(e *simEnd) (LinkOutput, error) {
	n.t.Helper()
	// Probe destroys an attempt past its deadline before it does anything
	// else, as every call that takes the time does.
	before := e.l.Status()
	lapsed := n.lapses(e, &before)
	out, err := e.l.Probe(n.now)
	if lapsed {
		n.lapsed(e, "a probe")
	}
	if s := e.l.Status(); n.strict && errors.Is(err, ErrProbeSpent) && e.echoRoom(s, true) {
		n.fatalf("%s: Probe was refused for the echoes left unanswered, and rule 12 leaves room for the first echo of a probe: the simulation counts %d echoes since the last answer and %d left by the test answered last, of a MaxSkip of %d, and a record of the peer's has opened since the last first echo: %v; %s",
			e.name, e.echoSent, e.echoCarried, s.MaxSkip, e.echoHeard, statusString(s))
	}
	return out, err
}

// probe is the application of e asking for a probe: Probe through the
// simulation's account of it (probes), and the output acted on where the
// Link took the call. Two callers ask for their probes here: linkHostile,
// the hostile-peer harness that FuzzLinkHostilePeer and the random scripts
// of TestLinkHostilePeerRandomScripts run, for the probes its scripts make
// up, and TestLinkHostileHintBesideASeekHoldsTheNextSeek. Other tests call
// probes, or Link.Probe directly. A probe asked for here or through probes
// has its echoes in the simulation's count of them, and an attempt that
// the call found past its deadline in its times of the next request.
func (n *linkSim) probe(e *simEnd) (LinkOutput, error) {
	n.t.Helper()
	out, err := n.probes(e)
	if err == nil {
		n.handle(e, out)
	}
	return out, err
}

// resetBackoff has the application of e start the request step over.
func (n *linkSim) resetBackoff(e *simEnd) {
	n.t.Helper()
	before := e.l.Status()
	out, err := e.l.ResetBackoff(n.now)
	if err != nil {
		n.fatalf("%s: ResetBackoff: %v", e.name, err)
	}
	// The step returns to its start and no delay drawn before applies. A
	// Link that seeks makes its next request at once, or, while it holds an
	// attempt, when that attempt has ended.
	e.reqStep, e.drawLo, e.drawHi = e.baseStep(), 0, 0
	e.heldLo, e.heldHi = time.Time{}, time.Time{}
	if before.Seeking {
		e.needLo, e.needHi, e.needRule = n.now, n.now, "rule 2, by which the application starts the request step over and the next request is made at once"
	}
	n.handle(e, out)
}

// refusalAsksProbe reports whether a call that refused a handshake for its
// options, at an end whose status was before, asked for a probe that only
// the limit on probes holds back: rule 5 has a refused handshake ask for a
// probe of the current channel as a hint does, and the Link remembers the
// request until the limit allows.
func refusalAsksProbe(now time.Time, before LinkStatus, out LinkOutput, err error) bool {
	return err == nil && errors.Is(out.Dropped, ErrOptionsMismatch) && before.Up && !before.Attempt &&
		!before.Probing && !before.Confirming && now.Before(before.ProbeAfter)
}

// withLock runs f holding the lock of l and releases it however f ends: a
// call into the Link that panics, or a t.Fatal, then fails the test, where
// a lock left held would have the cleanup that zeroes the Link wait for it
// until the test times out.
func withLock(l *Link, f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

// quietly runs f, which changes the Link from inside as a test does that
// calls its unexported methods, holding the lock of l, and returns the
// reports f made, events and loss count, which it takes off the Link's
// queue: no call of the Link gives them out, as the call that f stands in
// for would have returned them itself.
func quietly(l *Link, f func()) LinkOutput {
	l.mu.Lock()
	defer l.mu.Unlock()
	events, lost := len(l.pending.events), l.pending.lost
	f()
	made := LinkOutput{Events: slices.Clone(l.pending.events[events:]), Lost: l.pending.lost - lost}
	l.pending.events, l.pending.lost = l.pending.events[:events], lost
	return made
}

// start boots both ends.
func (n *linkSim) start() {
	n.t.Helper()
	n.boot(n.a)
	n.boot(n.b)
}

// lower returns the end with the lower identity key, and the other.
func (n *linkSim) lower() (low, high *simEnd) {
	if n.a.l.lower {
		return n.a, n.b
	}
	return n.b, n.a
}

func (n *linkSim) send(from *simEnd, kind pathKind, data []byte) {
	delay := n.delayToB
	if from.peer == n.a {
		delay = n.delayToA
	}
	f := &simFrame{at: n.now.Add(delay), seq: n.seq, from: from, to: from.peer, kind: kind, data: data}
	n.seq++
	if n.sent != nil {
		n.sent(f)
	}
	if n.fate != nil {
		lost, extra := n.fate(f)
		if lost {
			return
		}
		f.at = f.at.Add(extra)
	}
	n.queue = append(n.queue, f)
}

// inject puts a copy of a frame on its way again, to arrive after delay.
func (n *linkSim) inject(f *simFrame, delay time.Duration) {
	n.queue = append(n.queue, &simFrame{at: n.now.Add(delay), seq: n.seq, from: f.from, to: f.to, kind: f.kind, data: f.data})
	n.seq++
}

func handshakeName(index int) []byte {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], uint64(index))
	return raw[:]
}

// initiate answers a request for a handshake.
func (n *linkSim) initiate(e *simEnd) {
	n.t.Helper()
	requested := e.owed
	if len(e.asked) != 0 && requested.IsZero() {
		requested = e.asked[len(e.asked)-1]
	}
	e.owed = time.Time{}
	if !e.canInitiate {
		out, err := e.l.CannotInitiate(n.now)
		if err != nil {
			n.fatalf("%s: CannotInitiate: %v", e.name, err)
		}
		// The application's word that it cannot charges the request, once.
		if e.wanted && !e.charged {
			e.reqStep = min(2*e.reqStep, linkBackoffCap*e.l.timeout())
			e.charged = true
		}
		n.handle(e, out)
		return
	}
	session, h := newLinkHandshake(n.t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	out, err := e.l.StartChannel(n.now, session, handshakeName(len(n.shakes)))
	if err != nil {
		session.Zero()
		// A start in answer to the request the Link has just made is not
		// refused as early, whatever else may refuse it.
		if errors.Is(err, ErrStartEarly) {
			n.fatalf("%s: the Link asked for a handshake and refused the start that answered it: %v; %s", e.name, err, statusString(e.l.Status()))
		}
		// A strict simulation follows whether the request still stands
		// (wanted), and this start answers one that does, at once or late
		// (answer): by rule 3 the request admits its one attempt for as
		// long as the seek lasts and no channel is given up in it, so
		// nothing refuses the start.
		if n.strict {
			n.fatalf("%s: a request for a handshake stands, made %v ago, and the start that answers it was refused: %v; by rule 3 it admits one attempt however long after it the application starts; %s",
				e.name, n.now.Sub(requested), err, statusString(e.l.Status()))
		}
		return
	}
	n.answered(e)
	n.shakes = append(n.shakes, h)
	e.handshakes++
	n.handle(e, out)
}

// answered follows a start that answered the request that stands: it
// doubles the request step unless the application's word that it could not
// start a handshake did so for this request, and the request is over.
func (n *linkSim) answered(e *simEnd) {
	if e.wanted && !e.charged {
		e.reqStep = min(2*e.reqStep, linkBackoffCap*e.l.timeout())
	}
	e.wanted, e.charged = false, false
	e.owed = time.Time{}
}

// answer is the application of e answering a request later than the Link
// made it. The request that stands is answered as initiate answers one, and
// the start doubles the request step unless the application's word that it
// could not start a handshake did so for this request. Where no request
// stands any more, the application starts a handshake nobody asked for if
// the simulation has it do so (lateUnasked), and does nothing otherwise.
//
// Whether the request still stands is what the simulation followed
// (wanted). A channel given up ends a request, and only a strict simulation
// follows that, so an answer that comes later than its request is for a
// strict simulation and fails any other. The Link is held to that record:
// a start that answers a request which stands by it is accepted, and a
// refusal of any kind fails the run (initiate).
func (n *linkSim) answer(e *simEnd) {
	n.t.Helper()
	if !n.strict {
		n.fatalf("%s answers a request later than it was made, and the simulation is not strict: it does not know whether a channel given up has ended that request", e.name)
	}
	switch {
	case e.wanted:
		n.initiate(e)
	case n.lateUnasked && e.canInitiate:
		n.starts(e)
	}
}

// starts has the application of e start a handshake that the Link did not
// ask for at this moment, as one does that starts whenever the status says
// the Link seeks. The rules decide what becomes of it. It is refused while
// the Link does not seek or holds an attempt. It answers a request that
// still stands (wanted), and doubles the request step for it unless that
// request did already (answered). With none standing it is refused before
// the time of the next request, and from that time on it is accepted and is
// that request: the delay to the next one is drawn and the request step
// doubles.
// The simulation knows that time within the delay the Link drew, so between
// the earliest and the latest it can be either result is right, and an
// accepted start is charged all the same.
func (n *linkSim) starts(e *simEnd) {
	n.t.Helper()
	before := e.l.Status()
	lapsed := n.lapses(e, &before)
	session, h := newLinkHandshake(n.t, e.party, e.peer.party, PurposeNewChannel, ChannelTag{}, e.l.optDigest)
	out, err := e.l.StartChannel(n.now, session, handshakeName(len(n.shakes)))
	if err != nil {
		session.Zero()
	}
	var want error
	switch {
	case before.Attempt:
		want = ErrAttemptPending
	case !before.Seeking:
		want = ErrNotSeeking
	case e.wanted:
	case n.now.Before(e.needLo):
		want = ErrStartEarly
	case n.now.Before(e.needHi) && errors.Is(err, ErrStartEarly):
		want = ErrStartEarly
	}
	if n.strict && !errors.Is(err, want) {
		n.fatalf("%s: a start that the Link did not ask for returned %v; by rule 3 it is %v: a request stands unanswered: %v; the next request is due in %v to %v by %s; %s",
			e.name, err, want, e.wanted, e.needLo.Sub(n.now), e.needHi.Sub(n.now), e.needRule, statusString(before))
	}
	switch {
	case errors.Is(err, ErrStartEarly):
		n.unasked.early++
	case err == nil && e.wanted:
		n.unasked.answered++
	case err == nil:
		n.unasked.charged++
	}
	if lapsed && err == nil {
		n.unasked.lapsed++
	}
	if err != nil {
		// A refusal leaves the Link as it was, but for an attempt past its
		// deadline, which the call destroyed.
		n.handle(e, LinkOutput{})
		return
	}
	// An accepted start begins an attempt at this moment, which lasts one
	// rekey timeout from it, also where the call first destroyed an attempt
	// that was past its deadline: nothing of that one is left in this one.
	if started, deadline := e.attemptTimes(); !started.Equal(n.now) || !deadline.Equal(n.now.Add(e.l.timeout())) {
		n.fatalf("%s: a start was accepted and the attempt it began started %v ago and ends in %v; by rule 3 an attempt begins at its start and lasts %v", e.name, n.now.Sub(started), deadline.Sub(n.now), e.l.timeout())
	}
	e.attemptSince = n.now
	if n.strict && !e.wanted {
		n.requested(e, true)
	}
	n.answered(e)
	n.shakes = append(n.shakes, h)
	e.handshakes++
	n.handle(e, out)
}

// attemptTimes reads when the attempt of the Link started and when it ends,
// and returns zero times for a Link that holds none.
func (e *simEnd) attemptTimes() (started, deadline time.Time) {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	if e.l.attempt == nil {
		return time.Time{}, time.Time{}
	}
	return e.l.attempt.started, e.l.attempt.deadline
}

// nextRequest reads the time the Link has set for its next request.
func (e *simEnd) nextRequest() time.Time {
	e.l.mu.Lock()
	defer e.l.mu.Unlock()
	return e.l.nextNeed
}

// requested follows one request for a handshake in a strict simulation.
// byStart says a start made it that no request stood for: the delay to the
// next request is drawn from 1 to 1.5 times the request step, and the step
// doubles. Otherwise a Tick made it, and the step stays as it is until the
// request is answered. Where a request stood that nothing had charged, and
// the application did not start the step over since, the Tick repeated that
// one: the next request comes the delay of that request after this moment,
// and nothing is drawn. The delay of a request that a Tick makes is read
// from the Link at that Tick, held to the step it is drawn from, and every
// repeat of the request is held to that delay exactly.
func (n *linkSim) requested(e *simEnd, byStart bool) {
	n.t.Helper()
	step := e.reqStep
	switch {
	case byStart:
		e.reqStep = min(2*step, linkBackoffCap*e.l.timeout())
	case e.wanted && !e.charged && e.drawHi > 0:
		// The repeat comes the delay of the request after this moment, to
		// the nanosecond: the delay the Link showed when it made the request
		// (drawn), and not another one from the same step.
		n.repeats++
		e.needLo, e.needHi = n.now.Add(e.drawn), n.now.Add(e.drawn)
		e.needRule = "rule 2, by which a request that stands is repeated the delay it drew after it was last made"
		if got := e.nextRequest().Sub(n.now); got != e.drawn {
			n.fatalf("%s: a Tick repeated the request that stands and set the next repeat %v ahead; the request drew a delay of %v, and by rule 2 every repeat comes at that delay, with nothing drawn anew", e.name, got, e.drawn)
		}
		if got, _ := e.steps(); got != step {
			n.fatalf("%s: a Tick repeated the request that stands and the request step is %v; by rule 2 a repeat leaves it at %v", e.name, got, step)
		}
		return
	default:
		e.charged = false
		// The Link shows the delay it drew by the time it sets for the next
		// request, and a repeat of this request is held to it.
		e.drawn = e.nextRequest().Sub(n.now)
		if !within(e.drawn, step) {
			n.fatalf("%s: a Tick made a request and set the next one %v ahead; by rule 2 the delay is drawn from 1 to 1.5 times the request step of %v", e.name, e.drawn, step)
		}
	}
	e.drawLo, e.drawHi = step, step+step/2
	e.needLo, e.needHi = n.now.Add(e.drawLo), n.now.Add(e.drawHi)
	e.needRule = "rule 2, by which the next request comes a delay of 1 to 1.5 times the request step after this one"
	if got, _ := e.steps(); got != e.reqStep {
		n.fatalf("%s: after a request that drew its delay from a step of %v the request step is %v; by rules 2 and 3 it is %v: a start that is the request doubles it, and a request of the timers leaves it until it is answered", e.name, step, got, e.reqStep)
	}
}

// rekey starts a rekey of the current channel on its initiator.
func (n *linkSim) rekey() error {
	n.t.Helper()
	e := n.a
	if !e.l.Status().Initiator {
		e = n.b
	}
	before := e.l.Status()
	tag := before.Tag
	session, h := newLinkHandshake(n.t, e.party, e.peer.party, PurposeRekey, tag, e.l.optDigest)
	out, err := e.l.StartRekey(n.now, session, tag, handshakeName(len(n.shakes)))
	if err != nil {
		session.Zero()
		return err
	}
	n.shakes = append(n.shakes, h)
	// The attempt awaits its reply from this moment, for one rekey timeout
	// (withdraws), and the end reports a rekey from this call on (rekeys).
	e.rekeySince, e.rekeyVerified, e.rekeyTag, e.rekeyEpoch = n.now, time.Time{}, tag, before.Epoch
	n.handle(e, out)
	return nil
}

// withdraws reports whether the timers of e, run now, find a rekey to
// withdraw: the simulation had e start one a rekey timeout ago or more
// (rekey), and by the simulation's own record it is still the attempt in
// flight on the channel it was started on and no reply to it has verified:
// the end has raised neither LinkRekeyAborted nor LinkRekeyCompleted since,
// its channel has not changed, and it has sent no record of the next epoch
// (rekeyVerified). Section 12 has the initiator withdraw such an attempt,
// and the Link report it with LinkRekeyAborted, at the timers that find it
// so, each time. tracked says the simulation follows a rekey of e that
// awaits its reply: where it does, the timers report a withdrawal exactly
// when this says so. In a strict simulation nothing here is read from the
// Link: an end that does not say it is rekeying is held to the withdrawal
// all the same.
//
// A simulation that is not strict may have had calls made on the Link that
// it did not see, and with them the end of the rekey. There the status
// before the timers must show the attempt as well, and a status without it
// ends the simulation's record of the rekey.
func (n *linkSim) withdraws(e *simEnd, before LinkStatus) (due, tracked bool) {
	if e.rekeySince.IsZero() || !e.rekeyVerified.IsZero() {
		return false, false
	}
	if !n.strict && (!before.Up || !before.Initiator || !before.Rekeying || before.Tag != e.rekeyTag || before.Epoch != e.rekeyEpoch) {
		if !before.Up || !before.Rekeying || before.Tag != e.rekeyTag {
			e.rekeySince = time.Time{}
		}
		return false, false
	}
	return !n.now.Before(e.rekeySince.Add(e.l.timeout())), true
}

// handle carries out what a Link asked for, and checks what holds of every
// output. It is given the output of the call that was just made on e.
func (n *linkSim) handle(e *simEnd, out LinkOutput) {
	n.t.Helper()
	e.events = append(e.events, out.Events...)
	e.lost += out.Lost
	// The events of a call agree with the status after it: the last word
	// on whether there is a channel is the status's, and a channel that
	// answered again is one the Link holds.
	status := e.l.Status()
	n.rekeys(e, out, status)
	for _, event := range out.Events {
		switch event {
		case LinkUp, LinkReplaced:
			// LinkUp is for an end that held no channel and LinkReplaced
			// for one that did, by what the simulation saw after the call
			// before this one and of the events of this one so far.
			if n.strict && (event == LinkReplaced) != e.held {
				n.fatalf("%s raised %q for an adoption, and held a channel before it: %v; events %v", e.name, event, e.held, out.Events)
			}
			e.held = true
			e.rebuilt = false
			// An adoption ends the attempt and whatever test ran on the
			// channel before; the new channel's confirmation is another.
			e.attemptSince, e.probeSince, e.confirmSince = time.Time{}, time.Time{}, time.Time{}
			e.tooFarAt = time.Time{}
			// It ends the seek, and with it what the seek left open: a
			// probe that was asked for is answered by the adoption, and a
			// delay that was set aside for one probe of the channel before
			// holds probes back again.
			e.lifted, e.probeAsked, e.seekStalled = false, false, false
			// A request that stood unanswered is over with the seek.
			e.wanted = false
		case LinkDown:
			e.held = false
			e.probeSince, e.confirmSince, e.tooFarAt = time.Time{}, time.Time{}, time.Time{}
			// The channel is destroyed: there is nothing left to probe, and
			// a delay that was set aside for one probe of it holds again.
			e.lifted, e.probeAsked, e.seekStalled = false, false, false
		case LinkRecovered:
			e.seekStalled, e.wanted = false, false
			if !status.Up || status.Seeking {
				n.fatalf("%s: recovered with the status %s; events %v", e.name, statusString(status), out.Events)
			}
		}
	}
	e.held = status.Up
	n.echoes(e, out, status)
	n.observe(e, status)
	for i := len(out.Events) - 1; i >= 0; i-- {
		event := out.Events[i]
		if event != LinkUp && event != LinkReplaced && event != LinkDown {
			continue
		}
		if status.Up != (event != LinkDown) {
			n.fatalf("%s: events %v, and the status after them is %s", e.name, out.Events, statusString(status))
		}
		break
	}
	if out.Dropped != nil {
		e.dropped = append(e.dropped, out.Dropped)
		if out.Delivered {
			n.fatalf("%s: delivered a frame it dropped for %v", e.name, out.Dropped)
		}
	}
	if out.Delivered {
		e.delivered = append(e.delivered, string(out.Plaintext))
		if !out.Opened {
			n.fatalf("%s: delivered data from a frame that did not open", e.name)
		}
	}
	if out.Opened {
		e.opened++
		// A Link with a Signer keeps a replaced channel for receiving, also
		// once the channel that replaced it is gone.
		retired := false
		withLock(e.l, func() { retired = e.l.retiredBy(out.OpenedAt.Tag) != nil })
		if !e.l.Status().Up && len(out.Events) == 0 && !retired {
			n.fatalf("%s: a record opened with no channel in use", e.name)
		}
	}
	for _, frame := range out.Send {
		n.send(e, pathRecord, frame)
	}
	for _, raw := range out.SendHandshake {
		n.send(e, pathHandshake, raw)
	}
	if out.SendHint {
		e.hints++
		n.send(e, pathHint, nil)
	}
	// A request that is over is owed no answer.
	if !e.wanted {
		e.owed = time.Time{}
	}
	if out.NeedHandshake {
		e.wanted = true
		e.asked = append(e.asked, n.now)
		if e.owed.IsZero() {
			e.owed = n.now
		}
		if n.answers == nil || n.answers(e) {
			n.initiate(e)
		}
	}
}

// rekeys follows what one call did to the rekeys of the channel e holds, from
// the events of the call and the control frames it sent, and from nothing
// the Link says of its Driver. It is given the output of the call and the
// status after it.
//
// The end that started a channel starts its rekeys. The attempt it is on is
// the one whose confirmation it sent last; LinkRekeyAborted withdraws that
// attempt, and LinkRekeyCompleted ends the rekey, after which the other end
// holds nothing of an attempt withdrawn before. The other end is committed
// to an attempt from the moment it sends the reply for it, and to that one
// only, until it follows into the new epoch, which its own
// LinkRekeyCompleted reports. Another channel, or none, starts all of it
// over.
//
// A strict simulation holds the Link to that record: an end that did not
// start its channel reports a rekey exactly while it is committed. One that
// reports a rekey with no reply sent, as while it only keeps a confirmation
// that matches no handshake, reports what the rules do not call a rekey.
func (n *linkSim) rekeys(e *simEnd, out LinkOutput, s LinkStatus) {
	n.t.Helper()
	for _, event := range out.Events {
		switch event {
		case LinkRekeyAborted:
			// A rekey whose reply verified is not withdrawn: from that
			// moment it ends completed, or with the channel. The end sent
			// the first record of the next epoch when the reply verified,
			// which is how the simulation knows.
			if n.strict && !e.rekeyVerified.IsZero() {
				n.fatalf("%s reports its rekey withdrawn %v after the reply to it verified, by the first record of the next epoch that it sent then; a rekey whose reply verified ends completed or with its channel; events %v; %s",
					e.name, n.now.Sub(e.rekeyVerified), out.Events, statusString(s))
			}
			e.rekeyAborted = append(e.rekeyAborted, e.rekeyOffered)
			e.rekeySince, e.rekeyVerified = time.Time{}, time.Time{}
		case LinkRekeyCompleted:
			e.rekeyAborted, e.rekeySince, e.rekeyVerified = nil, time.Time{}, time.Time{}
			e.rekeyCommitted = false
		case LinkUp, LinkReplaced, LinkDown:
			e.rekeysForgotten()
		}
	}
	for _, frame := range out.Send {
		// The first record the end sends in the epoch after the one its
		// rekey started in, on the channel of that rekey: its Driver seals
		// it when the reply verifies, and at no other moment.
		if _, tag, word, _, ok := recordHeader(frame); ok && !e.rekeySince.IsZero() && e.rekeyVerified.IsZero() &&
			tag == e.rekeyTag && word&^(1<<31) == e.rekeyEpoch+1 {
			e.rekeyVerified = n.now
			e.rekeyFirst, e.rekeyFirstSent = bytes.Clone(frame), n.now
		} else if !e.rekeyVerified.IsZero() && bytes.Equal(frame, e.rekeyFirst) {
			e.rekeyFirstSent = n.now
		}
		if !s.Up || len(frame) != ChannelTagSize+controlFrameSize || frame[ChannelTagSize] != frameControl || !bytes.Equal(frame[:ChannelTagSize], s.Tag[:]) {
			continue
		}
		var attempt simRekey
		copy(attempt[:], frame[ChannelTagSize+2:])
		switch frame[ChannelTagSize+1] {
		case controlConfirmation:
			e.rekeyOffered = attempt
			e.rekeySent = n.now
		case controlReply:
			e.rekeyReplied, e.rekeyCommitted = attempt, true
		}
	}
	if n.strict && s.Up && !s.Initiator && s.Rekeying != e.rekeyCommitted {
		n.fatalf("%s, which did not start its channel, reports a rekey: %v; by the control frames it sent and its events it is committed to an attempt it has not followed: %v (the last reply it sent is for the epoch and attempt %x); %s",
			e.name, s.Rekeying, e.rekeyCommitted, e.rekeyReplied[:], statusString(s))
	}
	// The end that started the channel reports a rekey from the call that
	// starts one until the call that raises LinkRekeyCompleted or
	// LinkRekeyAborted, through the wait for its reply and the wait for its
	// peer to follow alike, and at no other time. The simulation's record of
	// that is its own (rekey, and the events above).
	if running := !e.rekeySince.IsZero(); n.strict && s.Up && s.Initiator && s.Rekeying != running {
		n.fatalf("%s, which started its channel, reports a rekey: %v; by the simulation's record of the rekeys it started and of the events that end one, a rekey is running: %v (started %v ago, its reply verified: %v); %s",
			e.name, s.Rekeying, running, n.now.Sub(e.rekeySince), !e.rekeyVerified.IsZero(), statusString(s))
	}
}

// echoes follows, in a strict simulation, what one call did to the echoes of
// e that its peer is not known to have opened, and holds the Link's count to
// the result. It is given the output of the call and the status after it,
// before observe has noted the tests that run.
//
// The count is made from the frames the simulation carries and from nothing
// the Link says of its echoes. A record shows its channel, epoch and
// sequence number in the clear and not its type, so the type is told by the
// rules. On its channel in use a Link seals, by itself, the record that
// opens a sending epoch, which is numbered zero in an epoch after the first
// and is not counted; one ready for every echo of the peer's that opens,
// which is the first record it seals in the call that took the echo; and
// echoes, at most one in a call. An echo sealed in the call that starts a
// probe or a confirmation is the first of that test, and any other repeats
// one. The echo a frame carries is known from the call that sealed it, and
// the ready likewise, so a ready that opens is known to answer the test
// that runs or another.
//
// The rules then give the count (SPEC.md section 13, rule 12). An adoption
// and a new sending epoch start it over. A ready that opens for the test
// that runs answers every echo sealed before that test and one of the
// test's own, and ends the test. And the count never passes half of MaxSkip.
//
// The rules also say which echoes are sealed at all, and the Link is held to
// that in both directions, by the simulation's count and not its own
// (echoRoom). An echo it seals is one the shares of MaxSkip left room for:
// the first echo of a test below three eighths, or below half once a record
// of the peer's has opened on the channel since the last first echo; a
// repeat while fewer than a quarter were sealed since the last answer; and,
// below half, one more repeat of a probe that the quarter holds back, in the
// call in which a record of the peer's opens on the channel. And a
// test that runs repeats its echo every resend interval for as long as there
// is room: a Tick that finds a repeat due (tick) seals one exactly then. The
// first echo that is refused is held to the count where a probe was to start
// (tick, receive, probes).
//
// What the simulation takes from the Link here: its status, for the channel,
// the role, the sending epoch, MaxSkip and whether a test runs; the tag of
// its attempt; and, where a call seals a ready and an echo both, that the
// ready is the first of the two.
func (n *linkSim) echoes(e *simEnd, out LinkOutput, s LinkStatus) {
	n.t.Helper()
	heard := e.heard
	e.heard = nil
	repeats := e.repeats
	e.repeats = false
	if !n.strict {
		return
	}
	if n.echoOf == nil {
		n.echoOf, n.readyOf = map[string]simEcho{}, map[string]simEcho{}
	}
	forget := func() {
		e.echoTag, e.echoEpoch = s.Tag, s.Epoch
		e.echoSent, e.echoTest, e.echoCarried = 0, 0, 0
		e.echoHeard = false
	}
	changed := false
	for _, event := range out.Events {
		if event == LinkUp || event == LinkReplaced || event == LinkDown {
			forget()
			changed = true
		}
	}
	// The records the Link sealed by itself in this call: the echoes of its
	// attempt, and what it sealed on the channel in use.
	attempt, pending := e.attemptTag()
	direction := byte(directionR2I)
	if s.Initiator {
		direction = directionI2R
	}
	var sealed []string
	frames := map[string][]byte{}
	for _, frame := range out.Send {
		key, tag, word, sequence, ok := recordHeader(frame)
		switch {
		case !ok:
		case pending && tag == attempt:
			n.echoOf[key] = simEcho{from: e}
		case s.Up && tag == s.Tag && word == epochWord(direction, s.Epoch) && (sequence != 0 || s.Epoch == initialEpoch):
			sealed = append(sealed, key)
			frames[key] = frame
		}
	}
	heardKey, heardTag, _, _, record := recordHeader(heard)
	opened := record && out.Opened && s.Up && heardTag == s.Tag
	// An echo of the peer's opened: the first record sealed answers it.
	if echo, ok := n.echoOf[heardKey]; ok && opened && echo.from == e.peer {
		if len(sealed) == 0 {
			n.fatalf("%s: an echo of the peer's opened on its channel and it sealed no ready; %s", e.name, statusString(s))
		}
		n.readyOf[sealed[0]] = echo
		sealed = sealed[1:]
	}
	// The ready for the test that runs opened: the echoes sealed before the
	// test are answered, and one of the test's own.
	running := !e.probeSince.IsZero() || !e.confirmSince.IsZero()
	if ready, ok := n.readyOf[heardKey]; ok && opened && ready.from == e && ready.test != 0 && ready.test == e.test && running {
		e.echoCarried = 0
		if e.echoTest > 0 {
			e.echoCarried = e.echoTest - 1
		}
		e.echoSent, e.echoTest = 0, 0
		if s.Probing || s.Confirming {
			n.fatalf("%s: the ready for the test of its channel that was running opened, and a test still runs; %s", e.name, statusString(s))
		}
	}
	// A test that this call started: its echo is the first of the test, and
	// the next is due one resend interval on.
	first := (s.Probing && e.probeSince.IsZero()) || (s.Confirming && e.confirmSince.IsZero())
	if first || repeats {
		e.echoDue = n.now.Add(e.l.resend())
	}
	// The Tick found a repeat due: the echo is sealed if the shares leave
	// room for it, and not otherwise.
	if room := e.echoRoom(s, false); repeats && room != (len(sealed) == 1) {
		n.fatalf("%s: a test of its channel was due to repeat its echo and the Tick sealed %d records of its own; by rule 12 a repeat is sealed while fewer than a quarter of MaxSkip were sealed since the last answer and fewer than half are unanswered, and the simulation counts %d since the last answer and %d left by the test answered last, of %d; %s",
			e.name, len(sealed), e.echoSent, e.echoCarried, s.MaxSkip, statusString(s))
	}
	// A record of the peer's opened while a probe runs whose repeats the
	// quarter refuses: the probe repeats its echo once more in this call,
	// after the ready where the record was an echo, and in no other call.
	beyond := opened && !changed && !first && !repeats && e.echoBeyondDue(s)
	if beyond != (len(sealed) == 1) && !first && !repeats && opened && !changed {
		n.fatalf("%s: a record of the peer's opened on its channel and it sealed %d records of its own beside a ready; by rule 12 a probe whose repeats a quarter of MaxSkip refuses repeats its echo once in such a call, below half, and the simulation counts %d since the last answer and %d left by the test answered last, of %d, with that repeat sealed before: %v; %s",
			e.name, len(sealed), e.echoSent, e.echoCarried, s.MaxSkip, e.echoBeyond, statusString(s))
	}
	switch {
	case len(sealed) > 1:
		n.fatalf("%s sealed %d records of its own in one call beside a ready; a test seals one echo at a time; %s", e.name, len(sealed), statusString(s))
	case len(sealed) == 1:
		if !s.Probing && !s.Confirming {
			n.fatalf("%s sealed a record of its own on its channel, and neither a probe nor a confirmation runs; %s", e.name, statusString(s))
		}
		if !first && !repeats && !beyond {
			n.fatalf("%s sealed an echo on its channel in a call that started no test, was no Tick at which a repeat was due and took no record of the peer's that draws one; the next repeat is due in %v; %s", e.name, e.echoDue.Sub(n.now), statusString(s))
		}
		if !beyond && !e.echoRoom(s, first) {
			n.fatalf("%s sealed an echo that rule 12 leaves no room for: the first of its test: %v; the simulation counts %d echoes since the last answer and %d left by the test answered last, of a MaxSkip of %d, and a record of the peer's has opened since the last first echo: %v; %s",
				e.name, first, e.echoSent, e.echoCarried, s.MaxSkip, e.echoHeard, statusString(s))
		}
		if s.Tag != e.echoTag || s.Epoch != e.echoEpoch {
			forget()
		}
		// What the echo carries, read with the peer's keys where the peer
		// holds the channel: the first echo of a test names the test, and
		// the repeat that a record of the peer's draws carries the nonce of
		// the probe's first echo, so that the peer's ready answers that
		// probe.
		nonce, read := peekEcho(e.peer, s.Tag, frames[sealed[0]])
		if first {
			n.tests++
			e.test, e.echoTest = n.tests, 0
			e.echoHeard, e.echoBeyond = false, false
			e.echoNonce = nil
			if read {
				e.echoNonce = nonce
			}
		}
		if beyond {
			e.echoBeyond = true
			if read && e.echoNonce != nil {
				if !bytes.Equal(nonce, e.echoNonce) {
					n.fatalf("%s: the echo that a record of the peer's drew for its running probe carries the nonce %x, and the probe's first echo carried %x; by rule 12 that resend is of the probe's echo; %s", e.name, nonce, e.echoNonce, statusString(s))
				}
				n.beyondChecked++
			} else {
				n.beyondUnread++
			}
		}
		e.echoSent++
		e.echoTest++
		n.echoOf[sealed[0]] = simEcho{from: e, test: e.test}
	}
	// A record of the peer's opened on the channel in use, which this call
	// neither adopted nor destroyed: the peer is heard since the last first
	// echo.
	if opened && !changed {
		e.echoHeard = true
	}
	count, half := e.linkUnanswered()
	if seen := e.unanswered(s); count != seen || seen > half {
		n.fatalf("%s counts %d echoes of its channel as unanswered; the frames it sealed and the readies that opened make it %d (%d since the last answer, %d of them in the test that runs, and %d left by the test answered last), and by rule 12 it is never more than %d; %s",
			e.name, count, seen, e.echoSent, e.echoTest, e.echoCarried, half, statusString(s))
	}
}

// spent reports whether e is at rest in the one state in which an end goes
// on seeking beside a channel that works (SPEC.md section 13, "A channel
// that cannot be tested"): it seeks because a probe failed and for no other
// reason, has no attempt and cannot start a handshake, and half of MaxSkip
// of its echoes are unanswered in the epoch it seals in, so that it seals
// no further echo and no probe of its own can end the seek. The echoes are
// those the simulation counted (echoes), and the Link's count has to say
// the same. The peer neither seeks nor holds an attempt: no handshake is on
// its way to replace the channel. Only a strict simulation knows why an end
// seeks, so no other finds an end in this state.
func (n *linkSim) spent(e *simEnd) bool {
	s := e.l.Status()
	if !n.strict || !s.Up || !s.Seeking || s.Attempt || e.canInitiate || !e.seekStalled {
		return false
	}
	if p := e.peer.l.Status(); p.Seeking || p.Attempt {
		return false
	}
	count, half := e.linkUnanswered()
	return e.unanswered(s) >= half && count >= half
}

// observe notes when the attempt, the probe and the confirmation that are
// running were first seen. In a strict simulation it also requires that a
// probe starts only when the limit on probes allows it, that a request and a
// probe that was asked for are due by the time the rules give, and that the
// limit on probes, the request step and the confirmation step are what the
// rules make them, whatever the Link's own timers say.
func (n *linkSim) observe(e *simEnd, s LinkStatus) {
	n.t.Helper()
	seen := func(running bool, since *time.Time) {
		switch {
		case !running:
			*since = time.Time{}
		case since.IsZero():
			*since = n.now
		}
	}
	// A probe that starts is the one the limit on probes allowed: none
	// starts within a rekey timeout of the one before, and none before the
	// time a failed probe holds probes back until, except the one probe for
	// which a record of the peer's set that time aside while the seek lasts.
	if s.Probing && e.probeSince.IsZero() {
		if limit := e.probeLimit(); n.strict && n.now.Before(limit) {
			if n.now.Before(e.lastProbe.Add(e.l.timeout())) {
				n.fatalf("%s: a probe started %v after the one before it; rule 12 allows one per rekey timeout", e.name, n.now.Sub(e.lastProbe))
			}
			n.fatalf("%s: a probe started %v before the time a failed probe holds probes back until, and no record of the peer's has set that delay aside for it since the last probe (rule 12)", e.name, limit.Sub(n.now))
		}
		e.lastProbe, e.lifted, e.probeAsked = n.now, false, false
	}
	seen(s.Attempt, &e.attemptSince)
	seen(s.Probing, &e.probeSince)
	seen(s.Confirming, &e.confirmSince)
	if e.probeSince.IsZero() {
		e.probeLate = time.Time{}
	}
	if e.confirmSince.IsZero() {
		e.confirmLate = time.Time{}
	}
	if !s.Seeking {
		e.seekStalled = false
	}
	if !n.strict {
		return
	}
	// A Link that holds a channel and no attempt remembers a request for a
	// probe only where the simulation saw one made: a hint, a handshake
	// refused for its options or a record of the peer's, held back by the
	// limit on probes (probeAsked). Without a channel, or with an attempt,
	// the note has no effect, and the next run of the timers forgets it.
	// What waits for a remembered probe, such as the bound of the search,
	// reads the simulation's note.
	if hint := e.l.hintPending; hint && s.Up && !s.Attempt && !e.probeAsked {
		n.fatalf("%s remembers a request for a probe that nothing the simulation saw asked for; %s", e.name, statusString(s))
	}
	// A Link that seeks and has no attempt has a request due by the time the
	// rules last set for it, as far as the simulation knows that time: the
	// latest it can be, where it depends on a delay the Link drew.
	wake := e.l.Wake()
	if s.Seeking && !s.Attempt && (wake.IsZero() || wake.After(later(e.needHi, n.now))) {
		n.fatalf("%s seeks, has no attempt, and is next due in %v; a request is due within %v by %s; %s", e.name, wake.Sub(n.now), max(e.needHi.Sub(n.now), 0), e.needRule, statusString(s))
	}
	// The limit on probes ends where the rules put it, and within a step. A
	// time that has passed says the same as any other that has.
	ceiling := linkBackoffCap * e.l.timeout()
	if limit := e.probeLimit(); s.Up && !s.ProbeAfter.Equal(limit) && (limit.After(n.now) || s.ProbeAfter.After(n.now)) {
		aside := "no record of the peer's has set that delay aside"
		if e.lifted {
			aside = "a record of the peer's that opened beside the seek has set that delay aside for one probe"
		}
		n.fatalf("%s: the limit on probes ends in %v; by rule 12 it ends in %v: the last probe started %v ago, a failed probe holds probes back for %v, and %s; %s",
			e.name, s.ProbeAfter.Sub(n.now), limit.Sub(n.now), n.now.Sub(e.lastProbe), e.probeHeld.Sub(n.now), aside, statusString(s))
	}
	if limited := s.ProbeAfter.Sub(n.now); s.Up && limited > ceiling {
		n.fatalf("%s: the limit on probes ends in %v, more than a step can be", e.name, limited)
	}
	// A probe that was asked for and that only the limit holds back starts
	// when the limit ends: that time is one the Link is due at.
	if limit := e.probeLimit(); e.probeAsked && s.Up && !s.Attempt && !s.Probing && !s.Confirming && (wake.IsZero() || wake.After(later(limit, n.now))) {
		n.fatalf("%s: a probe was asked for, the limit on probes ends in %v by rule 12, and the Link is next due in %v; %s", e.name, max(limit.Sub(n.now), 0), wake.Sub(n.now), statusString(s))
	}
	// Records of the channel in use that are refused as too far ahead start
	// a probe one rekey timeout after the first of them, counted by what the
	// simulation saw refused and opened: that time is one the Link is due
	// at, however many more were refused since.
	if due := e.tooFarAt.Add(e.l.timeout()); !e.tooFarAt.IsZero() && s.Up && (wake.IsZero() || wake.After(later(due, n.now))) {
		n.fatalf("%s: records of its channel have been refused as too far ahead for %v with none opened, a probe is due %v from now by rule 12, and the Link is next due in %v; %s", e.name, n.now.Sub(e.tooFarAt), max(due.Sub(n.now), 0), wake.Sub(n.now), statusString(s))
	}
	// Nothing changes a step but what the rules name, and the simulation
	// follows each of those.
	if request, confirmation := e.steps(); request != e.reqStep || confirmation != e.confStep {
		n.fatalf("%s: the request step is %v and the confirmation step %v; by rules 2 and 9 they are %v and %v, and nothing the simulation saw changes them; %s",
			e.name, request, confirmation, e.reqStep, e.confStep, statusString(s))
	}
	if probe := e.probeStepOf(); probe != e.probeStep {
		n.fatalf("%s: the probe step is %v; by rule 12 it is %v: only a probe that fails changes it, and the simulation follows each; %s",
			e.name, probe, e.probeStep, statusString(s))
	}
}

// rested applies the halving of rule 2 at a moment the rule names: when a
// seek begins, and when the current channel is destroyed on a failed
// confirmation or on the peer's abandoned record. The step is halved, down
// to its start, once for every whole eight rekey timeouts since the time of
// the next request as the rules last set it. Where that time depends on a
// delay the Link drew, the count can come out one apart at the two ends of
// the interval; the Link's step then has to be one of the two, and says
// which, also where a request follows in the same Tick: a request of the
// timers leaves the step as it is until it is answered.
func (n *linkSim) rested(e *simEnd, cause string) {
	n.t.Helper()
	if e.needHi.IsZero() {
		return
	}
	base, ceiling := e.baseStep(), linkBackoffCap*e.l.timeout()
	was := e.reqStep
	least := halved(was, base, ceiling, n.now.Sub(e.needLo))
	most := halved(was, base, ceiling, n.now.Sub(e.needHi))
	got, _ := e.steps()
	switch got {
	case most:
		e.reqStep = most
		return
	case least:
		e.reqStep = least
		return
	}
	want := most.String()
	if least != most {
		want += " or " + least.String()
	}
	n.fatalf("%s: %s between %v and %v after its next request was last due, and its request step is %v; it was %v, and rule 2 halves it once for every whole %v of that time, down to %v, which makes it %v",
		e.name, cause, n.now.Sub(e.needHi), n.now.Sub(e.needLo), got, was, ceiling, base, want)
}

// givenUp accounts for a channel given up: on a failed confirmation (rule
// 9), or on the peer's abandoned record on the current channel (rule 10) or
// on an attempt (rule 8). The confirmation step is halved, down to one
// resend interval, once for every whole eight rekey timeouts since the
// channel given up before; the next request waits a delay drawn from it; and
// it doubles. With replaces set that wait takes the place of the time that
// stood, and otherwise a later time that stood is kept.
func (n *linkSim) givenUp(e *simEnd, rule string, replaces bool) {
	n.t.Helper()
	ceiling := linkBackoffCap * e.l.timeout()
	was, step := e.confStep, e.confStep
	if !e.givenUpAt.IsZero() {
		step = halved(step, e.l.resend(), ceiling, n.now.Sub(e.givenUpAt))
	}
	lo, hi := n.now.Add(step), n.now.Add(step+step/2)
	if replaces || hi.After(e.needHi) {
		e.needRule = rule
	}
	// The delay is one that no hint cuts short (rule 13).
	if replaces {
		e.needLo, e.needHi = lo, hi
		e.heldLo, e.heldHi = lo, hi
		// The current channel is given up: a request that stood unanswered
		// admits no start any more (rule 3).
		e.wanted = false
	} else {
		e.needLo, e.needHi = later(e.needLo, lo), later(e.needHi, hi)
		e.heldLo, e.heldHi = later(e.heldLo, lo), later(e.heldHi, hi)
	}
	e.confStep = min(2*step, ceiling)
	if _, got := e.steps(); got != e.confStep {
		since := "no channel was given up before"
		if !e.givenUpAt.IsZero() {
			since = fmt.Sprintf("the one before was given up %v ago", n.now.Sub(e.givenUpAt))
		}
		n.fatalf("%s: a channel was given up and the confirmation step is %v; it was %v and %s, so by rule 9 this delay is drawn from %v and the step doubles to %v",
			e.name, got, was, since, step, e.confStep)
	}
	e.givenUpAt = n.now
}

// asks holds a Tick of a strict simulation to the rules on requests for a
// handshake. It follows what the Tick did, in the order the rules apply: a
// seek that begins because the Driver required a rebuild, an attempt
// destroyed unadopted, a channel given up on a failed confirmation, a seek
// that begins on a failed probe. Then the request: one that the Tick made is
// not earlier than the rules allow, one that is due is made, and the step
// stays as it is until the request is answered. lost says the Driver required a rebuild at this Tick (rebuildDue),
// and confirm is when the confirmation that ran before the Tick started.
func (n *linkSim) asks(e *simEnd, out LinkOutput, before, after LinkStatus, lost bool, confirm time.Time) {
	n.t.Helper()
	timeout := e.l.timeout()
	asked := out.NeedHandshake
	down := slices.Contains(out.Events, LinkDown)
	const atOnce = "rule 2, by which a seek that begins asks at once"
	if down && lost && !before.Seeking {
		n.rested(e, "a seek began when the Driver of its channel required a rebuild,")
		e.needLo, e.needHi, e.needRule = n.now, n.now, atOnce
		e.heldLo, e.heldHi = time.Time{}, time.Time{}
	}
	if before.Attempt && !after.Attempt {
		// The attempt is destroyed unadopted: the next request comes no
		// earlier than the delay last drawn, counted from here.
		if n.now.Add(e.drawHi).After(e.needHi) {
			e.needRule = "rule 2, by which the next request waits the delay last drawn, counted from the destruction of the attempt"
		}
		e.needLo, e.needHi = later(e.needLo, n.now.Add(e.drawLo)), later(e.needHi, n.now.Add(e.drawHi))
	}
	if down && !lost {
		if confirm.IsZero() {
			n.fatalf("%s: a Tick ended the channel, and by the simulation's record neither had the reply to a rekey verified a rekey timeout before with the peer not following (a reply has verified: %v) nor was a confirmation running; %s",
				e.name, !e.rekeyVerified.IsZero(), statusString(after))
		}
		if n.now.Before(confirm.Add(timeout / 2)) {
			n.fatalf("%s: a Tick ended the channel, its Driver required no rebuild, and no confirmation had run for half a rekey timeout: one ran for %v; %s", e.name, n.now.Sub(confirm), statusString(after))
		}
		n.rested(e, "a confirmation failed")
		n.givenUp(e, "rule 9, by which the request after a failed confirmation waits a delay drawn from the confirmation step", true)
	}
	if slices.Contains(out.Events, LinkStalled) && !before.Seeking {
		n.rested(e, "a seek began on a failed probe,")
		e.needLo, e.needHi, e.needRule = n.now, n.now, atOnce
		e.heldLo, e.heldHi = time.Time{}, time.Time{}
		e.seekStalled = true
		// A seek that a failed probe begins asks no earlier than eight
		// rekey timeouts after a hint or a record refused as too far ahead
		// last brought a request forward beside a channel.
		if wait := e.besideWait(); wait.After(n.now) {
			e.needLo, e.needHi = wait, wait
			e.needRule = "rule 13, by which a seek that a failed probe begins waits eight rekey timeouts from the request that a hint or a record refused as too far ahead brought forward beside a channel"
		}
	}
	due := after.Seeking && !after.Attempt
	switch {
	case asked && !due:
		n.fatalf("%s asked for a handshake and does not seek, or holds an attempt; %s", e.name, statusString(after))
	case asked && n.now.Before(e.needLo):
		n.fatalf("%s asked for a handshake %v before the rules allow: the earliest is set by %s; %s", e.name, e.needLo.Sub(n.now), e.needRule, statusString(after))
	case asked:
		// The delay is drawn from 1 to 1.5 times the step, or the request
		// that stands is repeated at the delay it drew.
		n.requested(e, false)
	case due && !n.now.Before(e.needHi):
		n.fatalf("%s seeks, holds no attempt, and a Tick asked for no handshake %v after one was due by %s; %s", e.name, n.now.Sub(e.needHi), e.needRule, statusString(after))
	}
}

// lapses reports whether the attempt of e is past its deadline at a call
// that is not a Tick: a frame, a handshake or a hint passed in one rekey
// timeout or more after the simulation saw the attempt start, before the
// timers ran. Rule 3 destroys such an attempt as unadopted whatever arrives,
// so the call that follows finds none, and in a strict simulation the next
// request waits the delay last drawn, counted from here (rule 2). The caller
// goes on with a status that shows no attempt.
func (n *linkSim) lapses(e *simEnd, before *LinkStatus) bool {
	n.t.Helper()
	if !before.Attempt || e.attemptSince.IsZero() || n.now.Before(e.attemptSince.Add(e.l.timeout())) {
		return false
	}
	before.Attempt, before.Answered = false, false
	if n.strict {
		if n.now.Add(e.drawHi).After(e.needHi) {
			e.needRule = "rule 2, by which the next request waits the delay last drawn, counted from the destruction of the attempt"
		}
		e.needLo, e.needHi = later(e.needLo, n.now.Add(e.drawLo)), later(e.needHi, n.now.Add(e.drawHi))
	}
	return true
}

// lapsed requires that a call which found the attempt of e past its deadline
// (lapses) destroyed it.
func (n *linkSim) lapsed(e *simEnd, call string) {
	n.t.Helper()
	if s := e.l.Status(); s.Attempt {
		n.fatalf("%s: %s came %v after the attempt started, and the attempt is still in flight after it; rule 3 destroys it one rekey timeout after its start; %s", e.name, call, n.now.Sub(e.attemptSince), statusString(s))
	}
}

// opens follows what a frame of the record path did to the requests and the
// probes of a strict simulation: a refusal, the peer's abandoned record on an
// attempt or on the channel in use, and a record of the peer's that opens
// beside a seek that a failed probe began.
func (n *linkSim) opens(e *simEnd, frame []byte, out LinkOutput, before, after LinkStatus, stood time.Time) {
	n.t.Helper()
	ceiling := linkBackoffCap * e.l.timeout()
	adopted := slices.Contains(out.Events, LinkUp) || slices.Contains(out.Events, LinkReplaced)
	down := slices.Contains(out.Events, LinkDown)
	switch ended := before.Attempt && !after.Attempt && !adopted; {
	case ended && slices.Contains(out.Events, LinkOptionsMismatch):
		// A refusal destroys the attempt, puts the request step at eight
		// rekey timeouts and the next request that far ahead, and keeps a
		// later time that stood: the one the answered request drew, or the
		// end of the delay of a channel given up while the attempt was
		// pending. The time that stood is read from the Link before the
		// frame, so the time after it is held to the nanosecond.
		e.reqStep, e.drawLo, e.drawHi = ceiling, ceiling, ceiling
		want := n.now.Add(ceiling)
		if stood.After(want) {
			want = stood
		} else {
			e.needRule = "rule 6, by which a refusal puts the next request eight rekey timeouts ahead"
		}
		e.needLo, e.needHi = want, want
		if got, _ := e.steps(); got != ceiling {
			n.fatalf("%s: after a refusal the request step is %v; rule 6 puts it at %v", e.name, got, ceiling)
		}
		if got := e.nextRequest(); !got.Equal(want) {
			n.fatalf("%s: after a refusal the next request is %v ahead; the time that stood was %v ahead, and rule 6 puts the request at the later of that and %v, which is %v ahead; %s",
				e.name, got.Sub(n.now), stood.Sub(n.now), ceiling, want.Sub(n.now), statusString(after))
		}
	case ended:
		// The peer's abandoned record on the attempt destroys it as
		// unadopted: the delay last drawn counts from here, and so does a
		// delay drawn from the confirmation step.
		e.needLo, e.needHi = later(e.needLo, n.now.Add(e.drawLo)), later(e.needHi, n.now.Add(e.drawHi))
		n.givenUp(e, "rule 8, by which the request after an abandoned record on an attempt waits a delay drawn from the confirmation step", false)
	case down:
		n.rested(e, "the peer gave the channel up")
		n.givenUp(e, "rule 10, by which the request after the peer's abandoned record waits a delay drawn from the confirmation step", true)
	}
	// A record of the peer's that opens on the channel in use while the end
	// seeks because a probe failed, has no attempt and runs no probe asks
	// for a probe, and sets the delay of the failed probes aside for it.
	if e.seekStalled && before.Up && before.Seeking && !before.Attempt && !before.Probing && out.Opened && !adopted && !down &&
		len(frame) >= ChannelTagSize && bytes.Equal(frame[:ChannelTagSize], before.Tag[:]) {
		e.lifted, e.probeAsked = true, true
	}
}

// timely holds a Tick of a strict simulation to how long things last: an
// attempt one rekey timeout, a probe and a confirmation half of one. The
// times are those the simulation saw them start at, before the Tick. It also
// holds the delay a failed probe puts on the next one to the probe step the
// simulation keeps.
func (n *linkSim) timely(e *simEnd, out LinkOutput, after LinkStatus, attempt, probe, confirm time.Time) {
	n.t.Helper()
	timeout := e.l.timeout()
	if !attempt.IsZero() && after.Attempt && !n.now.Before(attempt.Add(timeout)) {
		n.fatalf("%s: an attempt is still in flight %v after it started", e.name, n.now.Sub(attempt))
	}
	// A test that a Tick finds more than a rekey timeout past its deadline
	// gets one further resend interval, once: the process was not running,
	// and what arrived meanwhile may not have been passed in yet.
	over := func(what string, since time.Time, late *time.Time, running bool) {
		n.t.Helper()
		deadline := since.Add(timeout / 2)
		if since.IsZero() || !running || n.now.Before(deadline) {
			return
		}
		if late.IsZero() && n.now.Sub(deadline) > timeout {
			*late = n.now.Add(e.l.resend())
			return
		}
		if !late.IsZero() && n.now.Before(*late) {
			return
		}
		n.fatalf("%s: a %s still runs %v after it started", e.name, what, n.now.Sub(since))
	}
	over("probe", probe, &e.probeLate, after.Probing)
	over("confirmation", confirm, &e.confirmLate, after.Confirming)
	if slices.Contains(out.Events, LinkStalled) {
		// The limit on probes ends one rekey timeout after the probe
		// started or one probe step after it failed, whichever is later,
		// and not before the time an earlier failure held probes back
		// until: this probe started before that time when a record of the
		// peer's had set the delay aside for it. The step is first halved,
		// down to two resend intervals, once for every whole eight rekey
		// timeouts since the probe that failed before this one.
		ceiling := linkBackoffCap * timeout
		was, step := e.probeStep, e.probeStep
		since := "no probe failed before"
		if !e.probeFailedAt.IsZero() {
			step = halved(step, 2*e.l.resend(), ceiling, n.now.Sub(e.probeFailedAt))
			since = fmt.Sprintf("the one before failed %v ago", n.now.Sub(e.probeFailedAt))
		}
		want := n.now.Add(step)
		if limit := probe.Add(timeout); !probe.IsZero() && limit.After(want) {
			want = limit
		}
		if e.probeHeld.After(want) {
			want = e.probeHeld
		}
		if !probe.IsZero() && after.Up && !after.ProbeAfter.Equal(want) {
			n.fatalf("%s: a probe that started %v ago failed and the next is held back for %v; the probe step was %v and %s, so by rule 12 this delay is %v, and an earlier failure holds probes back for %v, which makes it %v",
				e.name, n.now.Sub(probe), after.ProbeAfter.Sub(n.now), was, since, step, e.probeHeld.Sub(n.now), want.Sub(n.now))
		}
		e.probeHeld = want
		e.probeStep, e.probeFailedAt = min(2*step, ceiling), n.now
	}
}

func (n *linkSim) tick(e *simEnd) {
	n.t.Helper()
	before := e.l.Status()
	attempt, probe, confirm := e.attemptSince, e.probeSince, e.confirmSince
	lost := n.strict && e.rebuildDue(n.now)
	asked, limit := e.probeAsked, e.probeLimit()
	withdraws, tracked := n.withdraws(e, before)
	// What the rekey this end started has it send again at these timers, by
	// the simulation's own clock and record of the frames (simEnd.rekeySent):
	// the confirmation while the reply has not verified and the rekey is not
	// withdrawn here, and the first record of the next epoch from then until
	// the peer has followed or the channel ends here.
	confirmationDue := n.strict && tracked && !withdraws && !n.now.Before(e.rekeySent.Add(e.l.resend()))
	firstDue := n.strict && !e.rekeySince.IsZero() && !e.rekeyVerified.IsZero() && !lost && !n.now.Before(e.rekeyFirstSent.Add(e.l.resend()))
	out, err := e.l.Tick(n.now)
	if err != nil {
		n.fatalf("%s: Tick: %v", e.name, err)
	}
	if n.strict {
		confirmations, firsts := 0, 0
		for _, frame := range out.Send {
			switch {
			case len(frame) == ChannelTagSize+controlFrameSize && frame[ChannelTagSize] == frameControl && frame[ChannelTagSize+1] == controlConfirmation:
				confirmations++
			case !e.rekeyVerified.IsZero() && bytes.Equal(frame, e.rekeyFirst):
				firsts++
			}
		}
		if want := map[bool]int{true: 1}[confirmationDue]; confirmations != want {
			n.fatalf("%s: a Tick %v after it last sent the confirmation of its rekey sent it %d times, want %d; by section 12 the timers send it again once, when a resend interval of %v has passed since it was last sent, until the reply verifies or the rekey is withdrawn; a rekey awaits its reply: %v, withdrawn at this Tick: %v; %s",
				e.name, n.now.Sub(e.rekeySent), confirmations, want, e.l.resend(), tracked, withdraws, statusString(e.l.Status()))
		}
		if want := map[bool]int{true: 1}[firstDue]; firsts != want {
			n.fatalf("%s: a Tick %v after it last sent its first record of the epoch its rekey leads to sent those bytes %d times, want %d; by section 12 the timers send them again once, when a resend interval of %v has passed since they were last sent, until the peer has followed; the reply verified %v ago; %s",
				e.name, n.now.Sub(e.rekeyFirstSent), firsts, want, e.l.resend(), n.now.Sub(e.rekeyVerified), statusString(e.l.Status()))
		}
	}
	// A rekey whose reply has not verified one rekey timeout after it was
	// started is withdrawn by the timers that find it so, and reported,
	// each one: an application that waits for the end of a rekey waits for
	// that event. And none is reported before then.
	if aborted := slices.Contains(out.Events, LinkRekeyAborted); tracked && aborted != withdraws {
		n.fatalf("%s: the Tick %v after it started a rekey that no reply had verified reported that the rekey was withdrawn: %v; by section 12 the timers withdraw it once %v have passed, and the Link reports each withdrawal; events %v; %s",
			e.name, n.now.Sub(e.rekeySince), aborted, e.l.timeout(), out.Events, statusString(e.l.Status()))
	}
	// A rekey whose reply verified one rekey timeout ago or more, and that
	// the peer has not followed, ends the channel at the timers that find it
	// so. That a channel ends at no other Tick, a failed confirmation
	// apart, is held with the requests (asks).
	if lost && !slices.Contains(out.Events, LinkDown) {
		n.fatalf("%s: the reply to its rekey verified %v ago, its peer has not followed, and the Tick kept the channel; by section 12 the Driver requires a rebuild once %v have passed since the reply; events %v; %s",
			e.name, n.now.Sub(e.rekeyVerified), e.l.timeout(), out.Events, statusString(e.l.Status()))
	}
	// A Tick leaves nothing due: an application that set its timer from
	// Wake would otherwise spin.
	if wake := e.l.Wake(); !wake.IsZero() && !wake.After(n.now) {
		n.fatalf("%s: after a Tick, Wake is %v in the past; %s", e.name, n.now.Sub(wake), statusString(e.l.Status()))
	}
	// A seek that begins because a probe failed, or because the Driver of
	// the channel needs a rebuild, asks at once: the request is in the
	// output of the Tick that began the seek. A channel given up on a failed
	// confirmation is the one case in which a Tick ends a channel and the
	// request waits. So does the request of a seek that a failed probe
	// begins less than eight rekey timeouts after a hint or a record
	// refused as too far ahead brought one forward beside a channel.
	if !before.Seeking && slices.Contains(out.Events, LinkStalled) {
		e.seekAt = n.now
	}
	if !before.Seeking && !out.NeedHandshake {
		switch {
		case slices.Contains(out.Events, LinkStalled) && !e.besideWait().After(n.now):
			n.fatalf("%s: a probe failed, the seek began, and the Tick asked for no handshake; %s", e.name, statusString(e.l.Status()))
		case slices.Contains(out.Events, LinkDown) && !before.Confirming:
			n.fatalf("%s: the channel was lost with no confirmation running, and the Tick asked for no handshake; %s", e.name, statusString(e.l.Status()))
		}
	}
	// Records of the channel in use refused as too far ahead for one rekey
	// timeout, with none opened since: a probe is tried at the Tick that
	// finds it so, and the count begins again at that moment.
	tooFar := before.Up && !e.tooFarAt.IsZero() && !n.now.Before(e.tooFarAt.Add(e.l.timeout()))
	if tooFar {
		e.tooFarAt = n.now
	}
	if n.strict {
		after := e.l.Status()
		n.timely(e, out, after, attempt, probe, confirm)
		n.asks(e, out, before, after, lost, confirm)
		// That probe starts unless something stands in the way: a test of
		// the channel that was running, an attempt, the limit on probes, or
		// the limit on echoes, which the simulation's own count decides
		// (echoRoom).
		if tooFar && after.Up && !after.Attempt && !before.Probing && !before.Confirming && !n.now.Before(limit) && !after.Probing && e.echoRoom(after, true) {
			n.fatalf("%s: records of its channel were refused as too far ahead for a rekey timeout, neither the limit on probes nor the limit on echoes stands in the way by rule 12, and the Tick started no probe; the simulation counts %d echoes unanswered of a MaxSkip of %d; %s", e.name, e.unanswered(after), after.MaxSkip, statusString(after))
		}
		// A probe that was asked for, by a hint or by a record of the
		// peer's beside a seek, is forgotten when the timers run while the
		// end holds no channel or has an attempt pending. Otherwise it
		// starts at the first Tick at which the limit on probes has ended
		// and no test of the channel was running. The one other thing that
		// can stand in the way is the limit on echoes, by the simulation's
		// own count.
		switch {
		case !asked:
		case !after.Up || after.Attempt:
			e.probeAsked = false
		case !before.Probing && !before.Confirming && !n.now.Before(limit):
			e.probeAsked = false
			if after.Probing {
				break
			}
			if e.echoRoom(after, true) {
				n.fatalf("%s: a probe was asked for, the limit on probes ended %v ago by rule 12, the limit on echoes leaves room for its first echo, and the Tick started none; the simulation counts %d echoes unanswered of a MaxSkip of %d; %s", e.name, n.now.Sub(limit), e.unanswered(after), after.MaxSkip, statusString(after))
			}
		}
		// A test of the channel that ran before the Tick and runs after it
		// repeats its echo when a resend interval has passed since its
		// first echo or since the last Tick that found a repeat due, where
		// the limit on echoes leaves room (echoes).
		e.repeats = (before.Probing || before.Confirming) && (after.Probing || after.Confirming) && !n.now.Before(e.echoDue)
	}
	n.handle(e, out)
}

// receive passes one frame of the record path to e, holds the Link to what
// the rules say of it, acts on the output and returns it.
func (n *linkSim) receive(e *simEnd, frame []byte) LinkOutput {
	n.t.Helper()
	before := e.l.Status()
	lapsed := n.lapses(e, &before)
	stood := e.nextRequest()
	out, err := e.l.Receive(n.now, frame)
	if err != nil {
		n.fatalf("%s: Receive: %v", e.name, err)
	}
	if lapsed {
		n.lapsed(e, "a frame")
	}
	after := e.l.Status()
	// A seek is ended by the answer to the probe that is running, and
	// by nothing else that arrives: not by a ready that comes when no
	// probe runs.
	if slices.Contains(out.Events, LinkRecovered) && (!before.Probing || after.Probing) {
		n.fatalf("%s: recovered by a frame that ended no probe: one was running before it: %v; status after it: %s", e.name, before.Probing, statusString(after))
	}
	// A frame whose tag names nothing the Link holds starts a probe of
	// the channel in use, when nothing stands in the way: no test of
	// the channel is running, no attempt is in flight, and the limit on
	// probes has ended. The one other thing that can stand in the way
	// is the limit on echoes, which a strict simulation decides by its
	// own count (echoRoom); any other takes the word of Probe for it.
	// ErrNoChannel alone does not make a tag unknown: a record of a Link's
	// own types that opens on a replaced channel kept for receiving, and an
	// in-band offer whose channel was replaced while its answer was signed,
	// are dropped with it too, under a tag the Link held, and start nothing.
	unknownTag := false
	if errors.Is(out.Dropped, ErrNoChannel) && len(frame) >= ChannelTagSize {
		tag := ChannelTag(frame[:ChannelTagSize])
		withLock(e.l, func() { unknownTag = tag != before.Tag && !e.l.tagHeld(tag) })
	}
	if unknownTag && !e.l.noUnknownTagProbe && before.Up && !before.Probing && !before.Confirming &&
		!before.Attempt && !n.now.Before(before.ProbeAfter) && !after.Probing {
		if n.strict {
			if e.echoRoom(after, true) {
				n.fatalf("%s: a frame with an unknown tag started no probe, and neither the limit on probes nor the limit on echoes stands in the way by rule 12; the simulation counts %d echoes unanswered of a MaxSkip of %d; %s", e.name, e.unanswered(after), after.MaxSkip, statusString(after))
			}
		} else if _, err := e.l.Probe(n.now); !errors.Is(err, ErrProbeSpent) {
			n.fatalf("%s: a frame with an unknown tag started no probe, and Probe at the same time returned %v; %s", e.name, err, statusString(after))
		}
	}
	// A probe that passes leaves the probe step as it is: the simulation
	// keeps its own, and the next probe that fails is held to it (timely).
	passed := before.Probing && !after.Probing && out.Opened &&
		!slices.Contains(out.Events, LinkUp) && !slices.Contains(out.Events, LinkReplaced) && !slices.Contains(out.Events, LinkDown)
	if passed {
		// A probe that passes leaves the limit on probes where its start
		// put it: one rekey timeout after it started, and not before the
		// time an earlier failure held probes back until.
		want := e.probeSince.Add(e.l.timeout())
		if e.probeHeld.After(want) {
			want = e.probeHeld
		}
		if n.strict && !e.probeSince.IsZero() && !after.ProbeAfter.Equal(want) {
			n.fatalf("%s: a probe that started %v ago passed and the next is held back for %v; an earlier failure holds probes back for %v, which makes it %v",
				e.name, n.now.Sub(e.probeSince), after.ProbeAfter.Sub(n.now), e.probeHeld.Sub(n.now), want.Sub(n.now))
		}
	}
	// The first record of the channel in use that was refused as too
	// far ahead since one opened: a probe is due a rekey timeout later.
	switch {
	case out.Opened || !after.Up || after.Tag != before.Tag:
		e.tooFarAt = time.Time{}
	case before.Up && len(frame) >= ChannelTagSize && bytes.Equal(frame[:ChannelTagSize], before.Tag[:]) && errors.Is(out.Dropped, ErrTooFarAhead) && e.tooFarAt.IsZero():
		e.tooFarAt = n.now
	}
	// A record of the channel in use that is refused as too far ahead, at
	// an end that has been seeking beside that channel for eight rekey
	// timeouts and has no attempt, brings the next request forward as a
	// hint does without a channel, on the allowance the two share: to this
	// moment, and no earlier than the end of the delay that a channel given
	// up put on the request.
	ceiling := linkBackoffCap * e.l.timeout()
	if before.Up && before.Seeking && !before.Attempt && errors.Is(out.Dropped, ErrTooFarAhead) &&
		len(frame) >= ChannelTagSize && bytes.Equal(frame[:ChannelTagSize], before.Tag[:]) &&
		!n.now.Before(e.seekAt.Add(ceiling)) && (e.kickAt.IsZero() || !n.now.Before(e.kickAt.Add(ceiling))) {
		e.kickAt, e.besideAt = n.now, n.now
		n.forwarded++
		if lo := later(n.now, e.heldLo); lo.Before(e.needLo) {
			e.needLo = lo
		}
		if hi := later(n.now, e.heldHi); hi.Before(e.needHi) {
			e.needHi, e.needRule = hi, "rule 13, by which a record of the channel in use refused as too far ahead has the request made when the timers next run, and not before the delay of a channel given up has ended"
		}
	}
	if n.strict {
		n.opens(e, frame, out, before, after, stood)
	}
	e.heard = frame
	n.handle(e, out)
	return out
}

// hint passes a hint to e, holds the Link to what the rules say of it, acts
// on the output and returns it. Every hint goes through here, the ones the
// path carries and the ones a script makes up: one that reached the Link
// without the simulation's account of it would bring a request forward that
// the simulation did not see, and the wait that rule 13 then puts on the next
// seek a failed probe begins would look like a Link that failed to ask.
func (n *linkSim) hint(e *simEnd) LinkOutput {
	n.t.Helper()
	before := e.l.Status()
	lapsed := n.lapses(e, &before)
	out, err := e.l.ReceiveHint(n.now)
	if err != nil {
		n.fatalf("%s: ReceiveHint: %v", e.name, err)
	}
	if lapsed {
		n.lapsed(e, "a hint")
	}
	// A hint that only the limit on probes holds back is remembered: the end
	// of the limit is a time Wake reports from then on.
	held := before.Up && !before.Probing && !before.Confirming && !before.Attempt && n.now.Before(before.ProbeAfter)
	switch wake := e.l.Wake(); {
	case held && wake.IsZero():
		n.fatalf("%s: a hint arrived %v before the limit on probes ends, and Wake reports no time", e.name, before.ProbeAfter.Sub(n.now))
	case held && wake.After(before.ProbeAfter):
		n.fatalf("%s: a hint arrived %v before the limit on probes ends, and Wake is %v from now", e.name, before.ProbeAfter.Sub(n.now), wake.Sub(n.now))
	}
	if lapsed {
		n.atDeath.arrived++
	}
	// A hint is ignored while an attempt is in flight, and it leaves the
	// probe step as it is.
	ceiling := linkBackoffCap * e.l.timeout()
	whole := e.kickAt.IsZero() || !n.now.Before(e.kickAt.Add(ceiling))
	// Without a channel the hint brings the next request forward, at most
	// once per eight rekey timeouts: to this moment, and no earlier than the
	// end of the delay that a channel given up put on the request. Beside a
	// channel it does so where the end has been seeking beside it for eight
	// rekey timeouts, on the same allowance, and the seek that the next
	// failed probe begins waits eight rekey timeouts from it, as for a record
	// refused as too far ahead there.
	without := !before.Up
	beside := before.Up && before.Seeking && !n.now.Before(e.seekAt.Add(ceiling))
	if !before.Attempt && whole && (without || beside) {
		e.kickAt = n.now
		rule := "rule 13, by which a hint without a channel has the request made when the timers next run, and not before the delay of a channel given up has ended"
		if beside {
			e.besideAt = n.now
			n.hintedBeside++
			rule = "rule 13, by which a hint to an end that has sought beside its channel for eight rekey timeouts has the request made when the timers next run, and not before the delay of a channel given up has ended"
		}
		if lapsed && without {
			n.atDeath.forwarded++
		}
		if lo := later(n.now, e.heldLo); lo.Before(e.needLo) {
			e.needLo = lo
		}
		if hi := later(n.now, e.heldHi); hi.Before(e.needHi) {
			e.needHi, e.needRule = hi, rule
		}
	}
	// The hint the limit holds back asks for a probe when the limit ends.
	if held {
		e.probeAsked = true
	}
	n.handle(e, out)
	return out
}

// arrive delivers one frame.
func (n *linkSim) arrive(f *simFrame) {
	n.t.Helper()
	e := f.to
	switch f.kind {
	case pathRecord:
		n.receive(e, f.data)
	case pathHint:
		n.hint(e)
	case pathHandshake:
		index := int(binary.BigEndian.Uint64(f.data))
		h := n.shakes[index]
		ciphertext := h.ciphertext
		damaged := (n.damage != nil && n.damage()) || (n.damageOf != nil && n.damageOf(index))
		if damaged {
			ciphertext = append([]byte(nil), ciphertext...)
			ciphertext[len(ciphertext)-1] ^= 1
		}
		// holds says whether the Link holds this handshake because a first
		// record of it did not open, and whether its candidate table has no
		// room, which is the one reason to leave an intact copy untried.
		holds := func() (held, full bool) {
			l := e.l
			l.mu.Lock()
			defer l.mu.Unlock()
			for _, kept := range l.held {
				held = held || kept.digest == h.digest
			}
			return held, l.tableFull(n.now)
		}
		held, full := holds()
		before := e.l.Status()
		lapsed := n.lapses(e, &before)
		out, err := e.l.OfferHandshake(n.now, h.digest, h.nonce, ciphertext)
		if lapsed {
			n.lapsed(e, "a handshake")
		}
		// A held handshake is taken with the first copy whose record is
		// intact: one damaged copy does not cost the attempt.
		if still, _ := holds(); held && !full && !damaged && still {
			n.fatalf("%s: a held handshake was not taken with an intact copy: known=%v dropped=%v, %v", e.name, out.Known, out.Dropped, err)
		}
		// A held handshake that an intact copy shows to be refused for its
		// options asks for a probe as one refused when it is accepted does.
		if refusalAsksProbe(n.now, before, out, err) {
			e.probeAsked = true
		}
		n.handle(e, out)
		if err != nil || out.Known {
			return
		}
		// A spent one-time prekey makes ake.Accept fail, as it does for a
		// forgery; the application drops the handshake.
		pending, err := h.accept()
		if err != nil {
			return
		}
		// The Link admitted this handshake and its one-time prekey is spent.
		// It admits eight within a quarter of a rekey timeout, whatever they
		// are for and whatever becomes of them.
		window := e.l.timeout() / 4
		recent := e.taken[:0]
		for _, at := range e.taken {
			if n.now.Before(at.Add(window)) {
				recent = append(recent, at)
			}
		}
		e.taken = append(recent, n.now)
		if len(e.taken) > 8 {
			n.fatalf("%s admitted %d handshakes within %v", e.name, len(e.taken), window)
		}
		out, consumed, err := e.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, ciphertext)
		if !consumed {
			pending.Zero()
			n.fatalf("%s: AcceptHandshake did not take a genuine handshake: %v", e.name, err)
		}
		if refusalAsksProbe(n.now, before, out, err) {
			e.probeAsked = true
		}
		if err == nil {
			n.handle(e, out)
		}
	}
}

func earliestWake(times ...time.Time) time.Time {
	var next time.Time
	for _, t := range times {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	return next
}

// advance moves the time to at, and counts the time passed as waited where
// the application of either end has a request before it.
func (n *linkSim) advance(at time.Time) {
	if n.a.owes() || n.b.owes() {
		n.waited += at.Sub(n.now)
	}
	n.now = at
}

// run advances virtual time by d, delivering frames and ticking each end
// when its Wake time comes, and never otherwise. An application that
// answers a request late does so when its time comes, after the frames that
// have arrived by then and before the timers.
func (n *linkSim) run(d time.Duration) {
	n.t.Helper()
	end := n.now.Add(d)
	for steps := 0; ; steps++ {
		if steps > 2_000_000 {
			n.fatalf("the simulation does not make progress")
		}
		next := -1
		for i, f := range n.queue {
			if next < 0 {
				next = i
				continue
			}
			// By the time it is passed in, then in the order of arrival.
			g := n.queue[next]
			switch c := due(f).Compare(due(g)); {
			case c < 0, c == 0 && f.at.Before(g.at), c == 0 && f.at.Equal(g.at) && f.seq < g.seq:
				next = i
			}
		}
		// The application of a process that is not running answers when the
		// process runs again.
		for _, e := range []*simEnd{n.a, n.b} {
			if !e.answerAt.IsZero() && !e.pausedUntil.IsZero() && e.pausedUntil.After(e.answerAt) {
				e.answerAt = e.pausedUntil
			}
		}
		wake := earliestWake(wakeOf(n.a), wakeOf(n.b), n.a.answerAt, n.b.answerAt)
		at := wake
		if next >= 0 && (at.IsZero() || !due(n.queue[next]).After(at)) {
			at = due(n.queue[next])
		}
		if at.IsZero() || at.After(end) {
			n.advance(end)
			return
		}
		if at.After(n.now) {
			n.advance(at)
		}
		// Frames first, then timers: what has arrived is passed in before
		// Tick, as the Link asks.
		if next >= 0 && !due(n.queue[next]).After(n.now) {
			f := n.queue[next]
			n.queue = append(n.queue[:next], n.queue[next+1:]...)
			n.arrive(f)
			continue
		}
		answered := false
		for _, e := range []*simEnd{n.a, n.b} {
			if !e.answerAt.IsZero() && !e.answerAt.After(n.now) {
				e.answerAt = time.Time{}
				n.answer(e)
				answered = true
			}
		}
		if answered {
			continue
		}
		for _, e := range []*simEnd{n.a, n.b} {
			if w := wakeOf(e); !w.IsZero() && !w.After(n.now) {
				n.tick(e)
			}
		}
	}
}

// due is when a frame in flight is passed to its end: when it arrives, or
// when the end's pause is over.
func due(f *simFrame) time.Time {
	if !f.to.pausedUntil.IsZero() && f.to.pausedUntil.After(f.at) {
		return f.to.pausedUntil
	}
	return f.at
}

// wakeOf is when an end is next ticked: at its Wake time, or when its pause
// is over.
func wakeOf(e *simEnd) time.Time {
	wake := e.l.Wake()
	if !wake.IsZero() && !e.pausedUntil.IsZero() && e.pausedUntil.After(wake) {
		return e.pausedUntil
	}
	return wake
}

// common reports whether the two ends hold the same channel, one of them as
// its initiator.
func (n *linkSim) common() bool {
	sa, sb := n.a.l.Status(), n.b.l.Status()
	return sa.Up && sb.Up && sa.Tag == sb.Tag && sa.Initiator != sb.Initiator
}

// settled reports whether the two ends hold the same channel and neither
// has anything else going on: the pair is at rest.
//
// Not rest are an attempt, a candidate, a confirmation, a seek, a rekey in
// flight and epochs that differ, each of which can still change the
// channel or says that an end wants it changed. A probe is not rest
// either, running or about to: one that is running; one that was asked
// for, by a hint or by a record of the peer's, and waits for the limit on
// probes; and the one that is due because records of the channel were
// refused as too far ahead and none has opened since, where the limit on
// echoes leaves room for its first echo. Each ends in a probe that passes,
// or in a seek.
//
// Two things an end can hold are rest, and are not looked at. A handshake
// held because its first record did not open belongs to no channel: nothing
// is sent for it, it can adopt nothing, and it is gone one rekey timeout
// after it was accepted. A copy of it whose record opens makes a candidate,
// and that is not rest. A rekey confirmation that a Driver keeps because
// it matched no handshake has no timer and no effect on the channel: it
// waits for a handshake that names it, and the next rekey replaces it.
func (n *linkSim) settled() bool { return n.settledBut(false) }

// settledBut reports the same, and with probes set passes over a probe that
// is running or about to start: a probe of a channel both ends hold passes
// and changes nothing.
func (n *linkSim) settledBut(probes bool) bool { return n.unsettledBy(probes) == "" }

// unsettledBy returns what keeps the pair from being settled, as settledBut
// judges it, or nothing where the pair is settled.
func (n *linkSim) unsettledBy(probes bool) string {
	if !n.common() {
		return "the ends do not hold one channel, one of them as its initiator"
	}
	// An end whose application asked for another channel and cannot start a
	// handshake goes on seeking beside the channel it holds: that is what
	// it was asked to do. Its hints make the other end probe the channel
	// now and then, and those probes pass. Whether it was asked is what the
	// simulation did, not what the Link says of itself: an end that seeks
	// for any other reason beside a channel both hold is not settled, with
	// the one exception below.
	asked := func(e *simEnd) bool {
		return e.l.Status().Seeking && !e.canInitiate && e.rebuilt
	}
	// Each end opens in the epoch the other seals in.
	sa, sb := n.a.l.Status(), n.b.l.Status()
	if sa.Epoch != sb.ReceiveEpoch || sb.Epoch != sa.ReceiveEpoch {
		return "an end does not open in the epoch the other seals in"
	}
	// No rekey is in flight, with one exception, which is exactly this: the
	// end that did not start the channel holds the handshake of a rekey the
	// other end gave up, which arrived late, while the end that started the
	// channel has no rekey running and both seal and open in one and the
	// same epoch. That handshake stays until the next rekey replaces it and
	// nothing is wrong with the channel. A rekey at the initiator, or one at
	// the responder with the epochs apart, is a rekey in flight.
	//
	// A strict simulation allows the exception only where its own record of
	// the exchange shows the cause (rekeys): the responder sent the reply
	// for an attempt and has not followed since, and the initiator withdrew
	// exactly that attempt, by its events, with no rekey of the channel
	// completed since. A responder that reports a rekey it sent no reply
	// for, or one for an attempt that was not withdrawn, or after a rekey
	// that completed, is not at rest, however long it goes on reporting it.
	level := sa.Epoch == sa.ReceiveEpoch && sa.Epoch == sb.Epoch
	for _, e := range []*simEnd{n.a, n.b} {
		s := sa
		if e == n.b {
			s = sb
		}
		if s.Rekeying && (s.Initiator || !level || (n.strict && !e.keepsWithdrawnRekey())) {
			return e.name + " has a rekey in flight"
		}
		// A rekey that a strict simulation started, and has seen neither
		// completed nor withdrawn, is in flight whatever the status says.
		if n.strict && !e.rekeySince.IsZero() {
			return e.name + " has a rekey in flight that the simulation started"
		}
	}
	// An end that seeks because a probe failed, cannot start a handshake and
	// has used up its share of echoes stays as it is (spent): no probe of
	// its own can end its seek, and nothing else on this channel does short
	// of a rekey. Its hints make the other end probe as well. It counts as
	// settled only where the simulation is told to let it (rests), and each
	// time it does is counted, for the caller to hold the state to account.
	rests := func(e *simEnd) bool {
		return n.rests && n.spent(e)
	}
	// A probe that is asked for and has not started is a probe as far as
	// rest goes: one that a hint or a record of the peer's asked for and
	// that waits for the limit on probes, and the one that follows records
	// of the channel refused as too far ahead with none opened since. The
	// first is the simulation's note of the request or the Link's own, and
	// the second the simulation's note of the refusal. The second is no
	// probe where the limit on echoes leaves no room for the probe's first
	// echo (echoRoom): only a record of the peer's that opens gives room back,
	// and that record ends the refusal as well, so the probe never starts.
	// probeDue names the probe that is due, or returns nothing.
	probeDue := func(e *simEnd) string {
		switch {
		case e.l.hintPending:
			return "a probe that a hint asked for"
		case n.strict && e.probeAsked:
			return "a probe that the simulation saw asked for"
		case n.strict && !e.tooFarAt.IsZero() && e.echoRoom(e.l.Status(), true):
			return "a probe after records refused as too far ahead"
		case !n.strict && !e.l.tooFarSince.IsZero():
			// A simulation that is not strict does not follow when a
			// request for a probe ends, and may not have seen every frame.
			return "a probe after records refused as too far ahead"
		}
		return ""
	}
	excused := false
	for _, e := range []*simEnd{n.a, n.b} {
		s := e.l.Status()
		switch {
		case s.Attempt:
			return e.name + " holds an attempt"
		case s.Candidates != 0:
			return e.name + " holds a candidate"
		case s.Confirming:
			return e.name + " is confirming"
		}
		if !probes && !asked(e.peer) && !rests(e.peer) {
			if s.Probing {
				return e.name + " is probing"
			}
			if due := probeDue(e); due != "" {
				return e.name + " has " + due + " to come"
			}
		}
		if s.Seeking && !asked(e) {
			if !rests(e) {
				return e.name + " seeks, and neither its application asked it to nor is it excused"
			}
			excused = true
		}
	}
	if excused {
		n.excused++
	}
	return ""
}

// changes counts the events of both ends that say something about the pair
// changed. A loss report does not: the first data after a rekey whose
// opener was lost raises one.
func (n *linkSim) changes() (count int) {
	for _, e := range []*simEnd{n.a, n.b} {
		for _, event := range e.events {
			if event != LinkLossUnknown && event != LinkLossAnomaly {
				count++
			}
		}
	}
	return count
}

// staysSettled runs until the pair has been settled for one rekey timeout
// without a break, and returns how long after the call that stretch began.
// A state the pair passes through does not count: the stretch starts over
// whenever the pair is not settled and whenever an event reports a change.
// A probe may run in it, since a probe of a channel both ends hold changes
// nothing, and one that fails is an event. It fails if no such stretch has
// begun within d.
//
// d is what the Links are allowed. The time an application took to answer
// a request is not theirs, so the pair is allowed, on top of d, the time
// that passed since the call with a request before the application of
// either end (waited): nothing, where the applications answer at once. The
// allowance is what the applications of this run took, read off as the run
// goes, and settledWaited keeps what it came to when the pair settled.
func (n *linkSim) staysSettled(what string, d time.Duration) time.Duration {
	n.t.Helper()
	start, waited := n.now, n.waited
	var since time.Time
	events := n.changes()
	for {
		count := n.changes()
		if !n.settledBut(true) || count != events {
			since = time.Time{}
		}
		events = count
		if since.IsZero() && n.settledBut(true) {
			since = n.now
			n.settledWaited = n.waited - waited
		}
		switch {
		case !since.IsZero() && since.Sub(start) > d+n.settledWaited, since.IsZero() && n.now.Sub(start) > d+n.waited-waited:
			n.fatalf("%s: not settled on one channel, to stay, within %v and the %v its applications took to answer: %s; alice's events %v, bob's %v", what, d, n.waited-waited, n.describe(), n.a.events, n.b.events)
		case !since.IsZero() && n.now.Sub(since) >= linkTimeout:
			return since.Sub(start)
		}
		n.run(linkSettlePoll)
	}
}

// linkSettlePoll is how often staysSettled looks at the pair: a stretch in
// which it is settled is found to have begun up to that much later than it
// did.
const linkSettlePoll = 100 * time.Millisecond

func (n *linkSim) describe() string {
	sa, sb := n.a.l.Status(), n.b.l.Status()
	return "alice " + statusString(sa) + "; bob " + statusString(sb)
}

func statusString(s LinkStatus) string {
	out := "down"
	if s.Up {
		out = "up " + string(bytesHex(s.Tag[:2]))
		if s.Initiator {
			out += " initiator"
		} else {
			out += " responder"
		}
	}
	for flag, on := range map[string]bool{" seeking": s.Seeking, " attempt": s.Attempt, " answered": s.Answered, " confirming": s.Confirming, " probing": s.Probing} {
		if on {
			out += flag
		}
	}
	if s.Candidates != 0 {
		out += " candidates"
	}
	return out
}

func bytesHex(b []byte) []byte {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, v := range b {
		out = append(out, digits[v>>4], digits[v&15])
	}
	return out
}

// requireSettled fails unless the pair is settled, and names what keeps it
// from being settled.
func (n *linkSim) requireSettled(what string) {
	n.t.Helper()
	if why := n.unsettledBy(false); why != "" {
		n.fatalf("%s: not settled on one channel (%s): %s", what, why, n.describe())
	}
}

// settleWithin runs until the pair is settled, at most d, and returns how
// long it took. It fails if the pair is not settled by then.
func (n *linkSim) settleWithin(what string, d time.Duration) time.Duration {
	n.t.Helper()
	start := n.now
	for n.now.Sub(start) < d {
		if n.settled() {
			return n.now.Sub(start)
		}
		n.run(100 * time.Millisecond)
	}
	n.requireSettled(what)
	return n.now.Sub(start)
}

// exchange seals one message each way and requires both to be delivered.
func (n *linkSim) exchange(what string) {
	n.t.Helper()
	for _, e := range []*simEnd{n.a, n.b} {
		frame, err := e.l.Seal([]byte(what + " from " + e.name))
		if err != nil {
			n.fatalf("%s: %s seals: %v", what, e.name, err)
		}
		n.send(e, pathRecord, frame)
	}
	n.run(n.delayToA + n.delayToB + 10*time.Millisecond)
	for _, e := range []*simEnd{n.a, n.b} {
		want := what + " from " + e.peer.name
		if len(e.delivered) == 0 || e.delivered[len(e.delivered)-1] != want {
			n.fatalf("%s: %s did not get %q; %s", what, e.name, want, n.describe())
		}
	}
}

// upLinkSim returns a simulation whose pair has settled on a channel.
func upLinkSim(t testing.TB) *linkSim {
	t.Helper()
	n := newLinkSim(t)
	n.start()
	n.settleWithin("first channel", linkTimeout)
	return n
}
