// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// LinkPair joins two in-process parties by a record.Link at each end, a
// record path and a handshake path that can lose what they carry, and a
// clock the caller advances. It stands in for what a deployment builds
// around record.Link, and each end does only what one endpoint can: it sees
// its own Link and the frames that reach it, never the other end's state.
//
// The two ends keep one channel between them. When an end restarts it has
// none, asks for a handshake, and the pair comes back by the Link's
// procedure; nobody tells the other end, and nothing is destroyed because a
// handshake arrived.
//
// What an end sends during one Advance is delivered by the next, so nothing
// arrives in the instant it was sent. A LinkPair is not safe for concurrent
// use.
type LinkPair struct {
	// Lose, when not nil, is asked once for every frame or handshake about
	// to be delivered and drops it when it returns true. toFirst says
	// whether it is on its way to the first party.
	Lose func(toFirst bool) bool

	// FetchDelay is how long each end takes to fetch the peer's bundle and
	// reserve a one-time prekey, the first party's value first. With zero
	// the fetch ends before anything else happens at that end. With more,
	// the end goes on receiving and running its timer while it fetches, as
	// a deployment does: its Link asks again meanwhile, and may have
	// stopped wanting the handshake when the fetch returns.
	//
	// An end does not call record.Link.CannotInitiate before it fetches,
	// which the documentation of package record advises an application
	// that expects to be slow to do so that the hint is sent meanwhile. It
	// calls it only when a handshake could not be made. An end that
	// restarted therefore sends nothing for the whole of its fetch, and a
	// peer that holds the earlier channel and does not probe it does not
	// notice the restart in that time.
	FetchDelay [2]time.Duration

	first, second *linkEnd
	appInfo       string
	aad           []byte
	now           time.Time
}

// linkEnd is one party's side of a LinkPair.
type linkEnd struct {
	party *Party
	peer  *linkEnd
	link  *record.Link
	inbox []linkItem
	sent  []linkItem // delivered to the peer by the next Advance

	delivered [][]byte
	events    []record.LinkEvent
	hints     int
	// request is the LinkOutput.Request of the NeedHandshake that began the
	// preparation running, and zero when none is being prepared; fetched is
	// when the fetch of that preparation returns. Nothing reads its value
	// but whether it is zero: it says that a preparation runs.
	request uint64
	fetched time.Time
	// repeats counts the requests that arrived during a preparation, and
	// stopped the preparations that the status read ended.
	repeats, stopped int
}

type linkItemKind uint8

const (
	linkItemFrame linkItemKind = iota
	linkItemHandshake
	linkItemHint
)

type linkItem struct {
	kind linkItemKind
	data []byte
}

// LinkPairReport is what one LinkPair.Advance observed at each end, the
// first party's values first.
type LinkPairReport struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Delivered are the application plaintexts each end received, in order.
	Delivered [2][][]byte
	// Events are the changes each end's Link reported.
	Events [2][]record.LinkEvent
	// Hints counts the hints each end sent because it could not start a
	// handshake.
	Hints [2]int
	// Repeats counts the requests for a handshake that reached each end
	// while it was preparing one, and began no second preparation: the
	// same request asked again, with the Request of the preparation, or a
	// request the Link made since, which the preparation answers.
	Repeats [2]int
	// Stopped counts the preparations each end ended without reserving a
	// one-time prekey, because its Link did not want the handshake any
	// more when the fetch returned.
	Stopped [2]int
}

// NewLinkPair gives each of the two parties a Link toward the other for the
// channel named channelID. Neither holds a channel yet: the first Advance
// has both ask for a handshake, and the pair settles on one.
func NewLinkPair(first, second *Party, channelID string) (*LinkPair, error) {
	if err := first.checkOpen(); err != nil {
		return nil, err
	}
	if err := second.checkOpen(); err != nil {
		return nil, err
	}
	// The application info is the same whichever party starts a handshake,
	// so the names are put in a fixed order.
	low, high := first.ID, second.ID
	if high < low {
		low, high = high, low
	}
	appInfo, aad, err := channelContext(low, high, channelID)
	if err != nil {
		return nil, err
	}
	p := &LinkPair{appInfo: appInfo, aad: aad, now: time.Unix(1_800_000_000, 0)}
	p.first = &linkEnd{party: first}
	p.second = &linkEnd{party: second}
	p.first.peer, p.second.peer = p.second, p.first
	for _, e := range []*linkEnd{p.first, p.second} {
		if err := p.boot(e); err != nil {
			p.Close()
			return nil, err
		}
	}
	return p, nil
}

// boot gives an end a new Link, as at its start and after a restart.
func (p *LinkPair) boot(e *linkEnd) error {
	opts := record.LinkOptions{
		Driver: record.DriverOptions{
			ResendInterval: DriverResendInterval,
			RekeyTimeout:   DriverRekeyTimeout,
			AAD:            p.aad,
		},
		Local: e.party.PublicIdentity(),
		Peer:  e.peer.party.PublicIdentity(),
	}
	link, err := record.NewLink(opts)
	if err != nil {
		return err
	}
	e.link.Zero()
	e.link = link
	e.inbox = nil
	// A preparation that was running belongs to the Link that is gone.
	e.request, e.fetched = 0, time.Time{}
	return nil
}

func (p *LinkPair) end(first bool) *linkEnd {
	if first {
		return p.first
	}
	return p.second
}

// encodeLinkHandshake puts an InitialMessage and its purpose record in one
// message for the handshake path.
func encodeLinkHandshake(initial *ake.InitialMessage, nonce, ciphertext []byte) ([]byte, error) {
	wire, err := initial.Marshal()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 4+len(wire)+1+len(nonce)+len(ciphertext))
	out = binary.BigEndian.AppendUint32(out, uint32(len(wire)))
	out = append(out, wire...)
	out = append(out, byte(len(nonce)))
	out = append(out, nonce...)
	return append(out, ciphertext...), nil
}

// decodeLinkHandshake takes apart what encodeLinkHandshake put together. The
// message is not authenticated at this point, so every length in it is the
// sender's claim: the length of the InitialMessage is compared as an
// unsigned number before it becomes an int, which a value of 1<<31 or more
// does not fit on a 32-bit target.
func decodeLinkHandshake(data []byte) (initial *ake.InitialMessage, nonce, ciphertext []byte, err error) {
	malformed := errors.New("reference: malformed link handshake")
	if len(data) < 5 {
		return nil, nil, nil, malformed
	}
	length := binary.BigEndian.Uint32(data)
	data = data[4:]
	// One byte after the InitialMessage states the length of the nonce.
	if uint64(length) > uint64(len(data)-1) {
		return nil, nil, nil, malformed
	}
	n := int(length)
	if initial, err = ake.UnmarshalInitialMessage(data[:n]); err != nil {
		return nil, nil, nil, err
	}
	data = data[n:]
	nonceLen := int(data[0])
	if nonceLen > len(data)-1 {
		return nil, nil, nil, malformed
	}
	return initial, data[1 : 1+nonceLen], data[1+nonceLen:], nil
}

// initiate performs one handshake toward the peer and seals its first record
// with the end's Link.SealPurpose, which takes the options digest and, for a
// rekey, the tag of the current channel from the Link. It is what an
// application does when a Link asks for a handshake, and before a rekey. It
// returns the tag the record carries, which a rekey passes to
// Link.StartRekey.
func (p *LinkPair) initiate(e *linkEnd, purpose record.HandshakePurpose) (*ake.Session, []byte, record.ChannelTag, error) {
	session, initial, err := e.party.initiateSession(e.peer.party.ID, p.appInfo)
	if err != nil {
		return nil, nil, record.ChannelTag{}, err
	}
	nonce, ciphertext, tag, err := e.link.SealPurpose(session, purpose)
	if err != nil {
		session.Zero()
		return nil, nil, record.ChannelTag{}, err
	}
	wire, err := encodeLinkHandshake(initial, nonce, ciphertext)
	if err != nil {
		session.Zero()
		return nil, nil, record.ChannelTag{}, err
	}
	return session, wire, tag, nil
}

// handle carries out what a Link asked for.
func (p *LinkPair) handle(e *linkEnd, out record.LinkOutput) {
	e.events = append(e.events, out.Events...)
	if out.Delivered {
		e.delivered = append(e.delivered, out.Plaintext)
	}
	for _, frame := range out.Send {
		e.sent = append(e.sent, linkItem{linkItemFrame, frame})
	}
	for _, handshake := range out.SendHandshake {
		e.sent = append(e.sent, linkItem{linkItemHandshake, handshake})
	}
	if out.SendHint {
		e.hints++
		e.sent = append(e.sent, linkItem{linkItemHint, nil})
	}
	if !out.NeedHandshake {
		return
	}
	if e.request != 0 {
		// An end prepares one handshake at a time, keyed on the request. A
		// NeedHandshake that arrives while one is being prepared begins
		// none: with the same Request it repeats the request, and a second
		// handshake for it would be refused with its one-time prekey
		// spent; with another it is a request the Link made since, which
		// the running preparation answers when it ends. The Request kept is
		// the one that began the preparation.
		e.repeats++
		return
	}
	// The Link wants a channel. The end begins to prepare a handshake for
	// this request, and keeps its Request for as long as the fetch takes
	// (FetchDelay): Advance goes on with the preparation when the fetch has
	// returned. A fetch that takes no time returns here.
	e.request = out.Request
	delay := p.FetchDelay[0]
	if e == p.second {
		delay = p.FetchDelay[1]
	}
	if delay > 0 {
		e.fetched = p.now.Add(delay)
		return
	}
	p.prepare(e)
}

// prepare goes on with a preparation whose fetch has returned: it reserves
// a one-time prekey of the peer and starts a handshake; if that is not
// possible, for whatever reason, it says so, and the Link has a hint sent
// in its place. The preparation ends here, however it ends, and the Request
// kept for it is cleared: one left set by a preparation that ended with no
// call to the Link would have every later request ignored.
func (p *LinkPair) prepare(e *linkEnd) {
	e.request, e.fetched = 0, time.Time{}
	// The status is read just before the prekey is reserved: where the Link
	// stopped wanting a channel meanwhile, or put its next start later, a
	// handshake made then would be refused and its prekey spent for nothing.
	if s := e.link.Status(); !s.Seeking || s.Attempt || s.StartAfter.After(p.now) {
		e.stopped++
		return
	}
	session, wire, _, err := p.initiate(e, record.PurposeNewChannel)
	if err != nil {
		if hint, hintErr := e.link.CannotInitiate(p.now); hintErr == nil {
			p.handle(e, hint)
		}
		return
	}
	started, err := e.link.StartChannel(p.now, session, wire)
	if err != nil {
		// The Link stopped wanting it after the status was read. The Session
		// is still ours to destroy.
		session.Zero()
		return
	}
	p.handle(e, started)
}

// receive is an end's handling of one item that arrived.
func (p *LinkPair) receive(e *linkEnd, item linkItem) {
	switch item.kind {
	case linkItemFrame:
		// A frame that is dropped is not an error. The output is acted on
		// either way.
		if out, err := e.link.Receive(p.now, item.data); err == nil {
			p.handle(e, out)
		}
	case linkItemHint:
		if out, err := e.link.ReceiveHint(p.now); err == nil {
			p.handle(e, out)
		}
	case linkItemHandshake:
		initial, nonce, ciphertext, err := decodeLinkHandshake(item.data)
		if err != nil {
			return
		}
		digest, err := initial.Digest()
		if err != nil {
			return
		}
		// Ask the Link first. It answers a handshake it has seen before, and
		// refuses one it has no room for, without the one-time prekey being
		// spent.
		out, err := e.link.OfferHandshake(p.now, digest, nonce, ciphertext)
		p.handle(e, out)
		if err != nil || out.Known {
			return
		}
		pending, err := e.party.acceptSession(initial, p.appInfo)
		if err != nil {
			// A forgery, or a copy of a handshake whose one-time prekey an
			// earlier life of this party consumed.
			return
		}
		out, consumed, err := e.link.AcceptHandshake(p.now, pending, digest, nonce, ciphertext)
		if !consumed {
			pending.Zero()
		}
		if err == nil {
			p.handle(e, out)
		}
	}
}

// Advance moves the clock forward by d: each end takes what the other sent
// before this call, then runs its timer if it is due.
func (p *LinkPair) Advance(d time.Duration) LinkPairReport {
	p.now = p.now.Add(d)
	ends := [2]*linkEnd{p.first, p.second}
	var before [2]struct{ delivered, events, hints, repeats, stopped int }
	for i, e := range ends {
		before[i].delivered, before[i].events, before[i].hints = len(e.delivered), len(e.events), e.hints
		before[i].repeats, before[i].stopped = e.repeats, e.stopped
		e.inbox, e.peer.sent = append(e.inbox, e.peer.sent...), nil
	}
	for i, e := range ends {
		inbox := e.inbox
		e.inbox = nil
		for _, item := range inbox {
			if p.Lose != nil && p.Lose(i == 0) {
				continue
			}
			p.receive(e, item)
		}
		// Frames first, then the timer when Wake says it is due, as a Link
		// asks. A Link that has not been ticked reports a time that has
		// passed, and the zero time means no timer is needed.
		if wake := e.link.Wake(); !wake.IsZero() && !wake.After(p.now) {
			if out, err := e.link.Tick(p.now); err == nil {
				p.handle(e, out)
			}
		}
		// The fetch of a preparation has returned.
		if e.request != 0 && !e.fetched.After(p.now) {
			p.prepare(e)
		}
	}
	var report LinkPairReport
	for i, e := range ends {
		report.Delivered[i] = e.delivered[before[i].delivered:]
		report.Events[i] = e.events[before[i].events:]
		report.Hints[i] = e.hints - before[i].hints
		report.Repeats[i] = e.repeats - before[i].repeats
		report.Stopped[i] = e.stopped - before[i].stopped
	}
	return report
}

// Send seals plaintext at one end for the other. It returns
// record.ErrNoChannel while that end has no channel: the application keeps
// the message and sends it when the channel is up.
func (p *LinkPair) Send(fromFirst bool, plaintext []byte) error {
	e := p.end(fromFirst)
	frame, err := e.link.Seal(plaintext)
	if err != nil {
		return err
	}
	e.sent = append(e.sent, linkItem{linkItemFrame, frame})
	return nil
}

// StartRekey rekeys the current channel from the end that started it. It
// reads that end's status before it reserves a one-time prekey of the peer,
// as the documentation of package record says to ("Rekeys"): it returns an
// error wrapping record.ErrAttemptPending while a channel attempt of that
// end is in flight, and one matching record.ErrLinkState and
// record.ErrRekeyState while a rekey of the channel runs, with no prekey
// reserved for a handshake the Link would refuse. It returns an error
// wrapping record.ErrNoChannel when neither end holds a channel it started.
// The texts of these three begin "reference: " and name package record
// once. It seals the handshake's first record with Link.SealPurpose and
// passes Link.StartRekey the tag that call returned, not one read from the
// status.
func (p *LinkPair) StartRekey() error {
	for _, e := range []*linkEnd{p.first, p.second} {
		status := e.link.Status()
		if !status.Up || !status.Initiator {
			continue
		}
		switch {
		case status.Attempt:
			return fmt.Errorf("reference: %w", record.ErrAttemptPending)
		case status.Rekeying:
			return linkPairRekeyRunning{}
		}
		session, wire, tag, err := p.initiate(e, record.PurposeRekey)
		if err != nil {
			return err
		}
		out, err := e.link.StartRekey(p.now, session, tag, wire)
		if err != nil {
			session.Zero()
			return err
		}
		p.handle(e, out)
		return nil
	}
	return fmt.Errorf("reference: %w", record.ErrNoChannel)
}

// linkPairRekeyRunning is StartRekey's refusal while a rekey of the channel
// runs. It matches record.ErrLinkState, since the step is refused for now,
// and record.ErrRekeyState, as the Link's own refusal does, and its text is
// the Link's with this package's prefix.
type linkPairRekeyRunning struct{}

func (linkPairRekeyRunning) Error() string {
	return "reference: " + record.ErrLinkState.Error() + ": a rekey of the channel has not completed"
}

func (linkPairRekeyRunning) Unwrap() []error {
	return []error{record.ErrLinkState, record.ErrRekeyState}
}

// Restart replaces one end's Link with a new one, as a process restart
// does: that end has lost its channel and everything it had received, and
// the other end is told nothing.
func (p *LinkPair) Restart(first bool) error {
	return p.boot(p.end(first))
}

// Status returns the Link status of each end, the first party's first.
func (p *LinkPair) Status() (first, second record.LinkStatus) {
	return p.first.link.Status(), p.second.link.Status()
}

// Settled reports whether the two ends hold the same channel, one of them
// as its initiator, and neither has anything else in progress.
func (p *LinkPair) Settled() bool {
	a, b := p.Status()
	idle := func(s record.LinkStatus) bool {
		return s.Up && !s.Seeking && !s.Attempt && !s.Confirming && !s.Probing
	}
	return idle(a) && idle(b) && a.Tag == b.Tag && a.Initiator != b.Initiator
}

// Close destroys both Links.
func (p *LinkPair) Close() {
	p.first.link.Zero()
	p.second.link.Zero()
}
