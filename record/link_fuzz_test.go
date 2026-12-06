// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// linkHostile runs one script of hostile input against one end of a pair of
// Links that has settled on a channel. The script is read as a sequence of
// steps: frames nobody sealed, genuine frames altered, cut short, sent again,
// sent under another tag or sent back to their sender, forged control,
// answer and refusal frames, hints, and, between them, time passing, genuine
// traffic, a rekey, a restart of either end, a change of the path's delay,
// a cut of the path in both directions and its end, and handshakes of the
// peer's that its Link did not start. The forged and altered frames are for
// any tag: the channel in use, the victim's own attempt, one of its
// candidates, or none it holds. The network between the two ends loses
// nothing but in such a cut; the hostile frames are given to the victim
// directly.
//
// Whatever the script, no call panics or returns an error, nothing is
// delivered that the peer did not seal or that was delivered before, input
// that no key holder made in the form it arrives in opens nothing, reports
// no event and leaves the channel in use, the attempt and the candidates as
// they were, the candidate table, the held handshakes, the admissions and
// the remembered digests stay within their bounds, records refused as too
// far ahead on the victim's channel have its Link due for a probe one rekey
// timeout after the first of them, the victim seals no more echoes than
// three eighths of MaxSkip into a cut in which nothing opens at it, and
// once the script ends, with the path whole, the pair settles on one
// channel again and carries data both ways. It does so at once, unless one
// end has sealed more than MaxSkip records past the next one the other
// expects, because a cut lost that many in a row or a delay that shrank
// let that many overtake the rest: that direction is stopped, and the pair
// carries data both ways again once its applications have sealed one record
// a second each way for as long as the Link takes to replace the channel.
// Whether a direction is stopped is read from the two Links, and whether a
// cut or a delay that shrank touched its records is kept from the script: a
// direction that is stopped with neither fails the run.
//
// A script that begins with linkHostileInband runs between two Links with a
// Signer, whose channels rekey in-band, and the rest of it is the script.
// There an in-band frame nobody made, of a Link's length or one byte off and
// for any tag, costs no signature verification and no X25519 or ML-KEM work.
func linkHostile(t *testing.T, script []byte) {
	var n *linkSim
	var work *inbandWork
	if len(script) > 0 && script[0] == linkHostileInband {
		script = script[1:]
		work = countInbandWork(t)
		n = inbandSim(t, nil)
	} else {
		n = upLinkSim(t)
	}
	victim, peer := n.a, n.b
	var genuine [][]byte
	n.sent = func(f *simFrame) {
		if f.kind == pathRecord && len(genuine) < 512 {
			genuine = append(genuine, append([]byte(nil), f.data...))
		}
	}
	next := func() byte {
		if len(script) == 0 {
			return 0
		}
		b := script[0]
		script = script[1:]
		return b
	}
	take := func(count int) []byte {
		count = min(count, len(script))
		out := append([]byte(nil), script[:count]...)
		script = script[count:]
		return out
	}
	pick := func() []byte {
		if len(genuine) == 0 {
			return nil
		}
		return append([]byte(nil), genuine[int(next())%len(genuine)]...)
	}
	// cut says the path carries nothing in either direction. silence is what
	// the victim was at when a cut began: its channel, its sending epoch and
	// the number of its next record, how many records had opened at it, and
	// since then the records its application sealed.
	type quiet struct {
		tag    ChannelTag
		epoch  uint32
		next   uint64
		opened int
		sealed uint64
	}
	var cut bool
	var silence *quiet
	// What the script did that can stop a direction, kept for each sender
	// and channel: lost counts the records of it that a cut lost, and
	// overtaken those that were on their way when the delay toward their
	// receiver shrank, so that records sealed later could arrive first and
	// be refused. Nothing else in a script can: the path keeps the order of
	// what it carries under a delay that stays or grows, so records sealed
	// in a burst arrive as they were sealed; a frame given to the victim
	// before its time opens or is refused and arrives again in its turn;
	// and a restart leaves no channel that both ends hold.
	type direction struct {
		from *simEnd
		tag  ChannelTag
	}
	lost, overtaken := map[direction]int{}, map[direction]int{}
	of := func(f *simFrame) (d direction, ok bool) {
		if f.kind != pathRecord || len(f.data) < ChannelTagSize {
			return d, false
		}
		d.from = f.from
		copy(d.tag[:], f.data)
		return d, true
	}
	n.fate = func(f *simFrame) (bool, time.Duration) {
		if d, ok := of(f); ok && cut {
			lost[d]++
		}
		return cut, 0
	}
	// shrank notes the records on their way to an end at the moment the
	// delay toward it becomes shorter.
	shrank := func(to *simEnd) {
		for _, f := range n.queue {
			if d, ok := of(f); ok && f.to == to && f.at.After(n.now) {
				overtaken[d]++
			}
		}
	}
	// stopped reports whether the direction from one end of a pair that
	// holds one channel is stopped ("Gaps" in SPEC section 10): the peer
	// opens in the epoch the end seals in, and the next record the end seals
	// is numbered more than MaxSkip past the next one the peer expects, so
	// the peer refuses it and every later one as too far ahead. It is read
	// from the two Links and not from what the script did, since a direction
	// gets there in more ways than one: by records lost in a cut, and by
	// records that overtook others under a delay that shrank and were
	// refused when they arrived, which loses them as surely.
	stopped := func(from *simEnd) bool {
		sender, receiver := from.l.Status(), from.peer.l.Status()
		if !sender.Up || !receiver.Up || sender.Tag != receiver.Tag || sender.Epoch != receiver.ReceiveEpoch {
			return false
		}
		l := from.peer.l
		l.mu.Lock()
		defer l.mu.Unlock()
		c := l.current.drv.ch
		c.recvMu.Lock()
		defer c.recvMu.Unlock()
		return c.recv.epoch == sender.Epoch && sender.NextSequence > c.recv.next && sender.NextSequence-c.recv.next > c.maxSkip
	}
	sealedByPeer := map[string]bool{}
	seen := 0
	check := func(step int) {
		t.Helper()
		s := victim.l.Status()
		// Records of the victim's channel that are refused as too far ahead
		// start a probe one rekey timeout after the first of them, however
		// many follow: the simulation notes that first one, and the Link is
		// due by then.
		if at := victim.tooFarAt; !at.IsZero() && s.Up {
			due := later(at.Add(linkTimeout), n.now)
			if wake := victim.l.Wake(); wake.IsZero() || wake.After(due) {
				t.Fatalf("step %d: records of the victim's channel have been refused as too far ahead for %v with none opened, and the Link is next due in %v", step, n.now.Sub(at), wake.Sub(n.now))
			}
		}
		// While the path is cut and nothing has opened at the victim since,
		// every record it seals on its channel beyond its application's is
		// an echo of its own, and it seals no more of them than three
		// eighths of MaxSkip. A rekey, another epoch or another channel ends
		// the count.
		if silence != nil && (!s.Up || s.Tag != silence.tag || s.Epoch != silence.epoch || s.Rekeying || victim.opened != silence.opened) {
			silence = nil
		}
		if silence != nil {
			if own := s.NextSequence - silence.next - silence.sealed; own > victim.l.maxSkip/8*3 {
				t.Fatalf("step %d: the victim sealed %d echoes on a channel on which nothing opened meanwhile, more than three eighths of MaxSkip", step, own)
			}
		}
		for ; seen < len(victim.delivered); seen++ {
			message := victim.delivered[seen]
			if !sealedByPeer[message] {
				t.Fatalf("step %d: delivered %q, which the peer did not seal or which was delivered before", step, message)
			}
			delete(sealedByPeer, message)
		}
		window := linkTimeout / linkEvictDivisor
		for _, e := range []*simEnd{victim, peer} {
			e.l.mu.Lock()
			candidates, digests, held := len(e.l.candidates), len(e.l.dead), len(e.l.held)
			admitted := append([]time.Time(nil), e.l.admitted...)
			e.l.mu.Unlock()
			if candidates > maxLinkCandidates || digests > maxLinkDigests || held > maxLinkCandidates {
				t.Fatalf("step %d: %s holds %d candidates, %d digests and %d handshakes whose record did not open", step, e.name, candidates, digests, held)
			}
			// The times are in the order the handshakes were taken. One
			// more than the limit within one window, anywhere among them,
			// is one too many.
			for i := maxLinkAdmissions; i < len(admitted); i++ {
				if admitted[i].Before(admitted[i-maxLinkAdmissions].Add(window)) {
					t.Fatalf("step %d: %s took more than %d handshakes within %v: %v", step, e.name, maxLinkAdmissions, window, admitted)
				}
			}
		}
	}
	// feed passes the victim a frame through the simulation, which notes
	// what it does to the count of records refused as too far ahead.
	feed := func(frame []byte) LinkOutput {
		t.Helper()
		return n.receive(victim, frame)
	}
	// holding is what the victim holds toward the peer: the channel in use,
	// its own attempt and whether the answer to it has opened, and the
	// candidates.
	type holding struct {
		current    *linkChannel
		attempt    *linkAttempt
		answered   bool
		candidates []*linkChannel
	}
	holds := func() holding {
		l := victim.l
		l.mu.Lock()
		defer l.mu.Unlock()
		h := holding{current: l.current, attempt: l.attempt, candidates: append([]*linkChannel(nil), l.candidates...)}
		h.answered = l.attempt != nil && l.attempt.gotAnswer
		return h
	}
	// keyless makes a call with input that nobody holding the keys made in
	// the form it arrives in: a frame made up, a genuine one altered, cut
	// short or put under another tag, a hint. The call opens nothing,
	// delivers nothing, reports no event, and the victim holds afterwards
	// exactly what it held before: no channel is taken into use or given
	// up, no attempt is answered or ended, no candidate is adopted or
	// dropped. What such input starts, a probe at most, is decided later by
	// sealed records. No timer is due when the call is made, since the
	// simulation has run every one up to the present.
	// The call acts on its own output, which for input of this kind holds
	// frames to send at most.
	keyless := func(what string, call func() LinkOutput) {
		t.Helper()
		before := holds()
		out := call()
		if out.Opened || out.Delivered || len(out.Events) != 0 {
			t.Fatalf("%s: opened=%v delivered=%v events=%v", what, out.Opened, out.Delivered, out.Events)
		}
		after := holds()
		if after.current != before.current || after.attempt != before.attempt || after.answered != before.answered ||
			!slices.Equal(after.candidates, before.candidates) {
			t.Fatalf("%s changed what the victim holds (dropped for %v)", what, out.Dropped)
		}
	}
	forge := func(what string, frame []byte) {
		t.Helper()
		keyless(what, func() LinkOutput { return feed(frame) })
	}
	// tagOf chooses the tag of a hostile frame: the channel either end has
	// in use, bytes from the script, no tag at all, the victim's own attempt,
	// or one of the victim's candidates. Where the victim holds no attempt
	// or no candidate the tag is the zero tag.
	tagOf := func(choice byte) ChannelTag {
		var tag ChannelTag
		switch choice % 6 {
		case 0:
			tag = victim.l.Status().Tag
		case 1:
			tag = peer.l.Status().Tag
		case 2:
			copy(tag[:], take(ChannelTagSize))
		case 4:
			if h := holds(); h.attempt != nil {
				tag = h.attempt.tag
			}
		case 5:
			if h := holds(); len(h.candidates) > 0 {
				tag = h.candidates[int(choice/6)%len(h.candidates)].tag
			}
		}
		return tag
	}
	// padded returns size bytes that start with the script's next ones.
	padded := func(size int) []byte {
		out := make([]byte, size)
		copy(out, take(size))
		return out
	}
	messages, direct := 0, 0
	for step := 0; len(script) > 0 && step < 400; step++ {
		switch next() % 19 {
		case 0: // a frame nobody sealed, of any kind, for any tag
			tag := tagOf(next())
			frame := append(tag[:], next())
			forge("a frame nobody sealed", append(frame, take(int(next())%96)...))
		case 1: // a genuine frame with one bit changed
			if frame := pick(); len(frame) > 0 {
				frame[int(next())%len(frame)] ^= 1 << (next() % 8)
				forge("a genuine frame with one bit changed", frame)
			}
		case 2: // a genuine frame again, or back to the end that sent it
			// The frame is one a key holder sealed, and it may still be on
			// its way: given to the victim here it can be the first copy to
			// arrive, and may do whatever that frame does.
			if frame := pick(); frame != nil {
				feed(frame)
			}
		case 3: // a genuine frame cut short
			if frame := pick(); len(frame) > 0 {
				forge("a genuine frame cut short", frame[:int(next())%len(frame)])
			}
		case 4: // a genuine frame under another kind
			if frame := pick(); len(frame) > ChannelTagSize {
				kind := next() % 6
				if frame[ChannelTagSize] == kind {
					feed(frame)
					break
				}
				frame[ChannelTagSize] = kind
				forge("a genuine frame under another kind", frame)
			}
		case 5: // a control frame nobody made
			tag := tagOf(next())
			frame := append(tag[:], frameControl, next()%3)
			body := make([]byte, RekeyConfirmationSize)
			copy(body, take(RekeyConfirmationSize))
			forge("a control frame nobody made", append(frame, body...))
		case 6: // a hint, which the simulation follows as one the path carries
			keyless("a hint", func() LinkOutput { return n.hint(victim) })
		case 7: // time passes
			n.run(time.Duration(next()%48) * linkResend / 4)
		case 8, 9: // genuine data, from the peer or from the victim
			from := peer
			if step%2 == 1 {
				from = victim
			}
			message := fmt.Sprintf("message %d", messages)
			messages++
			if frame, err := from.l.Seal([]byte(message)); err == nil {
				if from == peer {
					sealedByPeer[message] = true
				} else if silence != nil {
					silence.sealed++
				}
				n.send(from, pathRecord, frame)
			}
		case 10: // a rekey, if the channel's initiator may start one
			_ = n.rekey()
		case 11: // a restart of the peer, a cut or its end, an in-band forgery
			switch next() % 8 {
			case 0:
				n.boot(peer)
			case 1:
				if cut = !cut; cut {
					s := victim.l.Status()
					silence = &quiet{tag: s.Tag, epoch: s.Epoch, next: s.NextSequence, opened: victim.opened}
				} else {
					silence = nil
				}
			case 2:
				// An offer or an answer of a Link's length, one byte short or
				// one byte long, for any tag, filled from the script.
				tag := tagOf(next())
				shape := next()
				kind := frameInbandOffer
				if shape&4 != 0 {
					kind = frameInbandAnswer
				}
				frame := make([]byte, ChannelTagSize+inbandDriverFrameSize+int(shape%3)-1)
				copy(frame, tag[:])
				frame[ChannelTagSize] = kind
				if fill := take(16); len(fill) > 0 {
					for i := ChannelTagSize + 1; i < len(frame); i++ {
						frame[i] = fill[i%len(fill)]
					}
				}
				var verifications, publicKey int64
				if work != nil {
					verifications, publicKey = work.verifications.Load(), work.publicKey.Load()
				}
				forge("an in-band frame nobody made", frame)
				if work != nil && (work.verifications.Load() != verifications || work.publicKey.Load() != publicKey) {
					t.Fatalf("an in-band frame nobody made of %d bytes, kind %#x: %d verifications and %d public-key operations",
						len(frame), kind, work.verifications.Load()-verifications, work.publicKey.Load()-publicKey)
				}
			}
		case 12: // the victim's application probes; a refusal starts nothing
			if _, err := n.probe(victim); err != nil && !errors.Is(err, ErrLinkState) && !errors.Is(err, ErrNoChannel) {
				t.Fatalf("Probe: %v", err)
			}
		case 13: // an answer nobody made, with or without the header of one
			tag := tagOf(next())
			shape := next()
			frame := append(tag[:], frameAnswer)
			frame = append(frame, padded(linkSaltSize)...)
			body := padded(HeaderSize + int(shape>>1)%64)
			if shape&1 == 0 {
				first := header(directionR2I, initialEpoch, 0)
				copy(body, first[:])
			}
			forge("an answer nobody made", append(frame, body...))
		case 14: // a refusal nobody made
			tag := tagOf(next())
			frame := append(tag[:], frameRefusal)
			forge("a refusal nobody made", append(frame, padded(linkRefusalMACSize)...))
		case 15: // a genuine frame under another tag
			if frame := pick(); len(frame) > ChannelTagSize {
				tag := tagOf(next())
				if bytes.Equal(frame[:ChannelTagSize], tag[:]) {
					feed(frame)
					break
				}
				copy(frame, tag[:])
				forge("a genuine frame under another tag", frame)
			}
		case 16: // the path's delay changes, in each direction
			toA, toB := n.delayToA, n.delayToB
			n.delayToA = time.Duration(next()%5) * linkResend / 4
			n.delayToB = time.Duration(next()%5) * linkResend / 4
			if n.delayToA < toA {
				shrank(n.a)
			}
			if n.delayToB < toB {
				shrank(n.b)
			}
		case 17: // the victim restarts
			if next()%8 == 0 {
				n.boot(victim)
			}
		case 18: // a handshake of the peer's that its Link did not start
			// The peer's identity made it, so ake.Accept takes it, and it is
			// given to AcceptHandshake without OfferHandshake being asked
			// first. Its first record may arrive damaged, and it may be for
			// a rekey of the channel in use.
			if direct >= 40 {
				break
			}
			direct++
			shape := next()
			purpose, tag := PurposeNewChannel, ChannelTag{}
			if shape&2 != 0 {
				purpose, tag = PurposeRekey, victim.l.Status().Tag
			}
			session, h := newLinkHandshake(t, peer.party, victim.party, purpose, tag, victim.l.optDigest)
			session.Zero()
			ciphertext := append([]byte(nil), h.ciphertext...)
			if shape&1 != 0 {
				ciphertext[len(ciphertext)-1] ^= 1
			}
			pending, err := h.accept()
			if err != nil {
				t.Fatalf("ake.Accept of a genuine handshake: %v", err)
			}
			out, consumed, err := victim.l.AcceptHandshake(n.now, pending, h.digest, h.nonce, ciphertext)
			if !consumed {
				pending.Zero()
				t.Fatalf("AcceptHandshake did not take a genuine handshake: %v", err)
			}
			if err == nil {
				n.handle(victim, out)
			}
		}
		check(step)
	}
	cut, silence = false, nil
	if n.delayToA > 0 {
		shrank(n.a)
	}
	if n.delayToB > 0 {
		shrank(n.b)
	}
	n.delayToA, n.delayToB = 0, 0
	// What was sent under the delay the script set arrives before anything
	// is sent without one: a record that overtook hundreds still on their
	// way would be refused as too far ahead, by the path's doing and not the
	// Link's. One resend interval is the longest delay a script can set
	// (step 16).
	n.run(linkResend)
	n.settleWithin("after the hostile input", 15*linkTimeout)
	check(-1)
	// A direction that is stopped was stopped by the script: by a cut that
	// lost records of it, or by a delay that shrank while records of it
	// were on their way. A Link that carried its own direction past what
	// its peer accepts, with nothing of it lost and nothing overtaken, is
	// not excused by what the two Links say of themselves.
	for _, e := range []*simEnd{victim, peer} {
		d := direction{from: e, tag: e.l.Status().Tag}
		if stopped(e) && lost[d] == 0 && overtaken[d] == 0 {
			t.Fatalf("the direction from %s is stopped, and the script lost no record of it in a cut and let none be overtaken under a delay that shrank; %s", e.name, n.describe())
		}
	}
	if stopped(victim) || stopped(peer) {
		// A direction is stopped, and both ends report the channel up: a
		// Link retransmits nothing, and learns of the stop from the records
		// it refuses as too far ahead. The applications seal one record a
		// second each way, as SPEC section 13 "Limits" has it for a direction
		// stopped by a gap, until one of them is delivered at each end, which
		// is when the channel has been replaced. The bound is 24 rekey
		// timeouts: up to 8 for which the limit on probes holds the probe
		// back, 1.5 for the receiver's count from the first record it refuses
		// and the probe that fails, up to 12 that the request for a handshake
		// waits, 1 that the attempt lasts, and 1.5 to spare.
		const within = 24 * linkTimeout
		start := n.now
		for second := 0; ; second++ {
			if n.now.Sub(start) > within {
				t.Fatalf("after a direction stopped: no record was delivered at each end within %v of one record a second each way; %s", within, n.describe())
			}
			sealed := map[*simEnd]string{}
			for _, e := range []*simEnd{victim, peer} {
				message := fmt.Sprintf("resuming %d from %s", second, e.name)
				frame, err := e.l.Seal([]byte(message))
				if err != nil {
					continue
				}
				if e == peer {
					sealedByPeer[message] = true
				}
				sealed[e] = message
				n.send(e, pathRecord, frame)
			}
			n.run(time.Second)
			got := func(e *simEnd) bool {
				message, ok := sealed[e.peer]
				return ok && slices.Contains(e.delivered, message)
			}
			arrived := got(victim) && got(peer)
			check(-1)
			if arrived {
				break
			}
		}
		n.settleWithin("after the stopped direction", 15*linkTimeout)
		check(-1)
	}
	n.exchange("after the hostile input")
}

// linkHostileInband begins a script that runs between two Links with a
// Signer (linkHostile).
const linkHostileInband = 0xff

func FuzzLinkHostilePeer(f *testing.F) {
	// inband is a step that gives the victim an in-band frame nobody made:
	// for the tag the choice names (linkHostile, tagOf), followed by the
	// bytes of an unknown tag where the choice is 2, of the shape named,
	// filled with the byte given.
	inband := func(choice byte, unknown []byte, shape, fill byte) []byte {
		step := append([]byte{11, 2, choice}, unknown...)
		return append(step, append([]byte{shape}, bytes.Repeat([]byte{fill}, 16)...)...)
	}
	// talking is a run of genuine traffic both ways long enough for an
	// in-band rekey to come due: about two minutes and ten seconds.
	talking := bytes.Repeat([]byte{8, 9, 7, 47}, 11)
	// ahead is a step that gives the victim a frame nobody sealed, under the
	// tag of its channel, with the header of a record far ahead in the
	// direction named.
	ahead := func(direction byte) []byte {
		h := header(direction, initialEpoch, 1<<40)
		step := append([]byte{0, 0, frameRecord, byte(len(h) + 24)}, h[:]...)
		return append(step, bytes.Repeat([]byte{0x55}, 24)...)
	}
	for _, script := range [][]byte{
		// Two records refused as too far ahead, ten seconds apart, in each
		// direction, of which one is the direction the victim opens: the
		// probe is due a rekey timeout after the first, not after the second.
		slices.Concat(
			ahead(directionI2R), []byte{7, 40}, ahead(directionI2R), []byte{7, 8},
			ahead(directionR2I), []byte{7, 40}, ahead(directionR2I), []byte{7, 47, 7, 47, 7, 47},
		),
		// The path is cut, and the victim's application probes every twelve
		// seconds for 110 of them, long enough for eleven probes to have
		// started if the Link sealed an echo for each: ten is where three
		// eighths of MaxSkip are spent on a peer that is not heard.
		slices.Concat([]byte{11, 1}, bytes.Repeat([]byte{12, 7, 47}, 110)),
		// The path is cut and the peer's application seals 65 records into
		// it, one more than MaxSkip, with no time passing: the direction
		// toward the victim is stopped when the script ends, both ends
		// report the channel up, and the victim refuses what the peer seals
		// until the channel is replaced. Then the same with 64, which the
		// victim's MaxSkip covers: the first record after the cut opens.
		slices.Concat([]byte{11, 1}, bytes.Repeat([]byte{17, 1, 8}, 65)),
		slices.Concat([]byte{11, 1}, bytes.Repeat([]byte{17, 1, 8}, 64)),
		// Both applications seal 65 records into the cut: both directions
		// are stopped.
		slices.Concat([]byte{11, 1}, bytes.Repeat([]byte{8}, 130)),
		// Nothing is lost. The peer's application seals 65 records under a
		// resend interval of delay toward the victim and then 65 under none,
		// with no time passing: the later ones arrive first and are refused
		// as too far ahead, the earlier ones open, and the peer's next record
		// is one more than MaxSkip past what the victim expects. Then the
		// same with 64 later ones, after which the next record opens.
		slices.Concat([]byte{16, 4, 0}, bytes.Repeat([]byte{17, 1, 8}, 65), []byte{16, 0, 0}, bytes.Repeat([]byte{8, 17, 1}, 65)),
		slices.Concat([]byte{16, 4, 0}, bytes.Repeat([]byte{17, 1, 8}, 65), []byte{16, 0, 0}, bytes.Repeat([]byte{8, 17, 1}, 64)),
		{},
		{0, 0, 0, 40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},     // a record frame nobody sealed, for the channel
		{8, 7, 4, 2, 0, 2, 0, 2, 0, 1, 0, 3, 5, 3, 0, 9},         // traffic, then its frames replayed, altered, cut
		{5, 0, 0, 255, 255, 255, 255, 5, 0, 1, 6, 6, 6, 7, 47},   // forged control frames and hints
		{10, 7, 2, 4, 0, 2, 4, 1, 3, 4, 2, 2, 5, 7, 40, 8, 9},    // a rekey, with its frames under other kinds
		{11, 0, 7, 8, 2, 0, 2, 1, 2, 2, 7, 47, 8, 9, 2, 3, 2, 4}, // a restart of the peer, then old frames
		{0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 2, 30, 0, 3, 3, 0, 0, 1},  // frames for tags the end does not hold
		{12, 2, 0, 2, 0, 7, 8, 12, 6, 7, 60, 12, 2, 1, 7, 47, 9}, // probes, their frames replayed, hints between
		// The victim restarts and its attempt is unanswered: a refusal and
		// two answers nobody made, for the attempt's tag.
		{17, 0, 14, 4, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 13, 4, 64, 13, 4, 65, 14, 4},
		// The same with a second of delay each way, while the attempt's
		// handshake and then its answer are on their way, and with genuine
		// frames altered and put under the attempt's tag.
		{16, 4, 4, 17, 0, 14, 4, 7, 5, 14, 4, 13, 4, 64, 1, 0, 3, 15, 0, 4, 7, 3, 15, 1, 4, 14, 4, 7, 40},
		// The peer restarts over a delayed path, so that the victim holds a
		// candidate: frames nobody made and genuine ones for its tag.
		{16, 4, 4, 11, 0, 7, 5, 0, 5, 0, 20, 1, 2, 3, 5, 5, 0, 14, 5, 13, 5, 64, 15, 0, 5, 1, 0, 3, 7, 40},
		// Handshakes the peer's Link did not start make candidates at once.
		{18, 0, 18, 0, 0, 5, 5, 30, 1, 2, 3, 0, 11, 0, 9, 14, 5, 13, 11, 64, 5, 5, 1, 15, 0, 5, 7, 8, 8, 9},
		// Nine such handshakes at once, then nine whose first record is
		// damaged, the ninth a quarter of a rekey timeout after the eighth.
		{18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 7, 8},
		{18, 1, 18, 1, 18, 1, 18, 1, 18, 3, 18, 3, 18, 3, 18, 3, 7, 31, 18, 1, 18, 3, 7, 8},
		// A resend interval of delay toward the victim, then 199 records
		// each way with no time passing: those for the victim are all still
		// on their way when the script ends.
		slices.Concat(
			[]byte("#1#1#"),
			bytes.Repeat([]byte{'B'}, 1118),
			bytes.Repeat([]byte{0x96}, 485),
			bytes.Repeat([]byte{'B'}, 295),
			[]byte{'1', 0x18, 0xae, 0xe1, '3'},
			bytes.Repeat([]byte{'B'}, 94),
			[]byte{'1', '#', '1', '#', 0, 0, 0x10, 0, '1', '!', '1'},
		),
		// Between two Links with a Signer: in-band frames nobody made, of a
		// Link's length and one byte off, offers and answers, for the
		// channel in use, for a tag nobody holds, for a candidate that a
		// handshake of the peer's made and for the victim's own attempt
		// after a restart. None costs a verification or public-key work.
		slices.Concat([]byte{linkHostileInband},
			inband(0, nil, 1, 0x11), inband(0, nil, 0, 0x22), inband(0, nil, 2, 0x33),
			inband(0, nil, 4, 0x44), inband(0, nil, 6, 0x55), inband(0, nil, 5, 0x66)),
		slices.Concat([]byte{linkHostileInband},
			inband(2, []byte{0xee, 1, 2, 3, 4, 5, 6, 7}, 1, 0x77), inband(2, []byte{0xee, 1, 2, 3, 4, 5, 6, 7}, 4, 0x88)),
		slices.Concat([]byte{linkHostileInband, 18, 0}, inband(5, nil, 1, 0x99), inband(5, nil, 4, 0xaa), []byte{7, 8}),
		slices.Concat([]byte{linkHostileInband, 17, 0}, inband(4, nil, 1, 0xbb), inband(4, nil, 4, 0xcc), []byte{7, 47}),
		// Traffic until an in-band rekey has run, then its genuine frames
		// again, under the other tags, with a bit changed and cut short, and
		// in-band frames nobody made for the channel of the new epoch.
		slices.Concat([]byte{linkHostileInband}, talking,
			[]byte{2, 0, 2, 1, 2, 2, 15, 0, 2, 15, 1, 5, 1, 0, 3, 3, 1, 3},
			inband(0, nil, 1, 0xdd), inband(0, nil, 4, 0xee), []byte{7, 40}),
		// The same with a candidate held and the path cut while the rekey
		// comes due.
		slices.Concat([]byte{linkHostileInband, 18, 0}, talking[:20], []byte{11, 1}, talking[20:],
			[]byte{11, 1, 15, 5, 3, 15, 5, 4}, inband(5, nil, 1, 0x12), []byte{7, 47, 7, 47}),
		// Traffic, then a rekey from a handshake that times out while an
		// in-band rekey is due: the Tick that aborts the one starts the
		// other, and leaves nothing due.
		[]byte("\xff\x12\x00\b\t\a/\b\t\a\x7f\b\t\a/\b\t\a/\b\t\a/\v\x01\b\t\a/\b\t\a/\b\t\t\a/\b\t\a/\b\a\xed\b\t\a" +
			"\xcb\xc7-f\x84 x\xb5;\xd5\xff^;\xba\x9f\x9f\xe1\xdb\xd5\xcfJ\xee{@\xea\x9c\xd2\xd4\xa4\x14{/\b\t\a/\b\t\a/" +
			"\v\x01\x0f\x05\x03\x0f\x05\x04\v\x02\x05\x01\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\x12\a/\a/"),
	} {
		f.Add(script)
	}
	f.Fuzz(linkHostile)
}

// A hint to an end that has sought beside its channel for eight rekey
// timeouts brings its request forward, and the seek that the next failed
// probe begins makes its first request eight rekey timeouts after that hint
// and not at once (SPEC.md section 13, rule 13). A hostile script passes
// hints the way the path does (linkSim.hint), so the simulation knows of the
// hint and holds the Link to that wait, from both sides, at the Tick at which
// the probe fails and at the Tick at which the wait ends. The victim cannot
// start a handshake, which keeps any attempt from standing in the hint's way.
func TestLinkHostileHintBesideASeekHoldsTheNextSeek(t *testing.T) {
	n := newLinkSim(t)
	n.strict = true
	n.start()
	n.settleWithin("first channel", linkTimeout)
	a := n.a
	a.canInitiate = false
	cut := true
	n.fate = func(*simFrame) (bool, time.Duration) { return cut, 0 }
	probe := func() {
		if _, err := n.probe(a); err != nil {
			t.Fatal(err)
		}
	}
	probe()
	n.run((linkBackoffCap + 1) * linkTimeout)
	hinted := n.now
	n.hint(a)
	if !a.besideAt.Equal(hinted) || !a.l.besideForward.Equal(hinted) {
		t.Fatalf("a hint after a seek of %v beside the channel: the Link counts one brought forward at %v, the simulation at %v", n.now.Sub(a.seekAt), a.l.besideForward, a.besideAt)
	}
	// The path comes back: the hint's probe passes and ends the seek. Then
	// it is cut again and the next probe fails.
	cut = false
	n.run(linkTimeout)
	cut = true
	n.run(max(a.l.Status().ProbeAfter.Sub(n.now), 0))
	if s := a.l.Status(); s.Seeking || !s.Up {
		t.Fatalf("the probe a hint started over a working path did not end the seek; %s", statusString(s))
	}
	probe()
	n.run(linkTimeout)
	stalled := a.seekAt
	if !stalled.After(hinted) || !stalled.Before(hinted.Add(linkBackoffCap*linkTimeout)) {
		t.Fatalf("the second probe began its seek %v after the hint, want less than %v", stalled.Sub(hinted), linkBackoffCap*linkTimeout)
	}
	asked := len(a.asked)
	n.run(hinted.Add(linkBackoffCap * linkTimeout).Sub(n.now))
	if len(a.asked) != asked+1 {
		t.Fatalf("the seek that the second probe began made %d requests by eight rekey timeouts after the hint, want 1", len(a.asked)-asked)
	}
}

// The same property over many random scripts, so that an ordinary test run
// exercises it and not only a fuzzing run.
func TestLinkHostilePeerRandomScripts(t *testing.T) {
	scripts := 240
	if testing.Short() {
		scripts = 40
	}
	rng := rand.New(rand.NewPCG(11, 0x6c696e6b686f7374))
	for i := range scripts {
		script := make([]byte, 40+rng.IntN(260))
		for j := range script {
			script[j] = byte(rng.Uint32())
		}
		// One script in four runs between two Links with a Signer.
		if i%4 == 3 {
			script[0] = linkHostileInband
		}
		t.Run(fmt.Sprintf("script %d", i), func(t *testing.T) { linkHostile(t, script) })
	}
}
