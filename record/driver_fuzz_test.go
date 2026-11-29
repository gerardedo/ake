// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// hostilePeer drives an honest Driver against a peer that holds the channel
// keys and follows no procedure. The peer uses its Channel directly, so it
// can seal any typed record, send genuine rekey values altered or out of
// turn in control frames, send any bytes as a frame of any kind, activate
// when it likes and replay what it sent before. script chooses what it does.
//
// A peer with the keys can always ruin its own channel, so the rekey is not
// required to complete. The honest endpoint is required to stay sane: it
// never panics, never delivers one record twice, never holds more than its
// documented bounds, never asks to be woken in the past, sends one reply at
// most once per resend interval and, as a responder, answers a repeat of the
// confirmation it answered once that interval has passed, and stays usable
// unless it reports that the pair must be rebuilt.
func hostilePeer(t *testing.T, honestInitiator bool, script []byte) {
	t.Helper()
	chA, chB := testChannels(t, ChannelOptions{}, ChannelOptions{})
	honestChannel, peer := chB, chA
	if honestInitiator {
		honestChannel, peer = chA, chB
	}
	honest, err := NewDriver(honestChannel, DriverOptions{ResendInterval: time.Second, RekeyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer honest.Zero()
	defer peer.Zero()
	aad := honest.aad
	now := driverEpochStart

	// sealed is every record the peer sent, for replay; deliveries counts how
	// often each was delivered as data; lastValue is the last genuine
	// confirmation or reply the peer produced; altered holds the control
	// frames that carried such a value with its epoch, attempt number or tag
	// changed.
	var sealed [][]byte
	deliveries := map[string]int{}
	altered := map[string]bool{}
	var lastValue RekeyConfirmation
	haveValue := false
	handshakes := 0
	rebuilt := false
	// replies is when the honest endpoint last sent each reply. A reply
	// answers a confirmation, which anyone who saw it can send again, so
	// the same reply is sent at most once per resend interval.
	replies := map[string]time.Time{}

	check := func(what string, out DriverOutput, err error, wire []byte) {
		t.Helper()
		// An error result comes with an empty output, and only a handshake
		// call may be refused: whatever the peer sends, Receive and Tick
		// fail only once a rebuild is required.
		if err != nil && (out.Plaintext != nil || out.Delivered || out.Send != nil || out.Event != DriverNoEvent || out.Dropped != nil) {
			t.Fatalf("%s: an output came with the error %v: %+v", what, err, out)
		}
		if errors.Is(err, ErrRebuildRequired) {
			rebuilt = true
			return
		}
		if err != nil && what != "handshake" {
			t.Fatalf("%s: the honest Driver returned %v", what, err)
		}
		if errors.Is(err, ErrClosed) {
			t.Fatalf("%s: the honest Driver returned %v", what, err)
		}
		// A dropped record is reported by Receive alone and delivers nothing.
		if out.Dropped != nil && (wire == nil || out.Delivered) {
			t.Fatalf("%s: dropped %v with delivered=%v", what, out.Dropped, out.Delivered)
		}
		if len(out.Send) > 2 {
			t.Fatalf("%s: %d records to send from one call", what, len(out.Send))
		}
		if out.Delivered {
			if wire == nil {
				t.Fatalf("%s delivered data without a record", what)
			}
			deliveries[string(wire)]++
			if deliveries[string(wire)] > 1 {
				t.Fatalf("%s: one record was delivered %d times", what, deliveries[string(wire)])
			}
		}
		if out.Event == DriverRebuildRequired {
			rebuilt = true
			return
		}
		if got := len(honest.ch.candidates); got > maxRekeyCandidates {
			t.Fatalf("%s: %d candidates held", what, got)
		}
		if got, limit := len(honest.ch.recv.skipped), int(honest.ch.recv.replaySeen.size); got > limit {
			t.Fatalf("%s: %d skipped keys held, limit %d", what, got, limit)
		}
		if got, limit := len(honest.ch.recv.ahead), int(honest.ch.maxSkip)+1; got > limit {
			t.Fatalf("%s: %d derived-ahead steps held, limit %d", what, got, limit)
		}
		send, epochErr := honest.Epoch()
		if epochErr != nil {
			t.Fatalf("%s: Epoch = %v", what, epochErr)
		}
		if int(send) > handshakes {
			t.Fatalf("%s: sending epoch %d after %d handshakes", what, send, handshakes)
		}
		// What the honest endpoint sends is handed to the peer, which opens
		// it and, for a rekey value, runs the genuine step so that it has
		// something real to misuse later.
		for _, frame := range out.Send {
			if len(frame) == 0 {
				t.Fatalf("%s: the honest Driver emitted an empty frame", what)
			}
			switch frame[0] {
			case frameRecord:
				_, _ = peer.Open(frame[1:], aad)
			case frameControl:
				if len(frame) != controlFrameSize {
					t.Fatalf("%s: control frame of %d bytes", what, len(frame))
				}
				value, decodeErr := UnmarshalRekeyConfirmation(frame[2:])
				if decodeErr != nil {
					t.Fatalf("%s: control frame does not decode: %v", what, decodeErr)
				}
				switch frame[1] {
				case controlConfirmation:
					if reply, acceptErr := peer.AcceptRekeyConfirmation(value); acceptErr == nil {
						lastValue, haveValue = reply, true
					}
				case controlReply:
					if last, sent := replies[string(frame)]; sent && now.Before(last.Add(honest.resend)) {
						t.Fatalf("%s: the honest Driver sent one reply twice within a resend interval, %v apart", what, now.Sub(last))
					}
					replies[string(frame)] = now
					_ = peer.VerifyRekeyConfirmation(value)
				default:
					t.Fatalf("%s: control frame direction %#x", what, frame[1])
				}
			default:
				t.Fatalf("%s: the honest Driver emitted frame kind %#x", what, frame[0])
			}
		}
	}
	// unanswered requires that the call which took an altered rekey value
	// sends nothing, reports no change of rekey state and opened nothing.
	unanswered := func(what string, out DriverOutput) {
		t.Helper()
		if len(out.Send) != 0 || out.Event != DriverNoEvent || out.Opened || out.Delivered {
			t.Fatalf("%s: the honest Driver acted on it: %+v", what, out)
		}
	}
	// fromPeer sends a record the peer sealed, with any type byte.
	fromPeer := func(what string, kind byte, payload []byte) {
		t.Helper()
		wire, err := peer.Seal(append([]byte{kind}, payload...), aad)
		if err != nil {
			return
		}
		frame := append([]byte{frameRecord}, wire...)
		sealed = append(sealed, frame)
		out, err := honest.Receive(now, frame)
		check(what, out, err, frame)
	}
	// raw sends bytes nobody sealed: a control frame, or a frame of any kind.
	raw := func(what string, frame []byte) {
		t.Helper()
		sealed = append(sealed, frame)
		out, err := honest.Receive(now, frame)
		if out.Delivered {
			t.Fatalf("%s: bytes that are not a sealed record were delivered", what)
		}
		check(what, out, err, frame)
	}

	next := func() (byte, bool) {
		if len(script) == 0 {
			return 0, false
		}
		b := script[0]
		script = script[1:]
		return b, true
	}
	for !rebuilt {
		op, ok := next()
		if !ok {
			break
		}
		arg, _ := next()
		switch op % 8 {
		case 0: // any typed record, or any frame, with bytes from the script
			n := min(int(arg%48), len(script))
			payload := script[:n]
			script = script[n:]
			kind, _ := next()
			if arg&0x80 != 0 {
				raw("unsealed frame", append([]byte{kind}, payload...))
			} else {
				fromPeer("typed record", kind, payload)
			}
		case 1: // the honest endpoint sends data
			wire, err := honest.Seal([]byte{arg})
			if errors.Is(err, ErrRebuildRequired) {
				rebuilt = true
			} else if err != nil {
				t.Fatalf("honest Seal = %v", err)
			} else {
				_, _ = peer.Open(wire, aad)
			}
		case 2: // time passes
			now = now.Add(time.Duration(arg) * 250 * time.Millisecond)
			out, err := honest.Tick(now)
			check("Tick", out, err, nil)
			if wake := honest.Wake(); !wake.IsZero() && !wake.After(now) {
				t.Fatalf("after Tick at %v the Driver asks to be woken at %v", now, wake)
			}
		case 3: // a genuine handshake reaches both sides, or only one
			if handshakes >= 5 {
				continue
			}
			handshakes++
			freshA, freshB := testSessions(t)
			honestSession, peerSession := freshB, freshA
			if honestInitiator {
				honestSession, peerSession = freshA, freshB
			}
			if honestInitiator {
				if arg&1 == 0 {
					if peer.AddRekeyCandidate(peerSession) != nil {
						peerSession.Zero()
					}
				} else {
					peerSession.Zero()
				}
				out, err := honest.StartRekey(now, honestSession)
				if err != nil {
					honestSession.Zero()
				}
				check("handshake", out, err, nil)
			} else {
				if value, err := peer.StageRekey(peerSession); err == nil {
					lastValue, haveValue = value, true
				} else {
					peerSession.Zero()
				}
				if arg&1 == 0 {
					out, err := honest.AddHandshake(now, honestSession)
					if err != nil {
						honestSession.Zero()
					}
					check("handshake", out, err, nil)
				} else {
					honestSession.Zero()
				}
			}
		case 4: // a genuine rekey value, altered or sent as the wrong type
			if !haveValue {
				continue
			}
			value := lastValue
			if arg&1 != 0 {
				value.Attempt++
			}
			if arg&2 != 0 {
				value.Attempt = math.MaxUint32
			}
			if arg&4 != 0 {
				value.Epoch++
			}
			if arg&8 != 0 {
				// One bit of the tag, anywhere in it.
				at, _ := next()
				value.Tag[int(at)%len(value.Tag)] ^= 1 << (at >> 5)
			}
			direction := controlReply
			if honestInitiator == (arg&16 != 0) {
				direction = controlConfirmation
			}
			frame := controlFrame(direction, value)
			if value == lastValue {
				// A responder that has answered this confirmation answers it
				// again once a resend interval has passed since its last
				// reply, so that a reply lost on the path does not stall the
				// rekey: the initiator repeats its confirmation until a reply
				// arrives.
				again := !honestInitiator && direction == controlConfirmation && honest.committed &&
					honest.replied == value && !now.Before(honest.lastReply.Add(honest.resend))
				sealed = append(sealed, frame)
				out, err := honest.Receive(now, frame)
				if out.Delivered {
					t.Fatal("rekey value: a control frame was delivered")
				}
				if again && err == nil && out.Dropped == nil && !slices.ContainsFunc(out.Send, func(f []byte) bool {
					return len(f) == controlFrameSize && f[0] == frameControl && f[1] == controlReply
				}) {
					t.Fatalf("rekey value: the confirmation answered %v ago was repeated, and the honest responder sent no reply", now.Sub(honest.lastReply))
				}
				check("rekey value", out, err, frame)
				continue
			}
			// An altered value is one no key holder computed, so it is never
			// answered and never moves the rekey on, here or when it arrives
			// again. It is also reported in Dropped, with the two exceptions
			// Receive documents, which the honest endpoint's state before the
			// call tells apart. An initiator that awaits no reply ignores
			// every reply. A responder cannot tell a confirmation for the next
			// epoch that no candidate matches from one that came before its
			// handshake, unless it is committed and the attempt number is not
			// higher than the committed one; it keeps such a value or passes
			// over it without a report.
			silent := false
			if honestInitiator {
				silent = direction == controlReply && honest.phase != driverAwaitingReply
			} else {
				ch := honest.ch
				silent = direction == controlConfirmation && value.Epoch == ch.recv.epoch+1 &&
					(!ch.peerConfirmationLive || value.Attempt > ch.peerConfirmation.Attempt)
			}
			sealed = append(sealed, frame)
			altered[string(frame)] = true
			out, err := honest.Receive(now, frame)
			if err == nil {
				unanswered("altered rekey value", out)
				if silent && out.Dropped != nil {
					t.Fatalf("altered rekey value: dropped for %v, want it accepted silently", out.Dropped)
				}
				if !silent && out.Dropped == nil {
					t.Fatalf("altered rekey value: not reported in Dropped (direction %#x, value %+v)", direction, value)
				}
			}
			check("altered rekey value", out, err, frame)
		case 5: // the peer activates whenever it likes, then sends
			_, _ = peer.ActivateRekey()
			fromPeer("record after activation", arg%4, nil)
		case 6: // a record the peer sent before, again
			if len(sealed) == 0 {
				continue
			}
			wire := sealed[int(arg)%len(sealed)]
			out, err := honest.Receive(now, wire)
			if err == nil && altered[string(wire)] {
				unanswered("altered rekey value again", out)
			}
			check("replay", out, err, wire)
		case 7: // the peer withdraws whatever it has staged
			_ = peer.AbortRekey()
		}
	}
	if rebuilt {
		if !honestInitiator {
			t.Fatal("a responder reported that the pair must be rebuilt; only the initiator can decide that")
		}
		if _, err := honest.Seal(nil); !errors.Is(err, ErrRebuildRequired) {
			t.Fatalf("Seal after a rebuild was required = %v", err)
		}
		return
	}
	// The honest endpoint still works: it seals, and it still opens a fresh
	// data record from the peer if the peer's sending epoch is one it holds.
	if _, err := honest.Seal([]byte("still here")); err != nil {
		t.Fatalf("the honest Driver cannot seal after the script: %v", err)
	}
	if _, err := honest.Tick(now.Add(time.Hour)); err != nil && !errors.Is(err, ErrRebuildRequired) {
		t.Fatalf("Tick long after the script = %v", err)
	}
}

func FuzzDriverHostilePeer(f *testing.F) {
	for _, script := range [][]byte{
		{},
		{3, 0, 4, 0, 2, 4, 5, 3},            // handshake, genuine value, time, activation
		{3, 1, 4, 2, 4, 8, 0, 4, 16, 2, 40}, // altered values with no handshake on the honest side
		{3, 0, 4, 8, 0, 4, 8, 31, 4, 8, 240, 4, 0},  // one bit of the tag altered, in three places
		{3, 0, 4, 1, 4, 4, 4, 2, 6, 0, 6, 1, 4, 0},  // attempt number and epoch altered, and again
		{0, 40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1},    // a long typed record
		{3, 0, 5, 3, 5, 3, 6, 0, 6, 1, 2, 255},      // early activation and replays
		{3, 0, 3, 0, 3, 0, 3, 0, 3, 0, 4, 3, 2, 80}, // many handshakes
		{1, 7, 1, 8, 0, 0, 0, 0, 3, 7, 6, 0, 2, 4},
		// The genuine value commits a responder; then the same value twice,
		// with one bit altered in the second half of its tag and in the
		// first: a comparison of either half alone takes one of them.
		{3, 0, 4, 0, 4, 8, 31, 4, 8, 0},
		// The genuine confirmation four times at one instant, then again a
		// quarter of a second later and a second after that: a responder
		// answers the first and the last.
		{3, 0, 4, 0, 4, 0, 4, 0, 4, 0, 2, 1, 4, 0, 2, 4, 4, 0},
	} {
		f.Add(false, script)
		f.Add(true, script)
	}
	f.Fuzz(hostilePeer)
}

// The same property over many random scripts, so that it is exercised by an
// ordinary test run and not only when fuzzing.
func TestDriverHostilePeerRandomScripts(t *testing.T) {
	scripts := 400
	if testing.Short() {
		scripts = 60
	}
	for _, honestInitiator := range []bool{false, true} {
		t.Run(fmt.Sprintf("honest initiator=%v", honestInitiator), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(7, 0x686f7374696c65))
			for range scripts {
				script := make([]byte, 20+rng.IntN(120))
				for i := range script {
					script[i] = byte(rng.Uint32())
				}
				hostilePeer(t, honestInitiator, script)
			}
		})
	}
}
