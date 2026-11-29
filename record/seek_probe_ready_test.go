// SPDX-License-Identifier: Apache-2.0

package record

import "testing"

// SPEC.md section 13, rule 12: a record of the peer's that opens on the
// channel while the endpoint seeks because a probe failed, has no attempt
// pending and runs no probe asks for another probe, and whether a probe runs
// is judged when the record opens, before the record takes effect. The ready
// that passes a running probe ends that probe, and where the seek outlasts
// it, because the probe started less than a rekey timeout after an attempt
// of the endpoint was destroyed unadopted, that ready asks for nothing and
// leaves the delay on the next probe where it stood. The next record of the
// peer's that opens while the endpoint still seeks asks for a probe.
func TestLinkReadyThatPassesARunningProbeAsksForNoOtherProbe(t *testing.T) {
	n := upLinkSim(t)
	a, b := n.a.l, n.b.l
	now := n.now
	tick := func() LinkOutput {
		t.Helper()
		out, err := a.Tick(now)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	until := func(what string, done func(LinkOutput) bool) {
		t.Helper()
		for end := now.Add(2 * linkTimeout); now.Before(end); now = now.Add(linkResend / 4) {
			if done(tick()) {
				return
			}
		}
		t.Fatalf("%s did not come within two rekey timeouts: %s", what, statusString(a.Status()))
	}
	asked := func() (pending bool) {
		withLock(a, func() { pending = a.hintPending })
		return pending
	}

	// The probe step stands at its ceiling, as failed probes before this one
	// leave it, so that the delay the next failure puts on the probe after
	// it reaches past one rekey timeout after that probe's start, where the
	// one-per-timeout limit alone would end.
	withLock(a, func() { a.probeStep = a.ceiling() })

	// A probe whose echoes the peer never gets fails, and the endpoint
	// seeks because it did.
	if _, err := a.Probe(now); err != nil {
		t.Fatal(err)
	}
	until("the failure of the probe", func(LinkOutput) bool { return !a.Status().Probing })
	if s := a.Status(); !s.Seeking || !s.Up {
		t.Fatalf("a failed probe left the endpoint not seeking on its channel: %s", statusString(s))
	}
	// The attempt of that seek goes unanswered and is destroyed unadopted.
	until("the request for a handshake", func(out LinkOutput) bool { return out.NeedHandshake })
	session, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, a.optDigest)
	if _, err := a.StartChannel(now, session, []byte("unanswered")); err != nil {
		session.Zero()
		t.Fatal(err)
	}
	until("the end of the attempt", func(LinkOutput) bool { return !a.Status().Attempt })

	// A record of the peer's asks for a probe, and the timers start it.
	receive := func(frame []byte) LinkOutput {
		t.Helper()
		out, err := a.Receive(now, frame)
		if err != nil || !out.Opened {
			t.Fatalf("a record of the peer's on the channel: opened %v, %v, dropped %v", out.Opened, err, out.Dropped)
		}
		return out
	}
	sealed := func() []byte {
		t.Helper()
		frame, err := b.Seal([]byte("from bob"))
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}
	receive(sealed())
	if !asked() {
		t.Fatal("a record of the peer's that opened while the endpoint sought asked for no probe")
	}
	out := tick()
	if !a.Status().Probing || len(out.Send) == 0 {
		t.Fatalf("the probe the record asked for did not start: %s", statusString(a.Status()))
	}

	// The peer answers the probe's echo; its ready passes the probe, and the
	// seek outlasts it.
	var ready []byte
	for _, echo := range out.Send {
		answer, err := b.Receive(now, echo)
		if err != nil {
			t.Fatal(err)
		}
		if len(answer.Send) > 0 {
			ready = answer.Send[0]
			break
		}
	}
	if ready == nil {
		t.Fatal("the peer answered no echo of the probe")
	}
	probeAfter := a.Status().ProbeAfter
	receive(ready)
	if s := a.Status(); s.Probing || !s.Seeking {
		t.Fatalf("the ready did not end the probe with the seek outlasting it: %s", statusString(s))
	}
	readyAsked := asked()
	if readyAsked {
		t.Error("the ready that passed the running probe asked for another probe")
	}
	after := a.Status().ProbeAfter
	readyLifted := !after.Equal(probeAfter)
	if readyLifted {
		t.Errorf("the ready that passed the running probe set the delay on the next probe aside: ProbeAfter %v, %v before it", after.Sub(n.now), probeAfter.Sub(n.now))
	}
	receive(sealed())
	if !asked() {
		t.Error("a record of the peer's that opened after the probe had ended asked for no probe")
	}

	such := "is not"
	if readyAsked {
		such = "is"
	}
	setAside := "when it opens"
	if readyLifted {
		setAside = "once it has opened"
	}
	checkStatedNumbers(t, "SPEC.md", foldDocument(t, "../SPEC.md"), []statedNumber{{
		`while the endpoint seeks for that reason, has no attempt pending and runs no probe when it opens \(the ready that passes a running probe (is not|is) such a record\) asks for another probe\.`,
		[]string{such},
	}, {
		`The delay then holds until a record of the peer's next opens while the endpoint seeks for that reason, has no attempt pending and runs no probe (when it opens|once it has opened): every such record sets it aside,`,
		[]string{setAside},
	}})
}
