// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"testing"
	"time"
)

// The byte slices of a DriverOutput and a LinkOutput are the caller's, as the
// documentation of each field says: a caller that clears them, or reuses the
// buffer it passed a frame in, changes nothing that was delivered to it
// before and nothing the Driver or the Link sends afterwards.

// The handshake a Link returns in SendHandshake is a copy, from the call that
// starts the attempt or the rekey and from every resend, and so is what the
// Link keeps of the bytes StartChannel or StartRekey was given: the caller
// clears each of them, and every resend carries the handshake as it was
// given.
func TestLinkSendHandshakeIsTheCallers(t *testing.T) {
	t.Run("StartChannel", func(t *testing.T) {
		p := newRefusalPair(t)
		if out := p.tick(p.a, linkStart); !out.NeedHandshake {
			t.Fatal("a new Link asked for no handshake")
		}
		session, _ := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
		given := []byte("the new-channel handshake")
		out, err := p.a.StartChannel(linkStart, session, given)
		if err != nil {
			session.Zero()
			t.Fatal(err)
		}
		requireResentAsGiven(t, p.a, linkStart, given, out)
	})
	t.Run("StartRekey", func(t *testing.T) {
		n := upLinkSim(t)
		e := n.a
		if !e.l.Status().Initiator {
			e = n.b
		}
		tag := e.l.Status().Tag
		session, _ := newLinkHandshake(t, e.party, e.peer.party, PurposeRekey, tag, e.l.optDigest)
		given := []byte("the rekey handshake")
		out, err := e.l.StartRekey(n.now, session, tag, given)
		if err != nil {
			session.Zero()
			t.Fatal(err)
		}
		requireResentAsGiven(t, e.l, n.now, given, out)
	})
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{
		{`SendHandshake holds handshakes for the handshake path: the bytes the application gave StartChannel or StartRekey, to be transmitted again as they are\. The caller owns them\.`, nil},
	})
}

// requireResentAsGiven requires out to hold given as its one handshake,
// clears that handshake and given, and requires the resends one and two
// ResendIntervals later to carry the bytes given held, clearing the first
// before the second is made.
func requireResentAsGiven(t *testing.T, l *Link, now time.Time, given []byte, out LinkOutput) {
	t.Helper()
	want := bytes.Clone(given)
	if len(out.SendHandshake) != 1 || !bytes.Equal(out.SendHandshake[0], want) {
		t.Fatalf("the call returned the handshakes %q; want %q alone", out.SendHandshake, want)
	}
	clear(out.SendHandshake[0])
	clear(given)
	for i := 1; i <= 2; i++ {
		resent, err := l.Tick(now.Add(time.Duration(i) * linkResend))
		if err != nil {
			t.Fatal(err)
		}
		if len(resent.SendHandshake) != 1 || !bytes.Equal(resent.SendHandshake[0], want) {
			t.Fatalf("after the caller cleared the handshake it gave and each one it was returned, resend %d carries %q; want %q", i, resent.SendHandshake, want)
		}
		clear(resent.SendHandshake[0])
	}
}

// A Driver's Plaintext shares no memory with the frame Receive was given or
// with a later output: a caller that reads every frame into one buffer keeps
// what each record delivered, and clearing a Plaintext changes nothing that
// is delivered after it.
func TestDriverPlaintextIsTheCallers(t *testing.T) {
	a, b := testDrivers(t)
	requirePlaintextsKept(t, func(data []byte) []byte {
		t.Helper()
		frame, err := a.Seal(data)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}, func(frame []byte) []byte {
		t.Helper()
		out, err := b.Receive(driverEpochStart, frame)
		if err != nil || !out.Delivered {
			t.Fatalf("a data record: delivered %v, %v, dropped %v", out.Delivered, err, out.Dropped)
		}
		return out.Plaintext
	})
	checkStatedNumbers(t, "record/driver.go", foldDocument(t, "driver.go"), []statedNumber{
		{`Plaintext is application data from the record Receive was given, valid when Delivered is true\. It may be empty\. The caller owns it\.`, nil},
	})
}

// A Link's Plaintext is the caller's in the same way.
func TestLinkPlaintextIsTheCallers(t *testing.T) {
	n := upLinkSim(t)
	requirePlaintextsKept(t, func(data []byte) []byte {
		t.Helper()
		frame, err := n.a.l.Seal(data)
		if err != nil {
			t.Fatal(err)
		}
		return frame
	}, func(frame []byte) []byte {
		t.Helper()
		out, err := n.b.l.Receive(n.now, frame)
		if err != nil || !out.Delivered {
			t.Fatalf("a data record: delivered %v, %v, dropped %v", out.Delivered, err, out.Dropped)
		}
		return out.Plaintext
	})
	checkStatedNumbers(t, "record/link.go", foldDocument(t, "link.go"), []statedNumber{
		{`Plaintext is application data from the frame Receive was given, valid when Delivered is true\. It may be empty\. The caller owns it\.`, nil},
	})
}

// requirePlaintextsKept passes two frames of the same length through one
// buffer, as a caller that reuses its read buffer does, and requires the
// first Plaintext to keep its bytes; it then clears both Plaintexts and
// requires a third record to be delivered as it was sealed.
func requirePlaintextsKept(t *testing.T, seal func([]byte) []byte, open func([]byte) []byte) {
	t.Helper()
	buffer := bytes.Clone(seal([]byte("first record")))
	first := open(buffer)
	if string(first) != "first record" {
		t.Fatalf("the first record delivered %q", first)
	}
	second := seal([]byte("other record"))
	if len(second) != len(buffer) {
		t.Fatalf("records of equal length gave frames of %d and %d bytes", len(buffer), len(second))
	}
	copy(buffer, second)
	clear(second)
	if got := open(buffer); string(got) != "other record" {
		t.Fatalf("the second record delivered %q", got)
	} else {
		clear(got)
	}
	if string(first) != "first record" {
		t.Fatalf("after the caller read another frame into the same buffer, the first Plaintext holds %q", first)
	}
	clear(first)
	clear(buffer)
	if got := open(seal([]byte("third record"))); string(got) != "third record" {
		t.Fatalf("after the caller cleared what it was delivered, the third record delivered %q", got)
	}
}
