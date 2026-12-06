// SPDX-License-Identifier: Apache-2.0

package record

import (
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/labels"
)

// wantInstanceID returns the channel instance identifier that
// deriveChannelInstanceID derives from root and binding.
func wantInstanceID(t *testing.T, root *[32]byte, binding ake.SessionBinding) [32]byte {
	t.Helper()
	var id [32]byte
	if err := deriveChannelInstanceID(root, binding, &id); err != nil {
		t.Fatal(err)
	}
	if id == ([32]byte{}) {
		t.Fatal("deriveChannelInstanceID gave the zero identifier")
	}
	return id
}

// linkInstanceIDs runs one handshake of alice's to bob's Link from p and
// returns the instance identifier of the channel each end holds, the
// binding, and the root that the responder's salt gave the channel.
func linkInstanceIDs(t *testing.T, p *refusalPair) (initiator, responder [32]byte, binding ake.SessionBinding, saltedRoot [32]byte) {
	t.Helper()
	now := linkStart
	p.tick(p.b, now)
	initiatorSession, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
	if _, err := p.a.StartChannel(now, initiatorSession, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	out := p.offer(p.b, now, h)
	if len(out.Send) != 1 {
		t.Fatalf("AcceptHandshake sent %d frames, want the answer", len(out.Send))
	}
	var base [32]byte
	withLock(p.a, func() { base = p.a.attempt.base.key })
	defer clear(base[:])
	salt := out.Send[0][ChannelTagSize+1 : ChannelTagSize+1+linkSaltSize]
	info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
	if err != nil {
		t.Fatal(err)
	}
	hkdfSHA384(&base, info, &saltedRoot)
	withLock(p.b, func() {
		ch := p.b.candidates[len(p.b.candidates)-1].drv.ch
		responder, binding = ch.instanceID, ch.binding
	})
	if received, err := p.a.Receive(now, out.Send[0]); err != nil || received.Dropped != nil {
		t.Fatalf("Receive answer: %v, dropped %v", err, received.Dropped)
	}
	withLock(p.a, func() { initiator = p.a.attempt.ch.drv.ch.instanceID })
	return initiator, responder, binding, saltedRoot
}

// Both ends of a Channel pair, and of a Link's channel, hold one channel
// instance identifier, derived from the channel's root (for a Link, the
// root under the responder's salt) and its binding, and distinct from the
// admission key derived from the same root.
func TestChannelInstanceIDMatchesAcrossEnds(t *testing.T) {
	t.Run("Channel", func(t *testing.T) {
		initiator, responder := testSessions(t)
		root, err := initiator.ConsumeExport(labels.RecordRootExport)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(root[:])
		c, err := NewChannel(responder, ChannelOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Zero()
		if c.instanceID != wantInstanceID(t, &root, c.binding) {
			t.Fatal("NewChannel holds an instance identifier other than that of its root")
		}
		if c.instanceID == c.admitKey {
			t.Fatal("the instance identifier is the admission key")
		}

		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		if a.instanceID == ([32]byte{}) || a.instanceID != b.instanceID {
			t.Fatal("the two ends of a Channel pair hold different instance identifiers")
		}
	})

	t.Run("Link", func(t *testing.T) {
		initiator, responder, binding, saltedRoot := linkInstanceIDs(t, newRefusalPair(t))
		defer clear(saltedRoot[:])
		want := wantInstanceID(t, &saltedRoot, binding)
		if initiator != want || responder != want {
			t.Fatal("a Link's channel holds an instance identifier other than that of its salted root")
		}
	})
}

// Two channels with one binding hold different instance identifiers: those
// of two handshakes of one pair, and those of two lives of a Link responder
// that accept one handshake, whose salts differ. A rekey keeps the
// identifier, and Zero clears it.
func TestChannelInstanceIDSeparatesChannels(t *testing.T) {
	t.Run("two handshakes", func(t *testing.T) {
		a, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
		c, _ := testChannels(t, ChannelOptions{}, ChannelOptions{})
		if a.binding != c.binding {
			t.Fatal("two handshakes of one pair, context and application gave two bindings")
		}
		if a.instanceID == c.instanceID {
			t.Fatal("two handshakes gave one instance identifier")
		}
	})

	t.Run("two lives of a Link responder", func(t *testing.T) {
		p := newRefusalPair(t)
		now := linkStart
		p.tick(p.b, now)
		_, h := newLinkHandshake(t, p.pa, p.pb, PurposeNewChannel, ChannelTag{}, p.a.optDigest)
		p.offer(p.b, now, h)
		var first [32]byte
		var firstBinding ake.SessionBinding
		withLock(p.b, func() {
			ch := p.b.candidates[len(p.b.candidates)-1].drv.ch
			first, firstBinding = ch.instanceID, ch.binding
		})

		// The store is rolled back and bob restarts: his second life accepts
		// the same handshake under a salt of its own.
		h.restore()
		opts := linkTestOptions(p.pb, p.pa)
		opts.Rand = newStreamReader("instance bob second life")
		second, err := NewLink(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(second.Zero)
		p.tick(second, now)
		p.offer(second, now, h)
		var again [32]byte
		var againBinding ake.SessionBinding
		withLock(second, func() {
			ch := second.candidates[len(second.candidates)-1].drv.ch
			again, againBinding = ch.instanceID, ch.binding
		})
		if firstBinding != againBinding {
			t.Fatal("the two lives hold different bindings for one handshake")
		}
		if first == ([32]byte{}) || first == again {
			t.Fatal("two lives of a Link responder hold one instance identifier for one handshake")
		}
	})

	t.Run("kept by a rekey and cleared by Zero", func(t *testing.T) {
		a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
		before := a.instanceID
		freshA, freshB := testSessions(t)
		stageRekeyPair(t, a, b, freshA, freshB)
		if _, err := a.ActivateRekey(); err != nil {
			t.Fatal(err)
		}
		if a.instanceID != before || b.instanceID != before {
			t.Fatal("a rekey changed the instance identifier")
		}
		a.Zero()
		if a.instanceID != ([32]byte{}) {
			t.Fatal("Zero left the instance identifier")
		}
	})
}
