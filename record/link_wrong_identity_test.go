// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
)

// NewLink checks its two identities against the zero value and against each
// other, and nothing else: a value that is the identity key of nobody is
// accepted. A Link made with such a value in place of the peer's key, or in
// place of its own, behaves as the documentation says a wrong key does. It
// goes on asking for a handshake, refuses the Session of every handshake the
// application starts for it with ErrSessionBinding and leaves that Session
// with the application, never holds an attempt, and refuses the peer's
// handshakes the same way, without taking their pending session.
func TestNewLinkAcceptsAnIdentityNoSessionAuthenticatesAndThatLinkRefusesEverySession(t *testing.T) {
	alice, bob := newLinkParty(t, "alice", 0xa1), newLinkParty(t, "bob", 0xb2)
	one := ake.PublicIdentity{1}
	var ones ake.PublicIdentity
	copy(ones[:], bytes.Repeat([]byte{0xff}, len(ones)))

	for name, change := range map[string]func(*LinkOptions){
		"Peer is 01 00 .. 00": func(o *LinkOptions) { o.Peer = one },
		"Peer is all ff":      func(o *LinkOptions) { o.Peer = ones },
		"Local is all ff":     func(o *LinkOptions) { o.Local = ones },
	} {
		opts := linkTestOptions(alice, bob)
		opts.Rand = newStreamReader("wrong identity " + name)
		change(&opts)
		l, err := NewLink(opts)
		if err != nil {
			t.Fatalf("%s: NewLink refused options whose identities are neither zero nor equal: %v", name, err)
		}
		t.Cleanup(l.Zero)

		// The application answers every request with a handshake between
		// its own key and the peer's true one, the only kind it can make.
		now := linkStart
		asked, refused := 0, 0
		var first, last time.Time
		for end := now.Add(10 * time.Minute); !now.After(end); {
			out, err := l.Tick(now)
			if err != nil {
				t.Fatalf("%s: Tick: %v", name, err)
			}
			if out.NeedHandshake {
				asked++
				if first.IsZero() {
					first = now
				}
				last = now
				// One handshake in four is started in earnest; the rest of
				// the requests are left standing, which changes nothing in
				// what the Link asks for and keeps the test short.
				if asked%4 == 1 {
					session, _ := newLinkHandshake(t, alice, bob, PurposeNewChannel, ChannelTag{}, l.optDigest)
					if _, err := l.StartChannel(now, session, []byte("handshake")); !errors.Is(err, ErrSessionBinding) {
						t.Fatalf("%s: StartChannel at request %d: %v, want ErrSessionBinding", name, asked, err)
					}
					if _, err := session.Export("still-live"); err != nil {
						t.Fatalf("%s: the refused start consumed the Session: %v", name, err)
					}
					session.Zero()
					refused++
				}
			}
			if s := l.Status(); s.Attempt || s.Up || !s.Seeking {
				t.Fatalf("%s: after %v the Link is %s", name, now.Sub(linkStart), statusString(s))
			}
			wake := l.Wake()
			if wake.IsZero() || !wake.After(now) {
				t.Fatalf("%s: the Link that asks without end reports no later time to be ticked at: %v from now", name, wake.Sub(now))
			}
			now = wake
		}
		// The request is never answered, so it is repeated at the delay it
		// drew, three resend intervals at most, for as long as the Link
		// lives: it has asked from the first Tick to the end of the run.
		if least := int(10 * time.Minute / (3 * linkResend)); asked < least || !first.Equal(linkStart) || now.Sub(last) > 3*linkResend {
			t.Errorf("%s: the Link asked %d times in ten minutes, first after %v and last %v before the end; it asks at least every %v, %d times",
				name, asked, first.Sub(linkStart), now.Sub(last), 3*linkResend, least)
		}
		if refused < asked/4 {
			t.Errorf("%s: of %d requests, %d were answered with a handshake that the Link refused", name, asked, refused)
		}

		// A handshake that the peer starts toward the application's true
		// key is refused as well, and its pending session is not taken.
		session, h := newLinkHandshake(t, bob, alice, PurposeNewChannel, ChannelTag{}, l.optDigest)
		session.Zero()
		if _, err := l.OfferHandshake(now, h.digest, h.nonce, h.ciphertext); err != nil {
			t.Fatalf("%s: OfferHandshake: %v", name, err)
		}
		pending, err := h.accept()
		if err != nil {
			t.Fatal(err)
		}
		out, consumed, err := l.AcceptHandshake(now, pending, h.digest, h.nonce, h.ciphertext)
		if consumed || !errors.Is(err, ErrSessionBinding) || len(out.Send) != 0 {
			t.Errorf("%s: AcceptHandshake of the peer's handshake: consumed=%v send=%d, %v; want ErrSessionBinding with nothing taken", name, consumed, len(out.Send), err)
		}
		pending.Zero()
		if s := l.Status(); s.Candidates != 0 || s.Up {
			t.Errorf("%s: after the peer's handshake the Link is %s", name, statusString(s))
		}
	}
}
