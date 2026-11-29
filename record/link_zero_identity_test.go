// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"strings"
	"testing"

	"edo.dev/ake"
)

// NewLink refuses options in which Local or Peer is the zero identity,
// which is what a field left out of the options holds, with an error
// matching ake.ErrUsage that says so, and returns no Link. No Session
// authenticates the zero identity: a Link bound to it would ask for
// handshakes without end and refuse the Session of each. The same options
// with both fields set make a Link.
func TestNewLinkRefusesAZeroIdentity(t *testing.T) {
	n := newLinkSim(t)
	base := linkTestOptions(n.a.party, n.b.party)
	if base.Local == (ake.PublicIdentity{}) || base.Peer == (ake.PublicIdentity{}) {
		t.Fatal("the options of the test hold a zero identity")
	}
	l, err := NewLink(base)
	if err != nil || l == nil {
		t.Fatalf("options with both identities set: %v", err)
	}
	l.Zero()

	for name, change := range map[string]func(*LinkOptions){
		"Local is zero": func(o *LinkOptions) { o.Local = ake.PublicIdentity{} },
		"Peer is zero":  func(o *LinkOptions) { o.Peer = ake.PublicIdentity{} },
		"both are zero": func(o *LinkOptions) { o.Local, o.Peer = ake.PublicIdentity{}, ake.PublicIdentity{} },
	} {
		opts := base
		change(&opts)
		l, err := NewLink(opts)
		if !errors.Is(err, ake.ErrUsage) {
			t.Errorf("%s: NewLink = %v, want an error matching ake.ErrUsage", name, err)
		} else if !strings.Contains(err.Error(), "zero value") {
			t.Errorf("%s: NewLink = %q, which does not say that an identity is the zero value", name, err)
		}
		if l != nil {
			t.Errorf("%s: NewLink returned a Link", name)
			l.Zero()
		}
	}
}
