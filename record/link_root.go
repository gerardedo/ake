// SPDX-License-Identifier: Apache-2.0

package record

import (
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// linkSaltedRootLabel is the HKDF info label of a Link channel's root. It is
// not an export label: no string serves as both.
const linkSaltedRootLabel = "ake-record-link-salted-root-v1"

// linkSaltSize is the only salt length a Link channel's root accepts.
const linkSaltSize = 16

// linkBase is what a Link's channel is derived from once a salt is known: the
// handshake's export under the Link's root label, with the Session's role and
// binding. An initiator keeps this, not the Session, while its attempt waits
// for the answer.
type linkBase struct {
	key     [32]byte
	role    ake.SessionRole
	binding ake.SessionBinding
}

func (b *linkBase) zero() { clear(b.key[:]) }

// setLinkBase writes into b the base of the material the seam wrote into m.
// It copies the key from one place its caller holds to another, so that no
// copy of it is left in a result slot on the stack.
func setLinkBase(b *linkBase, m *linkseam.Material) {
	b.key = m.Root
	b.binding = m.Binding
	b.role = ake.RoleResponder
	if m.Initiator {
		b.role = ake.RoleInitiator
	}
}

// newSaltedChannel derives the Channel of a Link's new-channel handshake
// under the salt its responder drew:
//
//	Root = HKDF-SHA384(base, zeroSalt, AAD(linkSaltedRootLabel, Salt), 32)
//
// The chains and the rekey secret follow from Root as they do from the root
// of a Channel that NewChannel makes. The salt gives each life of a responder
// its own keys for one handshake: if its one-time-prekey store were rolled
// back and the handshake accepted a second time, the second life would draw
// another salt, equal to the first only with probability 2^-128, and except
// with negligible probability nothing sealed for or by the first would open
// or be sealed again under the same key (SPEC.md section 17).
//
// Extract uses the fixed all-zero salt. The responder's salt is
// length-framed inside the Expand info. The salt must be exactly linkSaltSize
// bytes. base is not consumed, so an initiator can try a salt, fail to open
// the answer under it, and try the next.
func newSaltedChannel(base *linkBase, opts ChannelOptions, salt []byte) (*Channel, error) {
	if len(salt) != linkSaltSize {
		return nil, fmt.Errorf("%w: channel salt must be %d bytes", ake.ErrUsage, linkSaltSize)
	}
	return newFromRoot(base.role, base.binding, opts, func(root *[32]byte) error {
		info, err := ake.BuildAAD([]byte(linkSaltedRootLabel), salt)
		if err != nil {
			return err
		}
		hkdfSHA384(&base.key, info, root)
		var zero, scrub [32]byte
		hkdfSHA384(&zero, info, &scrub)
		clear(scrub[:])
		return nil
	})
}
