// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"context"
	"errors"
	"fmt"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// EnvelopeInfo is the application label of the reference's self-contained
// messages. It differs from SessionInfo so that a handshake made for one use
// is not accepted for the other.
const EnvelopeInfo = "ake-reference-envelope-v1"

// SealTo seals plaintext to recipientID as one self-contained ake.Envelope
// and returns its wire encoding. It fetches the recipient's bundle and
// reserves one of its one-time prekeys, as every handshake does, so it fails
// when the recipient's published inventory is used up. The result can wait
// in a queue for as long as the recipient's prekey state lasts; the
// recipient does not have to be running.
func (p *Party) SealTo(recipientID string, plaintext []byte) ([]byte, error) {
	peer, otk, err := p.fetchVerifiedPeer(recipientID)
	if err != nil {
		return nil, err
	}
	aad, err := handshakeAAD(p.ID, recipientID)
	if err != nil {
		return nil, err
	}
	env, err := ake.SealEnvelope(p.identity, peer, otk, ake.InitiateOptions{InitiatorID: p.ID, AppInfo: EnvelopeInfo}, plaintext, aad)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

// OpenFrom opens one wire-encoded ake.Envelope addressed to this party and
// returns the sender it authenticated and the plaintext. It keeps no state
// and needs none: the sender's signature covers the authenticated envelope
// content, so a change no trusted sender signed is refused before a one-time
// prekey is spent. That holds while every trusted sender has at least one
// uncompromised signing component. Another trusted sender that has the
// one-time prekey's public record can sign a changed copy in its own name and
// spend the key, as [ake.Envelope] describes.
// Another valid randomized signature witness over identical content is an
// equivalent delivery and may open first. A later copy is refused, its
// one-time prekey being spent.
func (p *Party) OpenFrom(wire []byte) (senderID string, plaintext []byte, err error) {
	if err := p.checkOpen(); err != nil {
		return "", nil, err
	}
	env, err := ake.UnmarshalEnvelope(wire)
	if err != nil {
		return "", nil, err
	}
	msg := env.Message
	if msg.ResponderID != p.ID {
		return "", nil, fmt.Errorf("reference: envelope addressed to %q, received by %q", msg.ResponderID, p.ID)
	}
	// The sender is whoever the message claims to be; the identity this
	// party trusts under that name is what the handshake is checked against.
	trusted, err := p.trustedIdentity(msg.InitiatorID)
	if err != nil {
		return "", nil, err
	}
	aad, err := handshakeAAD(msg.InitiatorID, p.ID)
	if err != nil {
		return "", nil, err
	}
	err = p.prekeys.WithSignedPreKey(msg.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
		var openErr error
		plaintext, openErr = ake.OpenEnvelope(context.Background(), p.identity, spk, p.backend, env, ake.AcceptOptions{
			ExpectedInitiatorID: msg.InitiatorID,
			ExpectedIdentity:    trusted,
			ExpectedAppInfo:     EnvelopeInfo,
		}, aad)
		return openErr
	})
	if errors.Is(err, prekey.ErrEpochUnavailable) {
		return "", nil, ake.ErrAuthentication
	}
	if err != nil {
		return "", nil, err
	}
	return msg.InitiatorID, plaintext, nil
}
