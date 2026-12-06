// SPDX-License-Identifier: Apache-2.0

// Package linkseam is the seam between package ake and package record. A
// record.Link takes three values from one Session: a channel tag, a refusal
// key and the secret its channels are rooted in. Their export labels are
// reserved. Session.Export, Session.ConsumeExport and
// PendingSession.ExportUnconfirmed refuse them, so that no application can
// hold what a Link's channels are keyed from. Package record reaches them,
// the two identity keys a Session authenticated, the record root NewChannel
// consumes and the rekey input StageRekey and AddRekeyCandidate consume,
// through the first five functions below, takes the hybrid primitives of an
// in-band rekey through the five after them, and verifies the peer's
// signatures on an in-band rekey through the last two. Package ake sets all
// of them when it is initialized.
//
// Consume, ConsumeRecordRoot and ConsumeRekeyInput write each secret into
// memory their caller holds and clears, rather than returning it, so that no
// copy of it is left in a result slot on the stack below their caller once
// that caller has cleared its own.
package linkseam

// The reserved export labels.
const (
	ChannelTagExport = "ake-record-channel-tag-v1"
	RefusalExport    = "ake-record-link-refusal-v1"
	RootExport       = "ake-record-link-root-v1"
	RekeyInputExport = "ake-record-rekey-input-v1"
)

// Reserved reports whether label is one of the labels no application export
// may take: the Link's three and the rekey input.
func Reserved(label string) bool {
	switch label {
	case ChannelTagExport, RefusalExport, RootExport, RekeyInputExport:
		return true
	}
	return false
}

// Material is everything a Link takes from a Session.
type Material struct {
	// Tag is the channel-tag export. The channel tag is its first eight
	// bytes. It is not secret.
	Tag [32]byte
	// Refusal keys the message authentication code of an options refusal.
	Refusal [32]byte
	// Root is the secret from which, with the responder's salt, the channel
	// root is derived.
	Root [32]byte
	// Initiator is the Session's role.
	Initiator bool
	// Binding is the Session's stable binding.
	Binding [48]byte
}

// Zero clears the secrets.
func (m *Material) Zero() {
	clear(m.Refusal[:])
	clear(m.Root[:])
}

// Tag returns the channel-tag export and the role of session, which must be
// an *ake.Session, without consuming it. A Link uses it to refuse a tag it
// already holds, or a Session of the wrong role, before it takes anything.
var Tag func(session any) (tag [32]byte, initiator bool, err error)

// Identities returns the two identity keys that session was authenticated
// for, this endpoint's and the other's. session is an *ake.Session or an
// *ake.PendingSession, and is not consumed. A Link is bound to one pair of
// keys and uses this to refuse a handshake between any other pair before it
// takes anything from it.
var Identities func(session any) (local, peer []byte, err error)

// Consume writes the Link's material into m and closes session, which must
// be an *ake.Session. The caller clears m with Zero. On error the Session is
// untouched and m holds no secret.
var Consume func(session any, m *Material) error

// ConsumeRecordRoot writes the record-root export of session, which must be
// an *ake.Session, into root and closes the Session, as
// Session.ConsumeExport does for that label. The caller clears root. On
// error root is clear and the Session is as ConsumeExport leaves it.
var ConsumeRecordRoot func(session any, root *[32]byte) error

// ConsumeRekeyInput writes the rekey-input export of session, which must be
// an *ake.Session, into input and closes the Session. No application export
// takes that label, so the input a Channel's rekey combines is held by the
// record layer alone. The caller clears input. On error input is clear and
// the Session is untouched.
var ConsumeRekeyInput func(session any, input *[32]byte) error

// KEMKey is an ML-KEM-1024 decapsulation key held by package ake.
type KEMKey interface {
	// Public returns the encapsulation key, a copy the caller owns. After
	// Zero it returns an error that wraps ErrZeroed.
	Public() ([1568]byte, error)
	// Decapsulate returns the shared secret of ct, which the caller clears.
	Decapsulate(ct []byte) ([]byte, error)
	// Zero drops the key.
	Zero()
}

// The hybrid primitives of an in-band rekey. Package record holds no
// X25519 or ML-KEM-1024 code of its own: it takes both from package ake,
// which runs them as a Session does, including under FIPS 140-only mode.

// X25519Generate returns a fresh X25519 key pair. The caller clears priv.
var X25519Generate func() (pub [32]byte, priv []byte, err error)

// X25519 returns the shared secret of scalar and point, which the caller
// clears. It refuses an all-zero scalar, which is what clearing a private
// key leaves, with an error that wraps ErrInvalidKey, a point that is not
// canonical or is of small order, before the multiplication, and a
// small-order result.
var X25519 func(scalar, point []byte) ([]byte, error)

// X25519CheckPublic returns an error that wraps ErrInvalidKey or
// ErrSmallOrderKey if point is not a canonical X25519 public key of large
// order.
var X25519CheckPublic func(point []byte) error

// KEMGenerate returns a fresh ML-KEM-1024 key pair.
var KEMGenerate func() (KEMKey, error)

// KEMEncapsulate encapsulates a fresh shared secret, which the caller clears,
// against the ML-KEM-1024 encapsulation key ek.
var KEMEncapsulate func(ek []byte) (ss []byte, ct [1568]byte, err error)

// The verification of the peer's signature on an in-band rekey. The signing
// is ake.InbandSigner's; package record verifies through these two, which
// rebuild the signed message from its parts under the in-band rekey's own
// labels and verify both components of the composite signature.

// VerifyInbandOffer reports whether signature is the signature of the
// identity peer, the channel initiator's, on the offer core offer of the
// channel with binding and instance. A peer that is not a valid public
// identity, a core other than 1608 bytes, an all-zero binding or instance
// and a signature of another length verify nothing.
var VerifyInbandOffer func(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool

// VerifyInbandAnswer reports whether signature is the signature of the
// identity peer, the channel responder's, on the answer core answer to the
// offer core offer of the channel with binding and instance, refusing what
// VerifyInbandOffer refuses and an answer core whose Epoch and Attempt are
// not the offer core's.
var VerifyInbandAnswer func(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool
