// SPDX-License-Identifier: Apache-2.0

// Package linkseam is the seam between package ake and package record. A
// record.Link takes three values from one Session: a channel tag, a refusal
// key and the secret its channels are rooted in. Their export labels are
// reserved. Session.Export, Session.ConsumeExport and
// PendingSession.ExportUnconfirmed refuse them, so that no application can
// hold what a Link's channels are keyed from. Package record reaches them,
// the two identity keys a Session authenticated, the record root NewChannel
// consumes and the rekey input StageRekey and AddRekeyCandidate consume,
// through the five functions below, which package ake sets when it is
// initialized.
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
