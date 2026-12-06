// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"fmt"

	"edo.dev/ake/internal/labels"
	"edo.dev/ake/internal/linkseam"
)

// A record.Link keys its channels from three exports of a Session whose
// labels are reserved: Export, ConsumeExport and ExportUnconfirmed refuse
// them. Package record reaches them, and the two identity keys a Session
// authenticated, only through the functions set here, and takes the record
// root of a Channel through the fourth and the rekey input through the
// fifth, which write them into memory record holds rather than returning
// them.

func init() {
	linkseam.Tag = linkTag
	linkseam.Consume = linkConsume
	linkseam.ConsumeRecordRoot = linkConsumeRecordRoot
	linkseam.ConsumeRekeyInput = linkConsumeRekeyInput
	linkseam.Identities = linkIdentities
	linkseam.X25519Generate = newX25519KeyPair
	linkseam.X25519 = linkX25519
	linkseam.X25519CheckPublic = rejectSmallOrderCanonical
	linkseam.KEMGenerate = linkKEMGenerate
	linkseam.KEMEncapsulate = kemEncapsulate
	linkseam.VerifyInbandOffer = linkVerifyInbandOffer
	linkseam.VerifyInbandAnswer = linkVerifyInbandAnswer
}

func linkVerifyInbandOffer(peer []byte, binding [48]byte, instance [32]byte, offer, signature []byte) bool {
	return verifyInbandOffer(peer, binding, instance, offer, signature)
}

func linkVerifyInbandAnswer(peer []byte, binding [48]byte, instance [32]byte, offer, answer, signature []byte) bool {
	return verifyInbandAnswer(peer, binding, instance, offer, answer, signature)
}

// linkKEMKey is a kemPrivate as package record holds it.
type linkKEMKey struct {
	k *kemPrivate
}

func linkKEMGenerate() (linkseam.KEMKey, error) {
	k, err := newKEMPrivate()
	if err != nil {
		return nil, err
	}
	return linkKEMKey{k: k}, nil
}

// Public returns the encapsulation key, or ErrZeroed once any copy of the
// handle has zeroed the key.
func (l linkKEMKey) Public() ([MLKEMEncapsulationKeySize]byte, error) {
	return l.k.encapsPublic()
}

// linkX25519 is dh for a scalar a caller holds and clears: an all-zero
// scalar is a cleared key, which dh would clamp to a fixed scalar, so it is
// refused before the multiplication.
func linkX25519(scalar, point []byte) ([]byte, error) {
	if isAllZero(scalar) {
		return nil, fmt.Errorf("%w: x25519 scalar is all zero", ErrInvalidKey)
	}
	return dh(scalar, point)
}

func (l linkKEMKey) Decapsulate(ct []byte) ([]byte, error) { return l.k.decapsulate(ct) }

func (l linkKEMKey) Zero() { l.k.zero() }

func linkSession(v any) (*sessionState, error) {
	s, ok := v.(*Session)
	if !ok || s == nil {
		return nil, errNilSession
	}
	if s.state == nil {
		return nil, ErrSessionClosed
	}
	return s.state, nil
}

// linkIdentities returns the two identity keys a Session, or the Session a
// PendingSession holds, was authenticated for. It consumes neither.
func linkIdentities(v any) (local, peer []byte, err error) {
	var s *Session
	switch value := v.(type) {
	case *Session:
		s = value
	case *PendingSession:
		if value == nil {
			return local, peer, errNilPendingSession
		}
		if value.state == nil || value.state.s == nil {
			return local, peer, ErrSessionClosed
		}
		s = value.state.s
	}
	st, err := linkSession(s)
	if err != nil {
		return local, peer, err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return local, peer, ErrSessionClosed
	}
	return append([]byte(nil), st.local[:]...), append([]byte(nil), st.peer[:]...), nil
}

func linkRole(st *sessionState) (initiator bool, err error) {
	switch st.role {
	case RoleInitiator:
		return true, nil
	case RoleResponder:
		return false, nil
	}
	return false, fmt.Errorf("%w: invalid session role", ErrUsage)
}

// linkTag returns the channel-tag export without consuming the Session.
func linkTag(v any) ([32]byte, bool, error) {
	var out [32]byte
	st, err := linkSession(v)
	if err != nil {
		return out, false, err
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if st.keys == nil {
		return out, false, ErrSessionClosed
	}
	initiator, err := linkRole(st)
	if err != nil {
		return out, false, err
	}
	out, err = exportLocked(st, linkseam.ChannelTagExport)
	return out, initiator, err
}

// linkConsume writes everything a Link takes from a Session into m, which
// the caller holds and clears, and closes the Session. Each export is
// written through a pointer into m, so that no copy of the refusal key or
// of the link-root export is left in a result slot on the stack. The
// channel-tag export, which is not secret, is derived last: SHA-384 leaves
// the output of the last expansion on the stack, and the tag's expansion
// runs through the same frames as the two before it and overwrites what
// they left there. On error the Session is untouched and m holds nothing.
func linkConsume(v any, m *linkseam.Material) error {
	*m = linkseam.Material{}
	st, err := linkSession(v)
	if err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.keys == nil {
		return ErrSessionClosed
	}
	if m.Initiator, err = linkRole(st); err != nil {
		return err
	}
	if err = exportInto(st, linkseam.RootExport, &m.Root); err == nil {
		err = exportInto(st, linkseam.RefusalExport, &m.Refusal)
	}
	if err == nil {
		err = exportInto(st, linkseam.ChannelTagExport, &m.Tag)
	}
	if err != nil {
		*m = linkseam.Material{}
		return err
	}
	m.Binding = st.binding
	st.zeroLocked()
	return nil
}

// linkConsumeRecordRoot writes the record-root export of a Session into
// root, which the caller holds and clears, and closes the Session, as
// ConsumeExport does for that label.
func linkConsumeRecordRoot(v any, root *[32]byte) error {
	s, ok := v.(*Session)
	if !ok {
		clear(root[:])
		return errNilSession
	}
	return s.consumeExportInto(labels.RecordRootExport, root)
}

// linkConsumeRekeyInput writes the rekey-input export of a Session into
// input, which the caller holds and clears, and closes the Session. Every
// application export refuses that label, so this is the one way to take it.
// On error the Session is untouched and input is clear.
func linkConsumeRekeyInput(v any, input *[32]byte) error {
	clear(input[:])
	st, err := linkSession(v)
	if err != nil {
		return err
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.keys == nil {
		return ErrSessionClosed
	}
	if err := exportInto(st, linkseam.RekeyInputExport, input); err != nil {
		clear(input[:])
		return err
	}
	st.zeroLocked()
	return nil
}
