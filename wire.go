// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf8"
)

const wireVersion = 0x01

const (
	kindBundle         = 0x01
	kindInitialMessage = 0x02
	kindOneTimePreKey  = 0x03
)

type wireWriter struct{ buf []byte }

func (w *wireWriter) str(s string) {
	w.buf = binary.BigEndian.AppendUint16(w.buf, uint16(len(s)))
	w.buf = append(w.buf, s...)
}

type wireReader struct{ buf []byte }

func (r *wireReader) bytes(n int) ([]byte, error) {
	if len(r.buf) < n {
		return nil, fmt.Errorf("%w: truncated (need %d bytes, have %d)", ErrWire, n, len(r.buf))
	}
	out := r.buf[:n]
	r.buf = r.buf[n:]
	return out, nil
}

func (r *wireReader) str(max int) (string, error) {
	lb, err := r.bytes(2)
	if err != nil {
		return "", err
	}
	n := int(binary.BigEndian.Uint16(lb))
	if n > max {
		return "", fmt.Errorf("%w: string length %d exceeds limit %d", ErrWire, n, max)
	}
	b, err := r.bytes(n)
	if err != nil {
		return "", err
	}
	// Every string of the wire format is text: a party identifier, an
	// application info, or a prekey identifier.
	if !utf8.Valid(b) {
		return "", fmt.Errorf("%w: string is not valid UTF-8", ErrWire)
	}
	return string(b), nil
}

func (r *wireReader) done() error {
	if len(r.buf) != 0 {
		return fmt.Errorf("%w: %d trailing bytes", ErrWire, len(r.buf))
	}
	return nil
}

func checkHeader(r *wireReader, kind byte) error {
	h, err := r.bytes(2)
	if err != nil {
		return err
	}
	if h[0] != wireVersion {
		return fmt.Errorf("%w: unknown version 0x%02x", ErrWire, h[0])
	}
	if h[1] != kind {
		return fmt.Errorf("%w: unexpected message kind 0x%02x (want 0x%02x)", ErrWire, h[1], kind)
	}
	return nil
}

// Marshal encodes the bundle in the canonical v1 wire format. It returns an
// error matching ErrUsage for a nil bundle, a PartyID that is empty, too long
// or not valid UTF-8, and a Signature of another size than SignatureSize.
func (b *Bundle) Marshal() ([]byte, error) {
	if b == nil || b.PartyID == "" || len(b.PartyID) > MaxPartyIDLen || !isText(b.PartyID) || len(b.Signature) != SignatureSize {
		return nil, fmt.Errorf("%w: invalid bundle", ErrUsage)
	}
	w := &wireWriter{buf: make([]byte, 0, 2+2+len(b.PartyID)+publicIdentitySize+32+SignatureSize+8)}
	w.buf = append(w.buf, wireVersion, kindBundle)
	w.str(b.PartyID)
	w.buf = append(w.buf, b.IdentityKey[:]...)
	w.buf = append(w.buf, b.SignedPreKey[:]...)
	w.buf = append(w.buf, b.Signature...)
	w.buf = binary.BigEndian.AppendUint64(w.buf, uint64(b.Timestamp.Unix()))
	return w.buf, nil
}

// UnmarshalBundle decodes one canonical v1 bundle and rejects trailing bytes.
// A party identifier that is not valid UTF-8 is refused with an error
// matching ErrWire, as an empty or overlong one is. The bundle it returns
// holds copies of what it reads and shares no memory with data, which the
// caller may change or reuse afterwards.
func UnmarshalBundle(data []byte) (*Bundle, error) {
	r := &wireReader{buf: data}
	if err := checkHeader(r, kindBundle); err != nil {
		return nil, err
	}
	b := new(Bundle)
	var err error
	if b.PartyID, err = r.str(MaxPartyIDLen); err != nil || b.PartyID == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty party id", ErrWire)
		}
		return nil, err
	}
	identity, err := r.bytes(publicIdentitySize)
	if err != nil {
		return nil, err
	}
	copy(b.IdentityKey[:], identity)
	spk, err := r.bytes(32)
	if err != nil {
		return nil, err
	}
	copy(b.SignedPreKey[:], spk)
	sig, err := r.bytes(SignatureSize)
	if err != nil {
		return nil, err
	}
	b.Signature = append([]byte(nil), sig...)
	ts, err := r.bytes(8)
	if err != nil {
		return nil, err
	}
	b.Timestamp = time.Unix(int64(binary.BigEndian.Uint64(ts)), 0).UTC()
	if err := r.done(); err != nil {
		return nil, err
	}
	return b, nil
}

// Marshal encodes the one-time prekey in the canonical v1 wire format. It
// returns an error matching ErrUsage for a nil record, an ID or
// SignedPreKeyID that is not canonical, the zero value included, and a
// Signature that is not SignatureSize bytes.
func (k *OneTimePreKey) Marshal() ([]byte, error) {
	if k == nil || !k.ID.valid() || !k.SignedPreKeyID.valid() || len(k.Signature) != SignatureSize {
		return nil, fmt.Errorf("%w: invalid one-time prekey", ErrUsage)
	}
	w := &wireWriter{buf: make([]byte, 0, 2+2+len(k.ID.value)+2+len(k.SignedPreKeyID.value)+32+MLKEMEncapsulationKeySize+SignatureSize)}
	w.buf = append(w.buf, wireVersion, kindOneTimePreKey)
	w.str(k.ID.value)
	w.str(k.SignedPreKeyID.value)
	w.buf = append(w.buf, k.X25519[:]...)
	w.buf = append(w.buf, k.MLKEM[:]...)
	w.buf = append(w.buf, k.Signature...)
	return w.buf, nil
}

// UnmarshalOneTimePreKey decodes one canonical v1 one-time-prekey record and
// rejects trailing bytes. Data that is not one such record, with another
// version or kind, a field cut short, an identifier that is not canonical or
// bytes after the record, is refused with an error matching ErrWire. The
// record it returns holds copies of what it reads and shares no memory with
// data, which the caller may change or reuse afterwards.
func UnmarshalOneTimePreKey(data []byte) (*OneTimePreKey, error) {
	r := &wireReader{buf: data}
	if err := checkHeader(r, kindOneTimePreKey); err != nil {
		return nil, err
	}
	k := new(OneTimePreKey)
	var err error
	id, err := r.str(oneTimePreKeyIDLen)
	if err != nil || !isOneTimePreKeyIDString(id) {
		if err == nil {
			err = fmt.Errorf("%w: invalid one-time prekey id", ErrWire)
		}
		return nil, err
	}
	k.ID = OneTimePreKeyID{value: id}
	spkID, err := r.str(signedPreKeyIDLen)
	if err != nil {
		return nil, err
	}
	if !isLowerHex32(spkID) {
		return nil, fmt.Errorf("%w: invalid signed prekey id", ErrWire)
	}
	k.SignedPreKeyID = SignedPreKeyID{value: spkID}
	x, err := r.bytes(32)
	if err != nil {
		return nil, err
	}
	copy(k.X25519[:], x)
	ml, err := r.bytes(MLKEMEncapsulationKeySize)
	if err != nil {
		return nil, err
	}
	copy(k.MLKEM[:], ml)
	sig, err := r.bytes(SignatureSize)
	if err != nil {
		return nil, err
	}
	k.Signature = append([]byte(nil), sig...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return k, nil
}

// Marshal encodes the initial handshake message in the canonical v1 wire
// format. It returns an error matching ErrUsage for a nil message, an
// InitiatorID, ResponderID or AppInfo that is empty, too long or not valid
// UTF-8, a prekey identifier that is not canonical, and an
// InitiatorSignature that is not SignatureSize bytes.
func (m *InitialMessage) Marshal() ([]byte, error) {
	return marshalInitialMessage(m, true)
}

// marshalInitialMessage writes the canonical prefix and, when signature is
// true, its final signature field. Digest uses the prefix form so it neither
// copies nor hashes the randomized composite-signature witness it excludes.
func marshalInitialMessage(m *InitialMessage, signature bool) ([]byte, error) {
	if m == nil || m.InitiatorID == "" || m.ResponderID == "" ||
		len(m.InitiatorID) > MaxPartyIDLen || len(m.ResponderID) > MaxPartyIDLen ||
		m.AppInfo == "" || len(m.AppInfo) > MaxAppInfoLen ||
		!isText(m.InitiatorID) || !isText(m.ResponderID) || !isText(m.AppInfo) ||
		!m.OneTimePreKeyID.valid() ||
		!m.SignedPreKeyID.valid() || len(m.InitiatorSignature) != SignatureSize {
		return nil, fmt.Errorf("%w: invalid initial message", ErrUsage)
	}
	capacity := 2 + 6 + len(m.InitiatorID) + len(m.ResponderID) + len(m.AppInfo) +
		publicIdentitySize + 32 + 4 + len(m.OneTimePreKeyID.value) +
		len(m.SignedPreKeyID.value) + MLKEMCiphertextSize
	if signature {
		capacity += SignatureSize
	}
	w := &wireWriter{buf: make([]byte, 0, capacity)}
	w.buf = append(w.buf, wireVersion, kindInitialMessage)
	w.str(m.InitiatorID)
	w.str(m.ResponderID)
	w.str(m.AppInfo)
	w.buf = append(w.buf, m.IdentityKey[:]...)
	w.buf = append(w.buf, m.EphemeralKey[:]...)
	w.str(m.OneTimePreKeyID.value)
	w.str(m.SignedPreKeyID.value)
	w.buf = append(w.buf, m.MLKEMCiphertext[:]...)
	if signature {
		w.buf = append(w.buf, m.InitiatorSignature...)
	}
	return w.buf, nil
}

func initialMessageWireLength(m *InitialMessage) uint64 {
	return uint64(2 + 6 + len(m.InitiatorID) + len(m.ResponderID) + len(m.AppInfo) +
		publicIdentitySize + 32 + 4 + len(m.OneTimePreKeyID.value) +
		len(m.SignedPreKeyID.value) + MLKEMCiphertextSize + len(m.InitiatorSignature))
}

// UnmarshalInitialMessage decodes one canonical v1 initial handshake message
// and rejects trailing bytes. A party identifier or an application info that
// is not valid UTF-8 is refused with an error matching ErrWire, as an empty
// or overlong one is. The message it returns holds copies of what it reads
// and shares no memory with data, which the caller may change or reuse
// afterwards.
func UnmarshalInitialMessage(data []byte) (*InitialMessage, error) {
	r := &wireReader{buf: data}
	if err := checkHeader(r, kindInitialMessage); err != nil {
		return nil, err
	}
	m := new(InitialMessage)
	var err error
	if m.InitiatorID, err = r.str(MaxPartyIDLen); err != nil || m.InitiatorID == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty initiator id", ErrWire)
		}
		return nil, err
	}
	if m.ResponderID, err = r.str(MaxPartyIDLen); err != nil || m.ResponderID == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty responder id", ErrWire)
		}
		return nil, err
	}
	if m.AppInfo, err = r.str(MaxAppInfoLen); err != nil || m.AppInfo == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty application info", ErrWire)
		}
		return nil, err
	}
	id, err := r.bytes(publicIdentitySize)
	if err != nil {
		return nil, err
	}
	copy(m.IdentityKey[:], id)
	eph, err := r.bytes(32)
	if err != nil {
		return nil, err
	}
	copy(m.EphemeralKey[:], eph)
	otkID, err := r.str(oneTimePreKeyIDLen)
	if err != nil || !isOneTimePreKeyIDString(otkID) {
		if err == nil {
			err = fmt.Errorf("%w: invalid one-time prekey id", ErrWire)
		}
		return nil, err
	}
	m.OneTimePreKeyID = OneTimePreKeyID{value: otkID}
	spkID, err := r.str(signedPreKeyIDLen)
	if err != nil {
		return nil, err
	}
	if !isLowerHex32(spkID) {
		return nil, fmt.Errorf("%w: invalid signed prekey id", ErrWire)
	}
	m.SignedPreKeyID = SignedPreKeyID{value: spkID}
	ct, err := r.bytes(MLKEMCiphertextSize)
	if err != nil {
		return nil, err
	}
	copy(m.MLKEMCiphertext[:], ct)
	sig, err := r.bytes(SignatureSize)
	if err != nil {
		return nil, err
	}
	m.InitiatorSignature = append([]byte(nil), sig...)
	if err := r.done(); err != nil {
		return nil, err
	}
	return m, nil
}

// InitialMessageDigest identifies the canonical wire-carried content of an
// InitialMessage. It is the key a responder indexes handshake state by to
// recognize a retransmission, including one carrying another valid randomized
// composite-signature witness for the same content. Its text form is lower-case
// hexadecimal, 96 characters.
type InitialMessageDigest [sha512.Size384]byte

// Digest returns SHA-384 over the canonical wire encoding of m through the
// ML-KEM ciphertext, excluding only InitiatorSignature, which is the final
// fixed-size field. It therefore covers every signed-content field carried by
// InitialMessage while assigning every valid signature witness for those bytes
// the same digest. Context, the responder identity, and the signed- and
// one-time-prekey public keys are also authenticated but reconstructed outside
// this wire value, so they are not represented by Digest.
//
// The digest is public and unauthenticated. It says that two messages carry
// the same wire content, never that either is genuine. A cache shared across
// responders or deployments must include and validate its receiver, Context,
// and trust/prekey scope as part of the cache key or retained state.
//
// Digest returns an error matching ErrUsage for a nil message or one Marshal
// rejects.
func (m *InitialMessage) Digest() (InitialMessageDigest, error) {
	wire, err := marshalInitialMessage(m, false)
	if err != nil {
		return InitialMessageDigest{}, err
	}
	return sha512.Sum384(wire), nil
}
