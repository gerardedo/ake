// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"encoding/binary"
	"fmt"

	"edo.dev/ake/internal/xmss"
)

var (
	statementCertificateMagic = [4]byte{'A', 'K', 'S', 'C'}
	statementSignatureMagic   = [4]byte{'A', 'K', 'S', 'G'}
)

const statementWireVersion = byte(1)

func statementCertificateBody(c *StatementKeyCertificate) ([]byte, error) {
	if c == nil || c.Context == "" || len(c.Context) > MaxContextLen || !isText(c.Context) ||
		c.Scope == "" || len(c.Scope) > MaxStatementScopeLen || !isText(c.Scope) {
		return nil, fmt.Errorf("%w: invalid statement key certificate", ErrUsage)
	}
	zeroPredecessor := c.Predecessor == (StatementKeyID{})
	if (c.Generation == 0) != zeroPredecessor {
		return nil, fmt.Errorf("%w: statement generation and predecessor disagree", ErrUsage)
	}
	w := wireWriter{buf: make([]byte, 0, 4+1+len(c.Identity)+2+len(c.Context)+2+len(c.Scope)+8+len(c.Predecessor)+len(c.PublicKey))}
	w.buf = append(w.buf, statementCertificateMagic[:]...)
	w.buf = append(w.buf, statementWireVersion)
	w.buf = append(w.buf, c.Identity[:]...)
	w.str(c.Context)
	w.str(c.Scope)
	w.buf = binary.BigEndian.AppendUint64(w.buf, c.Generation)
	w.buf = append(w.buf, c.Predecessor[:]...)
	w.buf = append(w.buf, c.PublicKey[:]...)
	return w.buf, nil
}

// Marshal encodes c in the canonical statement-certificate format.
func (c *StatementKeyCertificate) Marshal() ([]byte, error) {
	body, err := statementCertificateBody(c)
	if err != nil {
		return nil, err
	}
	if len(c.Signature) != SignatureSize {
		return nil, fmt.Errorf("%w: invalid statement certificate signature", ErrUsage)
	}
	return append(body, c.Signature...), nil
}

// UnmarshalStatementKeyCertificate decodes one canonical statement key
// certificate and rejects trailing data. The returned value owns every byte.
func UnmarshalStatementKeyCertificate(data []byte) (*StatementKeyCertificate, error) {
	r := wireReader{buf: data}
	magic, err := r.bytes(len(statementCertificateMagic))
	if err != nil || string(magic) != string(statementCertificateMagic[:]) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: invalid statement certificate magic", ErrWire)
	}
	version, err := r.bytes(1)
	if err != nil {
		return nil, err
	}
	if version[0] != statementWireVersion {
		return nil, fmt.Errorf("%w: unknown statement certificate version %d", ErrWire, version[0])
	}
	c := new(StatementKeyCertificate)
	identity, err := r.bytes(len(c.Identity))
	if err != nil {
		return nil, err
	}
	copy(c.Identity[:], identity)
	if c.Context, err = r.str(MaxContextLen); err != nil || c.Context == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty statement context", ErrWire)
		}
		return nil, err
	}
	if c.Scope, err = r.str(MaxStatementScopeLen); err != nil || c.Scope == "" {
		if err == nil {
			err = fmt.Errorf("%w: empty statement scope", ErrWire)
		}
		return nil, err
	}
	generation, err := r.bytes(8)
	if err != nil {
		return nil, err
	}
	c.Generation = binary.BigEndian.Uint64(generation)
	predecessor, err := r.bytes(len(c.Predecessor))
	if err != nil {
		return nil, err
	}
	copy(c.Predecessor[:], predecessor)
	public, err := r.bytes(len(c.PublicKey))
	if err != nil {
		return nil, err
	}
	copy(c.PublicKey[:], public)
	signature, err := r.bytes(SignatureSize)
	if err != nil {
		return nil, err
	}
	c.Signature = append([]byte(nil), signature...)
	if err := r.done(); err != nil {
		return nil, err
	}
	zeroPredecessor := c.Predecessor == (StatementKeyID{})
	if (c.Generation == 0) != zeroPredecessor {
		return nil, fmt.Errorf("%w: statement generation and predecessor disagree", ErrWire)
	}
	return c, nil
}

func marshalStatementSignature(keyID StatementKeyID, index uint32, kind byte, static, xmssSignature []byte) []byte {
	out := make([]byte, 0, StatementSignatureSize)
	out = append(out, statementSignatureMagic[:]...)
	out = append(out, statementWireVersion)
	out = append(out, keyID[:]...)
	out = binary.BigEndian.AppendUint32(out, index)
	out = append(out, kind)
	out = append(out, static...)
	out = append(out, xmssSignature...)
	return out
}

type parsedStatementSignature struct {
	keyID  StatementKeyID
	index  uint32
	kind   byte
	static []byte
	xmss   []byte
}

func parseStatementSignature(data []byte) (parsedStatementSignature, error) {
	var parsed parsedStatementSignature
	if len(data) != StatementSignatureSize {
		return parsed, fmt.Errorf("%w: statement signature is %d bytes, want %d", ErrWire, len(data), StatementSignatureSize)
	}
	if string(data[:4]) != string(statementSignatureMagic[:]) || data[4] != statementWireVersion {
		return parsed, fmt.Errorf("%w: invalid statement signature header", ErrWire)
	}
	at := 5
	copy(parsed.keyID[:], data[at:at+len(parsed.keyID)])
	at += len(parsed.keyID)
	parsed.index = binary.BigEndian.Uint32(data[at : at+4])
	at += 4
	parsed.kind = data[at]
	at++
	if parsed.kind != statementKindOrdinary && parsed.kind != statementKindSuccessor {
		return parsedStatementSignature{}, fmt.Errorf("%w: unknown statement signature kind %d", ErrWire, parsed.kind)
	}
	parsed.static = data[at : at+SignatureSize]
	at += SignatureSize
	parsed.xmss = data[at:]
	innerIndex, ok := xmss.Index(parsed.xmss)
	if !ok || innerIndex != parsed.index {
		return parsedStatementSignature{}, fmt.Errorf("%w: statement signature leaf indices disagree", ErrWire)
	}
	return parsed, nil
}
