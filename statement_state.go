// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"

	"edo.dev/ake/internal/xmss"
)

const (
	statementStateVersion = byte(1)
	statementStateHeader  = 4 + 1
	statementStateSize    = statementStateHeader + sha512.Size384 + 4 + mldsa.PrivateKeySize + 32 + xmss.N + xmss.N + xmss.TreeSize + sha512.Size384
)

var statementStateMagic = [4]byte{'A', 'K', 'S', 'K'}

type decodedStatementState struct {
	index      uint32
	mlSeed     [mldsa.PrivateKeySize]byte
	edSeed     [32]byte
	evolving   [xmss.N]byte
	randomizer [xmss.N]byte
	tree       []byte
}

func encodeStatementState(index uint32, mlSeed, edSeed, evolving, randomizer, tree []byte) StatementPrivateState {
	state := make(StatementPrivateState, statementStateSize)
	copy(state[:4], statementStateMagic[:])
	state[4] = statementStateVersion
	at := statementStateHeader + sha512.Size384
	binary.BigEndian.PutUint32(state[at:at+4], index)
	at += 4
	copy(state[at:at+mldsa.PrivateKeySize], mlSeed)
	at += mldsa.PrivateKeySize
	copy(state[at:at+32], edSeed)
	at += 32
	copy(state[at:at+xmss.N], evolving)
	at += xmss.N
	copy(state[at:at+xmss.N], randomizer)
	at += xmss.N
	copy(state[at:at+xmss.TreeSize], tree)
	state.rechecksum()
	return state
}

func (s StatementPrivateState) setKeyID(keyID StatementKeyID) {
	if len(s) == statementStateSize {
		copy(s[statementStateHeader:statementStateHeader+sha512.Size384], keyID[:])
	}
}

func (s StatementPrivateState) rechecksum() {
	if len(s) != statementStateSize {
		return
	}
	h := sha512.New384()
	_, _ = h.Write([]byte(statementStateLabel))
	_, _ = h.Write(s[:len(s)-sha512.Size384])
	h.Sum(s[len(s)-sha512.Size384 : len(s)-sha512.Size384])
}

func parseStatementState(encoded StatementPrivateState, key *VerifiedStatementKey) (*decodedStatementState, error) {
	if len(encoded) != statementStateSize || string(encoded[:4]) != string(statementStateMagic[:]) || encoded[4] != statementStateVersion {
		return nil, fmt.Errorf("%w: invalid statement private-state encoding", ErrStatementState)
	}
	h := sha512.New384()
	_, _ = h.Write([]byte(statementStateLabel))
	_, _ = h.Write(encoded[:len(encoded)-sha512.Size384])
	var digest [sha512.Size384]byte
	h.Sum(digest[:0])
	if subtle.ConstantTimeCompare(digest[:], encoded[len(encoded)-sha512.Size384:]) != 1 {
		return nil, fmt.Errorf("%w: statement private-state checksum mismatch", ErrStatementState)
	}
	if key == nil || subtle.ConstantTimeCompare(encoded[statementStateHeader:statementStateHeader+sha512.Size384], key.id[:]) != 1 {
		return nil, fmt.Errorf("%w: statement private state belongs to another key", ErrStatementState)
	}
	state := new(decodedStatementState)
	at := statementStateHeader + sha512.Size384
	state.index = binary.BigEndian.Uint32(encoded[at : at+4])
	at += 4
	copy(state.mlSeed[:], encoded[at:at+mldsa.PrivateKeySize])
	at += mldsa.PrivateKeySize
	copy(state.edSeed[:], encoded[at:at+32])
	at += 32
	copy(state.evolving[:], encoded[at:at+xmss.N])
	at += xmss.N
	copy(state.randomizer[:], encoded[at:at+xmss.N])
	at += xmss.N
	state.tree = append([]byte(nil), encoded[at:at+xmss.TreeSize]...)
	if isAllZero(state.mlSeed[:]) || isAllZero(state.edSeed[:]) || isAllZero(state.evolving[:]) || isAllZero(state.randomizer[:]) {
		state.zero()
		return nil, fmt.Errorf("%w: statement private state contains a zero secret", ErrStatementState)
	}
	mlPrivate, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), state.mlSeed[:])
	if err != nil {
		state.zero()
		return nil, fmt.Errorf("%w: invalid statement ML-DSA seed", ErrStatementState)
	}
	mlPublic, _, _ := statementPublicParts(&key.public)
	mlMatch := subtle.ConstantTimeCompare(mlPrivate.PublicKey().Bytes(), mlPublic) == 1
	*mlPrivate = mldsa.PrivateKey{}
	edPrivate := ed25519PrivateFromSeed(state.edSeed[:])
	_, edPublic, _ := statementPublicParts(&key.public)
	edMatch := subtle.ConstantTimeCompare(edPrivate[32:], edPublic) == 1
	clear(edPrivate)
	if !mlMatch || !edMatch || state.index > xmss.LeafCount {
		state.zero()
		return nil, fmt.Errorf("%w: statement private state does not match its certificate", ErrStatementState)
	}
	return state, nil
}

func ed25519PrivateFromSeed(seed []byte) []byte {
	// Kept in this small helper so statement-state parsing and signing use the
	// same expansion and can clear the returned copy immediately.
	return ed25519.NewKeyFromSeed(seed)
}

func (s *decodedStatementState) zero() {
	if s == nil {
		return
	}
	clear(s.mlSeed[:])
	clear(s.edSeed[:])
	clear(s.evolving[:])
	clear(s.randomizer[:])
	clear(s.tree)
	s.tree = nil
	s.index = 0
}

// Clone returns an independent copy of s. It returns nil for nil.
func (s StatementPrivateState) Clone() StatementPrivateState {
	return append(StatementPrivateState(nil), s...)
}

// Zero clears s. It is safe on nil and on a value of any length.
func (s StatementPrivateState) Zero() { clear(s) }

const statementPrivateStateShown = "StatementPrivateState(…)"

// String returns "StatementPrivateState(…)" and no state byte.
func (s StatementPrivateState) String() string { return statementPrivateStateShown }

// GoString returns "StatementPrivateState(…)" and no state byte.
func (s StatementPrivateState) GoString() string { return statementPrivateStateShown }

// Format writes "StatementPrivateState(…)" for every verb fmt calls it with.
func (s StatementPrivateState) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, statementPrivateStateShown)
}

// LogValue returns a masked value for log/slog.
func (s StatementPrivateState) LogValue() slog.Value {
	return slog.StringValue(statementPrivateStateShown)
}
