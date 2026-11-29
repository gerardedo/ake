// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"log/slog"

	"edo.dev/ake/internal/hextext"
)

// LogValue returns the parameters as a group of their fields, by their
// names, for log/slog to write in place of the encoding/json form that its
// JSONHandler would write in full: each public value as its text form, the
// signature as lower-case hexadecimal, and the private scalar as
// "X25519PrivateKey(…)". It reads no byte of the scalar, so what it returns
// holds no copy of it; the receiver is a value, so that slog finds the
// method on the parameters by value as well as by pointer, and the method
// clears that copy before it returns. Log a pointer to the parameters, not
// the parameters: a value given to slog is copied into the interface value
// of its attribute on the heap, a copy that neither this method nor the
// caller can clear.
func (p SignedPreKeyRestoreParams) LogValue() slog.Value {
	// The receiver is a copy on this call's stack, which a dump of the heap,
	// where the tests count copies of the scalar, does not show, so no test
	// sees whether this clears it; the tests hold that no copy reaches the
	// heap.
	defer clear(p.X25519Private[:])
	return slog.GroupValue(
		signParamsAttr("SignParams", p.SignParams),
		slog.String("ExpectedX25519Public", p.ExpectedX25519Public.String()),
		slog.String("X25519Private", privateKeyShown),
		slog.String("Signature", hextext.String(p.Signature)),
		slog.String("ExpectedID", p.ExpectedID.String()),
	)
}

// LogValue returns the parameters as a group of their fields, as
// SignedPreKeyRestoreParams.LogValue does, the ML-KEM seed shown as
// "MLKEMSeed(…)". Log a pointer to the parameters, for the reason given
// there.
func (p OneTimePreKeyRestoreParams) LogValue() slog.Value {
	// A copy on the stack, as in SignedPreKeyRestoreParams.LogValue.
	defer clear(p.X25519Private[:])
	return slog.GroupValue(
		signParamsAttr("SignParams", p.SignParams),
		slog.String("SignedPreKeyPublic", p.SignedPreKeyPublic.String()),
		slog.String("ID", p.ID.String()),
		slog.String("ExpectedX25519Public", p.ExpectedX25519Public.String()),
		slog.String("ExpectedMLKEMPublic", p.ExpectedMLKEMPublic.String()),
		slog.String("X25519Private", privateKeyShown),
		slog.String("MLKEMSeed", mlkemSeedShown),
		slog.String("Signature", hextext.String(p.Signature)),
	)
}

// signParamsAttr returns p as a group named key of its three fields.
func signParamsAttr(key string, p SignParams) slog.Attr {
	return slog.Group(key, slog.String("Context", p.Context), slog.String("PartyID", p.PartyID), slog.Time("Timestamp", p.Timestamp))
}
