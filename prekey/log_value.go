// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"log/slog"
	"strconv"

	"edo.dev/ake"
	"edo.dev/ake/internal/hextext"
)

// privateKeyShown and mlkemSeedShown are what fmt, String and log/slog show
// of an ake.X25519PrivateKey and of an ake.MLKEMSeed.
var (
	privateKeyShown = ake.X25519PrivateKey{}.String()
	mlkemSeedShown  = ake.MLKEMSeed(nil).String()
)

// LogValue returns the epoch as a group of its fields, by their names, for
// log/slog to write in place of the encoding/json form that its
// JSONHandler would write in full: each public value as its text form, a
// signature as lower-case hexadecimal, the one-time prekeys as a group
// keyed by their index, each private scalar as "X25519PrivateKey(…)" and
// each ML-KEM seed as "MLKEMSeed(…)". It reads no byte of a scalar or a
// seed, so what it returns holds no copy of one; the receiver is a value,
// so that slog finds the method on the epoch by value as well as by
// pointer, and the method clears that copy of the signed prekey's scalar
// before it returns. Log a pointer to the epoch, not the epoch: a value
// given to slog is copied into the interface value of its attribute on the
// heap, a copy that neither this method nor the caller can clear.
func (p PrivateEpoch) LogValue() slog.Value {
	// The receiver is a copy on this call's stack, which a dump of the heap,
	// where the tests count copies of the scalar, does not show, so no test
	// sees whether this clears it; the tests hold that no copy reaches the
	// heap.
	defer clear(p.SignedPreKeyPrivate[:])
	return slog.GroupValue(
		slog.String("ID", p.ID.String()),
		signParamsAttr("SignParams", p.SignParams),
		slog.String("SignedPreKeyPublic", p.SignedPreKeyPublic.String()),
		slog.String("SignedPreKeyPrivate", privateKeyShown),
		slog.String("SignedPreKeySignature", hextext.String(p.SignedPreKeySignature)),
		oneTimePreKeysAttr(p.OneTimePreKeys),
	)
}

// LogValue returns the one-time prekey as a group of its fields, as
// PrivateEpoch.LogValue does for an epoch. Log a pointer to it, for the
// reason given there.
func (k PrivateOneTimePreKey) LogValue() slog.Value {
	// A copy on the stack, as in PrivateEpoch.LogValue.
	defer clear(k.X25519Private[:])
	return oneTimePreKeyValue(&k.Record)
}

// LogValue returns the batch as a group of its fields, as
// PrivateEpoch.LogValue does for an epoch. Log a pointer to it, for the
// reason given there.
func (r PrivateReplenishment) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("EpochID", r.EpochID.String()),
		slog.String("BatchID", r.BatchID.String()),
		oneTimePreKeysAttr(r.OneTimePreKeys),
	)
}

// oneTimePreKeysAttr returns keys as a group named OneTimePreKeys of one
// group for each key, keyed by its index. It reads each key in place,
// through a pointer, and copies none: a copy here would lie on the stack,
// which the tests' dumps of the heap do not show.
func oneTimePreKeysAttr(keys []PrivateOneTimePreKey) slog.Attr {
	attrs := make([]slog.Attr, len(keys))
	for i := range keys {
		attrs[i] = slog.Attr{Key: strconv.Itoa(i), Value: oneTimePreKeyValue(&keys[i].Record)}
	}
	return slog.Attr{Key: "OneTimePreKeys", Value: slog.GroupValue(attrs...)}
}

// oneTimePreKeyValue returns the group of a PrivateOneTimePreKey whose
// public record is record: the record's fields and the masks in place of
// the scalar and the seed.
func oneTimePreKeyValue(record *ake.OneTimePreKey) slog.Value {
	return slog.GroupValue(
		slog.Group("Record",
			slog.String("ID", record.ID.String()),
			slog.String("X25519", record.X25519.String()),
			slog.String("MLKEM", record.MLKEM.String()),
			slog.String("Signature", hextext.String(record.Signature)),
			slog.String("SignedPreKeyID", record.SignedPreKeyID.String()),
		),
		slog.String("X25519Private", privateKeyShown),
		slog.String("MLKEMSeed", mlkemSeedShown),
	)
}

// signParamsAttr returns p as a group named key of its three fields.
func signParamsAttr(key string, p ake.SignParams) slog.Attr {
	return slog.Group(key, slog.String("Context", p.Context), slog.String("PartyID", p.PartyID), slog.Time("Timestamp", p.Timestamp))
}
