// SPDX-License-Identifier: Apache-2.0

// Package prekey coordinates checked publication and retirement of ake
// signed-prekey epochs.
//
// # Rotation and replenishment
//
// A rotation has two externally visible steps. Stage first gives a Backend
// the complete private epoch. Publish then makes that epoch public. The
// manager never activates an epoch unless both steps succeed, keeps at most
// one previous signed prekey for in-flight handshakes, and refuses another
// rotation until that grace epoch is safely retired.
// PrepareReplenishment appends a transactionally published OTK batch to the
// current epoch without rotating it. A backend must persist private records
// and publish their signed public records in one atomic, idempotent operation.
// Completed replenishment BatchIDs are durable idempotency records: a retry
// returns success without republishing OTKs that may since have been consumed.
// They may be deleted after their epoch is retired, when replenishment of that
// epoch can no longer succeed.
//
// # After an error
//
// A Rotation or Replenishment that PrepareRotation or PrepareReplenishment
// returned stays pending until one of its calls finishes it, and no error
// does. While it is pending the Manager refuses the next rotation, the next
// replenishment and Close with ErrRotationPending or ErrReplenishmentPending,
// and Manager.PendingRotation or Manager.PendingReplenishment returns the
// same value, so code that returned on an error picks the operation up again
// there. What may follow each error is stated on the methods; in short:
//
//   - a failed Stage: Stage again or Abort;
//   - a failed Publish that matches ErrNotPublished, when no Publish before
//     it reached the backend and failed in another way: Publish again or
//     Abort;
//   - a Publish that reached the backend and failed other than with
//     ErrNotPublished: from then on, Publish again until it succeeds; Abort
//     is refused with ErrInvalidState because the candidate may be public;
//   - an Abort that failed in the backend: Abort again until it succeeds;
//   - a Publish or an Abort that returned before calling the backend, for a
//     nil context or for one that had ended: whatever was valid before it;
//   - a failed Commit: Commit again or Abort, which is local and allowed
//     after every failed Commit.
//
// The retry of a Publish that failed in a way other than ErrNotPublished
// should not wait. If the backend committed and only its reply was lost,
// the directory serves the new bundle while the Manager still serves only
// the signed prekey of the epoch before it. Every handshake made from the
// new bundle then fails at Manager.WithSignedPreKey with
// ErrEpochUnavailable, until a Publish succeeds. Returning and continuing
// later with Manager.PendingRotation is allowed, and that is what it costs.
//
// # Retirement
//
// Retirement closes grace admission before invoking the backend's atomic
// reservation cutoff. A callback already holding the grace signed prekey does
// not delay that cutoff or the next rotation: it may finish only with an OTK
// already consumed, and its signed-prekey state is scrubbed when it returns.
// Manager.Close still refuses until every such callback has returned, keeping
// the shared identity live for callbacks that call ake.Accept.
//
// # The backend
//
// The Backend is the durability boundary. Implementations must make Stage,
// Publish, Replenish, Discard, and Retire atomic and idempotent as documented. This
// includes treating failed calls as possibly committed: Abort discards after
// any attempted Stage, and Discard must accept an absent candidate. An
// ambiguous Publish error permits only retry. The Manager keeps that Rotation
// and Manager.PendingRotation returns it, so the retry does not depend on the
// caller having kept the value. A backend that never resolves its Publish
// result keeps the rotation pending for the life of this process-local
// manager; durable backends reconcile that operation before RestoreManager.
// Publish may wrap ErrNotPublished
// only while no earlier attempt for the candidate ended ambiguously and it can
// prove public state did not change; an exact retry after ambiguity returns nil
// if the earlier call committed. Retire and OTK consumption must share an
// ordering boundary so a take after retirement commits fails. Backends must
// persist TimestampFloor even when there is no current epoch. Replenishment
// errors may be retried by BatchID or abandoned locally with Abort; Abort does
// not call the backend or undo a batch that committed.
// The Manager returns a Backend's error as it is, so a Backend method
// returns no error that matches an error value of this package or of
// package ake, other than ErrNotPublished from Publish, ErrNotReplenished
// from Replenish and an error that wraps ctx.Err() from any method; the
// Backend documentation says what a caller is led to do by one that does.
// Manager rejects both prepared and restored signed-prekey timestamps more
// than MaxEpochFutureSkew ahead of its clock, which is the system clock
// unless WithClock supplies another. The caller must also
// prevent large forward wall-clock jumps: once a future epoch advances the
// durable floor, correcting the clock cannot lower that security boundary.
//
// # Restart and durability
//
// This package deliberately does not claim to make a non-durable backend durable
// or to reconcile an interrupted operation after process restart. After the
// backend has reconciled any unpublished candidate, RestoreManager validates
// and adopts its published current and optional grace signed-prekey epochs.
//
// The values a Backend is handed to keep, PrivateEpoch, PublicEpoch and
// PrivateReplenishment with the PrivateOneTimePreKey values inside them,
// encode with encoding/gob and with encoding/json, and the keys restore
// from what either reads back: the context and the party identifier in
// them are valid UTF-8, which package ake requires of both, so
// encoding/json keeps their bytes. It does not report a stored JSON form
// in which one of them was damaged into bytes that are not valid UTF-8: it
// puts U+FFFD in their place, the restore is handed another identifier
// that is valid, and the fault shows as a signature or a key that does not
// match. The two identifier types in them,
// ake.SignedPreKeyID and ake.OneTimePreKeyID, marshal themselves for both,
// as the same canonical lowercase hexadecimal text. The keys in them,
// ake.X25519PublicKey, ake.X25519PrivateKey and ake.MLKEMEncapsulationKey,
// and BatchID have a text form, their bytes in order as lower-case
// hexadecimal, which encoding/json and encoding/json/v2 write as a string
// and encoding/gob does not use: it writes the bytes. fmt prints an
// ake.X25519PrivateKey as "X25519PrivateKey(…)" and an ake.MLKEMSeed as
// "MLKEMSeed(…)" with every verb but %p and %w, so a PrivateEpoch, a
// PrivateOneTimePreKey or a PrivateReplenishment printed whole shows no
// byte of a private scalar or of an ML-KEM seed. fmt applies %p and %w
// without calling a method, and both print the stored forms' private bytes;
// so does a pointer to one, or to a caller's struct that holds one, that
// fmt reaches inside the value it prints, with a verb that does not apply
// to a pointer, such as %s, and so does a caller's struct that holds a
// stored form, a key or a seed in a field that is not exported, where fmt
// calls no method (the documentation of package ake has the exact shapes).
// The slog.TextHandler
// and slog.JSONHandler of log/slog mask them when the value of an
// attribute is one of the three or a pointer to one: each has a LogValue
// that returns a group of its fields, the public values as their text
// forms, the one-time prekeys a group keyed by their index, and the masks
// in place of the private ones, built without reading a private byte.
// slog takes it before encoding/json. Give slog a pointer to a stored form,
// not the form: a value given to slog is copied, with each call, into the
// interface value of its attribute on the heap, a copy that neither
// LogValue nor the caller can clear. A nil pointer to one makes slog write
// "LogValue panicked" and a stack in place of the value, which shows no
// secret. Any other shape, a slice or a map of
// them or a caller's struct that holds one, slog.TextHandler formats with
// fmt and slog.JSONHandler with encoding/json, which, like any encoder
// that uses MarshalText or encoding/json, writes the keys and the stored
// form in full. The signatures and the
// ML-KEM seeds are byte slices, ake.MLKEMSeed having no text form, which
// both JSON packages write as base64; a nil one, and a nil slice of one-time
// prekeys, encoding/json writes as null and encoding/json/v2 as an empty
// string or array, so the two write different bytes for a value that holds
// one. What null and a refused value leave in a value read from JSON is in
// the documentation of package ake. A backend may use either encoding or
// one of its own. The
// exported field names of these types, and of the ake.SignParams,
// ake.Bundle and ake.OneTimePreKey inside them, and the encoding of each
// field, are part of the current suite's storage contract. Forms from another
// suite are not compatibility inputs.
//
// The stored forms, the ake.Bundle, ake.OneTimePreKey and ake.SignParams
// inside them, and the ake.SignedPreKeyRestoreParams and
// ake.OneTimePreKeyRestoreParams a backend builds from them, name their
// fields as follows. ID is the value's own identifier and nothing else:
// the epoch's in PrivateEpoch and PublicEpoch, the one-time prekey's in
// ake.OneTimePreKey and ake.OneTimePreKeyRestoreParams. An identifier of
// another value is named for that value: EpochID is the epoch a
// PrivateReplenishment appends to, and SignedPreKeyID the epoch under
// whose signed prekey an ake.OneTimePreKey record is signed. The fields
// whose names begin with the word "expected" are ExpectedID,
// ExpectedX25519Public and ExpectedMLKEMPublic, in the restore values
// only: what a restore checks the value against. A private X25519 scalar
// is named with the word Private: SignedPreKeyPrivate, beside its public
// half SignedPreKeyPublic in PrivateEpoch, and X25519Private, whose public
// half is the X25519 of the Record in a PrivateOneTimePreKey and
// ExpectedX25519Public in a restore value. The private half of an ML-KEM
// key is kept as the seed it is derived from, MLKEMSeed, beside the MLKEM
// of the Record or ExpectedMLKEMPublic. The fields that hold a public key
// other than a half of the value's own key are SignedPreKey in ake.Bundle
// and SignedPreKeyPublic in ake.OneTimePreKeyRestoreParams, both the
// public key of the epoch's signed prekey, and IdentityKey in ake.Bundle,
// the identity's. A signature is SignedPreKeySignature in PrivateEpoch and
// Signature everywhere else. SignParams, in PrivateEpoch and both restore
// values, is the Context, PartyID and Timestamp that were signed, and
// ake.Bundle carries the party and the time as PartyID and Timestamp too.
// The other fields hold what they name: Bundle, OneTimePreKeys, Record and
// BatchID. PrivateEpoch.RestoreParams and
// PrivateOneTimePreKey.RestoreParams build the restore values from a
// stored epoch and a stored one-time prekey.
//
// A field can be added to an exported struct of this package. Every
// exported struct that has an exported field begins with a blank field, so
// a composite literal of one compiles in another package only with its
// fields named, and goes on compiling when a field is added. Those structs
// are PrivateEpoch, PrivateOneTimePreKey, PrivateReplenishment, PublicEpoch
// and RestoreState. The blank field is not exported and is in neither
// stored encoding.
//
// Whether one of those structs can be compared is not part of that promise:
// the field that is added may be one that is not comparable. A caller does
// not compare such a struct with ==, use it as a map key, or embed it in a
// type that is compared or used as a map key. As they are declared, the
// one struct the compiler lets a caller compare is RestoreState. Code that
// compares it stops compiling when such a field is added, or panics where
// the comparison is made through an interface value.
//
// A RestoreState is not one of those values. It holds live key pairs:
// encoding/gob refuses it, and RestoreManager refuses what encoding/json
// reads back from one that holds a key pair. A backend assembles it at
// start-up from what it did store: PublishedID, TimestampFloor, the Context
// and PartyID of its epochs if it keeps them beside the floor, and, of the
// PrivateEpoch of the current epoch and of the grace epoch if there is one,
// the signed prekey, from which ake.Identity.SignedPreKeyFromPrivate
// rebuilds Current and Previous, and the one-time prekeys that are not
// consumed.
//
// A stored PrivateEpoch or PrivateReplenishment holds the private half of
// every one-time prekey it was handed with, and does not stay as it was
// handed over. When a one-time prekey is consumed, returned by
// TakeAndTombstone or tombstoned without being returned, as when Retire
// ends its epoch, the backend removes its
// X25519Private and MLKEMSeed from the stored value in the same atomic step
// that records the tombstone. No copy of them may stay readable in a
// backup, replica, log or snapshot; where one cannot be removed, it is
// encrypted under a key that is destroyed when the prekey is consumed. The
// forward secrecy of a first message depends on it (ake.OneTimePreKeyStore
// and SPEC.md section 16). A backend that kept the value as staged would
// leave every consumed prekey readable until Retire, and one that rebuilt
// its one-time prekeys from that value at start-up would serve them again:
// the tombstones, which a restore merges and never replaces, are what
// refuses such a prekey, and the private half must be gone as well.
//
// A clock that was set back shows at that point. RestoreManager refuses a
// state whose timestamp floor, or whose current epoch's timestamp, is more
// than MaxEpochFutureSkew ahead of the Manager's clock, with an error that
// matches both ErrRestoreState and ErrEpochFuture. Every refusal of
// restored state matches ErrRestoreState, so a caller checks
// ErrEpochFuture first, then ErrEpochRollback, which the next paragraph
// describes, and ErrRestoreState last. The stored state is not
// at fault, and the floor must not be lowered to get past the check: it is
// the boundary against a rolled-back epoch. The operator corrects the
// clock and starts the party again. If the clock is right, and the floor
// is ahead because an epoch was published while the clock ran ahead, the
// party cannot start until the clock has come within MaxEpochFutureSkew of
// the floor, and its next epoch needs a timestamp later than the floor.
// The only other way out is to replace the identity, and its state with
// it, through the trust system.
//
// A backup that is older than the floor shows there too. When the state
// that was restored holds a current epoch whose timestamp is before the
// stored TimestampFloor, because the epochs were taken from a backup made
// before a later epoch was published, RestoreManager refuses it with an
// error matching ErrRestoreState and ErrEpochRollback, "current epoch
// predates timestamp floor". The epoch that came back is not served
// again: the backend retires it, removes its records from the directory,
// and calls
// RestoreManager with a RestoreState that holds the floor and the Context
// and PartyID kept beside it, and nothing else: Current and Previous nil
// and PublishedID unset as well, since a PublishedID that still names the
// retired epoch is refused with ErrRestoreState, "previous or published id
// without current epoch". The Manager then has nothing current until a
// rotation publishes an epoch later than the floor; PrepareRotation with a
// timestamp at or before it returns ErrEpochRollback, and so does
// PrepareRotation with another context or party, as while an epoch is
// current. A RestoreState that holds the floor without the Context and
// PartyID restores a Manager that signs its next epoch for whatever context
// and party PrepareRotation is given, as one that NewManager built with no
// initial epoch does: an epoch signed by mistake for another context or
// party is then published, and peers that verify its bundle for the context
// and party they expect refuse it. All of this depends on the floor having
// outlived the backup. The floor, with the Context and PartyID, belongs with
// the tombstones, in the part of the store that a restore merges and never
// replaces: a floor that went back together with the epochs is one
// RestoreManager accepts, and the rolled-back epoch with it.
//
// # One-time prekey inventory
//
// The Manager creates batches of one-time prekeys and does not know how many
// remain: a prekey is reserved by the directory that hands it to an
// initiator and consumed by the store that ake.Accept takes it from, and
// neither goes through the Manager. The application watches the remaining
// count where it is known, in its directory or store, and calls
// PrepareReplenishment when it falls below a level it chooses.
//
// That level is a capacity decision. Every handshake toward this party,
// whether it opens a session, rekeys a record channel or carries an
// ake.Envelope, uses one. A party that is not running publishes nothing, so
// the inventory it had when it stopped is the number of handshakes that can
// be started toward it until it returns; after that, senders find nothing to
// reserve. It also becomes unreachable once its bundle is older than the
// oldest its peers accept (VerifyOptions.MaxAge), however many prekeys are
// left. Size the batch for the longest outage and the highest message rate
// the party is meant to ride out, and rotate the signed prekey more often
// than peers' MaxAge.
//
// # Accepting handshakes
//
// Accepting a handshake uses the signed prekey the message names, not
// necessarily the current one. Call Manager.WithSignedPreKey with the
// message's SignedPreKeyID and run ake.Accept inside the callback, so a
// message built before a rotation is accepted with the grace epoch's key
// while that epoch lasts. Treat ErrEpochUnavailable as a failed
// authentication when answering the peer.
//
// # Nil and zero values
//
// Nil and zero values follow the ake convention. A nil Manager, Rotation or
// Replenishment, one that no constructor returned, and a nil required
// argument are caller misuse: a method with an error result returns an error
// matching ake.ErrUsage. ErrClosed is only for a Manager after Close. Close on
// a nil Manager is a no-op, and an accessor with no error result returns its
// zero value.
//
// A nil context is such an argument. Rotation.Stage, Rotation.Publish,
// Rotation.Abort, Replenishment.Commit and Manager.RetirePrevious return an
// error matching ake.ErrUsage for one before anything else happens: the
// backend is not called and nothing changes, so the calls that were valid
// before are the ones valid after.
//
// A context is the caller's code as well: these methods ask it whether it
// is done before they take a lock, so a context that reads the Manager, the
// Rotation or the Replenishment when it is asked does not block, and one
// that panics leaves them as they were.
package prekey
