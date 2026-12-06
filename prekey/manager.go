// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
)

var (
	// ErrRotationPending reports that a prepared Rotation has not yet been
	// published or aborted, or that another PrepareRotation is generating
	// one. PrepareRotation, PrepareReplenishment and Close refuse until it
	// is; settle that Rotation with a call its last error permits ("After an
	// error" in the package documentation), and retry. Once a Publish that
	// called the backend has failed in another way than ErrNotPublished,
	// the only such call is Publish again. Manager.PendingRotation returns
	// it.
	ErrRotationPending = errors.New("ake/prekey: rotation already pending")
	// ErrGraceActive reports that PrepareRotation was called while the
	// previous epoch is still in its grace period. Call RetirePrevious first.
	ErrGraceActive = errors.New("ake/prekey: previous epoch still in grace period")
	// ErrInvalidState reports a Rotation or Replenishment method called after
	// that object reached a state where the method is no longer allowed, for
	// example Publish after Abort or Commit after a successful Commit, and a
	// call on a copy of a Manager, a Rotation or a Replenishment.
	ErrInvalidState = errors.New("ake/prekey: operation not valid in the current state")
	// ErrEpochUnavailable reports that the needed signed-prekey epoch does not
	// exist: no current epoch to replenish, no previous epoch to retire, or an
	// id that WithSignedPreKey does not hold.
	ErrEpochUnavailable = errors.New("ake/prekey: signed-prekey epoch unavailable")
	// ErrEpochInUse reports that Close was called while a WithSignedPreKey
	// callback still uses an epoch.
	ErrEpochInUse = errors.New("ake/prekey: signed-prekey epoch in use")
	// ErrEpochRollback reports a candidate epoch whose timestamp does not
	// follow the current epoch or durable floor, or whose context or party
	// differs from the current epoch's or, while no epoch is current, from
	// the Context and PartyID of the RestoreState the Manager was restored
	// from. RestoreManager reports with it, in an error that also matches
	// ErrRestoreState, a restored current epoch whose timestamp is before
	// the timestamp floor.
	ErrEpochRollback = errors.New("ake/prekey: signed-prekey epoch would not advance")
	// ErrEpochFuture reports a signed-prekey timestamp more than
	// MaxEpochFutureSkew ahead of the clock, in PrepareRotation or in restored
	// state.
	ErrEpochFuture = errors.New("ake/prekey: signed-prekey timestamp is too far in the future")
	// ErrClosed reports use of a Manager after Close. The record package's
	// ErrClosed is a separate value for a closed Channel; errors.Is does not
	// match one against the other.
	ErrClosed = errors.New("ake/prekey: manager closed")
	// ErrBusy reports a call that overlaps another operation on the same
	// Manager, Rotation or Replenishment, such as a concurrent Publish or
	// Commit, or a retirement still in progress. Retry after it finishes.
	ErrBusy = errors.New("ake/prekey: operation in progress")
	// ErrRestoreState reports restored state that RestoreManager and
	// NewManager refuse to start from. Three causes also match an error of
	// their own, so the cause stays available: a timestamp more than
	// MaxEpochFutureSkew ahead of the clock matches ErrEpochFuture, a current
	// epoch older than the timestamp floor matches ErrEpochRollback, and a
	// signed prekey of a RestoreState that another identity signed matches
	// ake.ErrInvalidSignature. Check ErrEpochFuture first: there the clock
	// may be at fault and not the stored state. Any other error matching
	// ErrRestoreState is state inconsistent with the identity or with
	// itself.
	ErrRestoreState = errors.New("ake/prekey: inconsistent restored state")
	// ErrReplenishmentPending reports that a prepared Replenishment has not
	// yet been committed or aborted, or that another PrepareReplenishment is
	// generating one. PrepareRotation, PrepareReplenishment, RetirePrevious
	// and Close refuse until it is; commit or abort that Replenishment and
	// retry. Manager.PendingReplenishment returns it.
	ErrReplenishmentPending = errors.New("ake/prekey: one-time-prekey replenishment pending")
	// ErrNotPublished may be returned by Backend.Publish only while no earlier
	// publication attempt for the candidate ended ambiguously and the backend
	// can prove that the candidate did not become public. The manager then
	// permits either a Publish retry or an abort. After any ambiguous result,
	// every retry must return nil when the exact candidate is already public;
	// all retry errors remain ambiguous.
	ErrNotPublished = errors.New("ake/prekey: publication definitely did not commit")
	// ErrNotReplenished may be returned by Backend.Replenish when it can prove
	// that the named batch did not commit. Replenishment errors are otherwise
	// ambiguous; callers may safely retry the exact batch or abandon their local
	// copy with Replenishment.Abort.
	ErrNotReplenished = errors.New("ake/prekey: replenishment definitely did not commit")
)

// MaxEpochFutureSkew is the largest amount by which a managed signed-prekey
// timestamp may lead the Manager's clock. Bounding it prevents an accidental or
// malicious candidate from advancing the durable rollback floor far enough to
// block later rotations.
const MaxEpochFutureSkew = 5 * time.Minute

// Backend is the atomic persistence and publication boundary for a rotation.
//
// Stage must atomically persist a complete private epoch or persist nothing.
// It must copy the private parts it retains before returning: the manager
// zeroes the private X25519 scalars and the ML-KEM seeds in the value
// immediately after the call, so a retained seed slice that was not cloned
// holds zeros. The public parts, the signatures, public keys and
// identifiers, the manager leaves as they are, so a retained copy that
// shares their memory keeps records that verify. Repeating Stage for the
// same ID must be safe.
//
// Publish must atomically replace the public bundle and one-time-prekey list.
// Repeating Publish for the same epoch must be safe. An error is ambiguous:
// the manager assumes publication may have committed and permits only another
// Publish call. Publish may wrap ErrNotPublished only while no earlier attempt
// for the candidate ended ambiguously and it can prove that no public state
// changed; this permits the candidate to be aborted. A retry of the exact
// candidate must return nil when an earlier attempt committed, never
// ErrNotPublished or a duplicate-id error. A first Publish for an id that has
// no complete staged private epoch must fail definitely with ErrNotPublished;
// publishing public state without its private half is forbidden.
//
// Publish changes what the directory serves, not what the backend keeps. The
// epoch that was public until then becomes the grace epoch: initiators that
// fetched its bundle are still completing handshakes against it, so its
// persisted private state stays, and the OneTimePreKeyStore keeps serving
// its one-time prekeys to Accept, until Retire names it. A backend that
// removes the previous epoch at Publish breaks every handshake in flight.
// The store serves one-time prekeys of the published epoch and of the grace
// epoch only; those of an epoch that is staged but not yet published are
// not served.
//
// With each Publish that commits, the backend also records the published
// bundle's Timestamp durably. The newest such value is the TimestampFloor it
// hands to RestoreManager. It never decreases, and it is kept when an epoch
// is retired and when no epoch is current. A backend that also keeps the
// Context and the PartyID of the epochs it publishes, from the SignParams
// of their PrivateEpoch, beside the floor hands them to RestoreManager with
// it, as RestoreState describes.
//
// A reservation, below, is a one-time prekey the directory has handed to one
// initiator and will not hand to another. The initiator may not have used it
// yet.
//
// Discard removes an unpublished staged epoch. It must return nil when the id
// was never staged or was already discarded: Stage errors are ambiguous, so
// Abort always follows an attempted Stage with an idempotent Discard. Once an
// Abort has attempted Discard, the candidate can only retry Abort: publication
// is permanently forbidden even if Discard returned an error. Retire
// ends a previously published epoch: it must atomically stop new reservations,
// tombstone every remaining unconsumed or reserved one-time prekey, and remove
// the epoch's persisted private state. A directory reservation cannot extend
// grace indefinitely; an initiator that has not completed before the caller's
// grace deadline fails closed. Retire and the OneTimePreKeyStore serving the
// epoch must share one ordering boundary: once Retire commits, a
// TakeAndTombstone that linearizes afterward must fail. Repeating either
// operation after success must be safe.
//
// Replenish atomically persists and publishes every OTK in one batch for the
// named current epoch, or changes nothing. It must reject an epoch that is not
// current and any OTK id that is active or tombstoned. BatchID identifies the
// complete immutable batch: the backend must durably record a completed ID
// before returning success and check that record before checking individual
// OTK ids on a retry. Repeating a completed BatchID must return nil without
// republishing keys, even if some of its OTKs have since been consumed. A
// partial batch is forbidden. A completed BatchID record may be deleted after
// its epoch is retired, because replenishment of a retired epoch must fail.
// After any error, the caller may retry the exact batch or use
// Replenishment.Abort to discard only the manager's local copy; Abort makes no
// backend call and cannot undo a committed batch.
//
// A durable implementation must also reconcile interrupted operations when
// it starts. The manager only coordinates one running process.
//
// # Concurrency
//
// A Manager calls every method without holding its own lock or the lock of
// the Rotation or Replenishment the call belongs to, so a method may block
// for as long as its context allows and may read the Manager, for example
// with CurrentID or Rotation.Public. One Manager makes one Backend call at a
// time: a second call on a Rotation or Replenishment that has one in progress
// is refused with ErrBusy, a rotation and a replenishment are never pending
// together, and neither has a call in progress during a retirement. An
// implementation must still be safe for concurrent
// use. The context is the caller's limit on the call: a method that waits
// is expected to stop when it is done and to return an error that wraps
// ctx.Err(). The Manager does not rely on that and calls no method with a
// context that was done when the call began: it checks the context once,
// before it prepares what it hands to the method, so a context that ends
// between that check and the call is passed on. Handshakes run during every
// one of these calls, so the
// OneTimePreKeyStore and the directory that share the backend's state are
// read and changed while a method runs, and Retire in particular must order
// itself against TakeAndTombstone as described above. A method that returns
// an error, panics or otherwise does not return normally is treated as one
// whose effect is unknown, and the same call may arrive again.
//
// # Errors
//
// The Manager returns a method's error to its caller as it is: it neither
// strips it nor wraps it again. Of those errors it inspects only that of
// Publish, which it matches against ErrNotPublished with errors.Is, running
// the error's Is and Unwrap methods; it holds no lock while it does, so a
// method that reads the Manager or panics leaves it usable, and the panic
// reaches the caller of Rotation.Publish. The caller chooses what to do next by
// matching the error of a Manager, Rotation or Replenishment call against
// the errors of this package with errors.Is, and cannot tell an error the
// Manager made from one a Backend returned. A Backend method therefore
// returns no error that matches an error value of this package or of
// package ake, other than the ones this contract assigns to it:
//
//   - Publish: ErrNotPublished, under the conditions above;
//   - Replenish: ErrNotReplenished, when it can prove that the batch did
//     not commit;
//   - every method: an error that wraps ctx.Err().
//
// Stage, Discard and Retire are assigned none of this package's errors and
// none of package ake's. A failure of the backend's own, such as a lost
// connection, a refused write or an error that a call into package ake
// returned to it, is reported with an error of the backend's that matches
// none of them: its text may quote the cause, and it does not wrap it.
//
// A Backend that breaks the rule misleads the code that calls the Manager,
// which the Manager cannot detect. A Retire whose error matches
// ErrEpochUnavailable reads as a RetirePrevious that found no grace epoch
// and changed nothing, while the grace epoch is closed to new handshakes
// and its retirement is unfinished. A Publish whose error matches
// ErrInvalidState reads as a Rotation that is finished, so a caller that
// fetches Manager.PendingRotation and publishes again receives the same
// Rotation and the same error without end. A Stage whose error matches
// ErrBusy reads as another call in progress on the Rotation, and a
// Replenish whose error matches ErrClosed as a Manager that was closed.
//
// # Later additions
//
// This interface will not gain methods. A capability added to the package
// later is a separate optional interface that a Backend may also implement
// and that the Manager looks for with a type assertion, so an implementation
// of these five methods keeps compiling and keeps its behaviour.
type Backend interface {
	Stage(context.Context, *PrivateEpoch) error
	Publish(context.Context, PublicEpoch) error
	Discard(context.Context, ake.SignedPreKeyID) error
	Retire(context.Context, ake.SignedPreKeyID) error
	Replenish(context.Context, *PrivateReplenishment) error
}

// PrivateEpoch is the complete secret state passed to Backend.Stage. When
// Stage returns, the private parts it was handed with are zeroed, also
// where the backend replaced a slice of the value: SignedPreKeyPrivate, and
// the X25519Private and the bytes of the MLKEMSeed of each one-time
// prekey. A Backend that retains them makes its own copy first: a copy of
// the struct shares the one-time prekeys, and each MLKEMSeed, with the
// value, and those are zeroed with it. The public parts,
// SignedPreKeySignature and each Record with its Signature among them, are
// left as they are.
//
// The value holds the private half of every one-time prekey of the epoch,
// so a Backend does not keep it whole for the life of the epoch. When a
// one-time prekey is consumed, returned by the TakeAndTombstone of the
// ake.OneTimePreKeyStore or tombstoned without being returned, as Retire
// does for the keys of the epoch it ends, its X25519Private and MLKEMSeed
// leave what the Backend stores in the same atomic step that records the
// tombstone, and no copy of them stays readable in a backup, replica, log
// or snapshot; where such a copy cannot be removed, it is encrypted under a
// key that is destroyed when the prekey is consumed. That is the
// requirement of ake.OneTimePreKeyStore and of SPEC.md section 16, on which
// the forward secrecy of a first message depends, and it covers every
// stored form of this value and of a PrivateReplenishment. A stored
// PrivateEpoch that still held a consumed prekey would keep it readable
// until Retire, and a Backend that restored its one-time prekeys from it
// would serve that prekey again after a restart. What a restart needs of
// an epoch is its ID, SignParams, SignedPreKeyPublic, SignedPreKeyPrivate
// and SignedPreKeySignature, which RestoreParams hands to
// ake.Identity.SignedPreKeyFromPrivate, and the one-time prekeys not
// consumed.
//
// A composite literal of PrivateEpoch must name its fields: the type begins
// with a blank field, so a field can be added to it.
type PrivateEpoch struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	ID                    ake.SignedPreKeyID
	SignParams            ake.SignParams
	SignedPreKeyPublic    ake.X25519PublicKey
	SignedPreKeyPrivate   ake.X25519PrivateKey
	SignedPreKeySignature []byte
	OneTimePreKeys        []PrivateOneTimePreKey
}

// RestoreParams returns the arguments for ake.Identity.SignedPreKeyFromPrivate
// that restore the signed prekey of e: its SignParams, SignedPreKeyPublic as
// the expected public key, SignedPreKeyPrivate, SignedPreKeySignature and ID
// as the expected identifier. The result shares no memory with e, so it
// stays valid after the manager scrubs e. It holds its own copy of the
// private X25519 scalar: the caller owns it and should clear X25519Private
// once SignedPreKeyFromPrivate has returned. The one-time prekeys of e
// restore with PrivateOneTimePreKey.RestoreParams, given e.SignParams and
// e.SignedPreKeyPublic.
//
// The receiver is a pointer so that calling the method does not itself copy
// the private scalar. A nil receiver returns the zero value, which
// SignedPreKeyFromPrivate rejects.
func (e *PrivateEpoch) RestoreParams() ake.SignedPreKeyRestoreParams {
	if e == nil {
		return ake.SignedPreKeyRestoreParams{}
	}
	return ake.SignedPreKeyRestoreParams{
		SignParams:           e.SignParams,
		ExpectedX25519Public: e.SignedPreKeyPublic,
		X25519Private:        e.SignedPreKeyPrivate,
		Signature:            bytes.Clone(e.SignedPreKeySignature),
		ExpectedID:           e.ID,
	}
}

// PrivateOneTimePreKey is one persisted hybrid one-time prekey.
//
// A composite literal of PrivateOneTimePreKey must name its fields: the type
// begins with a blank field, so a field can be added to it.
type PrivateOneTimePreKey struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	Record        ake.OneTimePreKey
	X25519Private ake.X25519PrivateKey
	MLKEMSeed     ake.MLKEMSeed
}

// RestoreParams returns the arguments for ake.Identity.OneTimePreKeyFromPrivate
// that restore k under the epoch it was staged in: params and
// signedPreKeyPublic are that epoch's PrivateEpoch.SignParams and
// SignedPreKeyPublic. The result shares no memory with k, so it stays valid
// after the manager scrubs k. It holds its own copies of the private X25519
// scalar and the ML-KEM seed: the caller owns them and should clear
// X25519Private and MLKEMSeed once OneTimePreKeyFromPrivate has returned.
//
// The receiver is a pointer so that calling the method does not itself copy
// the private scalar. A nil receiver returns the zero value, which
// OneTimePreKeyFromPrivate rejects.
func (k *PrivateOneTimePreKey) RestoreParams(params ake.SignParams, signedPreKeyPublic ake.X25519PublicKey) ake.OneTimePreKeyRestoreParams {
	if k == nil {
		return ake.OneTimePreKeyRestoreParams{}
	}
	return ake.OneTimePreKeyRestoreParams{
		SignParams:           params,
		SignedPreKeyPublic:   signedPreKeyPublic,
		ID:                   k.Record.ID,
		ExpectedX25519Public: k.Record.X25519,
		ExpectedMLKEMPublic:  k.Record.MLKEM,
		X25519Private:        k.X25519Private,
		MLKEMSeed:            bytes.Clone(k.MLKEMSeed),
		Signature:            bytes.Clone(k.Record.Signature),
	}
}

// PrivateReplenishment is one atomic append to the current epoch. When
// Backend.Replenish returns, the private parts it was handed with are
// zeroed, also where the backend replaced a slice of the value: the
// X25519Private and the bytes of the MLKEMSeed of each one-time prekey. A
// backend that retains them makes its own copy first, as for a
// PrivateEpoch. The public parts, each Record with its Signature, are left
// as they are.
//
// A PrivateReplenishment does not carry what restoring its one-time prekeys
// also needs: PrivateOneTimePreKey.RestoreParams takes the SignParams and
// the SignedPreKeyPublic of the epoch EpochID names, which a backend reads
// from the PrivateEpoch it stored for that epoch.
//
// A composite literal of PrivateReplenishment must name its fields: the type
// begins with a blank field, so a field can be added to it.
type PrivateReplenishment struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	EpochID ake.SignedPreKeyID
	// BatchID is the stable content-derived identity of this exact batch. A
	// backend records completed IDs to make retries idempotent even after an
	// individual key from the batch has been consumed.
	BatchID        BatchID
	OneTimePreKeys []PrivateOneTimePreKey
}

// PublicEpoch is the public state installed by Backend.Publish. Its slices
// are independent copies owned by the receiver of the call.
//
// A composite literal of PublicEpoch must name its fields: the type begins
// with a blank field, so a field can be added to it.
type PublicEpoch struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	ID             ake.SignedPreKeyID
	Bundle         ake.Bundle
	OneTimePreKeys []ake.OneTimePreKey
}

type epoch struct {
	spk         *ake.SignedPreKeyPair
	refs        int
	retiring    bool
	retireRetry bool
	retired     bool
}

// managerBackend is the Backend a Manager calls, held two pointers deep:
// the Manager points to this struct, and this struct to the box that holds
// the Backend. A Backend that is not a pointer, such as a struct or a map
// that keeps the private epochs it is given, would otherwise be printed
// whole by fmt when it reaches the Manager through a field that is not
// exported, where it calls no Format. fmt follows one pointer there, and
// for a Manager held by value that is the Manager's pointer to this
// struct; through the second pointer it prints an address.
type managerBackend struct{ *backendBox }

// backendBox holds the Backend of a managerBackend.
type backendBox struct{ Backend }

// newManagerBackend returns the managerBackend that calls b.
func newManagerBackend(b Backend) *managerBackend { return &managerBackend{&backendBox{b}} }

// Manager coordinates a single identity's signed-prekey epochs. The initial
// signed prekey NewManager adopts, and the epochs RestoreManager adopts, are
// the Manager's to scrub, and the caller must not zero them. The Identity
// stays the caller's: it must not be zeroed before Close has succeeded, and
// the caller zeroes it after that. Callers select a live private epoch only
// through WithSignedPreKey, so retirement cannot race a handshake.
//
// Its methods are safe for concurrent calls. A Manager holds its lock only
// to read and change its own state, and never while it calls code of the
// caller's: the Backend and the methods of the errors it returns, the
// callback of WithSignedPreKey, the clock of WithClock or the Err method of
// a context. A Rotation and a Replenishment
// do the same with theirs. So a slow backend delays no handshake, and such
// code that reads the Manager, or that panics, leaves it usable.
// An operation that would conflict with one in progress is refused with an
// error (ErrRotationPending, ErrReplenishmentPending, ErrBusy or
// ErrEpochInUse) and does not wait.
//
// A Manager must not be copied; use the *Manager that NewManager or
// RestoreManager returns. A copy, which go vet's copylocks check reports,
// shares the original's epochs under a lock of its own, so it is refused
// whatever state the original was in when it was copied: PrepareRotation,
// PrepareReplenishment, WithSignedPreKey, RetirePrevious and Close on it
// return ErrInvalidState for arguments that pass the checks returning
// ake.ErrUsage, and CurrentID, PreviousID, PendingRotation and
// PendingReplenishment return zero values, before any of them takes a lock
// or reads or changes the epochs, the backend or the clock. Close on a copy
// scrubs nothing: the original is unaffected and serves as before.
//
// The zero value is invalid: its accessors return zero ids and every
// operation returns ake.ErrUsage rather than panicking.
type Manager struct {
	mu sync.Mutex
	// self is the address NewManager or RestoreManager gave the Manager. A
	// copy holds the original's address in it, which is not its own.
	self          *Manager
	identity      *ake.Identity
	backend       *managerBackend
	current       *epoch
	previous      *epoch
	pending       *Rotation
	preparing     bool
	replenishment *Replenishment
	replenishing  bool
	active        int
	// timestampFloor survives an empty current epoch. Every newly prepared
	// epoch must be strictly newer, preventing a restored backend from
	// republishing an older generation after its live keys have been removed.
	timestampFloor time.Time
	// signingContext and partyID are the Context and PartyID of the
	// RestoreState, empty when it named none. While no epoch is current,
	// PrepareRotation refuses a candidate signed for another context or party
	// when they are set; a current epoch's own params decide otherwise.
	signingContext string
	partyID        string
	closed         bool
	now            func() time.Time
	// prepareStarted is a hook for this package's tests and is nil otherwise.
	// When set, PrepareRotation calls it once it has marked a preparation in
	// progress and released the lock, before it generates any key, so a test
	// can hold a PrepareRotation at that point and observe the Manager from
	// another goroutine without polling.
	prepareStarted func()
	// prepareGenerated is a hook for this package's tests and is nil
	// otherwise. When set, PrepareRotation calls it with the one-time prekeys
	// it has just generated, before it builds the bundle, so a test can make
	// a later step fail and examine the pairs PrepareRotation then gives up.
	prepareGenerated func([]*ake.OneTimePreKeyPair)
	// replenishmentStarted is a hook for this package's tests and is nil
	// otherwise. When set, PrepareReplenishment calls it once it has marked
	// a replenishment in progress and released the lock, before it generates
	// any key, so a test can hold it at that point.
	replenishmentStarted func()
	// retireFailed is a hook for this package's tests and is nil otherwise.
	// When set, RetirePrevious calls it after Backend.Retire returned an
	// error, once it has released the lock and before it returns, so a test
	// can begin another retirement at that point.
	retireFailed func()
}

// RestoreState is the published state reconstructed by a Backend at startup.
// Current and Previous are adopted on a successful RestoreManager call. The
// caller retains ownership on error. PublishedID is the epoch currently served
// by the backend's public directory and must equal Current.ID().
// TimestampFloor is the newest durably published epoch timestamp known to the
// backend. It must survive even when Current is nil, and PrepareRotation
// requires every later epoch to be strictly newer. RestoreManager rejects a
// floor or current epoch more than MaxEpochFutureSkew ahead of the Manager's
// clock.
//
// A Current whose timestamp is before TimestampFloor is a rolled-back epoch,
// as a backup older than the floor gives: RestoreManager refuses it with an
// error matching ErrRestoreState and ErrEpochRollback, "current epoch
// predates timestamp floor". The backend then retires that epoch, removes
// its records from the directory and restores with no Current and the same
// floor, Context and PartyID; PrepareRotation with a timestamp at or before
// the floor returns ErrEpochRollback. The floor is kept with the tombstones,
// where a restore merges and does not replace: a floor that went back with
// the epochs is accepted, and the epoch with it.
//
// Context and PartyID are the signing context and the party identifier of
// the epochs the backend published, kept beside the floor. They are
// optional, and are given together or not at all. RestoreManager refuses,
// with an error matching ErrRestoreState, one given without the other, a
// value that ake.Identity.NewSignedPreKey would refuse, and a Current signed
// for another context or party. A Manager restored with them and without a
// Current refuses an epoch signed for another context or party with
// ErrEpochRollback, as PrepareRotation states, as one with a current epoch
// does. A RestoreState that holds the floor without them restores a Manager
// that, until an epoch is current, signs one for any context and party, as
// one that NewManager built with a nil initial does.
//
// The backend must resolve any interrupted unpublished candidate before
// calling RestoreManager: either finish its idempotent publication and present
// it as Current, or discard it. RestoreManager never guesses whether an
// earlier Publish committed.
//
// A RestoreState holds live key pairs and is not itself a value to store:
// encoding/gob refuses it, and RestoreManager refuses what encoding/json
// reads back from one that holds a key pair. A backend stores PublishedID,
// TimestampFloor, Context and PartyID and, of the PrivateEpoch of each epoch
// it was handed in Stage, the signed prekey and the one-time prekeys that
// are not consumed: the private half of a one-time prekey leaves the stored
// value when the prekey is consumed, as PrivateEpoch states. It rebuilds
// Current and Previous from the signed prekeys with
// ake.Identity.SignedPreKeyFromPrivate.
type RestoreState struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	Current        *ake.SignedPreKeyPair
	Previous       *ake.SignedPreKeyPair
	PublishedID    ake.SignedPreKeyID
	TimestampFloor time.Time
	Context        string
	PartyID        string
}

// ManagerOption changes how NewManager and RestoreManager build a Manager.
type ManagerOption func(*managerOptions)

type managerOptions struct {
	now func() time.Time
}

// WithClock makes the Manager read the time from now and not from the system
// clock. A nil now means the system clock, as does leaving the option out.
//
// The Manager reads its clock for one purpose: to refuse a signed-prekey
// timestamp more than MaxEpochFutureSkew ahead of it, in PrepareRotation and
// in restored state. It never reads it to order epochs; the timestamp floor
// does that, and the floor comes from the timestamps the caller signs. now
// is called from the goroutine that calls NewManager, RestoreManager or
// PrepareRotation, and never while the Manager holds its lock: a now that
// panics leaves the Manager as it was, and the panic reaches that caller.
//
// The warning about forward jumps holds for any clock: a timestamp accepted
// while the clock ran ahead advances the durable floor, and correcting the
// clock afterwards does not lower it. A clock supplied here that can be set,
// as a test's can, is the caller's to keep from running ahead of the
// timestamps it means to sign later.
func WithClock(now func() time.Time) ManagerOption {
	return func(o *managerOptions) { o.now = now }
}

func managerClock(options []ManagerOption) func() time.Time {
	var o managerOptions
	for _, option := range options {
		if option != nil {
			option(&o)
		}
	}
	if o.now == nil {
		return time.Now
	}
	return o.now
}

// NewManager constructs a manager. initial may be nil for first publication.
// A non-nil initial is adopted by the manager and must already be durably
// installed by backend; NewManager validates that it belongs to identity.
//
// The errors are those of RestoreManager for a state that holds initial as
// its current epoch and names it as the published one: among them an error
// matching ake.ErrUsage for an initial that no constructor returned, and
// ake.ErrZeroed, in an error that does not match ErrRestoreState, for an
// identity that holds no key. An initial that was scrubbed with Zero keeps
// its timestamp: one more than MaxEpochFutureSkew ahead of the clock returns
// an error matching ErrRestoreState and ErrEpochFuture and not
// ake.ErrZeroed, and any other scrubbed initial returns ake.ErrZeroed in an
// error that does not match ErrRestoreState.
//
// An initial that identity did not sign is the caller's mistake, as it is
// for ake.NewBundle, and not restored state: NewManager returns an error
// matching ake.ErrUsage for it, which matches neither ErrRestoreState nor
// ake.ErrInvalidSignature. That check follows only those of the arguments,
// a nil or unconstructed one and an identity that holds no key, so the
// error is the same whatever else is wrong with such an initial, a
// scrubbed one or one too far ahead of the clock included; the sentences
// above are about an initial that identity signed.
func NewManager(identity *ake.Identity, backend Backend, initial *ake.SignedPreKeyPair, options ...ManagerOption) (*Manager, error) {
	state := RestoreState{Current: initial}
	if initial != nil {
		state.PublishedID = initial.ID()
	}
	return restoreManager(identity, backend, state, managerClock(options), true)
}

// RestoreManager validates and adopts a backend's published current and
// optional grace signed-prekey epochs. Both keys must belong to identity and
// use the same context and party, those of the state when it gives them;
// Previous must strictly predate Current.
//
// RestoreManager returns an error matching ake.ErrUsage for a nil identity
// or backend and for a Current or Previous that no constructor returned,
// which is the caller's mistake and not a state a backend restored. It
// returns ake.ErrZeroed for an identity that holds no key, one that was
// scrubbed or that no constructor returned, also when the state holds no
// epoch: a Manager is not built around an identity that cannot sign.
//
// A Current or a Previous that a constructor returned and that was then
// scrubbed with Zero keeps its identifier and its timestamp. Three checks
// alone run before the key of Current is used: that the Context and
// PartyID of the state, when it gives either, are given together and are
// ones ake.Identity.NewSignedPreKey takes, that PublishedID names Current,
// and that the timestamp of Current is not more than MaxEpochFutureSkew
// ahead of the clock. A scrubbed Current in a state that fails the first or
// the second returns an error matching ErrRestoreState and not
// ake.ErrZeroed, and one that fails the third an error matching
// ErrRestoreState and ErrEpochFuture and not ake.ErrZeroed. The check of
// Current against TimestampFloor, the check of its context and party
// against those of the state, and the checks of Previous, run after the
// key they compare is used, so any other scrubbed Current, one older than
// TimestampFloor among them, and a scrubbed Previous beside a Current that
// passed its checks, return an error that matches ake.ErrZeroed, names the
// epoch and does not match ErrRestoreState: a key the process scrubbed is
// not a state a backend restored.
//
// Every other refusal matches ErrRestoreState. Three causes also match an
// error of their own: a timestamp floor or a Current more than
// MaxEpochFutureSkew ahead of the clock matches ErrEpochFuture, a Current
// older than TimestampFloor, a rolled-back epoch as RestoreState describes,
// matches ErrEpochRollback, and a Current or Previous that another identity
// signed matches ake.ErrInvalidSignature. Check ErrEpochFuture first: there
// the clock may be at fault and not the stored state, which is to be kept
// as it is while the clock is corrected. Then ErrEpochRollback, whose
// repair RestoreState describes; any other error matching ErrRestoreState
// is state inconsistent with the identity or with itself.
func RestoreManager(identity *ake.Identity, backend Backend, state RestoreState, options ...ManagerOption) (*Manager, error) {
	return restoreManager(identity, backend, state, managerClock(options), false)
}

// restoreManager builds the Manager of RestoreManager and NewManager, with
// the clock their options give. initial is true for the state NewManager
// builds around its initial signed prekey, which is the caller's input and
// not a state a backend restored.
func restoreManager(identity *ake.Identity, backend Backend, state RestoreState, nowFn func() time.Time, initial bool) (*Manager, error) {
	if identity == nil || backend == nil {
		return nil, fmt.Errorf("%w: identity and backend are required", ake.ErrUsage)
	}
	if nowFn == nil {
		return nil, fmt.Errorf("%w: clock is required", ake.ErrUsage)
	}
	// An identity that was scrubbed, or that no constructor returned, has no
	// public key. With an epoch to restore, ake.NewBundle would refuse it
	// below; it is refused here so that a state without an epoch does not
	// yield a Manager that fails at its first PrepareRotation.
	if identity.Public() == (ake.PublicIdentity{}) {
		return nil, fmt.Errorf("%w: identity holds no key", ake.ErrZeroed)
	}
	// A signed prekey that no constructor returned has no identifier. It is
	// the caller's mistake, like a nil identity, and is reported before the
	// comparisons below can mistake it for inconsistent restored state.
	for _, spk := range []*ake.SignedPreKeyPair{state.Current, state.Previous} {
		if spk != nil && spk.ID() == (ake.SignedPreKeyID{}) {
			return nil, fmt.Errorf("%w: signed prekey that no constructor returned", ake.ErrUsage)
		}
	}
	// The initial of NewManager that another identity signed is the
	// caller's mistake too, and is reported before any check of the state,
	// whatever else is wrong with it.
	if initial && state.Current != nil && signedByAnother(identity, state.Current) {
		return nil, fmt.Errorf("%w: initial signed prekey was signed by another identity", ake.ErrUsage)
	}
	floor := canonicalTimestamp(state.TimestampFloor)
	now := canonicalTimestamp(nowFn())
	if timestampTooFarAhead(floor, now) {
		return nil, restoreFutureError(fmt.Sprintf("timestamp floor %s is after %s", floor, now.Add(MaxEpochFutureSkew)))
	}
	if err := storedIdentifiersError(state); err != nil {
		return nil, err
	}
	if state.Current == nil {
		if state.Previous != nil || state.PublishedID != (ake.SignedPreKeyID{}) {
			return nil, fmt.Errorf("%w: previous or published id without current epoch", ErrRestoreState)
		}
		m := &Manager{
			identity: identity, backend: newManagerBackend(backend), timestampFloor: floor,
			signingContext: state.Context, partyID: state.PartyID, now: nowFn,
		}
		m.self = m
		return m, nil
	}
	if state.PublishedID == (ake.SignedPreKeyID{}) || state.PublishedID != state.Current.ID() {
		return nil, fmt.Errorf("%w: published id does not name current epoch", ErrRestoreState)
	}
	currentTimestamp := canonicalTimestamp(state.Current.Params().Timestamp)
	if timestampTooFarAhead(currentTimestamp, now) {
		return nil, restoreFutureError(fmt.Sprintf("current epoch timestamp %s is after %s", currentTimestamp, now.Add(MaxEpochFutureSkew)))
	}
	if _, err := ake.NewBundle(identity, state.Current); err != nil {
		return nil, restoredKeyError(identity, state.Current, "current", err)
	}
	if !floor.IsZero() && timestampBefore(currentTimestamp, floor) {
		return nil, restoreRollbackError("current epoch predates timestamp floor")
	}
	if identifiersDiffer(state.Context, state.PartyID, state.Current.Params()) {
		return nil, fmt.Errorf("%w: current epoch's context or party differs from the stored ones", ErrRestoreState)
	}
	if floor.IsZero() || timestampBefore(floor, currentTimestamp) {
		floor = currentTimestamp
	}
	m := &Manager{identity: identity, backend: newManagerBackend(backend), timestampFloor: floor, now: nowFn}
	m.self = m
	m.current = &epoch{spk: state.Current}
	if state.Previous != nil {
		if _, err := ake.NewBundle(identity, state.Previous); err != nil {
			return nil, restoredKeyError(identity, state.Previous, "previous", err)
		}
		currentParams := state.Current.Params()
		previousParams := state.Previous.Params()
		if previousParams.Context != currentParams.Context || previousParams.PartyID != currentParams.PartyID {
			return nil, fmt.Errorf("%w: current and previous context or party differ", ErrRestoreState)
		}
		if state.Previous.ID() == state.Current.ID() || !timestampBefore(previousParams.Timestamp, currentParams.Timestamp) {
			return nil, fmt.Errorf("%w: previous epoch does not strictly predate current", ErrRestoreState)
		}
		m.previous = &epoch{spk: state.Previous}
	}
	return m, nil
}

// PrepareRotation generates a candidate epoch and its one-time prekeys. The
// timestamp is canonicalized by ake to a whole UTC second. The context and
// party must be those of the current epoch, and the timestamp must strictly
// follow its timestamp. While no epoch is current the timestamp must
// strictly follow the timestamp floor, and the context and party must be the
// Context and PartyID of the RestoreState when it gave them; a Manager that
// NewManager built with a nil initial, or that RestoreManager built from a
// state that gave neither, takes any context and party for its first epoch.
// A timestamp more than MaxEpochFutureSkew ahead of the Manager's clock is
// rejected before key generation.
//
// On success the returned Rotation is pending: the Manager keeps it, and
// PendingRotation returns it, until its Publish or Abort succeeds.
// PrepareRotation calls no Backend method.
//
// An error leaves nothing pending and the Manager as it was; the keys
// generated for the refused candidate are scrubbed. The error matches:
//
//   - ErrRotationPending while a Rotation is pending or another
//     PrepareRotation is running: finish the Rotation that PendingRotation
//     returns, then retry;
//   - ErrReplenishmentPending while a Replenishment is pending or being
//     prepared: finish the one PendingReplenishment returns, then retry;
//   - ErrGraceActive while a previous epoch is kept: call RetirePrevious,
//     then retry;
//   - ErrEpochFuture or ErrEpochRollback for a timestamp, context or party
//     the Manager refuses: retry with other params;
//   - ErrInvalidState on a copy of the Manager;
//   - ErrClosed after Close, and ake.ErrUsage for a nil or zero Manager, a
//     count that is not positive or above ake.MaxOneTimePreKeys, and params
//     that ake.Identity.NewSignedPreKey refuses: a Context or a PartyID that
//     is empty, too long or not valid UTF-8, or a Timestamp that is zero,
//     falls within the first second of the year 1 or falls outside the
//     years 1 to 9999 UTC.
//
// The count and the params are checked before the clock is read and before
// the state of the Manager, so a count and params that the list above
// answers with ake.ErrUsage return it also on a copy of the Manager, while
// a Rotation or a Replenishment is pending, while a previous epoch is kept
// and after Close, and a Timestamp outside the years 1 to 9999 UTC never
// returns ErrEpochFuture, whatever the clock reads.
//
// Any other error is one of these:
//
//   - ake.ErrZeroed for an identity that was zeroed;
//   - ake.ErrInvalidKey if X25519 key generation repeatedly produces the
//     all-zero raw encoding, which the persisted forms reserve for an erased
//     scalar;
//   - an error from a random source, as ake.Identity.NewOneTimePreKeys
//     describes: one that wraps an error of a reader assigned to
//     crypto/rand.Reader before package ake was initialised, from which
//     package ake draws each one-time prekey identifier, or one that
//     reports two equal identifiers drawn from it; and, with
//     GODEBUG=cryptocustomrand=1, one that wraps an error crypto/ecdh reports
//     from crypto/rand.Reader as that variable is at the call, from which it
//     draws the X25519 keys of the signed prekey and of the one-time prekeys.
//     crypto/ecdh uses io.ReadFull, which accepts a full final read accompanied
//     by a non-EOF error. Without that setting no key is drawn from a
//     reader: the keys come from the generator of Go's cryptographic
//     module, which does not fail;
//   - an error of the Manager's own, matching none of the errors above, if
//     its state changed while the keys were generated: the methods that
//     change that state refuse while a PrepareRotation runs, so that it does
//     not.
func (m *Manager) PrepareRotation(params ake.SignParams, oneTimePreKeys int) (*Rotation, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manager", ake.ErrUsage)
	}
	if err := checkOneTimePreKeyCount(oneTimePreKeys); err != nil {
		return nil, err
	}
	// Params that ake.Identity.NewSignedPreKey refuses are refused here, as
	// it refuses them, so that neither the state of the Manager nor the
	// check of the clock below answers the caller's mistake with an error
	// of its own.
	if fault := signParamsFault(params); fault != "" {
		return nil, fmt.Errorf("%w: %s", ake.ErrUsage, fault)
	}
	if err := m.usable(); err != nil {
		return nil, err
	}
	// The clock is the caller's code. It is read before the lock is taken,
	// so a clock that panics or blocks leaves the Manager as it was. m.now
	// is set when the Manager is built and never changed.
	var clock time.Time
	if m.now != nil {
		clock = m.now()
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	if m.identity == nil || m.backend == nil || m.now == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	if m.pending != nil || m.preparing {
		m.mu.Unlock()
		return nil, ErrRotationPending
	}
	if m.replenishment != nil || m.replenishing {
		m.mu.Unlock()
		return nil, ErrReplenishmentPending
	}
	if m.previous != nil {
		m.mu.Unlock()
		return nil, ErrGraceActive
	}
	var currentParams *ake.SignParams
	if m.current != nil {
		params := m.current.spk.Params()
		currentParams = &params
	}
	floor := m.timestampFloor
	signingContext, partyID := m.signingContext, m.partyID
	requestedTimestamp := canonicalTimestamp(params.Timestamp)
	now := canonicalTimestamp(clock)
	if timestampTooFarAhead(requestedTimestamp, now) {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: timestamp %s is after %s", ErrEpochFuture, requestedTimestamp, now.Add(MaxEpochFutureSkew))
	}
	identity := m.identity
	prepareStarted := m.prepareStarted
	prepareGenerated := m.prepareGenerated
	m.preparing = true
	m.mu.Unlock()

	var spk *ake.SignedPreKeyPair
	var otks []*ake.OneTimePreKeyPair
	installed := false
	defer func() {
		if installed {
			return
		}
		zeroPairs(otks)
		if spk != nil {
			// The candidate has not escaped on these error paths. Scrub it before
			// dropping the last reference even though callers cannot observe it.
			spk.Zero()
		}
		m.mu.Lock()
		m.preparing = false
		m.mu.Unlock()
	}()
	if prepareStarted != nil {
		prepareStarted()
	}

	spk, err := identity.NewSignedPreKey(params)
	if err != nil {
		return nil, err
	}
	if currentParams != nil {
		old := *currentParams
		fresh := spk.Params()
		if fresh.Context != old.Context || fresh.PartyID != old.PartyID {
			return nil, fmt.Errorf("%w: context and party must not change", ErrEpochRollback)
		}
		if !timestampBefore(old.Timestamp, fresh.Timestamp) {
			return nil, fmt.Errorf("%w: timestamp %s does not follow %s", ErrEpochRollback, fresh.Timestamp, old.Timestamp)
		}
	} else {
		fresh := spk.Params()
		if identifiersDiffer(signingContext, partyID, fresh) {
			return nil, fmt.Errorf("%w: context and party must not change", ErrEpochRollback)
		}
		if !floor.IsZero() && !timestampBefore(floor, fresh.Timestamp) {
			return nil, fmt.Errorf("%w: timestamp %s does not follow durable floor %s", ErrEpochRollback, fresh.Timestamp, floor)
		}
	}

	otks, err = identity.NewOneTimePreKeys(spk, oneTimePreKeys)
	if err != nil {
		return nil, err
	}
	if prepareGenerated != nil {
		prepareGenerated(otks)
	}
	bundle, err := ake.NewBundle(identity, spk)
	if err != nil {
		return nil, err
	}
	public := PublicEpoch{ID: spk.ID(), Bundle: cloneBundle(*bundle), OneTimePreKeys: make([]ake.OneTimePreKey, len(otks))}
	for i, key := range otks {
		public.OneTimePreKeys[i] = key.Public()
	}
	r := &Rotation{manager: m, spk: spk, otks: otks, public: public, state: rotationPrepared}
	r.self = r
	m.mu.Lock()
	// Close and every competing rotation operation refuse while preparing is
	// true, so ownership cannot change between the initial check and this
	// installation. Rechecking the actual state catches any future violation;
	// rechecking the flag itself would only restate this function's invariant.
	if m.closed || m.pending != nil || m.previous != nil || m.replenishment != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("ake/prekey: rotation ownership invariant changed")
	}
	m.pending = r
	m.preparing = false
	m.mu.Unlock()
	installed = true
	return r, nil
}

// PrepareReplenishment generates additional one-time prekeys for the current
// signed-prekey epoch. Commit must atomically persist their private halves and
// publish their signed public records through Backend.Replenish. At most one
// replenishment or rotation may be pending.
//
// On success the returned Replenishment is pending: the Manager keeps it, and
// PendingReplenishment returns it, until its Commit or Abort succeeds. A
// Commit that failed is retried on that same value, not on a newly prepared
// one. PrepareReplenishment calls no Backend method.
//
// An error leaves nothing pending and the Manager as it was; the keys
// generated for the refused batch are scrubbed. The error matches:
//
//   - ErrRotationPending while a Rotation is pending or being prepared:
//     finish the one PendingRotation returns, then retry;
//   - ErrReplenishmentPending while a Replenishment is pending or another
//     PrepareReplenishment is running: finish the one PendingReplenishment
//     returns, then retry;
//   - ErrBusy while RetirePrevious is running: retry when it has returned;
//   - ErrEpochUnavailable before the first publication: publish an epoch
//     first;
//   - ErrInvalidState on a copy of the Manager;
//   - ErrClosed after Close, and ake.ErrUsage for a nil or zero Manager or a
//     count that is not positive or is above ake.MaxOneTimePreKeys.
//
// Any other error is one of these:
//
//   - ake.ErrZeroed for an identity or a current signed prekey that was
//     zeroed;
//   - ake.ErrInvalidKey if X25519 key generation repeatedly produces the
//     all-zero raw encoding, which the persisted forms reserve for an erased
//     scalar;
//   - an error from a random source, as ake.Identity.NewOneTimePreKeys
//     describes: one that wraps an error of a reader assigned to
//     crypto/rand.Reader before package ake was initialised, from which
//     package ake draws each one-time prekey identifier, or one that
//     reports two equal identifiers drawn from it; and, with
//     GODEBUG=cryptocustomrand=1, one that wraps an error crypto/ecdh reports
//     from crypto/rand.Reader as that variable is at the call, from which it
//     draws the X25519 keys of the one-time prekeys. crypto/ecdh uses
//     io.ReadFull, which accepts a full final read accompanied by a non-EOF
//     error. Without that setting no key is drawn from a reader: the keys come
//     from the generator of Go's cryptographic module, which does not fail;
//   - an error of the Manager's own, matching none of the errors above, if
//     its state changed while the keys were generated: the methods that
//     change that state refuse while a PrepareReplenishment runs, so that it
//     does not.
func (m *Manager) PrepareReplenishment(oneTimePreKeys int) (*Replenishment, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manager", ake.ErrUsage)
	}
	if err := checkOneTimePreKeyCount(oneTimePreKeys); err != nil {
		return nil, err
	}
	if err := m.usable(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	if m.identity == nil || m.backend == nil || m.now == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	if m.pending != nil || m.preparing {
		m.mu.Unlock()
		return nil, ErrRotationPending
	}
	if m.replenishment != nil || m.replenishing {
		m.mu.Unlock()
		return nil, ErrReplenishmentPending
	}
	if m.current == nil {
		m.mu.Unlock()
		return nil, ErrEpochUnavailable
	}
	if m.previous != nil && m.previous.retiring {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	identity := m.identity
	current := m.current
	replenishmentStarted := m.replenishmentStarted
	m.replenishing = true
	m.mu.Unlock()

	var keys []*ake.OneTimePreKeyPair
	installed := false
	defer func() {
		if installed {
			return
		}
		zeroPairs(keys)
		m.mu.Lock()
		m.replenishing = false
		m.mu.Unlock()
	}()
	if replenishmentStarted != nil {
		replenishmentStarted()
	}
	keys, err := identity.NewOneTimePreKeys(current.spk, oneTimePreKeys)
	if err != nil {
		return nil, err
	}
	public := make([]ake.OneTimePreKey, len(keys))
	for i, key := range keys {
		public[i] = key.Public()
	}
	r := &Replenishment{
		manager: m,
		epochID: current.spk.ID(),
		batchID: replenishmentBatchID(current.spk.ID(), public),
		keys:    keys,
		public:  public,
		state:   replenishmentPrepared,
	}
	r.self = r
	m.mu.Lock()
	if m.closed || m.current != current || m.pending != nil || m.replenishment != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("ake/prekey: replenishment ownership invariant changed")
	}
	m.replenishment = r
	m.replenishing = false
	m.mu.Unlock()
	installed = true
	return r, nil
}

// requireContext refuses a nil context. The context of an operation goes to
// the Backend unchanged, and a backend is entitled to use it without
// checking, so every operation that takes one calls this before it reads or
// changes any state.
func requireContext(ctx context.Context) error {
	if ctx == nil {
		return fmt.Errorf("%w: context required", ake.ErrUsage)
	}
	return nil
}

// checkOneTimePreKeyCount refuses a count of one-time prekeys that
// PrepareRotation and PrepareReplenishment do not generate, with a text that
// states the counts they do.
func checkOneTimePreKeyCount(n int) error {
	if n < 1 || n > ake.MaxOneTimePreKeys {
		return fmt.Errorf("%w: one-time-prekey count %d is outside 1 to %d", ake.ErrUsage, n, ake.MaxOneTimePreKeys)
	}
	return nil
}

const (
	// firstSecondOfYear1 is the Unix second of 0001-01-01T00:00:00Z, the
	// second of the zero time.
	firstSecondOfYear1 = -62135596800
	// lastSecondOfYear9999 is the Unix second of 9999-12-31T23:59:59Z.
	lastSecondOfYear9999 = 253402300799
)

func canonicalTimestamp(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	return time.Unix(t.Unix(), 0).UTC()
}

// timestampBefore reports whether a is an earlier epoch timestamp than b.
//
// Epoch timestamps are ordered by their Unix seconds, the number a bundle
// carries on the wire, and never as time.Time values. time.Unix wraps for
// seconds near the end of the int64 range, and the time.Time of such a
// number orders before every real time, so a comparison of time.Time values
// would take a timestamp from the far future for one from the far past.
func timestampBefore(a, b time.Time) bool {
	return a.Unix() < b.Unix()
}

// timestampTooFarAhead reports whether timestamp is more than
// MaxEpochFutureSkew after now, by their Unix seconds. The zero time is no
// timestamp and is never ahead.
func timestampTooFarAhead(timestamp, now time.Time) bool {
	if timestamp.IsZero() {
		return false
	}
	seconds, clock := timestamp.Unix(), now.Unix()
	// The difference of two int64 values is taken unsigned, where it cannot
	// overflow once the order is known.
	return seconds > clock && uint64(seconds)-uint64(clock) > uint64(MaxEpochFutureSkew/time.Second)
}

// usable refuses the zero value with ake.ErrUsage and a copy with
// ErrInvalidState. It takes no lock, because a copy's lock is the one
// copied with it and may stay held for ever; self is set when NewManager or
// RestoreManager builds the Manager and never changes.
func (m *Manager) usable() error {
	if m.self == m {
		return nil
	}
	if m.self == nil {
		return fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	return fmt.Errorf("%w: copied manager", ErrInvalidState)
}

// CurrentID returns the active signed-prekey ID, or its invalid zero value
// before the first publication and on a copy of the Manager.
func (m *Manager) CurrentID() ake.SignedPreKeyID {
	if m == nil || m.self != m {
		return ake.SignedPreKeyID{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == nil {
		return ake.SignedPreKeyID{}
	}
	return m.current.spk.ID()
}

// PreviousID returns the grace signed-prekey ID, or its invalid zero value
// when there is none and on a copy of the Manager.
func (m *Manager) PreviousID() ake.SignedPreKeyID {
	if m == nil || m.self != m {
		return ake.SignedPreKeyID{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.previous == nil {
		return ake.SignedPreKeyID{}
	}
	return m.previous.spk.ID()
}

// PendingRotation returns the Rotation that PrepareRotation returned and
// that has neither been published nor aborted, or nil when there is none. It
// is the same value PrepareRotation returned, so a caller that did not keep
// it, for example because it returned on a failed Publish, continues from
// here: the methods of Rotation say which call is valid in each state. The
// result is nil while a PrepareRotation is still running, although
// PrepareRotation and Close already return ErrRotationPending then, and nil
// on a nil, zero, copied or closed Manager.
//
// A Rotation stays pending for as long as its Publish or Abort has not
// succeeded, however often either failed. A Rotation this does not return
// is finished: its Stage, Publish and Abort return ErrInvalidState.
//
// A Rotation does not report how far it has come; a caller that does not
// know finds out by calling its methods in order, because a call that is not
// valid returns ErrInvalidState and changes nothing. To carry the rotation
// through, call Stage first. Nil means it had not been staged and is staged
// from here on. An error of the backend means the Rotation does not count it
// as staged, though the backend may hold the private epoch all the same;
// Stage again or Abort. ErrInvalidState means that a Stage succeeded earlier or
// that an Abort was accepted. In the first and the last case call Publish
// next. Nil means the epoch is published and the Rotation finished. An
// error of the backend leaves it pending: Publish again until it returns
// nil, and where the error matches ErrNotPublished, Abort is allowed too
// unless an earlier Publish failed in another way, which an Abort that
// returns ErrInvalidState reports. ErrInvalidState from Publish, after
// ErrInvalidState from Stage, means that an Abort was accepted and its
// Backend.Discard failed: call Abort until it returns nil. ErrInvalidState
// from that Abort means that the Rotation is finished, by a Publish or an
// Abort that succeeded on another goroutine, and PendingRotation does not
// return it. To give the rotation up instead, call Abort first: nil means
// it is finished, an error of the backend means Abort again until it
// returns nil, and ErrInvalidState means that a Publish may have committed,
// so the Rotation is resolved by Publish alone, repeated until it returns
// nil; ErrInvalidState from that Publish means, again, that the Rotation is
// finished. ErrBusy from any of them means another call on the Rotation is
// running; wait for it and start over.
func (m *Manager) PendingRotation() *Rotation {
	if m == nil || m.self != m {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending
}

// PendingReplenishment returns the Replenishment that PrepareReplenishment
// returned and that has neither been committed nor aborted, or nil when there
// is none. It is the same value PrepareReplenishment returned, so a caller
// that did not keep it, for example because it returned on a failed Commit,
// continues from here with Commit or Abort. The result is nil while a
// PrepareReplenishment is still running, although the Manager already
// returns ErrReplenishmentPending then, and nil on a nil, zero, copied or
// closed Manager.
func (m *Manager) PendingReplenishment() *Replenishment {
	if m == nil || m.self != m {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.replenishment
}

// WithSignedPreKey selects current or grace private state by ID. It keeps the
// epoch alive until use returns and never invokes use while holding a manager
// lock. The pair handed to use is the Manager's own, not a copy: the
// callback must not retain the pointer and must not call Zero on the pair.
// A pair zeroed there stays zeroed in the Manager until the Manager is
// restored from its backend, which holds the key as it was staged. Until
// then every later handshake that names its epoch fails, ake.Accept
// returning ake.ErrZeroed, and PrepareReplenishment returns ake.ErrZeroed
// while that epoch is current, since the one-time prekeys it makes are bound
// to that pair. Handshakes that name another epoch the Manager serves, the
// grace epoch or one a rotation publishes, are not affected, nor is a
// replenishment once a rotation has published another epoch.
//
// This is how a responder picks the signed prekey for ake.Accept: pass the
// received message's SignedPreKeyID and call Accept inside use. During the
// grace period after a rotation, messages naming the previous epoch and
// messages naming the current one both arrive, and each must be accepted
// with the key it names; Accept with the other key fails with
// ake.ErrAuthentication. It returns ErrEpochUnavailable when id names neither
// epoch, or names the previous one once RetirePrevious has begun. The peer
// chose that id, so answer it as an authentication failure and do not tell
// it which case occurred.
//
// WithSignedPreKey also returns ErrClosed after Close, an error matching
// ErrInvalidState on a copy of the Manager, and an error matching
// ake.ErrUsage for a nil or zero Manager, a nil use and the zero id; use is
// not called in any of these cases. Any other error is the one use returned.
func (m *Manager) WithSignedPreKey(id ake.SignedPreKeyID, use func(*ake.SignedPreKeyPair) error) error {
	if m == nil || use == nil || id == (ake.SignedPreKeyID{}) {
		return fmt.Errorf("%w: manager, epoch id and callback are required", ake.ErrUsage)
	}
	if err := m.usable(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	if m.identity == nil || m.backend == nil || m.now == nil {
		m.mu.Unlock()
		return fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	e := m.findLocked(id)
	if e == nil || e.retiring || e.retireRetry {
		m.mu.Unlock()
		return ErrEpochUnavailable
	}
	e.refs++
	m.active++
	m.mu.Unlock()

	defer func() {
		var dispose *ake.SignedPreKeyPair
		m.mu.Lock()
		e.refs--
		m.active--
		if e.retired && e.refs == 0 {
			dispose = e.spk
			e.spk = nil
		}
		m.mu.Unlock()
		if dispose != nil {
			dispose.Zero()
		}
	}()
	return use(e.spk)
}

// RetirePrevious ends the grace window. It first refuses new callbacks, then
// asks the backend to stop new reservations and tombstone every remaining OTK
// in that epoch. A callback already using the signed prekey does not delay the
// cutoff: it may finish with an OTK it already consumed, while a later OTK
// operation fails closed at the backend. Its signed-prekey copy stays live
// until that callback returns and is then scrubbed. A failed or abnormal
// backend call is ambiguous, so grace admission stays closed and only another
// idempotent retirement attempt can resolve it.
//
// On success PreviousID returns the zero id and PrepareRotation is free to
// proceed. RetirePrevious calls Backend.Retire and no other Backend method.
//
// An error that the Manager itself returns means the backend was not called
// and nothing changed: the grace epoch is as available to WithSignedPreKey
// as it was. The error matches:
//
//   - ErrEpochUnavailable when no previous epoch is kept: there is nothing
//     to retire, and PrepareRotation does not need it;
//   - ErrReplenishmentPending while a Replenishment is pending or being
//     prepared: finish the one PendingReplenishment returns, then retry;
//   - ErrBusy while another RetirePrevious is running: retry when it has
//     returned;
//   - ErrInvalidState on a copy of the Manager;
//   - ErrClosed after Close, and ake.ErrUsage for a nil or zero Manager or a
//     nil ctx.
//
// Any other error is the one Backend.Retire returned, as it is, a cancelled
// or expired context that the backend reports included. The retirement may
// have committed, so the previous epoch stays closed: WithSignedPreKey
// returns ErrEpochUnavailable for it, PreviousID still names it,
// PrepareRotation still returns ErrGraceActive, and the only call that
// resolves it is RetirePrevious again, repeated until it returns nil. A
// Backend.Retire that panics leaves the same state. Close is not held back
// by it.
//
// A nil ctx returns an error matching ake.ErrUsage before anything else
// happens: the backend is not called, the grace epoch stays available to
// WithSignedPreKey, and a retirement that failed earlier is as it was.
//
// A ctx that is already done, once none of the Manager's errors above
// applies, returns ctx.Err() as it is with the same guarantee: the backend
// is not called and nothing changes. The error does not tell this case from
// a backend that reported the context after it was called, so a caller
// retries RetirePrevious with a live context in both.
func (m *Manager) RetirePrevious(ctx context.Context) error {
	if m == nil {
		return fmt.Errorf("%w: nil manager", ake.ErrUsage)
	}
	if err := requireContext(ctx); err != nil {
		return err
	}
	if err := m.usable(); err != nil {
		return err
	}
	// The context is the caller's code: it is read before the lock is taken.
	ctxErr := ctx.Err()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrClosed
	}
	if m.identity == nil || m.backend == nil || m.now == nil {
		m.mu.Unlock()
		return fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	e := m.previous
	if e == nil {
		m.mu.Unlock()
		return ErrEpochUnavailable
	}
	if m.replenishment != nil || m.replenishing {
		m.mu.Unlock()
		return ErrReplenishmentPending
	}
	if e.retiring {
		m.mu.Unlock()
		return ErrBusy
	}
	// A backend may ignore its context. One that is already done is answered
	// here, while the grace epoch is still untouched.
	if ctxErr != nil {
		m.mu.Unlock()
		return ctxErr
	}
	e.retiring = true
	id := e.spk.ID()
	retireFailed := m.retireFailed
	m.mu.Unlock()

	// The deferred function marks the retry for a Backend.Retire that
	// panicked. Every return sets finished under the lock: once the lock is
	// released, another RetirePrevious may own the retirement, and a cleanup
	// run then would clear that call's mark.
	finished := false
	defer func() {
		if finished {
			return
		}
		m.mu.Lock()
		if m.previous == e {
			e.retiring = false
			e.retireRetry = true
		}
		m.mu.Unlock()
	}()
	err := m.backend.Retire(ctx, id)

	var dispose *ake.SignedPreKeyPair
	m.mu.Lock()
	if err != nil {
		e.retiring = false
		e.retireRetry = true
		finished = true
		m.mu.Unlock()
		if retireFailed != nil {
			retireFailed()
		}
		return err
	}
	if m.previous != e {
		m.mu.Unlock()
		panic("ake/prekey: previous epoch changed during retirement")
	}
	m.previous = nil
	e.retired = true
	if e.refs == 0 {
		dispose = e.spk
		e.spk = nil
	}
	finished = true
	m.mu.Unlock()
	if dispose != nil {
		dispose.Zero()
	}
	return nil
}

// Close scrubs the manager's current and grace signed-prekey private state.
// It does not change the backend: durable published state belongs to the
// backend and can be restored by a later process. Close refuses while a
// rotation is pending or any callback is using an epoch, including a callback
// detached from a successfully retired grace epoch, and is idempotent after
// success. The caller still owns and must separately zero the Identity only
// after Close succeeds.
//
// A Close that returns an error has changed nothing, and the Manager works
// as before. The error says what to finish before calling Close again:
//
//   - ErrRotationPending: the Rotation that PendingRotation returns. Abort
//     it, or, when Abort is refused because a Publish may have committed,
//     call Publish until it succeeds. A nil PendingRotation means a
//     PrepareRotation is still running;
//   - ErrReplenishmentPending: the Replenishment that PendingReplenishment
//     returns. Abort is enough, and is allowed after any failed Commit. A
//     nil PendingReplenishment means a PrepareReplenishment is still
//     running;
//   - ErrBusy: a RetirePrevious that has not returned;
//   - ErrEpochInUse: a WithSignedPreKey callback that has not returned.
//
// On a copy of the Manager, Close returns ErrInvalidState and scrubs
// nothing, so the original keeps its epochs and serves WithSignedPreKey as
// before; on a zero Manager it returns ake.ErrUsage.
//
// A retirement that failed does not hold Close back. After Close,
// PrepareRotation, PrepareReplenishment, RetirePrevious and WithSignedPreKey
// return ErrClosed for valid arguments, Close returns nil, and the accessors
// return zero values.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	if err := m.usable(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	if m.identity == nil || m.backend == nil || m.now == nil {
		return fmt.Errorf("%w: uninitialized manager", ake.ErrUsage)
	}
	if m.pending != nil || m.preparing {
		return ErrRotationPending
	}
	if m.replenishment != nil || m.replenishing {
		return ErrReplenishmentPending
	}
	if m.previous != nil && m.previous.retiring {
		return ErrBusy
	}
	if m.active != 0 {
		return ErrEpochInUse
	}
	if m.current != nil {
		m.current.spk.Zero()
	}
	if m.previous != nil {
		m.previous.spk.Zero()
	}
	m.current = nil
	m.previous = nil
	m.identity = nil
	m.backend = nil
	m.closed = true
	return nil
}

func (m *Manager) findLocked(id ake.SignedPreKeyID) *epoch {
	if m.current != nil && m.current.spk.ID() == id {
		return m.current
	}
	if m.previous != nil && m.previous.spk.ID() == id {
		return m.previous
	}
	return nil
}

type rotationState uint8

const (
	rotationPrepared rotationState = iota
	rotationStaging
	rotationStaged
	rotationPublishing
	rotationPublishRetry
	rotationAborting
	rotationDiscardRetry
	rotationPublished
	rotationAborted
)

func (s rotationState) transitionError() error {
	switch s {
	case rotationStaging, rotationPublishing, rotationAborting:
		return ErrBusy
	default:
		return ErrInvalidState
	}
}

// Rotation is one prepared candidate. Its methods are safe for concurrent
// calls; only transitions valid for its current state are accepted. The zero
// value is invalid: Public returns an empty epoch and operations return
// ake.ErrUsage.
//
// A Rotation is pending, and blocks PrepareRotation, PrepareReplenishment and
// Close with ErrRotationPending, until its Publish or its Abort succeeds. No
// error ends it. The Manager keeps it for that time and
// Manager.PendingRotation returns it. The call that is valid next depends on
// the last result:
//
//   - after PrepareRotation: Stage or Abort;
//   - after a failed Stage: Stage or Abort;
//   - after a successful Stage: Publish or Abort;
//   - after a Publish error that matches ErrNotPublished, when no Publish on
//     this Rotation reached the backend and failed in another way before
//     it: Publish or Abort;
//   - after a Publish that reached the backend and failed other than with
//     ErrNotPublished, a context that the backend reported included:
//     Publish only, from then on, repeated until it succeeds;
//   - after a Publish that returned before calling the backend, for a nil
//     context or for one that had ended: whatever was valid before it. A
//     context error alone does not say that this is the case, because
//     Backend.Publish may report the context after it was called; Publish
//     says what to do then;
//   - after an Abort that failed in Backend.Discard: Abort only, repeated
//     until it succeeds;
//   - after an Abort that returned before calling the backend, for a nil
//     context or for one that had ended: whatever was valid before it,
//     Stage and Publish included. A context error alone does not say that
//     this is the case, because Backend.Discard may report the context
//     after it was called; Abort says how to tell;
//   - after a successful Publish or Abort: nothing; the Rotation is finished.
//
// A call that is not valid in the current state returns ErrInvalidState, and
// a call made while another call on the same Rotation is running returns
// ErrBusy. Both leave the Rotation unchanged. Public is valid in every state.
//
// A Rotation must not be copied; use the *Rotation that PrepareRotation or
// Manager.PendingRotation returns. A copy, which go vet's copylocks check
// reports, is refused whatever state the original was in when it was
// copied: Stage, Publish and Abort on it return ErrInvalidState and Public
// returns an empty epoch, before any of them takes a lock or reads or
// changes the candidate, its keys, the Manager or the backend. The original
// is unaffected and stays the Rotation the Manager knows.
type Rotation struct {
	mu sync.Mutex
	// self is the address PrepareRotation gave the Rotation. A copy holds the
	// original's address in it, which is not its own.
	self    *Rotation
	manager *Manager
	spk     *ake.SignedPreKeyPair
	otks    []*ake.OneTimePreKeyPair
	public  PublicEpoch
	state   rotationState
	// stageAttempted is set before calling external code. Stage errors and
	// abnormal exits are ambiguous, so a later Abort must always ask the
	// backend to discard an idempotently staged private epoch.
	stageAttempted bool
}

// Public returns a deep copy of the candidate public epoch. It may be called
// in every state, a finished Rotation included, and changes nothing.
func (r *Rotation) Public() PublicEpoch {
	if r == nil || r.self != r {
		return PublicEpoch{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return clonePublic(r.public)
}

// usable refuses the zero value with ake.ErrUsage and a copy with
// ErrInvalidState. It takes no lock, because a copy's lock is the one
// copied with it and may stay held for ever; self, manager and spk are set
// when PrepareRotation builds the Rotation and never change.
func (r *Rotation) usable() error {
	if r.self == r {
		return nil
	}
	if r.manager == nil || r.spk == nil {
		return fmt.Errorf("%w: uninitialized rotation", ake.ErrUsage)
	}
	return fmt.Errorf("%w: copied rotation", ErrInvalidState)
}

// Stage atomically persists the candidate private epoch through the backend.
// On success the generated one-time private objects are scrubbed; only the
// staged backend copy owns them thereafter. Publish or Abort is valid next.
//
// An error from Backend.Stage is returned as it is and is ambiguous: the
// backend may hold the private epoch. The Rotation stays pending and keeps
// its keys, and the valid calls are Stage again, which the backend must
// accept for the same id, or Abort, which then asks the backend to discard
// the id. Publish returns ErrInvalidState until a Stage has succeeded. A
// Backend.Stage that panics leaves the same state.
//
// Stage returns ErrInvalidState, and changes nothing, on a copy of the
// Rotation and once a Stage has succeeded or an Abort has been accepted,
// and ErrBusy while another call on this Rotation is running.
//
// A nil ctx returns an error matching ake.ErrUsage before anything else
// happens: the backend is not called and the Rotation is in the state it was
// in, so an Abort that needed no backend call before still needs none.
//
// A ctx that is already done, where Stage would otherwise call the backend,
// returns ctx.Err() as it is with the same guarantee: the backend is not
// called and the Rotation is in the state it was in. The error does not
// tell this case from a Backend.Stage that reported the context after it
// was called, and after which the backend may hold the private epoch. The
// calls that are valid next are the same in both, Stage again or Abort;
// the Rotation remembers which it was, and an Abort calls Backend.Discard
// when a Stage reached the backend and makes no backend call when none did.
func (r *Rotation) Stage(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("%w: nil rotation", ake.ErrUsage)
	}
	if err := requireContext(ctx); err != nil {
		return err
	}
	if err := r.usable(); err != nil {
		return err
	}
	// The context is the caller's code: it is read before the lock is taken.
	ctxErr := ctx.Err()
	r.mu.Lock()
	if r.state != rotationPrepared {
		err := r.state.transitionError()
		r.mu.Unlock()
		return err
	}
	// A context that is already done is answered before Stage counts as
	// attempted, so the backend holds nothing an Abort would have to discard.
	if ctxErr != nil {
		r.mu.Unlock()
		return ctxErr
	}
	private, err := r.privateSnapshot()
	if err != nil {
		r.mu.Unlock()
		return err
	}
	handed := handedPrivateOf(&private.SignedPreKeyPrivate, private.OneTimePreKeys)
	r.stageAttempted = true
	r.state = rotationStaging
	r.mu.Unlock()

	completed := false
	defer func() {
		handed.clear()
		if completed {
			return
		}
		r.mu.Lock()
		if r.state == rotationStaging {
			r.state = rotationPrepared
		}
		r.mu.Unlock()
	}()
	err = r.manager.backend.Stage(ctx, &private)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.state = rotationPrepared
		completed = true
		return err
	}
	zeroPairs(r.otks)
	r.otks = nil
	r.state = rotationStaged
	completed = true
	return nil
}

// Publish atomically installs a staged public epoch and activates its signed
// prekey. The former current epoch becomes the grace epoch. On success the
// Rotation is finished and PendingRotation returns nil; a later
// PrepareRotation needs RetirePrevious first when a grace epoch exists.
//
// An error from Backend.Publish is returned as it is, and the Manager
// activates nothing: CurrentID and PreviousID are unchanged and
// WithSignedPreKey does not serve the candidate. The Rotation stays pending.
// What may follow depends on the error and on the attempts before it:
//
//   - The error matches ErrNotPublished and no earlier Publish on this
//     Rotation reached the backend and failed in another way. Nothing
//     became public. Publish again or Abort.
//   - Any other error, including a cancelled or expired context that the
//     backend reports, a Backend.Publish that panics, and an ErrNotPublished
//     that follows an earlier ambiguous failure. The candidate may be
//     public, so discarding its private half could break handshakes that use
//     it. The only valid call is Publish again, repeated until it returns
//     nil; the backend must answer nil when the candidate is already public.
//     Abort and Stage return ErrInvalidState. A caller that cannot retry at
//     once may return and continue later with Manager.PendingRotation.
//
// Matching ErrNotPublished alone therefore does not tell whether Abort is
// allowed; an Abort that is not returns ErrInvalidState and changes nothing,
// so it is safe to try.
//
// Publish returns ErrInvalidState, and changes nothing, on a copy of the
// Rotation, before a Stage has succeeded, after an Abort has been accepted
// and after a Publish has succeeded, and ErrBusy while another call on this
// Rotation is running.
//
// A nil ctx returns an error matching ake.ErrUsage before anything else
// happens: the backend is not called and the Rotation is in the state it was
// in, so the calls that were valid before are the ones valid after.
//
// A ctx that is already done, where Publish would otherwise call the
// backend, returns ctx.Err() as it is with the same guarantee: the backend
// is not called, nothing became public through this call, and the calls
// that were valid before are the ones valid after. The error does not tell
// this case from a backend that reported the context after it was called,
// so the rule above holds for both: Publish again, or try Abort, which is
// refused where it is not allowed.
func (r *Rotation) Publish(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("%w: nil rotation", ake.ErrUsage)
	}
	if err := requireContext(ctx); err != nil {
		return err
	}
	if err := r.usable(); err != nil {
		return err
	}
	// The context is the caller's code: it is read before the lock is taken.
	ctxErr := ctx.Err()
	r.mu.Lock()
	if r.state != rotationStaged && r.state != rotationPublishRetry {
		err := r.state.transitionError()
		r.mu.Unlock()
		return err
	}
	// A context that is already done is answered without a backend call, so
	// this attempt cannot have published anything and the state stays as it
	// is.
	if ctxErr != nil {
		r.mu.Unlock()
		return ctxErr
	}
	attemptState := r.state
	public := clonePublic(r.public)
	r.state = rotationPublishing
	r.mu.Unlock()

	completed := false
	defer func() {
		if completed {
			return
		}
		r.mu.Lock()
		if r.state == rotationPublishing {
			// Publication may have committed before the abnormal exit. Only an
			// idempotent retry may resolve that ambiguity; Abort is unsafe.
			r.state = rotationPublishRetry
		}
		r.mu.Unlock()
	}()
	if err := r.manager.backend.Publish(ctx, public); err != nil {
		// Matching the error runs its Is and Unwrap methods, which are the
		// backend's code: it is done before the lock is taken. One that
		// panics leaves the Rotation as an abnormal exit of Publish does.
		notPublished := errors.Is(err, ErrNotPublished)
		r.mu.Lock()
		if attemptState == rotationStaged && notPublished {
			r.state = rotationStaged
		} else {
			r.state = rotationPublishRetry
		}
		completed = true
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pending != r || m.previous != nil {
		panic("ake/prekey: rotation ownership invariant violated")
	}
	m.previous = m.current
	m.current = &epoch{spk: r.spk}
	m.pending = nil
	r.state = rotationPublished
	completed = true
	return nil
}

// Abort discards a prepared or staged candidate. A staged candidate is not
// released until Backend.Discard succeeds. On success the candidate's keys
// are scrubbed, the Rotation is finished, PendingRotation returns nil, and
// PrepareRotation and Close are free to proceed.
//
// Abort is allowed before Stage was called, after a Stage that failed or
// succeeded, after a Publish that failed with ErrNotPublished when no
// Publish before it reached the backend and failed in another way, after a
// Publish that returned before calling the backend, if Abort was allowed
// before it, and after a failed Abort. Until a Stage call reaches the
// backend it makes no backend call and cannot fail; a Stage that returned
// before calling the backend, such as one whose context had ended, does
// not count. In the other cases it calls Backend.Discard; an error from it
// is returned as it is, the Rotation stays pending, and the only valid call
// is Abort again, repeated until it returns nil. Stage and Publish return
// ErrInvalidState once an Abort has called Backend.Discard, whether or not
// that call succeeded.
//
// Abort returns ErrInvalidState, and changes nothing, on a copy of the
// Rotation, after a Publish that reached the backend and failed other than
// with ErrNotPublished, after a Publish that succeeded and after an Abort
// that succeeded. A copy
// scrubs none of the candidate's keys. After such a Publish failure the
// candidate is resolved by Publish alone. Abort returns ErrBusy while
// another call on this Rotation is running.
//
// A nil ctx returns an error matching ake.ErrUsage before anything else
// happens, also where Abort would make no backend call: the candidate keeps
// its keys and the Rotation is in the state it was in.
//
// A ctx that is already done, where Abort would call Backend.Discard,
// returns ctx.Err() as it is: the backend is not called, the candidate
// keeps its keys and the Rotation is in the state it was in, so Stage and
// Publish are as valid as before. An Abort that makes no backend call
// succeeds whether or not ctx is done.
//
// The error does not tell this case from a Backend.Discard that reported
// the context after it was called, which leaves Abort as the only valid
// call. Abort again, with a live context, is valid in both and ends the
// Rotation. A caller that would rather go on with the candidate tries the
// call that was valid before, Stage or Publish: ErrInvalidState from it
// means that Discard was called, so only Abort remains, repeated until it
// returns nil.
func (r *Rotation) Abort(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("%w: nil rotation", ake.ErrUsage)
	}
	if err := requireContext(ctx); err != nil {
		return err
	}
	if err := r.usable(); err != nil {
		return err
	}
	// The context is the caller's code: it is read before the lock is
	// taken, and its error matters only where Abort calls the backend.
	ctxErr := ctx.Err()
	r.mu.Lock()
	switch r.state {
	case rotationPrepared:
		if !r.stageAttempted {
			r.destroyCandidate()
			r.manager.mu.Lock()
			if r.manager.pending != r {
				r.manager.mu.Unlock()
				r.mu.Unlock()
				panic("ake/prekey: pending rotation invariant violated")
			}
			r.manager.pending = nil
			r.manager.mu.Unlock()
			r.state = rotationAborted
			r.mu.Unlock()
			return nil
		}
		// From here on Abort calls Backend.Discard. A context that is
		// already done is answered first, and Stage and Publish stay as
		// valid as they were.
		if ctxErr != nil {
			r.mu.Unlock()
			return ctxErr
		}
		r.state = rotationAborting
		r.mu.Unlock()
	case rotationStaged, rotationDiscardRetry:
		if ctxErr != nil {
			r.mu.Unlock()
			return ctxErr
		}
		r.state = rotationAborting
		r.mu.Unlock()
	default:
		err := r.state.transitionError()
		r.mu.Unlock()
		return err
	}

	completed := false
	defer func() {
		if completed {
			return
		}
		r.mu.Lock()
		if r.state == rotationAborting {
			r.state = rotationDiscardRetry
		}
		r.mu.Unlock()
	}()
	if err := r.manager.backend.Discard(ctx, r.public.ID); err != nil {
		r.mu.Lock()
		r.state = rotationDiscardRetry
		completed = true
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.destroyCandidate()
	r.manager.mu.Lock()
	if r.manager.pending != r {
		r.manager.mu.Unlock()
		panic("ake/prekey: pending rotation invariant violated")
	}
	r.manager.pending = nil
	r.manager.mu.Unlock()
	r.state = rotationAborted
	completed = true
	return nil
}

func (r *Rotation) privateSnapshot() (PrivateEpoch, error) {
	spkPrivate, err := r.spk.Private()
	if err != nil {
		return PrivateEpoch{}, err
	}
	// The snapshot carries its own copy; this one is not needed after it.
	defer clear(spkPrivate[:])
	spkPublic, signature := r.spk.Public()
	out := PrivateEpoch{
		ID:                    r.public.ID,
		SignParams:            r.spk.Params(),
		SignedPreKeyPublic:    spkPublic,
		SignedPreKeyPrivate:   spkPrivate,
		SignedPreKeySignature: signature,
		OneTimePreKeys:        make([]PrivateOneTimePreKey, len(r.otks)),
	}
	for i, key := range r.otks {
		x, seed, err := key.Private()
		if err != nil {
			out.clear()
			return PrivateEpoch{}, err
		}
		out.OneTimePreKeys[i] = PrivateOneTimePreKey{
			Record:        key.Public(),
			X25519Private: x,
			MLKEMSeed:     seed,
		}
		clear(x[:])
	}
	return out, nil
}

func (r *Rotation) destroyCandidate() {
	zeroPairs(r.otks)
	r.otks = nil
	if r.spk != nil {
		r.spk.Zero()
	}
}

type replenishmentState uint8

const (
	replenishmentPrepared replenishmentState = iota
	replenishmentCommitting
	replenishmentRetry
	replenishmentCommitted
	replenishmentAborted
)

// Replenishment is one generated batch of additional OTKs for the current
// signed-prekey epoch. Its methods are safe for concurrent calls. After an
// ambiguous Commit error, the same value may be retried or aborted locally.
// The zero value is invalid: its accessors return empty values and operations
// return ake.ErrUsage.
//
// A Replenishment is pending, and blocks PrepareRotation,
// PrepareReplenishment, RetirePrevious and Close with
// ErrReplenishmentPending, until its Commit or its Abort succeeds. No error
// ends it. The Manager keeps it for that time and
// Manager.PendingReplenishment returns it. While it is pending, both Commit
// and Abort are valid, whatever a previous Commit returned; once it is
// finished both return ErrInvalidState. A call made while a Commit is running
// returns ErrBusy. EpochID and Public are valid in every state.
//
// A Replenishment must not be copied; use the *Replenishment that
// PrepareReplenishment or Manager.PendingReplenishment returns. A copy,
// which go vet's copylocks check reports, is refused whatever state the
// original was in when it was copied: Commit and Abort on it return
// ErrInvalidState, EpochID returns the zero id and Public returns nil,
// before any of them takes a lock or reads or changes the batch, its keys,
// the Manager or the backend. The original is unaffected and stays the
// Replenishment the Manager knows.
type Replenishment struct {
	mu sync.Mutex
	// self is the address PrepareReplenishment gave the Replenishment. A
	// copy holds the original's address in it, which is not its own.
	self    *Replenishment
	manager *Manager
	epochID ake.SignedPreKeyID
	batchID BatchID
	keys    []*ake.OneTimePreKeyPair
	public  []ake.OneTimePreKey
	state   replenishmentState
}

// EpochID returns the signed-prekey epoch to which the batch is bound. It may
// be called in every state and changes nothing.
func (r *Replenishment) EpochID() ake.SignedPreKeyID {
	if r == nil || r.self != r {
		return ake.SignedPreKeyID{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.epochID
}

// Public returns independent copies of the batch's signed public records. It
// may be called in every state, a finished Replenishment included, and
// changes nothing.
func (r *Replenishment) Public() []ake.OneTimePreKey {
	if r == nil || r.self != r {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ake.OneTimePreKey, len(r.public))
	for i := range r.public {
		out[i] = cloneRecord(r.public[i])
	}
	return out
}

// usable refuses the zero value with ake.ErrUsage and a copy with
// ErrInvalidState. It takes no lock, because a copy's lock is the one
// copied with it and may stay held for ever; self, manager and epochID are
// set when PrepareReplenishment builds the Replenishment and never change.
func (r *Replenishment) usable() error {
	if r.self == r {
		return nil
	}
	if r.manager == nil || r.epochID == (ake.SignedPreKeyID{}) {
		return fmt.Errorf("%w: uninitialized replenishment", ake.ErrUsage)
	}
	return fmt.Errorf("%w: copied replenishment", ErrInvalidState)
}

// Commit asks the backend to atomically persist and publish the complete
// batch. An error is ambiguous unless it wraps ErrNotReplenished. After any
// error, either retry this exact Replenishment or call Abort to discard only
// its local private copy. The stable BatchID makes a committed retry safe even
// after individual keys from that batch have been consumed.
//
// On success the local private keys are scrubbed, the Replenishment is
// finished and PendingReplenishment returns nil.
//
// An error from Backend.Replenish is returned as it is. Whether or not it
// matches ErrNotReplenished, the Replenishment stays pending with its keys,
// and the same two calls remain valid: Commit again, which sends the same
// BatchID, or Abort. A Backend.Replenish that panics leaves the same state.
// A caller that returns on the error may continue later with
// Manager.PendingReplenishment; until then PrepareRotation,
// PrepareReplenishment, RetirePrevious and Close return
// ErrReplenishmentPending.
//
// Commit returns ErrInvalidState, and changes nothing, on a copy of the
// Replenishment and after a Commit or an Abort has succeeded, and ErrBusy
// while another Commit on this Replenishment is running.
//
// A nil ctx returns an error matching ake.ErrUsage before anything else
// happens: the backend is not called and the Replenishment stays pending
// with its keys, as it was.
//
// A ctx that is already done, where Commit would otherwise call the
// backend, returns ctx.Err() as it is with the same guarantee: the backend
// is not called and the Replenishment stays pending with its keys.
func (r *Replenishment) Commit(ctx context.Context) error {
	if r == nil {
		return fmt.Errorf("%w: nil replenishment", ake.ErrUsage)
	}
	if err := requireContext(ctx); err != nil {
		return err
	}
	if err := r.usable(); err != nil {
		return err
	}
	// The context is the caller's code: it is read before the lock is taken.
	ctxErr := ctx.Err()
	r.mu.Lock()
	if r.state != replenishmentPrepared && r.state != replenishmentRetry {
		if r.state == replenishmentCommitting {
			r.mu.Unlock()
			return ErrBusy
		}
		r.mu.Unlock()
		return ErrInvalidState
	}
	// A context that is already done is answered without a backend call:
	// the batch cannot have committed in this attempt.
	if ctxErr != nil {
		r.mu.Unlock()
		return ctxErr
	}
	private, err := r.privateSnapshot()
	if err != nil {
		r.mu.Unlock()
		return err
	}
	handed := handedPrivateOf(nil, private.OneTimePreKeys)
	r.state = replenishmentCommitting
	r.mu.Unlock()

	completed := false
	defer func() {
		handed.clear()
		if completed {
			return
		}
		r.mu.Lock()
		if r.state == replenishmentCommitting {
			r.state = replenishmentRetry
		}
		r.mu.Unlock()
	}()
	err = r.manager.backend.Replenish(ctx, &private)
	if err != nil {
		r.mu.Lock()
		r.state = replenishmentRetry
		completed = true
		r.mu.Unlock()
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.manager
	m.mu.Lock()
	if m.replenishment != r || m.current == nil || m.current.spk.ID() != r.epochID {
		m.mu.Unlock()
		panic("ake/prekey: replenishment ownership invariant violated")
	}
	m.replenishment = nil
	m.mu.Unlock()
	zeroPairs(r.keys)
	r.keys = nil
	r.state = replenishmentCommitted
	completed = true
	return nil
}

// Abort destroys the manager's local copy of a prepared or failed batch. It
// never calls the backend, so it is safe after an ambiguous Commit: a batch
// that committed remains durable and public, while one that did not commit is
// simply abandoned.
//
// Abort is allowed before Commit and after any failed Commit, and then
// cannot fail: the local keys are scrubbed, the Replenishment is finished,
// PendingReplenishment returns nil, and PrepareRotation,
// PrepareReplenishment, RetirePrevious and Close are free to proceed. It
// returns ErrInvalidState, and changes nothing, on a copy of the
// Replenishment, which scrubs none of the batch's keys, and after a Commit
// or an Abort has succeeded, and ErrBusy while a Commit on this
// Replenishment is running.
func (r *Replenishment) Abort() error {
	if r == nil {
		return fmt.Errorf("%w: nil replenishment", ake.ErrUsage)
	}
	if err := r.usable(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == replenishmentCommitting {
		return ErrBusy
	}
	if r.state != replenishmentPrepared && r.state != replenishmentRetry {
		return ErrInvalidState
	}
	m := r.manager
	m.mu.Lock()
	if m.replenishment != r {
		m.mu.Unlock()
		panic("ake/prekey: replenishment ownership invariant violated")
	}
	m.replenishment = nil
	m.mu.Unlock()
	zeroPairs(r.keys)
	r.keys = nil
	r.state = replenishmentAborted
	return nil
}

func (r *Replenishment) privateSnapshot() (PrivateReplenishment, error) {
	out := PrivateReplenishment{
		EpochID:        r.epochID,
		BatchID:        r.batchID,
		OneTimePreKeys: make([]PrivateOneTimePreKey, len(r.keys)),
	}
	for i, key := range r.keys {
		x, seed, err := key.Private()
		if err != nil {
			out.clear()
			return PrivateReplenishment{}, err
		}
		out.OneTimePreKeys[i] = PrivateOneTimePreKey{
			Record:        key.Public(),
			X25519Private: x,
			MLKEMSeed:     seed,
		}
		clear(x[:])
	}
	return out, nil
}

func replenishmentBatchID(epochID ake.SignedPreKeyID, records []ake.OneTimePreKey) BatchID {
	h := sha512.New384()
	_, _ = h.Write([]byte("ake-replenishment-batch-v1"))
	var length [8]byte
	encodedEpochID := epochID.String()
	binary.BigEndian.PutUint64(length[:], uint64(len(encodedEpochID)))
	_, _ = h.Write(length[:])
	_, _ = h.Write([]byte(encodedEpochID))
	binary.BigEndian.PutUint64(length[:], uint64(len(records)))
	_, _ = h.Write(length[:])
	for _, record := range records {
		digest := record.Digest()
		_, _ = h.Write(digest[:])
	}
	var out BatchID
	h.Sum(out[:0])
	return out
}

// handedPrivate holds the Manager's own references to the private parts of
// a value it hands a Backend, taken before the call: the memory of the
// signed prekey's scalar, the one-time prekeys the value holds and the
// bytes of each ML-KEM seed. The backend may change the value it is handed,
// such as by replacing its slices; clear zeroes what was handed whatever it
// did.
type handedPrivate struct {
	signedPreKey *ake.X25519PrivateKey
	keys         []PrivateOneTimePreKey
	seeds        []ake.MLKEMSeed
}

// handedPrivateOf takes the references of handedPrivate. signedPreKey is
// nil for a PrivateReplenishment.
func handedPrivateOf(signedPreKey *ake.X25519PrivateKey, keys []PrivateOneTimePreKey) handedPrivate {
	h := handedPrivate{signedPreKey: signedPreKey, keys: keys, seeds: make([]ake.MLKEMSeed, len(keys))}
	for i := range keys {
		h.seeds[i] = keys[i].MLKEMSeed
	}
	return h
}

// clear zeroes the private parts that were handed over and leaves the
// public parts as they are.
func (h handedPrivate) clear() {
	if h.signedPreKey != nil {
		clear(h.signedPreKey[:])
	}
	for i := range h.keys {
		clear(h.keys[i].X25519Private[:])
	}
	for _, seed := range h.seeds {
		clear(seed)
	}
}

// clear zeroes the private parts of p: the X25519 scalar and the ML-KEM seed
// of each one-time prekey. The public parts, the records with their
// signatures, stay as they are, so a backend that kept a copy of the value
// sharing their memory keeps records that verify.
func (p *PrivateReplenishment) clear() {
	if p == nil {
		return
	}
	for i := range p.OneTimePreKeys {
		clear(p.OneTimePreKeys[i].X25519Private[:])
		clear(p.OneTimePreKeys[i].MLKEMSeed)
	}
}

// clear zeroes the private parts of p: the signed prekey's scalar, and the
// X25519 scalar and the ML-KEM seed of each one-time prekey. The public
// parts, among them the signatures, stay as they are, as for a
// PrivateReplenishment.
func (p *PrivateEpoch) clear() {
	if p == nil {
		return
	}
	clear(p.SignedPreKeyPrivate[:])
	for i := range p.OneTimePreKeys {
		clear(p.OneTimePreKeys[i].X25519Private[:])
		clear(p.OneTimePreKeys[i].MLKEMSeed)
	}
}

func zeroPairs(keys []*ake.OneTimePreKeyPair) {
	for _, key := range keys {
		key.Zero()
	}
}

func cloneBundle(b ake.Bundle) ake.Bundle {
	b.Signature = append([]byte(nil), b.Signature...)
	return b
}

func cloneRecord(r ake.OneTimePreKey) ake.OneTimePreKey {
	r.Signature = append([]byte(nil), r.Signature...)
	return r
}

func clonePublic(p PublicEpoch) PublicEpoch {
	out := PublicEpoch{ID: p.ID, Bundle: cloneBundle(p.Bundle), OneTimePreKeys: make([]ake.OneTimePreKey, len(p.OneTimePreKeys))}
	for i := range p.OneTimePreKeys {
		out.OneTimePreKeys[i] = cloneRecord(p.OneTimePreKeys[i])
	}
	return out
}
