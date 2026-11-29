// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"edo.dev/ake/internal/xmss"
)

const (
	statementCertificateLabel = "AKE-STATEMENT-KEY-CERT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256"
	statementSignatureLabel   = "AKE-STATEMENT-V1-MLDSA87-Ed25519-XMSS-SHA2_10_256"
	statementInputLabel       = "ake-statement-input-v1"
	statementStateLabel       = "ake-statement-private-state-v1"

	// MaxStatementScopeLen is the maximum byte length of the public scope of
	// a statement key. A scope is non-empty valid UTF-8 and tells an
	// application which kinds of statements the key is authorized to sign.
	MaxStatementScopeLen = 255

	// StatementPublicKeySize is the size of an ML-DSA-87 public key, an
	// Ed25519 public key and an XMSS-SHA2_10_256 public key in that order.
	StatementPublicKeySize = mldsa.MLDSA87PublicKeySize + ed25519.PublicKeySize + xmss.PublicKeySize

	// StatementXMSSSignatureSize is the size of an XMSS-SHA2_10_256
	// signature. It is exported to let applications bound wire messages.
	StatementXMSSSignatureSize = xmss.SignatureSize

	// StatementSignatureSize is the size of a canonical statement signature
	// encoding. It contains its key id and leaf index followed by the
	// ML-DSA-87, Ed25519 and XMSS signatures.
	StatementSignatureSize = 4 + 1 + sha512.Size384 + 4 + 1 + SignatureSize + xmss.SignatureSize
)

const (
	statementKindOrdinary  = byte(1)
	statementKindSuccessor = byte(2)
)

// StatementKeyID identifies a certified statement public key. It is the
// SHA-384 digest of the canonical certificate body, excluding its randomized
// identity signature. Its text form is lower-case hexadecimal.
type StatementKeyID [sha512.Size384]byte

// StatementOperationID identifies one signing operation within one statement
// key at its authoritative backend. It is not a cryptographic nonce.
// Applications assign a fresh, durable, nonzero value before the first attempt
// and reuse that exact value only to retry the same statement. The same value
// may independently be used under another statement key.
type StatementOperationID [32]byte

// StatementCreationID identifies one attempt to provision a statement key.
// It is public transaction metadata, not a cryptographic nonce.
type StatementCreationID [32]byte

// StatementDigest is the SHA-384 request digest of a statement key id, its
// ordinary-or-successor kind and the statement bytes. It deliberately omits
// the leaf index, which is allocated inside the backend transaction. A
// StatementBackend uses it to distinguish an exact idempotent retry from
// reuse of an operation id for different content.
type StatementDigest [sha512.Size384]byte

// StatementPublicKey is the fixed hybrid statement public key. Its bytes are,
// in order, an ML-DSA-87 public key, an Ed25519 public key and the RFC 8391
// public encoding of an XMSS-SHA2_10_256 key.
type StatementPublicKey [StatementPublicKeySize]byte

// StatementKeyParams are the public authorization parameters certified by an
// ake Identity for a statement key.
type StatementKeyParams struct {
	_ struct{}

	// Context is the deployment context: 1 to MaxContextLen bytes of valid
	// UTF-8. It should be the same stable context used for ake handshakes.
	Context string
	// Scope is the application-defined authorization scope: 1 to
	// MaxStatementScopeLen bytes of valid UTF-8.
	Scope string
	// Generation is zero for an initial key and increases by exactly one for
	// each successor.
	Generation uint64
	// Predecessor is zero for generation zero and the predecessor's key id
	// for every later generation.
	Predecessor StatementKeyID
}

// StatementKeyPin is the durable public trust state for one verified
// statement-key generation. Persist it atomically when accepting an initial
// key or successor. Its exact key id prevents an identity compromise from
// substituting a sibling certificate after restart.
type StatementKeyPin struct {
	_ struct{}

	ID          StatementKeyID
	Identity    PublicIdentity
	Context     string
	Scope       string
	Generation  uint64
	Predecessor StatementKeyID
}

// StatementKeyCertificate binds a statement public key and its rotation
// position to an ake identity. Signature is the identity's ML-DSA-87 AND
// Ed25519 signature over the canonical certificate body. A certificate does
// not by itself prove that its root was pinned before a later compromise;
// applications persist the verified initial id and verify successor
// certificates through statements signed by the predecessor.
type StatementKeyCertificate struct {
	_ struct{}

	Identity    PublicIdentity
	Context     string
	Scope       string
	Generation  uint64
	Predecessor StatementKeyID
	PublicKey   StatementPublicKey
	Signature   []byte
}

// VerifiedStatementKey is a validated, immutable copy of a statement key
// certificate. It contains public material only and is safe for concurrent
// use.
type VerifiedStatementKey struct {
	id          StatementKeyID
	identity    PublicIdentity
	context     string
	scope       string
	generation  uint64
	predecessor StatementKeyID
	public      StatementPublicKey
}

// StatementPrivateState is the opaque persisted private state of one
// statement key. A backend must treat its bytes as secret, never log them,
// and clear superseded copies after an atomic replacement. Its String,
// GoString, Format and LogValue methods disclose no byte. The caller owns
// every value it receives and must call Zero when it no longer needs it.
type StatementPrivateState []byte

// StatementStateUpdate is invoked synchronously by StatementBackend.Transact
// while that backend has exclusive, fenced authority over keyID. It receives
// the current private state and returns its successor plus the exact receipt
// to commit with it. The callback is single-use and becomes invalid when
// Transact returns.
type StatementStateUpdate func(current StatementPrivateState) (next StatementPrivateState, receipt []byte, err error)

// StatementBackend is the authoritative persistence and serialization
// boundary for forward-secure statement signing. Stage durably copies its
// borrowed state but keeps it unavailable to Transact. An exact retry of the
// same key id, creation id and state returns nil, even after Activate; every
// different existing value and every retired key id is ErrStatementConflict.
// Activate makes the staged state available and is idempotent. Discard
// destroys an absent, staged or active record for the matching creation id,
// writes the same permanent key-id tombstone as Retire, and is idempotent.
// Thus it also resolves an Activate that committed but reported an error.
// Stage, Activate, Discard, Transact and Retire are ordered by one authority
// across every process.
//
// Transact serializes and fences operations for keyID. Before invoking update
// it checks for a completed operationID within keyID: an exact request-digest retry returns
// the committed receipt without invoking update, while a different digest is
// ErrStatementConflict. Otherwise it invokes update exactly once, then
// atomically replaces the state and durably stores operationID, request and
// receipt before returning the receipt. It clears the superseded state after
// commit. If commit succeeded but reporting it did not, a retry with the same
// operation id and digest returns the stored receipt. It must never restore a
// superseded private state. Retire irreversibly destroys the live state and
// writes a durable key-id tombstone; it is idempotent. Tombstones and creation
// records outlive receipt cleanup and prevent an old Stage retry from
// resurrecting a key. Operation IDs are scoped to one key. Their request
// digests and receipts remain available until retirement; after retirement an
// old operation retry fails instead of producing another signature. The
// public signing methods reject a context that is already done on entry and
// check it again immediately before calling Transact. The backend MUST check
// it once more before beginning its transaction. Cancellation that races
// dispatch or arrives after the transaction begins is an ambiguous outcome:
// the operation may have committed, and the caller retries the exact operation
// id and content to recover its stored receipt.
//
// Stage copies its borrowed state before returning and retains no reference to
// its slice. Transact lends current to update for that synchronous call; update
// does not modify it. On success the backend takes ownership of next and
// receipt, atomically commits independent copies, clears superseded and
// aborted secret states, and returns an independent receipt. A failed update
// commits and exposes nothing. Generated but uncommitted receipts are secret
// because exposing two signatures from one leaf breaks XMSS.
// The signer authenticates the receipt's key, kind, content and leaf index.
// An ordinary statement must use a leaf before the reserved final leaf. On
// an ordinary retry the signer has no independently expected index. Successor
// authorization always uses the reserved final leaf, and the signer checks
// that index on every successor receipt. For either kind the backend must
// return the exact receipt committed for that key, operation id and request digest.
//
// Forward security additionally requires every superseded state to become
// unreadable in journals, replicas, snapshots and backups, not merely absent
// from the active row. Deployments normally need cryptographic erasure plus an
// independently protected monotonic fence. Go's clear is only best effort.
//
// Activate is permitted only for the originating StatementProvisioning after
// its Stage call returned and it erased both its Stage loan and local period-
// zero state. A backend must not independently activate a staged record during
// recovery: the original process may be suspended rather than dead. If that
// provisioning handle is lost before activation is reconciled, the backend
// destroys and tombstones the staged record and the application provisions a
// fresh key. Backend-specific recovery metadata may locate such records, but
// recovery never turns them into signing keys.
type StatementBackend interface {
	Stage(ctx context.Context, keyID StatementKeyID, creationID StatementCreationID, state StatementPrivateState) error
	Activate(ctx context.Context, keyID StatementKeyID, creationID StatementCreationID) error
	Discard(ctx context.Context, keyID StatementKeyID, creationID StatementCreationID) error
	Transact(ctx context.Context, keyID StatementKeyID, operationID StatementOperationID, request StatementDigest, update StatementStateUpdate) ([]byte, error)
	Retire(ctx context.Context, keyID StatementKeyID) error
}

// StatementProvisioning holds a newly generated private key until its state
// has been durably created in a StatementBackend. It is not safe for
// concurrent use. Publish may be retried after an ambiguous backend error with
// the same object. Zero clears a key only before Publish has begun; after that,
// Abort is the operation that also destroys any possibly persisted copy.
type StatementProvisioning struct {
	_     noCopy
	state *statementProvisioningState
}

type statementProvisioningState struct {
	certificate StatementKeyCertificate
	key         *VerifiedStatementKey
	creationID  StatementCreationID
	phase       statementProvisioningPhase
	busy        bool
	held        *statementProvisioningHeld
}

type statementProvisioningHeld struct {
	backend StatementBackend
	private StatementPrivateState
}

type statementProvisioningPhase uint8

const (
	statementProvisioningNew statementProvisioningPhase = iota
	statementProvisioningStaging
	statementProvisioningStaged
	statementProvisioningDiscarding
	statementProvisioningPublished
	statementProvisioningZeroed
)

// StatementSigner signs through an authoritative StatementBackend. It keeps
// no private key locally between calls. It is safe for concurrent use; the
// backend serializes calls for its key. Close only closes this handle and does
// not retire or delete backend state.
type StatementSigner struct {
	_     noCopy
	state *statementSignerState
}

type statementSignerState struct {
	mu               sync.Mutex
	inFlight         uint64
	retiring         bool
	retireInProgress bool
	closed           bool
	held             *statementSignerHeld
}

type statementSignerHeld struct {
	key     *VerifiedStatementKey
	backend StatementBackend
}

// PrepareStatementKey generates independent ML-DSA-87, Ed25519 and
// XMSS-SHA2_10_256 statement keys, builds the complete XMSS public tree and
// certifies the public key with identity. It refuses while FIPS 140-only
// enforcement is active: the software XMSS signer is not an approved SP
// 800-208 signing service. It also refuses if ake did not capture the
// recognized Go 1.27 default cryptographic reader at package initialization.
// It does not call backend; Publish performs the persistence protocol, and a
// Publish that returns an error may have left a staged or active backend record.
func PrepareStatementKey(identity *Identity, params StatementKeyParams, backend StatementBackend) (*StatementProvisioning, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if err := validateStatementParams(params); err != nil {
		return nil, err
	}
	if identity == nil {
		return nil, fmt.Errorf("%w: nil Identity", ErrUsage)
	}
	if backend == nil {
		return nil, fmt.Errorf("%w: nil StatementBackend", ErrUsage)
	}
	if !statementRandomAvailable() {
		return nil, ErrStatementUnavailable
	}
	// Refuse a closed Identity before the comparatively expensive ML-DSA and
	// complete XMSS-tree generation. certifyStatementKey locks and checks it
	// again, so a concurrent Zero still fails closed.
	identityState, err := identity.lockPrivate()
	if err != nil {
		return nil, err
	}
	identityState.mu.RUnlock()

	mlPrivate, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("ake: generate statement ML-DSA-87 key: %w", err)
	}
	defer func() { *mlPrivate = mldsa.PrivateKey{} }()
	mlSeed := mlPrivate.Bytes()
	defer zero(mlSeed)
	_, edPrivate, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("ake: generate statement Ed25519 key: %w", err)
	}
	defer zero(edPrivate)
	edSeed := edPrivate.Seed()
	defer zero(edSeed)

	var initialState [xmss.N]byte
	if err := fillStatementXMSSSeed(&initialState); err != nil {
		return nil, fmt.Errorf("ake: generate XMSS evolving state: %w", err)
	}
	defer clear(initialState[:])
	var randomizer [xmss.N]byte
	if err := fillStatementXMSSSeed(&randomizer); err != nil {
		return nil, fmt.Errorf("ake: generate XMSS randomizer key: %w", err)
	}
	defer clear(randomizer[:])
	var publicSeed [xmss.N]byte
	if err := fillStatementXMSSSeed(&publicSeed); err != nil {
		return nil, fmt.Errorf("ake: generate XMSS public seed: %w", err)
	}
	defer clear(publicSeed[:])
	// The persisted state reserves all-zero secret fields as erased. Enforce
	// the same rule before certifying the public key, so generation and restore
	// cannot disagree about whether the first signing transaction is usable.
	if isAllZero(mlSeed) || isAllZero(edSeed) || isAllZero(initialState[:]) || isAllZero(randomizer[:]) {
		return nil, fmt.Errorf("%w: statement random source returned a reserved zero secret", ErrInvalidKey)
	}
	var creationID StatementCreationID
	if _, err := readSystemRandom(creationID[:]); err != nil {
		return nil, fmt.Errorf("ake: generate statement creation id: %w", err)
	}
	if creationID == (StatementCreationID{}) {
		return nil, fmt.Errorf("ake: generate statement creation id: random source returned the reserved zero value")
	}
	xmssPublic, tree, err := xmss.Generate(&initialState, &publicSeed)
	if err != nil {
		return nil, fmt.Errorf("ake: generate XMSS tree: %w", err)
	}
	keepTree := false
	defer func() {
		if !keepTree {
			clear(tree)
		}
	}()

	var public StatementPublicKey
	mlPublic := mlPrivate.PublicKey().Bytes()
	copy(public[:mldsa.MLDSA87PublicKeySize], mlPublic)
	copy(public[mldsa.MLDSA87PublicKeySize:mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize], edPrivate[ed25519.SeedSize:])
	copy(public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:], xmssPublic[:])
	if err := validateStatementPublicKey(&public); err != nil {
		return nil, err
	}

	state := encodeStatementState(0, mlSeed, edSeed, initialState[:], randomizer[:], tree)
	defer func() {
		if state != nil {
			state.Zero()
		}
	}()
	certificate, key, err := certifyStatementKey(identity, params, public)
	if err != nil {
		return nil, err
	}
	state.setKeyID(key.id)
	state.rechecksum()
	provisioning := &StatementProvisioning{state: &statementProvisioningState{
		certificate: *cloneStatementCertificate(certificate),
		key:         key,
		creationID:  creationID,
		phase:       statementProvisioningNew,
		held:        &statementProvisioningHeld{backend: backend, private: state},
	}}
	state = nil
	keepTree = true
	clear(tree)
	return provisioning, nil
}

// fillStatementXMSSSeed obtains one independent 32-byte seed directly into
// caller-owned storage from the verified default reader captured when ake was
// initialized. It deliberately neither returns an array by value nor
// constructs a throwaway public-key object: either could retain an
// inaccessible copy of period zero.
func fillStatementXMSSSeed(seed *[xmss.N]byte) error {
	if seed == nil {
		return fmt.Errorf("%w: nil statement seed output", ErrUsage)
	}
	if _, err := readStatementRandom(seed[:]); err != nil {
		clear(seed[:])
		return err
	}
	return nil
}

func validateStatementParams(params StatementKeyParams) error {
	if params.Context == "" || len(params.Context) > MaxContextLen || !isText(params.Context) {
		return fmt.Errorf("%w: invalid statement context", ErrUsage)
	}
	if params.Scope == "" || len(params.Scope) > MaxStatementScopeLen || !isText(params.Scope) {
		return fmt.Errorf("%w: invalid statement scope", ErrUsage)
	}
	zeroPredecessor := params.Predecessor == (StatementKeyID{})
	if (params.Generation == 0) != zeroPredecessor {
		return fmt.Errorf("%w: statement generation and predecessor disagree", ErrUsage)
	}
	return nil
}

func certifyStatementKey(identity *Identity, params StatementKeyParams, public StatementPublicKey) (*StatementKeyCertificate, *VerifiedStatementKey, error) {
	state, err := identity.lockPrivate()
	if err != nil {
		return nil, nil, err
	}
	defer state.mu.RUnlock()
	certificate := &StatementKeyCertificate{
		Identity:    *state.public,
		Context:     params.Context,
		Scope:       params.Scope,
		Generation:  params.Generation,
		Predecessor: params.Predecessor,
		PublicKey:   public,
	}
	body, err := statementCertificateBody(certificate)
	if err != nil {
		return nil, nil, err
	}
	defer clear(body)
	certificate.Signature, err = signCompositeFor(state, statementCertificateLabel, body, false)
	if err != nil {
		return nil, nil, fmt.Errorf("ake: certify statement key: %w", err)
	}
	id := sha512.Sum384(body)
	key := verifiedStatementKey(certificate, id)
	return certificate, key, nil
}

// VerifyStatementKey verifies an initial generation-zero certificate against
// the caller's pinned identity, context and scope. It never accepts a
// successor certificate; use VerifyStatementSuccessor so the predecessor's
// reserved XMSS leaf authorizes the transition. It refuses while FIPS 140-only
// enforcement is active, for the same reason as PrepareStatementKey.
func VerifyStatementKey(certificate *StatementKeyCertificate, expectedIdentity PublicIdentity, context, scope string) (*VerifiedStatementKey, error) {
	return verifyStatementKeyAt(certificate, expectedIdentity, context, scope, 0, StatementKeyID{})
}

// VerifyPinnedStatementKey recreates a verified key from a certificate and a
// caller-authenticated durable pin. It is the restart path for every
// generation. A pin is a trust decision, not peer input; applications protect
// it from rollback and replacement.
func VerifyPinnedStatementKey(certificate *StatementKeyCertificate, pin StatementKeyPin) (*VerifiedStatementKey, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if pin.ID == (StatementKeyID{}) || pin.Identity == (PublicIdentity{}) || pin.Context == "" || pin.Scope == "" {
		return nil, fmt.Errorf("%w: incomplete statement key pin", ErrUsage)
	}
	key, err := verifyStatementKeyAt(certificate, pin.Identity, pin.Context, pin.Scope, pin.Generation, pin.Predecessor)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(key.id[:], pin.ID[:]) != 1 {
		return nil, ErrKeyMismatch
	}
	return key, nil
}

func verifyStatementKeyAt(certificate *StatementKeyCertificate, expectedIdentity PublicIdentity, context, scope string, expectedGeneration uint64, expectedPredecessor StatementKeyID) (*VerifiedStatementKey, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if certificate == nil {
		return nil, fmt.Errorf("%w: nil statement key certificate", ErrUsage)
	}
	if err := validatePublicIdentity(expectedIdentity); err != nil {
		if errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrSmallOrderKey) {
			return nil, fmt.Errorf("%w: expected identity is not a valid identity key", ErrUsage)
		}
		return nil, fmt.Errorf("ake: expected identity cannot be used: %w", err)
	}
	if context == "" || len(context) > MaxContextLen || !isText(context) || scope == "" || len(scope) > MaxStatementScopeLen || !isText(scope) {
		return nil, fmt.Errorf("%w: invalid expected statement context or scope", ErrUsage)
	}
	if subtle.ConstantTimeCompare(certificate.Identity[:], expectedIdentity[:]) != 1 ||
		certificate.Context != context || certificate.Scope != scope ||
		certificate.Generation != expectedGeneration || certificate.Predecessor != expectedPredecessor {
		return nil, ErrKeyMismatch
	}
	if err := validateStatementPublicKey(&certificate.PublicKey); err != nil {
		return nil, err
	}
	body, err := statementCertificateBody(certificate)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	if !verifyCompositeSignatureFor(certificate.Identity, statementCertificateLabel, body, certificate.Signature) {
		return nil, ErrInvalidSignature
	}
	id := sha512.Sum384(body)
	return verifiedStatementKey(certificate, id), nil
}

func verifiedStatementKey(certificate *StatementKeyCertificate, id StatementKeyID) *VerifiedStatementKey {
	return &VerifiedStatementKey{
		id:          id,
		identity:    certificate.Identity,
		context:     certificate.Context,
		scope:       certificate.Scope,
		generation:  certificate.Generation,
		predecessor: certificate.Predecessor,
		public:      certificate.PublicKey,
	}
}

func verifyCompositeSignatureFor(public PublicIdentity, label string, message, signature []byte) bool {
	mlEncoding, edPublic, _ := identityPublicParts(public)
	return verifyCompositeParts(mlEncoding, edPublic, label, message, signature)
}

func validateStatementPublicKey(public *StatementPublicKey) error {
	if public == nil {
		return fmt.Errorf("%w: nil statement public key", ErrInvalidKey)
	}
	ml, ed, xmssPublic := statementPublicParts(public)
	if isAllZero(ml[32:]) {
		return ErrInvalidKey
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), ml); err != nil {
		return fmt.Errorf("ake: parse statement ML-DSA-87 key: %w", err)
	}
	var edArray [ed25519.PublicKeySize]byte
	copy(edArray[:], ed)
	if err := validateIdentityKey(edArray); err != nil {
		return err
	}
	if len(xmssPublic) != xmss.PublicKeySize || binary.BigEndian.Uint32(xmssPublic[:4]) != xmss.OID {
		return fmt.Errorf("%w: invalid XMSS public key", ErrInvalidKey)
	}
	return nil
}

func statementPublicParts(public *StatementPublicKey) (ml []byte, ed ed25519.PublicKey, xmssPublic []byte) {
	ml = public[:mldsa.MLDSA87PublicKeySize]
	ed = public[mldsa.MLDSA87PublicKeySize : mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize]
	xmssPublic = public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:]
	return
}

// Certificate returns an independent copy of the certified public key.
func (p *StatementProvisioning) Certificate() *StatementKeyCertificate {
	if p == nil || p.state == nil || p.state.phase == statementProvisioningZeroed {
		return nil
	}
	return cloneStatementCertificate(&p.state.certificate)
}

// Publish stages the private state at the backend bound by
// PrepareStatementKey, clears the local state after Stage is acknowledged,
// then activates it and returns a signer. Either backend call may have
// committed before returning an error; retain p and call Publish again. The
// immutable creation id makes each retry idempotent. No Transact may start
// before activation, so an ambiguous Stage can never overlap a signer with the
// retained period-zero state. A second successful call is ErrStatementClosed.
func (p *StatementProvisioning) Publish(ctx context.Context) (*StatementSigner, error) {
	if p == nil || p.state == nil {
		return nil, fmt.Errorf("%w: nil or zero-value StatementProvisioning", ErrUsage)
	}
	if p.state.held == nil || p.state.key == nil || p.state.held.backend == nil {
		return nil, ErrStatementClosed
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrUsage)
	}
	state := p.state
	if state.busy {
		return nil, ErrStatementBusy
	}
	if state.phase == statementProvisioningPublished || state.phase == statementProvisioningZeroed || state.phase == statementProvisioningDiscarding {
		return nil, ErrStatementClosed
	}
	state.busy = true
	defer func() { state.busy = false }()
	if state.phase == statementProvisioningNew || state.phase == statementProvisioningStaging {
		state.phase = statementProvisioningStaging
		if err := stageStatementState(ctx, state.held.backend, state.key.id, state.creationID, state.held.private); err != nil {
			return nil, fmt.Errorf("ake: stage statement state: %w", err)
		}
		state.held.private.Zero()
		state.held.private = nil
		state.phase = statementProvisioningStaged
	}
	if err := state.held.backend.Activate(ctx, state.key.id, state.creationID); err != nil {
		return nil, fmt.Errorf("ake: activate statement state: %w", err)
	}
	state.phase = statementProvisioningPublished
	return newStatementSigner(state.key, state.held.backend), nil
}

// stageStatementState limits the lifetime of the borrowed Stage copy to the
// Stage call itself. In particular it is gone before Activate can expose the
// key to another signer, even when Stage panics or exits its goroutine.
func stageStatementState(ctx context.Context, backend StatementBackend, keyID StatementKeyID, creationID StatementCreationID, private StatementPrivateState) error {
	copyState := private.Clone()
	defer copyState.Zero()
	return backend.Stage(ctx, keyID, creationID, copyState)
}

// Abort destroys an unpublished private state locally and asks the bound
// backend to discard any staged copy. It is idempotent at the backend. An
// error may be ambiguous; retain p and retry Abort. Abort of a published key
// is ErrStatementClosed; retire its signer instead.
func (p *StatementProvisioning) Abort(ctx context.Context) error {
	if p == nil || p.state == nil {
		return fmt.Errorf("%w: nil or zero-value StatementProvisioning", ErrUsage)
	}
	if p.state.held == nil || p.state.key == nil || p.state.held.backend == nil {
		return ErrStatementClosed
	}
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrUsage)
	}
	state := p.state
	if state.busy {
		return ErrStatementBusy
	}
	if state.phase == statementProvisioningPublished || state.phase == statementProvisioningZeroed {
		return ErrStatementClosed
	}
	state.busy = true
	defer func() { state.busy = false }()
	state.phase = statementProvisioningDiscarding
	// Once Abort begins, publishing is permanently disabled. Clearing before
	// the backend call keeps no period-zero copy alive through an ambiguous,
	// stalled or panicking Discard; retry needs only the public ids.
	state.held.private.Zero()
	state.held.private = nil
	if err := state.held.backend.Discard(ctx, state.key.id, state.creationID); err != nil {
		return fmt.Errorf("ake: discard statement state: %w", err)
	}
	state.phase = statementProvisioningZeroed
	return nil
}

// Zero clears only a key for which no Stage call has begun. It is idempotent.
// Once Publish has begun it does nothing: use Abort so a possibly staged
// backend copy is also destroyed and tombstoned. Zero never changes backend
// state.
func (p *StatementProvisioning) Zero() {
	if p == nil || p.state == nil || p.state.held == nil || p.state.phase == statementProvisioningZeroed {
		return
	}
	if p.state.phase != statementProvisioningNew || p.state.busy {
		return
	}
	p.state.held.private.Zero()
	p.state.held.private = nil
	p.state.phase = statementProvisioningZeroed
}

// RestoreStatementSigner binds a verified public key to a backend that
// already holds its private state. The first operation that requires a new
// signature validates that state against key; an exact retry may return a
// stored receipt without reading the current private state.
func RestoreStatementSigner(key *VerifiedStatementKey, backend StatementBackend) (*StatementSigner, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if !validVerifiedStatementKey(key) || backend == nil {
		return nil, fmt.Errorf("%w: nil verified statement key or backend", ErrUsage)
	}
	return newStatementSigner(key, backend), nil
}

func newStatementSigner(key *VerifiedStatementKey, backend StatementBackend) *StatementSigner {
	copyKey := *key
	state := &statementSignerState{held: &statementSignerHeld{key: &copyKey, backend: backend}}
	return &StatementSigner{state: state}
}

func validVerifiedStatementKey(key *VerifiedStatementKey) bool {
	return key != nil && key.id != (StatementKeyID{}) && key.identity != (PublicIdentity{}) && key.context != "" && key.scope != "" && validateStatementPublicKey(&key.public) == nil
}

// SignStatement signs statement with ML-DSA-87, Ed25519 and the next XMSS
// leaf. All three components cover the same canonical input. operationID must
// be nonzero and durable before the first call. An exact retry returns the
// backend's stored signature. State is advanced and durably committed before
// a new signature is returned. The content may be empty.
func (s *StatementSigner) SignStatement(ctx context.Context, operationID StatementOperationID, statement []byte) ([]byte, error) {
	return s.signStatementKind(ctx, operationID, statementKindOrdinary, statement)
}

// SignStatementSuccessor authorizes successor with this key's reserved final
// XMSS leaf. It verifies that successor is the identity-certified next
// generation with this key as predecessor, burns every unused ordinary leaf
// inside the atomic transaction, and leaves this key exhausted. Before this
// call, publish and durably store the exact successor certificate together
// with the operation id and transition intent. Retain them until the exact
// retry has returned its authorization and the transition is delivered and
// durably pinned. Then retire this signer. Losing the certificate after this
// call commits can strand the lineage because no other successor can be
// authorized. An exact operation retry returns the same authorization.
func (s *StatementSigner) SignStatementSuccessor(ctx context.Context, operationID StatementOperationID, successor *StatementKeyCertificate) ([]byte, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if s == nil || s.state == nil {
		return nil, fmt.Errorf("%w: nil or zero-value StatementSigner", ErrUsage)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrUsage)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := s.Key()
	if key == nil {
		return nil, ErrStatementClosed
	}
	if key.generation == ^uint64(0) {
		return nil, ErrStatementExhausted
	}
	verified, err := verifyStatementKeyAt(successor, key.identity, key.context, key.scope, key.generation+1, key.id)
	if err != nil {
		return nil, err
	}
	if verified.predecessor != key.id {
		return nil, ErrKeyMismatch
	}
	body, err := statementCertificateBody(successor)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	return s.signStatementKind(ctx, operationID, statementKindSuccessor, body)
}

func (s *StatementSigner) signStatementKind(ctx context.Context, operationID StatementOperationID, kind byte, statement []byte) ([]byte, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if s == nil || s.state == nil {
		return nil, fmt.Errorf("%w: nil or zero-value StatementSigner", ErrUsage)
	}
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", ErrUsage)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if operationID == (StatementOperationID{}) {
		return nil, fmt.Errorf("%w: zero statement operation id", ErrUsage)
	}
	state := s.state
	state.mu.Lock()
	if state.closed || state.retiring || state.held == nil || state.held.backend == nil || !validVerifiedStatementKey(state.held.key) {
		state.mu.Unlock()
		return nil, ErrStatementClosed
	}
	backend, key := state.held.backend, state.held.key
	state.inFlight++
	state.mu.Unlock()
	defer func() {
		state.mu.Lock()
		state.inFlight--
		if state.closed && state.inFlight == 0 {
			state.held = nil
		}
		state.mu.Unlock()
	}()
	request := statementRequestDigest(key.id, kind, statement)
	contentDigest := sha512.Sum384(statement)
	guard := newStatementUpdate(key, kind, contentDigest)
	defer guard.close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	receipt, err := backend.Transact(ctx, key.id, operationID, request, guard.call)
	// The callback's contract ends when Transact returns, before an error's
	// formatting methods or receipt verification can call arbitrary code.
	guard.close()
	if err != nil {
		return nil, fmt.Errorf("ake: sign statement transaction: %w", err)
	}
	if err := verifyStatementReceiptDigestKind(key, kind, contentDigest, receipt); err != nil {
		return nil, fmt.Errorf("%w: backend returned an invalid statement receipt", ErrStatementState)
	}
	return append([]byte(nil), receipt...), nil
}

// Close closes this signer handle. It is idempotent and does not modify the
// backend's durable state. Once Retire has begun, Close returns
// ErrStatementBusy so an ambiguous retirement can still be retried through
// this handle.
func (s *StatementSigner) Close() error {
	if s == nil || s.state == nil {
		return fmt.Errorf("%w: nil or zero-value StatementSigner", ErrUsage)
	}
	state := s.state
	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		return nil
	}
	if state.retiring || state.retireInProgress {
		state.mu.Unlock()
		return ErrStatementBusy
	}
	state.closed = true
	if state.inFlight == 0 {
		state.held = nil
	}
	state.mu.Unlock()
	return nil
}

// Retire asks the backend to durably destroy this key's current private state
// and then closes the signer. Backend retirement is idempotent. An error may
// be ambiguous; the signer remains open only so Retire can be retried, and
// applications must not call SignStatement after beginning retirement. The
// backend must serialize Retire against Transact so that either a transaction
// commits first or retirement prevents it from starting.
func (s *StatementSigner) Retire(ctx context.Context) error {
	if s == nil || s.state == nil {
		return fmt.Errorf("%w: nil or zero-value StatementSigner", ErrUsage)
	}
	if ctx == nil {
		return fmt.Errorf("%w: nil context", ErrUsage)
	}
	state := s.state
	state.mu.Lock()
	if state.closed || state.held == nil || state.held.backend == nil || !validVerifiedStatementKey(state.held.key) {
		state.mu.Unlock()
		return ErrStatementClosed
	}
	if state.retireInProgress {
		state.mu.Unlock()
		return ErrStatementBusy
	}
	state.retiring = true
	if state.inFlight != 0 {
		state.mu.Unlock()
		return ErrStatementBusy
	}
	state.retireInProgress = true
	backend, keyID := state.held.backend, state.held.key.id
	state.mu.Unlock()
	retireReturned := false
	defer func() {
		if !retireReturned {
			state.mu.Lock()
			state.retireInProgress = false
			state.mu.Unlock()
		}
	}()
	err := backend.Retire(ctx, keyID)
	state.mu.Lock()
	state.retireInProgress = false
	retireReturned = true
	if err != nil {
		state.mu.Unlock()
		return fmt.Errorf("ake: retire statement state: %w", err)
	}
	state.closed = true
	state.held = nil
	state.mu.Unlock()
	return nil
}

// Key returns the signer's verified public key, or nil after Close.
func (s *StatementSigner) Key() *VerifiedStatementKey {
	if s == nil || s.state == nil {
		return nil
	}
	state := s.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.held == nil || !validVerifiedStatementKey(state.held.key) {
		return nil
	}
	copyKey := *state.held.key
	return &copyKey
}

type statementUpdate struct {
	mu     sync.Mutex
	key    *VerifiedStatementKey
	kind   byte
	digest [sha512.Size384]byte
	open   bool
	used   bool
}

func newStatementUpdate(key *VerifiedStatementKey, kind byte, digest [sha512.Size384]byte) *statementUpdate {
	return &statementUpdate{key: key, kind: kind, digest: digest, open: true}
}

func (u *statementUpdate) call(current StatementPrivateState) (StatementPrivateState, []byte, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.open || u.used {
		return nil, nil, fmt.Errorf("%w: statement update callback reused or called after Transact", ErrStatementState)
	}
	u.used = true
	if fips140.Enforced() {
		return nil, nil, ErrStatementUnavailable
	}
	state, err := parseStatementState(current, u.key)
	if err != nil {
		return nil, nil, err
	}
	defer state.zero()
	if state.index >= xmss.LeafCount || (u.kind == statementKindOrdinary && state.index >= xmss.LeafCount-1) {
		return nil, nil, ErrStatementExhausted
	}
	signingIndex := state.index
	signingState := &state.evolving
	var advancedState [xmss.N]byte
	if u.kind == statementKindSuccessor {
		if err := xmss.Advance(&state.evolving, xmss.LeafCount-1-state.index, &advancedState); err != nil {
			return nil, nil, fmt.Errorf("%w: advance XMSS state for successor", ErrStatementState)
		}
		signingState = &advancedState
		signingIndex = xmss.LeafCount - 1
	}
	defer clear(advancedState[:])
	input := statementInputDigest(u.key.id, signingIndex, u.kind, u.digest)
	defer clear(input)
	xmssPublic := u.key.public[mldsa.MLDSA87PublicKeySize+ed25519.PublicKeySize:]
	var publicKey xmss.PublicKey
	copy(publicKey[:], xmssPublic)
	var xmssSignature xmss.Signature
	var nextState [xmss.N]byte
	if err := xmss.Sign(signingState, &state.randomizer, &publicKey, state.tree, signingIndex, input, &xmssSignature, &nextState); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrStatementState, err)
	}
	defer clear(xmssSignature[:])
	defer clear(nextState[:])
	mlPrivate, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), state.mlSeed[:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: restore statement ML-DSA key", ErrStatementState)
	}
	defer func() { *mlPrivate = mldsa.PrivateKey{} }()
	edPrivate := ed25519.NewKeyFromSeed(state.edSeed[:])
	defer zero(edPrivate)
	staticSignature, err := signCompositeKeys(mlPrivate, edPrivate, statementSignatureLabel, input, false)
	if err != nil {
		return nil, nil, err
	}
	defer clear(staticSignature)
	receipt := marshalStatementSignature(u.key.id, signingIndex, u.kind, staticSignature, xmssSignature[:])
	if err := verifyStatementReceiptDigestKind(u.key, u.kind, u.digest, receipt); err != nil {
		clear(receipt)
		return nil, nil, fmt.Errorf("%w: generated statement signature did not verify", ErrStatementState)
	}
	next := encodeStatementState(signingIndex+1, state.mlSeed[:], state.edSeed[:], nextState[:], state.randomizer[:], state.tree)
	next.setKeyID(u.key.id)
	next.rechecksum()
	return next, receipt, nil
}

func (u *statementUpdate) close() {
	u.mu.Lock()
	u.open = false
	clear(u.digest[:])
	u.mu.Unlock()
}

// VerifyStatement verifies all three signature components for statement under
// key and returns its XMSS leaf index. It is stateless: applications enforce
// their own replay, authorization and monotonic-position policy. An empty
// statement is valid. Verification is refused while FIPS 140-only enforcement
// is active.
func VerifyStatement(key *VerifiedStatementKey, statement, signature []byte) (uint32, error) {
	return verifyStatementKind(key, statementKindOrdinary, statement, signature)
}

// VerifyStatementSuccessor verifies successor as the next certified
// generation of current and verifies authorization as current's
// domain-separated final-leaf statement over the canonical successor body.
// On success the returned key is suitable for replacing the caller's durable
// pin. The caller performs that replacement atomically with recording the
// transition, and never accepts a sibling successor for the same generation.
func VerifyStatementSuccessor(current *VerifiedStatementKey, successor *StatementKeyCertificate, authorization []byte) (*VerifiedStatementKey, error) {
	if fips140.Enforced() {
		return nil, ErrStatementUnavailable
	}
	if !validVerifiedStatementKey(current) {
		return nil, fmt.Errorf("%w: invalid current statement key", ErrUsage)
	}
	if current.generation == ^uint64(0) {
		return nil, ErrStatementExhausted
	}
	next, err := verifyStatementKeyAt(successor, current.identity, current.context, current.scope, current.generation+1, current.id)
	if err != nil {
		return nil, err
	}
	body, err := statementCertificateBody(successor)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	index, err := verifyStatementKind(current, statementKindSuccessor, body, authorization)
	if err != nil {
		return nil, err
	}
	if index != xmss.LeafCount-1 {
		return nil, ErrInvalidSignature
	}
	return next, nil
}

func verifyStatementKind(key *VerifiedStatementKey, kind byte, statement, signature []byte) (uint32, error) {
	if fips140.Enforced() {
		return 0, ErrStatementUnavailable
	}
	if !validVerifiedStatementKey(key) {
		return 0, fmt.Errorf("%w: invalid verified statement key", ErrUsage)
	}
	if len(signature) != StatementSignatureSize {
		return 0, fmt.Errorf("%w: statement signature is %d bytes, want %d", ErrWire, len(signature), StatementSignatureSize)
	}
	digest := sha512.Sum384(statement)
	return verifyStatementDigestKind(key, kind, digest, signature)
}

func verifyStatementDigestKind(key *VerifiedStatementKey, kind byte, digest [sha512.Size384]byte, signature []byte) (uint32, error) {
	if fips140.Enforced() {
		return 0, ErrStatementUnavailable
	}
	if !validVerifiedStatementKey(key) {
		return 0, fmt.Errorf("%w: invalid verified statement key", ErrUsage)
	}
	parsed, err := parseStatementSignature(signature)
	if err != nil {
		return 0, err
	}
	if parsed.keyID != key.id {
		return 0, ErrKeyMismatch
	}
	if parsed.kind != kind {
		return 0, ErrInvalidSignature
	}
	if (kind == statementKindOrdinary && parsed.index >= xmss.LeafCount-1) ||
		(kind == statementKindSuccessor && parsed.index != xmss.LeafCount-1) {
		return 0, ErrInvalidSignature
	}
	input := statementInputDigest(key.id, parsed.index, parsed.kind, digest)
	defer clear(input)
	ml, ed, xmssPublic := statementPublicParts(&key.public)
	staticOK := verifyCompositeParts(ml, ed, statementSignatureLabel, input, parsed.static)
	xmssOK := xmss.Verify(xmssPublic, input, parsed.xmss)
	if !staticOK || !xmssOK {
		return 0, ErrInvalidSignature
	}
	return parsed.index, nil
}

func verifyStatementReceiptDigestKind(key *VerifiedStatementKey, kind byte, digest [sha512.Size384]byte, receipt []byte) error {
	_, err := verifyStatementDigestKind(key, kind, digest, receipt)
	return err
}

func statementInput(keyID StatementKeyID, index uint32, kind byte, statement []byte) []byte {
	digest := sha512.Sum384(statement)
	return statementInputDigest(keyID, index, kind, digest)
}

func statementInputDigest(keyID StatementKeyID, index uint32, kind byte, digest [sha512.Size384]byte) []byte {
	out := make([]byte, 0, len(statementInputLabel)+len(keyID)+4+1+len(digest))
	out = append(out, statementInputLabel...)
	out = append(out, keyID[:]...)
	out = binary.BigEndian.AppendUint32(out, index)
	out = append(out, kind)
	out = append(out, digest[:]...)
	return out
}

func statementRequestDigest(keyID StatementKeyID, kind byte, statement []byte) StatementDigest {
	// The index is intentionally absent: an exact retry does not know it
	// until the backend identifies or creates the transaction.
	h := sha512.New384()
	_, _ = h.Write([]byte(statementInputLabel))
	_, _ = h.Write(keyID[:])
	_, _ = h.Write([]byte{kind})
	_, _ = h.Write(statement)
	var digest StatementDigest
	h.Sum(digest[:0])
	return digest
}

// ID returns the key's certificate-body digest.
func (k *VerifiedStatementKey) ID() StatementKeyID {
	if k == nil {
		return StatementKeyID{}
	}
	return k.id
}

// Identity returns the ake identity that certified the key.
func (k *VerifiedStatementKey) Identity() PublicIdentity {
	if k == nil {
		return PublicIdentity{}
	}
	return k.identity
}

// Context returns the key's certified deployment context.
func (k *VerifiedStatementKey) Context() string {
	if k == nil {
		return ""
	}
	return k.context
}

// Scope returns the key's certified authorization scope.
func (k *VerifiedStatementKey) Scope() string {
	if k == nil {
		return ""
	}
	return k.scope
}

// Generation returns the key's certified rotation generation.
func (k *VerifiedStatementKey) Generation() uint64 {
	if k == nil {
		return 0
	}
	return k.generation
}

// Predecessor returns the certified predecessor id, or zero for an initial
// key.
func (k *VerifiedStatementKey) Predecessor() StatementKeyID {
	if k == nil {
		return StatementKeyID{}
	}
	return k.predecessor
}

// PublicKey returns the complete hybrid statement public key.
func (k *VerifiedStatementKey) PublicKey() StatementPublicKey {
	if k == nil {
		return StatementPublicKey{}
	}
	return k.public
}

// Pin returns the complete public trust state needed to restore this verified
// key without replaying its certificate chain. The caller protects it from
// rollback and replacement.
func (k *VerifiedStatementKey) Pin() StatementKeyPin {
	if k == nil {
		return StatementKeyPin{}
	}
	return StatementKeyPin{
		ID:          k.id,
		Identity:    k.identity,
		Context:     k.context,
		Scope:       k.scope,
		Generation:  k.generation,
		Predecessor: k.predecessor,
	}
}

func cloneStatementCertificate(c *StatementKeyCertificate) *StatementKeyCertificate {
	if c == nil {
		return nil
	}
	out := *c
	out.Signature = append([]byte(nil), c.Signature...)
	return &out
}
