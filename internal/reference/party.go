// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"container/list"
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// Domain-separation labels for the reference deployment. A real
// application chooses its own unique, versioned values.
const (
	// SignContext binds signed-prekey signatures to this deployment.
	SignContext = "ake-reference-spk-v1"
	// SessionInfo is the HKDF label for derived session secrets.
	SessionInfo = "ake-reference-session-v1"
)

var (
	// ErrIdentityUnknown reports an operation for a peer whose trusted identity
	// has not been configured explicitly.
	ErrIdentityUnknown = errors.New("reference: peer identity is not trusted")
	// ErrIdentityPinMismatch reports a peer presenting a different identity key
	// than the one configured by Trust.
	ErrIdentityPinMismatch = errors.New("reference: peer identity key does not match trusted key")
	// ErrPartyClosed reports use of a Party after Close.
	ErrPartyClosed = errors.New("reference: party is closed")
)

// rotationAttempts bounds how many times one call retries a held rotation's
// outstanding Publish or Abort before returning with the rotation still held.
const (
	rotationAttempts             = 3
	verificationFutureSkew       = time.Minute
	openedHandshakeLimit         = 1024
	pendingHandshakeLimit        = 64
	pendingHandshakePerPeerLimit = 8
	pendingHandshakeTTL          = 5 * time.Minute
)

// Envelope is the unit that crosses the wire between parties: the
// handshake data plus one AEAD-sealed payload. A production system maps
// this onto its transport frame.
type Envelope struct {
	SenderID       string
	RecipientID    string
	InitialMessage []byte // ake wire format
	Nonce          []byte
	Ciphertext     []byte
}

// Party is one endpoint: an identity, a prekey.Manager backed by the
// illustrative authoritative store, and an explicit trusted-identity map. Not
// safe for concurrent use — a production runtime owns its own synchronization.
//
// A reserved key whose handshake never arrives lingers in the local pool
// indefinitely; a production adapter needs a reservation-expiry or GC
// policy for orphaned one-time keys.
//
// The backend implements both prekey.Backend and ake.OneTimePreKeyStore. Its
// monotonic tombstones are the rollback-sensitive state that prevents a
// restored private record from being honoured twice. Party itself does not
// implement the store, so a *Party is no ake.OneTimePreKeyStore. Export,
// which copies the party's durable state for a restart, is the one method
// that hands out private keys, its unused one-time prekeys among them.
//
// After Close, every error-returning operation except the idempotent Close
// reports ErrPartyClosed; accessors such as PublicIdentity and GroupKeyID
// return zero or empty values.
type Party struct {
	ID  string
	dir *Directory

	identity *ake.Identity
	prekeys  *prekey.Manager
	backend  *partyBackend
	rotation *heldRotation // candidate epoch not yet published or aborted
	// replenishment is a batch whose Commit has not succeeded and that Abort
	// has not yet released; see settleReplenishment.
	replenishment *prekey.Replenishment

	// These aliases exist only for quiescent package-internal invariant tests.
	// A real adapter must never expose its authoritative maps or let callers
	// read them without its lock; the backend remains their sole mutator here.
	otks     map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair
	consumed map[ake.OneTimePreKeyID]struct{}

	peers        map[string]ake.PublicIdentity // identities configured by Trust
	seen         map[string]*list.Element      // bounded shortcut: opened-handshake fingerprint -> order
	seenOrder    list.List                     // oldest opened-handshake fingerprint first
	pendingMu    sync.Mutex                    // protects timer-driven pending expiry
	pending      map[string]*pendingHandshake  // initial-message fingerprint -> confirmation state
	pendingOrder list.List                     // oldest retained handshake first
	groupSeen    map[string]struct{}           // replay guard: opened group-message fingerprints

	// Shared group key (see Cluster). Held per member, distributed and
	// rotated over pairwise ake sessions. A pending epoch is staged during
	// the prepare phase of a rotation and only activated on commit; if the
	// rotation fails to reach a quorum, no member activates the candidate.
	// The keys themselves are in partyKeys.
	groupKeyID   string
	pendingKeyID string

	// The id of the eternal initial key (see partyKeys).
	initialKeyID string

	// The group keys, which NewParty sets and nothing replaces.
	*partyKeyHolder
}

// partyKeyHolder puts a Party's group keys two pointers away from the
// Party. fmt prints the fields of a Party it reaches through a field that
// is not exported without calling its Format; with a verb that does not
// apply to a pointer, such as %s or %q, it follows the first pointer it
// meets there and prints an address for the second, so a Party held by
// value prints an address in place of the keys. Close clears them through
// these pointers, which stay.
type partyKeyHolder struct{ *partyKeys }

// partyKeys holds a Party's group keys.
type partyKeys struct {
	groupKey   []byte
	pendingKey []byte

	// Eternal initial key, which NewCluster derives once from the cluster
	// secret and Join copies to every member, never rotated — the
	// last-resort recovery epoch every member holds (see Cluster recovery).
	initialKey []byte
}

type pendingHandshake struct {
	initiator ake.PublicIdentity
	session   *ake.PendingSession
	// deadline is when the entry expires. The timer removes the entry then,
	// and a retry that takes the lock before the timer's callback checks it
	// itself.
	deadline time.Time
	timer    *time.Timer
	order    *list.Element
}

// heldRotation is a prepared candidate epoch that has not reached a terminal
// state. prekey forbids dropping it. After a failed Stage it permits Stage
// again or Abort, after a definite ErrNotPublished Publish again or Abort,
// and after an ambiguous Publish only another Publish of the same Rotation.
// This reference resolves the first two cases by Abort, which is its own
// choice and not a rule of prekey.
type heldRotation struct {
	rotation  *prekey.Rotation
	abort     bool  // resolve by Abort rather than Publish; set until Stage succeeds
	ambiguous bool  // a Publish failed without ErrNotPublished; Abort is forbidden
	cause     error // why the candidate is being aborted
}

// checkOpen reports ErrPartyClosed for a nil or closed Party.
func (p *Party) checkOpen() error {
	if p == nil || p.identity == nil || p.prekeys == nil || p.backend == nil {
		return ErrPartyClosed
	}
	return nil
}

// PublicIdentity returns the party's public identity key.
func (p *Party) PublicIdentity() ake.PublicIdentity {
	if p == nil || p.identity == nil {
		return ake.PublicIdentity{}
	}
	return p.identity.Public()
}

// Trust configures the identity key expected for peerID. It is deliberately
// explicit: the untrusted Directory and an incoming message are never trust
// roots. Repeating the same binding is safe; changing an existing binding is
// refused so identity rotation requires an application-level policy.
func (p *Party) Trust(peerID string, key ake.PublicIdentity) error {
	if err := p.checkOpen(); err != nil {
		return err
	}
	if peerID == "" {
		return fmt.Errorf("reference: peer id is required")
	}
	if existing, ok := p.peers[peerID]; ok && existing != key {
		return fmt.Errorf("%w: peer %q", ErrIdentityPinMismatch, peerID)
	}
	p.peers[peerID] = key
	return nil
}

// NewParty creates a party with a fresh identity. Call Publish before
// peers can initiate to it.
func NewParty(id string, dir *Directory) (*Party, error) {
	if id == "" {
		return nil, fmt.Errorf("reference: party id must not be empty")
	}
	if dir == nil {
		return nil, fmt.Errorf("reference: directory is required")
	}
	identity, err := ake.NewIdentity()
	if err != nil {
		return nil, err
	}
	backend := newPartyBackend(id, dir, identity)
	manager, err := prekey.NewManager(identity, backend, nil)
	if err != nil {
		identity.Zero()
		return nil, err
	}
	return &Party{
		ID:             id,
		dir:            dir,
		identity:       identity,
		prekeys:        manager,
		backend:        backend,
		otks:           backend.otks,
		peers:          make(map[string]ake.PublicIdentity),
		seen:           make(map[string]*list.Element),
		pending:        make(map[string]*pendingHandshake),
		consumed:       backend.tombstones,
		groupSeen:      make(map[string]struct{}),
		partyKeyHolder: &partyKeyHolder{new(partyKeys)},
	}, nil
}

// Restart rebuilds the identity from the private and public values of the
// live identity it replaces, which stand in for a deployment's separately
// stored identity and its trusted public pin, and rebuilds the
// prekey.Manager from the backend's authoritative state. It simulates a
// process restart while keeping this in-memory backend alive: volatile
// handshake fingerprints and retained pending handshakes are lost, but OTK
// tombstones, the timestamp floor with the context and party kept beside
// it, the floors of the peers' bundles this party verified, completed
// replenishment IDs, and current and grace epochs survive. Record channels
// are independent process-lifetime objects and must be established again by
// the caller. Party.Export and RestoreParty restart a party from separately
// stored state instead, with a new Party.
//
// A held replenishment or rotation (see Publish) is settled first, and Restart
// refuses while either remains unsettled: a real restart loses the Rotation,
// so a durable backend must reconcile that candidate before RestoreManager.
// Restart also refuses restored state that prekey.RestoreManager rejects, such
// as a timestamp floor beyond the allowed clock skew (prekey.ErrEpochFuture);
// the Party then keeps its current state, where a real process would refuse to
// start.
func (p *Party) Restart() error {
	if err := p.checkOpen(); err != nil {
		return err
	}
	if err := p.settleReplenishment(); err != nil {
		return err
	}
	if _, err := p.settleRotation(); err != nil {
		return err
	}
	private, err := p.identity.Private()
	if err != nil {
		return err
	}
	defer clear(private)
	restoredIdentity, err := ake.IdentityFromPrivate(private, p.identity.Public())
	if err != nil {
		return err
	}
	state, err := p.backend.restoreState(restoredIdentity)
	if err != nil {
		restoredIdentity.Zero()
		return err
	}
	restoredManager, err := prekey.RestoreManager(restoredIdentity, p.backend, state)
	if err != nil {
		zeroRestoreState(state)
		restoredIdentity.Zero()
		return err
	}
	if err := p.prekeys.Close(); err != nil {
		_ = restoredManager.Close()
		restoredIdentity.Zero()
		return err
	}
	oldIdentity := p.identity
	p.backend.rebindIdentity(restoredIdentity)
	p.identity = restoredIdentity
	p.prekeys = restoredManager
	p.seen = make(map[string]*list.Element)
	p.seenOrder.Init()
	p.clearPendingHandshakes()
	oldIdentity.Zero()
	return nil
}

// Close scrubs the process-local manager, illustrative backend, identity, and
// group keys. It does not withdraw public directory records. Close first tries
// to settle a held replenishment or rotation and fails, leaving the Party
// open, while one remains. Repeating Close after success returns nil.
func (p *Party) Close() error {
	if p == nil {
		return nil
	}
	if err := p.settleReplenishment(); err != nil {
		return err
	}
	if _, err := p.settleRotation(); err != nil {
		return err
	}
	if p.prekeys != nil {
		if err := p.prekeys.Close(); err != nil {
			return err
		}
	}
	if p.backend != nil {
		p.backend.destroy()
	}
	if p.identity != nil {
		p.identity.Zero()
	}
	// A Party that NewParty did not make has no group keys to clear.
	if h := p.partyKeyHolder; h != nil && h.partyKeys != nil {
		k := h.partyKeys
		clear(k.groupKey)
		clear(k.pendingKey)
		clear(k.initialKey)
		k.groupKey, k.pendingKey, k.initialKey = nil, nil, nil
	}
	p.clearPendingHandshakes()
	p.groupKeyID, p.pendingKeyID, p.initialKeyID = "", "", ""
	p.prekeys = nil
	p.backend = nil
	p.identity = nil
	p.otks = nil
	p.consumed = nil
	return nil
}

func zeroRestoreState(state prekey.RestoreState) {
	if state.Current != nil {
		state.Current.Zero()
	}
	if state.Previous != nil {
		state.Previous.Zero()
	}
}

// Publish creates the initial managed signed-prekey epoch, or replenishes the
// current epoch after it has been published. The backend atomically persists
// private records and replaces or extends the public directory inventory.
//
// A publication whose backend result stays ambiguous after bounded retries
// leaves its prekey.Rotation held rather than dropped, and a later Publish first
// resumes that same Rotation. While it stays unsettled, Publish
// returns an error wrapping prekey.ErrRotationPending: the manager is busy, and
// the caller retries later rather than preparing anything new. A retry that
// publishes the held Rotation has completed the earlier request and returns
// without preparing another batch; Publish continues only when the held
// candidate was aborted instead.
//
// A replenishment whose Commit fails is abandoned with Replenishment.Abort.
// The Party holds the batch from before Commit until that Abort succeeds, so a
// Commit that exits abnormally leaves it held rather than dropped, and the next
// Publish, RotateSignedPreKey, DropPreviousSignedPreKey, Restart or Close
// abandons it first. Either way a batch that did commit stays public.
func (p *Party) Publish(freshOTKs int) error {
	if err := p.checkOpen(); err != nil {
		return err
	}
	if freshOTKs <= 0 {
		return fmt.Errorf("reference: positive one-time-prekey count required")
	}
	if err := p.settleReplenishment(); err != nil {
		return err
	}
	if published, err := p.settleRotation(); err != nil || published {
		return err
	}
	if p.prekeys.CurrentID() == (ake.SignedPreKeyID{}) {
		params, err := p.nextSignParams()
		if err != nil {
			return err
		}
		rotation, err := p.prekeys.PrepareRotation(params, freshOTKs)
		if err != nil {
			return err
		}
		return p.publishRotation(rotation)
	}
	replenishment, err := p.prekeys.PrepareReplenishment(freshOTKs)
	if err != nil {
		return err
	}
	p.replenishment = replenishment
	if err := replenishment.Commit(context.Background()); err != nil {
		if abortErr := p.settleReplenishment(); abortErr != nil {
			return errors.Join(err, abortErr)
		}
		return err
	}
	p.replenishment = nil
	return nil
}

// RotateSignedPreKey replaces the signed prekey and republishes, keeping
// the previous pair so in-flight handshakes against the old bundle still
// decrypt during the grace window (see Receive). Callers drop the
// previous pair on their own schedule via DropPreviousSignedPreKey.
//
// The window MUST be time-bounded: until DropPreviousSignedPreKey runs,
// the old medium-term private stays in memory and every handshake made
// against the old bundle remains exposed to its compromise. While that grace
// epoch is retained, another rotation fails with prekey.ErrGraceActive.
//
// A rotation left held by an earlier call is resumed instead of preparing a
// new one; RotateSignedPreKey returns nil once that earlier candidate publishes.
// A held replenishment is abandoned first (see Publish).
func (p *Party) RotateSignedPreKey() error {
	if err := p.checkOpen(); err != nil {
		return err
	}
	if err := p.settleReplenishment(); err != nil {
		return err
	}
	if p.rotation != nil {
		published, err := p.settleRotation()
		if err != nil || published {
			return err
		}
	}
	if p.prekeys.CurrentID() == (ake.SignedPreKeyID{}) {
		return errors.New("reference: nothing published yet")
	}
	// Preserve the Manager's documented error precedence. Computing a future
	// candidate timestamp is unnecessary while the previous epoch is still in
	// grace, and at the timestamp ceiling could otherwise hide ErrGraceActive.
	if p.prekeys.PreviousID() != (ake.SignedPreKeyID{}) {
		return prekey.ErrGraceActive
	}
	available, err := p.dir.OneTimeKeyCount(p.ID)
	if err != nil {
		return err
	}
	available = rotationInventory(available)
	params, err := p.nextSignParams()
	if err != nil {
		return err
	}
	rotation, err := p.prekeys.PrepareRotation(params, available)
	if err != nil {
		return err
	}
	return p.publishRotation(rotation)
}

// rotationInventory turns the directory's current count into the size of a
// fresh epoch. Replenishment may make the aggregate inventory exceed the
// per-operation limit, so rotation caps rather than wedges there.
func rotationInventory(available int) int {
	if available < 1 {
		return 1
	}
	return min(available, ake.MaxOneTimePreKeys)
}

// DropPreviousSignedPreKey ends the rotation grace window, tombstones every
// remaining OTK bound to it, and scrubs the old private material as far as its
// implementation permits. A held replenishment is abandoned first (see
// Publish): the manager refuses to retire while one is outstanding.
func (p *Party) DropPreviousSignedPreKey() error {
	if err := p.checkOpen(); err != nil {
		return err
	}
	if err := p.settleReplenishment(); err != nil {
		return err
	}
	return p.prekeys.RetirePrevious(context.Background())
}

// ReplenishIfLow publishes a fresh batch when the directory's available
// one-time-key inventory drops below low — the low-watermark policy.
func (p *Party) ReplenishIfLow(low, batch int) (replenished bool, err error) {
	if err := p.checkOpen(); err != nil {
		return false, err
	}
	n, err := p.dir.OneTimeKeyCount(p.ID)
	if err != nil {
		return false, err
	}
	if n >= low {
		return false, nil
	}
	return true, p.Publish(batch)
}

// nextSignParams returns the params of the party's next signed prekey: the
// clock's second, or the second after the timestamp floor when the clock
// does not lead the floor. Both are compared and advanced as Unix seconds
// (timestampBefore). It refuses a successor beyond the future-skew limit the
// same package uses when it verifies a peer, rather than publishing an epoch
// no peer following the example can accept.
func (p *Party) nextSignParams() (ake.SignParams, error) {
	now := time.Now().UTC().Truncate(time.Second)
	wall := now
	p.backend.mu.Lock()
	if floor := p.backend.timestampFloor; !floor.IsZero() && !timestampBefore(floor, now) {
		// Compare before adding one. Besides expressing the actual requirement
		// (the successor must fit), this refuses a corrupt MaxInt64 floor rather
		// than wrapping its Unix second.
		if floor.Unix() >= wall.Add(verificationFutureSkew).Unix() {
			p.backend.mu.Unlock()
			return ake.SignParams{}, errors.New("reference: signed-prekey timestamp would exceed the verification future-skew limit")
		}
		now = time.Unix(floor.Unix()+1, 0).UTC()
	}
	p.backend.mu.Unlock()
	if now.Unix() > wall.Add(verificationFutureSkew).Unix() {
		return ake.SignParams{}, errors.New("reference: signed-prekey timestamp would exceed the verification future-skew limit")
	}
	return ake.SignParams{Context: SignContext, PartyID: p.ID, Timestamp: now}, nil
}

// publishRotation stages and publishes a candidate epoch under prekey's
// Rotation contract. A Stage failure is ambiguous, so the candidate is aborted:
// Abort asks the backend to discard whatever may have been staged. A first
// Publish that wraps prekey.ErrNotPublished proves nothing became public, so
// the candidate is aborted too. Any other Publish failure is ambiguous — the
// epoch may already be public — and permits only retrying Publish on the same
// Rotation.
//
// When bounded retries do not settle the candidate, the Party keeps the
// Rotation and resumes it on the next Publish, RotateSignedPreKey, Restart or
// Close; dropping it would wedge the manager. A durable adapter must likewise
// keep the Rotation, or, after a crash loses it, have the backend finish or
// discard the candidate before RestoreManager.
//
// The Rotation is held, marked for Abort, before Stage runs backend code. A
// Stage that panics or exits its goroutine leaves the candidate where only
// Abort is valid, and the next settling call aborts it; only a Stage that
// returns nil clears the mark.
func (p *Party) publishRotation(rotation *prekey.Rotation) error {
	held := &heldRotation{rotation: rotation, abort: true}
	p.rotation = held
	if err := rotation.Stage(context.Background()); err != nil {
		held.cause = err
	} else {
		held.abort = false
	}
	published, err := p.settleRotation()
	if err != nil {
		return err
	}
	if !published {
		return held.cause
	}
	return nil
}

// settleRotation retries the held rotation's outstanding Publish or Abort at
// most rotationAttempts times and releases it once it has published or
// aborted. It returns an error, wrapping prekey.ErrRotationPending, only while
// the rotation remains held.
func (p *Party) settleRotation() (published bool, err error) {
	held := p.rotation
	if held == nil {
		return false, nil
	}
	ctx := context.Background()
	for range rotationAttempts {
		if held.abort {
			if err = held.rotation.Abort(ctx); err == nil {
				p.rotation = nil
				return false, nil
			}
			continue
		}
		err = held.rotation.Publish(ctx)
		switch {
		case err == nil:
			p.rotation = nil
			return true, nil
		case !held.ambiguous && errors.Is(err, prekey.ErrNotPublished):
			held.abort, held.cause = true, err
		default:
			held.ambiguous = true
		}
	}
	return false, fmt.Errorf("reference: signed-prekey rotation unsettled after %d attempts (%w): %w",
		rotationAttempts, prekey.ErrRotationPending, err)
}

// settleReplenishment abandons a held replenishment with Abort and releases it.
// Abort never calls the backend, so it is safe after a failed or abnormal
// Commit: a batch that committed stays durable and public, and one that did
// not is dropped. It returns an error, wrapping prekey.ErrReplenishmentPending,
// only while the batch remains held.
func (p *Party) settleReplenishment() error {
	if p.replenishment == nil {
		return nil
	}
	if err := p.replenishment.Abort(); err != nil {
		return fmt.Errorf("reference: one-time-prekey replenishment unsettled (%w): %w",
			prekey.ErrReplenishmentPending, err)
	}
	p.replenishment = nil
	return nil
}

// untrust withdraws the identity configured for peerID: it removes the pin,
// and evicts and zeroes every pending handshake retained for the identity
// that was pinned, so that nothing admitted under the withdrawn pin can
// still release plaintext. Cluster.Leave and the rollback of a failed
// Cluster.Join call it.
func (p *Party) untrust(peerID string) {
	withdrawn, ok := p.peers[peerID]
	if !ok {
		return
	}
	delete(p.peers, peerID)
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	for key, pending := range p.pending {
		if pending.initiator == withdrawn {
			p.removePendingHandshakeLocked(key, pending)
			pending.session.Zero()
		}
	}
}

func (p *Party) trustedIdentity(peerID string) (ake.PublicIdentity, error) {
	key, ok := p.peers[peerID]
	if !ok {
		return ake.PublicIdentity{}, fmt.Errorf("%w: peer %q", ErrIdentityUnknown, peerID)
	}
	return key, nil
}

// retireOneTimeKey abandons a reservation this process created. It records a
// tombstone before scrubbing the private record.
func (p *Party) retireOneTimeKey(id ake.OneTimePreKeyID) {
	p.backend.retireOneTimeKey(id)
}

// handshakeAAD binds the two party names into the AEAD as application
// context. The Session already binds its transcript — both party ids, both
// identity keys, the ephemeral, and the KEM contribution — itself, so the
// names here repeat what the handshake binds: an application framing choice
// that ties each record to its sender and recipient by name as well.
func handshakeAAD(senderID, recipientID string) ([]byte, error) {
	return ake.BuildAAD([]byte(senderID), []byte(recipientID))
}

// handshakeFingerprint identifies an envelope for the replay guard: a
// collision-resistant hash over an injective (length-prefixed) encoding of
// the handshake message, nonce, and ciphertext. A replayed envelope is
// byte-identical and so reproduces the same fingerprint. The fields are
// streamed into the hash with uint64 length prefixes, so no field is copied
// and there is no size qualification.
func handshakeFingerprint(env *Envelope) string {
	h := sha512.New384()
	for _, f := range [][]byte{env.InitialMessage, env.Nonce, env.Ciphertext} {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(len(f)))
		h.Write(l[:])
		h.Write(f)
	}
	return string(h.Sum(nil))
}

// pendingHandshakeKey identifies the authenticated handshake rather than a
// particular delivery of its first record. A valid retransmission may carry
// the original ciphertext after an earlier copy was corrupted, so the
// pending-session cache must not include nonce or ciphertext in this key. It
// is the digest of the canonical signed-content prefix of InitialMessage,
// excluding its randomized composite-signature witness.
func pendingHandshakeKey(msg *ake.InitialMessage) (string, error) {
	digest, err := msg.Digest()
	if err != nil {
		return "", err
	}
	return string(digest[:]), nil
}

// hasSeenHandshake reports an exact replay retained by the bounded shortcut.
// The authoritative OTK tombstone remains the replay barrier after eviction.
func (p *Party) hasSeenHandshake(fingerprint string) bool {
	_, ok := p.seen[fingerprint]
	return ok
}

func (p *Party) rememberHandshake(fingerprint string) {
	if p.seen == nil {
		p.seen = make(map[string]*list.Element)
	}
	if _, ok := p.seen[fingerprint]; ok {
		return
	}
	if len(p.seen) == openedHandshakeLimit {
		oldest := p.seenOrder.Front()
		if oldest == nil {
			panic("reference: full handshake replay cache has no oldest entry")
		}
		key, ok := oldest.Value.(string)
		if !ok {
			panic("reference: handshake replay order contains a non-string key")
		}
		delete(p.seen, key)
		p.seenOrder.Remove(oldest)
	}
	p.seen[fingerprint] = p.seenOrder.PushBack(fingerprint)
}

func (p *Party) clearPendingHandshakes() {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	for key, pending := range p.pending {
		p.removePendingHandshakeLocked(key, pending)
		pending.session.Zero()
	}
}

func (p *Party) removePendingHandshakeLocked(key string, pending *pendingHandshake) {
	if pending.timer != nil {
		pending.timer.Stop()
	}
	if pending.order != nil {
		p.pendingOrder.Remove(pending.order)
		pending.order = nil
	}
	delete(p.pending, key)
}

func (p *Party) expirePendingHandshake(key string, expected *pendingHandshake) {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	if p.pending[key] != expected {
		return
	}
	p.removePendingHandshakeLocked(key, expected)
	expected.session.Zero()
}

func (p *Party) evictOldestPendingHandshakeLocked(initiator *ake.PublicIdentity) bool {
	for elem := p.pendingOrder.Front(); elem != nil; elem = elem.Next() {
		key, ok := elem.Value.(string)
		if !ok {
			panic("reference: pending-handshake order contains a non-string key")
		}
		pending := p.pending[key]
		if pending == nil {
			panic("reference: pending-handshake order is inconsistent with its map")
		}
		if initiator != nil && pending.initiator != *initiator {
			continue
		}
		p.removePendingHandshakeLocked(key, pending)
		pending.session.Zero()
		return true
	}
	return false
}

// heaviestPendingPeerLocked returns the initiator holding the most pending
// handshakes. Walking in insertion order makes a tie resolve to the peer whose
// oldest entry is oldest.
func (p *Party) heaviestPendingPeerLocked(counts map[ake.PublicIdentity]int) ake.PublicIdentity {
	var heaviest ake.PublicIdentity
	most := 0
	for elem := p.pendingOrder.Front(); elem != nil; elem = elem.Next() {
		key, ok := elem.Value.(string)
		if !ok {
			panic("reference: pending-handshake order contains a non-string key")
		}
		pending := p.pending[key]
		if pending == nil {
			panic("reference: pending-handshake order is inconsistent with its map")
		}
		if counts[pending.initiator] > most {
			heaviest, most = pending.initiator, counts[pending.initiator]
		}
	}
	return heaviest
}

func (p *Party) retainPendingHandshake(key string, initiator ake.PublicIdentity, session *ake.PendingSession) {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	if previous := p.pending[key]; previous != nil {
		p.removePendingHandshakeLocked(key, previous)
		previous.session.Zero()
	}
	counts := make(map[ake.PublicIdentity]int, len(p.pending))
	for _, pending := range p.pending {
		counts[pending.initiator]++
	}
	perPeer := counts[initiator]
	if perPeer >= pendingHandshakePerPeerLimit || len(p.pending) >= pendingHandshakeLimit {
		// A peer with entries of its own pays with its own oldest. A peer with
		// none takes the slot from whichever peer holds the most, so identities
		// that fill the cache between them lose their own entries before a
		// peer holding a single one does. Ties go to the oldest entry.
		victim := initiator
		if perPeer == 0 {
			victim = p.heaviestPendingPeerLocked(counts)
		}
		if !p.evictOldestPendingHandshakeLocked(&victim) {
			panic("reference: full pending-handshake cache has no entry to evict")
		}
	}
	pending := &pendingHandshake{initiator: initiator, session: session, deadline: time.Now().Add(pendingHandshakeTTL)}
	p.pending[key] = pending
	pending.order = p.pendingOrder.PushBack(key)
	pending.timer = time.AfterFunc(pendingHandshakeTTL, func() {
		p.expirePendingHandshake(key, pending)
	})
}

// retryPendingHandshake opens a retransmitted first record through the
// PendingSession retained under key. An entry whose deadline has passed is
// removed and zeroed and reported as not found, so the record goes on as
// one with nothing retained. The entry releases plaintext only while msg's
// initiator name is still pinned to the identity that msg carries and that
// the entry was admitted under. Where the pin was removed or changed, the
// entry is removed and zeroed and the record is refused, as a fresh
// handshake from that initiator would be.
func (p *Party) retryPendingHandshake(key string, msg *ake.InitialMessage, nonce, ciphertext, aad []byte) (plaintext []byte, found bool, err error) {
	p.pendingMu.Lock()
	defer p.pendingMu.Unlock()
	pending := p.pending[key]
	if pending == nil {
		return nil, false, nil
	}
	if !time.Now().Before(pending.deadline) {
		// The timer's callback has not run yet; the entry has expired all
		// the same.
		p.removePendingHandshakeLocked(key, pending)
		pending.session.Zero()
		return nil, false, nil
	}
	trusted, err := p.trustedIdentity(msg.InitiatorID)
	if err == nil && (trusted != msg.IdentityKey || trusted != pending.initiator) {
		err = fmt.Errorf("%w: peer %q", ErrIdentityPinMismatch, msg.InitiatorID)
	}
	if err != nil {
		p.removePendingHandshakeLocked(key, pending)
		pending.session.Zero()
		return nil, true, err
	}
	sess, plaintext, err := pending.session.Open(nonce, ciphertext, aad)
	if err != nil {
		return nil, true, err
	}
	p.removePendingHandshakeLocked(key, pending)
	sess.Zero()
	return plaintext, true, nil
}

// Send fetches the recipient's bundle and reserves one of its one-time
// prekeys, verifies both against the explicitly trusted identity, performs the
// handshake, and seals plaintext into an Envelope. Strict v1 always requires a
// one-time prekey: Send fails when the directory has none available.
func (p *Party) Send(recipientID string, plaintext []byte) (*Envelope, error) {
	return p.send(recipientID, plaintext)
}

// sendFourDH is retained as the cluster control-plane name. All v1 sends are
// strict 4DH and require an individually signed hybrid OTK.
func (p *Party) sendFourDH(recipientID string, plaintext []byte) (*Envelope, error) {
	return p.send(recipientID, plaintext)
}

func (p *Party) send(recipientID string, plaintext []byte) (*Envelope, error) {
	sess, msg, err := p.initiateSession(recipientID, SessionInfo)
	if err != nil {
		return nil, err
	}
	defer sess.Zero()

	aad, err := handshakeAAD(p.ID, recipientID)
	if err != nil {
		return nil, err
	}
	nonce, ct, err := sess.Seal(plaintext, aad)
	if err != nil {
		return nil, err
	}
	msgWire, err := msg.Marshal()
	if err != nil {
		return nil, err
	}
	return &Envelope{
		SenderID:       p.ID,
		RecipientID:    recipientID,
		InitialMessage: msgWire,
		Nonce:          nonce,
		Ciphertext:     ct,
	}, nil
}

func (p *Party) initiateSession(recipientID, appInfo string) (*ake.Session, *ake.InitialMessage, error) {
	verifiedBundle, verifiedOTK, err := p.fetchVerifiedPeer(recipientID)
	if err != nil {
		return nil, nil, err
	}
	sess, msg, err := ake.Initiate(p.identity, verifiedBundle, verifiedOTK, ake.InitiateOptions{InitiatorID: p.ID, AppInfo: appInfo})
	if err != nil {
		return nil, nil, err
	}
	return sess, msg, nil
}

// fetchVerifiedPeer fetches the recipient's bundle and reserves one of its
// one-time prekeys, and verifies both against the explicitly trusted
// identity. The bundle must also be no older than the newest bundle of that
// peer this party verified before (VerifyOptions.MinTimestamp), a floor the
// backend keeps across Restart. Every handshake toward a peer starts here.
func (p *Party) fetchVerifiedPeer(recipientID string) (*ake.VerifiedBundle, *ake.VerifiedOneTimePreKey, error) {
	if err := p.checkOpen(); err != nil {
		return nil, nil, err
	}
	trusted, err := p.trustedIdentity(recipientID)
	if err != nil {
		return nil, nil, err
	}
	wire, otkWire, err := p.dir.FetchForHandshake(recipientID)
	if err != nil {
		return nil, nil, err
	}
	bundle, err := ake.UnmarshalBundle(wire)
	if err != nil {
		return nil, nil, err
	}
	// The bundle's self-declared party name must match the name we asked
	// for, so a directory cannot answer a request for "bob" with a bundle
	// labelled for someone else.
	if bundle.PartyID != recipientID {
		return nil, nil, fmt.Errorf("reference: fetched bundle names %q, requested %q", bundle.PartyID, recipientID)
	}
	if bundle.IdentityKey != trusted {
		return nil, nil, fmt.Errorf("%w: peer %q", ErrIdentityPinMismatch, recipientID)
	}
	// The rollback floor: no bundle older than the newest one verified for
	// this peer, its pinned identity and this context is accepted, however
	// young. It advances, and never goes back, once a bundle has verified.
	floor := peerFloorKey{party: recipientID, identity: trusted, context: SignContext}
	verifiedBundle, err := bundle.Verify(ake.VerifyOptions{
		Context:          SignContext,
		ExpectedPartyID:  recipientID,
		ExpectedIdentity: trusted,
		Now:              time.Now().UTC(),
		MaxAge:           24 * time.Hour,
		MaxFutureSkew:    verificationFutureSkew,
		MinTimestamp:     p.backend.peerFloor(floor),
	})
	if err != nil {
		return nil, nil, err
	}
	p.backend.advancePeerFloor(floor, verifiedBundle.Timestamp())
	otk, err := ake.UnmarshalOneTimePreKey(otkWire)
	if err != nil {
		return nil, nil, err
	}
	verifiedOTK, err := otk.Verify(verifiedBundle)
	if err != nil {
		return nil, nil, err
	}
	return verifiedBundle, verifiedOTK, nil
}

// Receive completes the strict signed 4DH handshake and opens the envelope.
// Accept verifies the initiator signature, then atomically consumes and
// tombstones the OTK and scrubs its private half before returning; Open then
// confirms possession of the derived session key before plaintext is
// released. A failed Open still burns the one-time key, but the reference
// retains that PendingSession for a bounded time. A retransmission carrying
// the same authenticated content is routed directly back to PendingSession.Open
// rather than through Accept again, even when it has another valid randomized
// signature witness. That Open runs only while the initiator's name is still
// pinned to the identity the entry was admitted under; otherwise Receive
// removes and zeroes the entry and refuses the record with ErrIdentityUnknown
// or ErrIdentityPinMismatch. A retry whose record does not open neither
// removes the entry nor extends its lifetime. Once that state expires, at
// its deadline, which a retry that finds the deadline passed also enforces,
// the sender needs a fresh handshake and OTK.
//
// During a rotation grace window it selects the signed prekey the initiator
// named (msg.SignedPreKeyID) from the current and previous pairs, rather than
// trial-decrypting each; an unknown identifier is rejected.
//
// An envelope naming an already tombstoned OTK — a duplicate delivery, or a key
// retired with its grace epoch — is refused as ake.ErrAuthentication unless
// its authenticated content digest names a retained failed-confirmation state.
// Accept deliberately does not reveal whether the id was consumed or never
// existed before authenticating the initiator.
func (p *Party) Receive(env *Envelope) ([]byte, error) {
	if err := p.checkOpen(); err != nil {
		return nil, err
	}
	if env == nil {
		return nil, fmt.Errorf("reference: envelope is required")
	}
	msg, err := ake.UnmarshalInitialMessage(env.InitialMessage)
	if err != nil {
		return nil, err
	}
	if msg.InitiatorID != env.SenderID {
		return nil, fmt.Errorf("reference: envelope sender %q does not match handshake initiator %q", env.SenderID, msg.InitiatorID)
	}
	// Reject an envelope routed to a different recipient before any state
	// mutation, so routing/audit metadata cannot disagree with who opens it.
	if env.RecipientID != p.ID {
		return nil, fmt.Errorf("reference: envelope addressed to %q, received by %q", env.RecipientID, p.ID)
	}
	if msg.ResponderID != p.ID {
		return nil, fmt.Errorf("reference: handshake addressed to %q, received by %q", msg.ResponderID, p.ID)
	}
	aad, err := handshakeAAD(msg.InitiatorID, p.ID)
	if err != nil {
		return nil, err
	}

	// Reject an exact replay cheaply, before the decapsulation/DH/AEAD work:
	// a resend is byte-identical, so a fingerprint recorded from a prior
	// authenticated open already matches here.
	fp := handshakeFingerprint(env)
	if p.hasSeenHandshake(fp) {
		return nil, ake.ErrAuthentication
	}
	pendingID, err := pendingHandshakeKey(msg)
	if err != nil {
		return nil, err
	}
	if pt, found, err := p.retryPendingHandshake(pendingID, msg, env.Nonce, env.Ciphertext, aad); found {
		if err != nil {
			return nil, err
		}
		p.rememberHandshake(fp)
		return pt, nil
	}
	pending, err := p.acceptSession(msg, SessionInfo)
	if err != nil {
		return nil, err
	}
	// The first inbound ciphertext both authenticates the initiator and
	// promotes the pending session. On failure the bounded cache retains the
	// state so an exact InitialMessage retransmission can retry confirmation
	// without attempting to consume the already-tombstoned OTK again.
	sess, pt, err := pending.Open(env.Nonce, env.Ciphertext, aad)
	if err != nil {
		p.retainPendingHandshake(pendingID, msg.IdentityKey, pending)
		return nil, err
	}
	sess.Zero()
	// Record the fingerprint only after the AEAD open authenticated the
	// envelope; the durable OTK tombstone is the primary replay barrier.
	p.rememberHandshake(fp)
	return pt, nil
}

func (p *Party) acceptSession(msg *ake.InitialMessage, appInfo string) (*ake.PendingSession, error) {
	if err := p.checkOpen(); err != nil {
		return nil, err
	}
	trusted, err := p.trustedIdentity(msg.InitiatorID)
	if err != nil {
		return nil, err
	}
	if msg.IdentityKey != trusted {
		return nil, fmt.Errorf("%w: peer %q", ErrIdentityPinMismatch, msg.InitiatorID)
	}
	var pending *ake.PendingSession
	err = p.prekeys.WithSignedPreKey(msg.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
		var acceptErr error
		pending, acceptErr = ake.Accept(context.Background(), p.identity, spk, p.backend, msg, ake.AcceptOptions{
			ExpectedInitiatorID: msg.InitiatorID,
			ExpectedIdentity:    trusted,
			ExpectedAppInfo:     appInfo,
		})
		return acceptErr
	})
	if errors.Is(err, prekey.ErrEpochUnavailable) {
		return nil, ake.ErrAuthentication
	}
	return pending, err
}
