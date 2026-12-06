// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"edo.dev/ake/internal/hkdf32"
)

// clusterOTKs is how many one-time keys each member publishes initially and
// in each replenishment batch. The control plane replenishes a recipient
// after a reservation takes its available inventory below the low watermark.
const (
	clusterOTKs            = 64
	clusterOTKLowWatermark = clusterOTKs / 2
)

// Cluster is an illustrative group of members that share one rotating
// symmetric group key — a common cluster pattern: a cluster-wide shared
// key distributed and re-keyed over the pairwise ake control plane, rather
// than a group or threshold primitive of its own.
//
// # Trust model: two tiers
//
// The roster is what defines membership. Join pins the newcomer's identity
// at every member and every member's at the newcomer, and hands the
// newcomer the initial key; Leave removes those pins once a new epoch has
// committed. Two keys protect group traffic:
//
//   - The rotating group key is the CONFIDENTIAL channel. A committed
//     membership change selects a fresh epoch, whose key the coordinator
//     draws at random and delivers over pairwise ake: no epoch key is
//     derived from another key or from the cluster secret. Traffic sealed
//     under the committed post-leave epoch cannot be opened by the leaver,
//     and the post-join epoch cannot open pre-join traffic. Group data
//     travels here. A remaining straggler can still hold and send under the
//     retired epoch, however, so production code must fence stale epochs
//     and recover or evict stragglers before treating the change as
//     converged.
//   - The eternal initial key is the RECOVERY channel. NewCluster derives it
//     once from a random cluster secret and then clears the secret, so no
//     one holds the secret afterwards. Join gives every member a copy of
//     the derived key; it never rotates, and is therefore held by everyone
//     who ever joined — including a member that has since left. It carries
//     recovery signalling ("the epoch advanced, recover now"), NOT
//     confidential data. A former member reading or forging fallback
//     traffic is expected and harmless, because the fallback carries
//     nothing secret and never carries the current group key.
//
// This is why revoking a member is a two-step idea. Leave makes a new group
// epoch canonical; confidential traffic sealed under that epoch excludes the
// departed member. It does NOT make retired-epoch traffic confidential from
// that member: an unfenced straggler may still send with the old key they
// share. Nor does it take back the departed member's copy of the eternal
// initial key. Production code fences old epochs and repairs stragglers
// before declaring convergence. Truly retiring the trust root requires
// replacing the initial key for the remaining members — a heavier operation
// an application performs on compromise, not on every routine leave.
//
// A group key goes to a member as the first payload of a handshake toward
// it (transferKey), before any reply from that member and whether it is
// live or not. That is this example's policy, and what authorizes the
// delivery differs in two cases:
//
//   - A member of the committed roster, which the PREPARE of a rotation or
//     Recover reaches, is authorized by that roster and the identity pinned
//     for it.
//   - A newcomer is reached by the PREPARE of its own Join, before the
//     quorum has decided. Join has pinned its identity and added it to the
//     roster provisionally, and the decision to admit it, which the caller
//     of Join made, authorizes it to receive the candidate key. Where that
//     rotation does not commit, no member activates the candidate and the
//     Join is rolled back, which closes the newcomer's Party, but the
//     newcomer may have been sent the candidate first.
//
// Either way only the holder of the prekeys that identity signed can open
// the payload. It is the offline delivery of a key the application manages,
// which the package documentation of ake describes under "One-shot
// messages", here over a handshake rather than an ake.Envelope. A deployment
// whose policy requires a live peer confirms the session first and sends
// the key afterwards.
//
// # Membership operations
//
//   - Scale-up (Join): a new member publishes its bundle and meshes, then
//     the group key rotates to a fresh epoch that includes it, so it never
//     receives the pre-join epoch (backward secrecy).
//   - Scale-down (Leave): the member's bundle is withdrawn after a quorum
//     commits a new group epoch. New-epoch traffic excludes the departed
//     member; any remaining member still on the retired epoch is a straggler
//     that must be fenced and recovered.
//
// Rotation uses a prepare/commit protocol (see rekey): it decides only on a
// quorum, and no candidate becomes active before that decision. Decision is
// not convergence: a committed rotation can leave unreachable members on the
// prior epoch. The coordinator (leader) mints and distributes keys; if it
// leaves, the lexicographically-first remaining member takes over — a
// deterministic stand-in for real leader election.
//
// A member that missed a rotation (a transient partition) recovers the
// current group key from the coordinator over authenticated pairwise ake —
// see Recover — not over the eternal key. This in-memory illustration trusts
// the coordinator's current key as canonical; production recovery validates
// an ordered decision log and a persistent epoch high-water mark.
//
// Not safe for concurrent use; illustrative, not a production API.
type Cluster struct {
	dir                 *Directory
	members             map[string]*Party
	coordinator         string
	committedGroupKeyID string

	initialKeyID string
	destroyed    bool

	// The initial key, which NewCluster sets and nothing replaces.
	*clusterKeyHolder
}

// clusterKeyHolder puts the Cluster's initial key two pointers away from
// the Cluster. fmt prints the fields of a Cluster it reaches through a
// field that is not exported without calling its Format; with a verb that
// does not apply to a pointer, such as %s or %q, it follows the first
// pointer it meets there and prints an address for the second, so a
// Cluster held by value prints an address in place of the key.
type clusterKeyHolder struct{ *clusterKeys }

// clusterKeys holds the Cluster's initial key.
type clusterKeys struct {
	initialKey []byte
}

// NewCluster returns an empty cluster over a fresh directory. It derives the
// eternal initial recovery key from a fresh random cluster secret, clears
// the secret, and keeps the key for Join to hand to every member. It
// reports an entropy failure as an error.
func NewCluster() (*Cluster, error) {
	secret := make([]byte, 32)
	if err := readSystemRandom(secret); err != nil {
		return nil, fmt.Errorf("reference: cluster secret: %w", err)
	}
	initial := initialClusterKey(secret)
	zeroBytes(secret) // the cluster keeps only the derived initial key, not the secret
	return &Cluster{
		dir:              NewDirectory(),
		members:          make(map[string]*Party),
		initialKeyID:     "gk-initial",
		clusterKeyHolder: &clusterKeyHolder{&clusterKeys{initialKey: initial}},
	}, nil
}

func initialClusterKey(secret []byte) []byte {
	initial := make([]byte, GroupKeyLen)
	var salt [48]byte
	hkdf32.Key(secret, &salt, []byte("ake-reference-initial-key-v1"), (*[GroupKeyLen]byte)(initial))
	return initial
}

// Directory exposes the shared bundle directory (for inspection/tests).
func (c *Cluster) Directory() *Directory { return c.dir }

// Member returns a member by id.
func (c *Cluster) Member(id string) (*Party, bool) {
	p, ok := c.members[id]
	return p, ok
}

// Members returns the current member ids, sorted.
func (c *Cluster) Members() []string {
	ids := make([]string, 0, len(c.members))
	for id := range c.members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Join adds a member (scale-up). The first member becomes coordinator and
// mints the initial group key. Every later join rotates the group key to a
// fresh epoch that includes the newcomer, so the newcomer only ever holds
// the post-join epoch and cannot decrypt group traffic sealed before it
// joined (backward secrecy across joins). The newcomer also receives a copy
// of the eternal initial key — the trust-root recovery channel, which is not
// confidential across membership changes (see the Cluster docs). A Join that
// fails removes the pins it installed at existing members, with the pending
// handshakes they retained under them.
func (c *Cluster) Join(id string) (*Party, error) {
	if c == nil || c.destroyed {
		return nil, fmt.Errorf("reference: cluster is permanently destroyed")
	}
	if id == "" {
		// "" is the no-coordinator sentinel; an empty member id would collide
		// with it (see coordinator handling in Leave).
		return nil, fmt.Errorf("reference: member id must not be empty")
	}
	if _, exists := c.members[id]; exists {
		return nil, fmt.Errorf("reference: member %q already in cluster", id)
	}
	c.dir.mu.Lock()
	_, alreadyPublished := c.dir.bundles[id]
	c.dir.mu.Unlock()
	if alreadyPublished {
		return nil, fmt.Errorf("reference: member %q already has a directory listing", id)
	}
	for _, peer := range c.members {
		if err := peer.checkOpen(); err != nil {
			return nil, err
		}
	}
	p, err := NewParty(id, c.dir)
	if err != nil {
		return nil, err
	}
	var insertedAt []*Party
	rollback := func(cause error) (*Party, error) {
		delete(c.members, id)
		c.dir.Remove(id)
		for _, peer := range insertedAt {
			peer.untrust(id)
		}
		return nil, errors.Join(cause, p.Close())
	}
	// Publish before making the member reachable by a key delivery. The only
	// handshake the library exposes is the strict signed hybrid 4DH exchange.
	if err := p.Publish(clusterOTKs); err != nil {
		return rollback(err)
	}
	// Cluster membership is the example's trust authority. Install both sides
	// of every identity binding before any pairwise control-plane handshake.
	for peerID, peer := range c.members {
		if err := p.Trust(peerID, peer.PublicIdentity()); err != nil {
			return rollback(err)
		}
		_, alreadyTrusted := peer.peers[id]
		if err := peer.Trust(id, p.PublicIdentity()); err != nil {
			return rollback(err)
		}
		if !alreadyTrusted {
			insertedAt = append(insertedAt, peer)
		}
	}
	p.setInitialKey(c.initialKeyID, c.initialKey)
	c.members[id] = p

	if len(c.members) == 1 {
		// Bootstrap: first member is coordinator and mints the first key.
		keyID, key, err := newGroupKey()
		if err != nil {
			return rollback(err)
		}
		c.coordinator = id
		p.setGroupKey(keyID, key)
		c.committedGroupKeyID = keyID
		zeroBytes(key)
		return p, nil
	}

	// Rotate to a fresh epoch that includes the newcomer.
	if err := c.rekey(nil); err != nil {
		return rollback(err)
	}
	return p, nil
}

// Leave removes a member (scale-down). Membership removal and the group-key
// rotation share one in-memory decision: the group key is first proposed to
// the REMAINING members, and the member (and its bundle and, if applicable,
// the coordinator role) is removed only if a quorum commits that rotation.
// If the rotation cannot reach a quorum of the remaining members, nothing
// changes and Leave returns an error — the member stays in the cluster on the
// current key, so the caller can retry, rather than being removed from the
// roster while still holding a live key.
//
// A successful decision is not full convergence. A remaining member whose
// PREPARE failed retains the retired epoch that the leaver also holds. Only
// traffic sealed under the committed new epoch excludes the leaver; production
// code must identify and fence such stragglers until they recover.
//
// On commit every remaining member removes its pin for the leaver and
// evicts and zeroes the pending handshakes it retained under that pin, so a
// first record the leaver staged while it was trusted cannot be opened
// later (see Party.Receive).
func (c *Cluster) Leave(id string) error {
	if _, ok := c.members[id]; !ok {
		return fmt.Errorf("reference: member %q not in cluster", id)
	}
	remaining := make([]string, 0, len(c.members)-1)
	for _, mid := range c.Members() {
		if mid != id {
			remaining = append(remaining, mid)
		}
	}
	if len(remaining) == 0 {
		delete(c.members, id)
		c.dir.Remove(id)
		c.coordinator = ""
		c.committedGroupKeyID = ""
		return nil
	}
	// Choose the coordinator the rotation will run under (a successor if the
	// leaver is the coordinator), but only make it official on commit.
	coordID := c.coordinator
	if id == coordID {
		coordID = remaining[0]
	}
	committed, err := c.rotate(remaining, coordID, nil)
	if err != nil {
		return err
	}
	if !committed {
		return fmt.Errorf("reference: leave of %q aborted — could not rotate the group key to a quorum of the remaining members; %q not removed",
			id, id)
	}
	delete(c.members, id)
	c.dir.Remove(id)
	for _, peer := range c.members {
		peer.untrust(id)
	}
	c.coordinator = coordID
	return nil
}

// quorum is a simple majority of n members.
func quorum(n int) int { return n/2 + 1 }

// rotate runs a prepare/commit group-key rotation over roster (the members
// that count toward quorum and receive the key), coordinated by coordID. In
// the PREPARE phase the coordinator mints a candidate epoch and stages it
// (as pending, not active) on itself and every reachable roster member over
// pairwise ake; a member whose delivery fails is left unstaged, and no
// member's active key has changed yet. In the COMMIT phase, if a majority
// of the roster staged the candidate, every staged member activates that
// exact epoch, while unstaged members retain their prior epoch; otherwise the
// candidate is discarded on all staged members and every member keeps its
// current key. Thus an abort changes no active epoch and no candidate activates
// before the decision. A committed decision can still have stragglers, so it
// must not be confused with convergence. rotate does not mutate membership.
func (c *Cluster) rotate(roster []string, coordID string, unreachable map[string]bool) (bool, error) {
	coord := c.members[coordID]
	if coord == nil {
		return false, fmt.Errorf("reference: coordinator %q is not in the cluster", coordID)
	}
	if err := coord.checkOpen(); err != nil {
		return false, err
	}
	need := quorum(len(roster))
	keyID, key, err := newGroupKey()
	if err != nil {
		return false, err
	}
	defer zeroBytes(key)
	staged := []*Party{coord}
	coord.stagePendingKey(keyID, key)
	for _, mid := range roster {
		if mid == coordID || unreachable[mid] {
			continue
		}
		if err := c.deliverPending(coord, c.members[mid], keyID, key); err == nil {
			staged = append(staged, c.members[mid])
		}
		// A failed prepare leaves that member unstaged; no active key moved.
	}

	if len(staged) < need {
		for _, p := range staged {
			p.abortPending(keyID)
		}
		return false, nil
	}
	for _, p := range staged {
		p.commitPending(keyID)
	}
	c.committedGroupKeyID = keyID
	return true, nil
}

// rekey rotates the group key over the whole current membership. It commits
// on a quorum and returns an error (leaving every member on its current
// key) otherwise.
func (c *Cluster) rekey(unreachable map[string]bool) error {
	committed, err := c.rotate(c.Members(), c.coordinator, unreachable)
	if err != nil {
		return err
	}
	if !committed {
		return fmt.Errorf("reference: rekey aborted — quorum not met; group key unchanged")
	}
	return nil
}

// RekeyExcluding rotates the group key while treating the named members as
// unreachable — an illustrative partition. The excluded members keep their
// old epoch and must Recover to catch up. Naming the coordinator has no
// effect: the coordinator always stages its own candidate and counts
// toward quorum.
func (c *Cluster) RekeyExcluding(unreachable ...string) error {
	if c.coordinator == "" {
		return fmt.Errorf("reference: empty cluster")
	}
	skip := make(map[string]bool, len(unreachable))
	for _, id := range unreachable {
		skip[id] = true
	}
	return c.rekey(skip)
}

// Recover brings a member that fell behind (missed a rotation) to the epoch
// held by the coordinator, over a pairwise ake session. This illustrative
// method trusts the in-memory coordinator as canonical and performs no
// freshness, monotonicity, or rollback check. Production recovery must derive
// the canonical epoch from an ordered durable decision log and never accept a
// decision older than the member's persistent log-position high-water mark.
// Recovery requires 4DH, so the member must first publish its bundle and at
// least one signed one-time prekey record if its listing was withdrawn or
// its one-time prekeys ran out. The normal low-watermark replenishment
// follows a successful reservation and therefore cannot repair an absent
// listing or an empty inventory.
func (c *Cluster) Recover(id string) error {
	if c == nil || c.destroyed || c.coordinator == "" {
		return fmt.Errorf("reference: cluster has no live coordinator")
	}
	m, ok := c.members[id]
	if !ok {
		return fmt.Errorf("reference: member %q not in cluster", id)
	}
	if id == c.coordinator {
		return nil
	}
	coord := c.members[c.coordinator]
	if coord == nil {
		return fmt.Errorf("reference: cluster coordinator is unavailable")
	}
	if err := c.deliverKey(coord, m, coord.groupKeyID, coord.groupKey); err != nil {
		return err
	}
	// Discard a prepared-but-uncommitted epoch only after the committed key
	// has arrived. A failed recovery must not destroy state needed by a retry.
	m.clearPending()
	return nil
}

// deliverPending sends a candidate (keyID, key) from one member to another
// over a pairwise ake session and stages it as pending on the receiver —
// the prepare phase. It does not activate the key.
func (c *Cluster) deliverPending(from, to *Party, keyID string, key []byte) error {
	gotID, gotKey, err := c.transferKey(from, to, keyID, key)
	if err != nil {
		return err
	}
	to.stagePendingKey(gotID, gotKey)
	zeroBytes(gotKey)
	return nil
}

// deliverKey sends (keyID, key) over pairwise ake and activates it on the
// receiver directly — used for recovery, where the epoch is already
// committed and the member is simply catching up.
func (c *Cluster) deliverKey(from, to *Party, keyID string, key []byte) error {
	gotID, gotKey, err := c.transferKey(from, to, keyID, key)
	if err != nil {
		return err
	}
	to.setGroupKey(gotID, gotKey)
	zeroBytes(gotKey)
	return nil
}

// transferKey carries a (keyID, key) pair from one member to another over a
// pairwise ake session — the ake control plane carrying the shared key.
// Both the encoded plaintext and the received payload carry the group key, so
// each is scrubbed once it has been sealed or decoded.
func (c *Cluster) transferKey(from, to *Party, keyID string, key []byte) (string, []byte, error) {
	plaintext := encodeGroupKey(keyID, key)
	env, err := c.sendControl(from, to, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return "", nil, fmt.Errorf("reference: deliver group key to %q: %w", to.ID, err)
	}
	payload, err := to.Receive(env)
	if err != nil {
		return "", nil, fmt.Errorf("reference: %q receive group key: %w", to.ID, err)
	}
	defer zeroBytes(payload)
	return decodeGroupKey(payload)
}

// sendControl applies the cluster's initiator-side 4DH policy, then tops up
// the recipient after the reservation. Publish preserves the directory's
// current listing, so the reserved key is not accidentally made available to
// a second initiator while its envelope is in flight.
func (c *Cluster) sendControl(from, to *Party, plaintext []byte) (*Envelope, error) {
	env, err := from.sendFourDH(to.ID, plaintext)
	if err != nil {
		return nil, err
	}
	if err := c.replenishOTKs(to); err != nil {
		return nil, err
	}
	return env, nil
}

func (c *Cluster) replenishOTKs(recipient *Party) error {
	if _, err := recipient.ReplenishIfLow(clusterOTKLowWatermark, clusterOTKs); err != nil {
		return fmt.Errorf("reference: replenish one-time keys for %q: %w", recipient.ID, err)
	}
	return nil
}

func newGroupKey() (string, []byte, error) {
	key := make([]byte, GroupKeyLen)
	if err := readSystemRandom(key); err != nil {
		return "", nil, fmt.Errorf("reference: generate group key: %w", err)
	}
	// Derive a collision-resistant public epoch identifier from the key. The
	// identifier is only a label, not a key commitment used for secrecy, but a
	// repeated label must not make retained evidence from an old epoch current.
	id := sha512.Sum384(key)
	return "gk-" + hex.EncodeToString(id[:]), key, nil
}

// destroy permanently clears the Cluster's independent recovery key and
// makes the illustrative cluster unusable. Ordinary process shutdown does
// not call this; it persists state and restores the cluster instead.
func (c *Cluster) destroy() {
	if c == nil || c.destroyed {
		return
	}
	if c.clusterKeyHolder != nil && c.clusterKeyHolder.clusterKeys != nil {
		zeroBytes(c.initialKey)
		c.initialKey = nil
	}
	c.initialKeyID = ""
	c.committedGroupKeyID = ""
	c.coordinator = ""
	c.members = make(map[string]*Party)
	c.dir = NewDirectory()
	c.destroyed = true
}
