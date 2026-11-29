// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
)

// Bundle is the responder's identity-signed medium-term X25519 prekey.
// One-time prekeys are separately signed records so a directory can reserve
// and remove individual records without rewriting a bundle. A composite
// literal of a Bundle must name its fields.
type Bundle struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// PartyID is the responder's party identifier: 1 to MaxPartyIDLen bytes
	// of valid UTF-8.
	PartyID      string
	IdentityKey  PublicIdentity
	SignedPreKey X25519PublicKey
	Signature    []byte
	Timestamp    time.Time
}

// VerifyOptions is the caller's trust and freshness policy. Verification
// requires an already trusted identity key and party id; a self-signed bundle
// is not an identity directory.
type VerifyOptions struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Context is the signing context the bundle must have been signed for.
	// It must be non-empty, at most MaxContextLen bytes and valid UTF-8.
	Context string
	// ExpectedPartyID is the responder party id the caller intends to reach.
	// It must be non-empty, at most MaxPartyIDLen bytes and valid UTF-8.
	ExpectedPartyID string
	// ExpectedIdentity is the already trusted responder identity key.
	ExpectedIdentity PublicIdentity
	// Now is the verification time. It must not be zero.
	Now time.Time
	// MaxAge is the largest accepted bundle age relative to Now. It must be
	// positive.
	MaxAge time.Duration
	// MaxFutureSkew is how far the bundle timestamp may lead Now. It must not
	// be negative; zero rejects any future timestamp. A bundle further ahead
	// is rejected with ErrInvalidMessage before its signature is checked; if
	// that persists across fresh fetches, suspect the local clock rather than
	// the peer.
	MaxFutureSkew time.Duration
	// MinTimestamp is the rollback floor, floored to a whole second toward
	// the earlier one, before 1970 as after it: a bundle timestamp before it
	// is rejected. The zero value disables the floor.
	MinTimestamp time.Time
}

// VerifiedBundle is an immutable snapshot of a bundle that passed signature,
// identity, party and freshness validation.
type VerifiedBundle struct {
	partyID      string
	identityKey  PublicIdentity
	signedPreKey [32]byte
	params       SignParams
	id           SignedPreKeyID
}

// NewBundle constructs the public bundle for a live identity and signed
// prekey, and verifies their binding before returning it.
//
// It returns an error matching ErrUsage for a nil id or spk, for a signed
// prekey that no constructor returned, and for a signed prekey that id did
// not sign: handing over another identity's signed prekey is the caller's
// mistake, and no record a directory served is in question. It returns
// ErrZeroed for an Identity or a signed prekey that was scrubbed, and for an
// Identity that no constructor returned.
func NewBundle(id *Identity, spk *SignedPreKeyPair) (*Bundle, error) {
	if id == nil {
		return nil, fmt.Errorf("%w: identity required", ErrUsage)
	}
	var identity PublicIdentity
	if err := id.copyPublic(&identity); err != nil {
		return nil, err
	}
	if spk == nil || spk.state == nil {
		return nil, fmt.Errorf("%w: signed prekey required", ErrUsage)
	}
	spk.state.mu.RLock()
	live := spk.state.x25519Priv != nil
	spk.state.mu.RUnlock()
	if !live {
		return nil, ErrZeroed
	}
	pub, sig := spk.Public()
	if err := verifySignedPreKey(identity, pub, sig, spk.params); err != nil {
		return nil, fmt.Errorf("%w: bundle self-check failed: signed prekey does not belong to identity", ErrUsage)
	}
	return &Bundle{
		PartyID:      spk.params.PartyID,
		IdentityKey:  identity,
		SignedPreKey: pub,
		Signature:    sig,
		Timestamp:    spk.params.Timestamp,
	}, nil
}

// A bundle's timestamp is compared as the Unix second it carries on the
// wire, and never as a time.Time: time.Unix wraps for seconds near the end
// of the int64 range, and the time.Time of such a number orders before every
// real time. The two functions below compare that second with an instant to
// the nanosecond, without an intermediate value that can overflow.

// secondsLeadBy reports whether the Unix second seconds is more than limit
// after now. limit is not negative.
func secondsLeadBy(seconds int64, now time.Time, limit time.Duration) bool {
	clock := now.Unix()
	if seconds <= clock {
		return false
	}
	// seconds is gap whole seconds after the second now lies in, less the
	// nanoseconds of now. That exceeds limit exactly when gap exceeds the
	// whole seconds of limit and those nanoseconds together.
	gap := uint64(seconds) - uint64(clock)
	sum := uint64(limit%time.Second) + uint64(now.Nanosecond())
	return gap > uint64(limit/time.Second)+sum/uint64(time.Second)
}

// secondsTrailBy reports whether the Unix second seconds is more than limit
// before now. limit is not negative.
func secondsTrailBy(seconds int64, now time.Time, limit time.Duration) bool {
	clock := now.Unix()
	if seconds > clock {
		return false
	}
	gap, whole := uint64(clock)-uint64(seconds), uint64(limit/time.Second)
	return gap > whole || (gap == whole && now.Nanosecond() > int(limit%time.Second))
}

// Verify applies the caller's identity, party, freshness, and rollback policy
// and returns an immutable bundle snapshot on success. A Context or an
// ExpectedPartyID that is empty, too long or not valid UTF-8 returns an
// error matching ErrUsage. The bundle's own PartyID is compared with the
// expected one and not examined otherwise: with valid options, a Bundle
// built in memory whose PartyID is empty, too long or not valid UTF-8
// returns an error matching ErrKeyMismatch, as any other party id than the
// expected one does.
//
// A bundle whose Timestamp is the zero time, the Unix second -62135596800,
// returns an error matching ErrInvalidMessage at any Now that is not zero
// and whatever MaxAge and MaxFutureSkew allow, when the options are valid
// and the bundle's party id and identity key are the expected ones: no
// signed prekey can be signed for that second, so the record is malformed,
// and the error is never the ErrUsage that an unset SignParams.Timestamp of
// the caller's gets. The checks before it come first: invalid options, a
// zero Now among them, return an error matching ErrUsage, and another party
// id or identity key than the expected one ErrKeyMismatch. The age and skew
// bounds are inclusive: a timestamp exactly
// MaxAge before Now, or exactly MaxFutureSkew after it, is accepted, and so
// is one equal to MinTimestamp.
func (b *Bundle) Verify(opts VerifyOptions) (*VerifiedBundle, error) {
	if b == nil {
		return nil, fmt.Errorf("%w: bundle required", ErrUsage)
	}
	if opts.Context == "" || len(opts.Context) > MaxContextLen || !isText(opts.Context) {
		return nil, fmt.Errorf("%w: valid verification context required", ErrUsage)
	}
	if opts.ExpectedPartyID == "" || len(opts.ExpectedPartyID) > MaxPartyIDLen || !isText(opts.ExpectedPartyID) {
		return nil, fmt.Errorf("%w: valid expected party id required", ErrUsage)
	}
	// The expected identity is the caller's own trust decision, not peer
	// input: an unusable one is misuse, and fetching the bundle again would
	// not repair it.
	if err := validatePublicIdentity(opts.ExpectedIdentity); err != nil {
		if errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrSmallOrderKey) {
			return nil, fmt.Errorf("%w: expected identity is not a valid identity key", ErrUsage)
		}
		return nil, fmt.Errorf("ake: expected identity cannot be used: %w", err)
	}
	if opts.Now.IsZero() || opts.MaxAge <= 0 || opts.MaxFutureSkew < 0 {
		return nil, fmt.Errorf("%w: Now, positive MaxAge and non-negative MaxFutureSkew required", ErrUsage)
	}
	if b.PartyID != opts.ExpectedPartyID {
		return nil, fmt.Errorf("%w: bundle party does not match expected party", ErrKeyMismatch)
	}
	if subtle.ConstantTimeCompare(b.IdentityKey[:], opts.ExpectedIdentity[:]) != 1 {
		return nil, fmt.Errorf("%w: bundle identity does not match expected identity", ErrKeyMismatch)
	}
	ts := time.Unix(b.Timestamp.Unix(), 0).UTC()
	// The zero time is what an unset timestamp is, and no signed prekey is
	// signed for it. A bundle that carries it is the directory's defect; it
	// is refused here, where the cause is known, and not by the check of the
	// signing parameters further down, which reports the caller's mistakes.
	if ts.IsZero() {
		return nil, fmt.Errorf("%w: bundle timestamp is the zero time", ErrInvalidMessage)
	}
	if secondsLeadBy(ts.Unix(), opts.Now, opts.MaxFutureSkew) {
		return nil, fmt.Errorf("%w: bundle timestamp is too far in the future", ErrInvalidMessage)
	}
	if secondsTrailBy(ts.Unix(), opts.Now, opts.MaxAge) {
		return nil, fmt.Errorf("%w: older than the accepted maximum age", ErrStaleBundle)
	}
	if !opts.MinTimestamp.IsZero() && ts.Unix() < opts.MinTimestamp.Unix() {
		return nil, fmt.Errorf("%w: timestamp predates the rollback floor", ErrStaleBundle)
	}
	p := SignParams{Context: opts.Context, PartyID: b.PartyID, Timestamp: ts}
	id, err := verifySignedPreKeyAndID(b.IdentityKey, b.SignedPreKey, b.Signature, p)
	if err != nil {
		return nil, err
	}
	return &VerifiedBundle{
		partyID:      b.PartyID,
		identityKey:  b.IdentityKey,
		signedPreKey: b.SignedPreKey,
		params:       p,
		id:           id,
	}, nil
}

// PartyID returns the verified responder party identifier.
func (b *VerifiedBundle) PartyID() string {
	if b == nil {
		return ""
	}
	return b.partyID
}

// IdentityKey returns the verified responder identity key.
func (b *VerifiedBundle) IdentityKey() PublicIdentity {
	if b == nil {
		return PublicIdentity{}
	}
	return b.identityKey
}

// SignedPreKeyID returns the stable identifier of the verified signed-prekey
// epoch.
func (b *VerifiedBundle) SignedPreKeyID() SignedPreKeyID {
	if b == nil {
		return SignedPreKeyID{}
	}
	return b.id
}

// Timestamp returns the verified bundle timestamp, canonicalized to a whole
// UTC second. A nil VerifiedBundle returns the zero time.
func (b *VerifiedBundle) Timestamp() time.Time {
	if b == nil {
		return time.Time{}
	}
	return b.params.Timestamp
}

type verifiedOneTimePreKeyUse struct {
	spent atomic.Bool
}

// VerifiedOneTimePreKey is a signature-checked hybrid one-time prekey bound to
// a VerifiedBundle's signed-prekey epoch. Its verified public contents are
// immutable, but it is a single-use initiation capability: at most one
// Initiate call can successfully consume it, even through copied values.
type VerifiedOneTimePreKey struct {
	record       OneTimePreKey
	identityKey  PublicIdentity
	signedPreKey [32]byte
	params       SignParams
	use          *verifiedOneTimePreKeyUse
}

// Verify checks the one-time prekey's signature and epoch binding against an
// already verified bundle. A nil record, a nil bundle and a VerifiedBundle
// that Bundle.Verify did not return are the caller's mistake and return an
// error matching ErrUsage.
//
// Each call returns a separate single-use capability: two calls on one
// record return two values that can each be consumed once, and the second
// does not know that the first was used. Do not verify one record twice;
// verify each record the directory reserved once, and initiate with it once.
func (k *OneTimePreKey) Verify(bundle *VerifiedBundle) (*VerifiedOneTimePreKey, error) {
	// A verified bundle that Verify did not return holds no epoch to compare
	// the record with. It is reported before that comparison can mistake it
	// for a record of another epoch.
	if k == nil || bundle == nil || bundle.partyID == "" {
		return nil, fmt.Errorf("%w: verified bundle required", ErrUsage)
	}
	if err := verifyOneTimePreKey(bundle.identityKey, bundle.signedPreKey, bundle.params, k); err != nil {
		return nil, err
	}
	copyRecord := *k
	copyRecord.Signature = append([]byte(nil), k.Signature...)
	return &VerifiedOneTimePreKey{
		record:       copyRecord,
		identityKey:  bundle.identityKey,
		signedPreKey: bundle.signedPreKey,
		params:       bundle.params,
		use:          new(verifiedOneTimePreKeyUse),
	}, nil
}

func (r *VerifiedOneTimePreKey) claim() bool {
	return r != nil && r.use != nil && r.use.spent.CompareAndSwap(false, true)
}

func (r *VerifiedOneTimePreKey) alreadySpent() bool {
	return r == nil || r.use == nil || r.use.spent.Load()
}

func (r *VerifiedOneTimePreKey) matches(bundle *VerifiedBundle) bool {
	if r == nil || bundle == nil {
		return false
	}
	return subtle.ConstantTimeCompare(r.identityKey[:], bundle.identityKey[:]) == 1 &&
		subtle.ConstantTimeCompare(r.signedPreKey[:], bundle.signedPreKey[:]) == 1 &&
		r.params.Context == bundle.params.Context &&
		r.params.PartyID == bundle.params.PartyID &&
		r.params.Timestamp.Equal(bundle.params.Timestamp)
}

// ID returns the verified one-time-prekey identifier.
func (r *VerifiedOneTimePreKey) ID() OneTimePreKeyID {
	if r == nil {
		return OneTimePreKeyID{}
	}
	return r.record.ID
}
