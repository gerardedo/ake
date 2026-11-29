// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// MaxPartyIDLen is the maximum byte length of a party identifier. A
	// party identifier is valid UTF-8.
	MaxPartyIDLen = 255
	// MaxOneTimePreKeys is the maximum OTK count generated in one call.
	MaxOneTimePreKeys = 4096
	// MaxContextLen is the maximum byte length of a signing context. A
	// signing context is valid UTF-8.
	MaxContextLen          = 255
	signedPreKeyIDPrefix   = "ake-spk-id-v1"
	signedPreKeyInputLabel = "ake-spk-v1"
	oneTimePreKeyLabel     = "ake-otk-v1"
)

func lpAppend(buf, b []byte) []byte {
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(b)))
	return append(buf, b...)
}

// isText reports whether s is valid UTF-8. A context, a party identifier and
// an application info are text. Each is signed and carried as its bytes, and
// a value kept with encoding/json reads back as the bytes that were written
// only when it is valid UTF-8, so one that is not is refused wherever it
// enters: from the caller, from the wire and from a stored form.
func isText(s string) bool { return utf8.ValidString(s) }

// SignParams are the signed-prekey domain parameters. Timestamp is
// canonicalized to a whole UTC second.
type SignParams struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	// Context is the deployment's signing context: 1 to MaxContextLen bytes
	// of valid UTF-8.
	Context string
	// PartyID is the party the prekey is signed for: 1 to MaxPartyIDLen
	// bytes of valid UTF-8.
	PartyID string
	// Timestamp is the time of the signed-prekey epoch. It must not be zero,
	// nor fall within the first second of the year 1: it is signed as a
	// whole second, and that one is the second of the zero time. A signed
	// prekey is signed, and restored, only for a second within the years 1
	// to 9999 UTC, a range within the years 0 to 9999 for which encoding/json
	// writes a time.Time.
	Timestamp time.Time
}

const (
	// unsetTimestampSecond is the Unix second of the zero time.
	unsetTimestampSecond = -62135596800
	// lastSigningSecond is the Unix second of 9999-12-31T23:59:59Z, the
	// last second of the year 9999.
	lastSigningSecond = 253402300799
)

func (p SignParams) validate() error {
	if p.Context == "" {
		return fmt.Errorf("%w: SignParams.Context must not be empty", ErrUsage)
	}
	if len(p.Context) > MaxContextLen {
		return fmt.Errorf("%w: context is %d bytes, max %d", ErrUsage, len(p.Context), MaxContextLen)
	}
	if !isText(p.Context) {
		return fmt.Errorf("%w: SignParams.Context must be valid UTF-8", ErrUsage)
	}
	if p.PartyID == "" {
		return fmt.Errorf("%w: SignParams.PartyID must not be empty", ErrUsage)
	}
	if len(p.PartyID) > MaxPartyIDLen {
		return fmt.Errorf("%w: party id is %d bytes, max %d", ErrUsage, len(p.PartyID), MaxPartyIDLen)
	}
	if !isText(p.PartyID) {
		return fmt.Errorf("%w: SignParams.PartyID must be valid UTF-8", ErrUsage)
	}
	if p.Timestamp.IsZero() {
		return fmt.Errorf("%w: SignParams.Timestamp must not be zero", ErrUsage)
	}
	// A timestamp is signed as its whole second, and the first second of the
	// year 1 is the second of an unset timestamp, which is never signed.
	if p.Timestamp.Unix() == unsetTimestampSecond {
		return fmt.Errorf("%w: SignParams.Timestamp falls within the first second of the year 1, which is not signed", ErrUsage)
	}
	return nil
}

// validateForSigning is validate for the parameters of a signed prekey that
// is being signed or restored: its Timestamp also has to fall within the
// years 1 to 9999 UTC. SignParams, a Bundle and the restore forms carry the
// timestamp as a time.Time, which encoding/json writes for no year before 0
// or after 9999, and they are kept with encoding/json. A verifier judges a value
// that someone else signed by its signature, and takes every second but the
// unset one (validate).
func (p SignParams) validateForSigning() error {
	if err := p.validate(); err != nil {
		return err
	}
	if seconds := p.Timestamp.Unix(); seconds < unsetTimestampSecond || seconds > lastSigningSecond {
		return fmt.Errorf("%w: SignParams.Timestamp falls outside the years 1 to 9999 UTC", ErrUsage)
	}
	return nil
}

func signedPreKeyInput(p SignParams, identity PublicIdentity, x25519 [32]byte) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if err := validatePublicIdentity(identity); err != nil {
		return nil, err
	}
	return signedPreKeyInputChecked(p, identity, x25519), nil
}

func signedPreKeyInputChecked(p SignParams, identity PublicIdentity, x25519 [32]byte) []byte {
	buf := make([]byte, 0, 2*6+len(signedPreKeyInputLabel)+len(Suite)+len(p.Context)+len(p.PartyID)+8+len(identity)+32)
	buf = lpAppend(buf, []byte(signedPreKeyInputLabel))
	buf = lpAppend(buf, []byte(Suite))
	buf = lpAppend(buf, []byte(p.Context))
	buf = lpAppend(buf, []byte(p.PartyID))
	buf = lpAppend(buf, identity[:])
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.Timestamp.Unix()))
	buf = lpAppend(buf, x25519[:])
	return buf
}

func signedPreKeyID(p SignParams, identity PublicIdentity, x25519 [32]byte) SignedPreKeyID {
	buf, err := signedPreKeyInput(p, identity, x25519)
	if err != nil {
		return SignedPreKeyID{}
	}
	return signedPreKeyIDFromInput(buf)
}

func signedPreKeyIDFromInput(input []byte) SignedPreKeyID {
	buf := append([]byte(signedPreKeyIDPrefix), input...)
	h := sha512.Sum384(buf)
	return SignedPreKeyID{value: hex.EncodeToString(h[:16])}
}

// SignedPreKeyPair is the medium-term, identity-signed X25519 prekey. It
// authenticates the responder and contributes DH1 and DH3. ML-KEM material is
// deliberately one-time and lives in OneTimePreKeyPair instead.
type SignedPreKeyPair struct {
	_         noCopy
	_         [0]func()
	state     *signedPreKeyState
	x25519Pub [32]byte
	params    SignParams
	signature []byte
	id        SignedPreKeyID

	// signer is the public identity key that made signature, which Accept
	// compares with the Identity it is given.
	signer PublicIdentity
}

// signedPreKeyState is the state that every copy of a SignedPreKeyPair
// shares. The scalar sits behind a pointer of its own: fmt prints the
// fields of this struct when it follows the pointer to it from a pair held
// by value in a caller's field that is not exported, and shows an address
// in place of the scalar.
type signedPreKeyState struct {
	mu         sync.RWMutex
	x25519Priv *[32]byte
}

// privateScalar returns a copy of the 32-byte scalar in an allocation of its
// own, for the state of a key holder to keep behind a pointer.
func privateScalar(scalar []byte) *[32]byte {
	out := new([32]byte)
	copy(out[:], scalar)
	return out
}

// NewSignedPreKey generates an identity-signed medium-term X25519 prekey for
// the supplied context, party, and canonicalized timestamp. A Context or a
// PartyID that is empty, too long or not valid UTF-8, and a Timestamp that
// is zero, falls within the first second of the year 1 or falls outside the
// years 1 to 9999 UTC, return an error matching ErrUsage. The pair keeps the
// public identity key of id, which signed it: Accept and OpenEnvelope refuse
// it with another Identity. With GODEBUG=cryptocustomrand=1, repeated all-zero
// X25519 draws return an error matching ErrInvalidKey instead of producing a
// persisted scalar that restoration treats as erased.
func (id *Identity) NewSignedPreKey(p SignParams) (*SignedPreKeyPair, error) {
	state, err := id.lockPrivate()
	if err != nil {
		return nil, err
	}
	state.mu.RUnlock()
	if err := p.validateForSigning(); err != nil {
		return nil, err
	}
	p.Timestamp = time.Unix(p.Timestamp.Unix(), 0).UTC()
	pub, priv, err := newX25519KeyPair()
	if err != nil {
		return nil, err
	}
	var signer PublicIdentity
	if err := id.copyPublic(&signer); err != nil {
		zero(priv)
		return nil, err
	}
	input, err := signedPreKeyInput(p, signer, pub)
	if err != nil {
		zero(priv)
		return nil, err
	}
	signature, err := id.sign(input)
	if err != nil {
		zero(priv)
		return nil, err
	}
	scalar := privateScalar(priv)
	zero(priv)
	return &SignedPreKeyPair{
		state:     &signedPreKeyState{x25519Priv: scalar},
		x25519Pub: pub,
		params:    p,
		signature: signature,
		id:        signedPreKeyIDFromInput(input),
		signer:    signer,
	}, nil
}

// Public returns the signed prekey's public X25519 value and an independent
// copy of its identity signature.
func (k *SignedPreKeyPair) Public() (x25519 X25519PublicKey, sig []byte) {
	if k == nil {
		return x25519, nil
	}
	return k.x25519Pub, append([]byte(nil), k.signature...)
}

// Params returns the context, party, and canonical timestamp signed into the
// prekey.
func (k *SignedPreKeyPair) Params() SignParams {
	if k == nil {
		return SignParams{}
	}
	return k.params
}

// ID returns the stable identifier derived from the signing identity, the
// signed prekey and its signing parameters.
func (k *SignedPreKeyPair) ID() SignedPreKeyID {
	if k == nil {
		return SignedPreKeyID{}
	}
	if k.id.valid() {
		return k.id
	}
	// The fallback keeps zero-value and package-internal manually assembled
	// pairs useful without making normal callers repeat identity validation.
	return signedPreKeyID(k.params, k.signer, k.x25519Pub)
}

// Zero destroys the signed prekey's private scalar. It is safe to call more
// than once.
func (k *SignedPreKeyPair) Zero() {
	if k == nil || k.state == nil {
		return
	}
	k.state.mu.Lock()
	defer k.state.mu.Unlock()
	if k.state.x25519Priv != nil {
		zero(k.state.x25519Priv[:])
	}
	k.state.x25519Priv = nil
}

func verifySignedPreKeyAndID(identity PublicIdentity, x25519 [32]byte, sig []byte, p SignParams) (SignedPreKeyID, error) {
	if err := validatePublicIdentity(identity); err != nil {
		return SignedPreKeyID{}, err
	}
	if err := rejectSmallOrderCanonical(x25519[:]); err != nil {
		return SignedPreKeyID{}, err
	}
	if len(sig) != SignatureSize {
		return SignedPreKeyID{}, fmt.Errorf("%w: signature is %d bytes, want %d", ErrInvalidSignature, len(sig), SignatureSize)
	}
	if err := p.validate(); err != nil {
		return SignedPreKeyID{}, err
	}
	input := signedPreKeyInputChecked(p, identity, x25519)
	if !verifyCompositeSignature(identity, input, sig) {
		return SignedPreKeyID{}, ErrInvalidSignature
	}
	return signedPreKeyIDFromInput(input), nil
}

func verifySignedPreKey(identity PublicIdentity, x25519 [32]byte, sig []byte, p SignParams) error {
	_, err := verifySignedPreKeyAndID(identity, x25519, sig, p)
	return err
}

// OneTimePreKey is the signed public one-time record selected for exactly one
// handshake. Its signature binds it to one identity, context, party and
// signed-prekey epoch. Its methods use pointer receivers because the record
// contains a full ML-KEM public key; callers should avoid unnecessary copies.
// A composite literal of a OneTimePreKey must name its fields.
type OneTimePreKey struct {
	// The blank field keeps literals of this type keyed, so that a field
	// can be added.
	_ struct{}

	ID             OneTimePreKeyID
	X25519         X25519PublicKey
	MLKEM          MLKEMEncapsulationKey
	Signature      []byte
	SignedPreKeyID SignedPreKeyID
}

func oneTimePreKeyInput(p SignParams, identity PublicIdentity, spk [32]byte, record *OneTimePreKey) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	if record == nil {
		return nil, fmt.Errorf("%w: one-time prekey required", ErrUsage)
	}
	if err := validatePublicIdentity(identity); err != nil {
		return nil, err
	}
	spkID := signedPreKeyID(p, identity, spk)
	if !spkID.valid() || record.SignedPreKeyID != spkID {
		return nil, fmt.Errorf("%w: one-time prekey is not bound to signed prekey %q", ErrUsage, spkID)
	}
	if !record.ID.valid() {
		return nil, fmt.Errorf("%w: invalid one-time prekey id", ErrUsage)
	}
	return oneTimePreKeyInputChecked(p, identity, spk, spkID, record), nil
}

func oneTimePreKeyInputChecked(
	p SignParams,
	identity PublicIdentity,
	spk [32]byte,
	spkID SignedPreKeyID,
	record *OneTimePreKey,
) []byte {
	buf := make([]byte, 0, len(oneTimePreKeyLabel)+len(Suite)+len(p.Context)+len(p.PartyID)+len(identity)+len(spkID.value)+len(record.ID.value)+64+MLKEMEncapsulationKeySize+2*10+8)
	buf = lpAppend(buf, []byte(oneTimePreKeyLabel))
	buf = lpAppend(buf, []byte(Suite))
	buf = lpAppend(buf, []byte(p.Context))
	buf = lpAppend(buf, []byte(p.PartyID))
	buf = lpAppend(buf, identity[:])
	buf = binary.BigEndian.AppendUint64(buf, uint64(p.Timestamp.Unix()))
	buf = lpAppend(buf, []byte(spkID.value))
	buf = lpAppend(buf, spk[:])
	buf = lpAppend(buf, []byte(record.ID.value))
	buf = lpAppend(buf, record.X25519[:])
	buf = lpAppend(buf, record.MLKEM[:])
	return buf
}

func verifyOneTimePreKey(identity PublicIdentity, spk [32]byte, p SignParams, record *OneTimePreKey) error {
	if record == nil {
		return fmt.Errorf("%w: one-time prekey required", ErrUsage)
	}
	spkInput, err := signedPreKeyInput(p, identity, spk)
	if err != nil {
		return err
	}
	spkID := signedPreKeyIDFromInput(spkInput)
	if !record.ID.valid() || !record.SignedPreKeyID.valid() {
		return fmt.Errorf("%w: non-canonical prekey identifier", ErrInvalidMessage)
	}
	if record.SignedPreKeyID != spkID {
		return fmt.Errorf("%w: one-time prekey belongs to another signed-prekey epoch", ErrKeyMismatch)
	}
	if err := rejectSmallOrderCanonical(spk[:]); err != nil {
		return err
	}
	if err := rejectSmallOrderCanonical(record.X25519[:]); err != nil {
		return err
	}
	if _, err := parseKEMPublic(record.MLKEM[:]); err != nil {
		return err
	}
	if len(record.Signature) != SignatureSize {
		return fmt.Errorf("%w: signature is %d bytes, want %d", ErrInvalidSignature, len(record.Signature), SignatureSize)
	}
	input := oneTimePreKeyInputChecked(p, identity, spk, spkID, record)
	if !verifyCompositeSignature(identity, input, record.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// OneTimePreKeyDigest identifies one complete OneTimePreKey: its signed-prekey
// id, its own id, both public keys and the signature. It is the value a
// OneTimePreKeyStore compares in TakeAndTombstone before it hands a pair
// over. Its text form is lower-case hexadecimal, 96 characters.
type OneTimePreKeyDigest [sha512.Size384]byte

func oneTimePreKeyDigest(record *OneTimePreKey) OneTimePreKeyDigest {
	if record == nil {
		return OneTimePreKeyDigest{}
	}
	digest, ok := oneTimePreKeyDigestFields([][]byte{
		[]byte(oneTimePreKeyLabel), []byte(record.SignedPreKeyID.value), []byte(record.ID.value),
		record.X25519[:], record.MLKEM[:], record.Signature,
	}, maxAADFieldLength)
	if !ok {
		return OneTimePreKeyDigest{}
	}
	return digest
}

// oneTimePreKeyDigestFields hashes the same length-prefixed encoding as
// buildAAD without first collecting it in one allocation. This keeps Digest
// safe for a manually assembled record whose caller-owned Signature slice is
// too large for the platform's int arithmetic. The boolean is false only when
// a field cannot be represented by the uint32 length prefix.
func oneTimePreKeyDigestFields(fields [][]byte, maxFieldLength uint64) (OneTimePreKeyDigest, bool) {
	h := sha512.New384()
	var length [4]byte
	for _, field := range fields {
		if uint64(len(field)) > maxFieldLength {
			return OneTimePreKeyDigest{}, false
		}
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		_, _ = h.Write(length[:])
		_, _ = h.Write(field)
	}
	var digest OneTimePreKeyDigest
	h.Sum(digest[:0])
	return digest, true
}

// Digest returns the stable digest a OneTimePreKeyStore uses as the
// TakeAndTombstone compare-and-swap guard. It returns the zero digest for a
// nil receiver or a manually assembled record containing a field too large
// for the canonical uint32 length prefix.
func (k *OneTimePreKey) Digest() OneTimePreKeyDigest { return oneTimePreKeyDigest(k) }

// OneTimePreKeyPair owns the one-time X25519 scalar and ML-KEM decapsulation
// key. Accept consumes and zeroes it after one use.
type OneTimePreKeyPair struct {
	_      noCopy
	_      [0]func()
	state  *oneTimePreKeyState
	record OneTimePreKey
}

// oneTimePreKeyState is the state that every copy of a OneTimePreKeyPair
// shares. Both private halves sit behind pointers of their own, as the
// scalar of a signedPreKeyState does.
type oneTimePreKeyState struct {
	mu         sync.RWMutex
	x25519Priv *[32]byte
	kem        *kemPrivate
}

// NewOneTimePreKeys generates n signed hybrid one-time-prekey pairs bound to
// spk. If generation fails, every private key generated so far is zeroed.
//
// n is 0 to MaxOneTimePreKeys; for 0 it returns an empty slice and no
// error. It returns an error matching ErrUsage for a nil Identity or spk,
// for a signed prekey that no constructor returned, for an n that is
// negative or above MaxOneTimePreKeys, and for a signed prekey that this
// identity did not sign: handing over another identity's signed prekey is
// the caller's mistake. It returns ErrZeroed for an Identity or a signed
// prekey that was scrubbed, and for an Identity that no constructor
// returned. The keys come from the generator of Go's cryptographic module,
// which does not fail, and each identifier from the reader the package
// documentation names for it, which fails only when it is a reader assigned
// to crypto/rand.Reader before this package was initialised.
// NewOneTimePreKeys returns an error that wraps an error of that reader, so
// that errors.Is finds it, and one that wraps io.ErrUnexpectedEOF for a
// reader that ends before it has filled an identifier. With
// GODEBUG=cryptocustomrand=1, crypto/ecdh draws the X25519 keys from
// crypto/rand.Reader as it is at the call, and an error that crypto/ecdh
// reports from that reader is returned wrapped as well. crypto/ecdh uses
// io.ReadFull, which accepts a full final read accompanied by a non-EOF error.
// Repeated all-zero X25519 draws return an error matching ErrInvalidKey.
func (id *Identity) NewOneTimePreKeys(spk *SignedPreKeyPair, n int) ([]*OneTimePreKeyPair, error) {
	return id.newOneTimePreKeysWithPrimitives(spk, n, readSystemRandom, newX25519KeyPair, newKEMPrivate)
}

func (id *Identity) newOneTimePreKeysWithPrimitives(
	spk *SignedPreKeyPair,
	n int,
	readRandom func([]byte) (int, error),
	newX25519 func() ([32]byte, []byte, error),
	newMLKEM func() (*kemPrivate, error),
) ([]*OneTimePreKeyPair, error) {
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
	if n < 0 || n > MaxOneTimePreKeys {
		return nil, fmt.Errorf("%w: one-time prekey count %d out of range [0,%d]", ErrUsage, n, MaxOneTimePreKeys)
	}
	spkID, err := verifySignedPreKeyAndID(identity, spk.x25519Pub, spk.signature, spk.params)
	if err != nil {
		return nil, fmt.Errorf("%w: signed prekey does not belong to identity", ErrUsage)
	}
	out := make([]*OneTimePreKeyPair, 0, n)
	keep := false
	var (
		xpriv   []byte
		kem     *kemPrivate
		current *OneTimePreKeyPair
	)
	defer func() {
		zero(xpriv)
		if kem != nil {
			kem.zero()
		}
		if current != nil {
			current.Zero()
		}
		if !keep {
			zeroOneTimePreKeys(out)
		}
	}()
	var generatedIDs map[OneTimePreKeyID]struct{}
	if n > 1 {
		generatedIDs = make(map[OneTimePreKeyID]struct{}, n)
	}
	for i := 0; i < n; i++ {
		var idBytes [16]byte
		read, err := readRandom(idBytes[:])
		if err != nil {
			return nil, fmt.Errorf("ake: generate one-time prekey id: %w", err)
		}
		if read != len(idBytes) {
			// A source that fills part of the buffer and reports no error has
			// ended early: the error io.ReadFull gives for the same condition.
			return nil, fmt.Errorf("ake: generate one-time prekey id: short random read %d/%d: %w", read, len(idBytes), io.ErrUnexpectedEOF)
		}
		keyID := OneTimePreKeyID{value: hex.EncodeToString(idBytes[:])}
		if _, exists := generatedIDs[keyID]; exists {
			return nil, fmt.Errorf("ake: generated duplicate one-time prekey id")
		}
		if generatedIDs != nil {
			generatedIDs[keyID] = struct{}{}
		}
		xpub, generatedXPrivate, err := newX25519()
		xpriv = generatedXPrivate
		if err != nil {
			return nil, err
		}
		kem, err = newMLKEM()
		if err != nil {
			return nil, err
		}
		kpub, err := kem.encapsPublic()
		if err != nil {
			return nil, err
		}
		record := OneTimePreKey{
			ID:             keyID,
			X25519:         xpub,
			MLKEM:          kpub,
			SignedPreKeyID: spkID,
		}
		input := oneTimePreKeyInputChecked(spk.params, spk.signer, spk.x25519Pub, spkID, &record)
		record.Signature, err = id.sign(input)
		if err != nil {
			return nil, err
		}
		scalar := privateScalar(xpriv)
		zero(xpriv)
		xpriv = nil
		current = &OneTimePreKeyPair{
			state:  &oneTimePreKeyState{x25519Priv: scalar, kem: kem},
			record: record,
		}
		kem = nil
		out = append(out, current)
		current = nil
	}
	keep = true
	return out, nil
}

func zeroOneTimePreKeys(keys []*OneTimePreKeyPair) {
	for _, key := range keys {
		key.Zero()
	}
}

// ID returns the one-time-prekey identifier.
func (k *OneTimePreKeyPair) ID() OneTimePreKeyID {
	if k == nil {
		return OneTimePreKeyID{}
	}
	return k.record.ID
}

// Public returns an independent copy of the signed public one-time record.
func (k *OneTimePreKeyPair) Public() OneTimePreKey {
	if k == nil {
		return OneTimePreKey{}
	}
	r := k.record
	r.Signature = append([]byte(nil), r.Signature...)
	return r
}

// Zero destroys both one-time private contributions. It is safe to call more
// than once.
func (k *OneTimePreKeyPair) Zero() {
	if k == nil || k.state == nil {
		return
	}
	k.state.mu.Lock()
	defer k.state.mu.Unlock()
	if k.state.x25519Priv != nil {
		zero(k.state.x25519Priv[:])
	}
	k.state.x25519Priv = nil
	if k.state.kem != nil {
		k.state.kem.zero()
		k.state.kem = nil
	}
}

func (k *OneTimePreKeyPair) matches(record *OneTimePreKey) bool {
	return k.matchesDigest(oneTimePreKeyDigest(record))
}

// matchesDigest reports whether k is the private half of the public record
// identified by digest. Accept uses the digest it captured before the
// TakeAndTombstone callback: a store is allowed to release or reuse the
// borrowed public-record storage as part of that atomic operation.
func (k *OneTimePreKeyPair) matchesDigest(digest OneTimePreKeyDigest) bool {
	if k == nil {
		return false
	}
	return sameOneTimePreKeyDigest(oneTimePreKeyDigest(&k.record), digest)
}

// sameOneTimePreKeyDigest reports whether a and b agree in every byte. The
// comparison takes the same time wherever they differ.
func sameOneTimePreKeyDigest(a, b OneTimePreKeyDigest) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
