// SPDX-License-Identifier: Apache-2.0

// Package ake implements a signed, asynchronous authenticated key exchange
// with mandatory hybrid X25519 + ML-KEM-1024 one-time prekeys.
//
// It implements exactly one suite:
//
//	Suite = "ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM"
//
// The construction uses complete identities with independent ML-DSA-87,
// Ed25519 and X25519 keys, a composite-identity-signed medium-term X25519
// prekey, and an individually composite-signed hybrid one-time prekey
// containing X25519 and ML-KEM-1024 public keys. The initiator contributes an
// ephemeral X25519 key, encapsulates to the one-time ML-KEM key, and signs a
// commitment to the complete handshake. There is no 3DH, unsigned-OTK, or
// classical-only fallback.
//
// # Construction
//
// For initiator A and responder B, the classical contribution is:
//
//	DH1 = X25519(IK_A,  SPK_B)
//	DH2 = X25519(EK_A,  IK_B)
//	DH3 = X25519(EK_A,  SPK_B)
//	DH4 = X25519(EK_A,  OTK_B)
//
// The identity X25519 keys used by DH1/DH2 are independent of the two
// signature keys. SPK, EK and OTK are native X25519 keys.
// ML-KEM-1024.Encaps(MLKEM_OTK_B) supplies KEM_SS.
// The ML-DSA-87, Ed25519 and X25519 identity keys are generated independently;
// no signing key is converted into a DH key.
// HKDF-SHA384 derives the session secret from all four DH values and KEM_SS;
// its info binds Suite, the signing context, application info and transcript
// hash. See SPEC.md for the exact byte encoding.
//
// The transcript commitment and initiator signature bind both party ids, both
// raw identity encodings, the signed-prekey id and full public value, the
// one-time-prekey id and public material, the ephemeral key, the KEM
// ciphertext, context and application info. Session AEAD and Export bind the
// resulting transcript hash automatically.
//
// A context, a party id and an application info are text: each is 1 to 255
// bytes of valid UTF-8, signed and compared as its bytes with nothing
// normalized. A value that is not valid UTF-8 is refused wherever it enters:
// with ErrUsage from the caller, in SignParams, VerifyOptions,
// InitiateOptions and AcceptOptions and in a value given to Marshal, and
// with ErrWire or ErrInvalidMessage from a peer, by the Unmarshal functions
// and by Accept. A Bundle is the exception when it was built in memory and
// not returned by UnmarshalBundle: Bundle.Verify compares its PartyID with
// the expected one, which is valid UTF-8, so a PartyID that is not valid
// UTF-8 is reported as ErrKeyMismatch, another party than the one expected.
// Accept likewise reports an initiator or responder id that is empty or too
// long, in a message built in memory, as ErrKeyMismatch.
//
// # Trust and publication
//
// A Bundle contains only B's identity and signed medium-term X25519 prekey.
// OneTimePreKey is a separate signed public record, allowing a directory to
// reserve one without rewriting the bundle. Unmarshal methods validate only
// framing. Bundle.Verify requires the caller's expected party id and trusted
// identity, plus an explicit freshness policy, and returns an immutable
// VerifiedBundle. OneTimePreKey.Verify returns a VerifiedOneTimePreKey bound to
// that bundle's signed-prekey epoch. Its public contents are immutable, while
// its initiation capability is single-use across all copies.
//
// The package does not decide how an identity becomes trusted. Applications
// need a PKI, transparency system, authenticated directory, or deliberate
// pinning policy. A self-signature alone does not bind a public key to a name.
//
// # Initiation and acceptance
//
// Initiate accepts only verified values and produces a Session plus an
// InitialMessage carrying public, wire-visible AppInfo. AppInfo must not contain
// secrets or personal data. Accept requires the caller's expected AppInfo as
// well as its expected initiator id and trusted identity key. It
// checks the message's public encodings, looks up the selected OTK record,
// verifies the initiator's mandatory ML-DSA-87 + Ed25519 composite signature
// over authenticated content that holds
// that record, re-verifies the retained signed prekey, verifies the stored
// OTK record, then
// asks OneTimePreKeyStore to atomically consume the exact record with a digest
// compare-and-swap. Only after that durable boundary does it use private OTK
// material and return PendingSession.
//
// PendingSession means that the initiator's identity signature is valid but
// possession of the derived session key is not yet confirmed. Open confirms it
// by authenticating the initiator's first record and promotes the state to a
// Session. An external record layer can use ExportUnconfirmed once, but must not
// release secrets or grant authority until its own confirmation succeeds.
// The initiator may similarly consume its Session into record.NewChannel before
// it receives a responder reply, but must treat the first authenticated inbound
// record as key confirmation and withhold peer-dependent authority until then.
//
// # Replay and rollback
//
// The receiver's OneTimePreKeyStore is a security boundary. Lookup permits
// rejecting forged public messages without burning a key. TakeAndTombstone must
// atomically remove the matching private record and durably record a
// non-expiring tombstone before returning it. Restoring private material must
// never override a newer tombstone. If authoritative state is rolled back,
// replay can derive the same key despite the API's compare-and-swap.
// Stores should return a nil private pair on error. Accept defensively assumes
// ownership of, and zeroes, any non-nil pair returned together with an error.
//
// A directory can exhaust or withhold OTKs, causing denial of service, but it
// cannot make this suite fall back to a weaker exchange. Applications still
// need message-level replay protection for established sessions and rollback
// protection for session state and nonce budgets.
// Lookup also necessarily reveals whether a named OTK id is active; deployments
// that treat that metadata as sensitive must protect the resulting existence
// oracle outside this package.
//
// # Security properties and limits
//
// Under its stated assumptions, the design is intended to provide asynchronous
// authentication and forward-secrecy properties analogous to those of Signal
// X3DH and PQXDH, not interoperability with either. Explicit initiator
// signatures prevent signed-prekey compromise alone from impersonating an
// initiator. The one-time X25519 and ML-KEM private keys give classical and
// post-quantum forward secrecy to each handshake's first record once both
// are erased and cannot be restored, against a later compromise of stored
// keys and not of a running process's memory.
//
// The hybrid derivation is designed so the session remains secret if either
// the full X25519 contribution or ML-KEM-1024 remains secure in the stated
// model. Its quantum result is harvest-now-decrypt-later confidentiality for
// the initiator's first record: an active classical handshake phase followed
// by an offline quantum attacker with no further protocol oracles (SPEC.md
// section 17). Under the complete
// pinned identity, forging new signed content requires defeating both
// signature components or finding a collision in the signed hashes.
// Against a quantum attacker the signature assumption rests on ML-DSA-87.
// Responder key possession can still rest on the classical DH2
// route under the compromise qualifications in SPEC.md section 17.
//
// This is an AKE, not a messaging protocol. The core package provides no
// ratchet, post-compromise recovery, identity directory, transparency log,
// metadata protection, durable store, or group protocol. The record subpackage
// adds a process-lifetime symmetric ratchet, replay window, and an explicitly
// coordinated two-input rekey, but no durable replay state or per-message DH
// ratchet. Without an in-band signer nothing rekeys by itself; with one, a
// record Driver or Link runs rekeys from signed X25519 and ML-KEM-1024
// exchanges on its schedule, and each that completes heals the channel
// against a party that holds its state, has neither identity key and cannot
// use either endpoint's signer (SPEC.md section 17 states the limits). The
// construction has ProVerif models, CryptoVerif games and cross-implementation
// tests, but that is not a substitute for independent cryptographic review.
// Compromise of responder prekey state is not repaired until the responder
// publishes a fresh signed prekey and replaces its entire OTK inventory,
// including retained grace or reserved keys. Identity-key compromise requires
// out-of-band identity replacement through the application's trust system.
//
// Explicit composite initiator signatures are transferable evidence. Applications
// that require deniability need a different protocol construction.
//
// The asymmetric keys the package generates, and the nonces of Session.Seal and
// SealEnvelope, come from the generator of Go's cryptographic module, its
// SP 800-90A DRBG in FIPS mode and the operating system's generator
// otherwise: crypto/mldsa draws each ML-DSA identity and statement key and
// each production signature's hedging randomness; crypto/ed25519 draws each
// Ed25519 identity and statement key; crypto/ecdh each identity, signed-prekey, one-time-prekey and ephemeral
// X25519 key, crypto/mlkem each ML-KEM key and the randomness of each encapsulation, and the AES-GCM
// of cipher.NewGCMWithRandomNonce each nonce, and none of them consults
// crypto/rand.Reader, whatever that variable holds. The GODEBUG setting
// cryptocustomrand=1 is the exception: with it, crypto/ed25519 and
// crypto/ecdh draw the identity and X25519 keys from crypto/rand.Reader as
// that variable is at the call. The three statement XMSS seeds are filled
// directly into caller-owned arrays from a separate capture of Go's default
// cryptographic reader. Statement-key preparation refuses if that reader was
// replaced before package initialization or its Go 1.27 concrete type is no
// longer recognized; a later assignment cannot redirect it. The public values the package draws from a
// reader itself are each one-time-prekey identifier and each statement-key
// creation identifier, neither of which keys anything: they come from the reader that the variable
// crypto/rand.Reader held when this package was initialised, which is the
// operating system's random generator, passed through Go's SP 800-90A DRBG
// in FIPS mode, unless something replaced it before then. An assignment to
// crypto/rand.Reader made earlier, by a dependency or by any package
// initialised before this one, is therefore followed there; one made later
// is not. The record package takes the reader in the same way, when it is
// initialised, for public values of its own: a Link's salts and its
// confirmation, probe and attempt nonces, and the jitter of its timers when
// LinkOptions.Rand is not given or does not supply the bytes a draw takes with
// no error or with plain io.EOF on its final read;
// the IVs of its records are drawn by Go's cryptographic module as a
// Session's nonces are. A generator that is replaced or weakened for the
// whole process, a reader put in its
// place before these packages are initialised, and a reader put in
// crypto/rand.Reader in a process run with cryptocustomrand=1 are outside
// what the claims above cover.
//
// # Sessions
//
// Session derives distinct AES-256-GCM keys for each direction. Seal draws a
// random 96-bit nonce and enforces a per-session invocation budget; Open does
// not enforce ordering or replay. Binding exposes SHA-384 over framed Suite,
// context, application, party ids and identity keys for constraining
// fresh-session rekeys. It identifies that peer/application tuple, not one
// channel instance; parallel channels must use distinct application labels.
// ConsumeExport atomically transfers one exported root
// and closes the Session when duplicate initialization would be unsafe.
// Export is the preferred reusable integration seam for a caller-owned ratchet
// because it adds explicit label separation and direct Suite/transcript
// framing. The raw session secret is not exposed. Five labels are reserved
// for the record package. "ake-record-root-v1", from which
// record.NewChannel takes its keys, is refused by Export and
// ExportUnconfirmed and taken by ConsumeExport, which closes the Session.
// "ake-record-rekey-input-v1", which Channel.StageRekey and
// Channel.AddRekeyCandidate take, and "ake-record-channel-tag-v1",
// "ake-record-link-refusal-v1" and "ake-record-link-root-v1", from which a
// record.Link keys its channels, are refused by Export, ConsumeExport and
// ExportUnconfirmed alike.
//
// # Choosing how to use it
//
// The package authenticates two parties and gives them a key. What is built
// on that depends on what the traffic looks like.
//
// An Envelope carries one message with its own handshake. It needs nothing
// in memory on either side, so it is the form for occasional messages, for
// messages that wait in a queue, and for anything that must reach a party
// that may restart before reading it.
//
// A Session, and the record package's Channel, Driver and Link built on one,
// carry sustained traffic between two running processes. Use record.Link
// unless the application replaces lost channels itself: it keeps one channel
// toward a peer, carries out the rekeys the application starts, and builds
// a new channel when that one is lost. All of them
// exist only in memory: a party that restarts has lost them, cannot read
// what was sealed for it before, and needs a new handshake, which a Link
// asks for. They are the wrong form for a durable queue.
//
// A Driver or a Link that is given an InbandSigner also rekeys its channel
// by itself while it carries traffic, in an exchange that both identity
// keys sign. An Identity is such a signer, and through that interface it
// signs the two messages of that exchange and nothing else. The exchange
// signs with the composite of ML-DSA-87 and Ed25519 that a handshake uses
// and, like a handshake, needs a cryptographic module that has ML-DSA
// ("FIPS 140-3" below).
//
// A key shared by more than two parties is the application's. This package
// has no group key, no broadcast encryption and no membership protocol. It
// can deliver a key the application manages to each member, in an Envelope
// or over a Channel, and the application decides who holds which key and for
// how long.
//
// The statement-signature service is independent of a handshake or Session.
// It certifies an application-scoped public key with an Identity, then signs
// each statement with ML-DSA-87, Ed25519 and one leaf of an evolving
// XMSS-SHA2_10_256 key. The result is publicly verifiable and transferable.
// It is not a threshold signature, a wallet policy, a transparency log or
// trusted evidence of time. The application defines and canonically encodes
// the statement whose bytes it gives SignStatement.
//
// A StatementBackend is authoritative security state. PrepareStatementKey
// generates a key and StatementProvisioning.Publish stages and activates its
// opaque private state. SignStatement advances that state in one atomic
// transaction before returning a signature; an exact retry with the same
// nonzero StatementOperationID returns the stored receipt. A backend must
// fence every writer and make superseded states inaccessible through its
// active row, journal, replicas, snapshots and backups. A local checksum
// detects damage, not rollback. If a provisioning process is lost before
// activation is reconciled, recovery destroys and tombstones the staged key
// and provisions a new one; it does not activate the orphan.
//
// VerifyStatementKey accepts only an initial certificate under an
// independently trusted Identity, context and scope. The application calls
// Pin on the returned VerifiedStatementKey and stores that StatementKeyPin
// against rollback. SignStatementSuccessor uses
// the predecessor's reserved final XMSS leaf to authorize exactly one next
// certificate; the exact certificate, operation id and transition intent are
// stored before that irreversible call. VerifyStatementSuccessor verifies the
// lineage before the application atomically replaces its pin. Verification is
// otherwise stateless: replay, authorization and monotonic-position policy
// belong to the application.
//
// After a committed state at position i and irrecoverable erasure of every
// superseded copy, compromise of the current state permits positions i and
// later but not a signature on new statement content below i, under the
// assumptions in SPEC.md section 20. The claim is about signed content, not
// unique signature bytes for content already signed at that position.
// Rollback or cloning can reuse an XMSS leaf and voids that property. The
// statement service refuses while FIPS 140-only enforcement is active because
// its software XMSS implementation is not an approved SP 800-208 service.
//
// # One-shot messages
//
// SealEnvelope and OpenEnvelope carry one message with its own handshake and
// keep no state on either side afterwards. An Envelope can wait in a queue
// for a recipient that is offline or restarting, provided the recipient's
// signed prekey and one-time prekeys are durable, and it opens at most once.
// Use it for occasional messages, for delivering a key the application
// manages, and for anything that must survive the recipient losing its
// memory; a Session, and the record package built on it, live only as long
// as the two processes do. Each Envelope costs a handshake and one of the
// recipient's one-time prekeys, so a recipient can have as many waiting for
// it as it has published one-time prekeys.
//
// The sender's signature covers the Envelope's authenticated content, the
// handshake and the sealed record, and OpenEnvelope verifies it before it
// consumes the one-time prekey. Changed authenticated content or an invalid
// signature is refused with nothing consumed, and the genuine Envelope still
// opens afterwards. Another valid randomized signature witness over identical
// content is an equivalent delivery and may consume the one-time prekey first.
// Only a party able to make the composite signature of an accepted sender can
// authenticate different content that reaches the durable take.
//
// That holds while every identity the recipient accepts envelopes from has at
// least one uncompromised signing component. A one-time prekey is not bound to
// a sender: a second
// sender that the recipient also accepts, and that has the public record of
// the one-time prekey, can sign a copy of another sender's envelope in its
// own name, and a recipient that opens the copy as the second sender's
// consumes the one-time prekey, after which the genuine Envelope cannot
// open. A recipient that expects one sender for what it opens refuses such
// a copy with nothing consumed.
//
// An Envelope does not wait indefinitely. It opens only while the recipient
// still holds the signed prekey it names: the current one, or the previous
// one until the recipient retires it. A sender may have built it from a
// bundle fetched just before the recipient rotated, so a queue's retention
// has to be shorter than the time the recipient keeps a previous signed
// prekey, less the age of the bundle the sender used. After that the
// envelope cannot be opened by anyone: a recipient using the prekey package
// gets prekey.ErrEpochUnavailable from Manager.WithSignedPreKey, and one
// that passes another signed prekey gets ErrAuthentication. While it waits,
// an Envelope has no forward secrecy against a later full compromise of the
// recipient's identity X25519 key and the named signed- and one-time-prekey
// private state; that begins when the one-time prekey is consumed. Compromise
// of the prekeys alone removes the post-quantum route but leaves DH2 against
// a classical attacker unless the recipient identity scalar or sender
// ephemeral scalar is compromised too.
//
// An envelope's handshake and the handshake of a Session are kept apart by
// the library. The application info given to SealEnvelope travels behind a
// reserved prefix that Initiate and Accept refuse, so neither is accepted in
// place of the other, even when an application uses one application info
// for both, and the attempt consumes no one-time prekey. An envelope's
// application info is therefore at most MaxEnvelopeAppInfoLen bytes, and
// Envelope.AppInfo returns it from a received envelope. A recipient may read
// it to select a locally configured route, but authorizes that route
// independently and passes the route's configured value to OpenEnvelope as
// ExpectedAppInfo. It does not authorize a sender-selected value by comparing
// it with itself. An empty result means that this is not an envelope the
// recipient can open: it refuses it without calling OpenEnvelope, which
// would report the empty value as the caller's mistake, an error matching
// ErrUsage.
//
// # Persistence and erasure
//
// Identity.Private, SignedPreKeyPair.Private and OneTimePreKeyPair.Private
// return caller-owned copies for authenticated persistence. Restore methods
// derive public values from the private material and verify the stored
// signatures against the expected public records. The authoritative store must
// additionally enforce tombstones and
// rollback floors. Exported secret copies are the caller's responsibility to
// protect and clear. The exported field names of SignParams, Bundle,
// OneTimePreKey, SignedPreKeyRestoreParams and OneTimePreKeyRestoreParams are
// part of the current suite's storage contract when a deployment keeps these
// values with encoding/gob or encoding/json. Stored forms from another suite
// are not compatibility inputs. The context and the
// party id in them are valid UTF-8, so both encodings read back the bytes
// that were signed. A stored JSON form that was damaged, so that one of them
// is not valid UTF-8 when it is read, is not refused as text:
// encoding/json puts U+FFFD in place of the bytes it cannot decode, the
// library is handed another identifier that is valid, and the fault shows
// as a signature or a key that does not match. A signed prekey is signed,
// and restored, only for a timestamp within the years 1 to 9999 UTC.
// encoding/json refuses to write a time.Time of a year before 0 or after
// 9999, and writes one of the year 0: a Bundle decoded from the wire can
// carry a second of such a year, and encoding/json then refuses to write
// that Bundle.
//
// Every fixed-size byte value of a wire, restore or stored form, and every
// fixed-size public value the API returns, but the signatures, the nonces,
// IdentityPrivateKey and the ML-KEM seed, which are byte slices (below), is of a type with a
// text form, its bytes in
// order as lower-case hexadecimal, which MarshalText writes and
// UnmarshalText reads back and nothing else: PublicIdentity,
// X25519PublicKey, X25519PrivateKey, MLKEMEncapsulationKey, MLKEMCiphertext,
// EnvelopeDigest, InitialMessageDigest, OneTimePreKeyDigest, SessionBinding,
// StatementKeyID, StatementOperationID, StatementCreationID, StatementDigest
// and StatementPublicKey, and in package prekey BatchID and in package record
// ConfirmationTag, ChannelTag, InbandOffer, InbandAnswer and
// LinkOptionsDigest. SignedPreKeyPair.Private returns an X25519PrivateKey,
// the type SignedPreKeyRestoreParams holds it in.
// OneTimePreKeyPair.Private returns an X25519PrivateKey and an MLKEMSeed,
// the types OneTimePreKeyRestoreParams holds them in. Session.Binding
// returns a SessionBinding, which is a public value. The secrets the API
// hands out for use at once are bare arrays: the exports of Session.Export,
// Session.ConsumeExport and PendingSession.ExportUnconfirmed.
// encoding/json and encoding/json/v2 write each such value as its text, a
// string, also as the key of a map, so each reads what the other wrote, and
// each refuses any other string and any value that is not a string, an
// array of numbers included, except null, which neither refuses. What null
// and a refused value leave behind differs. encoding/json leaves a value by
// itself, a field of a struct and an element of a slice within its length
// as they were, for null and for a refused value alike, but sets the value
// of a map to zero for null and for a boolean, a number, an array or an
// object. For a refused string it leaves the value of a map as it was when
// it is built without GOEXPERIMENT=jsonv2, and sets it to zero when it is
// built with that experiment, as Go 1.27 builds it by default.
// encoding/json/v2 sets a value it reads null into to zero, wherever it is,
// and sets an element of a slice to zero before it reads into it, so a
// refused element is zero. encoding/json reads the elements of a slice
// into the memory the slice already holds, past its length as well, up to
// its capacity, so an element it reads null into there keeps what an
// earlier value left. A reader that needs a value decodes into a fresh one
// and checks that it is not zero. A private key is not the key of a map:
// encoding/json/v2 names the key of a map value it refuses in its error, as
// text, for a value its UnmarshalText refuses, one its Go type cannot hold,
// a literal that is not JSON and input that ends within the value alike.
// encoding/json built with GOEXPERIMENT=jsonv2, as Go 1.27 builds it by
// default, names it for a value the Go type cannot hold, such as a number
// where a string belongs, a string where a number belongs, 1.5 for an int
// or 1000 for an int8, and not for a value its UnmarshalText refuses, a
// literal that is not JSON or input that ends within the value; built
// without that experiment it names it for none of these.
//
// The signatures, the nonces, IdentityPrivateKey and the ML-KEM seed, of type
// MLKEMSeed, are byte slices, which both write as base64. The nonces are Envelope.Nonce
// and the nonce that Session.Seal, record.SealHandshakePurpose,
// record.SealLinkPurpose and record.Link.SealPurpose return.
//
// What a deployment relies on is this: for the stored forms whose files
// the tests of this module hold, encoding/json and encoding/json/v2 write
// the same bytes, and each reads back what either wrote. Elsewhere the two
// packages differ in more ways than this documentation lists. The
// differences below are those that bear on a stored form of this module,
// and its tests hold each of them; they are not all the differences
// between the two packages.
//
// In what they write: encoding/json writes a nil slice as null, and
// encoding/json/v2 as an empty string for a byte slice and an empty array
// for any other, so the two write different bytes for a value that holds
// one, a Bundle with no signature or a prekey.PrivateReplenishment with no
// one-time prekeys among them. encoding/json writes each of the characters
// <, >, & and U+2028 and U+2029 of a string, such as a context or a party
// id, which may hold any valid UTF-8, as a JSON escape, a backslash, the
// letter u and four hexadecimal digits, and encoding/json/v2 writes them
// as they are. encoding/json/v2 has no form for a time.Duration and does
// not write the structs that hold one, VerifyOptions, record.DriverOptions
// and record.LinkOptions; encoding/json writes a duration as its number of
// nanoseconds.
//
// In what they read: encoding/json reads a duration from its number of
// nanoseconds, and encoding/json/v2 refuses to read one. encoding/json
// reads one of these byte slices from a JSON array of numbers, one for
// each byte, as well as from base64, and encoding/json/v2 refuses the
// array. encoding/json skips the line breaks, carriage returns and line
// feeds, in the base64 of one of these byte slices, and encoding/json/v2
// refuses them. encoding/json takes a member for a field whose name
// differs from the member's only in the case of its letters, as the long
// s, U+017F, differs from s, and encoding/json/v2 ignores such a member.
// encoding/json reads a member given twice into its field twice, so that
// the later string replaces the earlier, the members of two objects are
// merged and a later null leaves the earlier value, and encoding/json/v2
// refuses the object. encoding/json
// reads a string that is not valid UTF-8, or that holds an escaped
// surrogate that is not one of a pair, with U+FFFD in place of what it
// cannot decode, as above, and encoding/json/v2 refuses it. encoding/json
// reads a time whose offset from UTC is +24:00, or whose fraction of a
// second follows a comma, and encoding/json/v2 refuses both.
//
// encoding/gob does not use the text form and writes the bytes. These
// encodings are part of the current suite's storage contract. The fmt
// verbs %v and %s print a value's text form; %x and %X format that text
// and not the bytes, so print the bytes with v[:]. An X25519PrivateKey
// prints as "X25519PrivateKey(…)" with every verb but %p and %w, by itself
// and in an exported field of a struct that holds it, and its String
// returns the same. An MLKEMSeed prints as "MLKEMSeed(…)" in the same way,
// and its String and GoString return the same. StatementPrivateState prints
// as "StatementPrivateState(…)" under the same rules, so no restore or stored
// form printed whole with a verb other than %p and %w shows a byte of a
// private value, except where a caller holds the form, a key or a seed in
// a field that is not exported, or a caller holds a private state there, or
// fmt reaches a pointer to a struct that holds a key or a seed (all below).
//
// fmt applies %p and %w without consulting the type: it calls no Format,
// String or other method for them. %p prints the address of a pointer, a
// slice, a map, a channel or a function, and any other value in fmt's
// wrong-verb notation, which shows its bytes; %w does the same for a value
// that is not an error, in fmt.Errorf as elsewhere. So an X25519PrivateKey,
// an array that holds an MLKEMSeed, and a restore or stored form, print
// their private bytes with %p and with %w, and an MLKEMSeed with %w; an
// MLKEMSeed and a pointer print their address with %p. go vet's printf
// check reports %w with any of these values, and %p with a restore or
// stored form, and does not report %p with an X25519PrivateKey or an array
// that holds an MLKEMSeed.
//
// A pointer to a restore or stored form, or to any other struct that holds
// an X25519PrivateKey or an MLKEMSeed, the caller's own included, that fmt
// reaches inside the value it prints, as an element of a slice or an
// array, a key or a value of a map, an element of an []any or an exported
// field of a struct, fmt prints with %s, %q, %t and every other verb that does
// not apply to a pointer in its wrong-verb notation, where it calls no
// method: the private scalars and ML-KEM seeds show byte for byte. With
// %v, %b, %o, %d, %x or %X, the verbs other than %p that apply to a
// pointer, it prints the address. A pointer to an X25519PrivateKey or an
// MLKEMSeed itself shows the mask there, since fmt calls its Format.
// go vet's printf check reports such a call for a slice of these pointers,
// and not for an []any. Such a form given to fmt by itself, or through a
// pointer passed to fmt, shows the masks.
//
// The slog.TextHandler and slog.JSONHandler of log/slog mask these values
// when the value of an attribute is one of them or a pointer to one, in a
// group as well: X25519PrivateKey, MLKEMSeed and StatementPrivateState each have a LogValue that
// returns the same mask, and SignedPreKeyRestoreParams,
// OneTimePreKeyRestoreParams, prekey.PrivateEpoch,
// prekey.PrivateOneTimePreKey and prekey.PrivateReplenishment one that
// returns a group of their fields, the public values as their text forms
// and the masks in place of the private ones, and reads no private byte.
// slog takes it before MarshalText and before encoding/json. Give slog a
// pointer to such a value, not the value: a value given to slog is copied,
// with each call, into the interface value of its attribute on the heap, a
// copy that neither LogValue nor the caller can clear; of a pointer only
// the pointer is copied. fmt copies a value it is given in the same way,
// and copies the private scalar of a restore or stored form it prints
// through a pointer as well, as it reads each field into an interface
// value, so printing one leaves copies that nobody can clear. A nil
// pointer to one of these eight types makes slog write "LogValue panicked"
// and a stack in place of the value, which shows no secret. Any other
// shape, a slice or a map of them or a struct of the caller that holds
// one, slog.TextHandler formats with fmt and slog.JSONHandler with
// encoding/json, and their rules hold: fmt masks the private values except
// where this documentation says it does not, and encoding/json, like any
// encoder that uses MarshalText or encoding/json, writes a key and a
// restore or stored form in full, and leaves out a field that is not
// exported.
//
// The types that hold a private key, or a key derived from one, print as
// their name and nothing of their state, with every verb but %p and %w:
// %p prints the pointer's address, and %w the fields one pointer deep,
// which hold addresses in place of keys. Identity, SignedPreKeyPair,
// OneTimePreKeyPair, PendingSession and Session print as "Identity(…)",
// "SignedPreKeyPair(…)" and so on; StatementProvisioning and
// StatementSigner print as "StatementProvisioning(…)" and
// "StatementSigner(…)"; record.Channel,
// record.Driver and record.Link as "Channel(…)", "Driver(…)" and
// "Link(…)"; prekey.Manager, prekey.Rotation and prekey.Replenishment as
// "Manager(…)", "Rotation(…)" and "Replenishment(…)". A nil one prints as
// "<nil>". Their Format reads no field, so printing one never waits for
// its lock and never races with a call that uses it. Format has a pointer
// receiver, since these types are used by pointer and hold locks: fmt
// calls it for the pointer itself and for one held in a slice, a map, an
// interface or an exported field of a struct.
//
// fmt calls no method of a value it reaches through a field that is not
// exported of a caller's struct: it prints the fields of that value
// itself, and follows a pointer there once when the verb does not apply to
// a pointer, such as %s, %q or %t. Each of the types above keeps every
// secret it holds two pointers deep: the pointer fmt follows leads to
// fields that hold addresses in place of keys. Such a field shows at most
// the fields that hold no secret, such as a Channel's sequence numbers
// and epochs, and no key; so does a struct value of one of these types,
// which only a copy gives and go vet's copylocks check reports. The keys,
// the seeds and the restore and stored forms print raw there:
// X25519PrivateKey, MLKEMSeed, StatementPrivateState, SignedPreKeyRestoreParams,
// OneTimePreKeyRestoreParams, prekey.PrivateEpoch,
// prekey.PrivateOneTimePreKey and prekey.PrivateReplenishment, held by
// value in such a field, print their private bytes byte for byte with every
// verb, and with every verb but %p when the struct is
// printed through a pointer to it, and held by pointer with %s, %q, %t and
// every other verb that does not apply to a pointer, because the masks of
// X25519PrivateKey and MLKEMSeed are methods, which fmt does not call
// there. slog.TextHandler, which formats such a struct with fmt, prints
// them the same way. A caller that keeps one in such a field does not
// print the struct, or gives it a Format of its own. The secrets handed out for
// use at once are bytes, which fmt prints byte for byte, and the caller
// must not log them: the IdentityPrivateKey byte slice that Identity.Private returns
// and the exports of Session.Export, Session.ConsumeExport and
// PendingSession.ExportUnconfirmed.
//
// A field can be added to an exported struct of this module. Every exported
// struct that has an exported field begins with a blank field, so a
// composite literal of one compiles in another package only with its fields
// named, and goes on compiling when a field is added. Those structs are
// Bundle, OneTimePreKey, InitialMessage, Envelope, SignParams,
// VerifyOptions, InitiateOptions, AcceptOptions, SignedPreKeyRestoreParams,
// OneTimePreKeyRestoreParams, StatementKeyParams, StatementKeyPin and
// StatementKeyCertificate. In package record they are
// ChannelOptions, RekeyConfirmation, DriverOptions, DriverOutput,
// LinkOptions, LinkOutput, LinkStatus and RecordPosition, and in package
// prekey PrivateEpoch, PrivateOneTimePreKey, PrivateReplenishment,
// PublicEpoch and RestoreState. The blank field is not exported and is in
// neither stored encoding.
//
// Whether one of those structs can be compared is not part of that promise:
// the field that is added may be one that is not comparable. A caller does
// not compare such a struct with ==, use it as a map key, or embed it in a
// type that is compared or used as a map key. As they are declared, the
// structs the compiler lets a caller compare are SignParams, VerifyOptions,
// InitiateOptions, AcceptOptions, StatementKeyParams and StatementKeyPin; in package record, ChannelOptions,
// RekeyConfirmation, LinkStatus and RecordPosition; in package prekey,
// RestoreState. Code that compares one of them stops compiling when such a
// field is added, or panics where the comparison is made through an
// interface value. Two of them, both in package record, are promised to
// stay comparable, and any field added to them will be comparable too:
// RekeyConfirmation, whose fields are its wire form, and RecordPosition,
// whose fields are what a record's authenticated header and its channel tag
// say. Beside them, two types of this package that have no exported field
// are promised to stay comparable: SignedPreKeyID and OneTimePreKeyID, the
// identifiers a store keys its epochs and its one-time prekeys by. Two
// identifiers can be compared with ==, and an identifier can key a map.
//
// Zero is best effort. Go and crypto/mlkem do not guarantee complete physical
// erasure of every compiler, runtime, stack, garbage-collected, or internal
// library copy. The handshake KDF, directional-key derivations and exports
// use this package's own fixed-output HKDF-SHA384 implementation, whose
// outputs are HKDF-SHA384 as RFC 5869 defines it; its tests compare them
// with crypto/hkdf. It returns no secret-bearing working slice, clears the
// HMAC pads, inner hashes, pseudorandom key and input-keying-material buffer
// it owns, and reuses its SHA-384 object for an all-public computation
// before dropping it. Heap tests with positive controls find no eight
// consecutive bytes of any of the four DH values, the ML-KEM shared secret,
// the extracted pseudorandom key or session secret after derivation, and
// none of the session secret, directional keys or an export after
// Session.Zero. These are measured best-effort properties, not
// guarantees made by the Go compiler or runtime. A key this documentation
// calls scrubbed or erased is cleared in the package's own memory; standard
// library operations can still retain the copies named below. AES
// construction can retain expanded key schedules until garbage collection.
// An ML-KEM encapsulation leaves at least
// these copies from which its shared secret follows. Some releases of
// crypto/mlkem return the shared secret as the first half of a 64-byte
// slice that also holds the encapsulation's randomness, from which, with
// the ciphertext, the secret can be computed again; this one the package
// reaches, and the initiator clears the whole slice as soon as it has
// copied the secret out. The others, as the standard library's source
// reads, are the encapsulation's message m, which it keeps in a variable on
// its stack and also encodes as a ring element for the encryption, and the
// SHA3-512 state the encapsulation hashes m and the hash of the
// encapsulation key with and then abandons: the sponge holds m as it is,
// and the shared secret, the first 32 bytes of that hash, follows from m
// and the public hash of the encapsulation key. This package
// cannot reach or clear them. An ML-KEM decapsulation, which Accept and
// OpenEnvelope perform, leaves more, as the standard library's source
// reads, none of which it clears: the message m it decrypts from the
// ciphertext, in a 32-byte object of its own; the SHA3-512 state that
// hashes m with the hash of the encapsulation key; its 64-byte output, the
// shared secret of a valid ciphertext followed by the randomness of the
// re-encryption; and the SHAKE256 state that absorbs the decapsulation
// key's private value z, for the secret of a rejected ciphertext. The
// shared secret follows from m and the hash of the encapsulation key, which
// is public. This package cannot reach or clear any of them. crypto/ecdh
// copies every X25519 private scalar it is given, for each DH and each
// derivation of a public key, into a key object this package cannot reach,
// and generates each ephemeral, one-time and signed-prekey scalar in a
// buffer of its own and in such a key object: the ephemeral, one-time,
// signed-prekey and independent identity scalars each stay in such an
// abandoned heap object after the call that used them has returned, also
// once Zero, or Accept consuming a one-time prekey, has cleared the
// package's own copy, until the garbage collector reclaims the object and
// its memory is used again. crypto/ed25519 generates each
// Ed25519 identity key in memory of its own. For Ed25519, the package
// clears its owned seed and its 64-byte seed-and-public-key encoding. For ML-DSA-87, it clears its
// owned seed and overwrites the opaque expanded-key value it owns. The
// package cannot erase private copies held inside Go's cryptographic module. An
// Identity signs by handing its private key to crypto/ed25519, which may keep
// the expanded secret scalar and nonce prefix in memory this package cannot
// reach: Identity.Zero clears the package's own copy of the key, and no copy
// crypto/ed25519 keeps. The ML-DSA-87, Ed25519 and X25519 identity
// inputs are independent. Identity.Zero clears the package's seeds and
// scalar; no signing-key conversion or derivation of the X25519 scalar from a
// signing key occurs.
// Initiate and Accept copy the independent identity scalar, and Accept the signed
// prekey's, through a pointer into memory they clear on every path out, and
// Accept runs no hash of the identity's private key. The package's tests
// scan 262,144 bytes of the stack below the caller of an Accept that refuses
// a message whose application info is not the expected one, of one that
// loses the take of the one-time prekey and of one whose context ends
// during the lookup, on amd64 and on 386, and find there no 8 bytes in a
// row of the signed prekey scalar, either signing seed or the independent
// identity X25519 scalar. The scans run with asynchronous preemption off,
// which would otherwise write the registers of the scanning goroutine into
// the bytes they read; what registers hold after a call is outside them.
//
// # Error handling
//
// Drop unauthenticated input reported as ErrAuthentication, ErrInvalidMessage,
// or ErrWire without reflecting the exact error to the peer. ErrKeyMismatch
// from Accept belongs with them: Accept compares the message's claimed
// initiator, identity, responder and application label with the expected
// values before it checks the signature, so that result is also about
// unauthenticated input.
// ErrInvalidSignature from Bundle.Verify or OneTimePreKey.Verify means the
// directory served a record the trusted identity did not sign for this
// context: do not use it, fetch again, and check that VerifyOptions.Context is
// the one the peer signs with. It is not what NewBundle and NewOneTimePreKeys
// return for a signed prekey that the Identity given with it did not sign:
// that is the caller's own mistake, and ErrUsage, as it is from Accept and
// OpenEnvelope, which refuse it before they read the message and without a
// store call. In peer-verification APIs, ErrSmallOrderKey means a peer-supplied
// X25519 value was a small-order point: reject that record or message.
// IdentityFromPrivate documents its distinct local-persistence case. ErrInvalidKey
// from Bundle.Verify or OneTimePreKey.Verify likewise means the served record
// carries a malformed key: reject it and fetch again. From Accept it means
// the message does: drop it. The identity a caller expects, in VerifyOptions
// or AcceptOptions, is its own input: one that is not a usable identity key,
// such as the zero value of a field left unset, is ErrUsage. ErrStore is
// retryable within the request policy but may mean that OTK consumption
// committed; if the same message then returns ErrAuthentication, restart with
// a fresh OTK. ErrOneTimePreKeyUnavailable, which the responder sees, means
// another Accept of the same message won the one-time prekey, or the key's
// epoch was retired before this one took it: drop this copy.
// ErrOneTimePreKeySpent, which the initiator sees, means this verified
// one-time prekey already started a handshake: retransmit the original
// initial message and first record, or initiate again with a fresh one.
// Preserve the rollback floor when fetching a new
// bundle after ErrStaleBundle. ErrKeyMismatch is a binding failure, not a
// reason to weaken the expected peer or channel. From Bundle.Verify it means
// the directory served a bundle for another party or identity than the one
// expected: do not use it. From OneTimePreKey.Verify it means the record
// belongs to another signed-prekey epoch than the bundle, which is the normal
// result when a rotation lands between fetching the bundle and reserving the
// one-time prekey: fetch the bundle again, then reserve a new one-time
// prekey. The one reserved before is lost to this initiator. Retry a bounded
// number of times, since a directory that keeps serving mismatched records
// is faulty or hostile. From Initiate it means the one-time prekey was
// verified against another bundle than the one passed with it. ErrUsage and
// ErrZeroed require local caller correction, as does ErrInvalidKey from a
// call that takes only local key material, such as IdentityFromPrivate or
// a restore function; ErrSessionClosed and ErrSessionExhausted require a
// fresh Session.
//
// # FIPS 140-3
//
// A handshake, Session and Envelope use ML-DSA-87 (FIPS 204), ML-KEM-1024
// (FIPS 203), Ed25519 (FIPS 186-5), SHA-384, SHA-512, HKDF-SHA-384 and
// AES-256-GCM, and X25519, which is not FIPS-approved. The package assembles
// its composite signature, hybrid KDF and record derivations outside the
// module's validated-service boundary. The hybrid key derivation follows
// NIST SP 800-227 section 4.6.2. The package implements its HKDF and HMAC
// layouts over the module's SHA-384. Only X25519 operations run inside
// crypto/fips140.WithoutEnforcement.
//
// The frozen GOFIPS140=v1.0.0 module has no ML-DSA. The package fails closed
// there and has no Ed25519-only fallback. An ML-DSA-capable module such as
// v1.26.0 can execute the suite under GODEBUG=fips140=only. The tests cover
// both that positive path and the v1.0.0 refusal. Successful execution does
// not establish that the selected module revision is validated; a deployment
// making a validation claim must pin a Go patch release and module revision
// covered by the applicable certificate. Through Go 1.27.4,
// GOFIPS140=certified selects v1.0.0, so the package fails closed there as
// well. CMVP certificate #5581 covers the Go Cryptographic Module v1.26.0
// built from lib/fips140/v1.26.0-cd900eea.zip, which the released toolchains
// through Go 1.27.4 do not ship: their v1.26.0 is a different archive. A build
// that relies on that certificate must report GOFIPS140=v1.26.0-cd900eea in
// go version -m. This package and protocol are not FIPS 140-3 validated.
//
// Do not combine GODEBUG=cryptocustomrand=1 with fips140=only. It explicitly
// asks Go to use the mutable crypto/rand.Reader for key generation where
// supported and is outside this package's FIPS randomness assumptions.
// SPEC.md sections 7 and 17 give the exact algorithm boundary and the
// security claim attached to each component.
//
// # Concurrency
//
// Identity, SignedPreKeyPair and OneTimePreKeyPair are safe for concurrent
// use, including with Zero: an operation already using private key material
// completes before Zero scrubs it, or with a working copy it scrubs itself, and
// later operations that need the private key fail with ErrZeroed.
// Session methods may run concurrently while live, including with Zero:
// operations already using key material finish before it is scrubbed, and
// later operations return ErrSessionClosed. PendingSession is consume-once and
// must be serialized. Implementations of
// OneTimePreKeyStore define their own concurrency and durability guarantees;
// TakeAndTombstone must remain atomic under competing Accept calls.
//
// # Nil and zero values
//
// A nil required argument and a nil receiver are caller misuse in this
// package, record and prekey alike: a function or method with an error
// result returns an error matching ErrUsage, and never one that says the
// value was closed or zeroed. The one exception is prekey.Manager.Close,
// which returns nil for a nil Manager, as the prekey documentation says:
// closing nothing is not misuse. A context is a required argument like any
// other: Accept and OpenEnvelope return an error matching ErrUsage for a
// nil one, before they touch the store. A value whose key material was
// scrubbed reports its own sentinel instead: ErrZeroed for Identity and the
// key pairs, ErrSessionClosed for Session and PendingSession,
// record.ErrClosed for a Channel.
//
// A value that no constructor returned is treated by what it would be used
// for. As a receiver, a Session, PendingSession, Identity, key pair or
// record.Channel holds no key material and reports the same sentinel as a
// scrubbed one. As an argument, such a Session reports ErrSessionClosed and
// such an Identity reports ErrZeroed, wherever it is used. A key pair, a
// VerifiedBundle or a VerifiedOneTimePreKey that was never constructed is
// ErrUsage, like a nil one. The prekey types have no scrubbed state of their
// own, so a Manager, Rotation or Replenishment that no constructor returned
// is ErrUsage; prekey.ErrClosed is only for a Manager after Close.
// prekey.NewManager and prekey.RestoreManager follow the same rule for what
// they are given: ErrUsage for a signed prekey that was never constructed,
// ErrZeroed for an Identity that holds no key.
//
// Zero is a no-op on a nil receiver, and an accessor with no error result
// returns its zero value. No exported method with a pointer receiver panics
// on a nil receiver. Methods
// with a value receiver, such as those of SignedPreKeyID and OneTimePreKeyID,
// cannot be called through a nil pointer, as with any Go value.
//
// # Wire format and verification
//
// Bundle, OneTimePreKey, InitialMessage and Envelope have distinct kind bytes
// (0x01 to 0x04) under wire version 0x01. Decoders reject malformed lengths,
// trailing data, wrong kinds and unknown versions. Cryptographic verification
// remains explicit after decoding.
//
// A separate Python standard-library model in testdata/crosscheck re-derives the
// root KAT's independent X25519 public keys, RFC 10073 representatives,
// Ed25519 signature components, DH, transcript, KDF, binding and export values
// and, with an AES-256-GCM of its own, the sealed first records and the Envelope
// the KAT fixes; it consumes the fixture's ML-DSA and ML-KEM values. ML-KEM key
// generation is checked against one NIST
// ACVP case. In the isolated conformance module, CIRCL is checked against one
// NIST ACVP encapsulation case and then produces a ciphertext that crypto/mlkem
// must decapsulate to the same secret. In the other direction CIRCL
// decapsulates ciphertexts that crypto/mlkem encapsulated at random to a
// one-time prekey of the library, and the ciphertext of a handshake that
// Initiate made, to the secrets crypto/mlkem holds for them, and the
// responder then opens the initiator's first record. The library's own
// encapsulation, given the NIST case's randomness, gives that case's
// ciphertext and shared secret byte for byte, and CIRCL's for the
// key-generation case's key.
// The record package has separate fixed vectors, for a Channel's records and
// for the frames of a Driver and a Link, generated by a Python script that
// derives the keys with the standard library and seals with an AES-GCM that
// is not Go's. Formal models in formal/proverif/ cover secrecy,
// authentication, forward secrecy, prekey-compromise impersonation resistance
// and rollback of the handshake, the record layer's rekey procedure, and a
// Link's new-channel exchange; formal/proverif/README.md says what each is
// bounded to and what none of them models. CryptoVerif games in
// formal/cryptoverif/ prove selected steps of the handshake and of a rekey
// in the computational model, and no game combines the routes of a
// handshake; formal/cryptoverif/README.md says under which interfaces and
// what the games leave out. Downgrade is
// absent by construction and pinned by the single wire suite and KATs.
package ake
