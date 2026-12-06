# ake

[![Go Reference](https://pkg.go.dev/badge/edo.dev/ake.svg)](https://pkg.go.dev/edo.dev/ake)
[![CI](https://github.com/gerardedo/ake/actions/workflows/ci.yml/badge.svg)](https://github.com/gerardedo/ake/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Hybrid post-quantum asynchronous key exchange for Go.

```
import "edo.dev/ake"
```

`ake` is a Go library for hybrid asynchronous authenticated key exchange with
mandatory ML-DSA-87 + Ed25519 composite authentication, independent X25519
identity keys, and X25519 + ML-KEM-1024 one-time prekeys. Its optional `record`
package adds in-memory symmetric ratcheting, replay protection, coordinated
rekeying, identity-signed in-band rekeys, and link recovery. The root package
also offers an optional, stateful service for publicly verifiable application
statements: every signature requires ML-DSA-87, Ed25519, and a forward-secure
XMSS component.

This is an alpha. It requires Go 1.27 or newer; read its package
documentation with `go doc -all .`. The API and wire format may change before
v1.0.0, and the construction has not had an independent security audit.

## Why this exists

`ake` originated as an end-to-end security layer for cluster communication
carried over mTLS that could not be treated as the end-to-end trust boundary.
TLS may terminate in sidecars, gateways, proxies, or service-mesh
infrastructure; `ake` independently authenticates the application nodes and
protects records across those intermediaries. In orchestrated and multi-region
deployments, nodes join, restart and are replaced independently, so a sender
cannot assume its peer is online when it needs to establish a key. The
handshake therefore completes from published prekeys, without a round trip.

mTLS remains useful for transport, routing and access control. `ake` adds
node-to-node authentication, asynchronous first-message protection and hybrid
post-quantum confidentiality. It does not prevent denial of service, hide
routing metadata or protect a compromised endpoint.

If an existing authenticated transport already provides the required
application-to-application boundary, that simpler design is usually preferable.

## The suite

```text
ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM
```

The suite uses the algorithms and parameter sets selected by CNSA 2.0 for its
post-quantum and symmetric components — ML-DSA-87, ML-KEM-1024, SHA-384,
SHA-512 and AES-256 — while retaining Ed25519 and X25519 as additional
classical hybrid components. SHA-384 is the protocol hash and the basis for
HMAC and HKDF. SHA-512 prehashes the signed input for the composite
signature. These algorithm choices make no claim of CNSA 2.0 compliance for
the protocol.
[NSA CNSA 2.0 FAQ](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf)

The session keeps a 48-byte secret and uses HKDF-Expand for its 32-byte
AES keys and exports. Record and Link derivations from a 32-byte root use
HKDF-SHA384 with zero-salt Extract and one Expand block.

It combines:

- long-term identities with independent ML-DSA-87, Ed25519 and X25519 keys;
- a composite-identity-signed medium-term X25519 responder prekey, the signed prekey
  (SPK);
- individually identity-signed, single-use hybrid one-time prekey (OTK)
  records containing X25519 and ML-KEM-1024 public keys;
- four X25519 DH contributions and one one-time ML-KEM shared secret;
- an explicit ML-DSA-87 + Ed25519 composite initiator signature over the
  complete handshake content;
- transcript-bound HKDF-SHA384, directional AES-256-GCM keys, and exports.

For initiator A and responder B:

```text
DH1 = X25519(IK_A, SPK_B)
DH2 = X25519(EK_A, IK_B)
DH3 = X25519(EK_A, SPK_B)
DH4 = X25519(EK_A, OTK_B)
(KEM_SS, KEM_CT) = ML-KEM-1024.Encaps(MLKEM_OTK_B)
```

The signature and transcript bind both identities and party ids, every prekey,
the ephemeral key, the ML-KEM ciphertext, the deployment context and the
`AppInfo` application label. The exact byte construction is in
[SPEC.md](SPEC.md).

The signing and X25519 identity keys are generated independently. Every
signature uses an ake-specific, unregistered ML-DSA-87 + Ed25519 instantiation
of the RFC 10073 construction and requires
both components to verify. Trust pins cover the complete 2656-byte public
identity. To replace an earlier deployment, generate new identities, distribute
their complete public values over the trust channel, and publish fresh signed
and one-time prekeys. Persist the matching 96-byte private identity and its
authenticated public value together for restoration.

RFC 10073 applies here only to the composite signature. Key exchange is ake's
own hybrid construction: four X25519 agreements and one ML-KEM-1024
encapsulation, combined by HKDF-SHA384 in the form of the key combiner in
NIST SP 800-227 section 4.6.2.

The hybrid OTK path is mandatory. There is no classical-only or compatibility
fallback; an empty OTK inventory is an availability failure. The receiver may
be offline when the initiator starts, provided the initiator has a fresh
verified bundle and one reserved verified OTK record.

## FIPS 140-3

ML-DSA-87, ML-KEM-1024, Ed25519, SHA-384, SHA-512, HKDF-SHA384 and
AES-256-GCM are standardized algorithms available through Go's cryptographic
module; X25519 is not FIPS-approved. `ake` assembles its composite signature,
hybrid KDF and record derivations outside the module's validated service
boundary; it computes its HMAC and HKDF layouts itself over the module's
SHA-384, outside the module's validated HMAC and HKDF services. It runs only
X25519 operations outside FIPS 140-only enforcement. The ake-specific key
exchange combines four X25519 shared secrets and one ML-KEM-1024 shared
secret with HKDF-SHA384 in the form described by NIST SP 800-227 §4.6.2. The
resulting protocol is not itself FIPS validated.

The frozen `GOFIPS140=v1.0.0` module does not implement ML-DSA, so `ake`
fails closed there and never falls back to Ed25519-only authentication. An
ML-DSA-capable module such as `v1.26.0` can execute the suite under
`GODEBUG=fips140=only`; the tests cover both that positive path and the
v1.0.0 refusal. Successful execution is not evidence that the selected
module revision is validated. A deployment making a validation claim must
pin a Go patch release and module revision covered by the applicable
certificate. Through Go 1.27.4, `GOFIPS140=certified` selects v1.0.0, so
`ake` fails closed there as well. CMVP certificate #5581 covers the Go
Cryptographic Module v1.26.0 built from `lib/fips140/v1.26.0-cd900eea.zip`,
which the released toolchains through Go 1.27.4 do not ship: their `v1.26.0`
is a different archive. A build that relies on that certificate must report
`GOFIPS140=v1.26.0-cd900eea` in `go version -m`.

Do not combine `GODEBUG=cryptocustomrand=1` with FIPS 140-only mode. It asks
Go to use the mutable `crypto/rand.Reader` for key generation where supported
and is outside this project's FIPS randomness assumptions. SPEC §17 gives the
algorithm-boundary and randomness details.

## Security model

Under the assumptions in the specification, the construction is intended to
provide:

- authentication of the responder's published prekeys and the initiator's
  signed handshake content under the complete pinned identities;
- confirmation of responder key possession when the initiator opens the
  responder's first authenticated reply;
- resistance to initiator impersonation from signed-prekey compromise alone;
- classical first-message forward secrecy after the one-time X25519 private key
  is irrecoverably erased, against later compromise of stored identity and
  prekey keys, not of a running process's memory;
- post-quantum forward secrecy of each handshake's first record after the
  one-time ML-KEM private key is irrecoverably erased, under the same
  compromise model;
- hybrid confidentiality while either the complete X25519 contribution or
  ML-KEM-1024 remains secure in the stated model; the quantum result is
  harvest-now-decrypt-later confidentiality for the initiator's first record:
  an active classical handshake phase followed by an offline quantum attacker
  with no further protocol oracles (SPEC §17);
- no directory-induced downgrade to a weaker handshake.
- forward security for statement signatures: after an authoritative signing
  state advances and its superseded copy is irrecoverably erased, later
  compromise of the current state does not enable signing new statement
  content at an earlier XMSS position, under the assumptions and storage
  contract in SPEC section 20. It does not promise unique signature bytes for
  content already signed there.

Important limits:

- Identity trust is external. A signature does not decide which identity key
  belongs to a name.
- Until the initiator has opened the responder's first reply, it has no proof
  that the responder is present. Do not release peer-dependent secrets or
  authority before then.
- The OTK tombstone store is authoritative security state. Storage rollback can
  re-enable replay and key reuse.
- A forgery of new signed content requires defeating both signature
  components or finding a collision in the signed hashes. Against a quantum
  attacker the signature assumption rests on ML-DSA-87. If an attacker
  has the responder's signed and one-time private prekeys, confirmation of
  the responder's key possession still depends on classical DH2 (SPEC §17).
- Explicit initiator signatures are transferable evidence; this construction
  does not provide deniability.
- The root package is an AKE, not a messaging protocol. The `record` package
  adds an in-memory symmetric ratchet, replay window and coordinated rekey, but
  no per-message DH ratchet, metadata protection, transparency service or
  durable state, and without an in-band signer nothing in it rekeys by itself. A
  restarted process performs a fresh handshake.
- Rekeying restores record confidentiality only when the rekey input, from a
  fresh handshake or an in-band exchange, and the carried rekey secret have not
  both been compromised. It does not repair a compromised endpoint or identity
  key; see the `record` package documentation and SPEC §17. A `record.Driver` or
  `record.Link` that is given an in-band signer also rekeys by itself, on a
  schedule, while a channel carries traffic. The rekey input of such a rekey
  comes from a fresh X25519 + ML-KEM-1024 exchange that both identity keys sign
  in place of a handshake: a party that holds a channel's state and can sign as
  neither endpoint cannot produce one, so each such rekey that completes heals
  the channel against it, and one that also holds an endpoint's identity key, or
  can use its in-band signer, is not shut out by such a rekey (SPEC §11 and
  §17).
- Key erasure is best effort in Go.
- Statement signatures are transferable notary-style evidence, not trusted
  time, threshold signing, or a wallet policy. They require a durable,
  rollback-resistant backend that atomically advances each XMSS position.
  The service refuses to run in FIPS 140-only mode because its software XMSS
  implementation is not an approved SP 800-208 service.
- The ProVerif models, the CryptoVerif games and cross-implementation tests
  are assurance layers, not a substitute for independent cryptographic
  review.

## Choosing an API

| Need | Use | Survives a receiver restart |
|---|---|---|
| One queued message with its own handshake | `Envelope` | Yes, while its private prekey state remains durable and its signed prekey is retained |
| A managed live connection that replaces lost channels | `record.Link` | It builds a new channel; undelivered records from the lost channel are gone |
| An application-managed channel lifecycle | `record.Driver` | No; the application establishes a new channel |
| Custom record framing and rekey coordination | `record.Channel` | No; the application establishes a new channel |
| Publicly verifiable, forward-secure application statements | `PrepareStatementKey`, `StatementSigner`, and `VerifyStatement` | Yes, through an application backend satisfying `StatementBackend` |

A record channel lives only in memory. Restoring its keys would risk reusing a
message key or accepting a replay. A `record.Link` replaces a lost channel and
reports when it did; the application seals again what the peer has not
acknowledged (SealNumbered and OpenedAt give each record's position). Do not
put a record channel behind a durable queue.

An envelope costs one OTK and opens only while the receiver still holds the
signed prekey it names. Keep a queue's retention shorter than the grace period
for the previous signed prekey, less the age of bundles senders use. While the
OTK is live, compromise of its X25519 and ML-KEM private state removes the
post-quantum route, but classical recovery still needs the receiver identity
scalar or the sender's ephemeral scalar. Protection against full receiver-key
compromise begins only after the OTK is consumed, not while the envelope waits.

This is not a group protocol. Applications that distribute a group key decide
how long to retain old keys and how membership changes authorize a rekey.
The group example in `internal/reference` derives its per-sender key with
zero-salt HKDF-SHA384 from the 32-byte epoch key. The formal analysis
covers the handshake and record stack.

## Getting started

The package documentation and [SPEC.md](SPEC.md) are the references. The basic
flow is:

1. The responder creates an identity, a signed prekey and signed hybrid OTK
   records, stores their private halves durably and publishes the public bundle.
2. The initiator verifies the bundle against an identity it already trusts,
   then reserves one OTK record, which the directory hands to no other
   initiator, verifies it against that bundle, calls `Initiate`, and seals
   the first record with the returned `Session`.
3. The responder calls `Accept`, then opens that first record through the
   returned `PendingSession`. The OTK is consumed before a session is released.
4. The initiator confirms the responder by opening its first reply. For ongoing
   traffic, both endpoints give their sessions to the same level of the
   `record` package.

Statement signing is a separate service. The signer prepares an independent
hybrid statement key, publishes its opaque private state through a
`StatementBackend`, and distributes the identity-certified public certificate.
Verifiers check the initial certificate with `VerifyStatementKey`, durably
store the `StatementKeyPin` of the key it returns, and recreate the key from
that pin with `VerifyPinnedStatementKey`. Each call to `SignStatement` uses an
application operation id that is durable, with the key id and the exact
statement, before the first call; an exact retry returns the same committed
signature instead of consuming another XMSS leaf. A
rotation uses `SignStatementSuccessor`, and verifiers accept it with
`VerifyStatementSuccessor` before replacing their durable `StatementKeyPin`.
The signed statement contains whatever timestamp or transaction fields the
application chooses, but the signature itself supplies neither trusted time nor
transaction semantics.

Complete runnable examples are in [example_test.go](example_test.go),
[example_reservation_test.go](example_reservation_test.go), which delivers
one first message to concurrent `Accept` calls,
[example_envelope_test.go](example_envelope_test.go),
[persistence_example_test.go](persistence_example_test.go),
[record/example_test.go](record/example_test.go),
[record/example_channel_test.go](record/example_channel_test.go),
[record/example_driver_test.go](record/example_driver_test.go),
[record/example_link_test.go](record/example_link_test.go),
[prekey/example_test.go](prekey/example_test.go), and
[prekey/example_accept_test.go](prekey/example_accept_test.go). In-band rekeys
are shown on Channels whose caller keeps the limits on in-band work
(`ExampleChannel_inbandRekey`), by Drivers (`ExampleDriver_inbandRekey`) and by
Links (`ExampleLink_inbandRekey`), and a Link's key age limit in
`ExampleLinkOptions_maxKeyAge`. The complete statement-signature flow and its
illustrative in-memory backend are in
[example_statement_test.go](example_statement_test.go); production statement
backends must additionally make the durability, fencing, erasure, and backup
promises in `StatementBackend` and SPEC section 20. The three-member composition
of shared group encryption with independent, attributable statement keys is in
[internal/reference/statement_cluster_example_test.go](internal/reference/statement_cluster_example_test.go).

## Integration requirements

- **Trust.** The application supplies the expected identity key. A bundle
  signature authenticates a bundle only relative to that trust decision.
- **Rollback.** Persist `VerifiedBundle.Timestamp()` and pass the floor back as
  `VerifyOptions.MinTimestamp`. An unset `MinTimestamp` (the zero `time.Time`)
  disables rollback detection.
- **Context.** `AppInfo` is public on the wire; use an opaque channel binding,
  never a secret or personal data. Handshake `Context`, party ids and `AppInfo`
  are 1 to 255 bytes of valid UTF-8. Envelope application info is 1 to 239 bytes
  and must not begin with the reserved prefix `ake-envelope-v1/`.
- **OTK consumption.** `OneTimePreKeyStore.TakeAndTombstone` must be one atomic,
  durable transaction with at most one winner. A tombstone must survive every
  restore and replica recovery. This is the integration boundary that carries
  replay and single-use security.
- **Prekey lifecycle.** The `prekey` package coordinates staged publication,
  one grace epoch, replenishment and retirement through an application backend.
  That backend still supplies atomicity, idempotence and durability.
- **Failed first records.** Retain a failed `PendingSession` in a cache bounded
  by time and by number of entries, and route a retransmission of the same
  authenticated initial-message content to that entry. Use
  `InitialMessage.Digest`, which hashes through the ML-KEM ciphertext and
  excludes the randomized signature witness. It does not include the external
  Context, responder identity or reconstructed prekey public keys, so a cache
  shared across receivers or deployments must also bind its receiver, Context,
  and trust/prekey scope. Accepting the handshake again finds the OTK tombstoned.
- **Records.** A `Session` supplies authenticated encryption but no ordering or
  replay protection. Use `record.Link` unless the application deliberately
  manages `record.Driver` or `record.Channel` itself. Both endpoints use the
  same level. For in-band rekeys, give each endpoint's own `Identity` as its
  in-band signer, `record.LinkOptions.Signer` or `record.ChannelOptions.Signer`,
  at both endpoints or at neither: two Links that differ in it refuse each
  other's handshakes with `record.ErrOptionsMismatch`, and a Driver without one
  does not answer its peer's in-band rekeys, whose attempts abort until three in
  a row report `record.DriverRebuildRequired`.
- **Errors.** The package comments give an action for every sentinel. Drop
  unauthenticated input without telling the peer which error occurred.
- **Statement state.** `StatementBackend` is authoritative security state, not
  a cache. It serializes signing, commits the next opaque state and receipt
  atomically, preserves idempotent operation receipts until retirement, and
  prevents restoration through journals, replicas, snapshots, and backups.
  Persist a successor certificate, its operation id, and the transition intent
  before the irreversible final-leaf authorization. If a provisioning process
  is lost before activation is reconciled, destroy and tombstone that staged
  key and provision a fresh one; a recovery worker must not activate it.

For one illustrative type implementing both `prekey.Backend` and
`OneTimePreKeyStore`, see
[internal/reference/backend.go](internal/reference/backend.go). It is reference
source to copy and adapt, not an importable or production package.

## Repository map

- `ake` (root): identities, prekeys, bundles, handshakes, sessions, envelopes,
  forward-secure statement signatures, wire encoding and persistence.
- `record`: authenticated records, replay and ordering, symmetric ratchets,
  coordinated rekey, identity-signed in-band rekeys, Drivers and Links.
- `prekey`: checked signed-prekey rotation and OTK replenishment.
- `internal/reference`: repository-only illustrative integrations: a managed
  prekey/store lifecycle, a confirmed record channel rekeyed by handshake or
  in-band, a pair of links with their handshakes and timers, acknowledged
  in-order delivery over a link, an envelope sent to a managed recipient and a
  group-control example. It is not public API or a production service.
- `conformance`: a separate module that uses CIRCL to reproduce the ML-DSA-87
  signature components and compare ML-KEM-1024, and exercises selected
  public-API refusals and concurrency properties.
- `formal`: the computational argument, CryptoVerif games, ProVerif models
  and bounded TLA+ models of Link convergence, statement state and in-band
  rekeying, each with a manifest that identifies its checked sources and
  recorded results where applicable.

## Verification

- Known-answer vectors cover the handshake, Envelope, initial session records,
  record channels, Driver frames, Link frames, the in-band rekey's derivations,
  signed messages and frames, and the evolving XMSS key and statement framing.
  Separate Python generators re-derive the classical and record-layer values in
  CI; the handshake script takes ML-DSA and ML-KEM values from the fixture, and
  the record script takes the ML-DSA-87 components of the in-band identities and
  signatures, and the X25519 public values, ML-KEM-1024 values and shared
  secrets of each in-band exchange, as inputs that Go tests reproduce.
- The conformance module reconstructs all three handshake signed statements in
  each of the seven cases, and the signed messages of both in-band rekey cases
  of the record vectors, whose ML-DSA-87 components CIRCL reproduces under the
  in-band labels and refuses under the handshake's, the other kind's or an empty
  context. It also reconstructs statement-key certificates, ordinary statement
  signatures, and successor authorization; CIRCL and the standard library verify
  their static components, while an independent RFC 8391 verifier checks XMSS.
- ML-KEM-1024 key generation is checked against one NIST ACVP key-generation
  case. The independent CIRCL implementation, itself checked against one NIST
  ACVP encapsulation case, must interoperate with this implementation in both
  directions.
- Fixed signature-refusal vectors, malformed-wire tests, persistence models,
  race tests, fuzz targets and concurrency tests exercise the Go implementation.
- Thirty-two CryptoVerif games prove selected handshake, Session-record,
  ratchet, rekey, Link-derivation and statement-signature steps in the
  computational model, each
  with a bound that CryptoVerif derives from the interfaces the game names.
  Some interfaces are stronger than the computational note's premises, no
  game sums the routes of a handshake, and none models the Go implementation.
  See
  [formal/cryptoverif/README.md](formal/cryptoverif/README.md) and
  [formal/cryptoverif/RESULTS.md](formal/cryptoverif/RESULTS.md).
- A bounded TLA+ model checks the Link's
  offer/answer/echo/ready/confirmation convergence core for two endpoints and
  any number of attempts, under no message loss, weak fairness for each
  endpoint's starts and timeouts, weak fairness for each message and
  progress-sensitive deadline premises; it needs no fairness of expiry.
  These premises are sufficient, and relaxing any one of them admits a
  behaviour that never converges. It omits resends, the abandoned record,
  probes, hints, rebuilds, rekey and numeric timers, is not an unbounded
  model of all Link rules and is not a refinement of the Go code. See
  [formal/temporal/README.md](formal/temporal/README.md). A separate bounded
  statement-state model checks the Stage--erase--Activate order, monotonic
  position/receipt transitions and tombstones; controls admit orphan
  activation and rollback and violate their named invariants.
  The in-band model checks attempt order, work limits, timers and the schedules
  of the Driver and one local Link, including when its identity check is due.
  Key secrecy, cryptography and refinement from Go lie outside that model.
- Twenty-nine ProVerif models cover the documented authentication, secrecy,
  compromise, rollback, envelope, statement and record-control boundaries.
  Some checks are
  structural or bounded, and the models verify the construction rather than the
  Go implementation. See [formal/proverif/README.md](formal/proverif/README.md)
  and [formal/proverif/RESULTS.md](formal/proverif/RESULTS.md) for their exact
  scope.
- ProVerif, CryptoVerif and TLC are run manually when the protocol or their
  models change. CI pins each source manifest and requires its results record
  to name that exact manifest.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. Report
security issues privately as described in [SECURITY.md](SECURITY.md).

Licensed under the [Apache License 2.0](LICENSE).

## Development

Development of `ake` is human-directed, with AI tools supporting design
analysis, implementation, testing, formal modeling and documentation.
AI-assisted analysis does not constitute an independent security audit. Changes
remain subject to human review and verification.
