# CryptoVerif core analysis

This directory contains a mechanized computational analysis of selected ake
core, record and Link boundaries. It is additive evidence beside the ProVerif
models and the reduction-style note in `formal/computational/`. It is not a
model of the Go implementation and does not replace either existing layer.

All models are conditional. In particular, the custom `.ocvl` files expose
the bespoke assumptions from the computational note as CryptoVerif game
interfaces; they do not turn those assumptions into theorems. Where an
interface is stronger than the note's premise, the sections below say so.

## Correspondence to the computational note

Each game mechanizes one step of a result of the note, under the labels of
`formal/computational/`. The sections below say where a game departs from
the result it cites.

| Game | Note label |
|---|---|
| `core-auth.m4.ocv` | `lem:prekey-origin`, `lem:authi`; explicit SHA-512 collision term |
| `core-auth-mixed.m4.ocv` | mixed Session/Envelope origin and one-time take |
| `core-pq-route.m4.ocv` | `lem:pq-route-std`; `cor:hndl` with `pq.ocvl` |
| `core-pq-kdf-interface.m4.ocv` | repeated-query real/ideal core-KDF interface from DPRF-1, DPRF-2 and EXPAND |
| `core-pq-route-bridge.m4.ocv` | bounded exact-KDF bridge for `lem:pq-route-std`; `cor:hndl` with `pq.ocvl` |
| `core-pq-kdf-chaining.m4.ocv` | repeated-query `(C2, Info)` table for the fixed-point form of DPRF-2 |
| `core-pq-kdf-chaining-consumer.m4.ocv` | direct application of that checked equivalence to an observed derived root |
| `core-root-extract32.m4.ocv` | zero-salt Extract on uniform 32-byte roots from two fixed-point games |
| `core-root-extract32-consumer.m4.ocv` | observed PRK under the producer's checked equivalence |
| `core-root-extract32-witness.m4.ocv` | a reference read and a repeat read on the same handle |
| `core-link-replay-leaf.m4.ocv` | fixed-PQ selected Link-base replacement for two exact replays with one off-family root reveal |
| `core-link-replay-witness.m4.ocv` | constructive two-replay and off-family schedule |
| `core-link-fork-leaf.m4.ocv` | bounded fixed-PQ Link-base replacement across a pre-take restore fork |
| `core-link-fork-reach.m4.ocv` | positive reachability of the prescribed fork schedule |
| `core-link-fork-witness.m4.ocv` | lifecycle, disclosure and restore-schedule witness |
| `core-link-fork-predicates.m4.ocv` | exact admission and raw/ordinary/effective alias predicates |
| `core-pq-kdf.m4.ocv` | one selected derived-key path through DPRF-1, DPRF-2 and EXPAND |
| `core-classical-route.m4.ocv` | `lem:classical-route`, one fixed route |
| `core-confirmation.m4.ocv` | `lem:confirmation`, one session, keys given |
| `core-accepted-fs.m4.ocv` | `cor:fs`, DH4 route, ordering imposed |
| `core-rekey-carried-route.m4.ocv` | `lem:rekey-combiner`, old-input game |
| `core-rekey-input-route.m4.ocv` | `lem:rekey-combiner`, fresh-input game |
| `core-rekey-confirmation.m4.ocv` | `ass:confirmation`, `lem:rekey-confirm`, tag origin |
| `core-rekey-inband-input-kem.ocv` | `def:inband-kdf`, `lem:inband-input` on route `I_K`, the family's common input; the rekey input of `thm:inband` (i) |
| `core-rekey-inband-input-dh.m4.ocv` | `def:inband-kdf`, `lem:inband-input` on route `I_X`, the family's common input; the rekey input of `thm:inband` (i) |
| `core-rekey-inband-admit.m4.ocv` | `lem:admit-sep` (i) and (ii), one root's expansions |
| `core-rekey-inband-origin.m4.ocv` | `lem:inband-origin`; the signing-log entry of `thm:inband` (ii) |
| `core-chain.ocv` | `ass:chain`, bounded three-step ratchet |
| `core-session-records.ocv` | later core-Session record privacy and origin |
| `core-link-rollback-pq.m4.ocv` | selected-PQ-route restored-Link privacy |
| `core-link-salt-trial.m4.ocv` | `lem:mlink-salted`, Link-root salt trials and opening |
| `statement-forward-secure.ocv` | `thm:statement-fs`, one selected statement period |

## Models

### `core-auth.m4.ocv`

This model covers the three signed domains used by the core handshake:

- responder signed prekeys;
- responder signed one-time prekeys, including the ML-KEM public key; and
- the initiator signature over the handshake commitment.

A standalone `VerifyBundle` oracle checks the SPK alone and immediately emits `VerifiedSPK`. Its optional `VerifyOTK` continuation verifies the complete OTK record before any handshake is checked. Each event implies publication of the same content under the pinned responder identity. For honest retained records, repeatable `VerifyDelivery` calls establish non-injective initiator origin at the pre-consumption signature check. Replays may all verify. A single-use `Take` oracle chooses a verified delivery for the published OTK. Only its successful `Taken` event has injective initiator origin. The one-use oracle assumes a linearizable store. One responder identity
can publish multiple epochs and multiple OTKs under each epoch, so the proof
does not rely on rotating the identity key with a signed prekey or on limiting
an epoch to one OTK. An honest initiator also signs commitments that name a
responder identity outside the trusted set, so the adversary obtains honest
initiator signatures over commitments for other responders.

The model uses the standard probabilistic ML-DSA and deterministic Ed25519 EUF-CMA interfaces. Each honest identity samples three independent keys. Each run discloses the independent X25519 seed and the signing seed outside the selected reduction for every honest initiator and responder. ML-DSA is checked using both the default and post-quantum libraries. Ed25519 is checked with the default library. The standard signing interfaces idealize primitive security. Both verifiers check the same injectively modeled representative of the ake-specific ML-DSA-87 + Ed25519 instantiation of the RFC 10073 construction. `VerifiedRequests` associates a verified delivery with the successful take through the ML-KEM public key as well as both identities and the signed input. `PKEMKeyCollision` bounds two separately generated OTK slots having the same ML-KEM public key; the printed bounds also include the corresponding ML-DSA and Ed25519 public-key collision terms.

SPK signs the suite, context, party, full identity, timestamp and X25519 SPK.
OTK additionally signs the derived SPK locator, full SPK, OTK locator,
X25519 OTK and complete ML-KEM public key, in SPEC order. HC commits to the
full KEM key and ciphertext. The SPK locator is a public function that may
collide. The responder checks the peer identifier and complete pinned
identity. The queries require prior signing of the same content under that
identity, irrespective of the randomized signature witness. The model first
exposes SHA-512 collision resistance, then uses an injective representative
constructor on the digest and composite context. Its bound therefore contains
an explicit SHA-512 collision term. Linear one-use acceptance is a premise
and AEAD confirmation is outside this game.

### `core-auth-mixed.m4.ocv`

This game gives one honest identity and one signed one-time-prekey slot both
initial-message modes. Session and Envelope messages use disjoint signed-input
constructors but compete for the same linearized take. The Envelope input
includes the complete handshake commitment, nonce and separate AAD and
ciphertext digest positions. For each surviving signature component, the
game proves signed-content origin before the take and injective origin at the
successful take in both modes. A separate injective correspondence from
`TakenSlot` to `PublishedSlot` records that each slot has one take shared by
both modes. It holds by construction, not by a cryptographic step: the take
is unreplicated, the bound has only the slot-identifier collision term, and
the query is proved even with the signature step deleted. Its three
instances, one per configuration, are structural; see `core-accepted-fs`
below for the count. The game is run with ML-DSA, Ed25519 and the
post-quantum ML-DSA library. The exact SHA-512 representative again
contributes a collision term. Lifting the Envelope's digest-level origin to
byte-level content origin additionally requires SHA-384 collision resistance;
this game does not mechanize that premise, and the computational note does not
state a mixed-mode theorem. As in `core-auth`, an honest initiator signs a
Session or Envelope input for any responder identity the adversary names, so
the adversary obtains honest initiator signatures over inputs for responders
outside the honest set.

This is an authentication and single-use result only. It does not prove
Envelope plaintext secrecy, responder confirmation, retry behavior, store
durability or erasure.

### `core-pq-route.m4.ocv`

This model isolates the post-quantum hidden-input route of the initiator's
first record. It gives the adversary all four X25519 contributions and every
public transcript field. An honest one-time ML-KEM key supplies the only
hidden input. The game has multiple honest KEM users, multiple left-or-right
challenge records, and adaptive decapsulation/record-opening queries that
refuse the exact challenge tuple.

The public structure follows `SPEC.md` sections 6, 7 and 9:

- `SharedFields` is exactly `(Suite, Context, AppInfo)` and is reused by the
  handshake commitment and KDF info;
- `HandshakeOnlyFields` is the ordered remaining public commitment tuple;
- the KEM ciphertext is in the handshake commitment;
- the transcript hash covers HC under its session domain, independent of the signature witness;
- the initiator-to-responder label separates the first-record key; and
- the transcript hash and caller AAD authenticate the record.

Framed SHA-384 operations are injective data constructors. This first-record
game uses an aggregate core-KDF PRF keyed by `KEM_SS` over `DH1..DH4` and
`Info`. `core-pq-kdf-interface.m4.ocv` derives that repeated-query,
multi-user real/ideal interface from the exact modular KDF sequence.
`core-pq-route-bridge.m4.ocv` connects the same sequence to the transcript,
directional-key and first-record path in a bounded experiment;
`core-pq-kdf.m4.ocv` isolates its KDF steps. Directional expansion and
AES-GCM use the standard CryptoVerif PRF and nonce-based AEAD interfaces.

The resulting bound contains the multi-user IND-CCA ML-KEM advantage, the
KEM key and KEM ciphertext collision terms, the aggregate core-KDF and
directional expansion PRFs, and AEAD privacy and integrity. It has no nonce
collision term, because each challenge record is sealed under a fresh key.
`SK`'s sibling expansions, the responder-to-initiator direction and the
exporter, are not exposed to the adversary. The model does not cover
authentication or state erasure.

`check.sh` runs this game twice: with CryptoVerif's default library, and
with `pq.ocvl`, the library of assumptions that CryptoVerif provides as
valid against a quantum adversary. Both runs prove the query. Because all
four classical contributions are already adversary-known, the second run is
the mechanized counterpart of the first-record confidentiality step of
`cor:hndl`; the soundness conditions of that library are those that the
CryptoVerif 2.13 documentation states.

### `core-pq-kdf-interface.m4.ocv`

This game derives the aggregate core-KDF interface used by
`core-pq-route.m4.ocv` and `core-link-rollback-pq.m4.ocv`. Multiple users
make repeated, chosen `(DH1..DH4, Info)` queries. The real branch computes
the exact public-DH compression, DPRF-1, DPRF-2 and core expansion sequence.
The ideal branch implements an explicit consistent random-function table:
the same pair receives the same root, while a changed DH tuple or changed
`Info` receives an independent root.

The proof is checked with both the default and post-quantum libraries. Its
bound names DPRF-1, DPRF-2, core expansion and public-DH compression
collision resistance. The ideal table is explicit rather than supplied by a
random-oracle library. The model contains no KEM, transcript,
directional-key or AEAD path; `core-pq-route-bridge.m4.ocv` checks that
surrounding composition for one bounded first-record experiment. The
component premises are assumptions: this interface game connects them to
the aggregate boundary but does not establish them for SHA-384. CryptoVerif
does not import this source game as a lemma into the route or Link game; the
cross-game step is the exact correspondence of the key, `(DH1..DH4, Info)`
input and root output at their aggregate interfaces.

The interface game has no step-deletion controls. Its merge steps name
binders that the three PRF steps introduce, so deleting one of those steps
leaves the proof script's merge binders undefined and CryptoVerif rejects the
script. Deleting the merge steps as well makes the base proof fail with every
PRF step still in place, so that deletion shows nothing about the step.
DPRF-1, DPRF-2 and EXPAND are each controlled by deletion in `core-pq-kdf`
and `core-pq-route-bridge`.

The route and Link games charge `AdvCoreKDF(t, q)`, CryptoVerif's
single-key PRF advantage with `q` queries. Its ideal side is the same
per-key lazily sampled random function as this game's table, because
`CoreInput` is injective. Each such `AdvCoreKDF(t, q)` is bounded by this
game's bound at `NUsers = 1` and `NQueriesPerUser = q`, with
`q = NDecryptionsPerUser + 1` in the route game `core-pq-route` and
`q = 1` in the Link game `core-link-rollback-pq`:

```text
AdvCoreKDF(t, q) <= 2q * AdvExpandCore(t3, 1 + q) + 2q * AdvDPRF2(t2, 1)
                    + 4 * AdvDHCompressionCollision + 2 * AdvDPRF1(t1, q)
```

The composed bound therefore carries `4 * AdvDHCompressionCollision` for
each key, charged to HASH. The handwritten `B_PQ^C` needs no such term,
because its selective hops never separate distinct DH tuples with equal
compression and equal `Info`. The substitution is a handwritten step, not a
mechanized import.

### `core-pq-kdf-chaining.m4.ocv` and its consumer

The producer compares the real DPRF-1, fixed-point DPRF-2 and one-block
Expand sequence to a table indexed by the actual 512-bit state `C2` and
`Info`. Each user has an independent uniform KEM replacement. Repeated
pairs get the same root. A change in either coordinate gets a new draw.
Two DH tuples that compress to the same state address the same table row
under that user, so this interface needs no compression collision bound.
DPRF-2 gives one output per uniform inner digest at the fixed outer
compression point. The underlying primitive steps remain assumptions.

The producer expands the `query_equiv` in
`assumptions/pq-kdf-chaining.ocvl`. The one-root consumer and the selected
Link-base game expand exactly the same oracle bodies as an `equiv`.
Writing `D = NUsers * NQueries`, the consumer expression bounds calls and
distinct table rows at this equivalence boundary by `D`; repeated protocol
computation remains in the surrounding context time. Substitution into the
handwritten ledger also assumes the ordinary monotonicity of primitive
advantages in their time and query caps. The checker pins the producer's
result and all three time equations in each library configuration.
CryptoVerif checks separate source games, and the shared template supplies
the interface and this conservative substitution. The whole-DH-tuple route
and record games retain the mapping described above.

### Zero-salt Extract on 32-byte roots

The shared `assumptions/root-extract32.ocvl` defines
`Extract32(root) = RootOuter(RootInner(root, InnerPoint), OuterPoint)`.
The inner compression starts after the 128-byte ipad block. Its final block
contains the 32-byte root and SHA-384 padding for 1,280 input bits. The outer
compression starts after the opad block and consumes the 48-byte inner
digest with padding for 1,408 bits. Each map returns the leftmost 384 bits
of the final chaining state. Pseudorandomness at each of these two fixed
points is a primitive premise for a uniform hidden input of the stated size.
The outer point is the fixed-point DPRF-2 of the core KDF. The inner point
uses the length of a 32-byte root in the final block.

For each of `NRoots` independently sampled handles, the adversary can read
one reference and make up to `NCalls` further reads in any order. All reads
of a handle return the same 48-byte PRK. The producer replaces the inner
digest and then the outer PRK. Each hop pays its multi-root advantage once.
The inner reduction also simulates up to `NRoots + #GetPRK` outer evaluations.
Consumers substitute `NRoots*NCalls` for `#GetPRK`. The checker compares
the complete producer result, both time equations, and the full consumer
probability clause in the expanded models. It requires each protocol
consumer to apply the equivalence and report both primitive advantages.

The direct consumer observes one PRK through an arbitrary public function.
The witness performs a reference read and a second read on the same handle
in the real and ideal worlds, then checks both equalities. The producer and
the witness both lose their equivalence when the repeated ideal read samples
a fresh PRK. The checker runs all three positive games under the default and
post-quantum libraries. The concrete SHA-384 maps enter through the stated
fixed-point assumptions.

### `core-pq-route-bridge.m4.ocv`

This game uses the same honest ML-KEM key, public transcript fields,
challenge-tuple exclusion, directional expansion and first-record AEAD path
as `core-pq-route.m4.ocv`, but directly expands the core KDF into:

- collision-resistant compression of the four public DH contributions;
- DPRF-1 keyed by `KEM_SS`;
- DPRF-2 keyed by the hidden inner digest; and
- ordinary expansion on the transcript-derived `Info`.

It has one KEM key, one left-or-right challenge and one adaptive opening, and
is checked with both the default and post-quantum libraries. Its bound names
ML-KEM IND-CCA, KEM-ciphertext and fresh-nonce collision terms, public-DH
compression collision resistance, both DPRF assumptions, both expansion
PRFs, and AEAD privacy and integrity. The bounded population is deliberate:
it keeps this composition check tractable. The bridge shows that the exact KDF
sequence composes with one concrete first-record path; it does not establish
the larger game's KEM or opening populations.

### `core-pq-kdf.m4.ocv`

This modular game begins with one hidden 32-byte route secret and a public
four-DH chaining value. It applies the inner SHA-384 compression PRF
(DPRF-1), treats the resulting 48-byte value as the key to the outer
compression PRF (DPRF-2), expands the result on public `Info`, and seals one
challenge record. Its bound names the two DPRF terms, the public-DH
compression collision term, the ordinary expansion PRF and AEAD privacy
separately.

The query proves a focused selected-derived-key confidentiality path under
those interfaces. `core-pq-kdf-interface.m4.ocv` derives the corresponding
repeated-query, multi-user aggregate interface, while
`core-pq-route-bridge.m4.ocv` applies the same sequence to one real
post-quantum first-record path, with ML-KEM, transcript binding, directional
expansion and an opening. This smaller game's bound and negative controls
isolate each KDF step. Its synthetic AEAD consumer is
keyed directly by the derived root, so this model alone is not the concrete
core Session path. It does not contain ML-KEM, the four classical routes,
the transcript hash, authentication or an opening oracle.

### `core-classical-route.m4.ocv`

This model isolates one fixed classical route, representing any one of
`C1`--`C4` after its endpoints and public transcript have been selected. It
exposes both route public keys, both per-scalar DDH-recognition interfaces, a
first-record opening oracle under the selected route's honest public keys,
and a random-oracle interface for the fixed public transcript and `Info`.
Openings under other peer keys are represented by the recognition oracles.
It proves left-or-right first-record confidentiality under the selected
route.

`assumptions/prime-order-gdh.ocvl` is CryptoVerif's prime-order Gap-DH
interface. Its decision oracles include the per-scalar recognition oracles
of the note's SDH-X25519 game and exceed them, because they also test
relations across the two scalars. It implies the note's game on curve
inputs only and is stronger there. The X25519 twist-recognition premise remains outside this prime-order game.

The model fixes the public transcript before the route game. The handwritten
adaptive theorem partitions final traces by the first surviving route and
sums fixed-route losses; CryptoVerif does not mechanize that ledger here.

The opening oracle refuses every sealed challenge tuple, so the second query
states that no forgery is ever opened. Its proof uses the AEAD-integrity
step.

### `core-confirmation.m4.ocv`

This model joins the initiator signature, the responder's first-record open
and the responder's first reply. As in `SPEC.md` section 6, the initiator
signs the handshake commitment only. The first record is authenticated by
AEAD under the initiator-to-responder key, with associated data that stands
for `AAD(TH, CallerAAD)`, where `TH` covers `HC`. The
directional keys are sampled uniformly and known only to the two honest
parties, standing for the note's root and expansion steps. The model proves
two injective correspondences:

- a responder first-record open has the matching signed initiator start; and
- an initiator-accepted reply has the matching responder open and reply seal.

Both follow from nonce-based AEAD integrity of the first record and of the
reply alone, and the bound charges only those two terms. An honest-only first-record key authenticates the initial content, and an alternate valid signature witness does not change that content. The responder verifies both components before opening the record. The game assumes its directional keys have already been established. The first correspondence is the integrity
part of the receiver agreement of `lem:first-record`. The signature's own
guarantee is `lem:authi`, mechanized in `core-auth.m4.ocv`.

The accepting responder oracle is single-use, representing the linearizable
one-time-prekey take assumed by the protocol. A uniformly sampled session
identifier stands for the commitment's fields, so HASH is not in the bound.
It is a one-session confirmation theorem, not a model of application
records after confirmation or of restart state.

### `core-accepted-fs.m4.ocv`

This model proves left-or-right secrecy of the DH4-route first record against an
adversary that learns every non-DH4 core-hash input after the receiver has
opened the challenge. It fixes an authentic DH4 route between an honest
initiator ephemeral and an honest receiver OTK. The acceptance ordering and the
erasure of the DH4 scalars are imposed by the oracle structure; the
correspondence query records that ordering and is not a separate theorem. With
the three `TakenSlot` instances of the mixed-mode game, it accounts for four
structural query instances. The two library runs of the selected Link replay
schedule witness account for another two. The repeated 32-byte-root Extract read
accounts for two more. The fork schedule witness and predicate witness below add
four. The agreement queries of the two in-band rekey input games add the last
two, for fourteen in total.

The compromised inputs enter only the random-oracle input, and the DH4
scalars are never revealed, so the secrecy result does not depend on when
the compromise happens. The acceptance qualification of `cor:fs` exists
because an OTK that has not been taken would be revealed on compromise;
that erasure is assumed in the note, not modelled here.

As in `core-classical-route.m4.ocv`, the model uses the prime-order Gap-DH
interface and a fixed public transcript. It does not prove physical erasure,
OTK-store behavior or the adaptive four-route ledger.

### `core-rekey-carried-route.m4.ocv` and `core-rekey-input-route.m4.ocv`

These symmetric games follow the query structure of the two games of the
note's REKEY combiner lemma, one for each hidden input, with one hidden
key and up to `NRekeys` adaptive queries. They do not return the
combiner's output: they prove secrecy of the next carried secret and
left-or-right confidentiality of a record under an expansion of the epoch
root, so they cover the lemma's steps composed with EXPAND and AEAD:

- `core-rekey-carried-route.m4.ocv` is the old-input game. The carried rekey
  secret `Q` is hidden, the rekey context `X` is fixed, and each query
  supplies its own fresh handshake input `H`.
- `core-rekey-input-route.m4.ocv` is the fresh-input game. `H` is hidden, and
  each query supplies its own `X` and `Q`, because a fresh handle can be
  consumed at another epoch or by another Channel life with the same
  binding.

Each game refuses a repeated input, so no two records are sealed under one
epoch key; the note's games answer a repeated input with the same output.
Each game follows the combiner's commitment/share structure:

```text
C_Q = HMAC(Q, label_cq || X)    C_H = HMAC(H, label_ch || X)
T_Q = HMAC(Q, label_tq || C_H)  T_H = HMAC(H, label_th || C_Q)
P   = T_Q XOR T_H
```

The domain constructors are explicitly disjoint. CryptoVerif applies PRF
security only to the honestly hidden input, removes the XOR mask, applies the
PRF boundaries for the epoch root, next carried secret, record key and public
confirmation tag. Each game proves both confidentiality of a record sealed
directly under the epoch's record-key expansion and secrecy of the next
carried rekey secret, over every query, while exposing a confirmation tag
under the epoch root. The later directional ratchet step is not in these
games.

The `mac_t` type represents full 48-byte HMAC-SHA384 commitments and shares. The XOR key has this same type. `CombinedMAC` models leftmost-32-byte truncation under that 48-byte key, producing one `secret_t` for each distinct output label.

HMAC under the adversary-chosen input is a public deterministic function;
neither game assumes it is keyed by a secret. A collision statement on that
function is the HASH premise for its commitment: equal outputs imply equal
keys in the old-input game, and equal keys and messages in the fresh-input
game. As in the note, this unkeyed statement reads collision resistance as
the absence of a known collision. The hidden-key PRF is charged at
`NRekeys + 1` queries in the old-input game and `2 * NRekeys` in the
fresh-input game, the note's `eps_prf(1, q + 1)` and `eps_prf(1, 2q)`.

The cross-binding of each share to the other input's commitment is what the
old-input proof needs. `check.sh` replaces each share's message by a fixed
value, which gives the XOR-separable combiner
`F(Q, l3 || X) xor F(H, l4 || X)` that the note says fails the old-input
game, and requires the carried-route proof to fail. That failure is a proof
failure, not an attack: the game never returns the combiner output.

The epoch root supplies 32 bytes of input keying material to HKDF-SHA384.
The models apply `root_extract32` to the hidden epoch root. Both epoch
outputs share the resulting 48-byte PRK. The record
key is the expansion under that PRK on the record context,
used directly; the directional chain step and the second direction are not
modelled. Each query seals one record, there is no opening oracle, and one
confirmation tag is exposed per query, so neither game uses an
AEAD-integrity step. The fresh-input game's context stands for `X` itself;
the hash from binding and epoch to `X` is not modelled. The models do not
cover the staged Channel state machine, crossed rekeys, confirmation-tag
correspondence or physical erasure.

`core-rekey-carried-route`, `core-rekey-input-route` and
`core-rekey-confirmation` apply the shared producer equivalence to each epoch
root. `core-rekey-inband-admit` applies it to each Channel root.
`core-link-rollback-pq` and `core-link-salt-trial` apply it to the Link base and
to each salt-derived channel root. Each consumer specializes the shared input
and output types to its own 32-byte root and 48-byte PRK. It uses the same
composite, shared repeat behavior and probability expression as the direct
consumer.

### `core-chain.ocv`

This bounded game follows three HMAC-SHA384 ratchet steps. After sealing one
record at each step it reveals the final chain state and proves collective
left-or-right privacy of all three earlier plaintexts. The bound contains one
ratchet-PRF and one AEAD term per step. One oracle call takes all three
challenge pairs, so the challenges are not adaptive between steps. It is a
mechanized finite instance of CHAIN, not an induction for an unbounded chain
and not a memory-erasure proof.

### `core-rekey-confirmation.m4.ocv`

This game models two endpoint-emitted confirmation tags for crossed and
reflected rekey attempts, with the numbers of candidates and comparisons as
parameters. The tag binds the derived epoch root, Session
binding, epoch, received attempt value and sender direction. The responder
computes its expected tag and reply from every received attempt, while the
initiator verifies its one local attempt; both permit repeated comparisons.
Two non-injective correspondences establish tag origin. Collapsing the sender
directions is a required failing control. So are sharing one root among all
candidates and having the responder check a received tag against its own
attempt instead of the received one; both must break the responder's origin
correspondence. The bound contains both fixed-point terms, `AdvRootInner` and
`AdvRootOuter`, and a deterministic confirmation-MAC unforgeability term.
The MAC stands for the HKDF-Expand step under the extracted PRK that
produces the tag in `SPEC.md` section 11. The note charges that tag to CONF
(`ass:confirmation`): the zero-salt Extract premise, then PRF expansion
under the 48-byte PRK. The MAC interface is implied by, but is not itself a
mechanization of, that expansion PRF. The game computes tags lazily: eager
computation is unobservable but would let CryptoVerif treat an unseen tag as
an authorized MAC query. The game does not model the Channel transition
machine or prove that applications compare confirmations before activation.

### In-band rekey games

Four games cover what is particular to the in-band rekey of `SPEC.md` section
11: its rekey input on each of the two routes of `lem:inband-input`, the
admission key and the channel instance identifier of `lem:admit-sep`, and the
origin of the two signed messages of `lem:inband-origin`. From the rekey input
on, an in-band rekey is the rekey of the route and confirmation games above. The
note states these results for a classical adversary, and every run here uses the
default library.

`core-rekey-inband-input-kem.ocv` and `core-rekey-inband-input-dh.m4.ocv` have
one layout and differ in which offered cores a slot answers, in what the
adversary receives and in how ML-KEM is modeled. One offer slot draws an X25519
scalar and an ML-KEM key and builds its core, `Epoch || Attempt || XPub || EK`,
in a context of the adversary's choice: the binding and the channel instance
identifier. Up to `NAnswers` answer slots answer an offered core, each in a
context of the adversary's choice, and return their core, `Epoch || Attempt ||
XPub || CT`. The offer slot completes on at most one answer core, which is the
note's `KSTATE^ib` (vi), imposed by the oracle structure. Every slot derives

```text
T          = Transcript(B, CID, Epoch, Attempt, O, A)
RekeyInput = InbandKDF(T, ss_K, ss_X)
```

`InbandKDF` stands for HKDF-SHA384 with the salt `T`, the input `ss_K || ss_X`
and the label `ake-record-inband-rekey-input-v1`, cut to 32 bytes. It is a
random oracle on the three values, which the adversary also evaluates: the
second random oracle of `def:inband-kdf`, on both routes. `Transcript` stands
for SHA-384 of the framed transcript input and is an injective constructor, so
the bounds have no term for the note's transcript collision.

An answer slot whose context is the offer slot's and whose answered core is the
offer slot's core forms an exchange family with it. An answer slot answers any
offered core that carries the route's selected value, the offer slot's ML-KEM
key in one game and its X25519 value in the other, so there are answer slots
outside every family as well. A completion derives nothing and returns a marker
when the core it is given has another epoch or attempt than the offer and, in
the ML-KEM game, when the interface does not decapsulate the ciphertext. Every
other completion decapsulates the ciphertext of the core it is given, computes
the X25519 secret with the offer slot's scalar and derives its input at its own
transcript, as `CompleteInbandRekey` does. On the answer core of a family slot
that completion compares its input with the slot's and records the event
`InputsDiffer` if the two differ; it returns nothing else. On any other core it
returns the input it derived. That covers an answer core that a slot of another
context made for the same offered core, and the auxiliary derivation of the
note, which shares the route's hidden secret with a family at another
transcript.

Each game proves three queries. The first is that `InputsDiffer` never happens:
the two endpoints of a family derive one value, the common input of the lemma.
It holds with probability one, from the correctness of ML-KEM in the game and
from the group's exponent law, and is counted as a structural result. The second
is secrecy of the input of every answer slot: those inputs are indistinguishable
from independent uniform values. The third is secrecy of the input that the
offer slot derives on a family slot's answer core. CryptoVerif proves the second
and the third separately, each against an adversary that is not given the other
value; with the first they say that the one value the two endpoints hold is
secret at either. That value is the hidden uniform input that
`core-rekey-input-route.m4.ocv` starts from. CryptoVerif does not import one
game into the other; the connection is that the value proved secret here is the
key assumed hidden there. No query concerns an input that a completion returns.
The note replaces the output of the auxiliary derivation by a second independent
uniform value, which its reduction holds; here the adversary receives that
output, and the games do not show it uniform.

The ML-KEM game is route `I_K`. The answer slots encapsulate to the offer slot's
key, for any offered core that carries it, and the adversary receives every
X25519 scalar when it is drawn. A completion decapsulates a ciphertext of the
adversary's choice, which is why the premise is IND-CCA. The bound contains the
ML-KEM IND-CCA advantage, the interface's ciphertext collision term and a term
in the size of the ML-KEM secret, for an oracle query of the adversary that
carries a hidden secret and for two honest evaluations that carry one hidden
secret. The advantage is CryptoVerif's for many challenges, `NAnswers`
encapsulations under the one key, where the note charges one challenge and
bounds the other encapsulations apart. The ciphertext collision term stands
where the note derives its repeated-ciphertext bound from IND-CCA. CryptoVerif's
KEM is perfectly correct, so the bound has no term for the note's decapsulation
failure.

The X25519 game is route `I_X`. The answer slots answer any offered core that
carries the offer slot's X25519 value, and the adversary receives the seed of
the ML-KEM key and the coins of every encapsulation. ML-KEM is a set of public
functions there, with no secrecy premise and one equation: decapsulating an
honest encapsulation under an honestly generated key gives the encapsulated
secret. That is perfect correctness again, so this bound has no term for a
decapsulation failure either. As in `core-classical-route.m4.ocv`, the game uses
`assumptions/prime-order-gdh.ocvl`: a Gap-DH interface for a group of prime
order, stronger than the note's SDH-X25519 game on curve inputs and without
twist inputs. The Gap-DH step needs the random-oracle step before it. Deleting
the oracle step in this game therefore ends in a failed Gap-DH transformation,
as in `core-classical-route.m4.ocv` and `core-accepted-fs.m4.ocv`, and deleting
it in the ML-KEM game leaves the queries unproved.

The checker takes the binding out of the transcript, and the instance
identifier, each by itself and in both games. Channels may share a binding, so
the identifier has to separate them without it. A completion on the answer core
of a slot that differs from the offer slot in the removed field then returns
that slot's input, and the secrecy of the answer slots' inputs must fail. With
another X25519 value in the completion's derivation the two endpoints of a
family differ, and the agreement query must fail in both games. In the X25519
game the checker also deletes the correctness equation and requires the
agreement proof to be lost. That control removes a premise. The checker gets no
trace from it and does not show that the edited game has none: an interpretation
of the edited game in which an honest decapsulation differs from the
encapsulated secret violates the query.

Neither game contains a signature or an admission tag, as the lemma uses no
premise on either. The freshness of a family is by construction: no oracle
returns the route's hidden values. The games have one offer slot, no selection
among families or routes and no sum over them. They have no oracle that reveals
a pending value at the adversary's choice. Each gives out, by its construction,
one of the offer slot's pending values: its X25519 scalar on the ML-KEM route
and the seed of its ML-KEM key on the X25519 route. They do not mechanize the
reading of the ML-KEM route without the oracle (`rem:inband-concrete`) or its
compression premise.

`core-rekey-inband-admit.m4.ocv` expands each of up to `NChannelRoots` hidden
roots, after the zero-salt Extract of `root_extract32`, at five kinds of input,
which stand for the inputs the record package builds:

```text
ChainInput(d, Epoch)  "ake-record-i2r-v1" or "ake-record-r2i-v1", unframed,
                      followed by uint32be(Epoch)
CarriedInput(B)       AAD("ake-record-rekey-chain-v1", B, uint32be(0))
AdmitInput(B, Epoch)  AAD("ake-record-inband-admit-v1", B, uint32be(Epoch))
InstanceInput(B)      AAD("ake-record-channel-instance-v1", B)
```

The constructors are injective and pairwise disjoint. That is sound for these
byte strings: `AAD` frames each field with its four-byte length, so a framed
input determines its fields and begins with the length of its label, whose first
byte is zero; the four framed labels are distinct; and a chain input begins with
a letter and determines its direction and epoch. The adversary chooses the
binding and the epoch of each root and whether it receives that root's admission
key and identifier; with the admission key it computes every admission tag
itself. For a root whose two values it does not ask for, it also asks for
confirmation values, at inputs that stand for
`AAD("ake-record-rekey-confirm-v1", B, Epoch, Attempt, direction)`; a root whose
two values it receives has no further oracle. The game proves secrecy of each
chain seed and of the carried secret, for every root, and secrecy of the
admission key and of the identifier of every root for which the adversary did
not ask for them. Each query also gives the adversary the other four values.
Confining the confirmation values to the withheld roots loses no case: the
queries on the seeds and on the carried secret give out a withheld root's
admission key and identifier as public variables, so such a root gives the
adversary everything a root with the two values handed out would, and the
confirmation values beside. This is `lem:admit-sep` (i) and (ii) for the
expansions of one root: the admission key and the identifier are uniform and
independent of each other, of the seeds, of the carried secret and of the
confirmation values, and giving them out leaves the seeds and the carried secret
hidden.

The game gives every root all five expansions. In the record package only the
root a Channel is keyed with has a carried secret and an identifier among its
expansions, and a Channel has one identifier for its life. A root of a later
epoch has the chain seeds, the admission key and the confirmation values; its
carried secret is the other half of the combiner output, which the two rekey
route games cover. The game's root thus has the siblings of an initial root at
an epoch of the adversary's choice, which is every sibling of a later root and
two more. The checker requires the proof to fail when the admission key is
derived at a chain seed's input, when the identifier is derived at the carried
secret's, and when the admission key is derived at the identifier's input, which
makes the two equal. The game does not cover the unforgeability of an admission
tag or equal identifiers under distinct roots, items (iii) and (iv) of the
lemma.

`core-rekey-inband-origin.m4.ocv` gives each of several identities a signer for
three kinds of input: an offer input, which stands for
`AAD("ake-record-inband-offer-sig-v1", B, CID, O)`, an answer input, which
stands for `AAD("ake-record-inband-answer-sig-v1", B, CID, O, A)`, and an input
of any other signed format of the suite. The adversary chooses every field. The
honest in-band calls of an identity's Channel lives are such signatures, and so
is every use of its signer by another party, the note's `SignInband` oracle. A
verifier checks an offer, or an answer together with the offer it answers,
against the identity it holds for its peer. The game proves that an accepted
offer has an earlier offer signature of that identity on the same binding,
identifier and core, and that an accepted answer has an earlier answer signature
on the same binding, identifier, offer core and answer core. The correspondences
are not injective, since a repeat is accepted again. Like `core-auth.m4.ocv`,
the game runs once for each surviving signature component, reveals the other
signing seed and the X25519 identity scalar, and exposes SHA-512 collision
resistance before an injective representative.

This is `lem:inband-origin`. It says that the signature exists for these exact
fields and not which party caused it: the attribution of a signature to an
in-band call of an honest Channel life, the signer-clean step of `thm:inband`
(ii), is not mechanized. The three kinds of input are disjoint constructors,
which stands for the distinct first framed field of each. The game does not
model the two composite labels or the ML-DSA context, which separate the domains
a second time. The checker requires the offer query to fail when the signed
offer input leaves out the binding and when it leaves out the instance
identifier, and the answer query to fail when the signed answer input leaves out
the binding, the identifier or the offer. With the two signers' inputs
exchanged, an answer signature verifies as an offer's, and the offer query must
fail.

### `core-session-records.ocv`

This game covers multiple later records in both directions under each of
multiple core Session roots. It uses the implementation's common
transcript-and-caller-AAD construction in both directions, with the public
transcript supplied to session setup, and obtains direction separation only
from the two expansion labels. No other export of the Session root, such as
the exporter, is returned. Challenge oracles provide chosen-message privacy
and deny their exact tuples to opening oracles. Separate honest-origin seal
oracles remain openable, making the same-Session origin correspondence
reachable. It does not add ordering, replay windows, ratcheting, Channel
epochs or persistence to the core Session API.

### `core-link-rollback-pq.m4.ocv` and `core-link-salt-trial.m4.ocv`

The rollback game fixes the post-quantum route, constructs `Info` only after
the selected KEM ciphertext exists, restores multiple responder lives from
one pre-consumption state, exposes the Link tag and refusal siblings, and
derives the responder-to-initiator first record through the salt-derived root,
directional chain and ratchet step. It provides challenge, honest-origin and
chosen-salt opening oracles, proving selected-record privacy and same-salt
origin. The selected-ciphertext exclusion is keyed by KEM public key. The game
is run with CryptoVerif's post-quantum library, including its negative
controls. Data constructors abstract the protocol's byte framing: they keep
the common suite/context/AppInfo fields distinct from HC-only fields, include
the resulting transcript in each Session-export input, and treat fixed suite
and version constants as implicit.

The companion salt-trial game begins at a hidden Link-root base and checks the
same salt, directional-chain, ratchet and AEAD continuation without KEM or the
Session siblings. Both games extract the Link base and each salt-derived
channel root with the shared zero-salt Extract equivalence `root_extract32` of
the rekey games. In both games, replacing all requested salts by one constant
must break the origin query. Together they check a selected-PQ-route
cryptographic continuation through the Link salt boundary. They do not prove
the adaptive five-route MLINK-ROOT statement, STORE or erasure, the Link
transition rules, convergence or refinement of the Go implementation.

Lifting these games to MLINK-ROOT requires a joint game or conservative
ledger over a finite predeclared set of handshake families and all five core
routes (`C1`--`C4` and `PQ`). The adversary may determine the surviving route
from the allowed reveal pattern. For each selected family, the experiment
must preserve the same Link root and real tag and refusal sibling exports
across every restored life, replace only that root, and recompute every
descendant consistently. Adaptive family and route selection must be charged
by a joint bound or by summing the corresponding fixed choices. Independent
per-life salts and their collision term are a separate operational and
cryptographic step, not part of the MLINK-ROOT replacement itself.

### `core-link-replay-leaf.m4.ocv` and its schedule witness

The hidden bit selects the base used by one initiator and two independently
invoked, single-use receivers of its exact replay. Its ideal value is one
common 32-byte replacement. Both endpoints derive their Session roots from
the same enrollment, ciphertext, `C2` and framed public inputs. The
initiator exposes the tag prefix at setup. Each receiver decapsulates with
the restored prekey, returns its own fresh salt, the tag prefix and the
real full refusal sibling, then accepts one chosen-salt probe. The
initiator can also be probed. All three probes use the same public
deterministic function of their holder's base and the supplied salt.
The prover needs no security assumption on this function.

One further restored receiver can reveal the actual Session root for the
same ciphertext and `C2` at distinct caller-chosen transcript fields in
either world. The distinct fields give a distinct `Info`. This reveal may
be scheduled before either exact-replay receiver. The checked replacement
still starts only after `Start` has returned the early tag, so it does not
cover an off-family reveal made before the selected family has any public
output. The witness reuses the decapsulation guards and completion markers
for two exact replays and the off-family reveal. For an explicit pair of
unequal public field values, its prescribed schedule returns true with zero
loss. This is a structural equivalence of the prescribed schedule, not an
event correspondence.
It checks both holders' deterministic observations against the initiator,
the sibling outputs against one another, and the off-family root against
an independent derivation from the encapsulated secret.

These games fix one KEM enrollment, a PQ route, one selected family and one
off-family derivation. Unequal `transcript_fields_t` values imply unequal
`Info` values only through an ideal constructor; a concrete lift must add
the transcript-hash, framing and key-alias guards of the computational
note. CryptoVerif's KEM gives perfect correctness, so the printed leaf bound
does not include the direct sandwich's two honest-correctness bookends or
its other endpoint guards. The two `Take` continuations are pre-created
shared-key clones, not modeled Snapshot, Restore, authentication, store,
tombstone or mutable-state operations. `ObserveBase` is one abstract public
deterministic call: it is not the exact Go Link/record derivation and omits
role, binding, options, zero-salt Extract and Channel state. General
compromised handles, earlier off-family disclosure, arbitrarily many
transcript families, routing across enrollment incarnations, the full Link
state machine and the adaptive five-route replacement remain outside their
statements.

### Reveal-free restored-fork leaf and structural companions

`core-link-fork-leaf.m4.ocv` complements the preceding replay game for one
selected post-quantum family and one prescribed restore fork. Enrollment first
publishes the receiver's KEM public key. The initiator encapsulates and derives
its Session root before its final local claim; only a winning claim publishes
the ciphertext or exposes a continuation. A pre-take image remains reusable,
whereas the first selected receiver's post-take image is marked unavailable.
Each receiver life marks its one-time take before decapsulation and root
derivation. The fixed schedule therefore contains four core derivations and
three decapsulations: the initiator, one distinct-`Info` auxiliary receiver and
two receivers of the exact selected replay.

The auxiliary receiver exposes its actual Session root and its expansion at
the selected family's public base input after the selected family is born and
before its first tag is returned. Each selected receiver supplies four Boolean
outcomes standing for purpose authentication and promotion, matching options,
admission and tag availability. Their conjunction is an explicit
fixed-success abstraction, not a derivation of the ordered Go checks. On the
successful continuation the game exposes the tag prefix, full refusal sibling,
fresh salt and two rounds of deterministic public observations across the
initiator and both selected receivers.

The leaf's bit-secrecy query has no selected-family reveal oracle. Its Boolean
disclosure inputs only populate tables read by the later score call; they do
not return the selected root or base. The score exposes its bookkeeping branch
as another adversary-visible output, but does not gate or zero the bit-secrecy
advantage; removing it would give a strictly narrower view with neither a
selected-family reveal nor the exposed bookkeeping branch. The
leaf therefore proves selected-family secrecy against the listed public
outputs and the one distinct-`Info` auxiliary-root return, not masked secrecy
under selected-family reveals. Opaque image
collisions and replacement-leaf collisions appear separately in its bound.
The reachability game reaches the successful schedule. Reachability is itself
the non-vacuity check for the leaf schedule, so it has no separate negative
control. The `dead-birth` and `post-take-resurrection` controls exercise the
same schedule macros through the lifecycle witness. That witness checks the
prescribed Boolean score bookkeeping, including that disclosures survive
restore, and the predicate witness checks unrestricted alias and admission
inputs. Those structural companions do not supply a reveal-aware
cryptographic reduction.

The games do not establish the adaptive five-route, multi-life MLINK-ROOT
statement. Their scope excludes unnamed byte aliases, other forks, arbitrary
descendants, the Go refinement, rollback-safe storage and physical erasure.
They stop at the abstract Link base: they neither perform its zero-salt
Extract-and-expand hop nor implement the stronger derivation-recognizable
freshness guards used by the computational salt-table and selected-record
continuations.

### `statement-forward-secure.ocv`

This selected-period game isolates the forward-secure XMSS component of the
statement service. It derives a next state and one leaf seed through distinct
branches of the exact evolving-generator interface, reveals the next state,
then permits zero or one signing query under that leaf and multiple
verification queries. The correspondence says that any accepted input at the
selected leaf has the one honest signing origin. CryptoVerif charges one
two-query PRF replacement and one one-time deterministic signature advantage.

The signature public key is an ideal verification key for the selected leaf.
It stands for, but does not prove, binding through the concrete RFC 8391 WOTS+,
L-tree, authentication path, shared Merkle root and public randomizer. The game
does not model the reusable ML-DSA and Ed25519 components, state persistence,
atomic receipt storage, rollback, erasure, successor rotation, adaptive choice
among the 1,024 leaves or the Go implementation. The computational note sums
the fixed-leaf premise over the finite period population and states the
separate authoritative-state assumption.

## What is not modeled

These models do not cover:

- the concrete signature primitives, SDH-X25519, DPRF-1, DPRF-2 and the two
  fixed-point compression premises for 32-byte-root Extract, or the stronger
  interfaces that stand for them here;
- adaptive selection among all five routes in one game;
- disclosure of the surviving signing component of an honest identity in the
  authentication game;
- SHA-384 collision resistance, except the rekey commitment statement and
  the public-DH compression collision interface of the modular PQ-KDF,
  core-KDF interface and exact-KDF bridge games:
  remaining framed hash inputs are injective constructors; SHA-512 collision
  resistance is explicit in the signature-representative games;
- more than one hidden rekey key;
- of the in-band rekey, more than one offer slot, a reveal of a pending value at
  the adversary's choice, the uniformity of the output of the auxiliary
  derivation, which the input games return to the adversary, the state premise
  `KSTATE^ib` beyond the single completion that the input games impose, the
  attribution of a signature to an honest Channel life, the unforgeability of an
  admission tag and the reading of the ML-KEM route without the random oracle;
- in the rekey-confirmation game, a root reveal for other candidates or the
  directional-chain values derived from the same extracted key, both of
  which the note's CONF experiment allows;
- a quantum adversary, except in the `core-auth-ml-pq`,
  `core-auth-mixed-ml-pq`, `core-pq-route-pq`,
  `core-pq-kdf-interface-pq`, `core-pq-route-bridge-pq`,
  `core-link-rollback-pq` and the `-pq` configurations of the chaining
  equivalence, its consumer, the replay Link-base game and its witness, the
  restored-fork leaf, reachability, lifecycle and predicate games, and the
  32-byte-root Extract producer, direct consumer and repeated-read witness.
  For configurations that use the chaining, core-KDF or 32-byte-root Extract
  interfaces, quantum soundness also requires the concrete SHA-384
  instantiations of their custom fixed-point premises and PRF interfaces to
  hold against a quantum adversary. `pq.ocvl` supplies the generic quantum PRF
  interface; it does not establish those concrete instantiations or the custom
  fixed-point premises. The producer games derive the
  composite chaining and Extract equivalences from those premises, and the
  consumers reuse the resulting bounds. The lifecycle and predicate witnesses
  charge no primitive-security advantage; the lifecycle witness still uses
  the ideal honest-KEM-correctness equation described above;
- STORE linearizability, tombstones or physical erasure;
- Envelope confidentiality and confirmation, the full `Channel` state
  machine, `Driver`, the complete `Link` transition system or convergence;
  the mixed-mode, later-Session and selected-Link games cover only the narrow
  properties stated above; or
- byte-level framing and the Go implementation.

Those boundaries are covered, where stated, by `formal/computational/`, the
ProVerif models, conformance vectors, and executable tests. None of those
layers is an independent cryptographic audit.

## Tool and reproduction

The models target CryptoVerif 2.13. [RESULTS.md](RESULTS.md) records the
checked run: the SHA-512 of the official 2.13 source archive, the SHA-256 of
the executable, the libraries, the proved queries and the bounds the checker
printed, and the digest of `SHA256SUMS`. That manifest lists both checkers,
every model, every assumption interface and every pinned fork result; it
lists neither this README nor RESULTS.md, which holds its digest. CI does not
run CryptoVerif: it
checks that the manifest lists every such file with its current hash and
that RESULTS.md names the manifest. A change to a model, an interface, a pin
or either checker therefore needs a new run, a new `SHA256SUMS` and a new
RESULTS.md together.

Run with CryptoVerif 2.13, m4 and Python 3.8 or newer from a source or
installed distribution:

```sh
CRYPTOVERIF=/path/to/cryptoverif ./check.sh
```

The checker reads `default.ocvl` and `pq.ocvl` from the directory of the
CryptoVerif executable, as in a source distribution; elsewhere, set
`CRYPTOVERIF_DEFAULT_LIB` and `CRYPTOVERIF_PQ_LIB` to their absolute paths.
Before any proof, the checker copies both files into its private working
directory and verifies their SHA-256 digests against the CryptoVerif 2.13
distribution values recorded in [RESULTS.md](RESULTS.md). Every execution
reads one of those checked copies. Supplying either library through the wrong
override must exit with status 2 at this check.

A model whose name ends in `.m4.ocv` includes an assumption interface with m4's
`include` and cannot be passed to CryptoVerif directly. The checker sends every
model through `m4 -I .` before CryptoVerif reads it; the four games without
`.m4` include nothing, and m4 leaves them unchanged.

The checker verifies `SHA256SUMS`, expands every model with m4, requires every
stated query to be proved, runs authentication for each surviving component,
reruns the selected post-quantum routes with `pq.ocvl`, and runs 159 distinct
negative controls. The main path runs 137: 134 edit a model or a query, and
three are static controls. Those three weaken the chaining consumer's
coefficient, put a multiplier outside its bound markers, or undercount simulated
outer evaluations in the root Extract consumer. The corresponding
complete-clause pin must reject each edit. The bounded fork helper adds 22
exact-once semantic controls and replays the chaining producer in both
libraries. The checker records each control's name and positive source, rejects
duplicate names, and requires 51 distinct positive configurations and 159
controls. Each model mutation inherits the library used for its positive source.

Of the main path's 137 controls, 81 delete a proof step: 76 through the
checker's one-step deletion, and 5 through an explicit edit.
`link-rollback-no-extract-root` and `link-trial-no-extract-root` delete both
applications of the `crypto root_extract32` step in their game,
`link-rollback-no-expand-root` and `link-trial-no-expand-root` both applications
of the `crypto prf(ExpandRoot)` step, and `accepted-fs-no-gdh` deletes a
`crypto` step that spans two lines. The other 53 edit the model, or in
`auth-injective-before-take` a query. Three static controls edit a
consumer-bound expression. For 32-byte root Extract, deleting either fixed-point
hop loses the producer query, and deleting the composite step loses the direct
consumer query. The producer and the repeated-read witness both lose their query
when the repeated ideal read samples a new PRK. Deleting the composite chaining
step loses its direct consumer query. Six model controls exercise the chaining
and replay games. Dropping either table coordinate changes consistency on
repeated inputs. Giving one receiver its own random replacement permits
disagreement at a common probe salt. Aliasing the base label to the exposed
refusal label, or releasing the selected root through the off-family path,
permits comparison with a public probe. Those comparisons use a separating
implementation of the arbitrary public observation function. Losing the second
completion marker blocks the honest schedule in the witness. Three additional
controls delete the leaf game's KEM, chaining-KDF and Session-expansion proof
steps. Eight deletions and seventeen edits exercise the in-band rekey games.
Their section describes sixteen of the edits; the seventeenth,
`inband-origin-without-sha512-collision`, is named with the collision premises
below. The deletions take out the assumption step and the oracle step of each
input game, the two steps of the admission game and the step of each signature
component. Of the 53 edits, 44 admit an attack in the edited game: a trace that
violates the named query, or for a secrecy query a distinguisher. In
`pq-kdf-interface-ideal-ignores-info`, for example, the ideal table returns one
root for two `Info` values under the same DH tuple, while the real branch
derives independent roots. The other 9 remove a premise, and the checker
requires only that the proof is lost. `auth-without-sha512-collision`,
`auth-mixed-without-sha512-collision` and
`inband-origin-without-sha512-collision` replace the collision-resistant digest,
and `pq-kdf-interface-no-dh-collision` and `pq-bridge-no-dh-collision` the
collision-resistant public-DH compression, by an unconstrained function.
`carried-rekey-no-hash-collision` and `input-rekey-no-hash-collision` delete the
collision statement on HMAC under the adversary-chosen input, the HASH premise
of the two rekey routes. `inband-dh-no-kem-correctness` deletes the correctness
equation of ML-KEM in the X25519 game, which loses the agreement proof; the
checker shows neither a trace nor that the edited game has none. In
`carried-rekey-separable` the game never returns the combiner output, so the
separable combiner makes the proof fail but gives the adversary no
distinguisher.

The 22 fork controls edit one shared operation before m4 expansion: two target
the leaf with no selected-family reveal, fifteen the schedule witness and five
the unrestricted predicates. The witness and predicate controls cover final-claim publication,
disclosure bookkeeping, target selection, repeated salts, receiver lives,
admission, post-take availability and all three raw/ordinary/effective alias
cases. Each edit must match exactly once and its
run must end normally with exactly its designated query unproved, no proved
query and no all-queries-proved marker. The helper also pins every positive
result and time equation and statically checks the expanded lifecycle order,
four core derivations and three decapsulations.

Each of those 134 model mutations is a sed edit of an expanded model, and the
checker names the query it must leave unproved. The edited model must differ
from its base, and every edit expression must change the base on its own, so an
edit whose pattern matches nothing fails the checker. CryptoVerif lists all
unproved queries on one "RESULT Could not prove" line, in no set order; the run
must end in that line, and the line must contain the named query. The named text
must occur in exactly one "RESULT Proved" line of the base run, so it names one
query of the base. Three random-oracle deletions come before a Gap-DH step that
needs the oracle step: `classical-no-rom`, `accepted-fs-no-rom` and
`inband-dh-no-rom`. They name that equivalence, and `auth-injective-before-take`
names the query its own edit creates, so for those four it must occur in none.
Only those three deletions may instead end in a failed cryptographic
transformation, and the last transformation the run attempted must be the GDH
equivalence that needs the deleted step. The fourth random-oracle deletion,
`inband-kem-no-rom`, has no step after it and is held to the rule of every other
control. Any other outcome, including a syntax error, fails the checker.
