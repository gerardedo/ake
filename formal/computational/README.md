# Computational security argument

This directory contains the project-maintained computational security argument
for `ake-pq-v1`. The TeX sources are canonical. `ake.pdf` is their committed
rendering.

The note is a provisional, conditional engineering artifact for pre-`v1.0.0`
releases. It is not a publication submission, independent cryptographic
assessment, security audit, mechanized proof or FIPS validation.

For the relationship between this argument, the CryptoVerif games, the
symbolic models, conformance work and executable tests, see
[ANALYSIS.md](../../ANALYSIS.md). The protocol's
claims and qualifications are normative only in [SPEC.md sections
17](../../SPEC.md#17-security-claims-and-qualifications) and
[20](../../SPEC.md#20-forward-secure-statement-signatures).

## Scope

The manuscript covers the core asynchronous handshake and Session leaves, the
record Channel and symmetric ratchet, rekey composition, the identity-signed
in-band rekey, Driver refinement, Link safety and adoption consistency, their
end-to-end composition, and the separate forward-secure statement-signature
service.
Those layers deliberately use different methods: computational games,
inductive state invariants, refinement arguments and distributed-state
consistency reasoning.

The note models the construction and byte layouts extracted from `SPEC.md`. It
does not prove that the Go implementation refines those models. KATs,
conformance checks, source traceability, tests, the CryptoVerif games and the
symbolic models are separate supporting evidence.

## Status and target

`SHA256SUMS` pins every canonical build input and the rendered PDF. A
release-specific detached evidence record is populated only after the final
source archive and PDF exist.

The target suite is:

```text
ake-pq-v1/ML-DSA-87+Ed25519-SHA512-Signed/X25519-4DH/ML-KEM-1024-OTK/HKDF-SHA384/AES-256-GCM
```

A change to the suite, wire encoding, signed inputs, transcript construction,
key schedule or modeled record construction creates a new argument target.

The release evidence format is:

```text
release: RELEASE-ID
source-archive: sha256:…
note: sha256:…
spec: sha256:…
core-kat: sha256:…
models: sha256:…
games: sha256:…
temporal: sha256:…
```

`source-archive` hashes the final archive bytes and `note` hashes the final PDF
bytes; `models`, `games` and `temporal` hash the ProVerif, CryptoVerif and
TLA+ manifests. The
populated record is detached from both artifacts, so it does not change either
digest.

## Reading guide

| Source | Contents |
|---|---|
| `ake.tex` | Abstract, status, residual-assumption map, document structure and bibliography |
| `definitions.tex` | Construction, experiments, freshness, games and core assumptions |
| `theorems.tex` | Core lemmas, theorem and compromise corollaries |
| `proofs.tex` | Game sequence, loss ledger, reductions and limitations |
| `record.tex` | Reserved-export bridge, CHAIN argument, Channel theorem, and the admission key and channel instance identifier of the in-band rekey |
| `rekey.tex` | Rekey combiner lemma, its collision charge, confirmation binding, rekey transition theorem, and the in-band rekey: its rekey input, the origin of its two messages and the four reveal cases |
| `driverlink.tex` | Driver refinement, the bounds on a state holder that blocks in-band rekeys, Link state premises, safety and adoption consistency |
| `statement.tex` | Evolving XMSS statement signatures, authoritative state, compromise and successor lineage |
| `composition.tex` | End-to-end composition, the two loss ledgers, evidence scope and traceability |

A first reading can use `definitions.tex`, `theorems.tex`, then
`composition.tex`. The layer-specific arguments in `record.tex`, `rekey.tex`
and `driverlink.tex` are needed before relying on the end-to-end theorem.
`proofs.tex` contains the detailed core reduction.
`statement.tex` is self-contained after the composite-signature definitions;
it is not part of the handshake-to-Link composition.

## Assumption index

This table is an index, not a second definition. The cited TeX label governs.

| Label | Kind | Canonical definition or result |
|---|---|---|
| Component EUF-CMA | One surviving signing algorithm for content origin under a complete pinned identity, with SHA-512 representative collision resistance | `definitions.tex`, `ass:hybrid-euf`, `lem:hybrid-euf` |
| SDH-X25519 | Protocol-specific two-sided strong Diffie–Hellman premise on X25519 | `definitions.tex`, `ass:sdh` |
| Random-oracle model | Complete core KDF as a random oracle in the SDH-X25519 route proof | `definitions.tex`, `def:rom`, `rem:concrete-hkdf` |
| Concrete classical core | Two-sided X25519 vector compression on one 128-byte block, a secret-chaining-state PRF, outer DPRF-2 and ordinary core expansion | `definitions.tex`, `ass:vector`, `theorems.tex`, `lem:classical-vector`, `cor:concrete-root` |
| KEM | ML-KEM security and correctness games | `definitions.tex`, `ass:kem` |
| Identity DH and prekey DH | Classical-route lemmas in the random-oracle model | `definitions.tex`, `lem:identity-dh-rom`, `lem:gdh-rom` |
| DPRF-SHA384 | Truncated swapped-compression restrictions. The outer step uses the published padded related-key map at one public state. The inner step needs a fixed-suffix map encoding the extra full DH block. Classical ideal-cipher diagnostics do not discharge the concrete or quantum premise. | `definitions.tex`, `ass:dprf`, `lem:ff-rka`, `lem:fixed-suffix-ic` |
| 32-byte-root Extract | Two compression steps at the public HMAC pad states, with the canonical 1280-bit inner and 1408-bit outer length fields. The outer step is DPRF-2. A classical ideal-cipher diagnostic is recorded separately. | `definitions.tex`, `ass:root-inner`, `ass:dprf`, `lem:extract32` |
| EXPAND, HASH, AEAD | Symmetric primitive interfaces. Record and Link expand under a shared 48-byte PRK after the two Extract hops. | `definitions.tex`, `ass:symmetric` |
| HMAC-PRF | Multi-user PRF of HMAC-SHA384 under 32- or 48-byte keys | `definitions.tex`, `ass:symmetric` |
| STORE | Linearizable one-time consumption and tombstones | `definitions.tex`, `ass:store` |
| CHAIN | Record-chain backward-step lemma | `record.tex`, `ass:chain` |
| REKEY | Either-input rekey combiner lemma, derived from HMAC-PRF and HASH; one collision charge per continuation | `rekey.tex`, `lem:rekey-combiner`, `lem:rekey-coll` |
| Confirmation PRF | Rekey-confirmation interface | `rekey.tex`, `ass:confirmation` |
| In-band random oracle | The in-band derivation as a second random oracle, the one model of both routes of the in-band rekey input: ML-KEM security on one, SDH-X25519 on the other | `rekey.tex`, `def:inband-kdf`, `lem:inband-input` |
| In-band inner extraction | The inner SHA-384 compression of HKDF Extract under a public salt, keyed through the first 32 bytes of a 64-byte input; neither DPRF-SHA384 nor the 32-byte-root premise implies it and no diagnostic is given. It serves only a separate reading of the ML-KEM route without the random oracle; no result depends on it | `rekey.tex`, `ass:inband-extract`, `rem:inband-concrete` |
| KSTATE-ib | In-band extension of the rekey state premise: order of checks, one in-band candidate, a signer outside the Channel's state | `rekey.tex`, "In-band rekey" |
| Rollback-aware Session-root switch | Protocol-specific masked Session-root replacement under Restore, forks and reveals; assumed for the target's own terminal test | `driverlink.tex`, `ass:rb-switch` |
| Rollback ideal-center mask coupling | Statistical alias gap between the ordinary/effective base pair in the two ideal centers; a general bound remains open | `driverlink.tex`, `lem:rb-leaf`; `proofs.tex`, `rem:rb-pq` |
| MLINK-ROOT | Assumed fixed-family, final-route Link-base replacement in the forked-receiver experiment; conditionally reduced to rollback-aware Session-root switches, exporter PRF hops and an ideal-center mask-coupling term | `definitions.tex`, `def:rb`; `driverlink.tex`, `ass:mlink-root`, `lem:rb-leaf`, `lem:mlink-salted`; `proofs.tex`, `rem:rb-pq` |
| RSTATE, KSTATE, LSTATE | Record, rekey and Link state premises | `record.tex`, `rekey.tex`, `driverlink.tex` |
| Randomness, ML-KEM correctness | Independent cryptographic randomness and a symbolic bound on honest shared-key mismatch per pair. FIPS 203 §3.2 supplies a heuristic rate estimate. | `definitions.tex`, "Experiment and resources" and `ass:kem` |
| Driver refinement | Refinement premise for Driver and Link | `driverlink.tex`, `prop:driver` |
| Evolving XMSS | Exact two-branch PRG and selected-period XMSS/WOTS+ unforgeability | `statement.tex`, `ass:statement-xmss` |
| SSTATE | Linearized publication and signing, receipt atomicity, tombstones and irrecoverable superseded-state erasure | `statement.tex`, `ass:statement-state` |

The dominant unresolved cryptographic questions are component security for
the profile and adversary, the random-oracle idealization and SDH-X25519
in one core proof, the vector and secret-state compression gaps in the
concrete classical proof, DPRF-SHA384 and the fixed inner compression
premise for hidden 32-byte roots. The ideal-cipher diagnostics for the latter
compression maps are supporting evidence, not concrete full-round or quantum
bounds. The in-band rekey input adds a second random oracle on both of its
routes. A separate reading of its ML-KEM route without that oracle uses the
in-band inner extraction premise, for which the note gives no ideal-cipher
diagnostic and on which no result depends.
The operational and state premises include STORE, erasure, independent
cryptographic randomness, the Driver refinement and the state predicates.
The KEM population counts require a fixed horizon and enforced per-enrollment
caps on all compatible honest encapsulation attempts, including reverified
prekeys and concurrent attempts that lose the final local claim. STORE
allows at most one receiver take per enrollment in this count.
In the separate rollback experiment each generation has a second cap on
receiver opportunities across lives. Opaque snapshots retain key provenance.
Reveals survive restoration and count against every copy through the final
observation. One selected family uses one Link base through every exact
replay. The note assumes MLINK-ROOT for its selected Link-base replacement.
It conditionally reduces each fixed-route comparison to an assumed
rollback-aware Session-root switch in each of the ordinary and overridden
continuations, plus an exporter PRF hop on each side and an explicit
ideal-center freshness-mask coupling term. A direct selected-PQ
derivation can instead pay one pass through KEM, the core KDF and exporter on
each side, with two
honest-correctness bookends in total, and separately charges its witness-indexed
ideal-center mask coupling. Both arguments require a simulator that preserves
the allowed fork and reveal behavior. The later salt-table and
selected-record hops use the stronger derivation-recognizable freshness guard:
at one fixed private probe per replaced 32-byte root slot, a disclosed or
publicly recomputable off-family candidate must not derive the selected slot's
response. In the concrete starting world this includes raw root equality;
switched proof worlds retain the observable guard and can also exclude other
derivation coincidences.

The adaptive rollback ledger sums masked comparisons over predeclared
families and final surviving routes. Programming every family jointly
would require a separate proof. Full fork-aware embeddings remain open
for the concrete PQ route, for the four classical routes with a whole-core
random oracle, and for their concrete vector-compression alternative.

The CryptoVerif authentication runs reduce to each signing component
independently and charge SHA-512 collision resistance before an injective
representative constructor. The DH games take SDH-X25519 through an interface
that is stronger on curve inputs and does not cover twist inputs, and
DPRF-SHA384 with EXPAND and HASH through one composed PRF. A separate modular
game proves one selected derived-key confidentiality path through DPRF-1, DPRF-2
and EXPAND. A repeated-query, multi-user game derives the aggregate core-KDF
interface from that exact sequence against an explicit consistent ideal
random-function table, with both the default and post-quantum libraries. A
bounded bridge connects the sequence to one ML-KEM transcript, directional-key
and first-record AEAD path. Another checked KDF equivalence starts at the
chaining value and is applied by a selected Link-base game. That game exposes
the actual siblings and permits a root reveal at different transcript fields
under the same KEM ciphertext and chaining value. A separate witness executes
both exact receiver takes and the off-family derivation. A second bounded leaf
game with no selected-family reveal oracle adds a reusable pre-take image, an
unavailable post-take image, the initiator's final claim and explicit
successful-admission predicates. Its score exposes the Boolean bookkeeping
decision as another output but does not gate or zero its bit-secrecy advantage.
Its reachability, lifecycle and predicate companions check the prescribed fork
and that bookkeeping, but do not turn the leaf into a reveal-aware masked
secrecy game. Both games use deterministic public probes and one fixed PQ
family. Six checked consumers use the PRK from each hidden uniform 32-byte root
at one fixed point: the old-input and fresh-input rekey routes, rekey
confirmation, the roots of the in-band admission game, a restored-Link route and
Link salt trials. The producer and consumers of the Extract equivalence share
both oracle bodies. The two-hop bound in `lem:extract32` counts the independent
users and the reduction time at each application. The handwritten tuple
reduction computes the outer map once per slot. CryptoVerif's inner reduction
also budgets outer evaluations for repeated calls and the reference answer
available on each handle. Aliases and repeated queries reuse one PRK. A Link
base is switched before its salt expansions, with a later Extract switch for
each distinct child slot. Concrete security of the two padded compression maps
remains a premise. The replay and restored-fork games stop at abstract
observations of the Link base, while the chaining-value KDF equivalence and its
direct consumer start from a uniform secret; those games do not apply the
zero-salt Extract interface. The rekey-confirmation game also takes the tag's
expansion under that PRK as a deterministic unforgeable MAC; the note charges
the tag to its CONF premise (`ass:confirmation`), and the MAC interface is
implied by, not a mechanization of, that expansion PRF.
[cryptoverif/README.md](../cryptoverif/README.md) says which game rests on
which.

## Result index

The theorem statements and bounds exist only in the TeX sources.

| SPEC section 17 topic | Manuscript index |
|---|---|
| Core correctness, authentication, agreement and hidden roots | `theorems.tex`, `lem:correctness` through `thm:main` |
| Later compromise, hybrid forward secrecy, HNDL and KCI boundaries | `theorems.tex`, corollaries following `thm:main` |
| Rollback boundary | `theorems.tex`, `prop:rollback` |
| Session leaves and export separation | `theorems.tex`, `lem:first-record`, `lem:confirmation`, `lem:export` |
| Record Channel and symmetric ratchet | `record.tex`, `thm:channel` |
| Rekey composition and transition safety | `rekey.tex`, `thm:rekey` |
| In-band rekey: rekey input, message origin, a holder of Channel state and the four reveal cases | `rekey.tex`, `lem:inband-input`, `lem:inband-origin`, `thm:inband`; `record.tex`, `lem:admit-sep`; `driverlink.tex`, `prop:inband-bounds` |
| Driver refinement | `driverlink.tex`, `prop:driver` |
| Link safety and adoption consistency | `driverlink.tex`, `thm:link-safety`, `lem:link-consistent` |
| Whole-stack composition | `composition.tex`, `thm:end-to-end` |
| Forward-secure statement signatures | `statement.tex`, `thm:statement-fs`, `thm:statement-successor`, `prop:statement-rollback` |

The [games' README](../cryptoverif/README.md) maps each CryptoVerif game to
the result it mechanizes.

## Limitations

- The argument is conditional on the named computational, operational,
  erasure and state premises. It provides parameterized losses, not a concrete
  bit-security estimate for a deployment.
- The SDH-X25519 core reduction idealizes the complete core KDF.
  The alternative concrete bound assumes security of a two-sided
  four-product X25519 compression experiment. Its hardness for SHA-384
  remains open. The proof counts first internal uses before public
  designation and restores auxiliary families that shared the selected inputs.
- The note gives no result for Envelope mode, and its core theorems,
  initiator authentication included, assume that no identity key, signed
  prekey or one-time prekey they cover is also used for an Envelope. A
  CryptoVerif game checks only mixed Session/Envelope signed-content origin
  and one-time consumption; the note states no theorem for that game.
  `ExportUnconfirmed` receives exporter-leaf separation but no
  responder-authentication theorem.
- The ordinary core positive secrecy and injective-agreement games exclude
  Restore. A separate bounded Link-base experiment covers one prescribed
  pre-take restore fork; it does not turn restored one-time state into
  monotonic state or prove the adaptive multi-life statement.
- The in-band rekey argument is handwritten and conditional. Its rekey input
  rests on ML-KEM security or on SDH-X25519, both with the in-band
  derivation as a second random oracle, so that the two routes belong to one
  experiment. The reading of the ML-KEM route without that oracle is a
  separate statement that is never added to the X25519 route's.
  The origin of an offer or an answer is a statement about the signing log
  of the peer identity under the two in-band labels; it makes no claim about
  a party that holds an identity key or can use an endpoint's signer. A
  reveal of the active Channel state, a reveal of a pending value, use of
  the signer and delay alone are four separate cases. Healing against a
  holder of Channel state requires that the holder has neither identity key
  and no use of either signer. Against such a holder that blocks frames the
  note states the Driver's and the Link's bounds, not completion; a Link
  with a signer also goes on receiving on a replaced channel for one rekey
  timeout counted as the note states, which a clock before the zero time, Go's
  `time.Time{}` at the start of the year 1 UTC, can lengthen without bound, and
  that a rebuilt or newly adopted channel is out of the holder's reach rests on
  the replacement handshake's own freshness. Four CryptoVerif games check
  selected steps of the argument, under the interfaces their README names: the
  rekey input at both endpoints of an exchange on each route, with a perfectly
  correct ML-KEM and an injective transcript hash, and on the X25519 route with
  a Gap-DH interface for a group of prime order and curve inputs only; the
  admission key and the channel instance identifier; and the origin of the two
  messages. One ProVerif model keeps the four cases apart as structural checks
  in its ideal symbolic setting, with the Channel's root taken as given.
  The bounded TLA+ model in `formal/temporal/` checks the order of attempts,
  limits on work and resends, and the timers and scheduling rules for the
  Driver and one local Link, including the Link's identity check. It abstracts
  the cryptography and leaves key secrecy and refinement from Go outside its
  scope. The computational argument is for a classical adversary.
- Driver and Link are not mechanically refined from the Go implementation.
  Their executable tests, simulations and symbolic models are supporting
  evidence, not a proof of code equivalence.
- Full or unbounded Link convergence is not proved. A bounded TLA+ abstraction
  checks the offer/answer/echo/ready/confirmation core for two endpoints under
  no message loss, weak fairness for each endpoint's starts and timeouts, weak
  fairness for each message and progress-sensitive deadline premises, and
  needs no fairness of expiry; SPEC section 18 also rests the complete Link on
  executable tests. Unbounded complete-Link convergence with a Go refinement
  is open; the bounded result is a conditional model of that core.
  No availability result is claimed for an adversarial or permanently failing
  network.
- The argument does not constitute an external audit of the construction or
  implementation.
- The statement result assumes the exact evolving-PRG and selected-XMSS
  interfaces stated in `statement.tex`; it does not derive them from concrete
  SHA-256. It also assumes that a deployment implements SSTATE across every
  durable copy. It supplies signature positions, not trusted time, replay
  policy, threshold control or transaction semantics.

## Building

The canonical build uses Tectonic 0.17.0:

```sh
cd formal/computational
make clean
make
sha256sum -c SHA256SUMS
```

`make` refuses another Tectonic version. The Makefile is itself a
prerequisite of `ake.pdf`, so a change to a build setting such as
`SOURCE_DATE_EPOCH` rebuilds the note. The Makefile fixes
`SOURCE_DATE_EPOCH`, so two builds of the same sources with that version are
byte-identical, and the expected PDF digest is recorded in `SHA256SUMS`. Generated TeX intermediates are ignored; `ake.pdf` is
committed for readers who do not have a TeX toolchain.

On a system without `sha256sum`, verify the manifest with:

```sh
shasum -a 256 -c SHA256SUMS
```

## Evidence rules

- The TeX and bibliography files are the sole source of the argument. The PDF
  is derived.
- Every change to a canonical build input requires rebuilding `ake.pdf` and
  updating `SHA256SUMS` in the same commit.
- `SHA256SUMS` lists `Makefile`, `references.bib`, every `.tex` file and
  `ake.pdf`. CI rejects a changed or unlisted build input, rebuilds `ake.pdf`
  with Tectonic 0.17.0 and requires the rebuilt bytes to match `SHA256SUMS`.
- Release evidence additionally identifies the final source archive,
  `SPEC.md`, the core KAT, `formal/proverif/MODEL-SHA256SUMS`,
  `formal/cryptoverif/SHA256SUMS` and `formal/temporal/SHA256SUMS`; those
  release-specific values are not embedded in the archive or PDF they
  identify.
