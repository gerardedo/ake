# Assurance map

This document maps the evidence that supports the security claims and
qualifications in [SPEC.md section
17](SPEC.md#17-security-claims-and-qualifications) and the statement-signature
claims in [section 20](SPEC.md#20-forward-secure-statement-signatures). It introduces no protocol
claim of its own. The specification is normative; the material below has
narrower, complementary roles.

## Computational argument

The [conditional computational argument](formal/computational/README.md) uses
reduction-style games, explicit state premises and refinement reasoning for
the handshake, Session leaves, record Channel, rekey, Driver, Link and
forward-secure statement-signature layers.
It gives parameterized bounds under the assumptions named in the manuscript. For nX honest X25519 generations, the implementation’s bounded retry of an all-zero raw draw can change an event probability by at most nX × 2^-256 under independent uniform draws. A two-experiment advantage can incur that term twice.

The hybrid identity has independent ML-DSA-87, Ed25519 and X25519 keys. The suite combines four X25519 contributions and one ML-KEM-1024 shared secret with HKDF-SHA384. The signature is ake’s unregistered instantiation of RFC 10073, with its own domain label. The concrete post-quantum confidentiality argument assumes two specific truncated SHA-384 compression maps for the actual inner and outer Extract blocks. Neither the model checks nor the handwritten reduction establishes that premise for SHA-384. Authentication, transcript identity and partnership use signed content, including the full ML-KEM encapsulation key. The signed-content reduction allows multiple randomized witnesses.

It analyzes the construction and byte layouts described by `SPEC.md`; it is
not a mechanized proof and does not prove that the Go implementation refines
the model. Its TeX sources are canonical and its PDF is a derived, committed
rendering. The reproducible PDF has SHA-256
`6c38244271d6105915ab391c3b3f6ea345731597db15674b045a6812a34fc831`.
Its source-and-PDF manifest has SHA-256
`dc8308bb357e78d4667937ab042c1c274c6ec03ef7acaa3036109f3a3045972f`.

## Mechanized computational games

The [CryptoVerif games](formal/cryptoverif/README.md) prove selected steps
of the core handshake, Session records, record ratchet, rekey, Link
derivations and a selected statement-signature period in the computational
model. They include signed-content origin
and injective one-time consumption separately through ML-DSA and Ed25519;
mixed Session/Envelope origin through their shared take; first-record secrecy
on the post-quantum route and one fixed classical route; a selected
derived-key confidentiality path through modular DPRF-1/DPRF-2/EXPAND steps,
a repeated-query real/ideal derivation of the aggregate core-KDF interface
from those steps, and a bounded bridge from those exact KDF steps through the
ML-KEM transcript, directional key and first-record AEAD path; first-record
and reply confirmation; accepted `DH4` forward secrecy; either-input rekey
privacy; a bounded three-step CHAIN game; rekey-confirmation origin; later
core-Session record privacy and origin; and selected post-quantum
restored-Link and salt-trial privacy and same-salt-origin games. A
fixed-point equivalence preserves repeated roots in an exact `(C2, Info)`
table, and a direct consumer checks that interface before the selected Link
game compares its base with one shared replacement across an
initiator and two restored receivers of an exact replay. Each holder permits
one deterministic chosen-salt observation. The game exposes the real tag
prefix and refusal sibling and permits one off-family Session-root reveal for
the same ciphertext and chaining value at a different transcript. A separate
witness checks a schedule containing both replay takes and the off-family
derivation. A second bounded leaf game with no selected-family reveal oracle
adds a reusable pre-take image, an unavailable post-take image, the initiator's
final claim and explicit successful-admission predicates. Its score exposes the
Boolean bookkeeping decision as another output but does not gate or zero the
bit-secrecy advantage.
Its reachability, lifecycle and predicate companions check that prescribed
fork and bookkeeping; they do not provide a reveal-aware masked secrecy
reduction.
The statement game checks one-time
selected-period statement origin after disclosure of the next evolving state.
CryptoVerif derives each bound from the interfaces the game names.
[RESULTS.md](formal/cryptoverif/RESULTS.md) records the proved queries, the
bounds the run printed and the exact source manifest. CryptoVerif 2.13 ran
28 source games in 46 configurations and proved 76 query instances. The
checker rejected 131 proof or model mutations and three complete-clause
mutations. The checked source manifest has SHA-256
`739527b29f66efc16e33da0959ac9ec111345027d771522cd36fb30d50a0becc`.

The two rekey-route games, confirmation-origin game, restored-Link game and
salt-trial game use one 48-byte PRK per hidden uniform 32-byte root. The
note derives the one-point Extract interface from the fixed inner SHA-384
compression on the padded root and the same fixed outer compression as
the handshake. An Extract equivalence uses the same real and ideal oracle
bodies in its producer and consumers. Its bound counts the independent roots
and the reduction time at each application. Subsequent expansion has a
separate charge. Equal salt trials under a Link base share
one child root. The record test suite pins the intermediate digest and the
PRK for the root whose bytes run from 0 through 31. The replay and
restored-fork games stop at abstract observations of the Link base; the
chaining-value KDF equivalence and its direct consumer start from a uniform
secret. None of those games applies the 32-byte-root Extract interface.

Each game mechanizes one selected step of a result or boundary of the note.
None sums the routes or models the one-time-prekey store, physical erasure,
Envelope secrecy and confirmation, the Channel state machine, Driver, the
complete Link transition system or the Go implementation. Some interfaces
are stronger than the note's premises, and the games' README names each. The
games do not check the note's handwritten proofs.

## Bounded temporal models

The [TLA+ models](formal/temporal/README.md) include a bounded abstraction of
Link convergence between two endpoints. Each has two channel-token names,
which it may take again once no endpoint state and no queued message holds
them; in the reliable configurations two names are checked to suffice for
every start, so the number of attempts is not bounded there. Under no
message loss, weak fairness for each endpoint's start under each name and
for each endpoint's confirmation timeout, no fairness for expiry, weak
fairness for each individual message, and a progress-sensitive abstraction
that keeps an attempt or candidate from expiring while any queued protocol
message bears its token and a confirmation from timing out while its
matching ready or confirm is queued, TLC establishes type safety, absence of
a stable split and eventual common-channel stability from both fresh and
initially split states. No later modeled message disturbs that stability,
because adoption clears every attempt and candidate.

The premises are sufficient, and relaxing any one of them admits a behaviour
that never converges. Four controls each relax one group of those premises
and keep the rest: weak fairness of the whole step relation in place of all
fairness, weak fairness of delivery as a whole in place of per-message
fairness, expiry and timeout without the progress guards, and message loss
with each message required only to be delivered or lost. Each but the first
also assumes fairness of expiry, and each gives a cycle that never
converges. With loss, and with loss and unguarded expiry and timeout
together, the model reaches no stable split among the behaviours its two
names admit.

The abstraction covers offer, answer, echo, ready, an explicit confirmation,
adoption, timeouts and expiry. It does not cover numeric timers and jitter,
resends, confirmation failure beside a pending local attempt, the abandoned
record, the Link's inputs after adoption (probes, hints, rebuilds, rekey),
backoff, every SPEC rule or a refinement from Go. It is evidence for the
convergence shape under its exact premises, not an availability theorem for
the complete Link.

Link request numbering and the Driver's whole-life seal and delivery counts
are outside this abstraction. The Go boundary tests exercise their final
representable values and exhaustion, including a rekey at the Driver limit.

The statement-state model covers one key, two operation identifiers and two
positions. It checks Stage--erase--Activate ordering, monotonic
operation-to-position receipts, single use, tombstones and cleanup. A recovery
control permits activation after ownership is lost while a suspended publisher
may retain period zero, and a rollback control restores a used position; each
violates its named invariant. It records receipt indices rather than receipt
bytes or request digests and is not a database or Go refinement proof.
It also omits the active-key Discard used when Activate committed and its
reply was lost. The Go provisioning tests exercise that recovery path.

## Symbolic models

The [ProVerif models](formal/proverif/README.md) exercise authentication,
secrecy, compromise and state-boundary claims against an active Dolev–Yao
attacker. The model guide identifies the bounded and structural checks and
the expected attacks. [RESULTS.md](formal/proverif/RESULTS.md) records the
result vectors and exact source manifest. The envelope-origin model permits chosen-ciphertext signing after disclosure of the sender’s encryption inputs and an attacker-selected signing seed. Separate reachability guards require signing and consumption under each of the two disclosures. Its correspondence binds the complete handshake commitment, both prekey identifiers, nonce, AAD and ciphertext. The secrecy and crossing models use the actual symbolic AEAD. The statement models add bounded certificate and old-position origin, joint successor-certificate and predecessor-signature origin under one fixed predecessor, and the expected single-use attack after state rollback. The symbolic models use one SHA-384 constructor for both envelope content hashes and other protocol hashing. ProVerif 2.05 matched all 336 planned outcomes across 28 models in typed and default untyped modes. RESULTS.md records the current vectors, source and replay-plan digests.

The models reason in their ideal symbolic setting. They do not supply concrete
probability bounds, timing behavior, Go memory behavior or a proof about the
compiled implementation. The core reply-confirmation model uses distinct AAD constants as well as distinct direction keys, so its reflection query does not isolate key separation for equal caller AAD.

## Byte conformance

Known-answer tests pin the handshake, Envelope, Session, record Channel,
Driver, Link and evolving XMSS derivations and encodings described in
`SPEC.md`. A separate
from-scratch Python implementation maintained by this project re-derives the
root KAT's classical operations and consumes its recorded ML-KEM values. The
record-vector generator and statement-XMSS generator use separate Python
derivations. The isolated
`conformance` module independently checks ML-DSA keys, component signatures and representative contexts with CIRCL, compares selected ML-KEM operations with CIRCL and checks
selected public-API refusals and concurrency behavior. It also reconstructs
the statement certificate, ordinary signature and successor authorization and
verifies the XMSS component with an independent RFC 8391 implementation.

This evidence detects byte-level divergence among the checked constructions.
It is not an external implementation or an independent security assessment.

## Executable tests

The Go suites cover behavior, malformed inputs, persistence, concurrency and
the race detector. Fuzz targets exercise parsers and state machines. The
FIPS-specific tests run selected APIs under Go's FIPS 140-only enforcement as
described in the pinned FIPS paragraphs. Erasure probes state exactly what
their compiler settings and scans can observe. Link and Delivery simulations
exercise seeded schedules, failures, reordering and restarts.

Tests establish behavior on the executions they run. Fuzzing and seeded search
find counterexamples but do not prove their absence. The project is not a
FIPS-validated cryptographic module, and successful FIPS-mode tests do not make
it one.

## Boundaries common to every layer

None of these layers provides:

- an external cryptographic assessment or security audit;
- a mechanized refinement from the Go implementation to any of the analyses;
- unconditional availability on a permanently failing or adversarial network;
- erasure stronger than the runtime, compiler, persistence and deployment
  premises stated by the relevant claim; or
- durable replay protection or rollback resistance that the application does
  not persist and enforce.

The open questions are of two distinct kinds. Mechanization gaps concern
connections and refinements between stated interfaces. The repeated-query
core-KDF game derives the aggregate boundary used by the post-quantum route
and selected restored-Link game from DPRF-1, DPRF-2, core expansion and
public-DH collision resistance. The bounded KDF bridge connects those exact
steps to one concrete post-quantum first-record path. CryptoVerif does not
import one source game as a lemma into another; the cross-game connection is
the exact key, input and output mapping at the aggregate boundary. A second
equivalence, at the chaining-value boundary, is proved and
applied with shared oracle bodies by the selected Link-base game.

The handwritten rollback experiment gives each restored life its own mutable
state, counts receiver opportunities across forks, and retains reveal history
across every alias. It sums fixed-family comparisons for the first route
still fresh at final designation. The note assumes the selected fixed-family
Link-base replacement; it does not derive it. It conditionally reduces each
fixed gap to two assumed
rollback-aware Session-root switches, two exporter PRF hops and an explicit
ideal-center freshness-mask coupling term. The switches and a general bound
for that coupling are protocol-level premises for the same terminal test; the
no-Restore theorems do not supply them.
A direct fixed-PQ argument gives a separate primitive-plus-mask bound when its
fork/reveal simulation and ideal-center mask coupling are available. The replay
game covers one bounded off-family root reveal. The restored-fork bit game has
no selected-family reveal oracle; its structural companions check Boolean
disclosure and alias bookkeeping for one
prescribed schedule. Extending the simulations to every permitted disclosure
and Link continuation remains open for the concrete PQ route and the four
classical routes. The random-oracle and concrete vector-compression classical
experiments have separate endpoints. Unbounded complete-Link convergence
with a Go refinement is open; the TLA+ result is a bounded model of the
offer/answer/echo/ready/confirmation core of two endpoints, conditional on
the fairness, delivery and deadline premises stated above.

Cryptographic research questions concern the premises themselves: component
security for the composite profile, the classical routes' random-oracle
model, SDH-X25519 including twist recognition, the alternative concrete
vector and secret-state compression premises, the layout-specific
DPRF-SHA384 premise and the fixed inner compression restriction on hidden
32-byte roots, the rollback-aware Session-root switches required by the
fixed-family Link-base replacement premise, and its unrestricted ideal-center
mask coupling. The note gives classical
ideal-cipher diagnostics for the last
two compression layouts; these are not concrete full-round SHA-384 or quantum
bounds. The record/Link inner message has 160 bytes and the handshake inner
message has 288 bytes.

## Recorded status

| Layer | Status identity |
|---|---|
| Computational argument | Technical note; exact manuscript inputs and PDF are pinned by [`formal/computational/SHA256SUMS`](formal/computational/SHA256SUMS) |
| Mechanized computational games | Recorded CryptoVerif results and tool identity in [`formal/cryptoverif/RESULTS.md`](formal/cryptoverif/RESULTS.md); exact source bytes in [`formal/cryptoverif/SHA256SUMS`](formal/cryptoverif/SHA256SUMS) |
| Bounded temporal models | Recorded TLC results and tool identity in [`formal/temporal/RESULTS.md`](formal/temporal/RESULTS.md); exact source bytes in [`formal/temporal/SHA256SUMS`](formal/temporal/SHA256SUMS) |
| Symbolic models | Recorded ProVerif vectors and executable digest in [`formal/proverif/RESULTS.md`](formal/proverif/RESULTS.md); exact source bytes in [`formal/proverif/MODEL-SHA256SUMS`](formal/proverif/MODEL-SHA256SUMS) |
| Byte conformance | Fixtures and generators are committed inputs; CI commands are in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| Go behavior | The release source archive supplies the source and test identity. CI configuration is in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |

The final release evidence is detached from the source archive and PDF. It
records the release identifier and SHA-256 digests of the final archive, PDF,
specification, core KAT, symbolic-model manifest, computational-game manifest
and temporal-model manifest.

## Reproducing the layers

Reproduce the symbolic results in both modes with ProVerif 2.05. The
replay driver checks the exact inputs and search settings against the
published plan digest. Its offline mode writes one TSV row per query and mode.

```sh
python3 -I formal/proverif/replay.py --check-plan > plan.tsv
python3 -I formal/proverif/replay.py
```

Run the CryptoVerif games with CryptoVerif 2.13, m4 and Python 3.8 or newer:

```sh
(cd formal/cryptoverif && CRYPTOVERIF=/path/to/cryptoverif ./check.sh)
```

Run the bounded temporal models with TLA+ tools 1.7.3:

```sh
(cd formal/temporal && TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh)
```

Build and verify the computational note with Tectonic 0.17.0:

```sh
(cd formal/computational && make clean && make && sha256sum -c SHA256SUMS)
```

Run the Go and conformance suites, including the Python cross-check:

```sh
AKE_CROSSCHECK=1 go test -count=1 -timeout 60m ./...
(cd conformance && go test -count=1 -timeout 60m ./...)
```

Regenerate the record vectors to standard output and compare them with the
committed fixture:

```sh
python3 -I record/testdata/generate.py | cmp - record/testdata/kat.json
```

The continuous integration workflow,
[`.github/workflows/ci.yml`](.github/workflows/ci.yml), runs the complete set
of checks, including the race detector, FIPS 140-only mode, a 32-bit target
and fuzzing. It checks the ProVerif replay plan and all three formal-model
source manifests against their recorded digests. It checks that the
computational note's manifest lists exactly its build inputs and PDF,
rebuilds the note and requires the rebuilt bytes to match that manifest, and
requires this map to record the current digests of the note, its manifest
and the CryptoVerif manifest and no other. Full proof runs are manual.
