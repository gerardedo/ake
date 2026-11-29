# Bounded temporal models

This directory contains two bounded TLA+ models: the Link adoption core and
the authoritative state machine for forward-secure statement signatures.

## Statement-state model

`StatementState.tla` models one statement key with two operation identifiers
and two signing positions. Its safe specification covers preparing and staging
period zero, erasing the originating copy before activation, an exact Stage or
Activate retry, one fenced index/receipt transition per new operation, exact
operation retries that do not advance the index, conflicting requests that do
not change state, originating and recovery discard, retirement tombstones, and
terminal cleanup. Recovery discard leaves a suspended originator's local
period-zero copy intact: a different process cannot erase it, and safety rests
on the durable tombstone preventing activation and signing.

The safety configuration establishes type safety, one committed use per
position, absence of an active period-zero copy, tombstone fencing, and
consistency between recorded receipt indices and committed uses. It models
receipt identifiers and indices, not the receipt bytes or request digests, so
it does not prove that a storage implementation returns the exact committed
byte string.
It omits Discard on an active key after an ambiguous Activate. The Go
provisioning tests exercise that path and the invalidation of its receipts.

Two controls define the boundaries. The recovery control permits an
independent worker to activate a staged key after the originator lost
ownership while a suspended copy may still retain period zero; it violates
`NoRecoveredActivation`. The rollback control restores index zero after use
and violates `SingleUse`. These are model controls, not traces of the Go
implementation. The model does not prove database linearizability, physical
erasure, process-crash recovery or a refinement from `StatementBackend`.

## Link model

`LinkConvergence.tla` is a bounded TLA+ model of the new-channel adoption
core of `record.Link`. It complements the cryptographic and symbolic models:
it checks state safety and conditional convergence, not cryptography.

The model has two endpoints, ordered as the lower identity `L` and higher
identity `H`, and four channel-token names, two owned by each endpoint. It
represents the offer, answer, echo, ready and explicit confirmation path; the
lower-identity choice of SPEC section 13 rule 7; adoption; an endpoint giving
up a confirmation that did not complete, which clears its channel and sends
it seeking again; and attempt and candidate expiry, including the lower
endpoint destroying its candidate when its answered attempt dies. `fresh.cfg`
begins with no channel. `split.cfg` begins with the endpoints on different
unconfirmed channels.

## Token names

A token stands for one attempt's channel. `Start` may take any name of its
endpoint that no endpoint variable (`current`, `attempt`, `candidate`,
`confirming`) and no queued message holds (`Referenced`). This is name reuse
inside a finite model. The Link, likewise, compares a tag only with the tags
it holds: it refuses a handshake whose tag is all zero or equal to a held one
(SPEC section 13). The reuse is sound because every guard compares a token
only by equality with a value that one of those variables or a queued
message holds. A name that none of them holds is therefore indistinguishable
from one never used, so each behaviour of the model is a renaming of a
behaviour in which every attempt has a fresh token. In the reliable
configurations `NamesSuffice` also holds: whenever an endpoint may start, one
of its two names is free. There, the number of attempts in a behaviour is
therefore not bounded, and every behaviour with fresh tokens has a
counterpart in the model. The configurations with loss or unguarded expiry
are bounded by their names, as the section on properties says.

## Premises

`FairSpec` is the specification of the convergence configurations. It
assumes:

- weak fairness for `Start(e, c)` for each endpoint `e` and each name `c`,
  and for each endpoint's `Timeout`; no fairness for `ExpireAttempt` or
  `ExpireCandidate`;
- weak fairness for `DeliverOne(m)` for each individual message `m`: a
  message that stays in the network is eventually delivered or, once it is
  no longer applicable, discarded as stale;
- `Reliable = TRUE`: no message is lost; and
- `GuardedExpiry = TRUE`: an attempt or candidate does not expire while any
  queued message bears its token, even one that is no longer applicable, and
  a confirmation does not time out while its matching ready or matching
  confirm is queued.

The last premise gives delivery before a deadline a deliberately strong
abstract form. It abstracts all relevant one-way trips inside their
deadlines; it does not derive that timing premise from SPEC section 13's
numeric bounds. Weak fairness of delivery eventually removes every queued
message, so the postponement is not permanent. The network is a set and a
name returns only once nothing holds it, so replays and duplicates cannot be
expressed; the model relies for that on the implementation's handshake
digests, one-time consumption and replay checks.

The premises are sufficient; `FairSpec` needs neither strong fairness nor
fairness of either expiry. Relaxing any one of them admits a behaviour that
never converges. Without fairness of `Start` the model may stay in its
initial state, and from `split.cfg`'s start so may it without fairness of
`Timeout`; those behaviours stutter rather than cycle. Four controls each
relax one group of premises and keep the rest, and TLC must find a cycle
that never reaches a stable state:

- `weak-fairness.cfg` (`WeakSpec`) replaces all fairness, of starts, of
  timeouts and of each message, by weak fairness of the whole next-state
  relation;
- `delivery-fairness.cfg` (`DeliverySpec`) replaces per-message fairness by
  weak fairness of delivery as a whole;
- `expiry.cfg` (`ExpirySpec`) keeps reliable, fair delivery and sets
  `GuardedExpiry = FALSE`, which removes the expiry and timeout guards; and
- `loss.cfg` (`LossSpec`) keeps guarded expiry, sets `Reliable = FALSE` and
  requires only that each queued message eventually leaves the network,
  delivered or lost. The model sends each message once, so its cycle is the
  loss of every offer, not fair loss under resends.

Each control but `weak-fairness.cfg` also assumes weak fairness of both
expiries (`ExpiryFairness`), so that no control's cycle rests on an attempt
or candidate that never expires.

## Properties

The exhaustive configurations check:

- `CoreTypeOK` for the convergence runs and `TypeOK` for the tracked safety
  runs;
- `NoStableSplit`: two incompatible current channels are never both outside
  confirmation;
- `NoSplitAtAll` and `NoTimeoutEnabled` in `fresh.cfg`: from a fresh start
  the two endpoints never hold different current channels, and no
  confirmation timeout is ever enabled;
- `NoTerminalUnstable`: a state in which no step is enabled is stable;
- `NoCrossedAdoption` in `loss-safety.cfg`: neither endpoint holds a channel
  the other started;
- `NamesSuffice` in the four reliable configurations;
- `EventuallyStable` in `fresh.cfg` and `split.cfg`: the endpoints
  eventually hold the same confirmed channel; and
- `StablePersists` in the safety configurations, which track with a history
  variable whether stability has occurred: after that state has occurred, the
  endpoints retain it.

`StablePersists` holds because adoption clears the endpoint's attempt and
candidate and a stable pair has no confirmation open, so every message
queued at a stable pair is stale and no modeled step but discarding or
losing a message is enabled there. The model has none of the Link's inputs
after adoption: a probe started by a record with an unknown tag, hints,
`Rebuild`, a Driver that requires a rebuild, the abandoned record and rekey.
Each of those can, by design, take a Link out of a stable pair.

`loss-safety.cfg` explores the safety specification with message loss and
guarded expiry. `TypeOK`, `NoStableSplit`, `NoCrossedAdoption`,
`NoTerminalUnstable` and `StablePersists` hold over its whole reachable
graph. `lossy-safety.cfg` explores it with message loss and unguarded expiry
and timeout together. `TypeOK`, `NoStableSplit`, `NoTerminalUnstable` and
`StablePersists` hold over its whole reachable graph, which contains split
states that the reliable configurations never reach.

`NamesSuffice` holds in neither. Stale messages or the peer's state can hold
both of an endpoint's names while it seeks, and its next start waits until
one is released; in `lossy-safety.cfg` three names per endpoint do not
suffice either. These safety results therefore hold among the behaviours
their names admit: those in which no endpoint needs a further token while
its names are held.

Under the reliable premises a confirmation times out only from `split.cfg`'s
initial state: from a fresh start the endpoints never hold different
channels and no timeout is enabled. Recovery from a failed confirmation is
therefore exercised by convergence only from that constructed state, and by
safety also in `loss-safety.cfg` and `lossy-safety.cfg`.

Without loss and under guarded expiry the lower endpoint's answered attempt
never expires while it holds a candidate, so the rule that destroys the
candidate acts only in `expiry.cfg`, `loss.cfg`, `loss-safety.cfg` and
`lossy-safety.cfg`. If the lower endpoint kept its candidate instead,
`NoCrossedAdoption` would fail in `loss-safety.cfg`.

## Omissions

This is not a model of all fifteen Link rules. In particular it abstracts
away numeric time, jitter and backoff; Link request identifiers, Driver
application counts and their exhaustion; resends of the handshake, the echo and
the confirmation echo (each message is sent once, and no loss stands for one
copy arriving within its deadline); the refusal of a handshake for
mismatched Link options, which ends an attempt before its answer;
confirmation failure while another
local attempt remains pending; the abandoned record and the peer's reaction
to it (rules 8 and 10), so an endpoint whose peer gave up a confirmation
stays up until the peer's next handshake reaches it; the responder's
separate fresh-nonce echo and its independent delay or reordering, which the
model collapses into the ready/confirm exchange; delayed offers after the
sender's attempt has ended; multiple simultaneous receiver candidates (the
model makes an offer deliverable only while its sender's attempt remains
live and the receiver has no candidate); probes and hints; `Rebuild` and a
Driver that requires a rebuild; replay-window and `MaxSkip` accounting;
candidate and held-handshake resource caps; rekey; overdue rule 15;
cryptographic failure probabilities; and the Go implementation. It has two
endpoints and is not a refinement proof. The ProVerif Link models cover
structural adoption and crossing properties, the CryptoVerif models cover
selected key and record games, and the Go tests and hostile scheduler cover
the implementation's larger state space.

## Reproducing

The recorded run uses TLA+ tools 1.7.3 (`TLC2 Version 2.18 of 20 March 2023`,
revision `3ea3222`) under Java 21, with one TLC worker and fingerprint
polynomial 0 (`-fp 0`). Set
`TLA2TOOLS_JAR` to the pinned `tla2tools.jar`, then run:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh
```

One worker is deliberate: liveness evidence should not depend on parallel
temporal checking, and the fixed polynomial makes each control print the same
counterexample on every run. `check.sh` verifies the source manifest and the
tool digest. It requires each of the six exhaustive Link configurations and
the exhaustive statement-safety configuration to prove every checked property
and to report exactly the state counts recorded in `RESULTS.md`, and each
Link control to fail with a temporal-property counterexample that ends in a
cycle (`Back to state`). It requires the two statement controls to violate
their named invariants at their recorded state counts. It asserts no count for
a Link liveness control, because where TLC stops there depends on when it
checks liveness.

TLC runs with `-deadlock`, which turns off its deadlock report. A stable pair
with an empty network has no enabled step, so without the flag TLC stops at
the first such state and reports a deadlock. `NoTerminalUnstable` checks the
remaining case: no state without an enabled step is unstable.
