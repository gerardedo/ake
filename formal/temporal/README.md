# Bounded temporal models

The bounded TLA+ models cover Link adoption, the authoritative state machine
for forward-secure statement signatures, and in-band rekeying on an
established Channel with Driver and local Link scheduling.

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

## In-band rekey model

`InbandRekey.tla` models a signed Channel and its Driver. `LinkPolicy.tla`
supplies the scheduling rules of one local Link. The 24 exhaustive
configurations check the ordinary transition rules. Of the 98 controls, 95
change a rule or service premise. Three use a deliberately false assertion
to exhibit a reachable state or step under the ordinary rules. Configuration
names in this section omit the `inband-` prefix and the `.cfg` suffix.
SPEC line numbers refer to the revision identified in RESULTS.md.

### Exchange, time and local state

The resend interval is r and the rekey timeout is T, both measured in ticks.

**Exchange.** One established Channel starts at epoch zero. I is its initiator
and R its responder. An offer names an epoch and a lifetime attempt number. An
answer also names a generation. Two answers to the same offer can therefore bind
different confirmations. R may hold an unnamed candidate beside a commitment. I
activates on a matching reply, R activates on I's first next-epoch record, and I
finishes on R's first such record. Activation logs and R's votes retain the
evidence for each transition. Token matching represents authenticated bytes,
instance and direction. SPEC lines 1208–1226, 1331–1415, 1502–1536,
1610–1740, 1753–1824 and 2220–2266.

**Wire.** Each send on the general wire may disappear before capture. The
archive is a set. Any captured frame can arrive repeatedly, in any order, even
during a later attempt. A cached answer needs a repeated offer, a reply needs a
confirmation, and a repeated R opener needs I's opener. The latter stands for a
qualifying replay or too-old refusal. Input drops with no state or output effect
stutter. A separate recovery experiment queues one packet at a time and chooses
which of the six originals to lose. SPEC lines 1549–1554, 1719–1788,
2134–2152, 2191–2208, 2220–2254 and 2366–2396.

**Time and work.** Both endpoints receive the same discrete elapsed ticks.
Countdowns saturate at zero and the event clock wraps, so the finite graph
admits arbitrarily many ticks. An incoming reply or signer return can win
between a deadline and its timer service. Operational countdowns enforce resend,
encapsulation and retry delays. When observations are enabled, each send,
encapsulation and failed verification also records its own event. At each tick,
the modulo-`r` clock removes entries whose slot is being reused. The remaining
entries cover the sliding interval (t − r, t], including all events at t. An
initial answer uses the time supplied to its Receive call. Its publication token
survives wire loss. SPEC lines 1715–1723, 1826–1857, 2112–2119,
2250–2266, 2366–2382 and 2405–2458.

**Verification and signing.** A forged eligible frame carries a symbolic
admission-key epoch and an invalid signature. Honest cached bytes bypass
verification. Failure queues belong to each endpoint. R also charges every
encapsulation that begins, including one whose operation fails. A busy R drops
offers, including cache repeats. An answer operation reserves next-epoch state
at the call. A timely finish publishes the answer. A standalone late finish can
install a withheld candidate if discard has yet to win the race. A Link-owned
late finish cancels installation. A discarded token can be empty while the
signer call is still outstanding. SPEC lines 1742–1788, 1869–1905,
1925–1929, 2389–2396, 2405–2421 and 2434–2474.

**Scheduler.** Due traffic represents either the time or the record-count
threshold. An in-band abort preserves counted traffic and imposes one full retry
interval. A handshake abort preserves any remaining interval. Completion of
either kind clears the streak and embargo. The mixed-kind experiments schedule
handshake, in-band, handshake. The completion case can continue for two more
attempts. A Receive-path key-draw or signing failure can consume an attempt
before its offer goes out. Follow timeout makes the Driver unusable. SPEC lines
1214–1221, 1715–1724, 2239–2254, 2328–2388, 2422–2433 and 3661–3680.

**Local Link.** One observer can be either endpoint and either identity rank. At
the lower rank L, the first check is one identity interval after local adoption.
At the higher rank H, the delay includes an extra quarter interval, rounded down
with a minimum of one tick. Own work and a nonempty peer candidate list are
presence bits. Seek reasons coalesce. A first request assumes elapsed backoff
and records its source, clock slot and reasons. In the Link-only runs a local
rekey completion is an external input. The joined runs renew the key age on the
actual exchange. A one-sided handoff can retain the old receiving transition for
a peer still on the wire. An adoption-time Driver failure supplies the unusable
branch. Nine usable adoptions exercise the retention cap. A common T and
monotone time order the deadlines, with adoption order breaking ties. SPEC lines
2567–2619, 2730–2735, 2775–2792, 2809–2863, 2985–2997 and 3681–3805.

### Timing, ownership and interleaving checks

1. **Identity fallback.** On the last unadopted departure at H, a held check
   rearms for T. An armed check keeps the later of its own deadline and the
   departure time plus T. A separate countdown starts on every last peer
   departure, including one after the alarm is due but before service.
   `SpecLiteralFallback` reads that countdown when H adds the identity seek
   reason. Repeated peer work can defer that seek again. `FirstAlarm` also
   checks that a later adoption deadline survives. `link` and `link-ratio` cover
   unrestricted work changes. The paired `spec-literal-fallback` and
   `neg-armed-fallback` focus on departure one tick before an armed check.
   Rearming only a held check lets H seek with 15 of 16 ticks left.
   `neg-fallback-rearm` covers the held case separately. SPEC lines 3681–3696.

2. **Reservation release.** `ReservationReleased` starts when a nonempty
   reservation reaches zero time remaining. In the signing runs, weak fairness
   of `ReservationTimer` is a premise. Its first step marks an overdue
   operation late. Its second discards a token still held. Under that premise
   the reservation clears even if the signer never returns. Go services expiry
   and discard in one Tick unless a later handshake candidate deadline delays
   discard until that deadline's Tick. The model separates the two steps so a
   standalone signer return can interleave with discard. Both `sign-owned` and
   `sign-standalone` check release. In `neg-reservation-discard` the disabled
   discard leaves an expired token held indefinitely. A standalone withheld
   candidate has its own `WithheldExpires` obligation. See SPEC lines
   2434–2458 and `record/driver.go`, lines 1585–1597 and 1647–1662.

3. **Candidate order, completion and cache time.** `CandidateOrder` compares
   both sides of any step that replaces one nonempty candidate with another. The
   runs with wire delivery and at least two attempts are `wire`,
   `forged-rollover`, `progress`, `progress-owned`, `progress-hostile` and
   `progress-two-epochs`. One-attempt runs cannot exercise that transition.
   `sign-standalone` also selects `CompletionOnce`. It admits two answer
   generations and checks that one offer enters the staged state only once.
   `rates` checks `AnswerClock` at r = 2, distinguishing an immediate return, a
   one-tick return and a fully elapsed resend interval. The matching controls
   are `neg-attempt-order`, `neg-stage-once` and `neg-cache-clock`. SPEC lines
   1715–1739, 1755–1764, 1779–1813, 2389–2396 and 2445–2446.

4. **Checks against the transition rules.** `LateAnswerStep` compares
   installation and suppression on late return with the ownership cases.
   `WithheldSilent` independently inspects the archive and send history.
   `UnusableDestroyed` checks the usability decision supplied to adoption.
   `KeptEviction` checks the specified queue update, including tie order. The
   relevant configurations are `sign-owned`, `sign-standalone`, `handoff` and
   `kept`. Controls include `neg-late-owned`, `neg-late-send`,
   `neg-withheld-cache`, `neg-unusable` and `neg-eviction`. Dispatch cases in
   `SealPolicy`, `ApiRouting` and `KeptOnlyReceives`, the busy branch of
   `IdentitySchedule`, and the assignment checks in `Schedule` also audit
   prescribed transitions. Independent observations include remaining key
   lifetime, the old channel ID, clock ages and actual request output. SPEC
   lines 1826–1857, 2366–2396, 2434–2458 and 3681–3754.

5. **Receive before the pending Tick.** A third abort in Receive can mark a
   request pending. While it waits, time can advance and an opened application
   record can start a due attempt. The fourth-attempt budget in `receive-abort`
   makes this interleaving reachable. With ordinary rules,
   `neg-witness-pending-start` reaches the fourth offer while the request is
   still pending. `LinkEscalation` checks issuance at the next local Tick when
   eligible. `neg-receive-tick` consumes the flag without issuing. SPEC lines
   2339–2352, 2422–2433, 3671–3680 and 3792–3805.

6. **Owned handshake third abort.** In `mixed-owned` the third logged abort
   comes from a handshake. The owned initiator resets its count, keeps its
   current channel usable and requests replacement alongside it when eligible.
   `Escalation` checks the Driver against the outcome log, and `LinkEscalation`
   checks the Link reason and actual request. `neg-owned-handshake-seek`
   suppresses just the handshake notification. The Driver resets, but the Link
   has neither reason nor request. SPEC lines 2377–2382, 2422–2433 and
   3671–3676.

7. **Pre-activation and candidate lifetimes.** One age starts at I's offer and
   spans staging. At R a second age starts when the answer call reserves its
   token. Installation carries that age into the candidate, including the time
   spent signing. All ages advance on elapsed ticks and saturate at T.
   `AttemptLifetime` and `CandidateLifetime` compare the operational countdowns
   with these ages and audit actual timeout abort, operation expiry and
   candidate expiry. Receive-time local failures, commitment, supersession and
   external retirement have separate causes. `wire`, `rates`, `candidate-expiry`
   and `ratio` select both checks. `neg-short-attempt` and `neg-short-candidate`
   shorten the respective countdown by one tick. `neg-attempt-timeout` and
   `neg-cache-timeout` exercise extension during staging and cache repeat. SPEC
   lines 2255–2266, 2366–2377, 2389–2396 and 2445–2455.

8. **Spacing across ticks.** The ten reset-deletion controls at r = 1 expose
   same-tick repeats. `neg-short-stage-reset` uses the `rates` bounds and arms
   the confirmation resend for one tick when r = 2. `ResendBound` detects a
   repeat one tick after the original, inside its two-tick send history. At r =
   1 that assignment is exactly the prescribed reset. SPEC lines 1719–1723,
   2220–2254 and 2366–2372.

### Safety and progress

- **Agreement and commitment.** `Agreement` compares the entire common
  activation history. I may lead by one epoch. `Authorized` checks the reply,
  R's recorded vote and I's prior activation when R follows.
  `CommitmentEvidence` requires a captured matching confirmation for each vote.
  `CommitmentPersists` permits a live, unactivated commitment to change only to
  a higher attempt. `wire` checks two attempts and two epochs. `regenerated`
  checks two generations of one offer. `progress-owned` and
  `progress-two-epochs` also select all four properties. SPEC lines 1333–1407,
  1504–1536, 1790–1824, 2231–2266 and 2308–2317.
- **Attempts and caching.** `TypeOK` bounds slots, numbers, counts and
  countdowns. `AttemptState` relates the pending and settled numbers, the next
  epoch and commitment provenance. `Schedule` checks deadline continuity,
  attempt order, retry gaps and success resets. `CachedAnswer` compares repeated
  bytes, represented by a token, with the original publication. `wire` and
  `regenerated` select all four. `mixed-aborts` and `mixed-reset` cover
  handshake scheduler cases. SPEC lines 1214–1221, 1507–1536, 1715–1739,
  1779–1813, 2255–2264, 2363–2396 and 2422–2433.
- **Work limits.** `ResendBound` checks repeats of each kind and token.
  `SignatureBound` permits four failed verifications per endpoint in r.
  `EncapsulationBound` permits one R encapsulation. `VerificationAdmission`
  audits verification against the independent histories. `Authenticates` checks
  admission-key epoch and preservation of exchange state on a failed signature.
  `rates` and `forged-rollover` inject forgeries and select all five. `wire`
  exercises send and encapsulation histories with genuine input. SPEC lines
  1742–1783, 1869–1905, 2220–2249, 2366–2372, 2389–2396 and
  2405–2421.
- **Escalation and requests.** `Escalation` compares the Driver count with the
  suffix of logged aborts since the last success. The third abort stops the
  standalone Driver. The owned Driver requests replacement and continues. A
  follow-timeout report requires T elapsed ticks since activation. `progress`,
  `progress-owned` and the mixed-kind runs check the counter. `third-owned`,
  `mixed-owned` and `receive-abort` check the third-abort branch of
  `LinkEscalation`. `joined` checks the follow-timeout branch. `RequestPolicy`
  reconstructs eligibility from reasons, own work and the outstanding request.
  It checks enabledness of an action that emits the expected request. `link` and
  `receive-abort` exercise it. SPEC lines 2239–2254, 2375–2382, 2422–2433,
  2818–2859, 3671–3680 and 3792–3805.
- **Identity and key age.** `FirstAlarm` measures from adoption.
  `IdentitySchedule` checks L's and H's timer decisions, including H's deferral
  for own work or a peer candidate. `FallbackRearmed` checks the full timeout
  after a hold. `IdentityServiced` and `SeekServiced` require a due alarm or
  eligible first request to receive service or cease being eligible. `link` and
  `link-ratio` exercise all five. `SealPolicy` checks the seal result against
  remaining key lifetime. Sealing stops at equality with `MaxKeyAge`. `AgeSeek`
  ties the seek reason to key age. `Renewal` checks that completion clears the
  age reason and resets age while preserving other reasons and identity timing.
  `joined` and `ratio` select all three. SPEC lines 2834–2859 and 3681–3730.
- **Kept channels.** `KeptBound`, `KeptLive`, `KeptDuration`, `KeptEviction` and
  `KeptExpires` check capacity, queue order, positive remaining lifetime,
  initial lifetime T, elapsed-time removal and eventual disappearance. `kept`
  fills eight slots and replaces a ninth channel. `KeptOnlyReceives` and
  `ApiRouting` check record, seal and control calls. `handoff` also selects
  `RetiredState`, `UnusableDestroyed` and `KeptSilent`. A kept transition may
  promote receiving keys. Consuming it preserves the captured frames and both
  activation logs. SPEC lines 2730–2735, 2809–2814, 3731–3754 and
  3792–3797.

`FairSpec` requires weak fairness for continuously enabled, state-changing
service actions. Elapsed time, start, timeout abort, follow timeout and retry
for retained traffic allow numbered obligations to settle under permanent wire
loss. Fresh traffic is optional. `DueOutcome` and `InitiatorProgress` check each
due ticket and each pending attempt in `progress`, `progress-owned`,
`progress-hostile` and `progress-two-epochs`. The two-epoch run checks
settlement across the first activation. The owned wire run allows four attempts.
Its two ordinary-rule witnesses reach fourth-attempt completion and supersession
of R's live commitment to attempt three. SPEC lines 1719–1739, 2239–2266,
2328–2396 and 2422–2433.

`CandidateProgress` and `CommitmentProgress` form `ResponderProgress`. A silent
initiator may leave R committed indefinitely. A higher commitment, authenticated
follow or external retirement can release it. The one-epoch progress runs allow
at least three attempts and assume fair external retirement after rebuild or
owned escalation. Candidate and operation expiry also have fair service in the
isolated expiry and signing runs. `candidate-expiry` checks an unnamed token
with the attempt budget exhausted. `WithheldExpires` checks the standalone
late-install case in `sign-standalone`. Fair discard of an outstanding
reservation is independent of both candidate expiry and signer return. Link
service assumes a fair pending Tick, identity check and eligible request. SPEC
lines 1790–1824, 2053–2056, 2255–2266, 2308–2317, 2389–2396,
2434–2458 and 3792–3805.

`recover` checks `LossRecovered` for six choices of a single lost original. It
assumes a successful answer operation, capture of retransmissions and fair
service of useful receive or resend work before time advances. Time can pass
while a resend interval runs. Each resend control restricts recovery to the
corresponding original loss and disables its recovery path. The delivery control
allows a queued packet to disappear. The timing control lets time overtake
useful work. SPEC lines 1719–1739, 2220–2266 and 2366–2396.

### Limits of the checks

- The endpoints and frame matching are ideal. Key values, attacker knowledge,
  secrecy, compromise, erasure, cryptographic byte encodings, parser behavior
  and refinement from the Go implementation are outside the model. SPEC lines
  1208–1226, 1404–1415, 1622–1711 and 1869–1905.
- Handshake rekeys supply scheduler events only. The mixed-kind schedules cover
  a handshake third abort under either ownership and a standalone handshake
  completion after two aborts. Other kind orderings and an owned mixed-kind
  completion reset are unverified. The elapsed-age deadline check covers in-band
  attempts. Handshake transcripts, preemption of an unactivated attempt, crossed
  candidates, saved unmatched confirmations and a later handshake candidate
  deadline that extends retention are outside the graph. SPEC lines 1502–1606,
  2180–2198, 2267–2293 and 2383–2404.
- R's expiry and discard can interleave with other steps. Observation of the
  deadline and service of the expired reservation depend on weakly fair timer
  service in the signing runs. The application calling Tick often enough is
  unverified. Release has no bound in elapsed ticks, and these runs omit the
  later handshake candidate deadline that can postpone it. Exact Go Tick
  atomicity, lock ordering, context cancellation, asynchronous responder signer
  failure while a reservation stays open, and initiator busy, verification and
  signing races are unverified. `FailedEnc` represents a synchronous failure
  after work. Initiator key draw and signing are atomic. Repeated due-time
  aborts while an initiator signer never returns, signer panic, process crashes
  and unsigned Drivers are outside scope. SPEC lines 1826–1867 and
  2405–2458.
- An opened application record is an abstract start opportunity. While a Receive
  request awaits Tick, the actions are elapsed time, due detection, successful
  Receive start, Receive-start failure and the pending Tick. This projection
  loses every in-band send and abstracts plaintext delivery, so it checks
  neither arbitrary packet handling in that interval nor concurrent calls or
  output queue ordering. Numeric traffic counts, idle wakeups, application
  bytes, sequence numbers, grace records, replay-window mechanics, payload
  validity and exact error values are unverified. One opener represents any
  first acceptable next-epoch record. `KeptSilent` cannot distinguish a
  duplicate already captured or an uncaptured send. SPEC lines 1331–1407,
  1549–1554, 2130–2152, 2220–2266, 2328–2355 and 2460–2474.
- Common monotone integer ticks and equal endpoint timeouts omit skew, backward
  time, dates before year one, overflow, disabled options, defaults and
  constructor validation. The joined and Link-policy legal-ratio runs use T =
  16r. Other legal ratios are unverified. Multi-tick send spacing uses r = 2
  with one attempt and one epoch in `rates`. Only the shortened confirmation
  reset has a cross-tick control. The ten reset deletions use r = 1. The model
  has no bound on wall-clock service latency. SPEC lines 2112–2119,
  2250–2254, 2328–2382 and 2567–2597.
- Attempt, epoch and generation budgets vary by configuration. Two answer
  generations occur with one attempt. There is no induction over unbounded
  executions with fresh attempts or epochs. Eventual completion under continuing
  loss and unconditional responder progress are unverified. The two-epoch run's
  two lifetime attempts can run out before a fresh three-abort streak could
  retire an orphan. SPEC lines 1214–1221, 1715–1724, 1803–1813 and
  2308–2317.
- One Link is observed at a time. Own work and a nonempty peer candidate list
  abstract individual handshakes and overlapping candidate lifetimes. The
  fallback property observes addition of the identity reason. A standing request
  may already cover several reasons. Application responses, backoff and jitter,
  probe handling, two-Link arbitration, simultaneous replacement and the new
  channel's wire exchange are unverified. One handoff carries an in-flight
  exchange. The capacity-eight run uses abstract adoptions. Unsigned-channel
  destruction and physical memory destruction are outside scope. SPEC lines
  2567–2597, 2775–2863, 2985–2997 and 3731–3805.

## Reproducing

The recorded run uses TLA+ tools 1.7.3 (`TLC2 Version 2.18 of 20 March 2023`,
revision `3ea3222`) under Java 21, with one TLC worker and fingerprint
polynomial 0 (`-fp 0`). Set
`TLA2TOOLS_JAR` to the pinned `tla2tools.jar`, then run:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh
```

Each graph uses one worker and fingerprint polynomial 0. The checker verifies
the source manifest, the tool digest and TLC's version banner. The six
exhaustive Link adoption configurations, the statement-state safety
configuration and the 24 exhaustive in-band configurations must finish with
exit 0, the recorded state counts and an empty queue.

Each Link adoption control must exit 13 with a temporal counterexample ending
in a cycle (`Back to state`). TLC can check liveness before exhausting the
graph, so the checker does not pin the counts for these four controls. Each
statement control must violate its named invariant at the recorded counts.

The in-band runs use `-lncheck final -seed 1`. Every control must select its
single recorded check and reach the recorded counts. The checker requires
exit 12 for an invariant, exit 13 for an action or temporal property, and the
corresponding diagnostic. TLC names the violated invariant or action property.
It gives a generic diagnostic for a temporal violation.

TLC runs with `-deadlock`, which allows a terminal state. In the Link
adoption model a stable pair with an empty network has no enabled step.
`NoTerminalUnstable` checks that every terminal state there is stable.
