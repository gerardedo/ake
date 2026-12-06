# Bounded temporal-model results

[README.md](README.md) describes the bounded models, their premises and their
limitations. The manifest digest below identifies the sources of this run.

## Tool and environment

The run used TLA+ tools 1.7.3. TLC identified itself as:

```text
TLC2 Version 2.18 of 20 March 2023 (rev: 3ea3222)
```

The checked `tla2tools.jar` had SHA-256:

```text
ae7a33bbe99e5a3783c28d826d20e0028fc87f5a8cc8f9520afab00eabbc0bb1
```

It ran with one worker, `-deadlock` and `-fp 0` under Eclipse Temurin OpenJDK
21.0.13.1+2 in the `eclipse-temurin:21-jre` Linux x86-64 image whose content
digest was:

```text
sha256:4a2ba00e587a149f39b98bf24f1bb674f21de1b5619947e274938b7afa2a697e
```

For the in-band configurations the JVM used a 2 GiB maximum heap and two
visible processors. TLC used `-lncheck final -seed 1` for these runs.

## Exhaustive configurations

Both reliable convergence configurations completed without an error. They
established `CoreTypeOK`, `NoStableSplit`, `NoTerminalUnstable`,
`NamesSuffice` and `EventuallyStable`, and `fresh.cfg` also `NoSplitAtAll`
and `NoTimeoutEnabled`:

| Configuration | Generated | Distinct | Queued |
|---|---:|---:|---:|
| `fresh.cfg` | 313 | 157 | 0 |
| `split.cfg` | 345 | 172 | 0 |

Two safety configurations explored the same reachable graphs with a history
variable and established `TypeOK`, `NoStableSplit`, `NoTerminalUnstable`,
`NamesSuffice` and `StablePersists`:

| Configuration | Generated | Distinct | Queued |
|---|---:|---:|---:|
| `fresh-persistence.cfg` | 313 | 157 | 0 |
| `split-persistence.cfg` | 345 | 172 | 0 |

The safety configuration with message loss and guarded expiry established
`TypeOK`, `NoStableSplit`, `NoCrossedAdoption`, `NoTerminalUnstable` and
`StablePersists` over its whole reachable graph, and the one with message
loss and unguarded expiry and timeout established `TypeOK`,
`NoStableSplit`, `NoTerminalUnstable` and `StablePersists` over its whole
reachable graph:

| Configuration | Generated | Distinct | Queued |
|---|---:|---:|---:|
| `loss-safety.cfg` | 59517 | 9947 | 0 |
| `lossy-safety.cfg` | 606601 | 68015 | 0 |

`check.sh` requires all three counts for each of these six graphs.

## Statement-state configuration

The statement-state safety configuration completed without an error and
established `TypeOK`, `SingleUse`, `ActiveHasNoLocalCopy`,
`TombstonePermanent`, `ReceiptsFollowCommittedUses` and
`NoRecoveredActivation`. Its reachable graph includes recovery tombstoning a
staged backend record while a suspended originator still holds period zero;
the tombstone fences that otherwise-unreachable local copy from activation:

| Configuration | Generated | Distinct | Queued |
|---|---:|---:|---:|
| `statement-safety.cfg` | 51 | 15 | 0 |

The recovery control permits independent activation while a suspended
originator may retain period zero. TLC violated `NoRecoveredActivation` at the
recorded graph size. The rollback control restores index zero after its first
use and violated `SingleUse`:

| Configuration | Generated | Distinct | Queued |
|---|---:|---:|---:|
| `statement-recovery-control.cfg` | 16 | 10 | 3 |
| `statement-rollback-control.cfg` | 50 | 18 | 3 |

The receipt abstraction records operation-to-index mappings, not receipt bytes
or request digests. These results do not prove a concrete backend or the Go
implementation.

## Link controls

Each control relaxes one group of the premises of `FairSpec` and keeps the
rest; each but `weak-fairness.cfg` also adds `ExpiryFairness`. TLC reported
`Error: Temporal properties were violated.` for each, with a counterexample
that ends in a cycle (`Back to state`) in which neither endpoint is ever
stable:

- `weak-fairness.cfg`, weak fairness of the whole next-state relation in
  place of all fairness: `L`'s echo for `H`'s candidate stays queued while
  `H` repeatedly starts an attempt, `L` answers it and ignores `H`'s echo
  because its own answered attempt is live, and `H`'s attempt and `L`'s
  candidate expire.
- `delivery-fairness.cfg`, weak fairness of delivery as a whole in place of
  per-message fairness: the same counterexample as `weak-fairness.cfg`, so
  that cycle satisfies every premise of `FairSpec` but per-message fairness.
- `expiry.cfg`, expiry and timeout without their guards: both endpoints
  start, each attempt expires with its offer queued, the stale offers are
  discarded, and no offer is ever delivered.
- `loss.cfg`, message loss with each message required only to be delivered
  or lost: both endpoints start, every offer is lost, and each attempt then
  expires once no queued message bears its token.

TLC can check liveness while the graph is growing. The checker requires the
cycle for each of these four controls and leaves their graph sizes unpinned.

These are bounded results under the exact premises in the model. The two
safety configurations with loss hold among the behaviours their names admit,
since `NamesSuffice` does not hold there. None of the results is an unbounded
proof of all Link rules or a refinement proof of the Go code.

## In-band configurations

The 24 exhaustive runs finished with exit 0 and an empty queue. All 98
controls reached their selected violation. Each name below takes the prefix
`inband-` and suffix `.cfg` to give the configuration file. N/E/V bound
lifetime attempts, epochs and answer generations. A bounds local adoptions.
The resend interval r and rekey timeout T are in ticks.

The wire normally retains all captured frames. The progress runs with
`VIEW ReplayView` keep the endpoint and scheduler state, the truth of
confirmation evidence, and captured frames with a possible consumer. An
offer can outlast an abort. Monotone attempt and epoch numbers, unique answer
generations and terminal retirement prevent a discarded capture from
becoming relevant again. The distinct counts for these runs use that view.
The handoff run retains the full archive because a retained channel can
still open a record.

The configuration selects the constants, fairness, properties, constraints
and view. Work and send histories require `Observe = TRUE`. The elapsed
ages, outcome log, published answer and request output remain observable
with either setting. The SPEC line references in the scope text identify
the file with SHA-256

```text
28952919827cde9754eeb2c7d94e8c249d332f476ef67bea4305cd6ce2015327
```

### Exhaustive graphs

Depth counts the initial state as one. Elapsed time is in seconds.

| Configuration | N/E/V | r/T | A | Generated | Distinct | Depth | s |
|---|---|---|---:|---:|---:|---:|---:|
| candidate-expiry | 1/1/1 | 1/2 | 0 | 1211 | 301 | 15 | 0 |
| forged-rollover | 2/2/1 | 1/2 | 0 | 2438318 | 139650 | 31 | 16 |
| handoff | 1/1/1 | 1/2 | 1 | 314089 | 28158 | 20 | 2 |
| joined | 1/1/1 | 1/2 | 0 | 81129 | 10659 | 19 | 1 |
| kept | 2/2/1 | 1/2 | 9 | 6886 | 210 | 12 | 0 |
| link | 2/2/1 | 1/2 | 1 | 50448 | 3672 | 15 | 1 |
| link-ratio | 2/2/1 | 1/16 | 0 | 127204 | 12620 | 30 | 2 |
| mixed-aborts | 3/1/1 | 1/2 | 0 | 68 | 27 | 16 | 0 |
| mixed-owned | 3/1/1 | 1/2 | 0 | 19672 | 3406 | 36 | 0 |
| mixed-reset | 5/1/1 | 1/2 | 0 | 116 | 44 | 22 | 0 |
| progress | 3/1/1 | 1/2 | 0 | 74923 | 14364 | 35 | 10 |
| progress-hostile | 3/1/1 | 1/2 | 0 | 2584775 | 160982 | 41 | 146 |
| progress-owned | 4/1/1 | 1/2 | 0 | 370921 | 66984 | 45 | 68 |
| progress-two-epochs | 2/2/1 | 1/2 | 0 | 19745 | 4394 | 25 | 1 |
| rates | 1/1/1 | 2/3 | 0 | 917931 | 87042 | 21 | 6 |
| ratio | 1/1/1 | 1/16 | 0 | 714262 | 90530 | 30 | 5 |
| receive-abort | 4/1/1 | 1/2 | 0 | 116183 | 20696 | 43 | 2 |
| recover | 1/1/1 | 1/2 | 0 | 130 | 86 | 15 | 0 |
| regenerated | 1/1/2 | 1/2 | 0 | 6741 | 1755 | 20 | 0 |
| sign-owned | 1/1/2 | 1/2 | 0 | 6436 | 1683 | 20 | 0 |
| sign-standalone | 1/1/2 | 1/2 | 0 | 6741 | 1755 | 20 | 0 |
| spec-literal-fallback | 2/2/1 | 1/16 | 0 | 123204 | 12220 | 38 | 0 |
| third-owned | 4/1/1 | 1/2 | 0 | 4273 | 710 | 27 | 0 |
| wire | 2/2/1 | 1/2 | 0 | 44694 | 11805 | 25 | 1 |

### Control graphs

Exit 12 identifies an invariant violation. Exit 13 identifies an action or
temporal violation. For temporal violations TLC gives the search depth in the
final empty-queue progress line. A counterexample can be shorter than the
depth reached by the search.

| Control | Generated | Distinct | Queued | Depth | s | Exit |
|---|---:|---:|---:|---:|---:|---:|
| neg-abort-charge | 41 | 18 | 8 | 6 | 0 | 13 |
| neg-abort-gap | 41 | 18 | 8 | 6 | 0 | 13 |
| neg-admission | 9 | 5 | 3 | 2 | 0 | 12 |
| neg-age-clock | 889 | 142 | 76 | 5 | 0 | 12 |
| neg-age-seek | 337 | 65 | 39 | 4 | 0 | 12 |
| neg-answer-charge | 1799 | 580 | 189 | 12 | 0 | 12 |
| neg-answer-resend | 29 | 13 | 0 | 11 | 0 | 13 |
| neg-answer-reset | 77 | 31 | 14 | 6 | 0 | 12 |
| neg-armed-fallback | 3324 | 525 | 200 | 9 | 0 | 13 |
| neg-ask-fair | 50448 | 3672 | 0 | 15 | 1 | 13 |
| neg-attempt-order | 4048 | 1207 | 376 | 14 | 0 | 13 |
| neg-attempt-state | 1072 | 365 | 140 | 10 | 0 | 12 |
| neg-attempt-timeout | 113 | 46 | 19 | 7 | 0 | 13 |
| neg-busy-high | 3068 | 526 | 220 | 8 | 0 | 12 |
| neg-cache-clock | 958 | 153 | 96 | 6 | 0 | 13 |
| neg-cache-timeout | 122 | 53 | 24 | 7 | 0 | 13 |
| neg-cached-bytes | 122 | 53 | 24 | 7 | 0 | 12 |
| neg-candidate-fair | 1211 | 301 | 0 | 15 | 0 | 13 |
| neg-clock-fair | 74923 | 14364 | 0 | 35 | 2 | 13 |
| neg-confirm-resend | 29 | 13 | 0 | 11 | 0 | 13 |
| neg-delivery-fair | 835 | 518 | 0 | 20 | 0 | 13 |
| neg-early-expiry | 35 | 3 | 0 | 3 | 0 | 12 |
| neg-early-high | 1871 | 266 | 128 | 6 | 0 | 12 |
| neg-encapsulation | 55 | 18 | 9 | 5 | 0 | 12 |
| neg-epoch | 582 | 223 | 102 | 9 | 0 | 12 |
| neg-epoch-window | 383786 | 24894 | 7593 | 17 | 2 | 12 |
| neg-eviction | 3040 | 130 | 36 | 10 | 0 | 12 |
| neg-expire-commit | 16745 | 4876 | 1135 | 18 | 0 | 13 |
| neg-expiry | 68 | 5 | 1 | 4 | 0 | 12 |
| neg-failed-charge | 39 | 18 | 9 | 5 | 0 | 12 |
| neg-failure-charge | 1301 | 204 | 126 | 6 | 0 | 12 |
| neg-fallback-rearm | 5341 | 873 | 346 | 9 | 0 | 13 |
| neg-follow-fair | 74923 | 14364 | 0 | 35 | 3 | 13 |
| neg-follow-reset | 1193 | 425 | 174 | 11 | 0 | 13 |
| neg-follow-timeout | 1060 | 356 | 134 | 10 | 0 | 13 |
| neg-forge-enc-gate | 355 | 62 | 39 | 5 | 0 | 12 |
| neg-genuine-budget | 8184 | 1189 | 699 | 8 | 0 | 12 |
| neg-handshake-gap | 11 | 5 | 0 | 5 | 0 | 13 |
| neg-identity-fair | 50448 | 3672 | 0 | 15 | 0 | 13 |
| neg-issue-output | 337 | 65 | 39 | 4 | 0 | 12 |
| neg-kept-control | 58 | 5 | 2 | 3 | 0 | 12 |
| neg-kept-expires | 8330 | 254 | 0 | 13 | 0 | 13 |
| neg-kept-opener | 37355 | 5639 | 2402 | 10 | 0 | 13 |
| neg-kept-seal | 38 | 5 | 2 | 3 | 0 | 12 |
| neg-late-low | 39 | 19 | 15 | 2 | 0 | 12 |
| neg-late-owned | 233 | 93 | 41 | 8 | 0 | 13 |
| neg-late-send | 233 | 93 | 41 | 8 | 0 | 13 |
| neg-mixed-abort | 51 | 24 | 3 | 14 | 0 | 13 |
| neg-mixed-reset | 35 | 17 | 3 | 12 | 0 | 13 |
| neg-ninth | 3040 | 130 | 36 | 10 | 0 | 12 |
| neg-offer-resend | 16 | 7 | 0 | 7 | 0 | 13 |
| neg-offer-reset | 10 | 6 | 2 | 4 | 0 | 12 |
| neg-old-answer | 2067 | 607 | 190 | 12 | 0 | 12 |
| neg-open-i-resend | 29 | 14 | 0 | 13 | 0 | 13 |
| neg-open-i-reset | 1031 | 341 | 127 | 10 | 0 | 12 |
| neg-open-r-reset | 1070 | 364 | 140 | 10 | 0 | 12 |
| neg-opener-resend | 31 | 16 | 0 | 15 | 0 | 13 |
| neg-owned-handshake-seek | 2015 | 448 | 83 | 14 | 0 | 13 |
| neg-owned-reset | 3300 | 563 | 17 | 18 | 0 | 13 |
| neg-owned-stop | 3300 | 563 | 17 | 18 | 0 | 13 |
| neg-previous-tag | 44142 | 3380 | 1224 | 12 | 0 | 12 |
| neg-receive-tick | 1686 | 397 | 100 | 10 | 0 | 13 |
| neg-renew | 11422 | 2398 | 1001 | 10 | 0 | 13 |
| neg-repeat-answer-reset | 246 | 100 | 46 | 8 | 0 | 12 |
| neg-repeat-i-reset | 43 | 19 | 8 | 6 | 0 | 12 |
| neg-repeat-open-r-reset | 2315 | 728 | 199 | 12 | 0 | 12 |
| neg-repeat-reply-reset | 1042 | 346 | 129 | 10 | 0 | 12 |
| neg-reply-check | 139 | 59 | 27 | 7 | 0 | 12 |
| neg-reply-resend | 25 | 12 | 0 | 12 | 0 | 13 |
| neg-reply-reset | 287 | 118 | 57 | 8 | 0 | 12 |
| neg-request | 337 | 65 | 39 | 4 | 0 | 12 |
| neg-resend-spacing | 10 | 6 | 2 | 4 | 0 | 12 |
| neg-reservation-discard | 6368 | 1664 | 0 | 20 | 0 | 13 |
| neg-reset-aborts | 7315 | 2243 | 661 | 16 | 0 | 13 |
| neg-responder-first | 287 | 118 | 57 | 8 | 0 | 12 |
| neg-retire-fair | 74923 | 14364 | 0 | 35 | 3 | 13 |
| neg-retired-state | 8 | 7 | 5 | 2 | 0 | 12 |
| neg-retry-fair | 74923 | 14364 | 0 | 35 | 3 | 13 |
| neg-seal-age | 890 | 143 | 77 | 5 | 0 | 12 |
| neg-short-attempt | 7 | 3 | 0 | 3 | 0 | 12 |
| neg-short-candidate | 35 | 16 | 8 | 5 | 0 | 12 |
| neg-short-stage-reset | 6684 | 1038 | 621 | 8 | 0 | 12 |
| neg-signature | 5 | 4 | 2 | 2 | 0 | 12 |
| neg-signature-budget | 1439 | 204 | 126 | 6 | 0 | 12 |
| neg-sliding-window | 3711 | 514 | 313 | 7 | 0 | 12 |
| neg-stage-once | 139 | 59 | 27 | 7 | 0 | 12 |
| neg-stage-reset | 204 | 83 | 36 | 8 | 0 | 12 |
| neg-start-fair | 74923 | 14364 | 0 | 35 | 3 | 13 |
| neg-third-abort | 1037 | 287 | 74 | 12 | 0 | 13 |
| neg-third-request | 3300 | 563 | 17 | 18 | 0 | 13 |
| neg-timely-delivery | 1892 | 704 | 0 | 17 | 0 | 13 |
| neg-timer-fair | 74923 | 14364 | 0 | 35 | 3 | 13 |
| neg-unusable | 82 | 28 | 20 | 3 | 0 | 13 |
| neg-withheld-cache | 515 | 175 | 81 | 9 | 0 | 13 |
| neg-withheld-expiry | 6741 | 1755 | 0 | 20 | 0 | 13 |
| neg-witness-fourth-completion | 86880 | 18745 | 4068 | 28 | 1 | 12 |
| neg-witness-fourth-supersession | 112247 | 23694 | 4782 | 29 | 1 | 13 |
| neg-witness-pending-start | 2947 | 680 | 155 | 12 | 0 | 13 |

### Counterexamples by exhaustive configuration

Each group uses the constants of its named exhaustive configuration apart
from its fault selector. Each bullet names the single violated check. The six
resend controls constrain the lost original. The fourth-attempt witnesses
use the safety specification to find a finite prefix. The three
`neg-witness-` configurations use the ordinary transition rules.

#### candidate-expiry

- `neg-candidate-fair` (`CandidateProgress`). I exhausts its number budget and
  an expired unnamed candidate stays at R.

#### forged-rollover

- `neg-epoch-window` (`SignatureBound`). Clearing I's operational failure queue
  at activation permits five failures within r across two epochs.
- `neg-previous-tag` (`Authenticates`). After a failure under admission epoch
  zero, the endpoint advances to epoch one and verifies another forgery with
  the previous tag epoch.

#### handoff

- `neg-kept-opener` (`KeptSilent`). The replaced responder consumes the peer's
  matching opener and adds an R opener to the wire.
- `neg-retired-state` (`RetiredState`). The old initiator remains usable in
  idle after one-sided adoption.
- `neg-unusable` (`UnusableDestroyed`). Adoption retains an old Driver after
  its local failure.

#### joined

- `neg-renew` (`Renewal`). R completes while its local key age remains
  positive.

#### kept

- `neg-early-expiry` (`KeptDuration`). A retained channel disappears on the
  first elapsed tick with T = 2.
- `neg-eviction` (`KeptEviction`). On replacement nine the queue evicts the
  wrong prior entry.
- `neg-expiry` (`KeptLive`). The retained queue still contains an entry with
  zero remaining lifetime.
- `neg-kept-control` (`KeptOnlyReceives`). A control frame on a replaced
  channel reaches the Driver.
- `neg-kept-expires` (`KeptExpires`). A channel remains in the queue
  indefinitely after its countdown reaches zero.
- `neg-kept-seal` (`KeptOnlyReceives`). An application seal on a replaced
  channel returns a send.
- `neg-ninth` (`KeptBound`). Nine consecutive replacements leave nine channels
  retained.

#### link

- `neg-age-clock` (`SealPolicy`). The operational age stays at zero as the
  independent sealing lifetime expires. Seal still sends.
- `neg-age-seek` (`AgeSeek`). The current key reaches its age limit without
  adding the age reason.
- `neg-ask-fair` (`SeekServiced`). An age seek remains continuously eligible
  without a standing request.
- `neg-early-high` (`IdentitySchedule`). H seeks at the lower endpoint's
  deadline, one tick before H's own first alarm.
- `neg-identity-fair` (`IdentityServiced`). A due local identity alarm stays
  armed indefinitely.
- `neg-issue-output` (`RequestPolicy`). The age reason makes a first request
  eligible. Suppressing Issue's output leaves no enabled issuing step.
- `neg-late-low` (`FirstAlarm`). Adoption arms L one tick later than its
  configured identity interval.
- `neg-request` (`RequestPolicy`). An age seek with no own work or standing
  request has no enabled request output.
- `neg-seal-age` (`SealPolicy`). A seal succeeds at equality with the key-age
  limit.

#### link-ratio

- `neg-busy-high` (`IdentitySchedule`). At the first H check a peer candidate
  is present. The mutation adds an identity seek.
- `neg-fallback-rearm` (`FallbackRearmed`). H leaves the held alarm with zero
  retry delay when the last peer candidate disappears.

#### mixed-aborts

- `neg-handshake-gap` (`Schedule`). A handshake abort imposes a three-tick
  in-band retry wait where no such wait existed.
- `neg-mixed-abort` (`Escalation`). The final handshake abort in
  handshake/in-band/handshake is omitted from the counter. Three actual aborts
  leave the Driver idle with count two.

#### mixed-owned

- `neg-owned-handshake-seek` (`LinkEscalation`). After handshake, in-band and
  handshake aborts the Driver resets its count to zero. Suppressing the
  handshake notification leaves the Link without an abort reason or request.

#### mixed-reset

- `neg-mixed-reset` (`Escalation`). After two aborts a handshake completes. The
  control retains the count of two.

#### progress

- `neg-abort-charge` (`Escalation`). The outcome log records an abort while the
  Driver counter remains zero.
- `neg-clock-fair` (`InitiatorProgress`). A pending attempt has time remaining
  while elapsed-clock service stops.
- `neg-follow-fair` (`InitiatorProgress`). I remains in follow at deadline zero
  with no service of its rebuild.
- `neg-retire-fair` (`CommitmentProgress`). I is down and R indefinitely
  retains a commitment with no external lifecycle service.
- `neg-retry-fair` (`CommitmentProgress`). I retains counted traffic after
  abort but never starts another attempt. R holds an earlier commitment.
- `neg-start-fair` (`DueOutcome`). I observes due traffic and remains due
  indefinitely before issuing an offer.
- `neg-third-abort` (`Escalation`). The standalone Driver enters rebuild on its
  second logged abort.
- `neg-timer-fair` (`InitiatorProgress`). A pre-activation attempt remains
  pending at deadline zero without abort service.

#### progress-owned

- `neg-witness-fourth-completion` (`NoFourthCompletion`). After three owned
  aborts, both endpoints install attempt four and I returns to idle.
- `neg-witness-fourth-supersession` (`NoFourthSupersession`). After three owned
  aborts, R changes its live commitment from attempt three directly to attempt
  four.

#### rates

- `neg-admission` (`Authenticates`). A tag from a different admission epoch
  reaches signature verification.
- `neg-cache-clock` (`AnswerClock`). Signing consumes one tick. R incorrectly
  starts a full two-tick cache wait at return, although the original call has
  only one tick of spacing left.
- `neg-failure-charge` (`SignatureBound`). Five failed verifications are
  observed while the operational queue omits the append.
- `neg-forge-enc-gate` (`VerificationAdmission`). R verifies a tag-valid
  forgery while a recent encapsulation still occupies the work window.
- `neg-genuine-budget` (`VerificationAdmission`). R starts a genuine answer
  operation after four failed verifications in the current window.
- `neg-short-stage-reset` (`ResendBound`). Staging arms a one-tick wait. I
  repeats its confirmation one tick later while the original is still inside
  the two-tick send window.
- `neg-signature-budget` (`SignatureBound`). The gate permits a fifth invalid
  signature in the same window.
- `neg-signature` (`Authenticates`). A failed peer signature changes the
  responder candidate.
- `neg-sliding-window` (`SignatureBound`). Four new failures are admitted while
  an earlier failure is still inside the two-tick window.

#### receive-abort

- `neg-receive-tick` (`LinkEscalation`). The third Receive abort sets the seek
  with no standing request. The next local Tick consumes the pending flag
  without issuing.
- `neg-witness-pending-start` (`NoPendingStart`). An opened record starts
  attempt four while the third-abort request remains pending and unissued.

#### recover

- `neg-answer-resend` (`LossRecovered`). The selected original answer is lost.
  A repeated offer cannot obtain the cached bytes and I aborts.
- `neg-confirm-resend` (`LossRecovered`). The selected confirmation is lost.
  Its phase-specific resend is disabled and I aborts.
- `neg-delivery-fair` (`LossRecovered`). The queued answer frame is lost before
  its receiver uses it. Time advances and the attempt fails to complete.
- `neg-offer-resend` (`LossRecovered`). The selected original offer is lost.
  The offer phase cannot retransmit and I aborts.
- `neg-open-i-resend` (`LossRecovered`). I's original new-epoch opener is lost
  and the follow phase cannot retransmit it. I rebuilds.
- `neg-opener-resend` (`LossRecovered`). R's original opener is lost. The
  duplicate I opener draws no R repeat before follow timeout.
- `neg-reply-resend` (`LossRecovered`). The original reply is lost. A repeated
  confirmation cannot draw the committed reply and I aborts.
- `neg-timely-delivery` (`LossRecovered`). Time overtakes receive service in
  the follow phase. I reaches its follow timeout and reports a rebuild.

#### regenerated

- `neg-old-answer` (`CommitmentEvidence`). A delayed confirmation naming
  generation one commits generation two of the same offer.
- `neg-stage-once` (`CompletionOnce`). A replayed answer stages the
  already-staged offer a second time.

#### sign-owned

- `neg-late-owned` (`LateAnswer`). The owned responder installs the expired
  operation's candidate.
- `neg-reservation-discard` (`ReservationReleased`). With discard disabled, R
  can stutter with an expired nonempty reservation while the signer stays
  outstanding.

#### sign-standalone

- `neg-late-send` (`LateAnswer`). The standalone responder publishes the answer
  after expiry service marked its operation late.
- `neg-withheld-cache` (`LateAnswer`). A repeated offer elicits an answer for
  the late-installed, withheld candidate.
- `neg-withheld-expiry` (`WithheldExpires`). A withheld candidate remains in
  its slot indefinitely when candidate-expiry service is removed.

#### spec-literal-fallback

- `neg-armed-fallback` (`SpecLiteralFallback`). H loses its last candidate one
  tick before the check. With rearming confined to a held check, H seeks at the
  original deadline with 15 ticks left.

#### third-owned

- `neg-owned-reset` (`Escalation`). The owned third abort leaves the
  operational count at three after the escalation.
- `neg-owned-stop` (`Escalation`). The owned Driver becomes terminal at the
  third abort.
- `neg-third-request` (`LinkEscalation`). The owned third abort clears the
  count but leaves the abort reason out of the Link seek.

#### wire

- `neg-abort-gap` (`Schedule`). An in-band abort leaves zero retry delay.
- `neg-answer-charge` (`EncapsulationBound`). A delayed first offer starts an
  uncharged encapsulation. A second offer can incur another in the same
  interval.
- `neg-answer-reset` (`ResendBound`). The original answer and its cached repeat
  appear at the same clock stamp.
- `neg-attempt-order` (`CandidateOrder`). A replayed lower-numbered offer
  replaces the held candidate for attempt two with attempt one.
- `neg-attempt-state` (`AttemptState`). I returns to idle after completion
  while its settled attempt number still lags.
- `neg-attempt-timeout` (`Schedule`). Staging the answer increases the
  remaining pre-activation time to T.
- `neg-cache-timeout` (`Schedule`). A cached repeat increases the remaining
  unnamed-candidate lifetime.
- `neg-cached-bytes` (`CachedAnswer`). A repeated offer draws a generation-zero
  token in place of the published generation-one answer.
- `neg-encapsulation` (`EncapsulationBound`). R admits a second encapsulation
  while the previous charge is still in the independent history.
- `neg-epoch` (`Agreement`). R installs epoch two on the opener for epoch one
  while I's activation history records epoch one.
- `neg-expire-commit` (`CommitmentPersists`). Unnamed-candidate expiry also
  clears the older live commitment without follow or supersession.
- `neg-failed-charge` (`EncapsulationBound`). A post-encapsulation failure
  omits the cooldown and a second operation encapsulates before r.
- `neg-follow-reset` (`Escalation`). I activates with the old attempt deadline
  already exhausted, then rebuilds before T since activation.
- `neg-follow-timeout` (`Escalation`). I reports a follow timeout with a tick
  still remaining.
- `neg-offer-reset` (`ResendBound`). An offer is retransmitted at its original
  timestamp.
- `neg-open-i-reset` (`ResendBound`). The first I opener and its repeat fall in
  the same interval.
- `neg-open-r-reset` (`ResendBound`). A duplicate I opener draws an R opener in
  the same interval as R's first opener.
- `neg-repeat-answer-reset` (`ResendBound`). Two cached answers follow each
  other within r after a cached resend omits its reset.
- `neg-repeat-i-reset` (`ResendBound`). Two repeats of the initiator's offer
  occur in one resend interval.
- `neg-repeat-open-r-reset` (`ResendBound`). Two replayed I openers draw two R
  opener repeats in one interval.
- `neg-repeat-reply-reset` (`ResendBound`). Replayed confirmations draw two
  reply repeats in one interval.
- `neg-reply-check` (`Authorized`). An unmatched reply activates I without the
  required responder vote.
- `neg-reply-reset` (`ResendBound`). The first committed reply and a repeated
  reply are emitted within r.
- `neg-resend-spacing` (`ResendBound`). An offer repeat follows its first send
  without an intervening tick.
- `neg-reset-aborts` (`Schedule`). An in-band completion following a prior
  abort leaves the old abort count in place.
- `neg-responder-first` (`Authorized`). R activates while I is still waiting
  for its reply.
- `neg-short-attempt` (`AttemptLifetime`). Starting the offer arms one tick of
  pre-activation time at age zero. T is two.
- `neg-short-candidate` (`CandidateLifetime`). An immediate signer return
  installs a candidate aged zero with one tick of lifetime for T = 2.
- `neg-stage-reset` (`ResendBound`). The omitted confirmation reset allows a
  first confirmation and a repeat in the same tick.

## Manifest

`SHA256SUMS` lists the four TLA+ modules, all 135 configurations, the scope
README and `check.sh`. The SHA-256 of that manifest is

```text
91eb17e5b0bdee9ad3b86895faea0ff9f2048f153e6f0be31d21d096430a5def
```

The checker verified that manifest before running TLC.

## Reproducing

With the pinned TLA+ tools jar:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh
```
