# Bounded temporal-model results

The bounded model, its premises and its limitations are described in
[README.md](README.md). The checked source set is identified by the manifest
digest below; a commit cannot contain its own hash, so the manifest rather
than a commit id ties these results to the source bytes.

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

The image digest records the environment without making the evidence depend
on a host name.

## Exhaustive configurations

Both reliable convergence configurations completed without an error. They
established `CoreTypeOK`, `NoStableSplit`, `NoTerminalUnstable`,
`NamesSuffice` and `EventuallyStable`, and `fresh.cfg` also `NoSplitAtAll`
and `NoTimeoutEnabled`:

```text
fresh.cfg: 313 states generated, 157 distinct states found, 0 states left on queue.
split.cfg: 345 states generated, 172 distinct states found, 0 states left on queue.
```

Two safety configurations explored the same reachable graphs with a history
variable and established `TypeOK`, `NoStableSplit`, `NoTerminalUnstable`,
`NamesSuffice` and `StablePersists`:

```text
fresh-persistence.cfg: 313 states generated, 157 distinct states found, 0 states left on queue.
split-persistence.cfg: 345 states generated, 172 distinct states found, 0 states left on queue.
```

The safety configuration with message loss and guarded expiry established
`TypeOK`, `NoStableSplit`, `NoCrossedAdoption`, `NoTerminalUnstable` and
`StablePersists` over its whole reachable graph, and the one with message
loss and unguarded expiry and timeout established `TypeOK`,
`NoStableSplit`, `NoTerminalUnstable` and `StablePersists` over its whole
reachable graph:

```text
loss-safety.cfg: 59517 states generated, 9947 distinct states found, 0 states left on queue.
lossy-safety.cfg: 606601 states generated, 68015 distinct states found, 0 states left on queue.
```

`check.sh` requires each of these six lines exactly.

## Statement-state configuration

The statement-state safety configuration completed without an error and
established `TypeOK`, `SingleUse`, `ActiveHasNoLocalCopy`,
`TombstonePermanent`, `ReceiptsFollowCommittedUses` and
`NoRecoveredActivation`. Its reachable graph includes recovery tombstoning a
staged backend record while a suspended originator still holds period zero;
the tombstone fences that otherwise-unreachable local copy from activation:

```text
statement-safety.cfg: 51 states generated, 15 distinct states found, 0 states left on queue.
```

The recovery control permits independent activation while a suspended
originator may retain period zero. TLC violated `NoRecoveredActivation` at the
recorded graph size. The rollback control restores index zero after its first
use and violated `SingleUse`:

```text
statement-recovery-control.cfg: NoRecoveredActivation violated; 16 states generated, 10 distinct states found, 3 states left on queue.
statement-rollback-control.cfg: SingleUse violated; 50 states generated, 18 distinct states found, 3 states left on queue.
```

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

Where TLC stops in a control depends on when it checks liveness, so no
control's state count is recorded or asserted.

These are bounded results under the exact premises in the model. The two
safety configurations with loss hold among the behaviours their names admit,
since `NamesSuffice` does not hold there. None of the results is an unbounded
proof of all Link rules or a refinement proof of the Go code.

## Manifest

`SHA256SUMS` lists both model modules, all thirteen configurations, the scope
README and `check.sh`. Its SHA-256 is:

```text
71d4f98896103eb7ef7ed7d103e356e80fa5acbab6355d54e831f2748e2a5a60
```

The checker verified that manifest before running TLC.

## Reproducing

With the pinned TLA+ tools jar:

```sh
TLA2TOOLS_JAR=/path/to/tla2tools.jar ./check.sh
```
