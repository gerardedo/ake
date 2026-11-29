----------------------------- MODULE StatementState -----------------------------
EXTENDS Integers, FiniteSets, TLC

CONSTANTS Op0, Op1

ASSUME Op0 # Op1

Ops == {Op0, Op1}
NoReceipt == -1
MaxIndex == 2
Phases == {"empty", "staged", "active", "retired"}

VARIABLES phase, localIndex, nextIndex, receipts, useCount, tombstone,
          originLive, recoveredActivated

vars == <<phase, localIndex, nextIndex, receipts, useCount, tombstone,
          originLive, recoveredActivated>>

NoReceipts == [op \in Ops |-> NoReceipt]
NoUses == [i \in 0..(MaxIndex - 1) |-> 0]

Init ==
  /\ phase = "empty"
  /\ localIndex = NoReceipt
  /\ nextIndex = NoReceipt
  /\ receipts = NoReceipts
  /\ useCount = NoUses
  /\ tombstone = FALSE
  /\ originLive = FALSE
  /\ recoveredActivated = FALSE

TypeOK ==
  /\ phase \in Phases
  /\ localIndex \in {NoReceipt} \cup 0..MaxIndex
  /\ nextIndex \in {NoReceipt} \cup 0..MaxIndex
  /\ receipts \in [Ops -> {NoReceipt} \cup 0..(MaxIndex - 1)]
  /\ useCount \in [0..(MaxIndex - 1) -> 0..2]
  /\ tombstone \in BOOLEAN
  /\ originLive \in BOOLEAN
  /\ recoveredActivated \in BOOLEAN

Prepare ==
  /\ phase = "empty"
  /\ ~tombstone
  /\ localIndex = NoReceipt
  /\ localIndex' = 0
  /\ originLive' = TRUE
  /\ UNCHANGED <<phase, nextIndex, receipts, useCount, tombstone,
                  recoveredActivated>>

Stage ==
  /\ phase = "empty"
  /\ ~tombstone
  /\ originLive
  /\ localIndex = 0
  /\ phase' = "staged"
  /\ nextIndex' = 0
  /\ UNCHANGED <<localIndex, receipts, useCount, tombstone, originLive,
                  recoveredActivated>>

StageRetry ==
  /\ phase \in {"staged", "active"}
  /\ ~tombstone
  /\ UNCHANGED vars

EraseLocal ==
  /\ phase = "staged"
  /\ originLive
  /\ localIndex = 0
  /\ localIndex' = NoReceipt
  /\ UNCHANGED <<phase, nextIndex, receipts, useCount, tombstone,
                  originLive, recoveredActivated>>

Activate ==
  /\ phase = "staged"
  /\ originLive
  /\ localIndex = NoReceipt
  /\ phase' = "active"
  /\ originLive' = FALSE
  /\ UNCHANGED <<localIndex, nextIndex, receipts, useCount, tombstone,
                  recoveredActivated>>

ActivateRetry ==
  /\ phase = "active"
  /\ ~tombstone
  /\ UNCHANGED vars

Sign(op) ==
  /\ phase = "active"
  /\ ~tombstone
  /\ receipts[op] = NoReceipt
  /\ nextIndex \in 0..(MaxIndex - 1)
  /\ receipts' = [receipts EXCEPT ![op] = nextIndex]
  /\ useCount' = [useCount EXCEPT ![nextIndex] = @ + 1]
  /\ nextIndex' = nextIndex + 1
  /\ UNCHANGED <<phase, localIndex, tombstone, originLive,
                  recoveredActivated>>

Retry(op) ==
  /\ phase = "active"
  /\ receipts[op] # NoReceipt
  /\ UNCHANGED vars

Conflict(op) ==
  /\ phase = "active"
  /\ receipts[op] # NoReceipt
  /\ UNCHANGED vars

LoseOriginOwnership ==
  /\ phase = "staged"
  /\ originLive
  /\ originLive' = FALSE
  /\ UNCHANGED <<phase, localIndex, nextIndex, receipts, useCount, tombstone,
                  recoveredActivated>>

OriginDiscard ==
  /\ phase \in {"empty", "staged"}
  /\ originLive
  /\ phase' = "retired"
  /\ localIndex' = NoReceipt
  /\ nextIndex' = NoReceipt
  /\ receipts' = NoReceipts
  /\ tombstone' = TRUE
  /\ originLive' = FALSE
  /\ UNCHANGED <<useCount, recoveredActivated>>

\* A recovery worker can destroy and tombstone the durable staged copy, but
\* it cannot erase period zero from a suspended originator's address space.
\* The tombstone, rather than that unreachable erasure, is the safety fence.
RecoveryDiscard ==
  /\ phase = "staged"
  /\ ~originLive
  /\ phase' = "retired"
  /\ nextIndex' = NoReceipt
  /\ receipts' = NoReceipts
  /\ tombstone' = TRUE
  /\ UNCHANGED <<localIndex, useCount, originLive, recoveredActivated>>

Retire ==
  /\ phase = "active"
  /\ phase' = "retired"
  /\ localIndex' = NoReceipt
  /\ nextIndex' = NoReceipt
  /\ receipts' = NoReceipts
  /\ tombstone' = TRUE
  /\ originLive' = FALSE
  /\ UNCHANGED <<useCount, recoveredActivated>>

RetiredRetry ==
  /\ phase = "retired"
  /\ tombstone
  /\ UNCHANGED vars

SafeNext ==
  Prepare \/ Stage \/ StageRetry \/ EraseLocal \/ Activate \/ ActivateRetry \/
  LoseOriginOwnership \/ OriginDiscard \/ RecoveryDiscard \/ Retire \/ RetiredRetry \/
  (\E op \in Ops : Sign(op) \/ Retry(op) \/ Conflict(op))

SafeSpec == Init /\ [][SafeNext]_vars

SingleUse == \A i \in 0..(MaxIndex - 1) : useCount[i] <= 1

ActiveHasNoLocalCopy == phase = "active" => localIndex = NoReceipt

TombstonePermanent ==
  tombstone =>
    /\ phase = "retired"
    /\ nextIndex = NoReceipt
    /\ receipts = NoReceipts
    /\ ~originLive

ReceiptsFollowCommittedUses ==
  \A op \in Ops :
    receipts[op] # NoReceipt =>
      /\ receipts[op] < nextIndex
      /\ useCount[receipts[op]] = 1

NoRecoveredActivation == ~recoveredActivated

\* Control: a recovery worker activates an orphan after ownership was lost,
\* while a suspended publisher may still hold period zero. This is the
\* transition the backend contract forbids.
BadRecoverActivate ==
  /\ phase = "staged"
  /\ ~originLive
  /\ localIndex = 0
  /\ phase' = "active"
  /\ recoveredActivated' = TRUE
  /\ UNCHANGED <<localIndex, nextIndex, receipts, useCount, tombstone,
                  originLive>>

RecoveryControlSpec == Init /\ [][SafeNext \/ BadRecoverActivate]_vars

\* Control: a snapshot restores an already-used active state. The ghost
\* useCount remains, so the next transaction exposes the duplicate leaf.
RestoreOldState ==
  /\ phase = "active"
  /\ nextIndex > 0
  /\ nextIndex' = 0
  /\ receipts' = NoReceipts
  /\ UNCHANGED <<phase, localIndex, useCount, tombstone, originLive,
                  recoveredActivated>>

RollbackControlSpec == Init /\ [][SafeNext \/ RestoreOldState]_vars

=============================================================================
