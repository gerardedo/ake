--------------------------- MODULE LinkConvergence ---------------------------
EXTENDS FiniteSets, TLC

CONSTANTS L, H, NoChannel, CL0, CL1, CH0, CH1, Reliable, GuardedExpiry,
          InitialMode

ASSUME /\ L # H
       /\ NoChannel \notin {CL0, CL1, CH0, CH1}
       /\ Cardinality({CL0, CL1, CH0, CH1}) = 4
       /\ Reliable \in BOOLEAN
       /\ GuardedExpiry \in BOOLEAN
       /\ InitialMode \in {"fresh", "split"}

Endpoints == {L, H}
Channels == {CL0, CL1, CH0, CH1}
Kinds == {"offer", "answer", "echo", "ready", "confirm"}

Peer(e) == IF e = L THEN H ELSE L
Owner(c) == IF c \in {CL0, CL1} THEN L ELSE H

Msg(kind, from, to, channel) ==
  [kind |-> kind, from |-> from, to |-> to, channel |-> channel]

Message ==
  [kind : Kinds, from : Endpoints, to : Endpoints, channel : Channels]

VARIABLES current, seeking, attempt, answerOpen, candidate, confirming,
          network, stableSeen

coreVars == <<current, seeking, attempt, answerOpen, candidate, confirming,
              network>>
vars == <<current, seeking, attempt, answerOpen, candidate, confirming,
          network, stableSeen>>

NoneByEndpoint == [e \in Endpoints |-> NoChannel]
FalseByEndpoint == [e \in Endpoints |-> FALSE]

IsStable(currentState, confirmingState) ==
  /\ currentState[L] # NoChannel
  /\ currentState[L] = currentState[H]
  /\ confirmingState[L] = NoChannel
  /\ confirmingState[H] = NoChannel

CoreInit ==
  /\ current =
       IF InitialMode = "fresh"
       THEN NoneByEndpoint
       ELSE [e \in Endpoints |-> IF e = L THEN CL0 ELSE CH0]
  /\ seeking =
       IF InitialMode = "fresh"
       THEN [e \in Endpoints |-> TRUE]
       ELSE FalseByEndpoint
  /\ attempt = NoneByEndpoint
  /\ answerOpen = FalseByEndpoint
  /\ candidate = NoneByEndpoint
  /\ confirming =
       IF InitialMode = "fresh"
       THEN NoneByEndpoint
       ELSE [e \in Endpoints |-> IF e = L THEN CL0 ELSE CH0]
  /\ network = {}

Init ==
  /\ CoreInit
  /\ stableSeen = IsStable(current, confirming)

CoreTypeOK ==
  /\ current \in [Endpoints -> Channels \cup {NoChannel}]
  /\ seeking \in [Endpoints -> BOOLEAN]
  /\ attempt \in [Endpoints -> Channels \cup {NoChannel}]
  /\ answerOpen \in [Endpoints -> BOOLEAN]
  /\ candidate \in [Endpoints -> Channels \cup {NoChannel}]
  /\ confirming \in [Endpoints -> Channels \cup {NoChannel}]
  /\ network \subseteq Message
  /\ \A e \in Endpoints :
       attempt[e] # NoChannel => Owner(attempt[e]) = e
  /\ \A e \in Endpoints :
       candidate[e] # NoChannel => Owner(candidate[e]) = Peer(e)
  /\ \A e \in Endpoints :
       confirming[e] # NoChannel => current[e] = confirming[e]

TypeOK == CoreTypeOK /\ stableSeen \in BOOLEAN

\* The four tokens are names in this finite model, not channels. Every guard
\* compares a token only by equality with a value that a variable or a queued
\* message holds, so a name that none of them holds is indistinguishable from
\* one never used, and Start may take it again. The Link, likewise, compares a
\* channel tag only with the tags it holds.
Referenced ==
  {current[e] : e \in Endpoints} \cup {attempt[e] : e \in Endpoints} \cup
  {candidate[e] : e \in Endpoints} \cup {confirming[e] : e \in Endpoints} \cup
  {m.channel : m \in network}

Start(e, c) ==
  /\ seeking[e]
  /\ attempt[e] = NoChannel
  /\ c \in Channels \ Referenced
  /\ Owner(c) = e
  /\ attempt' = [attempt EXCEPT ![e] = c]
  /\ answerOpen' = [answerOpen EXCEPT ![e] = FALSE]
  /\ network' = network \cup {Msg("offer", e, Peer(e), c)}
  /\ UNCHANGED <<current, seeking, candidate, confirming>>

StartSome == \E e \in Endpoints, c \in Channels : Start(e, c)

Applicable(m) ==
  CASE m.kind = "offer" ->
         /\ attempt[m.from] = m.channel
         /\ candidate[m.to] = NoChannel
    [] m.kind = "answer" -> attempt[m.to] = m.channel
    [] m.kind = "echo" -> candidate[m.to] = m.channel
    [] m.kind = "ready" ->
         /\ attempt[m.to] = m.channel
         /\ answerOpen[m.to]
    [] m.kind = "confirm" ->
         /\ confirming[m.to] = m.channel
         /\ current[m.to] = m.channel

DeliverOffer(m) ==
  /\ m \in network
  /\ m.kind = "offer"
  /\ Applicable(m)
  /\ candidate' = [candidate EXCEPT ![m.to] = m.channel]
  /\ network' =
       (network \ {m}) \cup
       {Msg("answer", m.to, m.from, m.channel)}
  /\ UNCHANGED <<current, seeking, attempt, answerOpen, confirming>>

DeliverAnswer(m) ==
  /\ m \in network
  /\ m.kind = "answer"
  /\ Applicable(m)
  /\ answerOpen' = [answerOpen EXCEPT ![m.to] = TRUE]
  /\ network' =
       (network \ {m}) \cup
       {Msg("echo", m.to, m.from, m.channel)}
  /\ UNCHANGED <<current, seeking, attempt, candidate, confirming>>

LowerKeepsAttempt(m) ==
  /\ m.to = L
  /\ attempt[L] # NoChannel
  /\ answerOpen[L]

DeliverEcho(m) ==
  /\ m \in network
  /\ m.kind = "echo"
  /\ Applicable(m)
  /\ IF LowerKeepsAttempt(m)
       THEN
         /\ network' = network \ {m}
         /\ UNCHANGED <<current, seeking, attempt, answerOpen,
                         candidate, confirming>>
       ELSE
         /\ current' = [current EXCEPT ![m.to] = m.channel]
         /\ seeking' = [seeking EXCEPT ![m.to] = FALSE]
         /\ attempt' = [attempt EXCEPT ![m.to] = NoChannel]
         /\ answerOpen' = [answerOpen EXCEPT ![m.to] = FALSE]
         /\ candidate' = [candidate EXCEPT ![m.to] = NoChannel]
         /\ confirming' = [confirming EXCEPT ![m.to] = m.channel]
         /\ network' =
              (network \ {m}) \cup
              {Msg("ready", m.to, m.from, m.channel)}

DeliverReady(m) ==
  /\ m \in network
  /\ m.kind = "ready"
  /\ Applicable(m)
  /\ current' = [current EXCEPT ![m.to] = m.channel]
  /\ seeking' = [seeking EXCEPT ![m.to] = FALSE]
  /\ attempt' = [attempt EXCEPT ![m.to] = NoChannel]
  /\ answerOpen' = [answerOpen EXCEPT ![m.to] = FALSE]
  /\ candidate' = [candidate EXCEPT ![m.to] = NoChannel]
  /\ confirming' = [confirming EXCEPT ![m.to] = NoChannel]
  /\ network' =
       (network \ {m}) \cup
       {Msg("confirm", m.to, m.from, m.channel)}

DeliverConfirm(m) ==
  /\ m \in network
  /\ m.kind = "confirm"
  /\ Applicable(m)
  /\ confirming' = [confirming EXCEPT ![m.to] = NoChannel]
  /\ network' = network \ {m}
  /\ UNCHANGED <<current, seeking, attempt, answerOpen, candidate>>

DiscardStale(m) ==
  /\ m \in network
  /\ ~Applicable(m)
  /\ network' = network \ {m}
  /\ UNCHANGED <<current, seeking, attempt, answerOpen,
                  candidate, confirming>>

Deliver ==
  \E m \in network :
    DeliverOffer(m) \/ DeliverAnswer(m) \/ DeliverEcho(m) \/
    DeliverReady(m) \/ DeliverConfirm(m) \/ DiscardStale(m)

DeliverOne(m) ==
  DeliverOffer(m) \/ DeliverAnswer(m) \/ DeliverEcho(m) \/
  DeliverReady(m) \/ DeliverConfirm(m) \/ DiscardStale(m)

ReadyPending(e) ==
  /\ confirming[e] # NoChannel
  /\ attempt[Peer(e)] = confirming[e]
  /\ Msg("ready", e, Peer(e), confirming[e]) \in network

ConfirmPending(e) ==
  /\ confirming[e] # NoChannel
  /\ Msg("confirm", Peer(e), e, confirming[e]) \in network

AttemptProgress(e) ==
  /\ attempt[e] # NoChannel
  /\ \E m \in network : m.channel = attempt[e]

CandidateProgress(e) ==
  /\ candidate[e] # NoChannel
  /\ \E m \in network : m.channel = candidate[e]

Timeout(e) ==
  /\ confirming[e] # NoChannel
  /\ \/ ~GuardedExpiry
     \/ /\ ~ReadyPending(e)
        /\ ~ConfirmPending(e)
  /\ current' = [current EXCEPT ![e] = NoChannel]
  /\ seeking' = [seeking EXCEPT ![e] = TRUE]
  /\ confirming' = [confirming EXCEPT ![e] = NoChannel]
  /\ UNCHANGED <<attempt, answerOpen, candidate, network>>

TimeoutSome == \E e \in Endpoints : Timeout(e)

\* When the lower endpoint's answered attempt dies, it also destroys its
\* candidate: it ignored echoes on that candidate while the attempt lived.
ExpireAttempt(e) ==
  /\ attempt[e] # NoChannel
  /\ \/ ~GuardedExpiry
     \/ ~AttemptProgress(e)
  /\ attempt' = [attempt EXCEPT ![e] = NoChannel]
  /\ answerOpen' = [answerOpen EXCEPT ![e] = FALSE]
  /\ seeking' = [seeking EXCEPT ![e] = TRUE]
  /\ candidate' =
       IF e = L /\ answerOpen[L]
       THEN [candidate EXCEPT ![L] = NoChannel]
       ELSE candidate
  /\ UNCHANGED <<current, confirming, network>>

ExpireAttemptSome == \E e \in Endpoints : ExpireAttempt(e)

ExpireCandidate(e) ==
  /\ candidate[e] # NoChannel
  /\ \/ ~GuardedExpiry
     \/ ~CandidateProgress(e)
  /\ candidate' = [candidate EXCEPT ![e] = NoChannel]
  /\ UNCHANGED <<current, seeking, attempt, answerOpen,
                  confirming, network>>

ExpireCandidateSome == \E e \in Endpoints : ExpireCandidate(e)

DropOne(m) ==
  /\ ~Reliable
  /\ m \in network
  /\ network' = network \ {m}
  /\ UNCHANGED <<current, seeking, attempt, answerOpen,
                  candidate, confirming>>

Drop == \E m \in network : DropOne(m)

CoreNext ==
  StartSome \/ Deliver \/ TimeoutSome \/
  ExpireAttemptSome \/ ExpireCandidateSome \/ Drop

Track(action) ==
  /\ action
  /\ stableSeen' = (stableSeen \/ IsStable(current', confirming'))

Next == Track(CoreNext)

KeepHistory(action) == action /\ UNCHANGED stableSeen

ProtocolNext == KeepHistory(CoreNext)

CoreProtocolFairness ==
  /\ \A e \in Endpoints, c \in Channels :
       WF_vars(KeepHistory(Start(e, c)))
  /\ \A e \in Endpoints : WF_vars(KeepHistory(Timeout(e)))

CoreDeliveryFairness ==
  \A m \in Message : WF_vars(KeepHistory(DeliverOne(m)))

\* Not a premise of FairSpec. Each control but WeakSpec adds it, so that no
\* control's cycle rests on an attempt or candidate that never expires.
ExpiryFairness ==
  /\ \A e \in Endpoints : WF_vars(KeepHistory(ExpireAttempt(e)))
  /\ \A e \in Endpoints : WF_vars(KeepHistory(ExpireCandidate(e)))

FairSpec ==
  Init /\ [][ProtocolNext]_vars /\
  CoreProtocolFairness /\ CoreDeliveryFairness

\* With GuardedExpiry = FALSE.
ExpirySpec == FairSpec /\ ExpiryFairness

\* With Reliable = FALSE: every queued message eventually leaves the network,
\* delivered or lost, in place of per-message delivery fairness; the fairness
\* of starts and timeouts is kept.
LossSpec ==
  Init /\ [][ProtocolNext]_vars /\ CoreProtocolFairness /\ ExpiryFairness /\
  \A m \in Message : WF_vars(KeepHistory(DeliverOne(m) \/ DropOne(m)))

\* Weak fairness of delivery as a whole in place of per-message fairness.
DeliverySpec ==
  Init /\ [][ProtocolNext]_vars /\ CoreProtocolFairness /\ ExpiryFairness /\
  WF_vars(KeepHistory(Deliver))

WeakSpec == Init /\ [][ProtocolNext]_vars /\ WF_vars(ProtocolNext)

SafetySpec == Init /\ [][Next]_vars

Stable ==
  IsStable(current, confirming)

NoStableSplit ==
  ~(current[L] # NoChannel /\ current[H] # NoChannel /\
    current[L] # current[H] /\
    confirming[L] = NoChannel /\ confirming[H] = NoChannel)

NoSplitAtAll ==
  (current[L] # NoChannel /\ current[H] # NoChannel) =>
    current[L] = current[H]

NoTimeoutEnabled == \A e \in Endpoints : ~ENABLED Timeout(e)

\* Neither endpoint holds a channel that the other started.
NoCrossedAdoption ==
  ~(/\ current[L] # NoChannel /\ current[H] # NoChannel
    /\ Owner(current[L]) = H /\ Owner(current[H]) = L)

\* A state in which no step of the model is enabled is stable.
NoTerminalUnstable == (~ENABLED ProtocolNext) => Stable

\* Whenever an endpoint may start an attempt, one of its two names is free.
NamesSuffice ==
  \A e \in Endpoints :
    (seeking[e] /\ attempt[e] = NoChannel) =>
      \E c \in Channels \ Referenced : Owner(c) = e

EventuallyStable == <>Stable
StablePersists == ~stableSeen \/ Stable

=============================================================================
