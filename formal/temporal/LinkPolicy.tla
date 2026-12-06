----------------------------- MODULE LinkPolicy -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS T, IdentityInterval, MaxKeyAge, Fault

NoTransition == <<0,0,0>>
Down(x) == IF x = 0 THEN 0 ELSE x - 1
Quarter == IF IdentityInterval < 4 THEN 1 ELSE IdentityInterval \div 4
IdentityWait(low) ==
  IF low \/ Fault = "earlyHigh" THEN IdentityInterval
  ELSE IdentityInterval + Quarter

Local(role, low) ==
  [role |-> role, low |-> low, channel |-> 1, age |-> 0,
   keyLeft |-> MaxKeyAge, since |-> 0,
   check |-> IdentityWait(low), alarm |-> "first", work |-> {},
   reasons |-> {}, asked |-> FALSE, requestLog |-> <<>>,
   pendingTick |-> FALSE, peerDelay |-> 0,
   kept |-> <<>>, nextRX |-> NoTransition]

Seek(s, reason) == [s EXCEPT !.reasons = @ \cup {reason}]
Renew(s) ==
  [IF Fault = "noRenew" THEN s ELSE
  [s EXCEPT !.age = 0, !.reasons = @ \ {"age"},
            !.asked = IF s.reasons \subseteq {"age"} THEN FALSE ELSE @]
   EXCEPT !.keyLeft = MaxKeyAge]

\* Monotone time and one common T sort the queue by deadline, then adoption.
Live(q) == SelectSeq(q, LAMBDA x : x[2] > 0)
AgeQueue(q) ==
  LET aged == [j \in 1..Len(q) |-> <<q[j][1], Down(q[j][2])>>]
  IN IF Fault = "noExpiry" THEN aged
     ELSE IF Fault = "earlyExpiry" THEN SelectSeq(aged, LAMBDA x : x[2] > 1)
     ELSE Live(aged)

AdvanceLocal(s) ==
  LET age == IF s.age < MaxKeyAge /\ Fault # "omitAgeAdvance"
                THEN s.age + 1 ELSE s.age
      cap == IdentityInterval + Quarter
      later == [s EXCEPT !.age = age, !.keyLeft = Down(@), !.check = Down(@),
                         !.peerDelay = Down(@),
                         !.since = IF @ < cap THEN @ + 1 ELSE cap]
  IN [IF s.channel = 0 THEN s
      ELSE IF age = MaxKeyAge /\ Fault # "omitAgeSeek"
           THEN Seek(later, "age") ELSE later
      EXCEPT !.kept = AgeQueue(s.kept),
             !.nextRX = IF Len(s.kept) > 0 /\ s.kept[1][1] = 1
                               /\ s.kept[1][2] > 1
                        THEN s.nextRX ELSE NoTransition]

Adopt(s,usable) ==
  LET old == s.kept
      space == IF Len(old) < 8 \/ Fault = "keepNine" THEN old
               ELSE IF Fault = "wrongEviction" THEN SubSeq(old, 1, Len(old)-1)
               ELSE Tail(old)
      fresh == Local(s.role, s.low)
  IN [fresh EXCEPT !.channel = s.channel + 1,
                   !.check = IF s.low /\ Fault = "lateLow" THEN @ + 1 ELSE @,
                   !.kept = IF usable \/ Fault = "keepUnusable"
                              THEN Append(space, <<s.channel,T>>)
                              ELSE old]

LoseCurrent(s) ==
  [s EXCEPT !.channel = 0, !.reasons = {"rebuild"}, !.asked = FALSE,
            !.alarm = "off", !.check = 0, !.work = {}]

CheckIdentity(s) ==
  IF s.low \/ s.work = {} \/ Fault = "ignoreBusy"
  THEN [Seek(s, "identity") EXCEPT !.alarm = "off"]
  ELSE IF "peer" \in s.work THEN [s EXCEPT !.alarm = "held"]
  ELSE [s EXCEPT !.alarm = "retry", !.check = T]

ChangeWork(s, w) ==
  LET gone == "peer" \in s.work /\ "peer" \notin w
      \* The observer measures from every last peer departure at H, even
      \* between the instant an alarm falls due and its timer service.
      changed == [s EXCEPT !.work = w,
                           !.peerDelay = IF gone /\ ~s.low THEN T ELSE @]
  IN CASE gone /\ s.alarm = "held" ->
            [changed EXCEPT !.alarm = "retry",
                            !.check = IF Fault = "fallbackNow" THEN 0 ELSE T]
       [] gone /\ ~s.low /\ s.alarm \in {"first","retry"} /\ s.check < T
            /\ Fault # "heldOnlyFallback" -> [changed EXCEPT !.check = T]
       [] OTHER -> changed

KeptIDs(s) == {s.kept[j][1] : j \in 1..Len(s.kept)}
CanSeal(s) == s.channel # 0 /\ (s.age < MaxKeyAge \/ Fault = "oldSeal")
Dispatch(s,id,op) ==
  CASE id = s.channel /\ id # 0 ->
       CASE op = "seal" -> IF CanSeal(s) THEN "send" ELSE "refuse"
         [] op = "record" -> "open"
         [] OTHER -> "driver"
    [] id \in KeptIDs(s) ->
       CASE op = "record" -> "open"
         [] op = "seal" /\ Fault = "keptSeal" -> "send"
         [] op = "control" /\ Fault = "keptControl" -> "driver"
         [] OTHER -> "drop"
    [] OTHER -> "drop"

MayAsk(s) == s.reasons # {} /\ "own" \notin s.work /\ ~s.asked
             /\ Fault # "noRequest"
\* One-entry output log. Repeated causes coalesce while a request stands.
Issue(s,source,stamp) ==
  IF MayAsk(s) /\ Fault # "omitIssue"
  THEN [s EXCEPT !.asked = TRUE, !.requestLog = <<source,stamp,s.reasons>>]
  ELSE s
=============================================================================
