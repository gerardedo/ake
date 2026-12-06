----------------------------- MODULE InbandRekey -----------------------------
EXTENDS LinkPolicy, TLC

CONSTANTS Profile, Owned, MaxN, MaxE, Versions, Resend, Gap, Adoptions, Observe
ASSUME /\ Profile \in {"wire","joined","link","kept","loss","recover",
                       "ratesBoth","expiry","handoff","mixed",
                       "mixedReset","receive","rollover","race"}
       /\ Owned \in BOOLEAN /\ MaxN > 0 /\ MaxE > 0 /\ Versions > 0
       /\ T > Resend /\ Resend > 0 /\ IdentityInterval > 0 /\ MaxKeyAge > 0
       /\ Observe \in BOOLEAN /\ Gap > 0 /\ Adoptions >= 0
Ends == {"I","R"}
Core == Profile \notin {"link","kept"}
LocalTimers == Profile \in {"link","joined","handoff","receive"}
               \/ (Profile \in {"loss","mixed"} /\ Owned)
HasLink == LocalTimers \/ Profile = "kept"
None == NoTransition
Offer(e,n) == <<e,n,0>>
Token(e,n,v) == <<e,n,v>>
Kinds == {"offer","answer","confirm","reply","openI","openR"}
Frame(k,x) == <<k,x>>
Empty == <<"empty",None>>
Tokens == (1..MaxE) \X (1..MaxN) \X (0..Versions)
\* Observe adds the independent r-tick history to the small safety experiments.
\* A clock slot is reused only after every event with that stamp has aged out.
VARIABLES i, r, net, failures, link, bad, hole, packet, sends, meter
vars == <<i,r,net,failures,link,bad,hole,packet,sends,meter>>

Stamps == 0..(Resend-1)
Stamp == meter.time
EmptyMeter == [time |-> 0, enc |-> <<>>, fail |-> [p \in Ends |-> <<>>]]
Window(q,t) == SelectSeq(q,LAMBDA e : e[1] # t)
Charge ==
  meter' = IF Observe THEN [meter EXCEPT !.enc = Append(@,<<Stamp>>)]
           ELSE meter
Miss(p,tag,epoch) == meter' = IF Observe THEN
  [meter EXCEPT !.fail[p] = Append(@,<<Stamp,tag,epoch>>)] ELSE meter
VerifyRoom(p) ==
  ~Observe \/ (Len(meter.fail[p]) < 4 /\ (p = "I" \/ meter.enc = <<>>))
Mixed == Profile \in {"mixed","mixedReset"}
HandshakeNext == Mixed /\ i.n \in {0,2,4}
NoOp == [token |-> None, ttl |-> 0, age |-> 0, expired |-> FALSE]
OpBusy == r.op.token # None \/ r.op.expired
AgeTick(age) == IF age < T THEN age + 1 ELSE T

Init ==
  /\ hole \in (IF Profile = "recover" THEN Kinds ELSE {"none"})
  /\ i = [phase |-> "idle", n |-> 0, staged |-> None, log |-> <<>>,
          deadline |-> 0, attemptAge |-> 0, followAge |-> 0,
          resend |-> 0, cool |-> 0, traffic |-> FALSE,
          outcomes |-> <<>>, aborts |-> 0, settled |-> 0,
          lastStage |-> 0, replace |-> FALSE]
  /\ r = [live |-> TRUE, cand |-> None, commit |-> None, log |-> <<>>,
          built |-> [n \in 1..MaxN |-> 0], candTTL |-> 0,
          candAge |-> 0, enc |-> 0,
          ansWait |-> 0, replyWait |-> 0, openerTTL |-> 0, openWait |-> 0,
          votes |-> {}, op |-> NoOp, withheld |-> FALSE, published |-> None]
  /\ sends = <<>> /\ meter = EmptyMeter
  /\ packet = Empty /\ net = {} /\ failures = [p \in Ends |-> <<>>]
  /\ bad = "ok"
  /\ \E p \in (IF LocalTimers THEN Ends ELSE {"I"}),
        low \in (IF LocalTimers THEN BOOLEAN ELSE {TRUE}) : link = Local(p,low)

\* A transmission is either lost before capture or available to the path.
\* A captured frame may be delivered any number of times, in any order.
Send(k,x,repeat) ==
  /\ LET firstAnswer == k = "answer" /\ ~repeat
         liveStamp == ~firstAnswer \/ meter.enc # <<>>
         stamp == IF firstAnswer THEN meter.enc[Len(meter.enc)][1] ELSE Stamp
     IN sends' = IF Observe /\ liveStamp
                 THEN Append(sends,<<stamp,k,x,repeat>>)
                 ELSE sends
  /\ CASE (Profile \in {"loss","mixed","mixedReset","receive"}) -> net' = net
       [] Profile = "recover" -> net' =
                  IF k = hole /\ ~repeat THEN net ELSE net \cup {Frame(k,x)}
       [] OTHER -> net' \in {net, net \cup {Frame(k,x)}}
  /\ packet' = IF Profile = "recover" /\ (k # hole \/ repeat)
               THEN Frame(k,x) ELSE Empty
Emit(k,x) == Send(k,x,FALSE)
Reemit(k,x) == Send(k,x,TRUE)
Audit(ok,why) == bad' = IF ok THEN "ok" ELSE why
Good == bad' = "ok"
IE == Len(i.log)
RE == Len(r.log)
Pending == i.phase \in {"offer","confirm","follow"}
Budget == i.n < MaxN /\ IE < MaxE
IFrame == CASE i.phase = "offer" -> Frame("offer",Offer(IE+1,i.n))
            [] i.phase = "confirm" -> Frame("confirm",i.staged)
            [] OTHER -> Frame("openI",i.staged)

\* Only time actually given to the endpoints is modeled. Timers may run later.
Roll(q) == SelectSeq([j \in 1..Len(q) |-> Down(q[j])], LAMBDA v : v > 0)
Advance ==
  /\ i' = [i EXCEPT !.deadline = Down(@), !.resend = Down(@), !.cool = Down(@),
            !.attemptAge = IF i.phase \in {"offer","confirm"}
                             THEN AgeTick(@) ELSE 0,
            !.followAge = IF i.phase = "follow" THEN AgeTick(@) ELSE 0]
  /\ r' = [r EXCEPT !.candTTL = Down(@), !.enc = Down(@),
            !.ansWait = Down(@), !.replyWait = Down(@),
            !.openerTTL = Down(@), !.openWait = Down(@), !.op.ttl = Down(@),
            !.op.age = IF OpBusy THEN AgeTick(@) ELSE 0,
            !.candAge = IF r.cand # None THEN AgeTick(@) ELSE 0]
  /\ LET t == (Stamp+1) % Resend
     IN /\ sends' = IF Observe THEN Window(sends,t) ELSE sends
        /\ meter' = IF Observe THEN
             [time |-> t, enc |-> Window(meter.enc,t),
              fail |-> [p \in Ends |-> Window(meter.fail[p],t)]] ELSE meter
  /\ failures' = [p \in Ends |-> Roll(failures[p])]
  /\ link' = IF LocalTimers THEN AdvanceLocal(link)
             ELSE IF Profile = "kept" THEN [link EXCEPT !.kept = AgeQueue(@)]
             ELSE link
  /\ UNCHANGED <<net,packet>>
  /\ Audit(KeptIDs(link') =
              {link.kept[j][1] : j \in
                              {k \in 1..Len(link.kept) : link.kept[k][2] > 1}},
           "retentionTime")

\* Due abstracts the two traffic thresholds. Nonzero traffic survives an abort.
Due ==
  /\ Core /\ i.phase = "idle" /\ Budget /\ ~HandshakeNext /\ i.cool = 0
  /\ i' = [i EXCEPT !.phase = "due", !.traffic = TRUE]
  /\ UNCHANGED <<r,net,packet,failures,link,sends,meter>> /\ Good

Start ==
  /\ Core /\ i.phase = "due"
  /\ i' = [i EXCEPT !.phase = "offer", !.n = @ + 1,
                    !.attemptAge = 0,
                    !.deadline = IF Fault = "shortAttempt" THEN T-1 ELSE T,
                    !.resend = IF Fault = "omitOfferReset" THEN @ ELSE Resend]
  /\ Emit("offer",Offer(IE+1,i.n+1))
  /\ UNCHANGED <<r,failures,link,meter>> /\ Good

HandshakeStart ==
  /\ HandshakeNext /\ i.phase = "idle" /\ Budget
  /\ i' = [i EXCEPT !.phase = "handshake", !.n = @+1, !.deadline = T]
  /\ UNCHANGED <<r,net,packet,failures,link,sends,meter>> /\ Good

HandshakeComplete ==
  /\ Profile = "mixedReset" /\ i.phase = "handshake" /\ i.n = 3
  /\ i' = [i EXCEPT !.phase = "idle", !.settled = i.n, !.cool = 0,
            !.traffic = FALSE, !.deadline = 0,
            !.aborts = IF Fault = "omitHandshakeReset" THEN @ ELSE 0,
            !.outcomes = Append(@,<<"handshake","complete","receive",Stamp>>)]
  /\ UNCHANGED <<r,net,packet,failures,link,sends,meter>> /\ Good

AbortAt(source) ==
  LET handshake == i.phase = "handshake"
      receive == source = "receive"
      n == IF receive THEN i.n+1 ELSE i.n
      kind == IF handshake THEN "handshake" ELSE "inband"
      count == IF Fault = "omitAbortCharge"
                  \/ (handshake /\ i.n = 3 /\ Fault = "omitHandshakeAbort")
               THEN i.aborts ELSE i.aborts+1
      third == count = (IF Fault = "earlyThird" THEN 2 ELSE 3)
      stop == third /\ (~Owned \/ Fault = "stopOwned")
      seek == third /\ Owned /\ ~stop
      seeking == IF seek /\ Fault # "silentThird"
                    /\ ~(handshake /\ Fault = "omitHandshakeSeek")
                 THEN Seek(link,"aborts") ELSE link
  IN /\ Core
     /\ IF receive THEN Profile = "receive" /\ i.phase = "due"
        ELSE i.phase \in {"offer","confirm","handshake"} /\ i.deadline = 0
     /\ ~(Profile = "mixedReset" /\ handshake /\ n = 3)
     /\ i' = [i EXCEPT !.phase = IF stop THEN "down" ELSE "idle",
              !.aborts = IF seek /\ Fault # "omitOwnedReset" THEN 0 ELSE count,
              !.n = n, !.settled = n,
              !.outcomes = Append(@,<<kind,"abort",source,Stamp>>),
              !.staged = None, !.attemptAge = 0, !.resend = 0,
              !.cool = IF handshake THEN
                  IF Fault = "handshakeGap" THEN Gap ELSE @
                ELSE IF Fault = "skipGap" THEN 0 ELSE Gap,
              !.replace = @ \/ seek]
     /\ link' = IF LocalTimers /\ link.role = "I" /\ link.channel = 1
                THEN IF receive THEN
                       IF seek /\ ~link.asked THEN
                         [seeking EXCEPT !.pendingTick = TRUE]
                       ELSE seeking
                     ELSE Issue(seeking,"tick",Stamp)
                ELSE link
     /\ UNCHANGED <<r,net,packet,failures,sends,meter>>
     /\ Audit(receive \/ handshake \/ i.attemptAge = T, "attemptLifetime")

Abort == AbortAt("tick")

FollowTimeout ==
  /\ Core /\ i.phase = "follow"
  /\ i.deadline <= (IF Fault = "earlyFollow" THEN 1 ELSE 0)
  /\ i' = [i EXCEPT !.phase = "down", !.settled = i.n, !.resend = 0]
  /\ link' = IF LocalTimers /\ link.role = "I"
             THEN Issue(LoseCurrent(link),"tick",Stamp)
             ELSE link
  /\ Audit(i.followAge = T, "followReport")
  /\ UNCHANGED <<r,net,packet,failures,sends,meter>>

TryResend(wait) == wait = 0 \/ Fault = "fastResend"
ResendI ==
  /\ Core /\ Pending
  /\ (CASE i.phase = "offer" -> Fault # "noOfferResend"
        [] i.phase = "confirm" -> Fault # "noConfirmResend"
        [] OTHER -> Fault # "noOpenIResend")
  /\ i.deadline > 0 /\ TryResend(i.resend)
  /\ Reemit(IFrame[1],IFrame[2])
  /\ i' = [i EXCEPT !.resend = IF Fault = "omitIRepeatReset" THEN @ ELSE Resend]
  /\ Good /\ UNCHANGED <<r,failures,link,meter>>

EnoughRoom(p) ==
  Len(failures[p]) < 4 \/ Fault = "fifthFailure"
    \/ (Fault = "oneTickWindow"
        /\ Len(SelectSeq(failures[p], LAMBDA v : v = Resend)) < 4)
VerifyAllowed(p) ==
  EnoughRoom(p) /\ (p = "I" \/ r.enc = 0 \/ Fault = "extraEnc")
Newer(n,held) == held = None \/ n > held[2]
OfferFits(x) == r.live /\ x[1] = RE+1 /\ x[2] > 0 /\ Newer(x[2],r.commit)
NewOffer(x) == OfferFits(x) /\ x[2] # r.cand[2]
               /\ (Newer(x[2],r.cand) \/ Fault = "oldCandidate")

Answer(x) ==
  LET n == x[2]
  IN /\ ~OpBusy /\ NewOffer(x) /\ r.built[n] < Versions
     /\ VerifyAllowed("R") \/ (Fault = "genuineOverBudget" /\ r.enc = 0)
     /\ r' = [r EXCEPT !.op = [token |-> Token(x[1],n,r.built[n]+1),
                                 ttl |-> T, age |-> 0, expired |-> FALSE],
                       !.enc = IF Fault = "omitAnswerCharge" THEN @ ELSE Resend]
     /\ Charge /\ Audit(VerifyRoom("R"),"verification")
     /\ packet' = Empty /\ UNCHANGED <<i,net,failures,link,sends>>

\* Timer observation races with signer return. Elapsed time alone does not
\* expire a call. Discard of an expired reservation may beat signer return.
ExpireOp ==
  /\ r.op.token # None /\ r.op.ttl = 0 /\ ~r.op.expired
  /\ r' = [r EXCEPT !.op.expired = TRUE]
  /\ UNCHANGED <<i,net,packet,failures,link,sends,meter>>
  /\ Audit(r.op.age = T, "candidateLifetime")

DiscardOp ==
  /\ r.op.expired /\ r.op.token # None /\ Fault # "omitReservationDiscard"
  /\ r' = [r EXCEPT !.op.token = None]
  /\ UNCHANGED <<i,net,packet,failures,link,sends,meter>> /\ Good

FinishAnswer ==
  LET op == r.op
      y == op.token
      install == y # None
                 /\ (~op.expired \/ ~Owned \/ Fault = "installLateOwned")
      send == install /\ (~op.expired \/ Fault = "sendLate")
      elapsed == T - op.ttl
      cacheWait == IF Fault = "cacheFromReturn" THEN Resend
                   ELSE IF elapsed < Resend THEN Resend-elapsed ELSE 0
  IN /\ OpBusy
     /\ r' = IF install THEN
          [r EXCEPT !.op = NoOp, !.built[y[2]] = y[3], !.cand = y,
                    !.candTTL = IF Fault = "shortCandidate"
                                THEN Down(op.ttl) ELSE op.ttl,
                    !.candAge = op.age, !.withheld = op.expired,
                    !.published = IF send THEN y ELSE None,
                    !.ansWait = IF send THEN
                       IF Fault = "omitAnswerReset" THEN @ ELSE cacheWait
                       ELSE 0]
          ELSE [r EXCEPT !.op = NoOp]
     /\ IF send THEN Emit("answer",y) ELSE UNCHANGED <<net,packet,sends>>
     /\ UNCHANGED <<i,failures,link,meter>> /\ Good

\* A failure after encapsulation consumes the same work allowance.
FailedEnc(x) ==
  /\ ~OpBusy /\ NewOffer(x) /\ VerifyAllowed("R")
  /\ r' = [r EXCEPT !.enc = IF Fault = "omitFailedCharge" THEN @ ELSE Resend]
  /\ Charge /\ Audit(VerifyRoom("R"),"verification")
  /\ UNCHANGED <<i,net,packet,failures,link,sends>>

Cached(x) ==
  LET y == IF Fault = "newCachedBytes" THEN x ELSE r.cand
  IN /\ ~OpBusy /\ (~r.withheld \/ Fault = "repeatWithheld")
     /\ Fault # "noCachedResend"
     /\ OfferFits(x) /\ r.cand # None /\ x[2] = r.cand[2]
     /\ TryResend(r.ansWait) /\ Reemit("answer",y)
     /\ r' = [r EXCEPT !.ansWait = IF Fault = "omitCachedReset"
                              THEN @ ELSE Resend,
                      !.candTTL = IF Fault = "extendCache" THEN T ELSE @]
     /\ Audit(y = r.published,"cachedAnswer")
     /\ UNCHANGED <<i,failures,link,meter>>

Stage(x) ==
  /\ i.phase = "offer" \/ (Fault = "stageTwice" /\ i.phase = "confirm")
  /\ x[1] = IE+1 /\ x[2] = i.n
  /\ (VerifyAllowed("I") \/ Fault = "genuineOverBudget")
  /\ i' = [i EXCEPT !.phase = "confirm", !.staged = x,
                    !.resend = CASE Fault = "omitStageReset" -> @
                                 [] Fault = "shortStageReset" -> 1
                                 [] OTHER -> Resend,
                    !.lastStage = x[2],
                    !.deadline = IF Fault = "restartTimeout" THEN T ELSE @]
  /\ Emit("confirm",x)
  /\ Audit(x[2] > i.lastStage /\ VerifyRoom("I"),
           IF x[2] > i.lastStage THEN "verification" ELSE "completionOnce")
  /\ UNCHANGED <<r,failures,link,meter>>

Commit(x) ==
  /\ r.live /\ r.cand # None /\ x[1] = RE+1 /\ Newer(x[2],r.commit)
  /\ x = r.cand \/ (Fault = "ignoreGeneration" /\ x[2] = r.cand[2])
  /\ r' = [r EXCEPT !.commit = r.cand, !.votes = @ \cup {r.cand}, !.cand = None,
                    !.candTTL = 0, !.candAge = 0, !.ansWait = 0,
                    !.replyWait = IF Fault = "omitReplyReset"
                                  THEN @ ELSE Resend]
  /\ Emit("reply",r.cand) /\ Good /\ UNCHANGED <<i,failures,link,meter>>

RepeatReply(x) ==
  /\ Fault # "noReplyResend" /\ r.live /\ r.commit = x /\ TryResend(r.replyWait)
  /\ r' = [r EXCEPT !.replyWait = IF Fault = "omitRepeatReplyReset"
                             THEN @ ELSE Resend]
  /\ Reemit("reply",x)
  /\ Good /\ UNCHANGED <<i,failures,link,meter>>

ActivateI(x) ==
  /\ i.phase = "confirm" /\ (x = i.staged \/ Fault = "skipReply")
  /\ i' = [i EXCEPT !.phase = "follow", !.log = Append(@,i.staged),
                    !.attemptAge = 0, !.followAge = 0,
                    !.deadline = IF Fault = "omitFollowReset"
                                 THEN @ ELSE T,
                    !.resend = IF Fault = "omitOpenIReset" THEN @ ELSE Resend]
  /\ Emit("openI",i.staged) /\ Audit(x = i.staged,"confirmation")
  /\ failures' = IF Fault = "resetFailuresAtEpoch"
                 THEN [failures EXCEPT !["I"] = <<>>]
                   ELSE failures
  /\ UNCHANGED <<r,link,meter>>

Refreshed(p) ==
  IF LocalTimers /\ link.role = p /\ link.channel = 1
  THEN Renew(link) ELSE link
ActivateR(x) ==
  LET installed == IF Fault = "wrongEpoch" THEN Token(x[1]+1,x[2],x[3]) ELSE x
  IN /\ r.live /\ r.commit = x /\ x[1] = RE+1
     /\ r' = [r EXCEPT !.log = Append(@,installed), !.commit = None,
                       !.cand = None, !.candTTL = 0, !.candAge = 0,
                       !.ansWait = 0,
                       !.replyWait = 0,
                       !.openWait = IF Fault = "omitOpenRReset"
                                    THEN @ ELSE Resend,
                       !.op = NoOp, !.withheld = FALSE, !.openerTTL = T]
     /\ Emit("openR",installed) /\ link' = Refreshed("R")
     /\ UNCHANGED <<i,failures,meter>> /\ Good

RepeatOpener(x) ==
  /\ Fault # "noOpenerResend" /\ r.live /\ RE > 0 /\ r.log[RE] = x
  /\ r.openerTTL > 0
  /\ TryResend(r.openWait) /\ Reemit("openR",x)
  /\ r' = [r EXCEPT !.openWait = IF Fault = "omitRepeatOpenReset"
                            THEN @ ELSE Resend]
  /\ Good /\ UNCHANGED <<i,failures,link,meter>>

Finish(x) ==
  /\ i.phase = "follow" /\ x = i.staged
  /\ i' = [i EXCEPT !.phase = "idle", !.staged = None,
                    !.aborts = IF Fault = "keepAbortCount" THEN @ ELSE 0,
                    !.outcomes =
                         Append(@,<<"inband","complete","receive",Stamp>>),
                    !.settled = IF Fault = "omitSettlement" THEN @ ELSE i.n,
                    !.deadline = 0, !.resend = 0, !.traffic = FALSE]
  /\ link' = Refreshed("I") /\ packet' = Empty /\ Good
  /\ UNCHANGED <<r,net,failures,sends,meter>>

ExpireCandidate ==
  /\ Core /\ r.cand # None /\ r.candTTL = 0 /\ (~OpBusy \/ r.op.expired)
  /\ r' = [r EXCEPT !.cand = None, !.candAge = 0, !.withheld = FALSE,
                    !.ansWait = 0,
                    !.commit = IF Fault = "expireCommit" THEN None ELSE @]
  /\ UNCHANGED <<i,net,packet,failures,link,sends,meter>>
  /\ Audit(r.candAge = T, "candidateLifetime")

Deliver(m) ==
  LET x == m[2] IN
  CASE m[1] = "offer" -> Answer(x) \/ Cached(x) \/ FailedEnc(x)
    [] m[1] = "answer" -> Stage(x)
    [] m[1] = "confirm" -> Commit(x) \/ RepeatReply(x)
    [] m[1] = "reply" -> ActivateI(x)
    [] m[1] = "openI" -> ActivateR(x) \/ RepeatOpener(x)
    [] m[1] = "openR" -> Finish(x)

\* tag names the epoch of the admission key. Every such signature is invalid.
Forged(p,tag) ==
  LET epoch == IF p = "I" THEN IE ELSE RE
      oldSeen == \E j \in 1..Len(meter.fail[p]) : meter.fail[p][j][3] = tag
      accepts == tag = epoch \/ Fault = "skipAdmission"
                 \/ (Fault = "acceptPreviousTag" /\ tag+1 = epoch /\ oldSeen)
      permits == VerifyAllowed(p)
                 \/ (Fault = "forgeDuringEnc" /\ p = "R" /\ EnoughRoom(p))
  IN /\ IF p = "I" THEN i.phase = "offer"
        ELSE ~OpBusy /\ r.live /\ RE < MaxE /\ \E n \in 1..MaxN:
          Newer(n,r.cand) /\ Newer(n,r.commit)
     /\ IF accepts /\ permits
        THEN /\ Miss(p,tag,epoch)
             /\ failures' = IF Fault = "omitFailureCharge" THEN failures
                            ELSE [failures EXCEPT ![p] = Append(@,Resend)]
             /\ IF Fault = "skipSignature"
                THEN IF p = "I" THEN
                       /\ i' = [i EXCEPT !.phase = "confirm",
                                        !.staged = Token(IE+1,i.n,1)]
                       /\ UNCHANGED r
                     ELSE /\ r' = [r EXCEPT !.cand = Token(RE+1,MaxN,1)]
                          /\ UNCHANGED i
                ELSE UNCHANGED <<i,r>>
             /\ Audit(i' = i /\ r' = r /\ VerifyRoom(p),
                      IF i' # i \/ r' # r THEN "signature" ELSE "verification")
        ELSE /\ UNCHANGED <<i,r,failures,meter>> /\ Good
     /\ UNCHANGED <<net,packet,link,sends>>

\* External lifecycle action. A local rebuild/seek cannot itself erase a
\* remote commitment. The liveness specification names the service premise.
RetirePeer ==
  /\ Core /\ ~HasLink /\ r.live
  /\ i.phase = "down" \/ (Owned /\ i.replace /\ i.phase = "idle")
  /\ r' = [r EXCEPT !.live = FALSE, !.op = NoOp, !.cand = None, !.commit = None]
  /\ i' = IF i.phase = "idle" THEN [i EXCEPT !.phase = "replaced"] ELSE i
  /\ UNCHANGED <<net,packet,failures,link,sends,meter>> /\ Good

IdentityTimer ==
  /\ LocalTimers /\ link.channel > 0
  /\ link.alarm \in {"first","retry"} /\ link.check = 0
  /\ link' = Issue(CheckIdentity(link),"tick",Stamp)
  /\ LET clear == link.low \/ link.work = {}
         minAge == IF link.low THEN IdentityInterval
                   ELSE IdentityInterval + Quarter
     IN Audit(/\ (("identity" \in link'.reasons) = clear)
              /\ (link.alarm # "first" \/ link.since >= minAge)
              /\ (clear \/ (IF "peer" \in link.work THEN link'.alarm = "held"
                           ELSE link'.alarm = "retry" /\ link'.check = T)),
              "identity")
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>>

Ask ==
  /\ LocalTimers /\ MayAsk(link)
  /\ link' = [Issue(link,"tick",Stamp) EXCEPT !.pendingTick = FALSE]
  /\ link'.asked
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>> /\ Good

PendingTick ==
  /\ LocalTimers /\ link.pendingTick
  /\ link' = [IF Fault = "skipNextTick" THEN link ELSE Issue(link,"tick",Stamp)
               EXCEPT !.pendingTick = FALSE]
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>> /\ Good

Work ==
  /\ Profile = "link"
  /\ \E w \in SUBSET {"own","peer"} : link' = ChangeWork(link,w)
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>> /\ Good

Adoption ==
  /\ Profile \in {"link","kept"} /\ link.channel <= Adoptions
  /\ link' = Adopt(link,TRUE)
  /\ LET ids == KeptIDs(link)
         dropped == IF Len(link.kept) = 8 THEN {link.kept[1][1]} ELSE {}
     IN Audit(KeptIDs(link') = (ids \ dropped) \cup {link.channel}
              /\ link'.kept[Len(link'.kept)] = <<link.channel,T>>, "eviction")
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>>

\* Observe adoption at just one endpoint while its old peer remains live.
\* The only old-channel epoch still receivable is already staged/committed.
Handoff ==
  /\ Profile = "handoff" /\ link.channel = 1 /\ Adoptions = 1
  /\ IF link.role = "I" THEN
       /\ link' = [Adopt(link,i.phase \notin {"down","broken"}) EXCEPT
                !.nextRX = IF i.phase = "follow" THEN i.staged ELSE None]
       /\ i' = [i EXCEPT !.phase = IF Fault = "leaveRetiredRunning"
                          THEN @ ELSE "replaced",
                         !.settled = i.n, !.staged = None,
                         !.deadline = 0, !.resend = 0]
       /\ UNCHANGED r
     ELSE
       /\ link' = [Adopt(link,r.live) EXCEPT
                !.nextRX = IF r.live THEN r.commit ELSE None]
       /\ r' = [r EXCEPT !.live = FALSE, !.op = NoOp,
                         !.cand = None, !.commit = None, !.openerTTL = 0]
       /\ UNCHANGED i
  /\ UNCHANGED <<net,packet,failures,sends,meter>> /\ Good

\* Exogenous failure discovered at adoption under the old Driver's lock.
OldDriverFails ==
  /\ Profile = "handoff" /\ link.channel = 1
  /\ IF link.role = "I" THEN
       /\ i.phase \notin {"down","broken"}
       /\ i' = [i EXCEPT !.phase = "broken", !.settled = i.n] /\ UNCHANGED r
     ELSE /\ r.live /\ r' = [r EXCEPT !.live = FALSE, !.op = NoOp,
                                       !.cand = None, !.commit = None]
          /\ UNCHANGED i
  /\ UNCHANGED <<net,packet,failures,link,sends,meter>> /\ Good

KeptOpen ==
  LET k == IF link.role = "I" THEN "openR" ELSE "openI"
  IN /\ Profile = "handoff" /\ 1 \in KeptIDs(link) /\ link.nextRX # None
     /\ Frame(k,link.nextRX) \in net
     /\ link' = [link EXCEPT !.nextRX = None]
     /\ IF Fault = "answerFromKept" /\ link.role = "R"
        THEN Emit("openR",link.nextRX)
        ELSE UNCHANGED <<net,packet,sends>>
     /\ UNCHANGED <<i,r,failures,meter>> /\ Good

LocalCompletion ==
  /\ Profile = "link" /\ link' = Renew(link)
  /\ UNCHANGED <<i,r,net,packet,failures,sends,meter>> /\ Good

\* API observations. A kept record may open, including one that promotes
\* receive keys. Seals, control processing and output frames are distinct.
ChannelCall ==
  /\ HasLink
  /\ \E id \in 1..(Adoptions+1), op \in {"record","seal","control"} :
       LET out == Dispatch(link,id,op)
           current == id = link.channel
           kept == id \in KeptIDs(link)
           receiveOnly == id >= link.channel \/ out = "drop"
                          \/ (op = "record" /\ out = "open")
           valid == CASE current /\ op = "seal" ->
                         out = (IF link.keyLeft > 0 THEN "send" ELSE "refuse")
                      [] current ->
                           out = (IF op = "record" THEN "open" ELSE "driver")
                      [] kept /\ op = "record" -> out = "open"
                      [] OTHER -> out = "drop"
       IN Audit(receiveOnly /\ valid,
                IF ~receiveOnly THEN "keptOnly"
                ELSE IF current THEN "currentAPI" ELSE "routing")
  /\ UNCHANGED <<i,r,net,packet,failures,link,sends,meter>>

\* A second experiment: lose one selected original, retain every retransmission,
\* and service enabled, useful receive/resend work before advancing time.
\* Only the bounded recovery experiment has this delivery-time premise.
LoseOffer == hole = "offer"
LoseAnswer == hole = "answer"
LoseConfirm == hole = "confirm"
LoseReply == hole = "reply"
LoseOpenI == hole = "openI"
LoseOpenR == hole = "openR"
RecoveryStep ==
  \/ OpBusy /\ FinishAnswer
  \/ ~OpBusy /\ packet = Empty /\ ResendI
  \/ /\ packet # Empty
     /\ IF packet[1] = "offer" THEN Answer(packet[2]) \/ Cached(packet[2])
         ELSE Deliver(packet)

\* In the missing-delivery-service experiment a queued packet can actually be
\* discarded. Resends remain fairly serviced and time continues to the timeout.
DeliveryLoss ==
  /\ Profile = "recover" /\ Fault = "noRecoveryFair" /\ packet # Empty
  /\ packet' = Empty /\ UNCHANGED <<i,r,net,failures,link,sends,meter>> /\ Good

Clock == Advance
  /\ (Profile # "recover" \/ Fault = "slowDelivery" \/ ~ENABLED RecoveryStep)

Moves ==
  \/ Clock \/ Due \/ Start \/ Abort \/ AbortAt("receive") \/ FollowTimeout
  \/ HandshakeStart \/ HandshakeComplete \/ PendingTick \/ DeliveryLoss
  \/ Profile # "recover" /\ (FinishAnswer \/ ExpireOp \/ DiscardOp)
  \/ Profile # "recover" /\ ResendI
  \/ ExpireCandidate \/ RetirePeer
  \/ Core /\ Profile # "recover" /\ \E m \in net : Deliver(m)
  \/ Profile = "recover" /\ RecoveryStep
  \/ Profile \in {"ratesBoth","rollover"}
        /\ \E p \in Ends, tag \in 0..(MaxE+1) : Forged(p,tag)
  \/ Core /\ ActivateI(None)  \* forged/unmatched reply, normally rejected
  \/ Core /\ Fault = "earlyResponder" /\ ActivateR(r.commit) /\ r.commit # None
  \/ Handoff \/ OldDriverFails \/ KeptOpen
  \/ IdentityTimer \/ Ask \/ Work \/ Adoption \/ LocalCompletion \/ ChannelCall

\* A Receive-path seek wakes a local Link Tick immediately. Elapsed time and
\* further Receive calls may precede it. Start here represents a successful
\* start on an opened application record. The Tick request stage is PendingTick.
Next == (IF link.pendingTick
              THEN PendingTick \/ Clock \/ Due \/ Start \/ AbortAt("receive")
         ELSE Moves) /\ UNCHANGED hole
Spec == Init /\ [][Next]_vars

\* Only the single-loss recovery experiment assumes delivery service.
\* New traffic is optional. Only already-counted traffic retries.
Retry == Due /\ i.traffic
\* One timer service first observes the deadline, then discards the token.
\* Only the expiry and signing runs require the observation to occur.
ReservationTimer ==
  DiscardOp \/ (Profile \in {"expiry","race"} /\ ExpireOp)
FairSpec == Spec
  /\ (Fault = "noClockFair" \/ WF_vars(Clock /\ UNCHANGED hole))
  /\ WF_vars(PendingTick /\ UNCHANGED hole)
  /\ WF_vars(ReservationTimer /\ UNCHANGED hole)
  /\ (Fault = "noStartFair" \/ WF_vars(Start /\ UNCHANGED hole))
  /\ (Fault = "noAbortFair" \/ WF_vars(Abort /\ UNCHANGED hole))
  /\ (Fault = "noFollowFair" \/ WF_vars(FollowTimeout /\ UNCHANGED hole))
  /\ (Profile \notin {"expiry","race"}
      \/ Fault = "noExpiryFair"
      \/ WF_vars(ExpireCandidate /\ UNCHANGED hole))
  /\ (Fault = "noRetryFair" \/ WF_vars(Retry /\ UNCHANGED hole))
  /\ (Fault = "noRetireFair" \/ WF_vars(RetirePeer /\ UNCHANGED hole))
  /\ (Profile # "recover" \/ WF_vars(RecoveryStep /\ UNCHANGED hole))
  /\ (Fault = "noIdentityFair" \/ WF_vars(IdentityTimer /\ UNCHANGED hole))
  /\ (Fault = "noAskFair" \/ WF_vars(Ask /\ UNCHANGED hole))

Last(s) == IF Len(s) = 0 THEN None ELSE s[Len(s)]
TypeOK ==
  /\ hole \in Kinds \cup {"none"} /\ packet \in net \cup {Empty}
  /\ i.phase \in {"idle","due","offer","confirm","follow",
                "down","broken","replaced","handshake"}
  /\ i.n \in 0..MaxN /\ i.settled \in 0..i.n /\ i.lastStage \in 0..i.n
  /\ link.keyLeft \in 0..MaxKeyAge /\ link.peerDelay \in 0..T
  /\ Stamp \in Stamps /\ Len(i.outcomes) <= MaxN
  /\ r.op.token \in Tokens \cup {None} /\ r.op.ttl \in 0..T
  /\ r.op.expired \in BOOLEAN
  /\ {i.attemptAge, r.op.age, r.candAge} \subseteq 0..T
  /\ r.withheld \in BOOLEAN
  /\ i.aborts \in 0..3 /\ i.cool \in 0..Gap /\ i.deadline \in 0..T
  /\ i.followAge \in 0..T
  /\ i.resend \in 0..Resend /\ i.traffic \in BOOLEAN /\ i.replace \in BOOLEAN
  /\ i.staged \in Tokens \cup {None} /\ IE \in 0..MaxE /\ RE \in 0..MaxE
  /\ i.log \in Seq(Tokens) /\ r.log \in Seq(Tokens)
  /\ r.cand \in Tokens \cup {None} /\ r.commit \in Tokens \cup {None}
  /\ r.live \in BOOLEAN /\ r.built \in [1..MaxN -> 0..Versions]
  /\ r.votes \subseteq Tokens /\ net \subseteq (Kinds \X Tokens)
  /\ {r.ansWait,r.replyWait,r.openWait,r.enc} \subseteq 0..Resend
  /\ {r.candTTL,r.openerTTL} \subseteq 0..T
  /\ \A p \in Ends : failures[p] \in Seq(1..Resend)
  /\ link.role \in Ends /\ link.low \in BOOLEAN
  /\ link.channel \in 0..(Adoptions+1)
  /\ link.age \in 0..MaxKeyAge /\ link.since \in 0..(IdentityInterval+Quarter)
  /\ link.check \in (0..T) \cup (0..(IdentityInterval+Quarter))
  /\ link.alarm \in {"first","retry","held","off"} /\ link.asked \in BOOLEAN
  /\ link.reasons \subseteq {"aborts","age","identity","rebuild"}
  /\ link.nextRX \in Tokens \cup {None}
  /\ link.work \subseteq {"own","peer"}
  /\ link.kept \in Seq((1..Adoptions) \X (0..T))

\* Compare the entire common activation history, including distinct answers
\* made anew to the very same offer. Temporary one-way epoch lag is legal.
Agreement ==
  /\ RE <= IE /\ IE <= RE+1
  /\ \A j \in 1..RE : r.log[j] = i.log[j] /\ r.log[j][1] = j
  /\ \A j \in 1..IE : i.log[j][1] = j
Authorized ==
  /\ bad # "confirmation"
  /\ \A j \in 1..IE : i.log[j] \in r.votes
  /\ \A j \in 1..RE : j <= IE /\ r.log[j] = i.log[j]
CandidateOrder == [][(r.cand # None /\ r'.cand # None /\ r'.cand # r.cand)
                         => r'.cand[2] > r.cand[2]]_vars
CompletionOnce == bad # "completionOnce"
\* Ages count elapsed Clock steps, saturating at T. No gate reads an age.
AttemptLifetime ==
  /\ bad # "attemptLifetime"
  /\ (i.phase \in {"offer","confirm"} => i.deadline = T - i.attemptAge)
CandidateLifetime ==
  /\ bad # "candidateLifetime"
  /\ (r.op.token # None => r.op.ttl = T - r.op.age)
  /\ (r.cand # None => r.candTTL = T - r.candAge)
CachedAnswer == bad # "cachedAnswer"
ResendBound ==
  \A j \in 1..Len(sends) : sends[j][4] =>
    \A k \in 1..(j-1) :
      <<sends[k][2],sends[k][3]>> # <<sends[j][2],sends[j][3]>>
SignatureBound == \A p \in Ends : Len(meter.fail[p]) <= 4
VerificationAdmission == bad # "verification"
EncapsulationBound == Len(meter.enc) <= 1
Authenticates ==
  /\ bad # "signature"
  /\ \A p \in Ends : \A j \in 1..Len(meter.fail[p]) :
       meter.fail[p][j][2] = meter.fail[p][j][3]

\* Count actual abort outcomes following the last actual completion.
RECURSIVE Streak(_)
Streak(h) == IF h = <<>> THEN 0 ELSE IF h[Len(h)][2] = "complete" THEN 0
             ELSE 1 + Streak(SubSeq(h,1,Len(h)-1))
EscalationStep ==
  LET h == i'.outcomes
      streak == Streak(h)
  IN /\ i'.aborts = (IF Owned THEN streak % 3 ELSE streak)
     /\ ((h # i.outcomes /\ Len(h) > 0) =>
          (IF h[Len(h)][2] = "abort" THEN
             /\ (i'.phase = "down") = (~Owned /\ streak = 3)
             /\ i'.replace = (i.replace \/ (Owned /\ streak % 3 = 0))
           ELSE i'.phase = "idle"))
     /\ bad' # "followReport"
Escalation == [][EscalationStep]_vars

\* Signing returns an output of the original Receive call. Its supplied
\* timestamp, kept independently in the encapsulation history, dates the send.
AnswerClockStep ==
  LET wait == IF meter.enc = <<>> THEN 0
              ELSE Resend -
                   ((Stamp+Resend-meter.enc[Len(meter.enc)][1]) % Resend)
  IN (r.op.token # None /\ ~r.op.expired /\ r'.op = NoOp
       /\ r'.cand = r.op.token)
       => r'.ansWait = wait
AnswerClock == [][AnswerClockStep]_vars

LateAnswerStep ==
  (r.op.expired /\ r.op.token # None /\ r'.op = NoOp /\ r'.live
    /\ RE = Len(r'.log)) =>
    /\ net' = net /\ sends' = sends /\ r'.published # r.op.token
    /\ IF Owned THEN r'.cand # r.op.token
       ELSE r'.cand = r.op.token /\ r'.withheld
WithheldSilent == (r.withheld /\ r.cand # None) =>
  (Frame("answer",r.cand) \notin net /\
   \A j \in 1..Len(sends): <<sends[j][2],sends[j][3]>> # Frame("answer",r.cand))
LateAnswer == [][LateAnswerStep /\ WithheldSilent']_vars

AttemptState ==
  /\ (Pending => i.n = i.settled+1)
  /\ (~Pending /\ i.phase # "handshake" => i.n = i.settled)
  /\ (i.phase = "follow" => Last(i.log) = i.staged)
  /\ (i.phase = "handshake" => i.n = i.settled+1)
  /\ (r.cand # None => r.cand[1] = RE+1 /\ Newer(r.cand[2],r.commit))
  /\ (r.commit # None => r.commit \in r.votes /\ r.commit[1] = RE+1)

CommitmentEvidence == \A x \in r.votes : Frame("confirm",x) \in net
CommitmentStep ==
  (r.commit # None /\ r'.live /\ Len(r'.log) = RE /\ r'.commit # r.commit)
     => (r'.commit # None /\ r'.commit[2] > r.commit[2])
CommitmentPersists == [][CommitmentStep]_vars
ScheduleStep ==
  /\ ((i.phase = "offer" /\ i'.phase = "confirm") => i'.deadline = i.deadline)
  /\ ((i.phase \in {"offer","confirm"} /\ i'.phase = "idle") => i'.cool = Gap)
  /\ ((i.phase = "follow" /\ i'.phase = "idle") => i'.aborts = 0)
  /\ ((i'.n # i.n) => (i'.n = i.n+1 /\ ((i.cool = 0 /\ i.phase = "due")
                          \/ (i.phase = "idle" /\ i'.phase = "handshake"))))
  /\ ((i.phase = "handshake" /\ i'.phase = "idle") =>
       i'.cool = (IF i'.outcomes[i'.n][2] = "complete" THEN 0 ELSE i.cool))
  /\ ((r.cand # None /\ r'.cand = r.cand) => r'.candTTL <= r.candTTL)
Schedule == [][ScheduleStep]_vars

KeptBound == Len(link.kept) <= 8
KeptDuration == bad # "retentionTime"
KeptEviction == bad # "eviction"
ApiRouting == bad # "routing"
KeptOnlyReceives == bad # "keptOnly"
KeptLive ==
  /\ \A j \in 1..Len(link.kept) : link.kept[j][2] > 0
  /\ \A j \in 2..Len(link.kept) : link.kept[j-1][1] < link.kept[j][1]
                                     /\ link.kept[j-1][2] <= link.kept[j][2]
RetiredState ==
  /\ (link.nextRX # None => 1 \in KeptIDs(link))
  /\ ((Profile = "handoff" /\ link.channel = 2) =>
       IF link.role = "I" THEN i.phase = "replaced" ELSE ~r.live)
KeptReceiveStep ==
  (link.nextRX # None /\ link'.nextRX = None /\ 1 \in KeptIDs(link'))
     => (net' = net /\ i'.log = i.log /\ r'.log = r.log)
KeptSilent == [][KeptReceiveStep]_vars
FirstAlarm ==
  (LocalTimers /\ link.alarm = "first") =>
  LET wait == IdentityInterval + (IF link.low THEN 0 ELSE Quarter)
      first == IF link.since < wait THEN wait - link.since ELSE 0
  IN link.check = (IF first >= link.peerDelay THEN first ELSE link.peerDelay)
IdentitySchedule == bad # "identity"
SealPolicy == bad # "currentAPI"
AgeSeek ==
  (LocalTimers /\ link.channel # 0)
    => (("age" \in link.reasons) = (link.age = MaxKeyAge))
RequestDue ==
  LocalTimers /\ link.reasons # {} /\ "own" \notin link.work /\ ~link.asked
RequestPolicy ==
  RequestDue <=> ENABLED ((IF link.pendingTick THEN PendingTick ELSE Ask)
                          /\ link'.asked /\ UNCHANGED hole
                          /\ link'.requestLog = <<"tick",Stamp,link.reasons>>)
RenewalStep ==
  (Profile = "joined" /\ IF link.role = "I"
                         THEN i.phase = "follow" /\ i'.phase = "idle"
                         ELSE Len(r'.log) > RE)
    => (link'.age = 0 /\ link'.reasons = link.reasons \ {"age"}
        /\ link'.check = link.check)
LinkDriverStep ==
  LET h == i'.outcomes
  IN /\ ((LocalTimers /\ link.role = "I" /\ link.channel = 1 /\ h # i.outcomes
          /\ Len(h) > 0 /\ h[Len(h)][2] = "abort" /\ Streak(h) % 3 = 0) =>
         /\ link'.channel = link.channel /\ "aborts" \in link'.reasons
         /\ i'.aborts = 0
         /\ (~link.asked /\ "own" \notin link.work =>
              IF h[Len(h)][3] = "receive" THEN link'.pendingTick /\ ~link'.asked
              ELSE link'.asked /\
                     link'.requestLog = <<"tick",Stamp,link'.reasons>>))
     /\ (link.pendingTick /\ ~link'.pendingTick /\ RequestDue =>
          link'.asked /\ link'.requestLog = <<"tick",Stamp,link'.reasons>>)
     /\ ((LocalTimers /\ link.role = "I" /\ i.phase = "follow"
          /\ i'.phase = "down" /\ link.channel = 1) =>
          (link'.channel = 0 /\ "rebuild" \in link'.reasons /\ link'.asked))
UnusableDestroyed ==
  [][(Profile = "handoff" /\ link.channel = 1
      /\ link'.channel = 2
      /\ (IF link.role = "I" THEN i.phase \in {"down","broken"}
          ELSE ~r.live)) =>
    (1 \notin KeptIDs(link') /\ link'.nextRX = None)]_vars
SpecLiteralFallback == [][(~link.low /\ "identity" \notin link.reasons
    /\ "identity" \in link'.reasons) => link.peerDelay = 0]_vars
LinkEscalation == [][LinkDriverStep]_vars
Renewal == [][RenewalStep]_vars

DueOutcome ==
  \A n \in 1..MaxN : (i.phase = "due" /\ i.n+1 = n) ~> (i.settled >= n)
InitiatorProgress == \A n \in 1..MaxN : (Pending /\ i.n = n) ~> (i.settled >= n)
InstalledTokens == (1..MaxE) \X (1..MaxN) \X (1..Versions)
CandidateProgress == \A x \in InstalledTokens : (r.cand = x) ~> (r.cand # x)
WithheldExpires == \A x \in InstalledTokens :
  (r.cand = x /\ r.withheld) ~> (r.cand # x)
ReservationReleased ==
  (r.op.token # None /\ r.op.ttl = 0) ~> (r.op.token = None)
CommitmentProgress ==
  \A x \in InstalledTokens :
    (r.commit = x) ~> (r.commit # x)
ResponderProgress == CandidateProgress /\ CommitmentProgress
KeptExpires ==
  \A id \in 1..Adoptions : (id \in KeptIDs(link)) ~> (id \notin KeptIDs(link))
LossRecovered == (i.phase = "due") ~> (IE = 1 /\ RE = 1 /\ i.phase = "idle")
IdentityServiced ==
  (LocalTimers /\ link.alarm \in {"first","retry"} /\ link.check = 0)
     ~> (link.alarm \notin {"first","retry"} \/ link.check > 0
          \/ link.channel = 0)
SeekServiced == RequestDue ~> (~RequestDue \/ link.asked)
FallbackStep ==
  (link.alarm = "held" /\ link'.channel = link.channel
    /\ "peer" \notin link'.work)
    => (link'.alarm = "retry" /\ link'.check = T)
FallbackRearmed == [][FallbackStep]_vars

\* Focus the paired fallback runs on a last peer departure just before the
\* armed alarm is due. The Link runs check every departure time.
NearAlarmDeparture ==
  (~link.low /\ link.alarm \in {"first","retry"} /\
   "peer" \in link.work /\ "peer" \notin link'.work) => link.check = 1

NoFourthCompletion ==
  ~(i.n = 4 /\ i.phase = "idle" /\ i.replace /\ IE = 1 /\ RE = 1)
NoFourthSupersession ==
  [][~(i.replace /\ r.commit[2] = 3 /\ r'.commit[2] = 4)]_vars
NoPendingStart == [][~(link.pendingTick /\ link'.pendingTick /\
                        i.phase = "due" /\ i'.phase = "offer")]_vars

\* After emission, these captures can never again be accepted once their
\* consumer is past the indicated slot. Preserve vote evidence separately.
ReplayRelevant(m) ==
  LET k == m[1]
      x == m[2]
  IN CASE k = "offer" -> r.live /\ x[1] = RE+1 /\ Newer(x[2],r.commit)
       [] k = "confirm" -> r.live /\ x \in {r.cand,r.commit}
       [] k = "answer" -> i.phase = "offer" /\ x[2] = i.n
       [] k = "reply" -> i.phase = "confirm" /\ x = i.staged
       [] k = "openI" -> r.live /\
                        (x = r.commit \/ (x = Last(r.log) /\ r.openerTTL > 0))
       [] OTHER -> i.phase = "follow" /\ x = i.staged
ReplayView == <<i,r,{m \in net : ReplayRelevant(m)},CommitmentEvidence,
                failures,link,bad,hole,packet,sends,meter>>
=============================================================================
