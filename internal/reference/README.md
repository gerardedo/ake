# `edo.dev/ake/internal/reference`

This package is an executable integration example, not a production service.
It shows how the core AKE fits around an untrusted directory, an authoritative
single-use OTK store, explicitly configured identity trust, SPK rotation, and
application control messages.

## Pairwise flow

`Party.Publish` drives `prekey.Manager`: the initial call stages and publishes
a signed-prekey epoch, while later calls use its atomic replenishment path.
The in-memory backend implements both `prekey.Backend` and
`ake.OneTimePreKeyStore`. `Directory.FetchForHandshake` atomically removes one
public OTK record; strict v1 refuses an empty inventory rather than degrading
to another handshake.

`Party.Send`:

1. fetches a bundle and reserved OTK record;
2. checks the requested party id and explicitly configured trusted identity;
3. verifies bundle freshness and both signatures;
4. calls `ake.Initiate` and seals one payload.

What `Party.Send` returns is this package's own `Envelope` type: a handshake
with its first payload, whose `PendingSession` the receiver retains. It is
not `ake.Envelope`, the library's stateless one-shot message, which
`Party.SealTo` and `Party.OpenFrom` use. Where this document says "envelope"
without that qualification it means the first.

`Party.Receive` selects the exact SPK epoch, calls `ake.Accept` with the
backend as its `ake.OneTimePreKeyStore`, and confirms the session by opening
the first payload. The tombstone is recorded before the private pair is
returned to `Accept`, which scrubs it before `Open` runs, so a failed open still
burns the OTK. The reference retains the resulting `PendingSession` for five
minutes in a 64-entry cache keyed by the initial message's authenticated
content digest, which excludes the randomized composite-signature witness,
with at most eight entries for one trusted identity. A retransmission of that
authenticated content, including one with another valid signature witness,
retries `Open` directly instead of calling `Accept` against the tombstone. A
production service needs its own
bounded lifetime, capacity, and per-peer policy. `Party` does not implement the
store itself: holding a `*Party` never yields a private OTK. An envelope naming
an already tombstoned OTK with no retained pending state is refused with the
opaque `ake.ErrAuthentication` result. Cache capacity never blocks a valid
first record: `Party.Receive` attempts the authenticated open before deciding
whether failed confirmation state needs retention. Retaining a failed open at
a limit evicts the oldest entry from the same identity when it has one;
otherwise it evicts the oldest entry of whichever identity holds the most, so
identities that fill the cache between them lose their own entries before a
peer holding a single one does. A separate 1,024-entry FIFO caches
fingerprints of successfully opened envelopes for cheap exact-replay
rejection. Evicting a fingerprint does
not re-enable the replay: the authoritative OTK tombstone remains the barrier.

After `Party.Close`, every error-returning `Party` operation except the
idempotent `Close` reports `ErrPartyClosed`; accessors such as
`PublicIdentity` and `GroupKeyID` return zero or empty values.

The reference state is in memory and `Party` is deliberately single-goroutine.
The backend uses the same stage, publish, replenish, retirement, consumption,
and tombstone boundaries a durable adapter needs, but loses all state with the
process. A production adapter must persist them transactionally. Restores and
replicas must never let an older private record override a newer tombstone.
A consumed private pair must leave no readable copy in any backup, replica,
log or snapshot, and across all replicas of one store a pair must go to at
most one taker (`SPEC.md` section 16).

## Rotation

Every OTK signature names one SPK id. Rotating the signed prekey therefore
publishes a fresh OTK inventory for the new epoch. Reserved old-epoch records
may remain available locally only during the bounded grace window in which the
previous SPK private is retained. `DropPreviousSignedPreKey` ends that window.

Rotation uses `prekey.Manager` and its bounded grace epoch. The illustrative
backend atomically stops its in-memory reservations and tombstones remaining
OTKs when grace ends. It is still not durable: it cannot reconcile a crash,
coordinate another process, or prevent storage rollback.

`ReplenishIfLow` adds records without relisting any OTK already reserved by the
directory.

Publication follows the `prekey.Rotation` contract. A failed `Stage`, or a
first `Publish` that wraps `prekey.ErrNotPublished`, aborts the candidate. Any
other `Publish` error is ambiguous and permits only retrying `Publish` on the
same `Rotation`. After a few bounded retries, `Party` keeps the unsettled
`Rotation`; later calls to `Publish`, `RotateSignedPreKey`, `Restart`, or
`Close` resume it and report `prekey.ErrRotationPending` while it remains
unsettled. A durable adapter must keep the `Rotation` in the same way, or
reconcile the backend's candidate before `RestoreManager` after a crash.
Within one process a pending value that the caller did not keep is not
lost: `Manager.PendingRotation` returns the `Rotation`, and
`Manager.PendingReplenishment` a pending batch, for as long as its `Publish`
or `Commit`, or its `Abort`, has not succeeded. `Party` holds the `Rotation`
from before `Stage` runs, marked for abort until `Stage` returns nil, so a
backend `Stage` that panics or exits its goroutine leaves a candidate the
next call aborts rather than one nobody owns.

A replenishment whose `Commit` fails is abandoned with `Replenishment.Abort`,
which never calls the backend: a batch that committed stays public, and one
that did not is dropped. `Party` holds the batch from before `Commit` until
that `Abort` succeeds, so after an abnormal `Commit` the next `Publish`,
`RotateSignedPreKey`, `DropPreviousSignedPreKey`, `Restart`, or `Close`
abandons it first and otherwise reports `prekey.ErrReplenishmentPending`.

## Record channel lifecycle and restart

`Example_recordChannel` carries the pairwise lifecycle through the record
layer using the exported `EstablishConfirmedSessions`,
`EstablishRecordChannels`, and `RekeyRecordChannels` helpers. It confirms the
responder before creating channels, binds a caller-chosen channel id through
`AppInfo`, exchanges reordered records, rejects a replay, and stages a fresh
authenticated handshake as record epoch 1, carrying the confirmation and the
reply through the old epoch. The rekey follows the procedure of SPEC
section 11 step by step, and the helper differs from a deployment in one
respect. These synchronous helpers are for executable orchestration
examples and will be handed nothing more once a step has returned, so where
a deployment's initiator keeps waiting for a matching value and withdraws
only when its timeout ends, the helper's initiator calls `AbortRekey` at
once and sends nothing; the current epoch stays usable, and the next call
to the helper succeeds, because the next attempt's confirmation releases a
responder still committed to the withdrawn one. A failure after the
initiator has activated destroys both reference channels and requires
rebuilding.

These three helpers call the `Channel` rekey methods directly, one step
after the other over a path that loses nothing. They show the steps and the
checks; they do not show what a deployment needs when records are lost,
delayed or reordered.

`DriverLink` shows that. It joins two parties' `record.Driver`s by an
in-process link that can lose records and has a clock the caller advances,
and it is the reference for the rekey of an application built on the
Driver. Despite its name it is not a `record.Link`: it is this package's
wiring of two Drivers over one simulated path, and `LinkPair` below is the
reference for a `record.Link`.

- `EstablishDriverLink` performs a handshake whose first record is marked
  `record.PurposeNewChannel` and builds a Driver on each side.
- `StartRekey` performs a handshake marked `record.PurposeRekey`. The
  responder reads the mark with `record.OpenHandshakePurpose` and either adds
  the handshake to its Driver or builds a new Driver, so it never mistakes
  a rebuild for a rekey. This in-process reference then drops the old
  Driver at once, which SPEC section 11 ("Rebuilding") forbids in a
  deployment: there a handshake that arrives destroys nothing, and
  `LinkPair` shows the replacement that is safe.
- `Advance` is the application's loop: pass each record to `Driver.Receive`,
  send what it returns even when the output says the record was dropped,
  stop only on an error, and call `Driver.Tick`.
- `Rebuild` replaces both Drivers at once, after a restart or a
  `record.DriverRebuildRequired` event. Only this in-process link can do
  that: it sees both parties, and its handshake path loses and delays
  nothing. It puts a `DriverLink` back in working order for the rekey tests
  and is not a procedure for a deployment.

The Driver does the rest: it resends the confirmation, keeps one early
confirmation, retransmits the first record of a new epoch from either side,
and times out. `Example_driverLink` runs data, a rekey, a restart and a
rebuild. `TestDriverLinkRekeysOverLossyLink` rekeys about 35 times per run
with a quarter of the records lost in each direction, including runs in
which the responder sends nothing of its own.

`LinkPair` is the reference for replacing a channel, and for an application
built on `record.Link`. It gives each party a Link toward the other and
joins them by a record path and a handshake path that can both lose what
they carry. Each end does only what one endpoint can do: it sees its own
Link and what reaches it.

- An end prepares one handshake at a time, keyed on the output's
  `Request`. When a Link's output has `NeedHandshake` and no preparation is
  running, the end keeps its `Request` and begins one: the fetch of the
  peer's bundle, which takes `LinkPair.FetchDelay` at that end, zero unless
  a test sets it. The end goes on receiving and running its timer
  meanwhile. A `NeedHandshake` that comes while a preparation runs begins
  nothing: with the same `Request` it repeats the request, and with another
  it is a request the Link made since, which the running preparation
  answers; `LinkPairReport.Repeats` counts both.
- When the fetch has returned the end clears the `Request` it kept and reads
  `Link.Status` before it reserves anything. Unless `Seeking` is true,
  `Attempt` is false and `StartAfter` is not after the present time, the
  preparation stops there with no one-time prekey reserved and no call to
  the Link, and `LinkPairReport.Stopped` counts it. Otherwise the end
  reserves a one-time prekey, initiates, seals the handshake's first record
  with `Link.SealPurpose` and calls `Link.StartChannel`. If the
  handshake cannot be made, as when the peer publishes no prekey, it calls
  `Link.CannotInitiate` and sends the hint the Link asks for. If
  `StartChannel` refuses the handshake, the end zeroes the Session and
  waits for the next `NeedHandshake`.
  `TestLinkPairSlowFetchPreparesOneHandshakeAndStopsALateOne` runs a fetch
  that outlasts several requests.
- What the reference does not do is what the documentation of package
  `record` advises an application that expects to be slow: call
  `Link.CannotInitiate` first, send the hint, and then prepare. A
  `LinkPair` end calls `CannotInitiate` only after a handshake could not be
  made, so an end that restarted sends nothing for the whole of its fetch,
  and a peer that still holds the earlier channel and does not probe it
  does not notice the restart in that time.
- For a handshake that arrives it calls `Link.OfferHandshake` with the
  digest first, accepts only if the Link says so, and passes the pending
  session to `Link.AcceptHandshake`.
- `Advance` is the loop: frames to `Link.Receive`, hints to
  `Link.ReceiveHint`, then `Link.Tick` when `Link.Wake` reports a time
  that is not zero and has come. A Link that has not been ticked reports a
  time that has passed, so a new Link is ticked at once with no flag of the
  end's own.
- `Restart` gives one end a new Link, as a process restart does. Nobody
  tells the other end. `TestLinkPairComesBackAfterARestart` restarts either
  party, or both, and the pair settles on one channel again;
  `TestLinkPairHintWhenThePeerPublishesNoPrekeys` restarts a party that
  cannot start a handshake; `TestLinkPairOverLossyPaths` does it with a
  fifth of everything lost. `Example_linkPair` runs the sequence.

`Delivery` is the reference for what a Link leaves to the application:
acknowledged delivery. Over one `record.Link`, messages passed to
`Delivery.Send` are handed to the peer's application in the order sent,
across loss, duplication, reordering, cuts of the path, rekeys and the
replacement of the channel. How often depends on whether the ends keep
their Deliveries:

- While both ends keep their `Delivery`, every message is handed over
  once, in order.
- When an end makes a new `Delivery`, as every restart of its process does,
  a message is handed over at least once. The duplicates are among the
  messages the other end's output counts as `Unconfirmed`, and what the
  lost `Delivery` had taken and not handed on is gone with it. They are
  handed over twice at the end that made the new `Delivery`, which is told
  nothing of them. Either end may be that end, so an
  application that handles every message exactly once puts an identifier
  of its own in each message and keeps, at each end, the identifiers of
  the messages it handled in durable storage, committed with the handling.
- When both ends make a new one at the same instant, no message is handed
  over twice: what the lost Deliveries held is gone, and a new `Delivery`
  takes messages only from frames sealed for its own stream (none in 300
  such runs). Neither output says anything, except where the first frame a
  new `Delivery` opens is a late one of the peer's lost `Delivery`, sealed
  for no stream: it takes that stream as the one it receives, so the first
  frame of the peer's new `Delivery` reports `PeerRestarted` there, and the
  messages it counts as `Unconfirmed` were never handed over. When the
  second end makes its new one a moment after the first, the case of one
  end applies to each loss. Where the second loss comes before the end that
  kept its `Delivery` opened a frame of the first's new one, neither end is
  told anything, as for losses at the same instant. Measured on a path that
  loses a tenth of the frames, duplicates three tenths and delays them by
  5 to 600 ms, with ten messages a second each way throughout: 5 seconds
  of traffic, then one end made its new `Delivery` and the other made its
  own 0.1 to 3 seconds later in steps of 0.1 s, then 10 seconds more of
  traffic; either end first, half the runs with a new Link at each loss
  and half over the Link in use, 120 runs. Up to 14 messages a run were
  handed over twice, every one of them counted as `Unconfirmed` by its
  sender. The runs draw from one set of seeds; other seeds give other
  counts, higher ones as well.

Like a Link it does no I/O and reads no clock. The application passes every
frame of the record path to `Delivery.Receive` in place of `Link.Receive`,
calls `Delivery.Tick` in place of `Link.Tick` when `Delivery.Wake` says it
is due, and sends what each output holds. Until a call has passed it a
time, a `Delivery` reports from `Wake` a time that has passed, as a Link
does until its first `Tick`, so its first `Tick` is due at once. After a
pause in which frames queued up, of its own process or of its reading of
the path, it passes all of them to `Receive` before it calls `Tick`, which
is the Link's rule too.
The times it is passed must never go backwards, which is the Link's rule as
well: `time.Now()` as it is, with its monotonic reading. A `Delivery` keeps
the time at which each of its waits ends, as a Link does. With times set
back, a wait that was running ends later by as much as they were set back:
a frame waiting to be sent again, an acknowledgement that is due, the report
of a stall. A wait that begins afterwards ends when it should
(`TestDeliveryTimesSetBackLengthenTheWaitsThatWereRunning`). So what a step
back costs depends on what was waiting when it came. With one end's times
set back by ten minutes and that end passed 3,000 messages in the next five:
with nothing waiting at the step its peer was handed all of them
(`TestDeliveryTimesSetBackWithNothingWaitingDelayNothing` holds that for 300
messages); with the step in the middle of traffic both ways, measured over
twenty runs on each path, it was handed all of them in every run on a path
that loses nothing, and in all but three and all but two runs, which lacked
up to four messages, on paths that lose a twentieth and a tenth.

`Tick` is the one call that reports a stall, and a `Tick` that finds the
report more than `ResendInterval` overdue makes none: the application did
not run its timers when `Wake` said so, and the acknowledgements that end
the stall may wait in its queue. The report is put off by sixteen
`ResendInterval`s from that `Tick`, 4 seconds with the defaults, and by
`StallAfter` where that is less: the longest a frame waits before it is sent
again. An acknowledgement read in that time starts `StallAfter` over.
Without one, a `Tick` that comes no more than `ResendInterval` after the end
of that time reports, and a later one puts the report off again, the
process having stopped a second time or being as busy as before. The times
a report is put off by add up to `StallAfter` at the most, and the `Tick`
that finds it due after that makes it, however late it is itself
(`TestDeliveryReportsAStallFromTickAlone`,
`TestDeliveryPutsAnOverdueReportOffWhileItsTicksAreLate`).

So an application that calls `Tick` when `Wake` says so, or up to
`ResendInterval` later, is told of a lasting stall once every `StallAfter`.
One whose `Tick`s are later than that is told of every stall all the same,
and less often: two reports are `StallAfter` apart at the least, and twice
`StallAfter` and the time its `Tick`s between them were late at the most.
Through a cut of an hour, with each `Tick` the same time after the time
`Wake` reported: 120 reports with `Tick`s on time, 65 with `Tick`s 251 ms
late, 34 with 5 s and 11 with 31 s
(`TestDeliveryReportsEveryStallToAnApplicationWhoseTicksAreLate`).

Without the putting off, the order decides whether an application that
tests its channel at every report replaces a channel that works. Over the 36
schedules of `TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp`,
in which this end's process stops for longer than `StallAfter` after a
report and resumes with the peer's acknowledgements queued, a `Tick` that
reported whenever `StallAfter` had passed did this: the whole queue passed
before `Tick`, no report and no `Rebuild`; `Tick` before the first queued
frame, a report in all 36 and no `Rebuild`, the Link probing or seeking;
`Tick` after one queued frame, a report and a `Rebuild` in 23; after two
frames in 16, after three in 11, after five in 7, after ten in 1, and after
twenty or more in none. With the report put off, none of these orders makes
a report or a `Rebuild` in any of the schedules, which the test holds.
Neither does a process that stops again for 20 seconds after that `Tick`,
with the rest of its queue unread, and calls `Tick` before it reads on
(`TestDeliveryReportsNoStallWhenItsProcessStopsAgainWithItsQueueUnread`):
that second `Tick` finds the report overdue again and puts it off again,
and the acknowledgements in the rest of the queue are read before it is due.

What is put off is the report of the `Delivery`, and nothing of the Link.
The same `Tick` runs the Link's timers, and the Link allows a queue one of
its own resend intervals where the deadline of a probe or a confirmation is
more than `RekeyTimeout` past, and none where it is less (SPEC section 13,
rule 15): an application that
calls `Tick` first and passes its queue later than that has a Link that
probes, seeks or replaces a channel that works, with no report from its
`Delivery`. Over the same schedules, with `Tick` before the first queued
frame and the queue 1.1 seconds later, the pair ended on another channel in
35 of the 36, against 14 with the whole queue passed before `Tick`. The
`Delivery` is silent through it and the Link is not: in each of those 35
the Link's events of the resume, `LinkStalled` and `LinkReplaced`, are in
`DeliveryOutput.Link.Events`, which is where an application learns of it. So
the rule stands for a `Delivery` as for its Link: the whole queue first,
then `Tick`.

One case of the report itself is left to the order: a queue that the
application is reading when the report comes due, or no more than
`ResendInterval` after that, as when its pause ended just before that time,
or a second stop ended at the time the report was put off to.
A `Tick` among the queued frames is on time then, and reports; an
application that passes all of its queue before it calls `Tick` has no such
case.

The application goes on
acting on the Link's own output, which `DeliveryOutput.Link` passes on
without `Send`, `Plaintext` and `Delivered`: the Link's frames are in the
output's `Send` once, and what the Link opened is the `Delivery`'s to read
(`TestDeliveryOutputLinkHasNoFramesAndNoPlaintext`). A record the peer
sealed on its Link directly, with no `Delivery` or beside one, is no frame:
the `Delivery` drops it and counts it in `DeliveryStatus.NotFrames`, the
one trace it leaves
(`TestDeliveryCountsTheRecordsThatAreNoFrameOfADelivery`). That holds for
a record that begins with the kind of a frame and is as long as a header
as well: every frame carries a fixed marker after its kind, and a record
without it is no frame, so the streams it would seem to name never have
the receiver report `PeerRestarted` for nothing. A record of the
application's carries the marker by accident with a chance of about
2^-64; only one written to pass for a frame is taken as one
(`TestDeliveryKeepsReceivingAfterARecordThatBeginsWithAnotherByte`,
`TestDeliveryCountsARecordThatBeginsWithTheKindOfAFrameWithoutTheMarker`).
It goes on running the
handshakes, and calling `Probe`, `StartRekey` or
`Rebuild` on the Link itself, from any goroutine. It makes one call on the
`Delivery` at a time, which is all it serialises: a frame's channel, epoch
and sequence number are its record's, which the sender takes from
`Link.SealNumbered` and the receiver from `LinkOutput.OpenedAt`, so a
record that another goroutine has the Link seal during a call of the
`Delivery` takes a number and nothing else
(`TestDeliveryDeliversWithRecordsSealedBesideItFromAnotherGoroutine`). So
`NotFrames` rises for one cause: a peer that seals on its Link beside its
`Delivery`.
A `Delivery` counts with the `MaxSkip` and the `ReplayWindow` its Link was
made with, which the Link's status reports. Zero in `DeliveryOptions`
means the Link's, and a value that is not the Link's is refused:
`NewDelivery` returns an error wrapping `ake.ErrUsage` for it, and
`SetLink` for a Link made with other values than the `Delivery` counts
with (`TestNewDeliveryCountsWithItsLinksLimitsAndRefusesOthers`). The check
is made, and belongs in a port, because nothing else shows a difference.
What it prevents happens on a path that loses frames: there a `Delivery`
that counted with higher values than its Link's would stop delivering for
good, with no error from any call. With both made to count
with a `MaxSkip` and a `ReplayWindow` of 256 over Links of 64, which only a
test can do, twenty minutes after a cut of two minutes neither backlog had
drained and no message was handed over in the last ten of those minutes,
with the channel kept and no handshake performed. Each end reported
`DeliveryUnacknowledged` every `StallAfter`, as it does through a cut, and
each Link refused every frame of the peer's `Delivery` that arrived in
those ten minutes as older than its replay window, `record.ErrTooOld` in
`DeliveryOutput.Link.Dropped`, hundreds of times, and none as too far ahead
(`TestDeliveryCountingWithLimitsAboveItsLinksStopsDelivering`).
The decisions are stated with their reasons in the type's documentation,
and six of them are easy to miss in a layer written from scratch:

- Messages have their own numbers and the acknowledgement is cumulative,
  both inside the sealed plaintext. Each frame also states its sender's
  position, and its own epoch and sequence number are its record's, which
  the Link reports to both ends (`Link.SealNumbered`,
  `LinkOutput.OpenedAt`). The position is one more than the
  sequence number of the peer's frame it opened latest, which is the one
  sealed latest of those it opened: the highest epoch and, within it, the
  highest sequence number. `NextSequence` less the position the peer
  reported is the distance: how many numbers past the
  one the peer expects next the next record sealed would be, at the most.
  The peer refuses a record more than `MaxSkip` past the one it expects
  next, and a `Delivery` seals nothing at a distance of `MaxSkip` or more,
  with one exception: the two acknowledgements of the fourth item below,
  which a `Delivery` seals in a numbering it did not see begin, at whatever
  distance it counts there.
  The Link's own records count in the distance from when they are sealed,
  because nothing tells a `Delivery` which of them the peer opened. The
  fractions of `MaxSkip` below are whole numbers of records, each taken
  from `MaxSkip` divided by 4, by 8 or by 2 without the remainder: three
  quarters are three times `MaxSkip`/4 and seven eighths seven times
  `MaxSkip`/8, which is 48 and 56 with the default of 64, and 45 and 49
  with a `MaxSkip` of 63
  (`TestDeliveryCountsItsFractionsOfMaxSkipWithoutTheRemainder`). The
  distance decides what may be sealed:
  - messages, up to a quarter of `MaxSkip` unacknowledged at a time, while
    it is under three quarters;
  - an acknowledgement while it is under seven eighths, and one that
    answers a frame which opened for the first time while it is under
    `MaxSkip`;
  - from one half, when nothing is sealed and unacknowledged, one
    acknowledgement marked to be answered, which asks for the peer's
    position and is sent again as the same bytes until the peer reports
    it: it goes out five times, the wait doubling, and then again whenever
    a record of the peer's opens. Without it, probes that pass on an idle channel use the distance
    up and the next message is never sealed;
  - two acknowledgements, and no more in one numbering, past the limit that
    stops them, when only records sealed before the `Delivery` first saw
    the numbering put the distance there: a new `Delivery` over a channel
    in use counts every earlier record as if the peer had opened none, and
    the answer to either acknowledgement reports the peer's position;
  - past these limits nothing but the last frame again, as the same bytes.
- Acknowledgements wait a short time and ride on any message sealed
  meanwhile. Each one takes a sequence number, and they alone can carry the
  numbering past a frame that was lost.
- A frame that is not acknowledged is sent again as the same bytes, which
  takes no number, until `NextSequence` has left it more than the replay
  window behind. Then the message is sealed again under a new number,
  because the old frame may be refused as too old for good. How long a
  frame waits follows the time acknowledgements take, as a transport's wait
  does: the time is measured from the messages that went out once, one
  measurement for each acknowledging record, smoothed with its deviation as
  RFC 6298 does it, but for the start: the first measurement is the time and
  an eighth of it the deviation, where RFC 6298 takes half, so that the
  first wait after it is one and a half times that measurement and not
  three times it. The first wait is that time plus four times the
  deviation, and `ResendInterval` where that is less. Each further wait is
  double the one before, up to sixteen intervals
  (`TestDeliveryFirstWaitFollowsTheTimeAcknowledgementsTake`). A fixed wait
  shorter than a slow reader's acknowledgements, or than a path that grew
  slower, sends every frame twice, the copies are more for the reader to
  read, and its queue grows with what it is sent, with nothing to report
  it, since acknowledgements go on arriving. While every frame goes out
  twice nothing is measured, so the first waits also double each time the
  first wait of a frame, or any wait of the first unacknowledged one, ends
  with the peer heard, once for the frames of a burst, until an
  acknowledgement is measured
  (`TestDeliveryFirstWaitsDoubleWhileThePeerIsHeardAndAcknowledgesLate`,
  `TestDeliveryFirstWaitsOfABurstDoubleOnce`). With acknowledgements that
  come 0.3 to 1.5 s later than the path takes, an end sends 1.00 to 1.03
  frames a message a minute after the change
  (`TestDeliveryFirstWaitFollowsAnAcknowledgementTimeThatGrows`). What it
  costs is in "A stall": a frame lost waits the measured time and not
  `ResendInterval`.
  Two things end a wait sooner: the peer reports a position past the frame
  without acknowledging its message, so that the frame was lost or
  overtaken, and it goes out one interval after it last did, once for a
  frame behind the first unacknowledged one and for every later position
  for that first one, which is missing at the peer for as long as it is not
  acknowledged (`TestDeliveryPositionPastAFrameEndsItsWaitAfterOneInterval`);
  and a record of the peer's opens after sixteen intervals in which none
  did, as after a cut, which sends what waits and drops what was measured.
  No other record that opens sends anything. The one interval an overtaken
  frame is left has a price on a path that reorders by more than that: the
  frame is sent again and arrives twice. Over two minutes of ten messages a
  second each way on a path that loses nothing and delays each frame by
  10 ms and a random part of a spread, the lowest and the highest over
  eight seeds, an end sent 1.08 to 1.11 frames for each message handed over
  with a spread of 240 ms, 1.35 to 1.45 with 500 ms, 2.20 to 2.39 with 1 s
  and 4.68 to 5.24 with 2 s; with a `ResendInterval` of 1 s, 1.00 up to
  500 ms, 1.49 to 1.57 with 1 s and 3.18 to 3.41 with 2 s. Other seeds can
  give figures outside these ranges. Leaving the frame four times the measured
  deviation where that is longer lowered this little and slowed the lost
  frames as well, which look the same: a path that loses a fifth carried 15
  messages a second, below the figures under "The rate". On such a path
  an application raises `ResendInterval`.

  A slow reader's queue drains when it takes more frames a second than it
  is sent: one for each message, an acknowledgement by itself where no
  message of the other direction carries one, and the frames sent again. A
  reader that takes no more than the messages offered never drains.
  Measured with readers of 0.8 to 5 times the messages a second, 10, 25
  and 50 messages a second each way, one end reading slowly and both, and
  the reader stopped once for 2, 20 and 90 seconds, 378 runs in each of
  three sets of seeds, the queue was back a quarter of an hour after the
  stop in
  (`TestDeliveryQueueOfASlowReaderDrainsWhenItReadsTwiceTheMessages`):

  | Reader, in messages a second offered | 5 to 20 ms, nothing lost | 5 to 20 ms, a tenth lost | 100 to 200 ms, nothing lost |
  | --- | --- | --- | --- |
  | no more than the messages | no run | no run | no run |
  | 1.5 times | 4 of 18 runs | no run | 0 or 1 of 18 |
  | twice | every run | no run | 9 or 10 of 18 |
  | three times | every run | 8 to 11 of 18 | 12 of 18 |
  | four and five times | every run | 12 to 14 of 18 | 12 of 18 |

  The test holds the first row and the first column from twice on; the
  rest is what the runs measured, and nothing guarantees it. Where a tenth
  is lost the runs that kept a queue were mostly at 50 messages a second;
  on the path of 100 to 200 ms every run at 50 messages a second kept one,
  since sixteen messages unacknowledged at once carry fewer than 50 a
  second there. With first waits of `ResendInterval` whatever was
  measured, a reader of twice the messages on the first path had its queue
  back in 0 or 1 of 18 runs. The price of sending the first
  unacknowledged frame for every later position is paid to a party on the
  path that lets everything through but that frame: it draws the frame
  once for each `ResendInterval`, 1,210 to 1,213 times in five minutes of
  ten messages a second each way, in which the end's `Delivery` sent 5,584
  to 5,641 frames where the traffic by itself takes 3,000, one run in each
  set (`TestDeliveryFrameThatNeverArrivesIsSentForPositionsOnceAnInterval`).
- A frame the Link refuses as a replay or as too old is answered, since its
  sender may have missed the last acknowledgement, but the refusal comes
  from a header that nothing authenticates. The answer is the last frame
  again, as the same bytes, when the peer has not reported that frame and
  it still says what an acknowledgement would; nothing when the peer has
  reported it; and a new acknowledgement only when that frame is out of
  date or too old to open, under seven eighths of `MaxSkip` and at most
  `MaxSkip`/8 of them until the count starts over; past either limit the
  last frame again, out of date as it is, which uses no number and still
  carries the acknowledgement. Such answers go out once per
  `ResendInterval` at the most, each wait double the one before, up to
  sixteen intervals. The waits and the count start over only for a frame of
  the peer's `Delivery`, sealed for this stream, that opens for the first
  time and moves a message: it acknowledges one, brings a new one, or moves
  the first message expected. The peer's application is sending then, and
  what it sends again must not wait behind the answers that refused frames
  drew. A position that moves starts nothing over, in either direction: the
  answer to a refused frame moves both where it opens, and two ends handed
  refused frames at the same moment would otherwise draw a sealed record
  from each other with every exchange, for as long as the frames arrive. The
  Link's own records that open, the echoes of a probe and their answers,
  start nothing over, and a frame that opened before never gets that far.
  So for frames that the channel in use refuses as a replay or as too old,
  which carry its tag, the `Delivery` of an idle end seals at most
  `MaxSkip`/8+2 records more than it seals with no refused frame, ten with
  the defaults, however many arrive and at whichever end, until a message
  moves: the sealed answers, one record that asks for the peer's position,
  and one answer to the peer's. Its answers settle at one frame per sixteen
  intervals, four seconds with the default. Measured over an idle hour with refused frames
  at both ends at the same instant, at one end, and at the two in turn,
  from one a second to a thousand a second, with and without probing: at
  most 8 sequence numbers more than in the same hour with none
  (`TestDeliveryRefusedFramesAtBothEnds`). Over an idle hour with both
  applications probing after ten seconds of silence and 35,918 refused
  frames at random moments, the end that sent most sent 890 frames, one per
  4.04 seconds, and its `Delivery` sealed 15 records, one more than in the
  same hour with none (`TestDeliveryRefusedFramesWhileProbesPass`).
  The ten bound the records of the `Delivery` for such frames, not the
  sequence numbers an idle pair uses. The Link seals records of its own
  whenever it probes, and a party on the path can make it probe, with
  frames under a tag no channel has and by holding genuine frames back so
  that every echo is sent again. Those records are the Link's, and SPEC
  section 13 states their limit under "Limits". A `Delivery` adds its
  exchange of positions: from a distance of half of `MaxSkip` it asks with
  one record and the peer answers with one. Measured per end over an idle
  hour:

  | Schedule | Sequence numbers | The Link's records | The `Delivery`'s records |
  |---|---|---|---|
  | frames under an unknown tag, one a second | 258 to 259 | 240 | 18 to 19 |
  | the same, every genuine frame held 3.5 s | 1,832 | 1,680 | 152 |
  | the same, every genuine frame held 7.2 s | 3,907 | 3,601 | 306 |
  | no such frame, genuine frames held 7.2 s, applications probing after ten seconds of silence | 2,459 to 2,467 | 2,301 to 2,309 | 158 |

  That is one record of the `Delivery` for every 11 to 15 of the Link's,
  and the pair kept its channel and delivered afterwards.
  `TestDeliveryIdleUnderProbesDrawnByAParty` holds each `Delivery` to one
  record for every `MaxSkip`/8 of its Link's and the ten.
- The receiver keeps a message that arrives ahead of a missing one within
  a window of `MaxSkip`/4 messages, 16 with the defaults. With `d` the
  number of the last message handed over and `n` the number of a message
  in a frame sealed for the receiver's stream that opened: the message is
  kept when `n` is more than `d` and no more than `d` + `MaxSkip`/4 and
  none with that number is held; `d`+1, `d`+2 and so on are handed over for
  as long as the next one is held. A message numbered `d` or less was
  handed over before. One numbered more than `d` + `MaxSkip`/4 is further
  ahead than a sender seals before `d`+1 is acknowledged: it is not kept
  and not acknowledged, and its sender sends it again. Either frame is
  still answered with an acknowledgement, which states `d`. A frame that
  states a first unacknowledged message past `d`+1 moves `d` to one less
  than it before the rule is applied, and what is held below is dropped.
- Every frame names the stream of the `Delivery` that sealed it, the stream
  of the peer's that it is sealed for, and the first message its sender
  holds unacknowledged. A `Delivery` takes messages and acknowledgements
  only from frames sealed for its own stream. Numbers alone cannot tell a
  new `Delivery` from the one it replaced: its messages would be dropped as
  repeats, and acknowledged. The stream a `Delivery` receives is decided by
  the frame sealed latest in the channel's numbering among those it has
  opened, not by the one that arrived last: a Link numbers what its end's
  Deliveries seal in order, so a frame of a `Delivery` that is gone, held
  back on the path, never displaces the stream of the one in its place. A
  latest frame that is not sealed for the stream of the `Delivery` that
  opens it is answered, the answer states that stream, and such answers
  wait twice as long each time until a frame sealed for the stream opens.

The frame. A frame of a `Delivery` is one record of the Link whose
plaintext is a header of 61 bytes and, in a message frame, the message
after it. Every number is big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Kind: 1 for a message, 2 for an acknowledgement. The top bit, `0x80`, is a flag added to either: the sender asks for an answer. |
| 1 | 8 | The marker: the first eight bytes of the SHA-384 of the label `ake-delivery-frame-v1`, the same in every frame. |
| 9 | 8 | Stream of the `Delivery` that sealed the frame, eight random bytes, never zero. |
| 17 | 8 | Stream of the peer's `Delivery` the frame is sealed for; zero while the sender receives none. |
| 25 | 8 | Number of the message, from 1 through 2^64 - 2; zero in an acknowledgement. |
| 33 | 8 | Number of the first message the sender holds unacknowledged: one more than the number acknowledged to it, also when it holds none, from 1 through 2^64 - 1. |
| 41 | 8 | Number of the last message handed over of the stream named at offset 17: everything through it is acknowledged, from zero through 2^64 - 2. |
| 49 | 4 | Epoch of the frame of the peer's that the sender opened latest; zero before it opened one. |
| 53 | 8 | The position: one more than the sequence number of that frame, so the next sequence number and not the highest opened; zero before the sender opened one. |

A frame's own epoch and sequence number are not in the plaintext: they are
its record's, in the record's header, which the Link authenticates. The
sender has them from `Link.SealNumbered` and the receiver from
`LinkOutput.OpenedAt`. The frame opened latest is the one sealed latest
among the frames of a `Delivery` opened on the channel in use, by the
epoch and sequence number of their records. A receiver takes a position
only when the frame opened on the channel whose numbering it keeps (the
`RecordPosition.Tag` of `LinkOutput.OpenedAt`), the epoch beside the
position is its own sending epoch, and the position is past the one it
holds and no more than its `NextSequence`.
A sender sets the flag while its distance is half of `MaxSkip` or more, and
a receiver answers with an acknowledgement every message and every flagged
frame that is sealed for its stream and opens for the first time. A
plaintext shorter than the header, whose first byte is no kind of a
frame, or that does not carry the marker, is not a `Delivery`'s: it is
dropped, and counted in `DeliveryStatus.NotFrames`. Its position is its
record's, so it cannot move the numbering frames are compared by.
An authenticated frame with a message number outside the ranges in the
table is a malformed `Delivery` frame and is dropped before its counters
move the receiver.
`TestDeliveryFrameHeaderLayout` compares one
acknowledgement and one message frame with this table byte by byte.

The rate. At most `MaxSkip`/4 messages are sealed and unacknowledged at a
time, 16 with the defaults, whatever `QueueLimit` is, and the next is
sealed when an acknowledgement arrives, so the rate follows the time to the
peer and back. Measured with the defaults, one end sending as fast as its
queue takes messages, over two minutes, three runs in each of three sets of
seeds: 112 to 113 messages a second on a path that loses nothing and delays
by 10 to 50 ms; 157 a second with a delay of 1 ms; 28 to 30 a second on a
path that loses a tenth of the frames and delays them by 10 to 250 ms; 16 to
18 a second on one that loses a fifth and delays them by 10 to 400 ms. A
backlog of one hour of messages offered at ten a second into a cut, 36,000
of them, drained, one run in each set, in 5 m 20 s to 5 m 22 s on the first
of these paths, in 20 m 22 s to 20 m 38 s on the one that loses a tenth,
and in 34 m 50 s to 35 m 23 s on the one that loses a fifth
(`TestDeliveryRateAndBacklogAreTheFiguresTheDocumentsState`). With first
waits of `ResendInterval` whatever was measured the same runs carried 31 to
33 and 20 to 21 messages a second on the two paths that lose frames, and
drained the backlog in 18 m 37 s to 18 m 50 s and 28 m 46 s to 29 m 11 s:
a frame lost waits the measured time.
`ErrDeliveryQueueFull` from `Send` is the only sign that an application
offers more than the path carries. `Send` also refuses, with an error
matching `ake.ErrUsage`, a message that no record carries with the 61-byte
header of its frame: one longer than 68,719,476,642 bytes on a 64-bit
platform and than 2,147,483,534 bytes on a 32-bit one. After it takes
message number 2^64 - 2, `Send` returns `ErrDeliveryExhausted` and
takes nothing. The application keeps that `Delivery` until its status
reports no queued message, makes a new one whose fresh stream starts at
one, and offers the refused message to it. Making the new `Delivery` has
the consequences under "A restart": in particular, a peer message already
handed over whose acknowledgement was in flight may be handed over again.
Exhaustion takes precedence over a full queue; an invalid message size
takes precedence over both.

A stall. A `Delivery` never rekeys and never asks for a new channel. When
messages wait and nothing is acknowledged for `StallAfter`, the output of
`Tick` says so, again every `StallAfter` for an application whose `Tick`s
are on time, and no other call's does. The
report is information and asks for nothing: what an application does at it
is wait. A path that is cut and a peer that is gone for a time need nothing
else. The `Delivery` keeps its
messages and sends its frames again, and it bounds its own numbering, so
what it sealed into the cut opens when the path is back and delivery goes
on over the channel the Link had, with no handshake performed.

Calling `Link.Probe` at a report is the application's choice, and it has a
price: a probe that gets no answer makes the Link seek, and a Link that
seeks asks for handshakes for as long as the cut lasts, each of which
reserves one of the peer's one-time prekeys ("What probing costs and
gains" in the `record` package's documentation). Measured with ten
messages a second offered each way, over a path that loses a tenth, through
cuts of both directions and of one, eight runs of each length in each of three sets of seeds
(`TestDeliveryWaitingThroughACutPerformsNoHandshake`):

| Cut | Applications | Handshakes a run from the start of the cut | Channel kept | First message after the path's return within |
|---|---|---|---|---|
| 1 minute | wait | 0 | 8 of 8 | 1.1 to 1.8 s |
| 1 minute | probe at every report | 2 | 0 of 8 | 1.5 to 1.8 s |
| 10 minutes | wait | 0 | 8 of 8 | 0.6 to 2.1 s |
| 10 minutes | probe at every report | 15 | 2 to 6 of 8 | 1.8 to 2.6 s |
| 1 hour | wait | 0 | 8 of 8 | 0.8 to 1.9 s |
| 1 hour | probe at every report | 32 to 33 | 6 to 8 of 8 | 1.8 to 3.3 s |

Where the sets differ, a figure is the least and the most of the three, and
the times of the last column are the latest run of each set, and no bound,
for these three lengths or for another: cut toward the first end as well,
the latest run of the same lengths took 1.1 to 2.5 s in the runs below, and
other lengths longer. With first waits of `ResendInterval` whatever was
measured the ends that waited were handed the first message within 0.7 to
0.8 s: a frame lost after the return waits the measured time. A frame that waits for
its acknowledgement through a cut is sent again once every sixteen
`ResendInterval`s, 4 seconds with the default, and the first message is
handed over when a frame sent after the path's return has crossed the path.
The time therefore depends on where in those sixteen intervals the path
returns, for each of the frames that wait, which makes it rise and fall
with the length of the cut, and on
the path's delay and loss. For ends that wait, measured over cuts of a
minute and of ten minutes with nothing to 4 seconds added in steps of a
quarter of a second, toward either end and of both directions, and of an
hour with up to 2 seconds added, toward either end, 440 runs in each of three sets of seeds on a path that
delays by 10 to 250 ms: no handshake, the channel kept in every run, and
the first message within 2.4 to 3.8 s of the path's return
(`TestDeliveryFirstMessageAfterACutFollowsTheResendWait`).

Each of these figures is the latest run of its test in each of three sets
of seeds, which the tests draw their delays and losses from
(`AKE_DELIVERY_SEED_SET` names the set), and where the sets differ it is
the least and the most of the three; other seeds measure other figures,
outside those ranges as well. None is a bound, and under loss the
time has none: a frame lost after the path's return is sent again when its
wait is over, each wait double the one before up to sixteen intervals, or
one interval after it went out when the peer reports a position past it,
and nothing limits how many
are lost in a row. Over paths that lose two and three tenths, cuts of a
minute with nothing to 4 seconds added in steps of 50 ms, 972 runs in each set, the first message came within 3.2 to 4.8 s. On a path
that loses six tenths from its return on, 246 runs in each set, it came within 4.4 to 9.4 s, and later than 4.5 s in 0 to 17 runs. Where most frames are lost, the first
unacknowledged frame is lost several times in a row and each of its waits
is double the one before: that path is what sending it for every later
position of the peer's is for. Measured with that frame sent for one
position alone, as the frames behind it are, the first message came within
16.4 to 33.9 s in the same runs, and within 8.3 to 12.4 s where two and
three tenths are lost. A shorter `ResendInterval` shortens the time
and a longer one lengthens it: on the
path that loses a tenth, 198 runs of each in each set, the first message came within 1.1 to 1.4 s with a `ResendInterval` of 100 ms and within 15 to 19 s with one of 1 s
(`TestDeliveryFirstMessageAfterACutUnderLossAndOtherResendIntervals`).

The 4.5 s are sixteen times `ResendInterval` plus the path's longest delay
each way, and on a path that loses nothing after its return that is a
bound, for ends that both hold a message sealed and unacknowledged when the
path returns: each end sends every such frame again within sixteen
intervals, the peer has them one delay later and is handed the first
message it lacks, and an end that lacked none is handed the first message
its peer seals on taking an acknowledgement from those frames, one delay
after that. `DeliveryUnacknowledged` states the steps and what the last one
takes. On the path that loses a tenth until the cut ends and nothing from
then on, with a `ResendInterval` of 100 ms, of 250 ms and of 1 s, 450 runs in each set:
every run within sixteen times its interval plus the delays, and the first
message within 2.3 to 3.2 s with the default interval
(`TestDeliveryFirstMessageAfterACutOnAPathThatLosesNothingAfterIt`). An
application that needs the first message sooner lowers `ResendInterval`,
which costs frames while the path is cut.

A probe is worth that in two cases. The application has to learn that the
peer is not there while it is not there, to tell a user or to send its
messages another way: the Link's `LinkStalled` says so half a
`RekeyTimeout` after the probe, or says that the path lost what the probe
sent. Or the application has a reason of its own to believe that the path
carries records while nothing is acknowledged:
the channel's numbering may then have run away from what the peer accepts,
which only a probe that passes can show and which needs `Link.Rebuild` or
a rekey by the channel's initiator. An application that never probes does
not learn of that case; no schedule of the tests has produced it.

If a local seal fails with `record.ErrExhausted`, the output of `Send`,
`Receive` or `Tick` carries the error in `SealError`. The application
processes the other output and calls `Link.Rebuild` to replace the
channel. A successful probe tests connectivity, and a successful rekey
resets the per-epoch sequence. Neither restores the Driver's lifetime
application budget. Keep the Delivery and its queue. A message accepted by
`Send` is already there and will be sealed on the replacement channel.

When the only indication is a stall, an application calls `Link.Rebuild`,
or has the channel's initiator rekey, at a report of `DeliveryUnacknowledged` at
which the test below shows that a probe of this channel passed since the
report before and that nothing was acknowledged in between. An application
that waits never calls it.

An application that chose to probe does so by this test. At every report
of `DeliveryUnacknowledged` it reads the Link's status and does one of two
things. It calls `Link.Rebuild` when all of this holds: the
report before it came from the same `Delivery` with the same `Acknowledged`
in its status, so that count stood still for twice `StallAfter`;
`Link.Probe`, called at that earlier report, returned nil; the status has
the `Tag` it had at that earlier report, so the channel is the same one;
and the status has `Up` and none of `Probing`, `Seeking` and `Confirming`.
At every other report it calls `Link.Probe`, whatever the status shows, and
keeps the `Delivery`, its `Acknowledged`, the `Tag` and whether `Probe`
returned nil for the next report; an error from `Probe` means no test was
started, and needs nothing more. A nil error from `Probe` does not by
itself say that a probe passed: `Probe` also returns nil while a probe or a
confirmation is running, and a Link that seeks may be probed. The
conditions together say it: the channel that was being tested then is still
the Link's, the test has ended, and the Link does not seek, so the peer held
this channel when it sealed the record that passed the test, and still
nothing is acknowledged. Without the tag, the rest holds as well for a
channel the Link adopted seconds ago. Of the
560 schedules of `delivery_test.go`, half have applications that follow
this test and half have applications that wait: `Rebuild` is called in
none, and none of their stalls needed it.

A restart. A `Delivery` has no stored form and no way to export or restore
one: it lives as long as its process. Within the process it outlives its
Link: an application that replaces the Link passes the new one to
`SetLink`, and nothing is lost and nothing is handed over twice. The new
Link is toward the same peer identity key: `SetLink` cannot check it, and a
`Delivery` passed a Link toward another key hands that key's holder the
messages the peer had not acknowledged. A peer that returns with another
identity key gets a new `Delivery`. A restart of the process makes a new
`Delivery`. The peer's output then has
`PeerRestarted`, and `Unconfirmed` counts the peer's own messages that were
sealed for the lost `Delivery` and not acknowledged: the new `Delivery`
hands those over, in order, and the lost one may have handed them over
before, so across a lost `Delivery` a message is delivered at least once,
and exactly once when it was acknowledged before `PeerRestarted`.
`Unconfirmed` is a count, and `Send` returns no handle: the messages meant
are the first that many of the ones the `Delivery` holds unacknowledged, in
the order they were passed to `Send`. The `Delivery` sends all of them to
the new stream by itself, so an application that passes its own copies to
`Send` again after `PeerRestarted` has each handed over a second time. Each
report has its own count, and the counts of two reports in a row together
cover the messages that may be handed over twice. What the lost `Delivery`
had taken and not delivered is gone with it. The type's documentation lists
what holds.

An application that needs exactly once across its own restarts has to
write the stored form itself. As an outline, not something this package
provides or tests, it would hold the two stream identifiers (`stream`,
`peerStream`); for sending, the number of the next message, the number
acknowledged through and every unacknowledged message with its number and
whether it was sealed for the peer's stream (`nextID`, `acked`, `queue`),
stored before `Send` returns; and for receiving, the number of the last
message of the peer's stream handed over and the count handed over in all
(`delivered`, `handed`), committed together with the application's own
handling of each delivered message. Nothing of the channel belongs in it.
The outline does not cover a crash between the storing of a message and the
return of `Send`: `Send` returns no handle, so an application that did not
see it return passes the message again after its restart, and a message
that was stored is handed over twice.

The tests in `delivery_test.go` run two ends through steady traffic, cuts
of one direction or both from five seconds to an hour, a Link replaced
under a `Delivery` that is kept, a rekey, replaced channels, a channel
whose probes are spent, an idle channel whose probes pass, a `Delivery`
lost at one end, at both, twice in a row and over a channel that has sealed
more than `MaxSkip` records, a held frame of a lost `Delivery`, forged
frames, an idle hour of refused frames, the edges of each limit, and seeded
schedules of these.
`Example_delivery` runs two ends over a path that loses every third frame.
The package cannot be imported from outside this module: `Delivery` is
there to be read and ported. A port takes `delivery.go` and two things from
outside it: `readSystemRandom` (`random.go`), with which each new
`Delivery` draws its stream identifier from `crypto/rand.Reader` as the
package found it when it was initialised, and `Delivery`'s `Format` method
with the `writeName` it calls (`text.go`), with which `fmt` prints a
`Delivery` as its name alone. A port without the second prints, with
`fmt`, the fields of a `Delivery`, its stream identifiers, counters and
timers among them, though not its messages.

`Example_recordChannel`, described at the start of this section, ends by
destroying both record channels and calling `Party.Restart`.
Restart reconstructs the identity and `prekey.Manager` from the backend while
preserving tombstones, completed replenishment IDs, the timestamp floor, and
the current and grace epochs. It keeps the same in-memory backend alive to
stand in for durable storage; a real restart of this backend would lose all of
that state, which a durable adapter must not. Volatile handshake fingerprints
are deliberately lost, so the tombstone remains the replay barrier. Record
channels are not restored; the peers establish a fresh authenticated session
instead.

## Integration decisions

Each runnable example below shows the correct reaction to one error or export
a deployer must handle. They remain illustrations, not production policy.

| Example | Decision |
|---|---|
| `Example_duplicateDelivery` | `ake.ErrAuthentication`: drop a duplicate or retired-key envelope; the sender re-sends under a fresh OTK. |
| `Example_oneTimeKeySpent` | `ake.ErrOneTimePreKeySpent`: retransmit the original initial message instead of initiating again. |
| `Example_keyMismatch` | `ake.ErrKeyMismatch`: refuse a wrong peer identity or channel; do not retry blindly. |
| `Example_sessionExports` | `Session.Export`, `Session.Binding`, `Session.ConsumeExport`, and the reserved built-in record label. |
| `Example_recordDeliveryErrors` | `record.ErrTooFarAhead` (drop, and never act on this error alone; the direction resumes when missing records are retransmitted as sealed, or at the next rekey where the confirmations travel outside the record sequence), `ErrTooOld`/`ErrReplay` (drop), `ErrEpoch` (drop; never rekey on it). |
| `Example_recordRekeyState` | `Channel.Epoch`/`ReceiveEpoch` pacing; `record.ErrRekeyState` (wait, or rebuild the pair); `record.ErrRekeyCommitted` (wait for the initiator's record or for its next attempt, whose confirmation supersedes the commitment). |
| `Example_graceActive` | `prekey.ErrGraceActive`: retry the rotation after the grace window ends. |

Package tests cover the decisions that need internal fault injection:
`PendingSession.ExportUnconfirmed` for an external confirming record layer,
the held-rotation reactions above, `prekey.ErrReplenishmentPending`,
`prekey.ErrEpochRollback`, and a restart refused for `prekey.ErrEpochFuture` or
a rolled-back epoch.

## Directory limitations

The illustrative `Directory`:

- is untrusted for authenticity;
- stores no private keys;
- atomically reserves a public OTK record;
- serves the bundle and the reserved OTK record in one reply, which the
  record package's documentation advises against for a deployment: a
  requester whose bundle does not verify has spent the OTK, so a
  deployment's directory serves the bundle by itself first;
- has no client authentication or rate limit, so callers can exhaust OTKs;
- has no persistence, replication, transparency, fairness, or rollback
  protection.

Applications must replace it with their own distribution and trust system.

## Per-member statement signatures

`ExampleCluster_memberStatementSignatures` gives Alice, Bob and Carol
independent identity-certified statement keys. Each member verifies the other
members' certificates against the identities already configured through
`Party.Trust`; no identity carried with a message becomes a trust root. A
certificate traverses its public wire encoding before installation, but this
in-process example delivers it directly rather than specifying a certificate
distribution protocol. A statement and its signature are then sealed inside the
shared group channel. Group encryption supplies confidentiality and proves
possession of the selected epoch key, while the independent statement signature
attributes the opened content to one member's key. The example applies
current-membership policy by checking the cluster roster and its committed epoch
separately. Its signed input also binds the claimed member and the group-key
epoch, so changing either outer field invalidates the signature. An operation id
is scoped to one statement key. The retained operation intent therefore includes
that key id, the operation id, the member, group epoch, signed business id and
application statement. An exact retry uses the same key and input to recover its
stored receipt; a decision for a successor key or later group epoch is a new
operation, not a retry.

The signature is publicly verifiable and transferable, not restricted to
cluster members. `VerifyStatement` is stateless. The example therefore
separates repeatable cryptographic verification from an application
transaction that atomically records the statement-key id and XMSS leaf, the
signed business identifier and the business effect. The identifier has its own
length-prefixed field in the signed input and the encrypted application frame;
it is never supplied out of band at acceptance. A failed effect consumes none
of them; an exact committed retry is idempotent; and signing the same business
identifier at another leaf or key does not apply it twice. Production code
makes those writes one durable transaction. Current membership, authorization,
quorum policy, trusted time and transaction semantics also stay with the
application. Removing a member stops granting that member new authority; it
does not make historical signatures invalid. Live verification and commit in
the example are bound to the member that opened the group message and check the
cluster's committed epoch as well as that receiver's local state, so neither a
different receiver nor a straggler accepts delayed evidence.
Installing a successor does not by itself make earlier-generation evidence
invalid; any generation cutover rule for live decisions is also application
policy. A signature position prevents cryptographic replay only: signing the
same business transaction at another leaf or key produces new valid evidence,
so transaction deduplication and the application effect remain an atomic
application responsibility. A receiver that retains a removed member's
statement-key lineage refuses a new identity under that name, while a fresh
receiver follows the cluster's new identity binding. Correct use of this
example therefore requires globally unique, never-reused member names. A
deployment that reuses names needs an explicitly authorized new membership
incarnation, with rollback-protected trust and archive updates at each receiver.

Group replay state advances when the outer message opens. If the corresponding
statement-key successor has not arrived yet, retain that group-authenticated
plaintext and verify it after installing the successor; reopening the same
group ciphertext is correctly a replay. Before statement verification, its
claimed sender is not attributable to that member. A production buffer applies
a small frame-size limit before retention, global byte and count limits, a
bounded number of pending generations and an expiry. A per-peer quota is safe
only when the transport independently authenticated that peer. Close, removal
and epoch change evict ineligible entries, and no deferred value reaches a
business effect before verification and the live-policy recheck.

Each statement-key generation permits 1,023 ordinary signatures before its
reserved final leaf authorizes one exact successor. The example uses a separate
in-memory `StatementBackend` for each member and exercises successor
installation. Its independent public archive keeps the root certificate and
every ordered, verified successor certificate, operation id, transition intent
and authorization after private predecessor state and receipts are destroyed.
A staged intent is separate from the authorized head, and a malformed
authorization cannot advance it. That archive lets a late member verify the
complete lineage against its own trusted identity binding. Its completeness and
freshness still depend on rollback-protected authoritative storage. A production
backend and public archive must make the
contract's transactions, fences, erasure, tombstones and monotonic accepted
head durable across journals, replicas, snapshots and backups. Before calling
`SignStatementSuccessor`, the application publishes the successor and durably
records the exact certificate, operation id and transition intent. It then
durably adds the returned authorization. Receivers persist the new pin and
evidence before acknowledging it. The predecessor remains available until
every intended receiver has acknowledged that pin. With those production boundaries,
every retained ordinary operation for the predecessor must also have been
recovered and settled, or explicitly abandoned, before retiring that signer;
retirement erases its receipts. After an authorization epoch has ended, an
execute-or-replay signing call is unsafe for recovery because an earlier attempt
may not have committed. The example backend therefore exposes a receipt-only
lookup, and the application verifies that stored receipt against its durable
operation intent without advancing signing state. The example's successful
installation returns are synchronous stand-ins for receiver acknowledgements;
it does not implement an acknowledgement protocol, a receipt journal or
durable application replay positions. `StatementSigner.Close` is ordinary
process shutdown: retain the verified key and backend and call
`RestoreStatementSigner` on restart. `StatementSigner.Retire` is irreversible
key destruction. The test teardown is named accordingly and also clears the
cluster's independent recovery key. This pattern is intended for durable
control decisions and transactions, not as a signature on every transport
record. Statement signing is unavailable in FIPS 140-only mode, as SPEC section
20 describes.

## Group-control example

`Cluster`, `AsyncRotator`, and the group-key helpers exercise pairwise AKE
channels as a transport for prepare/ack/commit and recovery messages. They are
useful tests of integration and failure handling, but they are not a production
group protocol.

The example assumes an honest coordinator and one process. It does not provide
consensus, Byzantine fault tolerance, durable decisions, signed quorum proofs,
membership transparency, or cross-process rollback protection. A proposal
digest alone would not stop a malicious coordinator from equivocating.

A deployment that must withstand coordinator equivocation needs a consensus
log with that fault model, or a verifiable certificate of signed votes under
a quorum rule whose intersections include an honest voter. Each decision
binds the cluster, transition slot or decision identifier, leader term or
incarnation, prior epoch, roster, and new key commitment. Voters durably
record their vote before replying and follow a safe voting and leader-change
protocol. Receivers durably record the decision and a rollback-protected
high-water mark before accepting its effects. Fence superseded leaders and
externally synchronize rotation, membership changes and operations that use
that state. Counting acknowledgements alone supplies none of those guarantees.

The group layer also has deliberate cryptographic limits:

- shared epoch keys prove possession of an epoch key, not current membership or
  individual sender attribution;
- the fallback key is readable by every party that ever held the cluster
  secret and is suitable only for low-volume recovery signalling;
- random-nonce budgets and epoch rotation are described but not durably
  enforced;
- replay sets are in-memory and unbounded.

It also takes one side of a choice every group design has to make, and a
deployment should make that choice on purpose. `RekeyExcluding` rotates the
shared key without the members it cannot reach, and `Recover` brings a
member that fell behind to the current epoch. Earlier epoch keys are not
kept, so a member that was away cannot read what the others sent under the
epochs it missed. The rule behind this is general: a returning member can
read whatever is encrypted under keys the group still holds, and nothing
else.

- Keeping earlier keys for as long as messages are kept lets a returning
  member read its backlog, and means that a compromise during that time
  exposes the backlog too.
- Refusing to rotate until every member agrees means no rotation is ever
  missed, so the current key reads the whole backlog. It also gives every
  member, and anyone who can keep one member offline, a veto over rotation:
  the key lives as long as the longest outage, and a member that never
  returns has to be removed before the group can rotate again.
- In practice the two are combined with a deadline: rotate when all agree,
  remove a member that stays unreachable past a limit or when the key
  reaches its age or usage limit, and keep the previous key for as long as
  the message queue keeps messages.

None of this is in the library, which delivers a key to a member over an
authenticated handshake and takes no view on who should hold it.

## Main API

| API | Meaning |
|---|---|
| `NewParty(id, dir)` | Create an in-memory endpoint and identity. |
| `Party.Trust(id, identity)` | Configure an independently authenticated peer identity. |
| `Party.Publish(n)` | Publish the bundle and add `n` signed hybrid OTKs. |
| `Party.Send(id, plaintext)` | Strict 4DH send; fails if no OTK is available. |
| `Party.Receive(envelope)` | Verify, tombstone, confirm, and open. Holds the pending handshake, so an intact retransmission opens after a damaged first record. |
| `Party.SealTo(id, plaintext)` | Seal one self-contained `ake.Envelope` and return its wire bytes. |
| `Party.OpenFrom(wire)` | Open an `ake.Envelope`; stateless. Content no trusted sender signed is refused with no OTK spent while each trusted sender has an uncompromised signing component. Another trusted sender with the OTK public record can sign a changed copy in its own name and spend the key. One valid randomized signature witness for the same content can consume the OTK before another. `Example_envelope` queues messages for a party that restarts. |
| `Party.ReplenishIfLow(low, batch)` | Refill available OTK inventory. |
| `Party.RotateSignedPreKey()` | Publish a new epoch and retain one grace SPK. |
| `Party.DropPreviousSignedPreKey()` | Atomically retire the grace epoch. |
| `Party.Restart()` | Rebuild identity and managed prekeys from backend state. |
| `Party.Close()` | Scrub process-local keys and illustrative backend state; later error-returning calls except `Close` report `ErrPartyClosed`, and accessors return zero values. |
| `EstablishConfirmedSessions(a, b, channelID)` | Complete and confirm an in-process handshake pair. |
| `EstablishRecordChannels(a, b, channelID)` | Consume confirmed sessions into matching record channels. |
| `RekeyRecordChannels(a, b, left, right, channelID)` | Run one initiator-decided record rekey: confirm, reply, activate, follow. |
| `EstablishDriverLink(a, b, channelID)` | Join two parties' `record.Driver`s by a link that can lose records. |
| `DriverLink.Send/StartRekey/Rebuild/Advance` | Data, a marked rekey handshake, a marked new-channel handshake, and the receive-and-tick loop. |
| `NewLinkPair(a, b, channelID)` | Give each party a `record.Link` toward the other, joined by a record path and a handshake path that can lose what they carry. |
| `LinkPair.Send/StartRekey/Restart/Advance/Status/Settled/Close` | Data, a rekey, a restart of one end, the receive-and-tick loop, and what each Link reports. |
| `LinkPair.Lose`, `LinkPair.FetchDelay` | A function that loses frames and handshakes on their way, and how long each end takes to fetch the peer's bundle before it reserves a one-time prekey. Zero by default. |
| `LinkPairReport` | What one `LinkPair.Advance` observed at each end: `LinkPairReport.Delivered`, `LinkPairReport.Events` and `LinkPairReport.Hints`, and, for a fetch that takes time, `LinkPairReport.Repeats`, the requests that found a handshake being prepared and began no second one, and `LinkPairReport.Stopped`, the preparations ended with no one-time prekey reserved because the Link did not want the handshake any more. |
| `NewDelivery(link, opts)` | Acknowledged, in-order delivery of messages over one `record.Link`: once while both ends keep their `Delivery`, at least once when an end makes a new one. |
| `Delivery.Send/Receive/Tick/Wake/Status/SetLink` | A message for the peer, a frame from the record path, the timer and when it is due, what waits and what was acknowledged, and another Link in the same process. |
| `Directory.FetchForHandshake(id)` | Fetch bundle and reserve one OTK record. |
| `Cluster.Join/Leave/Recover` | Illustrative group-control operations. |

Run `go test -race ./internal/reference` from the repository root to exercise pairwise,
rotation, rollback, cluster, concurrency, and failure paths.
