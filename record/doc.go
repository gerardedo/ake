// SPDX-License-Identifier: Apache-2.0

// Package record provides a Channel, which gives an authenticated ake
// Session authenticated framing, a directional symmetric-key ratchet,
// sequence numbers, replay rejection, and bounded out-of-order delivery; on
// that Channel a Driver, which runs the rekeys of one channel; and a Link,
// which keeps one channel toward a peer and replaces it when it is lost.
// Each successful Seal of a Channel advances and erases the sending chain
// key. Open advances the receiving chain only after authentication and
// retains at most one replay window of skipped message keys.
// ChannelOptions.MaxSkip independently bounds unauthenticated forward-ratchet
// work: Open skips at most MaxSkip records past the next expected sequence
// number, deriving at most MaxSkip+1 chain steps, and rejects a record
// further ahead. Derived forward states are retained until a record
// authenticates, so repeated forgeries do not repeat the same derivation.
//
// # Channel, Driver and Link
//
// The package has three levels, each built on the one before.
//
//	Level    Carries the rekey  Times it    Replaces a lost channel
//	Channel  the caller         the caller  the caller
//	Driver   the Driver         the Driver  the caller
//	Link     its Drivers        the Link    the Link
//
// A Channel is the record layer itself. Its rekey calls are steps of a
// procedure that the caller sequences, carries between the endpoints in a
// framing of its own design, and times; the sections below say which call
// each endpoint makes and when.
//
// SPEC.md in the module is the specification: section 10 for the Channel,
// 11 for the rekey procedure and its rules, 12 for the Driver and 13 for the
// Link. This documentation says how to use the calls and refers there for
// the rules and the reasons behind them.
//
// A Driver wraps a Channel, taken at epoch 0 with no rekey under way
// (NewDriver), and does that work: it frames application data in typed
// records and the two rekey values in control frames outside the record
// sequence, and with an in-band signer the offer and the answer of an
// in-band rekey in frames of their own, retransmits what a rekey is waiting
// on, keeps an early confirmation, times out, and reports when a rekey has
// completed, was aborted, or left the pair needing a rebuild.
//
// A Link owns the Drivers toward one peer. It keeps one channel up: it asks
// for a handshake when it has none, builds a new channel beside the current
// one after a restart of either endpoint or when the current one stops
// working, gives the old one up only on proof that the peer holds the new
// one, and settles which channel the two endpoints use when both started
// one. It also passes rekeys of the current channel through. The proof is a
// record that only the peer could have sealed on the new channel. It shows
// that the peer held that channel when it sealed the record, and not that it
// holds it still: a copy of such a record that the path lost, delivered up
// to one rekey timeout after the peer gave the new channel up, is taken as
// the record, and costs the pair the channel it had and one more handshake
// (Link, "What a Link guarantees", and "A copy of a record the path lost"
// below).
//
// None of the three has I/O, goroutines or a clock of its own, with one
// exception: a Driver or a Link with an in-band signer gives each call to
// that signer a context that ends at most a rekey timeout of real time
// after the Driver made it, when it began the step that signs; a signer
// that does not heed its context is not stopped ("In-band rekeys" below).
// Use a Link unless the application manages its channels itself;
// use a Driver for one channel whose replacement the application handles;
// use a Channel directly only for a framing of your own or per-record
// associated data. Both endpoints of a pair must make the same choice: a
// Link's frames, a Driver's frames and a Channel's records are three
// formats. Link.SealPurpose marks a handshake toward the Link's peer as a
// new channel or a rekey with what the Link holds, and SealLinkPurpose does
// so with a tag and an options digest the caller passes;
// SealHandshakePurpose and OpenHandshakePurpose do so for the other two
// levels. The levels also differ in what a rollback of the responder's
// one-time-prekey store costs: a Channel or a Driver made from a handshake
// that is accepted a second time seals under message keys already used,
// each record with a fresh IV, and opens again the records recorded from
// its first life, and a Link's channel, whose keys come from a salt each
// life draws, does neither except with negligible probability. That
// probability includes two lives drawing the same salt, 2^-128 for each
// pair of lives, different salts deriving the same keys, and an attacker's
// advantage against the primitives. That no recorded record opens again is
// proved for records of epoch 0 and expected, not proved, for later epochs
// (SPEC.md sections 10, 13 and 17).
//
// A field can be added to an exported struct of this package. Every
// exported struct that has an exported field begins with a blank field, so
// a composite literal of one compiles in another package only with its
// fields named, and goes on compiling when a field is added. Those structs
// are ChannelOptions, RekeyConfirmation, DriverOptions, DriverOutput,
// LinkOptions, LinkOutput, LinkStatus and RecordPosition. The blank field
// is not exported, takes no room, and is in no encoding of a
// RekeyConfirmation or a RecordPosition.
//
// Whether one of those structs can be compared is not part of that promise:
// the field that is added may be one that is not comparable. A caller does
// not compare such a struct with ==, use it as a map key, or embed it in a
// type that is compared or used as a map key. As they are declared, the
// structs the compiler lets a caller compare are ChannelOptions,
// RekeyConfirmation, LinkStatus and RecordPosition. Code that compares one
// of them stops compiling when such a field is added, or panics where the
// comparison is made through an interface value. Two of them are promised
// to stay comparable, and any field added to them will be comparable too:
// RekeyConfirmation, whose fields are its wire form, and RecordPosition,
// whose fields are what a record's authenticated header and its channel tag
// say, and which an acknowledgement layer compares and keys maps by. A
// Driver's positions tell apart the records of that Driver only. A Link's
// tell its records apart unless two of its channels have equal tags, which
// for ideal outputs has probability 2^-64 for each pair of handshakes; the
// tag of a channel the Link no longer holds can recur, so a layer that keys
// records by position for the whole life of a Link can take two records
// for one with that probability (RecordPosition).
//
// # Rekey
//
// A rekey takes its rekey input from a fresh ake handshake for the same
// authenticated role, parties, context and application, or, on a Channel
// with an in-band signer, from the signed exchange that "In-band rekeys"
// below describes. Its next root combines that input, for a handshake the
// fresh Session's rekey-input export, and a one-way rekey secret carried
// from the current Channel, each keying HMACs of its own over the other's
// commitment (SPEC.md section 11), so neither input alone controls the next
// epoch. That secret is domain-separated from epoch roots and cannot
// recreate erased message keys. StageRekey on the initiator and
// AddRekeyCandidate on the responder, and CompleteInbandRekey and
// AnswerInbandRekey for an in-band rekey, retain both derived next-epoch
// chains without changing the active epoch.
//
// The channel's original initiator starts every rekey, by its handshake or
// by its in-band offer, and alone decides whether the staged transition
// happens; the responder never switches first and, once committed, never
// withdraws on its own. The initiator numbers its attempts of both kinds,
// and the number travels in every confirmation. The steps of a rekey from a
// handshake are:
//
//  1. The initiator calls StageRekey and the responder calls
//     AddRekeyCandidate. The initiator's call returns its confirmation: the
//     staged epoch, the attempt number, and a one-way tag over the staged
//     root that authenticates both. It sends that to the responder;
//     "Carrying the confirmations" below says by which means. The
//     responder's call returns nothing to
//     send; it keeps the staged handshake as a candidate. The responder
//     passes every rekey handshake to AddRekeyCandidate as it arrives.
//  2. The responder passes the initiator's confirmation to
//     AcceptRekeyConfirmation. When it names one of the candidates the
//     responder commits to that one and receives its own confirmation, the
//     reply, which carries the same attempt number and which it sends back.
//  3. The initiator passes the reply to VerifyRekeyConfirmation, which
//     authorizes one ActivateRekey.
//  4. The initiator calls ActivateRekey and sends a record on the new epoch.
//  5. That first authenticated staged-epoch record promotes the responder's
//     receiving direction, and only then may the responder call
//     ActivateRekey. Its first record in turn promotes the initiator's
//     receiving direction.
//
// # Rekey steps by role
//
// The same procedure as each endpoint sees it. Every row is one event, the
// call it leads to, and what to do with each result; the paragraphs that
// follow give the reasons.
//
// Initiator:
//
//	Event                      Call and result             Action
//	-------------------------  --------------------------  ------------------------------
//	Time to rekey; a fresh     StageRekey
//	handshake to the peer is     confirmation              Send it. Start a timer.
//	done                                                   Resend it at intervals.
//	                             ErrRekeyState             The Session is still usable. A
//	                                                       transition is staged: complete
//	                                                       or abort it first. After
//	                                                       ActivateRekey, until the
//	                                                       peer's first record of the new
//	                                                       epoch, wait for that record;
//	                                                       AbortRekey refuses then.
//	                             ErrExhausted              Rebuild the Channel pair.
//	Time to rekey, with an     OfferInbandRekey
//	in-band signer               offer                     Send it. Start a timer.
//	                                                       Resend it at intervals.
//	                             ErrRekeyState itself      No offer was made. Either an
//	                             (err == ErrRekeyState)    offer or a transition is
//	                                                       unfinished: complete or abort
//	                                                       it first, and after
//	                                                       ActivateRekey wait as for
//	                                                       StageRekey. Or AbortRekey
//	                                                       withdrew this call's offer
//	                                                       while it was signed, which
//	                                                       leaves nothing unfinished:
//	                                                       offer again.
//	                             ErrExhausted itself       Rebuild the Channel pair.
//	                             (err == ErrExhausted)
//	                             ErrClosed itself          The Channel is closed: use a
//	                             (err == ErrClosed)        fresh one.
//	                             ake.ErrUsage              Fix the cause first: a nil or
//	                                                       responder Channel, no signer,
//	                                                       a nil ctx, a signature of the
//	                                                       wrong length, or a misuse the
//	                                                       signer reported.
//	                             other errors              The call made no offer: ctx
//	                                                       was done, a key could not be
//	                                                       drawn, or the signer failed.
//	                                                       Offer again once the cause
//	                                                       is gone: a call that failed
//	                                                       after its reservation spent
//	                                                       an attempt number. An error
//	                                                       of the signer can match any
//	                                                       sentinel but
//	                                                       ErrInbandSignature and
//	                                                       ErrInbandEncapsulated, and
//	                                                       never equals one, so the
//	                                                       rows above that compare
//	                                                       with == leave it here.
//	An in-band answer          CompleteInbandRekey
//	arrives                      confirmation              Send it, as one from
//	                                                       StageRekey.
//	                             ErrInbandSignature        Drop the answer; count the
//	                                                       call toward the limit
//	                                                       ("In-band rekeys").
//	                             ErrClosed                 The Channel is closed: use a
//	                                                       fresh one.
//	                             ake.ErrUsage              Fix the cause first: a nil or
//	                                                       responder Channel, or no
//	                                                       signer.
//	                             ErrRekeyState             No signed offer awaits it: the
//	                                                       answer is late or repeated,
//	                                                       the offer was withdrawn, or
//	                                                       it is still being signed.
//	                                                       Drop the answer. A transition
//	                                                       already staged goes on: keep
//	                                                       resending its confirmation,
//	                                                       and abort only when the timer
//	                                                       ends.
//	                             other errors              Drop the answer, keep
//	                                                       waiting. A fault of the
//	                                                       derivation, which a valid
//	                                                       answer does not cause, has
//	                                                       withdrawn the offer: no
//	                                                       answer completes it.
//	A reply arrives            VerifyRekeyConfirmation
//	                             nil                       ActivateRekey, then send a
//	                                                       record on the new epoch and
//	                                                       keep its bytes to retransmit.
//	                             ErrRekeyConfirmation      Drop the value, keep waiting.
//	                             ErrRekeyState             Nothing is staged: drop it.
//	The timer ends with no     AbortRekey
//	verified reply               nil                       Start again with a fresh
//	                                                       handshake or a new offer
//	                                                       when convenient.
//	                             ErrRekeyState             Nothing was outstanding, as
//	                                                       after a derivation fault of
//	                                                       CompleteInbandRekey: start
//	                                                       again as for nil.
//	After ActivateRekey, on    ReceiveEpoch and Epoch
//	the application's timer      equal                     The rekey is complete.
//	                             differ at the timeout     Rebuild the Channel pair.
//	Open returns               none
//	ErrRekeyStalled                                        Retransmit that first record.
//
// Responder:
//
//	Event                      Call and result             Action
//	-------------------------  --------------------------  ------------------------------
//	A rekey handshake from     AddRekeyCandidate
//	the peer is accepted and     nil                       Offer the kept confirmation
//	opened                                                 again, if one is kept.
//	                             any error                 Zero the Session. Tell nobody.
//	An in-band offer arrives,  AnswerInbandRekey
//	with an in-band signer       answer                    Send it back. Unless it is,
//	                                                       byte for byte, the answer
//	                                                       returned last, count the call
//	                                                       toward the answer limit.
//	                             ErrInbandSignature        Drop the offer; count the
//	                                                       call toward the limit.
//	                             ErrInbandEncapsulated     Drop the offer; count the
//	                                                       call toward the answer limit.
//	                             other errors              Drop the offer.
//	A confirmation arrives     AcceptRekeyConfirmation
//	                             reply                     Send it, the same way.
//	                             ErrRekeyUnmatched         Keep the value if nothing is
//	                                                       kept or its attempt number is
//	                                                       higher; else drop it.
//	                             ErrRekeyConfirmation      Drop the value.
//	Open succeeds and          ActivateRekey
//	ReceiveEpoch is ahead of     epoch                     Send a record on the new epoch
//	Epoch                                                  soon; the initiator waits for
//	                                                       it. Keep its bytes.
//	Open returns ErrReplay     none
//	or ErrTooOld while those                               The initiator may still be
//	bytes are kept                                         waiting, but the header that
//	                                                       drew the refusal is not
//	                                                       authenticated: retransmit
//	                                                       them at most once per resend
//	                                                       interval.
//	Candidates unnamed for     AbortRekey
//	longer than its timeout      nil                       The candidates are gone.
//	                             ErrRekeyCommitted         Keep waiting for the initiator.
//
// The responder needs no other trigger for ActivateRekey: after any
// successful Open it compares ReceiveEpoch with Epoch, and a receiving epoch
// one ahead means the initiator's first record on the new epoch has arrived.
// On the initiator the two differ from its own ActivateRekey until the
// responder's first record arrives, and there is nothing to call.
//
// # Carrying the confirmations
//
// The confirmation and the reply are public values that prove themselves,
// and the application chooses how to carry them. A Driver sends them outside
// the record sequence, unsealed, and an application with a framing of its
// own should do the same unless it has a reason not to: a lost value is then
// sent again as it was, whatever has happened to the records around it.
// SPEC.md section 11, "How the confirmations travel", gives both ways and
// what a party on the path can do under each.
//
// Whichever way they travel, the application that uses a Channel directly
// does three things, all of which a Driver does for it:
//
//   - The initiator resends its confirmation, unchanged, at intervals until
//     the reply verifies or it aborts. The responder answers a repeat with
//     the same reply, and limits how often.
//   - The responder holds at most one confirmation that AcceptRekeyConfirmation
//     refused with ErrRekeyUnmatched, since a confirmation can overtake its
//     handshake, and offers it again after its next AddRekeyCandidate. When
//     another arrives it keeps the one with the higher attempt number.
//   - Neither endpoint aborts because of a value that does not match:
//     ErrRekeyConfirmation means drop the value and keep waiting.
//
// An application that neither resends nor keeps loses every attempt in which
// the confirmation arrives before its handshake, with no error anywhere: the
// only symptom is the initiator timing out again and again.
//
// The responder holds up to 4 candidates from handshakes, one for each
// AddRekeyCandidate, and beside them at most one in-band candidate
// (AnswerInbandRekey). A fifth from a handshake destroys the oldest of the
// four, and a confirmation that names a destroyed one gets
// ErrRekeyUnmatched until the initiator times out and tries again.
// Every attempt from a handshake costs the responder one one-time prekey,
// whether or not its candidate is used; an in-band attempt costs none. The
// initiator has one staged attempt at a time: its StageRekey returns
// ErrRekeyState while a transition is staged.
//
// # Aborting a rekey
//
// The initiator may call AbortRekey at any time before it activates, for
// example when no matching reply arrives in time. It sends nothing about an
// abort. Its next attempt, a fresh handshake or a new in-band offer, has
// the next attempt number; the numbers only go up for the lifetime of the
// Channel.
//
// The responder may call AbortRekey only while it has not committed; the
// call destroys its candidates, and it should make it when candidates have
// gone unnamed for longer than a timeout of its own, because a candidate
// holds key material for as long as it is kept. Once committed it stays
// committed, with the old epoch working, until it follows the initiator into
// the staged epoch or a confirmation with a higher attempt number names
// another candidate, which replaces the commitment. An initiator that
// vanishes after the responder committed therefore leaves nothing to repair.
// SPEC.md section 11, "Abort rules" and "Accepting a confirmation", gives
// the rules and why replacing a commitment is safe.
//
// # Activation and promotion
//
// ActivateRekey switches only the sending direction. The receiving direction
// promotes the staged epoch only after its first record authenticates, and on
// the initiator only after its own ActivateRekey. Until the local
// ActivateRekey it keeps accepting old-epoch records without a count limit,
// so ordinary traffic uses up nothing the confirmation exchange needs. After
// the local ActivateRekey, at most ChannelOptions.RekeyGrace further
// authenticated old-epoch records open while waiting, and later ones return
// ErrRekeyStalled. Promotion then destroys the old receive state, so later
// stragglers must be resent under the new epoch. Every Channel method is safe
// to call concurrently with every other, and each rekey call takes effect
// completely or returns an error and changes nothing, but for a fault of
// the derivation in CompleteInbandRekey after it has released the offer's
// secrets, which withdraws the offer, and an OfferInbandRekey that fails
// after it has reserved its attempt, as when a key cannot be drawn or the
// signer fails, which keeps its attempt number taken. The
// package does not order the steps: a call made before the step it depends
// on is refused with ErrRekeyState, not queued, so the application
// sequences each endpoint's rekey steps itself. Before another rekey
// starts, each endpoint must authenticate a current-epoch record from its
// peer so both receiving directions have promoted. The package defines the
// confirmation values and the order of the steps, and sends nothing itself:
// the application carries the handshake and both confirmations, decides
// when to rekey and runs every timer. There is no hidden rotation policy.
// That is a Channel, and a Driver or a Link without an in-band signer: with
// one, a Driver starts in-band rekeys on the schedule its options state
// ("In-band rekeys" below).
//
// # In-band rekeys
//
// An in-band rekey takes its rekey input from a fresh X25519 and
// ML-KEM-1024 exchange in place of a handshake, so it needs no bundle and
// spends no one-time prekey. The exchange is two messages, an InbandOffer
// from the channel initiator and an InbandAnswer from the responder, each
// signed with its sender's identity key and verified against the identity
// the Channel's own handshake authenticated, never against a key the
// message carries. From the rekey input on it is the rekey described above,
// with the same confirmation, reply and activation. SPEC.md section 11,
// "In-band rekey", is the definition: the two messages, the order of the
// checks, and what a party that holds a channel's state can and cannot do.
//
// A Channel takes part only with a signer, ChannelOptions.Signer, an
// ake.InbandSigner for its endpoint's identity; an *ake.Identity is one.
// The signer signs these two messages and nothing else. Without a signer
// the three in-band methods return an error wrapping ake.ErrUsage and the
// Channel rekeys by handshake only; both endpoints have a signer or
// neither. The initiator calls OfferInbandRekey and sends the offer,
// resending the same bytes until an answer completes it; the responder
// passes the offer to AnswerInbandRekey and sends the answer back; the
// initiator passes the answer to CompleteInbandRekey, which returns its
// confirmation, and the steps above follow from step 2. The responder holds
// the result as one in-band candidate beside its handshake candidates, and
// DiscardRekeyCandidates destroys the candidates of a responder that is
// committed, where AbortRekey is refused. The signer is called, and the
// peer's signature verified, without the Channel's locks, so Seal and Open
// never wait for a signer.
//
// An application that makes these calls itself, without a Driver, limits
// them itself. An offer or an answer that passes its admission tag, names
// the right epoch and attempt and is not a repeat already answered costs a
// signature verification, and an offer that verifies and whose public
// values are accepted costs an encapsulation, and a signature too where
// the next epoch was then derived into its reservation and the signer
// returns one; one whose public values are refused has cost the
// verification only. A party that holds the channel's state can make frames
// that get that far. So the application keeps two limits, applies both
// before each in-band call, and makes its in-band calls on a Channel one at
// a time, since calls made at once would all be admitted before any had
// failed. It keeps the times of the calls that failed with
// ErrInbandSignature, which neither a failed admission tag nor an error of
// its own signer matches, and while as many of them as its limit lie
// within the last resend interval, a window that slides, it makes no
// in-band call, so that a frame is refused before its verification. And it
// makes no AnswerInbandRekey call while one charged with an encapsulation
// lies within such a window. It charges a call that returns an answer that
// is not, byte for byte, the last answer the Channel returned, one whose
// error matches ErrInbandEncapsulated, which every error after the
// encapsulation matches and none before it, and every abnormal exit from
// AnswerInbandRekey, whatever recover returns. A repeat of the answered
// offer, which anyone can send, gets the same answer and is not counted;
// SPEC.md section 11, "What the caller bounds", says what a party that
// repeats genuine frames can still delay. A Driver keeps both limits by
// itself, and ExampleChannel_inbandRekey keeps them for Channels used
// directly.
//
// A Driver whose Channel has a signer runs in-band rekeys by itself, and no
// option turns them off. The channel initiator starts one when application
// records have passed and DriverOptions.RekeyInterval is over (zero means 2
// minutes), or as soon as RekeyAfterRecords of them have passed (zero means
// 2^20), at a Tick or at the Receive of an application record; an idle
// channel does not rekey. It reports DriverInbandRekeyCompleted and
// DriverInbandRekeyAborted, neither of which asks anything of the
// application, waits one RekeyInterval after an abort, and after three
// aborted attempts in a row, of either kind, reports DriverRebuildRequired,
// as it does when it has opened no record of the new epoch one RekeyTimeout
// after it activated an in-band rekey: the peer did not follow, or none of
// its records arrived. A Driver that a Link owns does not end at the third
// abort: the Link seeks a new channel beside it. Read Wake once after
// NewDriver: such a Driver has a timer from the start. The Driver type
// says the rest, the limits on in-band work and what a slow signer costs
// among it.
//
// A Link with LinkOptions.Signer gives the signer to every channel it
// builds, reports the rekeys with LinkInbandRekeyCompleted and
// LinkInbandRekeyAborted, and adds three things: after three aborted rekeys
// in a row it seeks a new channel beside the one in use; it asks for a new
// channel every LinkOptions.IdentityInterval (zero means one hour), so that
// a handshake authenticates both identity keys anew; and it refuses to seal
// with ErrKeyAge on a channel whose keys neither a rekey nor a new channel
// has replaced for LinkOptions.MaxKeyAge (zero means two hours). Whether a
// Link has a signer is part of its options digest, so two Links that differ
// in it refuse each other's handshakes. The Link type and LinkOptions say
// the rest.
//
// # Liveness after a rekey
//
// The package has no clock and cannot detect silence. The liveness check
// after ActivateRekey is the application's, on its own timer: the transition
// has completed for the initiator when its ReceiveEpoch equals its Epoch. Two
// records carry it there, one in each direction, and each endpoint looks
// after its own by keeping the bytes of the first record it sealed on the new
// epoch.
//
// The initiator retransmits its kept record unchanged, at intervals, until
// its two epochs are equal; sealing further records instead is not a
// substitute. The responder's two epochs are equal as soon as it activates,
// so it has no such test. Its cue is the initiator's retransmission, which
// it refuses with ErrReplay or ErrTooOld once it has followed: while it
// still keeps its own first record, either error for a record of the
// current epoch may mean the initiator is still waiting. Both errors come
// from the unauthenticated header, so neither proves it, and the responder
// answers by retransmitting its kept record unchanged at most once per
// resend interval. If the initiator's two epochs still differ when its
// timeout ends, the Channel pair must be rebuilt from a fresh handshake.
//
// ErrRekeyStalled is not that check. It reports only that old-epoch records
// were refused because the grace was used up. SPEC.md section 11, "Grace and
// liveness", has the rules.
//
// The carried rekey secret advances and its old value is erased when the first
// local direction enters the staged epoch; another rekey remains blocked until
// the other direction has promoted too.
//
// # Lifetime and rebuilding
//
// A Channel is process-lifetime state. It is deliberately not serializable:
// after a process restart, establish a fresh ake handshake and construct a new
// Channel. Persisting or rolling back counters could otherwise use a message
// key a second time or reopen the replay window. A rollback of the
// one-time-prekey store does the same by another way: a handshake accepted
// a second time makes the same Channel or Driver again, which seals from
// sequence number 0 under message keys already used, each record with a
// fresh IV, and opens again the records recorded from the first, while a
// Link draws a salt for each channel and does neither except with
// negligible probability: two lives draw the same salt with probability
// 2^-128, and the rest is the chance that different salts derive the same
// keys and an attacker's advantage against the primitives. That no
// recorded record opens again is proved for records of epoch 0 and
// expected for later epochs (SPEC.md sections 10 and 17).
//
// Rebuilding a Channel pair means a fresh handshake, NewChannel on both
// sides, and Zero on the old Channels. The package cannot tell the handshake
// of a rebuild from the handshake of a rekey: both carry the same roles and
// the same Binding, and a responder's old Channel accepts either one in
// AddRekeyCandidate. An initiator that has rebuilt then finds that none of
// its records open on a responder still using the old Channel. The
// application must mark each handshake as "new channel" or "rekey" in the
// handshake's first record, which PendingSession.Open authenticates.
//
// A Channel therefore does not survive a restart, and it does not belong
// behind a durable queue: records sealed for an endpoint that then restarts
// can never be opened, and records delivered after their receiver has moved
// to a later epoch are refused. A message that has to wait for an endpoint
// that may restart is an ake.Envelope, not a record.
//
// The peer of an endpoint that restarts is not told. A restarted responder is
// invisible to the initiator unless a rekey was waiting on it: the
// initiator's records open nowhere and none of its calls fails.
//
// Replacing a Channel pair is harder than it looks, and a Link does it. The
// mark says what a handshake is for; it does not make the handshake safe to
// act on, because a handshake proves who made it and not when. Never destroy
// a working Channel because a handshake arrived. SPEC.md section 11,
// "Rebuilding", says why, and section 13 is the procedure a Link follows.
// See Link for what it leaves to the application.
//
// # Gaps and ordering
//
// Channel is a record layer, not a transport. It does not retransmit, buffer,
// or impose application ordering. Its symmetric ratchet protects erased past
// message keys. An explicitly coordinated rekey recovers when either the
// carried rekey secret or the rekey input remains pseudorandom, under the
// premises SPEC.md section 11 names. Without an in-band signer this is not
// an automatic DH ratchet, and in no case is it a per-message DH ratchet or
// a general post-compromise-secure messaging protocol. With one, a Driver
// or a Link runs rekeys from signed X25519 and ML-KEM-1024 exchanges on its
// schedule while records flow, and each that completes heals the channel
// against a party that holds its state, has neither identity key and
// cannot use either endpoint's signer; SPEC.md section 17 states the
// limits. The default receive policy accepts authenticated records out of
// order within a bounded window. Its default MaxSkip is 64 even when
// ReplayWindow is larger. After more than MaxSkip consecutive missing records
// that direction stops: every later record is refused with ErrTooFarAhead,
// and records sealed afterwards are further ahead still. It resumes only when
// missing records are retransmitted unchanged, as sealed; each one that opens
// lets the receiver advance by up to MaxSkip+1, so one record in every such
// stretch is enough. The next rekey also resumes it, where the confirmation
// and the reply travel outside the record sequence as the Driver sends them:
// the new epoch starts its sequence again. Where they travel in records, the
// stopped direction cannot carry one and no rekey crosses it.
//
// Resuming is not recovery. The records of the gap stay lost, and a party
// on the path can suppress the rest of an epoch and see delivery pick up at
// the next rekey. A Driver reports how many application records were lost,
// in DriverOutput.Lost on the record that opens the new epoch. A Channel
// used directly reports nothing: an application that must notice a silent
// run of lost records then counts its own messages, or rebuilds the pair
// when a direction stops. A transport that can lose more than MaxSkip
// records in a row needs retransmission of sealed records, a rebuild of the
// Channel pair from a fresh handshake, or the patience to wait for the next
// rekey.
//
// StrictOrder rejects gaps as well as replays: one lost record stops the
// direction until that exact record arrives, or until the next rekey passes
// over the hole. Use it only over a transport that delivers every record in
// order, or that retransmits sealed records.
//
// # Key confirmation
//
// The responder obtains a Session only after PendingSession.Open confirms the
// initiator. The initiator may call NewChannel before receiving a responder
// reply, but then the first authenticated inbound record is its key
// confirmation: it must not release peer-dependent secrets or authority
// before that record opens. Every rekey from a handshake consumes one fresh
// peer OTK and Session; an in-band rekey consumes neither. Exchange the full
// confirmation and its reply, activate the initiator and then the responder,
// and exchange a current-epoch record in each direction before another
// rekey.
//
// # Operating a Link
//
// A Link keeps one channel up and says when that channel changed. It is not
// a transport, and an application built on one provides the rest. The
// sections from here to "Errors" say what that is, one subject to a
// section.
//
// # Making a Link
//
// NewLink takes the two identity keys the Link is bound to,
// LinkOptions.Local and LinkOptions.Peer, and refuses options in which
// either is the zero identity or the two are equal, with an error matching
// ake.ErrUsage. A field left out of the options is the zero identity, and
// no Session authenticates it: a Link bound to it would ask for handshakes
// without end and refuse the Session of each with ErrSessionBinding, after
// the application had reserved a one-time prekey for it. With a
// LinkOptions.Signer, NewLink also refuses, with an error matching
// ake.ErrUsage, a Local that is not the signer's Public. Beyond these
// checks it cannot tell a right key from a wrong one. A key that is not
// zero and is wrong, one that is not the peer's, or, without a Signer, not
// the application's own, or bytes that are nobody's key, is accepted, and
// the Link made with it does exactly that: it asks without end, refuses
// every Session, the peer's handshakes included, and never holds a channel.
// An application that sees ErrSessionBinding from StartChannel for a
// handshake it has just made checks the two keys it gave NewLink.
//
// # The two paths
//
// The record path may lose and duplicate frames. It may reorder them only
// so far: a record that arrives more than the replay
// window (64 by default) behind the newest one that opened, or more than
// MaxSkip (64) ahead of the next one expected, is refused, and for
// application data that is a loss. Seal numbers records as it is called, so
// a queue that is sealed in one go and handed to a path that reorders it
// loses most of itself: seal in the order of sending, and no faster than the
// path keeps within those limits. The handshake path carries each
// InitialMessage with its first record; how they are encoded together is
// the application's choice, as is the encoding of a hint, and a Link treats
// the handshake bytes it retransmits as opaque. On both paths the
// application must know which peer a frame came from, because that is how
// it finds the Link; a channel tag never is.
//
// # A status in a log or a store
//
// A LinkStatus passes through encoding/json and encoding/gob. A ChannelTag
// has a text form, its bytes in order as lower-case hexadecimal, which
// String returns and UnmarshalText reads back and nothing else.
// encoding/json writes the tag as that string, in a LinkStatus and as the
// key of a map; encoding/gob writes its bytes. The
// JSON value null is not a tag and is not refused either: encoding/json
// leaves the tag it reads into as it was, and encoding/json/v2 sets it to
// the zero tag, so a reader that must have a tag checks for both. A tag
// that is the value of a map is the exception: encoding/json sets it to
// the zero tag as well. Print a tag with the fmt verbs for text: the
// hexadecimal verbs format the text form and not the bytes.
//
// # The size of a handshake
//
// An InitialMessage is 9023 bytes plus the lengths
// of the two party identifiers and of AppInfo, each 1 to 255 bytes. Its
// first record adds 85: the 12-byte nonce, the 57-byte purpose record and
// the record's 16-byte tag. A handshake is therefore at least 9111 bytes
// before the application's own encoding. That is far larger than the UDP
// payload that fits without fragmentation in ordinary IPv4 or IPv6 paths.
// Sent as one datagram, a handshake is fragmented on many paths, and a path
// that drops fragments looks
// exactly like a peer that cannot be reached: frames on the record path,
// which are small, still pass, while every attempt runs to its deadline and
// costs the one-time prekey that was reserved for it. Carry handshakes on a
// path that takes messages of that size, or split them in the application.
//
// # The handshake path
//
// For each handshake that arrives: OfferHandshake with
// its digest and its first record; act on the output; only on a nil error
// and with LinkOutput.Known false, ake.Accept; then AcceptHandshake. Do
// these one handshake at a time for one peer. When AcceptHandshake returns
// consumed false, the pending session is still the application's and must
// be zeroed. The application retains nothing for retransmission. A Link
// keeps the answer to a handshake it took and gives it again when the same
// handshake is offered, and it keeps the pending session of a handshake
// whose first record arrived damaged, for one RekeyTimeout, and takes a
// later copy with an intact record itself; Known is set in both cases. The
// advice under PendingSession about keeping pending sessions is thereby
// followed by the Link, and is for an application to follow without one. A
// NeedHandshake may be answered late: the StartChannel that answers it is
// accepted as long as the seek it was made in lasts and the Link gives no
// channel up in it. After that it is refused: with ErrNotSeeking while the
// Link wants no channel, and with ErrStartEarly when another seek has begun
// since whose first request is not due yet, or while the delay runs that a
// channel given up put on the next request. In each case the application
// zeroes the Session, the one-time prekey that was reserved for it is spent
// for nothing, and the next NeedHandshake is the one to answer. A second
// NeedHandshake before the first was answered, by StartChannel or by
// CannotInitiate, repeats the first: it comes at the interval the first
// drew, with the same LinkOutput.Request, one handshake answers both, and
// it leaves the request step where it was. The step doubles once for each
// request, when StartChannel or CannotInitiate answers it, so an
// application that answers slowly waits the same delays as one that
// answers at once. Each request admits one attempt. LinkStatus.Seeking does
// not ask for a handshake: a StartChannel with no request standing is
// refused with ErrStartEarly until the time of the next request, which
// LinkStatus.StartAfter gives, so start handshakes on NeedHandshake and not
// on the status.
//
// # An application that cannot start at once
//
// Fetching a bundle and reserving a one-time prekey takes time, and the
// Link goes on asking meanwhile. LinkOutput.Request tells the requests
// apart: every NeedHandshake that repeats a request carries the number the
// request had when it was made, and the number changes only when the Link
// makes a new request. CannotInitiate answers the request that stands, so
// the NeedHandshake after it is a new request, with a new Request, even
// while the application still prepares the handshake it said it did not
// have yet; so is the first one after ResetBackoff, after a seek that
// ended, and after a channel given up. Tick repeats request 2^64-1 as
// usual. When another number is needed it closes the Link and returns
// ErrExhausted. Discard this Link's preparations and construct a new Link.
//
// The rule is one preparation per Link at a time, and a new number is not
// a reason to begin another. Keep the Request of the NeedHandshake that
// begins the preparation, begin nothing on a NeedHandshake that finds a
// Request kept, whether it carries that Request or a new one, and clear it
// when the preparation ends, however it ends. A NeedHandshake that finds
// one kept is the same request asked again, or a request made since, which
// the preparation answers when it ends: StartChannel answers whichever
// request then stands. An application that began a preparation for every
// new Request would begin one at every NeedHandshake that follows its own
// CannotInitiate, and only the status read below would keep each of those
// from reserving a prekey for a handshake that StartChannel refuses once
// one has started or the peer's has given the pair its channel. The
// preparation ends with the StartChannel
// that is given the handshake,
// accepted or refused; with the CannotInitiate that follows a fetch which
// failed; and, with neither call, where the status read below says not to
// go on or the application gives the handshake up for a reason of its own.
// A Request left kept after a preparation that ended with no call has every
// later NeedHandshake ignored, and the application never starts a handshake
// for that Link again. A CannotInitiate called at the start of a slow
// preparation, to have the hint sent meanwhile, does not end it.
//
// A second handshake prepared for one request is refused by StartChannel,
// and the one-time prekey reserved for it is spent: an application that
// begins a fetch on every NeedHandshake spends one of the peer's prekeys
// for each repeat that came while the first fetch ran. Read Status just
// before reserving the prekey, and go on only if Seeking is true, Attempt
// is false and StartAfter is not after the present time; where it is not
// so, the preparation ends there and the Request kept for it is cleared.
// The peer's handshake may have given the pair its channel meanwhile, or
// the Link may have put the next start later, and a handshake prepared
// without that reading is then refused with ErrNotSeeking or ErrStartEarly,
// its prekey spent. ExampleLink keeps the Request of the preparation,
// clears it at the end of every preparation, and reads the status.
//
// While a request stands unanswered a Link sends nothing for it, neither a
// handshake nor a hint: the hint follows CannotInitiate and nothing else.
// An endpoint that restarted and whose application takes long to prepare a
// handshake is therefore not noticed, for all that time, by a peer that
// holds the earlier channel and does not probe it. An application that
// expects to be slow calls CannotInitiate first, sends the hint, and then
// prepares its handshake. The hint has the peer probe its channel, and the
// peer's handshake follows about half a RekeyTimeout after the hint, once
// that probe has failed, except within eight rekey timeouts of a hint or a
// record that was let bring a request of the peer's forward beside a
// channel: the first request of the seek that the failed probe begins then
// waits until eight rekey timeouts after that hint or record (Link.Probe). An
// endpoint that restarts again soon after its hint gave the pair its
// channel meets that wait where that hint brought the request of a seeking
// peer forward beside the channel the peer still held, as the hint that
// follows a corrected mismatch does ("What to watch"). After a plain
// restart the peer does not seek when the hint arrives: the hint has it
// probe, and nothing waits. In the package's simulation, with a
// RekeyTimeout of 30 seconds, an endpoint that still could not start and
// restarted again 30 seconds, 2 minutes and 5 minutes after the hint that
// had given the pair its channel after a corrected mismatch had a channel
// again 3m30.01s, 2m0.01s and 15.01s after that restart; after a plain
// restart the pair had a channel 15.01s after it, and 15.01s after each of
// those second restarts. The application's own start is accepted as it
// would have been without that call: the request still admits its one
// attempt, and so does the request that takes its place when its delay has
// passed. The call doubles the request step in the attempt's place where
// the start comes before the request that follows, and the step doubles
// once more where the start comes after it and answers that one.
//
// The hint is one message that nothing authenticates and nothing sends
// again, and it can be lost: the peer then learns of the restart from the
// handshake and no sooner. An application whose preparation outlasts the
// delay of its request may call CannotInitiate again at each NeedHandshake
// that finds the preparation running, which has a hint sent each time. The
// peer acts on the first that arrives, and where its own handshake gives
// the pair a channel first, the status read ends the slow preparation with
// no prekey reserved. Each of those calls answers a request of its own and
// doubles the request step for it, so the hints come at delays that double,
// and the request after the attempt is drawn from the step they left. The
// pair spends one prekey either way.
//
// # The timer
//
// After every call read Wake and set one timer from it. A Link not ticked
// yet, with nothing left to report, reports the instant one nanosecond after
// the zero time, which has passed at any time time.Now returns, so a new
// Link is ticked at once, also by an application that sets its timer only
// when Wake is not zero; from the first Tick on, the zero time means no
// timer is needed. A Link that has events or a loss count which no output
// has given out, as a call ended by its in-band signer's panic can leave,
// reports, ticked or not, the latest time after the zero time that a call
// was given, or that same instant, one nanosecond after the zero time, when
// none was: the next Tick, due at that time, gives them out. A Link that
// is given only times before the zero time, as a simulated clock can give,
// asks for no handshake by itself, and once ticked reports the zero time
// until something sets a timer, as ResetBackoff does on a Link that seeks:
// start such a clock after the zero time. The application's own timers,
// for rekeys and for liveness, are separate; an application with one timer
// sets it to the earliest of them. After a pause in which frames queued up,
// pass the frames to Receive before calling Tick. Wake also reports the
// time at which a handshake held for a later copy is given up, so that its
// keys are destroyed then and not at the next call made for another reason.
// A Link runs one call at a time, except that a call which waits for its
// in-band signer lets the others run meanwhile. When LinkOptions.Rand is
// set, Tick, Receive and StartChannel read it while the Link's lock is
// held, so a reader that blocks holds up every
// call on that Link, Seal included, and a reader given to several Links is
// read by their calls at once and must be safe for concurrent use.
//
// # The time
//
// A Link compares the times it is given and needs them not to go backwards
// further than calls made at the same moment bring about: a goroutine that
// reads time.Now() before it waits for the Link's lock can hand it a time a
// little older than the call before it had, and what is due at the newer
// time and not at the older one is done by a later call (Link). Pass
// time.Now() as it is, with its monotonic reading. A time rebuilt from the
// wall clock, as from Unix seconds or by Truncate or Round, has lost that
// reading and follows every step of the clock: after a clock set back by
// an hour no deadline of the Link is reached for an hour, so nothing is
// retransmitted, nothing times out and no handshake is asked for, and
// after a clock set forward every deadline has passed at once.
//
// # Delivery
//
// Nothing acknowledges a record. LinkOutput.Lost is the receiver's
// count, made at a rekey, of application records the peer sealed and this
// endpoint never opened; the sender is not told. Lost is a field because it
// is a number, while the two other outcomes of a loss report, a count that
// is not known yet and one that cannot be right, are the events
// LinkLossUnknown and LinkLossAnomaly. An output reports every change the
// Link made since it made the output before, the events in order and the
// loss counts added up, whichever call made the change; a call makes its
// output under the Link's lock, before it returns. So a call that waited
// for its in-band signer may report changes that other calls made
// meanwhile, and a call whose signer panicked reports nothing: each thing
// it changed is in the first output the Link makes after that change, so
// the output that follows the panic can hold all of it, part of it or none
// (LinkOutput.Events). Records in flight on a channel that is given up open
// nowhere and are counted by nobody, and so do those on a channel that is
// replaced, except that a Link with a Signer keeps a replaced channel, for
// receiving only, unless its Driver cannot be used, for one RekeyTimeout
// from the latest time after the zero time that the Link was given, or from
// the zero time if it was given none after it: a record that arrives on it
// in that time is handled by that channel's Driver as Driver.Receive
// documents, and the Link passes on the plaintext and the loss reports the
// Driver gives. A Link keeps at most eight replaced channels at a time:
// where a ninth would be kept, the one whose time comes first is destroyed
// (LinkReplaced). An application that needs a message to arrive acknowledges
// it itself and tells a repeated message from a new one itself. With that in
// place Lost is a measurement and not a mechanism. Seal returns ErrNoChannel
// while there is no channel: keep the plaintext, bounded, and seal it after
// LinkUp at the pace that "The two paths" asks for. A queue of plaintext is
// memory: a restart loses it. LinkOutput.Plaintext belongs to the caller.
//
// # What a Link delivers
//
// A record that opens is handed, once, to the Receive that was given its
// frame, and no forged or repeated frame is. That is all. A Link does not
// acknowledge a record, does not send one again, does not keep the order of
// sealing and does not say which records arrived. An application that needs
// every message to arrive, once and in order, builds acknowledged delivery
// on top of it, within the constraints that the sections after this one
// state.
//
// # The two limits
//
// Every record of a channel, whoever seals it, takes the next number of its
// direction. The peer opens a record only if its number
// is at most MaxSkip past the next one it expects, which is one past the
// highest it has opened, and at most the replay window behind that highest
// one. A record further ahead is dropped with ErrTooFarAhead and can still
// open later, once records nearer have; one further behind is dropped with
// ErrTooOld and never opens. So sealing the plaintext again at each timeout
// does not work across a cut in the path: each Seal takes a new number, and
// once the numbers are more than MaxSkip past the next one the peer
// expects, nothing sealed afterwards opens. Sending one sealed frame again
// without limit does not work either: once the peer has opened a record
// more than the replay window past it, that frame is too old for good.
//
// # What uses the numbers
//
// LinkStatus.NextSequence is the number the next record gets, in the
// sending epoch LinkStatus.Epoch. Every record the
// application seals moves it, and an acknowledgement is a record like any
// other. So do the Link's own: the answer, which is the first record of a
// channel's responder; the echoes of the attempt the channel was made by,
// one for each resend interval the attempt lasted, so up to RekeyTimeout
// over ResendInterval, a part of an interval counting as one; the record
// that opens each epoch; the echoes of its confirmations and probes, up to
// half of MaxSkip while the peer answers none, and one ready for each echo
// of the peer's that opens, which the Link does not limit (SPEC.md section
// 13, rule 12). NextSequence is therefore not 0 at LinkUp or LinkReplaced,
// at either end. The application is not asked about these and cannot hold
// them back, and nothing a Link reports says how far the peer has opened.
//
// What a Link does report is the position of each record of the
// application's: SealNumbered seals as Seal does and returns, from the
// same call, the tag of the channel it sealed on and the direction, epoch
// and sequence number of the record, and when that record opens at the
// peer, LinkOutput.OpenedAt there holds the same tag, the same direction
// and the same two numbers, read from the record's authenticated header.
// The direction names the roles of the channel's handshake, not this end
// or the other, so one record has one position at both ends, and the
// records the two ends seal under the same numbers have positions that
// differ in it. A Driver does the same without a tag, Driver.SealNumbered
// and DriverOutput.OpenedAt, so its positions tell apart the records of
// that Driver only. A layer that acknowledges records takes a record's
// position, its channel included, from these two and from nothing else:
// NextSequence read before a Seal is that record's number, and the Tag of a
// status read beside it that record's channel, only if no other call on the
// Link comes between the two, and a Link takes calls from several
// goroutines, seals records of its own and replaces its channel within a
// Receive or a Tick. After LinkReplaced and LinkDown the next channel
// numbers from zero again under its own tag, so positions on two channels
// with equal numbers differ in their tags unless the two tags are equal,
// which for ideal outputs has probability 2^-64 for each pair of handshakes.
//
// # What starts the numbering over
//
// LinkUp, LinkReplaced and a new Epoch start the numbering over. Frames of
// the channel or the epoch before open nowhere once the peer has moved on,
// so whatever still has to arrive is sealed again from its plaintext, and
// the receiver tells a repeated message from a new one. Epoch changes with
// no event of its own: compare LinkStatus.Epoch after every call.
//
// # What a frame sent again reports
//
// A frame that the peer had opened is dropped there, and LinkOutput.Dropped
// holds ErrReplay, or ErrTooOld once the frame is more than the replay
// window behind. It brings no plaintext and does not set Opened. Both
// errors come from a header that is not authenticated, and neither says
// which message the frame carried.
//
// # A numbering that ran away
//
// A cut of one direction lets the end that still hears its peer go on
// sealing records that do not arrive, its own and the Link's readies, until
// its numbers are more than MaxSkip past the next one the peer expects.
// Nothing sealed on that channel afterwards opens. A rekey
// ends that, because a new epoch numbers from zero, and only the channel's
// initiator can start one; so does a new channel, which either end asks
// for with Rebuild. Left alone, the Link replaces a direction stopped by
// such a gap itself: the peer starts a probe one RekeyTimeout after the
// first record it refused as too far ahead, the probe cannot be answered
// across the stopped direction and fails half a RekeyTimeout later, and
// only then does the pair start a new channel. That is one and a half rekey
// timeouts at the least, and more when the limit on probes holds the probe
// back or the first handshake fails. An end that seeks already when the
// first such record arrives does not wait for that probe (see "What probing
// costs and gains"). SPEC.md section 13, "Limits", has the reasoning.
//
// # An implementation to read
//
// The package internal/reference of this module holds one layer of
// acknowledged delivery, Delivery, over one Link: every message is handed
// to the peer's application in the order sent, once while both ends keep
// their Delivery, and at least once across an end that lost its Delivery,
// as in a restart, where a message can be handed over a second time. Its
// tests run it through loss, duplication and reordering, long cuts of the
// path, rekeys, restarts of an end and the replacement of the channel. An
// internal package cannot be imported from outside its module, so it is
// there to be read and ported, not used. A port takes delivery.go and two
// things from outside it: readSystemRandom in random.go, with which each
// new Delivery draws its stream identifier from crypto/rand.Reader as the
// package found it when it was initialised, and, in text.go, Delivery's
// Format method with the writeName it calls, with which fmt prints a
// Delivery as its name alone. A port without the second prints, with fmt,
// the fields of a Delivery, its stream identifiers, counters and timers
// among them, though not its messages. Six things such a layer needs are
// easy to miss, and Delivery's documentation gives the reason for each:
//
//   - It must learn the peer's position. It learns the position of each of
//     its own frames from SealNumbered, and that of each frame of the
//     peer's from OpenedAt, so its frames need not state their own. Each
//     states, inside the sealed plaintext, the peer's position: one more
//     than the sequence number of the frame of the peer's that its sender
//     opened latest, so the next sequence number and not the highest
//     opened. The frame opened latest is the one
//     sealed latest of those it opened: the highest epoch and, within it,
//     the highest sequence number. NextSequence less the position the peer
//     reported is the most the numbering can be ahead of the peer, and
//     that distance decides what may still be sealed. The Link's own
//     records count in it as if the peer had opened none of them, because
//     nothing tells the layer which ones it did. So a layer with nothing
//     to send asks for the peer's position, with one record that the peer
//     answers, before echoes and their answers on a healthy channel have
//     used the distance up: otherwise it stops sealing with nothing wrong.
//   - It batches acknowledgements. Each one is a record and takes a
//     number, and acknowledgements alone can carry the numbering past a
//     frame that was lost. So an acknowledgement waits a short time and
//     rides on any message sealed meanwhile, and there is never one for
//     each message.
//   - It seals a message again once NextSequence has left the message's
//     frame more than the replay window behind. Until then it sends the
//     same frame again, which takes no number; past that the frame may be
//     too old for good, and sending it for ever is a stall. How long it
//     waits before it sends a frame again follows the time the peer's
//     acknowledgements take, measured from the messages that went out once:
//     a fixed wait shorter than that sends every frame twice, and the queue
//     of a peer that reads slowly grows with what it is sent.
//   - It answers a frame that the Link refused as a replay or as too old,
//     because the sender may have missed the last acknowledgement, and it
//     limits those answers, because the refusal comes from a header that
//     nothing authenticates: the last frame again as the same bytes where
//     that still says what is needed, and each wait longer than the one
//     before.
//   - Its receiver keeps a message that arrives ahead of a missing one,
//     within a window no wider than what a sender seals unacknowledged,
//     and hands the messages over in order when the missing one arrives.
//     One further ahead than that is neither kept nor acknowledged, and
//     its sender sends it again.
//   - It names, in every frame, the stream of the layer instance that
//     sealed it and the stream of the peer's that it is sealed for. An end
//     that lost its instance makes a new one whose numbers start over, and
//     numbers alone cannot tell it from the one it replaced: its messages
//     would be dropped as repeats, and acknowledged.
//
// # A silent peer
//
// A Link tests a channel when it adopts it, and afterwards only when
// something makes it probe: a hint, a frame for a channel it does
// not hold, the peer's records refused as too far ahead, or a handshake of
// the peer's refused for its options. A peer that is
// simply gone, or a path that is cut, shows as nothing: LinkStatus.Up stays
// true, Seal succeeds, and the channel's responder sees no event at all,
// while its initiator sees only LinkRekeyAborted for the rekeys it starts.
// With a Signer the initiator also sees LinkInbandRekeyAborted for the
// in-band rekeys its traffic makes due, the third rekey that aborts in a
// row has the Link ask for a new channel, and Seal returns ErrKeyAge at
// either end from the first call given a time at which the keys are as old
// as that end's MaxKeyAge. An application that
// must notice has two means. The passive one is LinkOutput.Opened, set by
// a Receive whose frame was a record the peer sealed and that opened in
// that call on the channel in use, whether it
// carried data or not: note when it was last set. A record that did not
// open does not set it, and that includes every replay, so a frame the
// peer sends again shows nothing. The active one is Probe, for when that
// was too long ago: the Link asks the peer for a fresh answer on the
// channel, raises no event when it comes, unless the answer ends a seek
// that an earlier failed probe began, which is LinkRecovered, and raises
// LinkStalled and seeks a new channel if none comes within half a
// RekeyTimeout. Probes of every origin share a limit of one per
// RekeyTimeout, so Probe is for a peer that has gone quiet and not for a
// heartbeat; an application that needs a shorter interval sends messages of
// its own and reads Opened. Probing through a long cut has a price as well
// as a gain: the Link that probed is back sooner than one that did not if
// its first handshake after the cut succeeds, and minutes later if that
// handshake is lost ("What probing costs and gains" has both figures).
// Rebuild is the blunter tool: it makes the Link seek a new channel without
// asking the peer first, for an application with a reason of its own to
// distrust the current one. Zero sends nothing: there is no close message,
// and a peer learns that an endpoint is gone as it learns of a restart.
//
// # Holding on a stall
//
// An application that seals nothing new between LinkStalled and the event
// that ends it (LinkRecovered, LinkReplaced or LinkDown) keeps its
// numbering within what the peer accepts through a cut of both directions,
// so that the channel still works when the path is back. It keeps the
// plaintext, and from LinkStalled until that event it sends one frame that
// it had already sealed again, as the same bytes, at the interval at which
// it would have sealed a new one, which takes no number. Its numbering
// then stops at what it sealed before the first probe failed plus the
// Link's echoes, at most half of MaxSkip, and while that sum is within
// MaxSkip the frame opens at the peer when the path is back. A frame sent
// only once is lost in the cut: nothing of the application's then arrives
// that the peer could open when the path is back, and a handshake mostly
// replaces the channel before any probe passes. Where no attempt of either
// Link is in the way, the peer's Link probes on the frame, the probe
// passes, and so does this endpoint's on the peer's frame: both raise
// LinkRecovered, on the channel they had, and no handshake is spent. A
// probe that runs when the path comes back, and whose echoes went into the
// cut until the Link's share of resends was spent, resends its echo once
// more when the peer's frame opens, and passes on its answer. After the
// event that ends the hold, the application seals what it kept at the pace
// that "The two paths" asks for, beside what it seals new. Sealed in one
// go, the backlog reaches a path that reorders as one burst: what arrives
// more than MaxSkip ahead is refused and lost, and a run of such refusals
// can stop the direction and cost the channel. An attempt that is in
// flight then, or that ended unadopted less than one
// RekeyTimeout before a probe started, changes that: the next two
// paragraphs say how, and how long LinkRecovered can then take. A hold
// also ends when Probe returns ErrProbeSpent while records of the peer
// open: no probe will end that stall, and the channel works. Where half of
// MaxSkip in echoes are unanswered and the application has no handshake to
// start, no call of its own ends the seek either: Probe returns
// ErrProbeSpent, ResetBackoff and CannotInitiate only make the Link ask and
// hint more often, LinkStatus shows the Link up and seeking like any other
// that seeks, and the peer's application is told nothing, until the
// channel's initiator rekeys or a channel replaces this one; an idle hour
// of it, measured once, cost twelve requests and hints at this endpoint and
// twelve probes at the peer, all of which passed, with no handshake, no
// one-time prekey and nothing dropped.
//
// Whether the pair stays on that channel is decided by the Links' own
// attempts. Both Links go on asking for handshakes through the cut. An
// attempt that is in flight when the path comes back, or that starts
// before the probes have passed, reaches the peer and replaces the channel
// (LinkReplaced), or ends unadopted, and no probe starts while it lasts.
// The channel is kept where there is no such attempt. The requests come at
// delays that double from one resend interval, so for the first eight
// rekey timeouts or so after LinkStalled one attempt follows another
// within less than the RekeyTimeout a probe may wait for its turn, and a
// path that comes back then is found by an attempt: holding keeps the
// channel through longer cuts, and seldom through shorter ones. Later an
// attempt is in flight for one rekey timeout of the eleven or so between
// two requests.
//
// With the options and the traffic of the measurement below, and a probe
// after ten seconds of silence, 25 records are sealed before LinkStalled.
// The application that holds sends its frame again once a second and the
// path loses nothing once it is back. Each schedule below was run on 16
// jitter streams, each its own sequence
// of the delays drawn, and on every one the channel was kept, with no probe
// failing and no handshake started after the path came back, wherever no
// attempt was in flight when the path came back and none started before
// the probes had passed: none that a Link started on its own request delays
// before any probe had failed since. Of the cuts from twenty seconds to ten
// minutes in steps of 23 seconds, the channel was kept after 1 to 2 of the
// 10 shorter than four minutes and after 4 to 7 of the 8 of seven minutes
// or more, depending on the stream, and in 0 to 2 of all those cuts an
// attempt started before the probes passed. Of sixty cuts of ten to
// seventy-six minutes, in steps of 67 seconds, an attempt was in flight at
// the end of 8 to 13, the channel was kept after 0 to 2 of those, and on
// those 16 streams the slowest of those took 2 to 59 seconds, depending on
// the stream, until records flowed both ways again; an attempt started
// before the probes passed in 0 to 1 more, and replaced the channel; in
// all the others records flowed both
// ways again within 32 seconds of the path coming back: the probe waits
// for the limit of one per RekeyTimeout. With the frame sent only in the
// first second of the hold, the channel was kept after 0 to 7 of the 47 to
// 52 of those cuts after which the frame sent every second kept it. On a
// path that loses frames, the frame sent again, the resend it draws and
// the answers can be lost once the path is back as they were in the cut,
// and a probe that runs then can fail: LinkStalled, and then LinkRecovered
// when a later probe passes, on the channel the pair had, or a handshake
// that replaces the channel. With one frame in ten lost and the others
// delayed by 50 to 250 milliseconds once the path was back, a probe failed
// after the path came back in 0 to 6 of the sixty cuts with no attempt in
// the way; the channel was kept after 0 to 6 of those and replaced after 0
// to 2, and kept with no probe failing after all the others. On the streams
// on which such a probe failed, the slowest of those cuts took 24 to 207
// seconds, depending on the stream, until records flowed both ways again.
// A probe that starts less than one RekeyTimeout after an attempt of the
// endpoint ended unadopted does not end the seek when it passes.
// Where another record of the peer's opens after it, as the echo of the
// peer's own probe does between two applications that hold, the next probe
// starts one RekeyTimeout after that one. Where none does, the next probe
// waits for the delay that the failed probes left and for something to ask
// for it, such as the application calling Probe.
//
// Holding trades time for the channel. Only a probe that fails raises
// LinkStalled, so holding is for an application that probes. One that
// holds keeps its channel and spends no handshake after the path is back
// where no attempt is in flight then or starts before the probes pass, and
// its records flow again once the probes pass, which wait for the limit of
// one probe per RekeyTimeout. During the cut its Link seeks and asks for
// handshakes, and each one the application prepares for a request reserves
// a prekey of the peer, as "What probing costs and gains" says. One that
// probes and does not hold mostly has its channel replaced after a cut, and
// where the handshake that replaces it succeeds its records flow again
// sooner than those of one that holds: compare the figures above with
// those of "What probing costs and gains", which are for applications that
// do not hold.
//
// After a cut of one direction only holding does not help, because the end
// that still hears its peer sees no stall and goes on sealing; that
// channel is replaced as "What probing costs and gains" describes.
//
// # What probing costs and gains
//
// A probe that fails makes the Link seek, and a Link that seeks asks for
// handshakes: the first at once, and the others
// on a delay that doubles for as long as the peer cannot be reached, up to
// eight rekey timeouts and drawn up to half as long again. Each of those
// handshakes reserves one of the peer's one-time prekeys when the
// application fetches it. The Link keeps its channel meanwhile. When the
// path is back, the Link learns it from what arrives on that channel, in
// one of two ways. If a record of the peer's opens there, the Link probes
// no later than one RekeyTimeout after its last probe started, if its
// share of echoes allows one (see "When Probe refuses"), and stops seeking
// when that probe passes (LinkRecovered). A record of the peer's opens
// only while the peer's numbering is no more than MaxSkip past the next
// record this endpoint expects, so this is the case of a short cut, of a
// peer that sealed little into it, and of an application that holds on a
// stall (see "Holding on a stall"). If the peer sealed more than MaxSkip
// records into the cut, nothing of its opens on the channel again: every
// record is refused with ErrTooFarAhead, no probe can pass, and the
// channel has to be replaced. The first such record then makes a Link that
// has been seeking for eight rekey timeouts or more ask for a handshake at
// its next Tick, at most once in eight rekey timeouts; a Link that has been
// seeking for less waits for its next request or for that age, whichever
// comes first, which is seven rekey timeouts after its first attempt ended
// where earlier trouble had left its request delay long. While an attempt
// of its own is in flight the Link neither probes nor asks; that attempt
// then has the path to succeed on. With no channel left there is no record
// of either kind, and the Link learns it from its next request for a
// handshake, which can be twelve rekey timeouts away, or from the peer's
// handshake. No success shortens that delay afterwards: it
// comes down only with time, by half for every eight rekey timeouts in
// which no request was due. An application that knows from a source of its
// own that the path is back calls ResetBackoff, and the Link asks at its
// next Tick.
//
// Measured with a ResendInterval of one second, a RekeyTimeout of 30
// seconds and one record a second sealed each way, on paths that delay
// every frame and every handshake by 50 milliseconds, after cuts of ten
// minutes and of an hour, of both directions and of one: records flow both
// ways again 46 seconds after the path is back where neither application
// probes, which is one RekeyTimeout until the Link's own probe, half of one
// until it fails, and the handshake; within 3 seconds where both
// applications probe after ten seconds of silence; and where only one
// probes, within 3 seconds as well, except where the cut stopped only what
// that application sent, where it is the 46 seconds of a pair that does
// not probe.
//
// The second figure holds only if the handshake that the first refused
// record brings forward succeeds. That request is charged to a request step
// which the cut left at its ceiling, and a Link lets such a record bring a
// request forward once in eight rekey timeouts. So where the handshake is
// lost, the Link that probed waits for the next record that counts or for
// its next request, eight to twelve rekey timeouts after the attempt, and
// the Link that never probed, whose request step the cut did not raise, is
// back first, unless a request the Link that probed had drawn falls after
// the handshake path is back. With the handshake path back 35 seconds
// after the record path, after a cut of an hour: 4 minutes 1 second where
// both applications probe and no request falls after the handshake path is
// back, 36 seconds where both probe and a request does fall after it, and
// 46 seconds where neither application probes. Over the sixteen jitter
// streams of the package's tests, a request fell after the handshake path
// was back on 4 for a cut of both directions and on 2 for a cut of one.
// Where only one application probes, the time depends on which sending the
// cut stopped and on the stream: over the same sixteen streams, 46 seconds
// on 14 and 36 seconds on 2 for a cut of both directions, whichever
// application probed; 46 seconds on all 16 where the cut stopped only what
// the probing application sent; and where it stopped only what the other
// one sent, 4 minutes 1 second on 14 and 36 seconds on 2. An application
// that knows the path is back calls ResetBackoff, as above.
//
// A probe that fails also holds the next probe back, by a delay that
// doubles with each failure, from two resend intervals up to eight rekey
// timeouts. A record of the peer's sets that delay aside for one probe, as
// above. Without one, Probe is refused with ErrProbeLimited until the delay
// ends, which is at most eight rekey timeouts after the last probe failed.
// No probe that passes shortens the delay of the next failure, and neither
// do a hint, an adoption, Rebuild or ResetBackoff: it comes down only with
// time, by half for every eight rekey timeouts since the last probe failed.
// After an outage in which probes failed up to that ceiling, a channel that
// works is probed as often as the limit of one per RekeyTimeout allows once
// the delay has ended, and a probe that then fails is reported half a
// RekeyTimeout after it started, as always. What the outage leaves is the
// delay after that failure: eight rekey timeouts when it comes within eight
// of the last one, four within sixteen, two within twenty-four and one
// within thirty-two, after which the delay does not exceed what the limit
// of one probe per RekeyTimeout imposes anyway.
//
// An application that does not probe starts none of this itself. Its Link
// probes only for the four reasons "A silent peer" names, keeps the
// channel through
// an outage in which nothing arrives, and goes on using it when the path
// is back, provided no more than MaxSkip records were sealed into the
// outage. The price is not knowing in the meantime that the peer was gone.
// Through a cut of both directions such an application sees no LinkStalled
// at all: nothing arrives that makes its Link probe, so no probe fails. Its
// first LinkStalled after such a cut, where it has one, comes once the
// path is back, from the probe that records of the peer's refused as too
// far ahead start, one and a half rekey timeouts after the first of them
// arrives ("A numbering that ran away").
//
// # What counts as such a source
//
// The source from which an application learns that the path is back, and
// on which it calls ResetBackoff, is one it trusts. A signal that the
// application authenticates itself is such a source: a membership service,
// an orchestrator. So is the transport's addressing, for an application
// that already trusts it. A datagram from the peer's address is not
// authenticated, and a Link never starts its delays over on something
// anyone could have sent. An application that calls ResetBackoff on such a
// datagram has decided to trust the address. Being wrong costs the
// handshakes of a delay started over: one request at once and the next
// ones at short delays again, each with a one-time prekey of the peer's if
// its directory still hands them out. The Link does not limit those calls:
// ResetBackoff is the application's own spending, and an application that
// calls it after every attempt starts one handshake per RekeyTimeout for as
// long as it goes on. Call it once for each thing learned, not on a timer
// or on an event of the Link.
//
// # When Probe refuses
//
// With a channel up, Probe refuses in three ways, and none of them says
// anything about the peer. All three match ErrLinkState, so test for each
// of them before that one. ErrProbeLimited is the refusal of the limit on
// probes, and the only one after which LinkStatus.ProbeAfter is the time to
// ask again. When that time comes, a probe that a hint asked for and the
// limit held back starts first and takes the turn: a Probe called while it
// runs returns nil and is answered by it, and one called after it has ended
// is refused once more, with a later ProbeAfter. Code that treats every
// ErrLinkState from Probe as "wait for ProbeAfter" must test for
// ErrProbeSpent first: after that refusal ProbeAfter is not moved and may
// lie in the past, and such code would call Probe on every tick.
// ErrAttemptPending means a channel attempt of this endpoint is in flight,
// and its outcome answers the question. ErrProbeSpent means the Link does
// not seal the echo. An echo is a record and takes a sequence number, so a
// Link limits the echoes the peer has not answered: up to a quarter of
// MaxSkip it resends them, and a running probe's once more past that when
// a record of the peer's opens, up to three eighths it seals one for each
// probe, past that it seals one only for a probe that follows a record of
// the peer's that opened on the channel, and never more than half of
// MaxSkip in all. An answer shows that one echo of its probe opened and not
// which, so the echoes that probe sealed after its first stay counted until
// a later answer: after a probe whose answer came late, the three eighths
// and the half are reached that much sooner. The rest is left to the
// application's records and to the answers the peer's own echoes draw.
// ErrProbeSpent says the Link's share is used up. The application then
// does nothing: probes failed on the way there, so the Link is already
// seeking, and the channel is replaced when a handshake succeeds. Below the
// half it can be tested again once a record of the peer's opens on it; at
// the half only a rekey that completes makes room. A channel whose sequence
// numbers are used up reports ErrProbeSpent too; its next sequence number
// is 2^64-1, and "Rekeys" below says what to do.
//
// # Rekeys
//
// Only the endpoint that started the current channel starts its rekeys:
// when LinkStatus has Up and Initiator and neither Rekeying nor Attempt.
// Which endpoint that is the application does not choose, and it changes
// when the channel is replaced; the responder cannot ask for a rekey. Two
// endpoints that both want periodic rekeys both run the schedule, and the
// one that is the initiator at the time acts. A Receive or a Tick on
// another goroutine can replace the channel between the Status that showed
// Initiator and SealPurpose; SealPurpose then refuses the rekey record with
// an error that matches ErrLinkState and seals nothing, and the application
// zeroes the Session it prepared and starts the next rekey when Status
// shows Initiator, on a later channel that this endpoint starts. The peer's
// one-time prekey that was reserved for that Session is spent. A rekey
// ends in LinkRekeyCompleted, LinkRekeyAborted, LinkReplaced or LinkDown. A
// Link applies no backoff to rekeys, as it does to requests for a new
// channel: after LinkRekeyAborted the application waits before it tries
// again, and longer after each abort in a row. LinkRekeyAborted is in the
// first output the Link makes after the abort, which is normally that of
// the Tick of the goroutine that runs the timer, since a rekey aborts when
// its timeout passes, and LinkStatus keeps no count of aborts. A rekey
// schedule that runs on another goroutine is therefore fed the event from
// the goroutine whose call was given it, normally the one that ticks:
// one that decides from LinkStatus alone sees Rekeying end and starts the
// next rekey at once after every abort. A Seal error matching ErrExhausted
// can mean that the epoch's sequence numbers ran out or that this channel
// has already sealed 2^64-1 application records across all epochs. Rebuild
// replaces the channel in either case. Rekey can restore sending when only
// the epoch's sequence numbers ran out and this endpoint is the initiator.
//
// A Link with a Signer also has its channel rekey in-band by itself while
// it carries application records, with no handshake and no call of the
// application's ("In-band rekeys" above). LinkInbandRekeyCompleted and
// LinkInbandRekeyAborted report those rekeys and ask for nothing. Such a
// Link takes three decisions the application would otherwise take. After
// the third rekey in a row that aborts, of either kind, it seeks a new
// channel beside the one in use and raises NeedHandshake; the channel in
// use stays up. The endpoint with the lower identity key asks for a new
// channel in the same way one IdentityInterval after it adopted the
// channel, and the other one and a quarter IdentityInterval after its own
// adoption, where the channel has not been replaced by then and nothing is
// under way toward a new one. And from the first call that is given a time
// at which the keys of the channel are as old as MaxKeyAge, Seal, which is
// given none, returns ErrKeyAge and the Link asks for a new channel until a
// rekey completes or a channel is adopted: keep the plaintext, as for
// ErrNoChannel. Each of these requests is answered like
// any other NeedHandshake, and the handshake that answers it spends one
// one-time prekey of the peer. A rekey that the application starts with
// StartRekey goes on working beside the in-band ones, and withdraws an
// in-band attempt that has not activated.
//
// # One-time prekeys
//
// Every handshake toward an endpoint spends one of its one-time prekeys,
// whether the handshake leads anywhere or not, and one that was reserved
// from a directory and never used is not given back. An endpoint is the
// target of: each new-channel handshake its peer starts, which is one per
// channel plus one for each attempt that failed; each rekey from a
// handshake of a channel it is the responder of, while an in-band rekey
// spends none; and each ake.Envelope sent to it. It cannot know in
// advance which channels it will be the responder of, and it can be the
// responder of every one. A stock that is safe for an endpoint
// with N peers, between two replenishments, is therefore
//
//	N * (rekeys in that time + new-channel attempts) + envelopes
//
// where the rekeys and the attempts are those of one peer, and the attempts
// toward it from one peer are one or two when things work. While it cannot
// be reached and the peer can still reserve its prekeys, they are five or
// six in the first eight rekey timeouts, with a
// seventh possible only where RekeyTimeout is more than 31.5 resend
// intervals, and then, as the peer's request delay reaches its ceiling, one
// per nine to thirteen rekey timeouts: an attempt lasts one rekey timeout,
// and the wait after it starts at one resend interval, or two at the
// endpoint with the higher key, doubles up to eight rekey timeouts and is
// drawn up to half as long again. A Link takes at most eight handshakes per
// quarter of a rekey timeout from its peer, which bounds what a peer
// holding the keys can spend but is far above what an honest one does.
// Where one stock serves several peers, the directory that hands prekeys
// out limits each requester. The rekeys of the formula are those from
// handshakes. A Link with a Signer adds new-channel handshakes of its own
// to the attempts: about one for each channel every IdentityInterval, and
// those of each seek it begins after three aborted rekeys in a row or when
// the keys of its channel reach MaxKeyAge ("Rekeys" above). Such a seek
// spends what any seek does: one or two when things work, and more while
// they do not, as above. A seek that only the key age began ends when a
// rekey completes, unless the rekey completes in a call given a time older
// than the latest one the Link has been given and its new keys are
// MaxKeyAge old already at that latest time, in which case the seek goes on
// and Seal returns ErrKeyAge. Such a seek may end having spent none.
//
// Without a Signer the rekey period decides the stock more than anything
// else. An endpoint with 64 one-time prekeys that is the responder of
// three channels, each rekeyed every 45 seconds, has none left after 16
// minutes. From then on its peers find no prekey to reserve and start no
// rekey, and no Link without a Signer raises an event, because such a
// Link learns of a rekey only when StartRekey is called: the channels stay
// up on the keys they have. A Link with a Signer goes on rekeying in-band,
// which spends no prekey, and raises no event for the stock either: the
// new channels it asks for find none, it goes on asking on its backoff,
// and where no rekey completes for MaxKeyAge, nor a channel is adopted,
// its Seal refuses with ErrKeyAge. Size the stock, and how often
// prekey.Manager.PrepareReplenishment adds to it, to the rekeys plus the
// new channels of that formula, and watch the stock itself.
//
// Verify the peer's bundle, with Bundle.Verify against the identity key the
// Link is for, before reserving one of its one-time prekeys. A one-time
// prekey handed out with a bundle the requester cannot verify is wasted:
// the requester cannot use it, and it is not given back. This matters most
// after a node was replaced under a new identity key (see "A replaced
// node"): every peer that still expects the old key asks again on its
// backoff, and if each request reserved a prekey first, those peers
// together would drain the new node's stock without one handshake. A
// directory that serves the bundle and the prekey in one reply has the
// same effect, so fetch the bundle by itself first where the directory
// allows it. A signed-prekey rotation between fetching the bundle and
// reserving a one-time prekey wastes the prekey the same way:
// OneTimePreKey.Verify refuses one of the new signed prekey with
// ake.ErrKeyMismatch against the bundle of the old one. On that error fetch
// the bundle again, or have the directory reserve a prekey of the signed
// prekey the bundle names, VerifiedBundle.SignedPreKeyID.
//
// A Link whose peer could not be given a handshake for want of prekeys
// waits on its backoff, up to twelve rekey timeouts between two requests,
// and it does not learn that the peer's prekeys were refilled. Call
// ResetBackoff on it once they are: it then asks at its next Tick.
//
// # Signed-prekey rotation
//
// A handshake names the signed prekey of the bundle its initiator fetched.
// After prekey.Rotation.Publish an endpoint still accepts handshakes that
// name the previous signed prekey, until it calls
// prekey.Manager.RetirePrevious; from then on Manager.WithSignedPreKey
// returns prekey.ErrEpochUnavailable for them. A Link retransmits a
// handshake as the same bytes, so one that names a signed prekey retired
// before it arrives is sent again every ResendInterval for a whole
// RekeyTimeout and fails each time, and its initiator sees only the attempt
// end, or LinkRekeyAborted. Call RetirePrevious no sooner after Publish
// than the sum of three times: the greatest age at which an initiator may
// still use a bundle it holds, one RekeyTimeout for the retransmissions,
// and the delay of the handshake path. An initiator that fetches the bundle
// for each NeedHandshake and each rekey, and does not keep one, makes the
// first of the three small.
//
// # A replaced node
//
// A node that comes back under the same name with a new identity key is
// another peer, and nothing tells the Links that its peers
// hold toward the old key. Such a Link keeps its channel, LinkStatus.Up
// stays true and Seal succeeds, as for any silent peer. Handshakes from the
// new key are not for it: where the application expects the old key they
// fail at ake.Accept, and otherwise StartChannel and AcceptHandshake refuse
// their Sessions with ErrSessionBinding. The application that learns of the
// new key must therefore Zero the Link of the identity that was replaced
// and make a new one with NewLink for the new key; no call turns one into
// the other. Until it does, the pair never converges, however long it is
// left: the new node goes on starting handshakes on its backoff, and each
// one reserves a one-time prekey of the peer that refuses it. With a
// ResendInterval of one second and a RekeyTimeout of 30 seconds that is
// about 17 of that peer's one-time prekeys in the first hour and about 11
// an hour after. Those figures are for a peer whose application does not
// probe, so that the new node asks only on its own backoff. A peer whose
// application probes after a silence draws more: its probes fail on the
// channel the new node does not hold, its Link seeks, its application
// cannot verify the new node's bundle against the old key and calls
// CannotInitiate, and the hints that sends bring the new node's requests
// forward. Measured with those options in 24 runs of two hours each, at
// one of the three peers of a replaced node whose applications probe after
// ten seconds of silence, that was 18 to 23 of the peer's one-time prekeys
// in the first hour and 11 to 16 in the second. The new node's Links resend
// each handshake every ResendInterval while it is unanswered, and each copy
// that reaches a peer expecting the old key is one more ake.Accept refused
// with ake.ErrKeyMismatch: in those 24 runs that was 930 to 1110 refused
// calls in two hours. In 24 more where the peers' applications do not
// probe, it was 16 to 18 of the peer's one-time prekeys in the first hour
// and 10 to 12 in the second, and in eight such runs 480 to 540 refused
// calls in the first hour and 300 to 360 in the second: 30 for each
// handshake, one copy for each ResendInterval of its attempt. These are
// the least and the most of those runs, and other runs can give figures
// outside these ranges. A peer that compares InitialMessage.IdentityKey
// with the key it expects before it calls ake.Accept drops those copies
// without the call.
//
// # A copy of a record the path lost
//
// A Link gives a channel up on a record that only the peer could have
// sealed on the next one, and such a record
// shows that the peer held that channel when it sealed the record, not
// that it holds it still. A party that only sends frames can use that with
// a copy of a genuine record that the path lost, for as long as the Link
// holds what the record would have adopted. The times below are for a
// ResendInterval of one second and a RekeyTimeout of 30 seconds.
//
// At the responder that is the candidate, which lives one rekey timeout
// from the copy of the handshake it was made from, while the initiator's
// attempt ends one rekey timeout from its start. Where the first copies of
// the handshake were lost and the one accepted arrived some time into the
// attempt, a copy of the initiator's lost echo is taken for that same time
// after the attempt has ended, at most one resend interval less than a
// rekey timeout, and for less where the initiator's next attempt is
// adopted first: that one follows the delay its last request drew, one to
// three seconds after the attempt ended where the request step was at its
// start. The responder reports LinkReplaced at the copy and LinkDown half a
// rekey timeout later, when nobody has answered its confirmation. The
// initiator is told nothing at the copy: its Seal succeeds on the channel
// it had, the responder drops those records with ErrNoChannel, and
// LinkStalled follows half a rekey timeout later, when the probe that the
// responder's records started has failed, and again for each probe that a
// hint of the responder's starts. The pair is on one channel again after
// one more handshake: the responder's own, 16 to 16.5 seconds after the
// copy, where its application can start one; and otherwise the
// initiator's, at its next request, which is as far as thirteen rekey
// timeouts after the start of the attempt where the request step stood at
// its ceiling, or sooner where a hint of the responder's arrives once the
// initiator has been seeking beside the channel it had for eight rekey
// timeouts and brings that request forward (Link.ReceiveHint).
//
// At the initiator it is the attempt. Where the responder adopted on the
// initiator's echo, every record it then sealed was lost, and it gave the
// channel up half a rekey timeout later, the attempt can still be alive. A
// copy of the responder's lost ready then has the initiator adopt with
// nothing left to confirm: it reports LinkReplaced, stops seeking, and
// holds a channel nobody else does, until a hint of the responder's starts
// the probe that finds it out, half a rekey timeout after the hint. Where
// the hints are lost and the application does not probe, the pair stays
// without a common channel. A copy of the responder's lost echo, or of a
// record of its data, has the initiator adopt and confirm: LinkReplaced,
// LinkDown half a rekey timeout later, and its next request one to one and
// a half seconds after that. A copy of the lost abandoned record adopts
// nothing and ends the attempt, as the record itself would have.
//
// A party that can also drop frames can repeat the first of these at every
// attempt: it drops the first copies of every handshake of one endpoint,
// every echo of its attempts and every handshake of the other endpoint,
// and passes on a copy of each echo after its attempt has ended. Without
// the copies the pair keeps its channel throughout. With them it was on a
// common channel for 31 seconds of a thousand rekey timeouts, the
// responder reported LinkDown 97 times, and each endpoint started 97
// handshakes, about twelve one-time prekeys an hour of each: the rate of a
// Link whose every handshake is lost, which the delays bound. Such a party
// could stop the pair by dropping every frame. The copies let it do so
// while it delivers most of them, so a count of frames lost on the path
// does not show it; LinkReplaced and LinkDown in turn at one endpoint, with
// LinkStalled at the other, does.
//
// # What to watch
//
// LinkOptionsMismatch means the two endpoints are configured differently
// and will never share a channel until that is corrected. Each handshake
// that is refused for it has spent a one-time prekey of the
// endpoint that refused it, and both Links go on asking. A Link that holds
// a channel and no attempt when it refuses such a handshake tests that
// channel with a probe, as it does for a hint, since the handshake comes
// from a process of the peer's that may not hold it: where it does not,
// the probe fails and the Link seeks and asks like the other. A Link whose
// attempt was refused asks next eight rekey timeouts after the refusal, or
// later where a later time stood. That is the time its last request drew,
// eight to twelve rekey timeouts after that request, or after its last
// repeat where the application answered it late; or the end of the delay
// of a channel given up while the attempt was pending. A request that is
// answered at once thus follows the one before by eight to twelve rekey
// timeouts: with a ResendInterval of one second and a RekeyTimeout of 30
// seconds at both endpoints, about twelve prekeys of each in an hour, no
// fewer than ten and no more than sixteen, and more of an endpoint whose
// peer has the shorter RekeyTimeout. The lower figure is for refusals that
// all arrive: an attempt whose refusal is lost lasts its rekey timeout, and
// the request after it can come thirteen rekey timeouts after that
// handshake was started. The upper figure is for a peer that can start a
// handshake or whose hints do not arrive. Where it cannot and its hints
// arrive, each hint that comes when no hint and no record has brought a
// request forward in the last eight rekey timeouts brings the request
// forward, and the Link asks up to twice in eight to twelve rekey timeouts.
// With those options, over six hours in each of four of the package's
// simulated runs and counting hours two to six, that was a mean of 18.15
// prekeys of the peer an hour and at most 23 in any one hour at a Link that
// held no channel, and 18.25 and at most 22 at one that held a channel to
// the peer's earlier process.
//
// The correction takes effect when the endpoint that was wrong restarts
// with the corrected options. It asks at once, and if its application can
// start a handshake the pair has a channel as soon as that one is
// answered. If it cannot, its hint does the same through the peer, where
// the hint arrives and the peer has let no hint and no record bring a
// request forward in the last eight rekey timeouts and, if the peer still
// holds the channel it had with the endpoint's earlier process, has been
// seeking beside that channel for eight rekey timeouts: it seeks, at the
// latest, from the failure of a probe that a refused handshake started.
// Where the hints are lost, or arrive with that allowance used or that
// seek younger, the peer asks only at its next request,
// which can be up to twelve rekey timeouts after the refusal, six minutes
// with a RekeyTimeout of 30 seconds, or thirteen after the start of a
// handshake whose refusal was lost. An application that learns of the
// correction some other way calls ResetBackoff on the Link that was
// refused, which then asks at once. An endpoint that restarts again, still
// unable to start, after a hint of its own brought the peer's request
// forward beside the channel the peer still held, waits longer where the
// peer's probe fails within eight rekey timeouts of that earlier hint: the
// probe fails about half a RekeyTimeout after the new hint, as after any
// hint, and the peer's first request then waits until eight rekey timeouts
// after the earlier hint (Link.Probe), as "An application that cannot start
// at once" measures. A second restart seven and a half rekey timeouts or
// more after the earlier hint meets no such wait.
//
// LinkDown and LinkReplaced at a rate above that of restarts mean a path
// that loses or delays more than the two durations allow. With a Signer,
// count apart the LinkReplaced of a channel adopted on an identity check's
// request, which says nothing about the path: a check begins one seek, the
// channel is replaced when a handshake for it is adopted, and the next
// check is counted from that adoption. LinkStalled is raised for every
// probe that fails, also while the Link already seeks, so several in a row
// on one channel are one outage and not several. The Link keeps that
// channel, and may stop seeking by itself: when a later probe passes it
// raises LinkRecovered, and LinkStatus.Seeking is false again. Treat the
// time from the first LinkStalled to the LinkRecovered, LinkReplaced or
// LinkDown that follows as one outage of the path: what was sealed in it
// may have opened nowhere. After LinkRecovered send again, as the same
// frames, what the peer has not acknowledged, and seal what was kept
// unsealed through the outage ("Holding on a stall") at the pace that "The
// two paths" asks for; after LinkReplaced seal it all again on the new
// channel (see "What starts the numbering over"). LinkRecovered often, with
// no restart behind it, means the path loses more than a probe's tries
// allow. A Link that seeks because the application called Rebuild does not
// stop that way and raises no LinkRecovered. If the application cannot
// start a handshake, the Link goes on asking with NeedHandshake, on its
// backoff, and each CannotInitiate goes on producing a hint, until a
// handshake succeeds; the channel stays in use meanwhile. Two endpoints in
// that position that have both used three eighths of MaxSkip on echoes
// nobody answered wait for each other: each probes again only after a
// record of the other's opens, and a Link seals nothing by itself there.
// LinkStatus.Seeking then stays true at both, with Probe refused with
// ErrProbeSpent, for as long as both applications are silent. An
// application with nothing to say seals one record, of any content, to end
// that: the peer probes on it, and its echo is the record this endpoint
// was waiting for. LinkRekeyAborted several times in a row means the peer
// or the handshake path is not answering. LinkStatus.Rekeying that stays
// true on the endpoint that did not start the channel is not a fault: a
// rekey its initiator gave up, whose handshake arrived late, leaves the
// responder committed until the next rekey replaces that commitment, and
// the channel works meanwhile.
//
// LinkLossUnknown means this endpoint followed a rekey and the peer's count
// has not arrived within one RekeyTimeout: application records of the
// epoch before may be lost, and how many is not known. On a path that
// loses frames it is routine and no sign of a fault: the record that
// carries the count is sent again only until its sender sees that this
// endpoint has followed, which any record of the new epoch shows, so a
// count whose record was lost does not come. Counted per rekey at either
// end, it occurs more often the more the path loses: one run in which one
// record-path frame in five was lost raised it 50 times in 300 rekeys,
// counting both ends, which is about one rekey in twelve at each end. Treat
// whatever the peer was to deliver before that rekey as unconfirmed until
// Lost reports the number, when that record opens late or else at the next
// rekey, and if the application cannot wait, have the channel's initiator
// rekey sooner. LinkLossAnomaly means the peer stated that it sealed fewer
// application records than this endpoint opened, which a peer that follows
// this framing never does. No count is given, and none from this channel
// should be relied on afterwards: either the peer's implementation
// miscounts, or records opened here that the peer did not seal. Report it to
// an operator, and call Rebuild if the application depends on the count.
//
// Count Lost, the frames dropped with ErrNoChannel and ErrTooFarAhead, the
// hints sent, the times CannotInitiate was called, and, at the directory,
// prekeys reserved against prekeys consumed: a stock that drains without
// channels to show for it is a peer that cannot be reached, or one that
// should not be served.
//
// Both endpoints of a pair run the same options, checked by a digest in
// every handshake, and the same level of this package. There is no
// negotiation: changing the level, or an option the digest covers, is done
// at both ends together. The digest covers what LinkOptions.Digest names,
// whether the Link has a Signer among it; DriverOptions.RekeyInterval,
// DriverOptions.RekeyAfterRecords, LinkOptions.IdentityInterval and
// LinkOptions.MaxKeyAge are each endpoint's own and may differ.
//
// # Errors
//
// Open errors describe local replay, epoch and authentication state. They are
// for endpoint control flow and diagnostics, not protocol responses: do not
// reflect their exact values or text to an unauthenticated peer.
// ErrMalformed, ErrAuthentication, ErrReplay, ErrTooOld, ErrOutOfOrder, and
// ErrWrongDirection mean drop the record. ErrEpoch, ErrTooFarAhead and
// ErrExhausted from Channel.Open come from unauthenticated header values and must
// never trigger rekey by themselves. ErrEpoch is also what the initiator
// gets for a staged-epoch record that arrives before its own ActivateRekey.
// ErrRekeyStalled, which also matches ErrEpoch, is returned for an old-epoch
// record once this endpoint has activated and RekeyGrace authenticated
// old-epoch records have arrived with no staged-epoch record. Keep
// retransmitting the first new-epoch record and wait; see above for why it is
// not by itself a reason to rebuild. ErrTooFarAhead that persists means the
// direction has stopped on a gap: retransmit the missing sealed records,
// rebuild the pair, or leave it to the next rekey the application had
// planned anyway (see "Gaps and ordering"). For Driver.Receive and
// Link.Receive, Dropped matching ErrExhausted with Opened true means that
// the authenticated record exceeded the lifetime delivery count. Further
// application data in that direction requires a fresh Driver pair or a
// replacement channel on the Link.
//
// Rekey errors: ErrRekeyConfirmation means the value can never apply (a reply
// that is not for the staged transition, or a confirmation that is stale or
// names an epoch other than the next) and is dropped, and ErrMalformed from
// UnmarshalRekeyConfirmation means it is unusable; do not abort because of
// either. ErrRekeyState refuses a call the transition does not allow yet and
// leaves the Channel usable: wait for the missing step. ErrRekeyUnmatched,
// which matches ErrRekeyState, comes from AcceptRekeyConfirmation when no
// candidate matches a confirmation for the next epoch: keep it if its attempt
// number is higher than the one already kept, and offer it again after the
// next AddRekeyCandidate. Test for ErrRekeyUnmatched before ErrRekeyState. A
// StageRekey or AddRekeyCandidate refused with ErrRekeyState has not consumed
// its Session. ErrRekeyCommitted, which matches ErrRekeyState, refuses
// AbortRekey on a responder that has answered the initiator: keep waiting for
// the initiator's first staged-epoch record or for the confirmation of its
// next attempt. ErrExhausted from StageRekey, AddRekeyCandidate or
// OfferInbandRekey means the epoch numbers, or on the initiator the attempt
// numbers, are used up and the pair must be rebuilt. ErrSessionBinding means
// the fresh Session belongs to another channel and was not consumed, and
// ake.ErrSessionClosed that it was already closed or consumed. An error
// wrapping ake.ErrUsage from a rekey call means it was made on the wrong
// role's Channel, with a nil Session, or on a nil Channel, and from an in-band
// call also that the Channel has no signer, that ctx is nil, or that the
// endpoint's own signer returned a signature of the wrong length. The error of
// an in-band call whose signer failed also matches whatever the signer's error
// matches but ErrInbandSignature and ErrInbandEncapsulated, which only the
// Channel decides, and equals no sentinel: OfferInbandRekey returns its own
// ErrExhausted, ErrClosed and ErrRekeyState unwrapped, so compare its error
// with == to tell those from the signer's. ErrInbandSignature, which matches
// ErrAuthentication, from AnswerInbandRekey or CompleteInbandRekey means an
// offer or an answer passed its admission tag and its signature is not the
// peer's: drop it, and without a Driver count the call toward the limit on
// failed verifications ("In-band rekeys"). An error from AnswerInbandRekey that
// matches ErrInbandEncapsulated, which is never returned by itself, means the
// call cost an encapsulation before it failed: drop the offer, and without a
// Driver count the call toward the limit on answers. Neither is a reason to
// abort. Rebuild the pair only when the liveness check above fails:
// ReceiveEpoch still differs from Epoch when the application's timeout after
// ActivateRekey ends. ErrClosed requires a fresh Channel. A nil *Channel is
// caller misuse and returns an error wrapping ake.ErrUsage from every method
// with an error result; a Channel that NewChannel did not return reports
// ErrClosed.
//
// Driver errors: a Driver call returns an error only when the Driver cannot
// be used or was misused. ErrRebuildRequired means the pair cannot continue:
// zero the Driver and build a new pair from a handshake marked
// PurposeNewChannel. ErrClosed means it was zeroed, and an error wrapping
// ake.ErrUsage that it is nil or was not returned by NewDriver, that
// NewDriver was given a live Channel that had left epoch 0 or had a rekey
// under way, or that StartRekey or AddHandshake was called on the wrong
// role. StartRekey and
// AddHandshake also return the errors of StageRekey and AddRekeyCandidate
// above, with the same meaning, and ErrRekeyState from StartRekey while an
// attempt is in progress. Everything about a frame the Driver did not accept
// is in DriverOutput.Dropped and is not an error of the call: act on the
// rest of the output, then drop the frame. There the Open errors above keep
// their meaning; ErrDriverRecord means a record that authenticated but is
// not a Driver record, which points at a peer that does not use a Driver or
// uses a later one; ErrMalformed also covers an empty frame, an unknown
// frame kind, a badly formed control frame, and, on a Driver that runs
// in-band rekeys, an in-band frame of the wrong length or sent to the role
// that sends it; ErrRekeyConfirmation means a confirmation or reply that
// can never apply; and an in-band frame that is refused otherwise is
// reported with the error of AnswerInbandRekey or CompleteInbandRekey, or
// with one matching ErrRekeyState where the limits on in-band work, or
// another in-band message being signed or verified, held it back
// unverified, and where the responder withholds its answer: one it made
// after its step's rekey timeout, which it does not send, and that answer
// again for a repeat of the offer while its candidate lasts. An error
// matching ErrEpoch for a record that arrives after a rekey means it was
// sealed on the old epoch and will never open: seal its plaintext again if
// it matters. A Driver has done everything that Dropped could call for by
// the time Receive returns, including answering a retransmission, so none
// of these asks the application for more than dropping the frame. A nil
// Dropped does not mean that the peer was heard: an unsealed control frame
// is accepted with Dropped nil, and anyone on the path can send one. Opened
// is the field that shows a record of the peer's: it is set when the frame
// was a record that authenticated, whether it carried application data
// (Delivered), nothing for the application, or content that was then
// ignored and reported in Dropped. On a Link it is set only for a record on
// the channel in use.
//
// Link errors: a Link call likewise returns an error only for a Link that
// cannot be used (ErrClosed, or ake.ErrUsage for a nil one) or for a step it
// refuses. ErrLinkState, which ErrAttemptPending, ErrNotSeeking,
// ErrStartEarly, ErrNotAdmitted, ErrProbeLimited, ErrProbeSpent,
// ErrTagInUse and ErrKeyAge match, means not now; test for the specific one
// first. ErrKeyAge from Seal or SealNumbered, on a Link with a Signer,
// means the keys of the channel have reached MaxKeyAge and nothing was
// sealed: keep the plaintext, as for ErrNoChannel, and seal it after
// LinkReplaced, LinkUp, LinkRekeyCompleted or LinkInbandRekeyCompleted.
// SealPurpose's refusal of a rekey record on a channel the peer started
// matches ErrLinkState too: the channel was replaced since the application
// read Initiator in LinkStatus, and the next rekey waits for a channel that
// this endpoint starts. StartRekey's refusal while a rekey of the channel
// has not completed matches both ErrLinkState and ErrRekeyState: a call
// made since the application read LinkStatus may have started that rekey,
// and the application waits for it to end, as "Rekeys" says, before it
// starts another. ErrStartEarly is StartChannel before the time of the Link's
// next request: wait for NeedHandshake or for LinkStatus.StartAfter. It is
// also what an answer to a NeedHandshake gets when the seek that asked has
// ended and another has begun, or when a channel was given up since and
// its delay still runs: drop that Session and answer the next request. From
// StartChannel and StartRekey the Session that was offered is still the
// caller's: zero it. ErrTagInUse refuses a handshake whose channel tag is
// all zero or names a channel, an attempt or a candidate the Link already
// holds. There is nothing to do about it: zero the Session where it is
// still the caller's, and the next handshake has another tag.
// ErrNotAdmitted from OfferHandshake leaves the handshake unspent: leave it
// unaccepted, so that a later copy can be taken. A handshake the Link took
// before is not an error there: the output has Known set, and it must not
// be accepted again. From AcceptHandshake neither holds, because ake.Accept
// spent the one-time prekey before that call: an error never means "accept
// it again", a later copy is Known at OfferHandshake, and the consumed
// result says whether the pending session is still the caller's to zero.
// ErrSessionBinding means a Session between another pair of identities,
// which belongs to another Link, and nothing was consumed; from
// AcceptHandshake it also means a rekey handshake between the right two
// whose AppInfo, party identifiers or context are not the channel's, and
// then consumed is true. ErrNoChannel from Seal means keep the
// plaintext until LinkUp; in LinkOutput.Dropped it means a frame for a
// channel this Link does not hold. ErrOptionsMismatch means the two
// endpoints are configured differently and no channel will come about until
// that is corrected. A Link never returns ErrRebuildRequired: it turns a
// pair that cannot continue into a LinkDown event and a new channel.
//
// Later versions may add errors, LinkEvent and DriverEvent values and
// reasons in Dropped. Test an error with errors.Is, except
// OfferInbandRekey's own ErrExhausted, ErrClosed and ErrRekeyState, which
// take == (see above), and give every switch over errors or events a
// default case; treat an event this version does not name as informational,
// and a Dropped reason it does not name as a frame to drop.
//
// # Roles, IVs and labels
//
// NewChannel takes the endpoint role from its ake Session rather than from
// its caller. The authenticated header carries direction separately and
// repeats it in the high bit of its epoch word, leaving 31 epoch bits. A
// record is the 14-byte header, a 12-byte IV, the ciphertext and a 16-byte
// tag: 42 bytes more than its plaintext. A Driver's data frame is 44 bytes
// more than its plaintext, with the frame kind and the record type; a
// Link's is 52, with its channel tag as well; and a Link's control frame is
// 50 bytes. Seal refuses a plaintext that no record can carry, longer than
// one AES-GCM encryption takes (2^32 - 2 blocks of 16 bytes) or than an int
// holds with what the frame adds, with an error wrapping ake.ErrUsage. The
// IV is drawn for each record by cipher.NewGCMWithRandomNonce, so by Go's
// cryptographic module (its SP 800-90A DRBG in FIPS mode, the operating
// system's generator otherwise), never from crypto/rand.Reader, and Open
// reads it from the record. Each step of the ratchet is HMAC-SHA-384 under
// the chain key, computed in arrays the package clears before the step
// returns: one label gives the message key and another the next chain key.
// Those arrays, on the stack, hold the two pads of the chain key, from which
// that key would follow; the package's tests find neither pad on the heap
// after a step, nor as the bytes of the pad on the stack below the step's
// caller. The code of a Link's options refusal, HMAC-SHA-384 under the
// refusal key, is computed the same way, and the tests find neither pad of
// that key on the heap or as the bytes of the pad on the stack below the
// caller of that HMAC. What SHA-384 leaves in its frames is followed by a
// call through the same non-inlined HMAC frame under a public zero key: the
// ratchet does so after deriving both outputs, and the refusal path after it
// copies its public code. Seal and Open clear their caller-owned message and
// next-chain keys after use or transfer. The dead-stack tests find no copy
// of either output, the source chain key or either pad of that key below the
// caller of Seal or Open on amd64 and 386. The package does not use
// runtime/secret while it is experimental. What the package's tests find,
// here and in the paragraphs below, holds for a build with the compiler's
// optimizations and inlining on, as go build and go test make it; a build
// with either off can keep more copies of these secrets, and the tests that
// find them skip such a build.
//
// Setting a channel up takes its secrets the same way. Package ake writes
// the exports a Channel or a Link takes from a Session, the record root,
// the rekey input, the secret a Link's channel root is derived from and the
// refusal key, into memory this package holds and clears, and every key
// derived from them is written through a pointer. Package ake makes those
// exports with an owned SHA-384 object that it overwrites with a public
// computation before return; of a Link's three exports the channel tag,
// which is not secret, is derived last. The record layer's
// HKDF-SHA384 derivations extract a 48-byte PRK with a zero salt and expand
// it to 32 bytes. They run in fixed stack arrays that the package clears, repeat the same non-inlined pass
// under an all-zero public key, and repeat the last derivations under a
// public zero root through the caller frames that handled the secret. These
// overwrites change no protocol output. They are measured best-effort
// erasure, not a guarantee made by the Go language or compiler. The zero
// salt is that of the derivations from a root. One derivation has another:
// the rekey input of an in-band rekey is HKDF-SHA384 of the exchange's two
// shared secrets under the hash of the exchange, which is public, as its
// salt. It runs in stack arrays that the package clears and is repeated
// with public zero inputs in the same frame. The tag of an in-band message
// is computed in the same way, under the epoch's admission key and then
// under a public zero key.
//
// The checked-in optimized-build stack tests search after NewChannel, every
// rekey step, and the Link handshake paths for the complete record root,
// Link secrets, chain keys, rekey inputs and epoch roots that those calls
// handled. The heap tests search for complete record-layer keys and HMAC pad
// states after a Channel or Link is zeroed. The optional
// TestRekeyResidueSurvey searches for known SHA-384 values in stack
// snapshots. A match identifies those bytes in that build. The search
// supplies no estimate of how many secret bits remain unknown. These
// stack and heap searches are lower bounds on what a particular optimized
// build can retain. The stack searches run with asynchronous preemption
// off, which would otherwise write the registers of the scanning goroutine
// into the bytes they read; what registers hold after a call is outside
// them.
//
// The package erases the keys it holds. Each Seal and each Open makes an
// AES-256 cipher under the record's message key, and the key schedule of
// that cipher, which begins with the message key, stays in heap objects the
// package cannot reach or clear until the runtime reclaims them. The
// package's expansions, of the chain keys, the first rekey secret, the
// rekey confirmations and the root of a Link's channel, use the stack-only
// HKDF-SHA384 operations described above. So do those of the admission key
// of each epoch and of the channel instance identifier, which the in-band
// rekey uses. The rekey combiner's HMACs, under the carried rekey secret,
// the rekey input and the key they combine into, are also the package's own
// and clear their pads, as the ratchet's do. It also runs two HMACs under
// its public context, whose outputs it clears and which change nothing it
// derives: one with a field, after the share under the rekey input, and one
// with a label alone, after the next rekey secret. The first runs through
// the stack frames of the four HMACs with a field and the second through
// those of the two under the combined key, and each overwrites what SHA-384
// left there. The epoch-0 root, the rekey input of each rekey from a
// handshake, the secret a Link's channel root is derived from and a Link's
// refusal key are exports of ake Sessions, which package ake computes with
// its own HKDF-SHA384 (SPEC.md section 9); the rekey input of an in-band
// rekey is this package's HKDF-SHA384 of its exchange, described above. A
// key the documentation calls erased is erased in the package's own memory;
// the AES schedules named here stay until the runtime reclaims them.
// SPEC.md section 17 says what that leaves.
//
// NewChannel, StageRekey and AddRekeyCandidate consume their ake Session on
// success. Deriving two record states from one Session would restart the
// same chain at the same epoch and sequence and seal under message keys
// already used; consuming the Session prevents it.
//
// The package reserves five export labels. "ake-record-root-v1" is the
// record root: Session.Export and PendingSession.ExportUnconfirmed reject
// it, and the consuming path NewChannel uses takes it and closes the
// Session.
// "ake-record-rekey-input-v1" is the rekey input, and a Link takes the other
// three, "ake-record-channel-tag-v1", "ake-record-link-refusal-v1" and
// "ake-record-link-root-v1": every export an application can call rejects
// these four, and StageRekey, AddRekeyCandidate and a Link take them in one
// step that closes the Session. External record constructions
// must use their own non-empty, versioned label. Parallel logical channels
// between the same identities must use distinct ake AppInfo values;
// Session.Binding identifies the peer/application tuple rather than an
// individual Channel instance.
package record
