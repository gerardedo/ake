// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

var (
	// ErrDeliveryQueueFull is Delivery.Send's refusal when QueueLimit
	// messages are waiting to be acknowledged. Nothing was taken: offer the
	// message again once an output has delivered acknowledgements, which
	// Status shows.
	ErrDeliveryQueueFull = errors.New("reference: delivery queue is full")

	// ErrDeliveryExhausted is Delivery.Send's refusal after it has taken the
	// last message its stream can number. Nothing was taken. Keep this
	// Delivery until Status reports no queued message, then make a new one,
	// whose fresh stream starts its numbering over, and offer the refused
	// message to that one. Replacing it has the duplicate/loss boundary of
	// "A lost Delivery" in Delivery's documentation: a peer message already
	// handed over whose acknowledgement was in flight may be handed again.
	ErrDeliveryExhausted = errors.New("reference: delivery message counter exhausted")
)

// DeliveryStall says why a Delivery reports that it is not getting anywhere.
type DeliveryStall uint8

const (
	// DeliveryNotStalled is the zero value: nothing to report.
	DeliveryNotStalled DeliveryStall = iota
	// DeliveryNoChannel means messages are waiting and the Link holds no
	// channel. The Link is seeking one by itself; what stands in the way is
	// in its outputs (LinkOptionsMismatch, a handshake that cannot be
	// started).
	DeliveryNoChannel
	// DeliveryUnacknowledged means the Link holds a channel and the peer
	// acknowledged nothing for StallAfter. The report is information, and
	// asks the application for nothing. The path may be cut, the peer may
	// be gone, or the distance the Delivery counts on the channel's
	// numbering may have reached what stops it sealing: the numbering ran
	// away from what the peer accepts, or the peer's reports of its position
	// did not arrive while the Link went on sealing records of its own.
	//
	// What an application does at a report is wait: it calls nothing on
	// the Link. That is the right reaction to a path that is cut and to a
	// peer that is gone for a time. The Delivery keeps its messages and
	// sends its frames again, and it bounds its own numbering: it seals
	// nothing at a distance of MaxSkip or more, so what it sealed
	// into the cut opens when the path is back, and delivery goes on over
	// the channel the Link had, with no handshake performed. Measured with
	// ten messages a second offered each way through cuts of a minute, ten
	// minutes and an hour, of both directions and of one, over a path that
	// loses a tenth, eight runs of each length in each of three sets of
	// seeds: the ends that waited performed no handshake from the start of
	// the cut, kept their channel in every run, and were handed the first
	// message within 1.1 to 2.1 seconds of the path's return
	// (TestDeliveryWaitingThroughACutPerformsNoHandshake).
	//
	// Those times are the latest run of each set, and no bound, for these
	// three lengths or for another: cut toward the first end as well, the
	// latest run of the same lengths took 1.1 to 2.5 seconds in the runs
	// below, and other lengths longer. A
	// frame that waits for its acknowledgement through a cut is sent again
	// once every sixteen ResendIntervals, 4 seconds with the default, and
	// the first message is handed over when a frame sent after the path's
	// return has crossed the path. So the time depends on where in those
	// sixteen intervals the path returns, for each of the frames that
	// wait, which makes it rise and fall with the length of the cut, and
	// on the path's delay and loss.
	// Measured over cuts of a minute and of ten minutes with nothing to 4
	// seconds added in steps of a quarter of a second, toward either end
	// and of both directions, and of an hour with up to 2 seconds added,
	// toward either end, 440 runs in each of three sets of seeds on a path
	// that delays by 10 to 250 ms: no handshake, the channel kept in every
	// run, and the first message within 2.4 to 3.8 seconds of the path's
	// return (TestDeliveryFirstMessageAfterACutFollowsTheResendWait).
	//
	// Each of these figures is the latest run of its test in each of three
	// sets of seeds, which the tests draw their delays and losses from
	// (AKE_DELIVERY_SEED_SET names the set), and where the sets differ the
	// figure is the least and the most of the three; other seeds measure
	// other figures, outside those ranges as well. None is a bound, and
	// under loss the time has none. A frame
	// lost after the path's return is sent again when its wait is over,
	// each wait double the one before up to sixteen intervals, or one
	// interval after it went out when the peer reports a position past
	// it, and nothing limits how many are lost in a row. Measured over
	// paths that lose two and three tenths,
	// cuts of a minute with nothing to 4 seconds added in steps of 50 ms,
	// toward either end and of both directions, 972 runs in each set: no
	// handshake, the channel kept in every run, and the first message
	// within 3.2 to 4.8 seconds of the path's return.
	// On a path that loses six tenths from its return on, 246 runs in each
	// set, it came within 4.4 to 9.4 seconds, and later than 4.5 seconds
	// in 0 to 17 runs.
	// Where most frames are lost, the first unacknowledged frame is lost
	// several times in a row, and each of its waits is double the one
	// before: that path is what sending it for every later position of
	// the peer's is for ("The decisions" in the documentation of
	// Delivery). Measured with that frame sent for one position alone, as
	// the frames behind it are, the first message came within 16.4 to
	// 33.9 seconds in the same runs, and within 8.3 to 12.4 seconds where
	// two and three tenths are lost. A shorter ResendInterval shortens the
	// time and a longer one lengthens it: on the path that loses a tenth,
	// 198 runs of each in each set, the first message came within 1.1 to
	// 1.4 seconds with a ResendInterval of 100 ms and within 15 to 19
	// seconds with one of 1 s
	// (TestDeliveryFirstMessageAfterACutUnderLossAndOtherResendIntervals).
	//
	// The 4.5 seconds are sixteen times ResendInterval plus the path's
	// longest delay each way, and on a path that loses nothing after its
	// return that is a bound, for ends that both hold a message sealed
	// and unacknowledged when the path returns. Every such frame is sent
	// again when its wait is over, and no wait is longer than sixteen
	// intervals: within that time of the return each end has sent every
	// frame it holds sealed, and its peer has them one delay later. An
	// end that lacked one of those messages is handed the first it lacks
	// then. An end that lacked none, the cut having been toward its peer
	// alone, is handed the first message its peer seals after the return:
	// the peer seals it when it takes an acknowledgement from one of this
	// end's frames, and it arrives one delay later. That last step takes
	// one of those frames to acknowledge a message the peer still holds;
	// where none does, an acknowledgement sealed after the return has to
	// cross first. Measured on the path that loses a tenth until the cut
	// ends and nothing from then on, cuts of a minute with nothing to
	// sixteen intervals added, toward either end and of both directions,
	// with a ResendInterval of 100 ms, of 250 ms and of 1 s, 450 runs in
	// each set: every run within sixteen times its interval plus the
	// delays, and the first message within 2.3 to 3.2 seconds with the
	// default interval
	// (TestDeliveryFirstMessageAfterACutOnAPathThatLosesNothingAfterIt).
	// An application that needs the first message sooner after a cut
	// lowers ResendInterval, which costs frames while the path is cut.
	//
	// Calling Link.Probe at a report is the application's choice, and it
	// has a price. A probe that gets no answer makes the Link seek, and a
	// Link that seeks asks for handshakes for as long as the cut lasts,
	// each of which reserves one of the peer's one-time prekeys; "What
	// probing costs and gains" in the record package's documentation has
	// the schedule of those requests and what they gain. In the same cuts,
	// ends that probed at every report as described below performed 2
	// handshakes a run through a cut of a minute, 15 through ten minutes
	// and 32 to 33 through an hour, ended on another channel in 8, 2 to 6
	// and 0 to 2 of the eight runs, and were handed the first message
	// within 1.5 to 1.8, 1.8 to 2.6 and 1.8 to 3.3 seconds, against 1.1 to
	// 1.8, 0.6 to 2.1 and 0.8 to 1.9 for the ends that waited. A probe is
	// worth that in two cases. The
	// application has to learn that the peer is not there while it is not
	// there, to tell a user or to send its messages another way: the
	// Link's LinkStalled says so half a RekeyTimeout after the probe, or
	// says that the path lost what the probe sent. Or the application has
	// a reason of its own to believe that the path carries records, and
	// still nothing is acknowledged: that is the
	// third cause, which only a probe that passes can show, and which
	// needs Link.Rebuild, or a rekey by the channel's initiator. An
	// application that never probes does not learn of the third cause; no
	// schedule of the tests has produced it.
	//
	// When the only indication is a stall, an application calls Link.Rebuild,
	// or has the initiator rekey, at a report of DeliveryUnacknowledged at which the
	// test below shows that a probe of this channel passed since the report
	// before and that nothing was acknowledged in between. An application
	// that waits never calls it.
	//
	// An application that chose to probe does so by this test. At every
	// report of DeliveryUnacknowledged it reads the Link's status, and
	// does one of two things.
	//
	// It calls Link.Rebuild, or has the initiator rekey, when all of this
	// holds:
	//
	//   - the report before it was made by the same Delivery with the same
	//     DeliveryStatus.Acknowledged: reports are StallAfter apart at the
	//     least, so that count stood still for twice StallAfter and more;
	//   - Link.Probe, called at that earlier report, returned nil;
	//   - LinkStatus.Tag is what it was at that earlier report: the Link
	//     holds the channel it held then;
	//   - LinkStatus has Up set, and none of Probing, Seeking and
	//     Confirming.
	//
	// At every other report it calls Link.Probe, whatever the status
	// shows, and keeps four things for the next report: the Delivery, its
	// Acknowledged, LinkStatus.Tag, and whether Probe returned nil. An
	// error from Probe (ErrNoChannel, ErrAttemptPending, ErrProbeLimited,
	// ErrProbeSpent) means the Link started no test of the channel; the
	// application does nothing more about it. At a report at which it
	// called Rebuild it called no Probe, so the report after that one
	// never calls Rebuild.
	//
	// A nil error from Probe does not say that a probe passed, or that this
	// call started one: Probe also returns nil while a probe or the
	// confirmation of a newly adopted channel is running, and a Link that
	// seeks may be probed again. The conditions together say it. The channel
	// is the one that was being tested at the earlier report, the test
	// has ended, and the Link does not seek, so the test did not fail, or
	// a later one passed: the peer held this channel when it sealed the
	// record that passed it, and still nothing is acknowledged. Without the
	// tag the other conditions hold
	// as well for a channel the Link adopted since the earlier report,
	// seconds old, which nothing has shown to need replacing.
	//
	// The schedules of delivery_test.go, 200 with cuts, replaced Links and
	// rekeys and 360 with lost Deliveries, have applications that follow
	// this test in half of them and applications that wait in the other
	// half. Rebuild is called in none, and none of their stalls needed
	// it: each ended when the path returned or when the Link replaced its
	// channel by itself.
	DeliveryUnacknowledged
)

// String returns the name of the stall.
func (s DeliveryStall) String() string {
	switch s {
	case DeliveryNotStalled:
		return "not stalled"
	case DeliveryNoChannel:
		return "no channel"
	case DeliveryUnacknowledged:
		return "unacknowledged"
	default:
		return fmt.Sprintf("DeliveryStall(%d)", uint8(s))
	}
}

// DeliveryOptions configures a Delivery. Both ends may choose differently,
// except MaxSkip and ReplayWindow, which are the Link's.
//
// No option makes a Delivery fast. At most MaxSkip/4 messages are sealed
// and unacknowledged at once, 16 with the Link's defaults, whatever
// QueueLimit is, and the next one is sealed when an acknowledgement
// arrives, so the rate follows the time to the peer and back. Measured with
// the defaults, one end sending as fast as its queue takes messages, over
// two minutes, three runs in each of three sets of seeds: 112 to 113
// messages a second on a path that loses nothing and delays by 10 to 50 ms,
// 157 a second with a delay of 1 ms, 28 to 30 a second on a path that loses
// a tenth of the frames and delays them by 10 to 250 ms, and 16 to 18 a
// second on one that loses a fifth and delays them by 10 to 400 ms. A
// backlog of one hour of messages offered at ten a second into a cut,
// 36,000 of them, which the application kept and offered again as the
// queue took them, drained, one run in each set, in 5 m 20 s to 5 m 22 s
// on the first of these paths, in 20 m 22 s to 20 m 38 s on the one that
// loses a tenth, and in 34 m 50 s to 35 m 23 s on the one that loses a
// fifth (TestDeliveryRateAndBacklogAreTheFiguresTheDocumentsState). An
// application that offers more than that learns
// of it in one way only: Send returns ErrDeliveryQueueFull once QueueLimit
// messages wait. No stall is reported while acknowledgements arrive.
type DeliveryOptions struct {
	// The blank field keeps literals of this type keyed.
	_ struct{}

	// ResendInterval is the shortest time a sent message waits for its
	// acknowledgement before it is sent again. The wait follows the time
	// the peer's acknowledgements take where that is longer, and each
	// further wait doubles, up to sixteen intervals. It is also how long a
	// frame that the peer reports a position past is left to arrive before
	// it is sent again, and a record of the peer's that opens after sixteen
	// intervals in which none did sends what waits ("The decisions" in the
	// documentation of Delivery). Zero means 250 ms. A value below the time
	// to the peer and back plus the peer's AckDelay costs frames sent twice
	// until that time has been measured, not correctness.
	ResendInterval time.Duration
	// AckDelay is how long an acknowledgement waits for more to
	// acknowledge, or for a message to ride on. Zero means 100 ms.
	AckDelay time.Duration
	// StallAfter is how long messages may wait with nothing acknowledged
	// before an output says so. Zero means 30 s.
	StallAfter time.Duration
	// MaxSkip and ReplayWindow are the Link's Channel options of the same
	// names. A Delivery counts with the values its Link was made with,
	// which LinkStatus reports, and zero, for either, means those. A value
	// that is not zero has to be the Link's: NewDelivery returns an error
	// wrapping ake.ErrUsage for another, and SetLink for a Link made with
	// other values than the Delivery counts with
	// (TestNewDeliveryCountsWithItsLinksLimitsAndRefusesOthers).
	//
	// The check is made because nothing else shows a difference. Every
	// limit of a Delivery is a fraction of MaxSkip, and ReplayWindow is
	// where it stops sending a frame again and seals the message anew. What
	// the refusal prevents happens on a path that loses frames: there a
	// Delivery that counted with higher values than its Link's would stop
	// delivering for good, with no error from any call. Measured with both
	// Deliveries made to count with a MaxSkip and a ReplayWindow of 256
	// over Links of the default 64, which only a test can do, ten messages
	// a second offered each way, twenty minutes after a cut of two
	// minutes: neither backlog had drained, and no message was
	// handed over in the last ten of those minutes. The Links held the
	// channel they had and performed no handshake. Two things showed it.
	// Each end reported DeliveryUnacknowledged every StallAfter, as it
	// does through a cut. And in those ten minutes each Link refused every
	// frame of the peer's Delivery that arrived as older than its replay
	// window: record.ErrTooOld in DeliveryOutput.Link.Dropped, hundreds of
	// times, and record.ErrTooFarAhead not once
	// (TestDeliveryCountingWithLimitsAboveItsLinksStopsDelivering).
	MaxSkip      uint
	ReplayWindow uint
	// QueueLimit is how many messages may wait for their acknowledgement,
	// sent or not. Zero means 1024. It bounds memory, not the rate: of the
	// messages that wait, MaxSkip/4 at the most are on the path.
	QueueLimit int
}

// DeliveryOutput is what a Delivery call asks the application to do.
type DeliveryOutput struct {
	// The blank field keeps literals of this type keyed.
	_ struct{}

	// Link is the output of the Link call this call made, if it made one,
	// without the three fields that are not the application's to use: Send
	// is nil, because the Link's frames are in Send below and are sent
	// once; Plaintext is nil and Delivered false, because what the Link
	// opened is a frame of the Delivery's, whose messages are in Delivered
	// below. The application acts on the rest as it would without a
	// Delivery: its handshakes, its hint, its request for a handshake, its
	// events, and Lost, Opened and Dropped
	// (TestDeliveryOutputLinkHasNoFramesAndNoPlaintext). Known is never
	// set: Link.OfferHandshake sets it, which no call of a Delivery makes.
	Link record.LinkOutput
	// Send holds frames for the record path, the Link's and the Delivery's,
	// in order. The caller owns them.
	Send [][]byte
	// SealError is set when sealing an outgoing Delivery frame failed
	// locally with an error matching record.ErrExhausted. The queue keeps
	// its messages, including one accepted by this Send. Act on the rest
	// of the output and call Link.Rebuild to replace the channel. Rekeying
	// preserves the Driver's lifetime application count.
	SealError error
	// linkFrames is how many of Send, the first ones, are the Link's own.
	linkFrames int
	// Delivered holds the peer's messages that became deliverable, in the
	// order the peer passed them to Send: each once for as long as both
	// ends keep their Delivery, and as the documentation of Delivery
	// states when an end made a new one. The caller owns them.
	Delivered [][]byte
	// Stalled is set for as long as messages wait and none is acknowledged:
	// once every StallAfter for an application that calls Tick when Wake
	// says so, and further apart for one whose Ticks are late. Tick alone
	// sets it: the outputs of Send and Receive never have it. A Tick that
	// comes more than ResendInterval after the report was due does not set
	// it and puts the report off by sixteen ResendIntervals, and so does
	// each late Tick after that, until the report has been put off by
	// StallAfter in all ("Like a Link" in the documentation of Delivery).
	Stalled DeliveryStall
	// PeerRestarted is set by the Receive that opens the first frame of
	// another Delivery at the peer than the one this end was receiving
	// from: the peer lost its Delivery and made a new one. What the lost
	// one had taken and this end was not handed is gone with it. This end's
	// messages that were not acknowledged go to the new one, and
	// Unconfirmed is how many of them, the first in order, had been sealed
	// for the one that is gone: the lost Delivery may have handed any of
	// those to its application, and the new one hands over all of them.
	//
	// Unconfirmed is a count, and Send returns no handle to a message, so
	// the application tells which messages are meant by their order: they
	// are the first Unconfirmed of the messages this Delivery holds
	// unacknowledged, in the order they were passed to Send, which are the
	// messages numbered DeliveryStatus.Acknowledged+1 onward when Send's
	// calls are counted from one. The Delivery sends every unacknowledged
	// message to the new stream by itself: an application that passes its
	// own copies to Send again after PeerRestarted has each of them handed
	// over a second time.
	//
	// The count is this event's alone. "A lost Delivery" in the
	// documentation of Delivery says what holds across it, and what the
	// counts of two events in a row cover.
	PeerRestarted bool
	Unconfirmed   int
}

// DeliveryStatus is a snapshot of a Delivery.
type DeliveryStatus struct {
	// The blank field keeps literals of this type keyed.
	_ struct{}

	// Queued is the number of messages not yet acknowledged, and InFlight
	// how many of them are sealed on the channel in use.
	Queued, InFlight int
	// Sent counts the messages Send took, Acknowledged those a Delivery of
	// the peer's has acknowledged, and Delivered the peer's messages handed
	// out. Sent and Acknowledged stop with their stream at 2^64 - 2;
	// Delivered, which spans peer streams, saturates at 2^64 - 1.
	Sent, Acknowledged, Delivered uint64
	// Room is how many more records could be sealed on the channel before
	// the distance the Delivery counts reaches MaxSkip: its numbering less
	// the last position the peer reported. It is zero without a channel.
	Room uint64
	// NotFrames counts the records the Link opened for the application
	// that are no frame of a Delivery: a plaintext shorter than the header,
	// one whose first byte is no kind of a frame, or one that does not carry
	// the marker after it ("The frame" in the documentation of Delivery).
	// One thing puts a record there: the peer's
	// application sealed it on its Link directly, with no Delivery or
	// beside one. A frame of the peer's Delivery is never counted, whatever
	// other goroutines had the peer's Link seal meanwhile: its position is
	// its record's. The Delivery drops these records, and DeliveryOutput.Link
	// carries no plaintext, so this count is the one trace such a record
	// leaves: an application that sees it rise has a peer that seals beside
	// its Delivery. The count saturates at 2^64 - 1
	// (TestDeliveryCountsTheRecordsThatAreNoFrameOfADelivery).
	NotFrames uint64
}

const (
	deliveryData byte = 1
	deliveryAck  byte = 2
	// deliveryShort marks a frame whose sender counts half of MaxSkip or
	// more since the peer last reported its position: the peer answers it.
	deliveryShort byte = 0x80
	// deliveryHeaderSize is the size of the header every frame's plaintext
	// starts with. "The frame" in the documentation of Delivery lays it
	// out: the kind, the marker, two streams, three message numbers, and the
	// epoch and position the sender has seen of the peer's direction.
	deliveryHeaderSize = 1 + 8 + 8 + 8 + 8 + 8 + 8 + 4 + 8
	// deliveryLastMessageID leaves MaxUint64 for the value one more than the
	// last message: a frame always carries acked+1 without wrapping. A new
	// Delivery has another stream and starts at one again.
	deliveryLastMessageID = uint64(math.MaxUint64 - 1)
	// deliveryMaxMessage is the longest message Send takes: a message
	// frame's plaintext is the header and the message, and Link.SealNumbered
	// seals a plaintext of at most one byte less than one AES-GCM encryption
	// carries, 2^32 - 2 blocks of 16 bytes, the byte being the Link's record
	// type, and of at most what an int holds less the 52 bytes the Link's
	// frame adds. The first bound applies on a 64-bit platform and the
	// second on a 32-bit one.
	deliveryMaxMessage = min(uint64(1<<32-2)*16-1, uint64(math.MaxInt-52)) - deliveryHeaderSize
	// deliveryFrameLabel is the label whose SHA-384 begins with the marker
	// every frame carries after its kind (deliveryMarker).
	deliveryFrameLabel = "ake-delivery-frame-v1"
	deliveryBackoffCap = 4 // waits double up to 1<<4 intervals
	// deliveryUnheard is how many records a Delivery seals past a limit
	// that only records sealed before it saw the numbering put it past.
	deliveryUnheard = 2
	// deliveryMaxDuration is the longest duration an option may have: the
	// longest wait is ResendInterval shifted by deliveryBackoffCap.
	deliveryMaxDuration = time.Duration(math.MaxInt64 >> deliveryBackoffCap)
)

// deliveryMarker is the first eight bytes of the SHA-384 of
// deliveryFrameLabel. Every frame carries it at offset 1, and a record
// whose plaintext does not is no frame ("The frame").
var deliveryMarker = func() (marker [8]byte) {
	sum := sha512.Sum384([]byte(deliveryFrameLabel))
	copy(marker[:], sum[:])
	return marker
}()

type deliveryMessage struct {
	id uint64
	// data is the message, behind a pointer of its own: fmt, which follows
	// the pointer to a deliveryMessage from a Delivery printed by value with
	// a verb that does not apply to a pointer, prints an address in its
	// place (Delivery).
	data  *[]byte
	frame []byte    // nil: not sealed on the channel and epoch in use
	seq   uint64    // of frame
	out   time.Time // when frame last went out
	last  uint64    // NextSequence as it stood then
	at    time.Time // when frame is sent again
	// tries counts the times frame went out since its waits started, and
	// sends every time the message went out, under whatever number: the
	// acknowledgement of a message that went out once measures the time
	// acknowledgements take (measure).
	tries, sends uint
	// sealed: at least once since the Delivery last took a stream of the
	// peer's.
	sealed bool
	// since is NextSequence as it stood when frame was sealed, or when it
	// was last made due for a position of the peer's: a position past since
	// is of a frame sealed after that. passed: frame was made due for a
	// position (take), and waits by ResendInterval from then on (resendWait).
	since  uint64
	passed bool
	// level is the doubling of the first waits (Delivery.slow) when frame
	// last went out: the wait that ends doubles them only if it was set at
	// the doubling in force.
	level uint
}

// Delivery gives the two ends of one record.Link what the Link does not:
// acknowledged delivery of messages in the order sent, across loss,
// duplication, reordering, cuts of the path, rekeys and the replacement of
// the channel. How often a message is handed over depends on whether the
// ends keep their Deliveries, and a Delivery lives as long as its process:
//
//   - While both ends keep their Delivery, every message passed to Send is
//     handed to the peer's application once, in the order sent.
//   - When one end makes a new Delivery, as every restart of its process
//     does, a message of the other end is handed over at least once, in
//     order. The ones handed over twice are among those the other end's
//     output counts as Unconfirmed, and what the lost Delivery had taken
//     and not handed on is gone with it.
//   - When both ends make a new one at the same instant, what the two lost
//     Deliveries had taken and not handed on is gone, and no message is
//     handed over twice: a new Delivery takes messages only from frames
//     sealed for its own stream, which no Delivery that was gone before it
//     started has sealed. Measured: none in 300 such runs. Neither output
//     says anything, except where the first frame a new Delivery opens is
//     a late one of the peer's lost Delivery, sealed for no stream: then
//     the peer's new one is reported as PeerRestarted there, as described
//     under "A lost Delivery".
//   - When the second end makes its new one a moment after the first, each
//     loss has an end that kept its Delivery through it, and the case of
//     one end applies to each. Where the second loss comes before the end
//     that kept its Delivery opened a frame of the first's new one, neither
//     end is told anything, as for losses at the same instant. Measured on
//     a path that loses a tenth of the frames, duplicates three tenths and
//     delays them by 5 to 600 ms, with ten messages a second each way
//     throughout: 5 seconds of traffic, then one end made its new Delivery
//     and the other made its own 0.1 to 3 seconds later in steps of 0.1 s,
//     then 10 seconds more of traffic; either end first, half the runs with
//     a new Link at each loss and half over the Link in use, 120 runs. Up
//     to 14 messages were handed over twice in a run, every one of them
//     among those an output of its sender counted as Unconfirmed. The runs
//     draw from one set of seeds; other seeds give other counts, higher
//     ones as well.
//
// "A restart" and "A lost Delivery" state these in full.
//
// It is the acknowledged delivery that "Operating a Link" in the record
// package's documentation leaves to the application, written out because
// the limits it has to respect are easy to get wrong: a layer that respects
// them less carefully stops delivering with the Link up and nothing
// reporting it.
//
// Like a Link it does no I/O, starts no goroutine and reads no clock. A
// Link with a signer (record.LinkOptions.Signer) has one exception, which
// reaches the Delivery's Receive and Tick through the Link's: a call that
// has an in-band message signed gives the signer a context that ends at
// most a RekeyTimeout of real time after the Link's Driver made it, when it
// began the step that signs, inside that call, and whose timer runs on a
// goroutine of its own. The application passes every frame of the record
// path to Receive in place of Link.Receive, calls Tick in place of
// Link.Tick whenever the time Wake reports has come, and puts what each
// output holds in Send on the record path. After a pause in which frames
// queued up, of its own process or of its reading of the path, it passes
// all of them to Receive before it calls Tick, which is the Link's rule too
// (SPEC section 13, rule 15).
//
// The times passed to its calls are the ones passed to the Link, and they
// must never go backwards, which is the Link's rule too: time.Now() as it
// is, with its monotonic reading. A Delivery keeps the time at which each
// of its waits ends and compares it with the time of the call, as a Link
// does. With times set back, a wait that was running ends later by as much
// as they were set back: a frame waiting to be sent again, an
// acknowledgement that is due, the report of a stall. A wait that begins
// afterwards ends when it should, and a frame the peer reports a position
// past is sent again whatever its wait. So what a step back costs depends
// on what was waiting when it came. Measured with one end's times set back
// by ten minutes and that end passed 3,000 messages in the next five: with
// nothing waiting at the step, its peer was handed all of them; with the
// step in the middle of traffic both ways, over twenty runs on each path,
// it was handed all of them in every run on a path that loses nothing, and
// in all but three and all but two, which lacked up to four messages, on
// paths that lose a twentieth and a tenth
// (TestDeliveryTimesSetBackLengthenTheWaitsThatWereRunning,
// TestDeliveryTimesSetBackDoNotHoldAFrameThePeerReportsAPositionPast,
// TestDeliveryTimesSetBackWithNothingWaitingDelayNothing; the runs in
// traffic are measured, and no test repeats them).
//
// Tick is the one call that reports a stall, and a Tick that finds the
// report more than ResendInterval overdue makes none. Wake had reported
// that time, so the application did not run its timers when it came: its
// process was stopped or busy, and the acknowledgements that end the stall
// may wait in its queue. The report is put off by sixteen ResendIntervals
// from that Tick, 4 seconds with the defaults, and by StallAfter where that
// is less. Sixteen intervals are the longest a frame waits before it is
// sent again, so every frame that waits goes out once more within them. An
// acknowledgement read in that time starts StallAfter over. Without one, a
// Tick that comes no more than ResendInterval after the end of that time
// reports, and a later one puts the report off again: the process stopped a
// second time, or is as busy as it was. The times a report is put off by
// add up to StallAfter at the most, and the Tick that finds it due after
// that makes it, however late that Tick is itself
// (TestDeliveryReportsAStallFromTickAlone,
// TestDeliveryPutsAnOverdueReportOffWhileItsTicksAreLate).
//
// So how far apart the reports of a lasting stall are depends on the
// application's Ticks. Called when Wake says so, and up to ResendInterval
// after that, Tick reports once every StallAfter. An application whose
// Ticks are later than that is told of every stall all the same, and less
// often: two reports are StallAfter apart at the least, and twice
// StallAfter and the time its Ticks between them were late at the most.
// Measured through a cut of an hour, with each Tick the same time after the
// time Wake reported: 120 reports with Ticks on time, 65 with Ticks 251 ms
// late, 34 with 5 s and 11 with 31 s
// (TestDeliveryReportsEveryStallToAnApplicationWhoseTicksAreLate).
//
// Without the putting off, the order decides whether an application that
// tests its channel at every report (DeliveryUnacknowledged) replaces a
// channel that works. Measured over the 36 schedules of
// TestDeliveryReportsNoStallForAcknowledgementsThatQueuedUp, in which the
// peer's process stops, this end reports and probes, its own process stops
// for longer than StallAfter and resumes with the peer's acknowledgements
// queued, with a Tick that reported whenever StallAfter had passed: the
// whole queue passed before Tick, no report and no Rebuild; Tick before the
// first queued frame, a report in all 36 and no Rebuild, the Link probing
// or seeking; Tick after one queued frame, a report and a Rebuild in 23;
// after two frames in 16, after three in 11, after five in 7, after ten in
// 1, and after twenty or more in none. With the report put off, no order of
// these makes a report or a Rebuild in any of the schedules, which the test
// holds. Neither does a process that stops again for 20 seconds after that
// Tick, with the rest of its queue unread, and calls Tick before it reads
// on (TestDeliveryReportsNoStallWhenItsProcessStopsAgainWithItsQueueUnread):
// that second Tick finds the report overdue again and puts it off again,
// and the acknowledgements in the rest of the queue are read before it is
// due.
//
// What is put off is the report of the Delivery, and nothing of the Link.
// The same Tick runs the Link's timers, and the Link allows a queue one of
// its own resend intervals where the deadline of a probe or a confirmation
// is more than RekeyTimeout past, and none where it is less (SPEC section
// 13, rule 15): an application that calls Tick first and passes its queue
// later than that has a Link that
// probes, seeks or replaces a channel that works, with no report from its
// Delivery. Measured over the same schedules with the Tick before the
// first queued frame and the queue 1.1 seconds later: the pair ended on
// another channel in 35 of the 36, against 14 with the whole queue passed
// before Tick. The Delivery is silent through it and the Link is not: in
// each of those 35 the Link's events of the resume, LinkStalled and
// LinkReplaced, are in DeliveryOutput.Link.Events, which is where an
// application learns of it. So the rule above stands for a Delivery as for
// its Link: the whole queue first, then Tick.
//
// One case of the report itself is left to the order: a queue that the
// application is reading when the report comes due, or no more than
// ResendInterval after that, as when its pause ended just before that time,
// or a second stop ended at the time the report was put off to. A Tick
// among the queued frames is on time then, and reports. An application
// that passes all of its queue before it calls Tick has no such case.
//
// Everything else of the Link stays the application's: it acts on
// DeliveryOutput.Link, runs the handshakes, and calls Probe, StartRekey or
// Rebuild on the Link directly. Of the Link's events, those of its in-band
// rekeys (record.LinkInbandRekeyCompleted, record.LinkInbandRekeyAborted)
// ask nothing of it. A Delivery uses the Link's exported methods
// only, and reads Status after every call, so what such a direct call
// changed is seen at the next call; Wake reports a time that has passed when
// there is something to see. The Delivery must be the only caller of the
// Link's Receive, since it reads every record that opens.
//
// A Delivery is not safe for concurrent use: the application makes one call
// on it at a time, of Send, Receive, Tick, Wake, Status and SetLink, and
// holds a mutex of its own over them where several goroutines call. That is
// all it serialises. The calls it makes on the Link beside the Delivery,
// Probe, ReceiveHint, CannotInitiate, ResetBackoff, StartRekey, Rebuild,
// the handshake calls and a Seal of its own, may come from other goroutines
// at any moment, during a call of the Delivery included: the Link is safe
// for concurrent use, and a Delivery takes the position of each frame it
// seals from the call that sealed it (Link.SealNumbered) and that of each
// frame it opens from the Link's output (LinkOutput.OpenedAt), never from a
// status read before. A position names the channel the record is on
// (RecordPosition.Tag) and its epoch, and the Delivery compares it only
// with the positions of that channel and epoch. Of the calls another
// goroutine may make while a call of the Delivery runs, these take a
// sequence number of the channel: Seal or SealNumbered, for a record of the
// application's, and Probe or ReceiveHint, whose echo is a record, as is
// that of OfferHandshake or AcceptHandshake when it refuses a handshake for
// its options (LinkOptionsMismatch) and tests the channel as a hint does.
// Such a record takes a number and nothing else: the Delivery counts it as it
// counts the Link's own records, and every frame keeps the position of its
// record (TestDeliveryDeliversWithRecordsSealedBesideItFromAnotherGoroutine).
// No other call takes one: SealPurpose seals with a handshake's Session,
// outside the channel's numbering, StartRekey sends the rekey's
// confirmation as a control frame, which is not sealed, CannotInitiate and
// ResetBackoff seal nothing, and the other records the Link seals of itself
// on the channel, the opener of a new epoch among them, are sealed within
// Receive and Tick. The offers and answers of the in-band rekeys that a Link
// with a signer (record.LinkOptions.Signer) runs by itself are sent from
// Receive and Tick as well, and take no number: they are frames of their
// own kinds, outside the channel's numbering, as a rekey's confirmation is.
// The epoch such a rekey brings is a new sending epoch like any other
// (TestDeliveryAcrossInbandRekeys). A channel or an epoch that comes
// between the status a call of the Delivery read and a frame it seals or
// opens is told by the frame's position: a frame sealed on another channel
// or in another epoch is not sent, the accounting starts over in the
// numbering the position names, and the same call seals the waiting
// messages again in that numbering; and a frame that opened on another
// channel moves no position.
// Any other change that a call on the Link makes, the Delivery sees at its
// next call, as above.
//
// # The decisions, and their reasons
//
// Messages have their own numbers, from 1, and the acknowledgement is
// cumulative: "everything through n". Both travel inside the sealed
// plaintext, in a header of 61 bytes. A record's sequence number cannot
// serve: sealing a message again gives it another one, and a new channel or
// epoch starts from zero. The receiver delivers by message number alone, so
// a message that was sealed twice is delivered once.
//
// A frame's own epoch and sequence number are those of its record: the
// sender learns them from Link.SealNumbered and the receiver from
// LinkOutput.OpenedAt, and the record's header carries them, authenticated
// by the Link. The receiver sends back its position:
// one more than the sequence number of the frame of the Delivery's that it
// opened latest, which is the least the number it expects next can be.
// NextSequence less the position the peer reported is the distance: how
// many numbers past the one the peer expects next the next record sealed
// would be. The true figure is never more than the distance, and it can be
// less. The Link seals records of its own on the same numbering, the echoes
// of a probe and the answers to the peer's, and a Delivery is not told
// which of them the peer opened: every one sealed after the last frame the
// peer reported counts as if it were lost. The peer refuses a record that
// is more than MaxSkip numbers past the one it expects next, the one after
// the highest it opened (SPEC section 10), so a record sealed at a distance
// of MaxSkip would still open. A Delivery stops one short of that, at a
// distance of MaxSkip less one, and the distance decides what may be
// sealed:
//
//   - at most MaxSkip/4 messages are sealed and unacknowledged at once, and
//     none is sealed while the distance is 3/4 of MaxSkip or more. The Link
//     keeps half of MaxSkip for echoes nobody answered, so a quarter of
//     messages sealed into a cut path still leaves every frame openable
//     when the path returns;
//   - an acknowledgement is sealed while the distance is under 7/8 of
//     MaxSkip, and one that answers a frame which opened for the first time
//     while it is under MaxSkip: that frame told the peer's position, the
//     answer tells ours, and this exchange is what brings both distances
//     down again;
//   - a Delivery with nothing sealed and unacknowledged asks for the peer's
//     position when the distance is half of MaxSkip or more: probes that
//     pass on an idle channel raise it with every echo and every answer,
//     and nothing else would bring it down before it stops the next
//     message. Asking is sealing one acknowledgement marked to be answered,
//     under 7/8 of MaxSkip like any other, and sending it again as the same
//     bytes until the peer has reported it: it goes out five times, the
//     wait doubling, and then again whenever a record of the peer's opens.
//     A last frame the peer has not reported and that gets an answer by
//     itself, a message or a marked frame, is sent again in place of a new
//     one. Into a path that carries nothing asking seals one record and no
//     more;
//   - a Delivery counts from zero in a numbering it did not see begin: the
//     records sealed before it came to the Link, a lost Delivery's and the
//     Link's own, count as if the peer had opened none of them, and it
//     cannot know. Where those records alone put the distance past the
//     limit of an acknowledgement, due or asking, because the peer has
//     reported no position after them and the records sealed since are
//     under that limit by themselves, the acknowledgement is sealed all
//     the same: twice in one numbering, and no more. Each is marked to be
//     answered, and the answer reports the peer's position, from which the
//     distance is then counted. No message is sealed this way;
//   - past these limits nothing is sealed. The last frame sealed is sent
//     again as the same bytes, which uses no number: opened for the first
//     time it moves the peer forward.
//
// The fractions of MaxSkip are whole numbers of records, each taken from
// MaxSkip divided by 4, by 8 or by 2 without the remainder: a quarter is
// MaxSkip/4, three quarters three times that, an eighth MaxSkip/8, seven
// eighths seven times that, and half MaxSkip/2. With the default of 64 they
// are 16, 48, 8, 56 and 32, and with a MaxSkip of 63 they are 15, 45, 7, 49
// and 31 (TestDeliveryCountsItsFractionsOfMaxSkipWithoutTheRemainder).
//
// A frame that is not acknowledged when its wait ends is sent again as the
// same bytes, which costs no sequence number, unless NextSequence has left
// it more than the replay window behind. Such a frame may be refused as too
// old for good, whatever is done, so the message is sealed again under a
// new number. Sending old bytes forever is the stall this rule removes.
//
// How long a frame waits follows the time acknowledgements take, as the
// wait of a transport does. The time is measured from the messages that
// went out once: for each record of the peer's that acknowledges such
// messages and no other, one measurement, the time since the last of them
// went out, which waited least for the record. A message that went out
// twice, by its own wait or as the last frame sealed sent again, measures
// nothing, because the acknowledgement may be of either sending, and
// neither do the messages acknowledged with it, which waited at the peer
// for it (TestDeliveryLastFrameSentAgainCountsASending,
// TestDeliveryMeasuresOneRecordOnce). A smoothed time and a smoothed
// deviation are kept as RFC 6298 keeps them: the time moves an eighth of
// the way to each measurement, and the deviation a quarter of the way to
// the distance of the measurement from the time, so that one
// acknowledgement out of line moves the wait little and a lasting change is
// followed within some tens of them. The first measurement is the time,
// and an eighth of it the deviation, where a transport takes half: the
// first measurement comes at the start and after a silence, when the frames
// that wait are those lost on a path that has just returned, and the
// doubling below covers a first wait that is short. The first wait of a
// frame is the time plus four times the deviation, which leaves all but
// the slowest acknowledgements of a steady peer inside it, and
// ResendInterval where that is less or nothing has been measured. The
// frame's next waits are the first doubled once for each time it went out,
// or as often as the first waits are doubled where that is more, and no
// wait is longer than sixteen ResendIntervals, the first included
// (TestDeliveryFirstWaitFollowsTheTimeAcknowledgementsTake).
//
// The measured wait is for a peer that is there and slow. An application
// that reads its frames late acknowledges late, and a path can grow
// slower. A wait shorter than that sends every frame a second time, the
// second copies are more for the peer to read, and its queue grows with
// what it is sent, with nothing to report it, since acknowledgements go on
// arriving. And while every frame goes out twice no acknowledgement is
// measured. So the first waits double as well, up to sixteen intervals,
// each time the first wait of a frame, or any wait of the first
// unacknowledged one, ends with a record of the peer's opened since the
// frame went out, until an acknowledgement is measured or the peer reports
// a position past the first unacknowledged frame's last sending. Only a
// wait that was set at the doubling in force counts, so the frames of a
// burst, whose waits end together, double the first waits once and not
// once each (TestDeliveryFirstWaitsOfABurstDoubleOnce). A wait that ends
// with nothing heard doubles nothing: through a cut every frame keeps to
// its own waits
// (TestDeliveryFirstWaitsDoubleWhileThePeerIsHeardAndAcknowledgesLate).
// With acknowledgements that come 0.3 to 1.5 seconds later than the path
// takes, from one moment on, under ten messages a second each way, the
// first waits pass the time they take within ten seconds, and over the
// minute after that an end sends 1.00 to 1.03 frames for each message
// handed to its peer
// (TestDeliveryFirstWaitFollowsAnAcknowledgementTimeThatGrows, which holds
// it to 1.1).
//
// Following the measured time gains and costs, measured on the same three
// sets of seeds against first waits of ResendInterval whatever was
// measured, with no doubling of them. It gains where acknowledgements are
// slow: in the runs above, 1.00 to 1.03 frames a
// message against 2.00 to 3.03; and a reader of twice the messages a
// second on a path of 5 to 20 ms that loses nothing has its queue back
// after a stop in every run of the grid below, against 0 or 1 of the 18
// runs of each set. It costs where frames are lost, since a frame lost
// waits the measured time and not ResendInterval: the first message after
// a cut came within 1.1 to 2.1 seconds to ends that waited against 0.7 to
// 0.8 (DeliveryUnacknowledged), one end sending as fast as it can carried
// 28 to 30 messages a second against 31 to 33 on a path that loses a
// tenth, and 16 to 18 against 20 to 21 on one that loses a fifth, and the
// backlog of an hour's cut drained in 20 m 22 s to 20 m 38 s against
// 18 m 37 s to 18 m 50 s, and in 34 m 50 s to 35 m 23 s against 28 m 46 s
// to 29 m 11 s, on those two paths (DeliveryOptions).
//
// Two things end the wait of a frame sooner and start its waits over:
//
//   - the peer reports a position past the frame and has not acknowledged
//     its message. It opened a frame sealed later, so this one was lost or
//     overtaken on the path, and its wait ends one ResendInterval after it
//     went out: that long an overtaken frame is left to arrive. From then
//     on the frame waits by ResendInterval, doubling, whatever was
//     measured: it is missing at the peer, and the time the peer takes to
//     acknowledge what it has says nothing of when to send it again. For a
//     frame behind the first unacknowledged one that is done once: its
//     message is not acknowledged before the ones ahead of it, whether the
//     peer holds it or not, so a later position says nothing new of it. The
//     first unacknowledged frame is missing for as long as its message is
//     not acknowledged, and is sent again for every position past the
//     numbering as it stood when it was last sent for one, an interval
//     after its last sending at the earliest. The frame the position is one
//     past is the one the peer opened, and is not sent for it
//     (TestDeliveryPositionPastAFrameEndsItsWaitAfterOneInterval);
//   - a record of the peer's opens after sixteen intervals and more in
//     which none opened. The waits grew through a cut, or through the
//     peer's absence, and say nothing of the peer that is back: every
//     frame that has waited an interval goes out, and what was measured
//     before the silence is dropped, so that the first waits start from
//     ResendInterval
//     (TestDeliveryRecordAfterSixteenSilentIntervalsSendsAWaitingFrameAtOnce).
//
// A record of the peer's that opens sooner after another starts no wait
// over: were every waiting frame sent again for each record that opens, an
// end whose peer reads slowly would send its sixteen frames again for every
// record the peer sends.
//
// The one interval an overtaken frame is left to arrive has a price on a
// path that reorders by more than that: a frame overtaken by more is sent
// again, and arrives twice. Measured over two minutes of ten messages a
// second each way on a path that loses nothing and delays each frame by
// 10 ms and a part, drawn at random, of a spread, the lowest and the
// highest over eight seeds: with the default ResendInterval an end sent
// 1.08 to 1.11 frames for each message its peer was handed with a spread of
// 240 ms, 1.35 to 1.45 with 500 ms, 2.20 to 2.39 with 1 s and 4.68 to 5.24
// with 2 s; with a ResendInterval of 1 s, 1.00 up to a spread of 500 ms,
// 1.49 to 1.57 with 1 s and 3.18 to 3.41 with 2 s. Other seeds can give
// figures outside these ranges. Every message was handed over once and in
// order. Leaving such a frame four times the measured deviation where that
// is longer lowered the price little: over the first two of those seeds,
// 2.04 to 2.35 and 4.40 to 5.13 frames a message with spreads of 1 and 2 s,
// against 2.29 to 2.32 and 4.75 to 5.12; and it cost elsewhere: a frame
// that was lost and one that was overtaken look the same, so the lost
// frames waited longer too, and on a path that loses a fifth and delays by
// 10 to 400 ms one end sending as fast as it can carried 15 messages a
// second, below the figures stated under DeliveryOptions. An application
// on a path that reorders by more than ResendInterval raises
// ResendInterval.
//
// What that comes to for a slow reader: its queue drains when it takes more
// frames a second than it is sent, and it is sent one frame for each
// message, an acknowledgement by itself where no message of the other
// direction carries one, at most one for each AckDelay, and the frames that
// go out again. A reader that takes no more than the messages offered to it
// never drains, whatever a sender does. Measured over a grid of readers of
// 0.8 to 5 times the messages a second, 10, 25 and 50 messages a second
// each way, one end reading slowly and both, the reader's process stopped
// once for 2, 20 and 90 seconds, on three paths, 378 runs in each of three
// sets of seeds. Two things held in every run, and the test holds them: on
// a path of 5 to 20 ms that loses nothing, every reader of twice the
// messages a second and more had its queue back a quarter of an hour after
// the stop, with no stall reported; and on every path, no reader of the
// messages a second or fewer had. Nothing else is guaranteed, and what the
// runs measured depends on the path and the rate. On the same path losing
// a tenth, where the frames lost and the frames sent for a position go out
// again, readers of four times the messages and more had their queue back
// in every run at 10 and 25 messages a second, and in 0 to 2 of 6 at 50,
// five times included; readers of twice the messages in none. On a path of
// 100 to 200 ms that loses nothing, readers of twice the messages had it
// back in every run at 10 messages a second, in 3 or 4 of 6 at 25, and in
// none at 50 at any multiple: sixteen messages unacknowledged at once carry
// fewer than 50 a second over that path, and the end that offers them
// builds a queue of its own
// (TestDeliveryQueueOfASlowReaderDrainsWhenItReadsTwiceTheMessages, and
// TestDeliveryQueueOfASlowReaderDrainsAfterItsPause for one reader of four
// times the messages).
//
// The price of sending the first unacknowledged frame for every later
// position is paid to a party on the path that lets everything through but
// that frame: it draws the frame once for each ResendInterval, and no more.
// Measured over five minutes of ten messages a second each way, one run in
// each of three sets of seeds: the frame went out 1,210 to 1,213 times, and
// the end's Delivery sent 5,584 to 5,641 frames where the traffic by itself
// takes 3,000
// (TestDeliveryFrameThatNeverArrivesIsSentForPositionsOnceAnInterval, which
// holds the end to one sending an interval and to 6,000 frames). What it
// gains is on a path that loses most of what it carries, where the first
// frame is lost several times in a row and each of its waits is double the
// one before (DeliveryUnacknowledged has the figures).
//
// Acknowledgements wait AckDelay and ride on any message sealed meanwhile;
// there is never one per message, since each uses a sequence number and
// they alone can carry the numbering past a frame that was lost.
//
// A frame the channel in use refuses as a replay or as too old may mean
// that its sender did not get the last acknowledgement, and it is answered.
// The refusal comes from the frame's tag and header, which nothing
// authenticates: anyone who can put a frame on the path can cause it, as
// often as it likes. So the answer costs a sequence number only when it has
// to. If the peer has reported the last frame sealed, it has what there is
// to say and nothing is sent. If it has not, and that frame says what an
// acknowledgement sealed at that moment would say, the frame is sent again
// as the same bytes. Only when that frame is out of date, or the numbering
// has left it the replay window behind, or there is none, is one
// acknowledgement sealed, while the distance is under 7/8 of MaxSkip, and
// at most MaxSkip/8 of these until the count starts over. Past either
// limit the answer is the last frame again for as long as it can open,
// out of date as it is: that uses no number, and what the frame lacks is a
// later position and no acknowledgement, since the acknowledgement of a
// message handed over is due by itself AckDelay later. Refusals are
// answered once per ResendInterval at the most, each wait double the one
// before up to sixteen intervals.
//
// The waits and the count of sealed answers start over for one thing only:
// a frame of a Delivery of the peer's, sealed for this stream, that opens
// for the first time and moves a message: it acknowledges one, brings one
// that is new, or moves the first message expected. The peer's application
// is sending then, and what its Delivery sends again is to be answered
// without the waits that refused frames built up before. Nothing else
// starts them over. A record of the Link's own that opens, the echo of a
// probe or its answer, says nothing of the peer's Delivery, and a frame
// that opened before is refused and never gets that far. A frame that
// moves a position and nothing else, the one this end sends back or the
// one the peer reports, starts nothing over either, because the answer to
// a refused frame is such a frame. Two ends that are handed refused frames
// at the same moment seal answers that cross on the path; each answer
// moves both positions where it opens and leaves the last frame there out
// of date and unreported; and were a position to start the count over,
// every exchange would draw one more record from both ends, for as long as
// refused frames arrive, which costs their sender nothing.
//
// So refused frames draw MaxSkip/8 sealed answers from an end and no more
// until a message moves, however many arrive, at one end or at both, and
// whatever the Links exchange meanwhile, and the answers settle at one
// frame per sixteen intervals, four seconds with the default. The frames
// meant are those the channel in use refuses as a replay or as too old,
// which carry its tag. For them, the Delivery of an idle end seals at most
// MaxSkip/8+2 records more than it seals with no refused frame, ten with
// the defaults: the sealed answers, one record that asks for the peer's
// position because the answers used numbers, and one answer to the peer's.
// Measured over an idle hour with refused frames at
// both ends at the same instant, at one end, and at the two in turn, from
// one a second to a thousand a second, with and without probing: at most 8
// sequence numbers more than in the same hour with none
// (TestDeliveryRefusedFramesAtBothEnds, which holds each end to the ten).
// Measured over an idle hour in which both applications probed after ten
// seconds of silence and 35,918 refused frames arrived at random moments:
// 890 frames from the end that sent most, one per 4.04 seconds, of which
// its Delivery sealed 15, one more than in the same hour with none
// (TestDeliveryRefusedFramesWhileProbesPass, which holds each end to the
// ten records and to one frame per sixteen intervals).
//
// The ten are a bound on the Delivery's records for such frames. They are
// no bound on the sequence numbers an idle pair uses, because the Link
// seals records of its own whenever it probes, and a party on the path can
// make it probe: with frames under a tag no channel has, which anyone can
// make, and by holding genuine frames back so that every echo is sent
// again. Those records are the Link's, and SPEC section 13 states their
// limit under "Limits". What a Delivery adds is its exchange of positions:
// the Link's records raise the distance, and from half of MaxSkip the
// Delivery asks for the peer's position with one record and the peer
// answers with one. Measured per end over an idle hour: with frames under
// an unknown tag at one a second, 258 to 259 sequence numbers, 240 of them
// the Link's records and 18 to 19 the Delivery's; with every genuine frame
// held 3.5 seconds as well, 1,832, of them 1,680 and 152; held 7.2
// seconds, 3,907, of them 3,601 and 306; and with no such frame, a hold of
// 7.2 seconds and applications that probe after ten seconds of silence,
// 2,459 to 2,467, of them 2,301 to 2,309 and 158. Where two figures are
// given, one end measured the lower and the other the higher. That is one
// record of the Delivery's for every 11 to 15 of the Link's, and the pair
// delivered a message each way afterwards on the channel it had
// (TestDeliveryIdleUnderProbesDrawnByAParty, which holds each end to these
// figures and each Delivery to one record for every MaxSkip/8 of its
// Link's and the ten).
//
// On a new channel (LinkUp, LinkReplaced) and on a new sending epoch (a
// rekey completing, which has no event: LinkStatus.Epoch is compared after
// every call) the numbering starts over, so the distance is taken from zero
// and every unacknowledged message is sealed again. Without a channel the
// messages wait.
//
// Memory is bounded: QueueLimit messages wait at the sender, and the
// receiver holds at most MaxSkip/4 that arrived ahead of a missing one.
// The receiver's rule, with d the number of the last message handed over
// and n the number of a message in a frame sealed for its stream that
// opened: it keeps the message when n is more than d and no more than d
// plus MaxSkip/4, 16 with the defaults, and it holds none with that number
// already. It hands over d+1, d+2 and so on for as long as it holds the
// next one. A message numbered d or less was handed over before, and one
// numbered more than d plus MaxSkip/4 is further ahead than a sender seals
// before d+1 is acknowledged: neither is kept, the second is not
// acknowledged, and its sender sends it again. Either frame is answered
// with an acknowledgement all the same, which states d. When the frame
// states a first unacknowledged message past d+1, d is moved to one less
// than it before the rule is applied, and what is held below it is dropped.
//
// A Delivery never rekeys and never asks for a new channel. When messages
// wait and nothing is acknowledged for StallAfter, the output of Tick says
// so, and again StallAfter later for as long as that lasts, or later where
// Ticks are late ("Like a Link" above). The application waits: a path that
// is cut
// needs nothing, and waiting through it costs no handshake. A channel whose
// numbering ran away needs Link.Rebuild or a rekey, and telling the two
// apart takes Link.Probe, which has a price through a cut.
// DeliveryUnacknowledged states when a probe is worth it, what it costs,
// and the test by which an application that probes decides on Rebuild.
//
// # The frame
//
// A frame of a Delivery is one record of the Link. Its plaintext is a header
// of 61 bytes and, in a message frame, the message after it, which may be
// empty. Every number is big-endian. In order:
//
//	offset  size  field
//	0       1     kind: 1 for a message, 2 for an acknowledgement. The
//	              top bit, 0x80, is a flag added to either: the sender
//	              asks for an answer
//	1       8     the marker: the first eight bytes of the SHA-384 of
//	              the label "ake-delivery-frame-v1", the same in every
//	              frame
//	9       8     stream of the Delivery that sealed the frame, never zero
//	17      8     stream of the peer's Delivery the frame is sealed for;
//	              zero while the sender receives none
//	25      8     number of the message, from 1 through 2^64 - 2;
//	              zero in an acknowledgement
//	33      8     number of the first message the sender holds
//	              unacknowledged: one more than the number acknowledged
//	              to it, also when it holds none, from 1 through 2^64 - 1
//	41      8     number of the last message handed over of the stream
//	              named at offset 17: everything through it is
//	              acknowledged, from zero through 2^64 - 2
//	49      4     epoch of the frame of the peer's that the sender opened
//	              latest; zero before it opened one
//	53      8     the position: one more than the sequence number of that
//	              frame, so the next sequence number and not the highest
//	              opened; zero before the sender opened one
//
// The frame's own epoch and sequence number are not in the plaintext: they
// are its record's, in the record's header, which the Link authenticates
// (SPEC section 10). The sender has them from Link.SealNumbered, and the
// receiver from LinkOutput.OpenedAt of the Receive that opened the frame.
// The frame opened latest is the one sealed latest among the frames of a
// Delivery opened on the channel in use: the highest epoch and, within it,
// the highest sequence number, as OpenedAt reports them. The position is
// counted in the peer's sending epoch, and a receiver takes it only when
// the frame opened on the channel whose numbering it keeps (the
// RecordPosition.Tag of LinkOutput.OpenedAt), the epoch at offset 49 is its
// own sending epoch, and the position is past the one it holds and no more
// than its NextSequence.
//
// An acknowledgement ends with the header. A sender sets the flag while its
// distance is half of MaxSkip or more, and a receiver answers with an
// acknowledgement, AckDelay later, every message and every flagged frame
// that is sealed for its stream and opens for the first time.
//
// A plaintext shorter than 61 bytes, whose first byte is no kind of a
// frame, or whose bytes at offsets 1 to 8 are not the marker, is a record
// the application sealed on the Link itself: a Delivery drops it, takes
// nothing from it, and counts it in DeliveryStatus.NotFrames
// (TestDeliveryCountsTheRecordsThatAreNoFrameOfADelivery). Its position is
// its record's like any other, so it cannot move the numbering a Delivery
// compares frames by. Read as a frame, such a record would do harm: its
// bytes would be taken for streams, and one that was the latest frame and
// seemed to name a stream other than the one received would have the
// receiver report PeerRestarted and start receiving over, as for a
// Delivery of the peer's that was lost. The marker is what tells the two
// apart, whatever the record begins with: one of the application's carries
// it by accident with a chance of about 2^-64, and only one written to pass
// for a frame, with the kind and the marker in place, is read as one
// (TestDeliveryKeepsReceivingAfterARecordThatBeginsWithAnotherByte,
// TestDeliveryCountsARecordThatBeginsWithTheKindOfAFrameWithoutTheMarker).
// TestDeliveryFrameHeaderLayout compares one acknowledgement and one
// message frame with this layout byte by byte.
//
// # A restart
//
// The message numbers, the queue and the two stream identifiers are the
// Delivery's state, and they are in memory only. A Delivery has no stored
// form and no way to export or restore one: it lives as long as its
// process. Within the process it outlives its Link. An application that
// replaces the Link passes the new one to SetLink, and nothing is lost and
// nothing is handed over twice.
//
// A restart of the process makes a new Delivery, with the consequences of
// "A lost Delivery": the peer's unacknowledged messages are handed over at
// least once, the duplicates are among the Unconfirmed the peer reports,
// and what the lost Delivery had taken from this end's application and not
// handed on is gone with it.
//
// An application that needs more has to write the stored form itself. What
// follows is an outline of what that form would hold, not something this
// package provides or tests:
//
//   - the two stream identifiers: the Delivery's own (stream) and the one
//     it receives (peerStream);
//   - the sending side: the number of the next message (nextID), the
//     number acknowledged through (acked), and every unacknowledged
//     message with its number and whether it was sealed for the peer's
//     stream (queue: id, data, sealed), stored before Send returns;
//   - the receiving side: the number of the last message of the peer's
//     stream handed over (delivered) and the count handed over in all
//     (handed), committed together with the application's own handling of
//     each delivered message. Stored after it, a restart in between hands
//     the message over again; stored before it, the message is
//     acknowledged and lost.
//
// Nothing of the channel belongs in it: the frames, their sequence numbers,
// the positions, the timers and the messages held ahead of a missing one
// start over with the Link, as they do after SetLink.
//
// The outline does not cover a crash between the storing of a message and
// the return of Send. Send returns no handle to a message, so an
// application that did not see Send return cannot tell whether the message
// is in the stored form: it passes the message again after its restart,
// and a message that was stored is then handed over twice. A stored form
// that closes this needs a handle of the application's own stored with each
// message, by which a second offer of the same message is recognised.
//
// # A lost Delivery
//
// An end that makes a new Delivery where it had one starts its numbers at 1
// again, and its peer still counts in the old ones. By numbers alone the
// peer would drop the new messages as repeats and acknowledge them, and the
// new Delivery would take the peer's count of the old messages for an
// acknowledgement of its own. So NewDelivery draws a stream identifier,
// eight random bytes, and every frame states three things more: the stream
// of its sender, the stream of the peer's that the frame is sealed for,
// zero before its sender has opened a frame of the peer's, and the number
// of the first message its sender holds unacknowledged.
//
// Which stream a Delivery receives follows from the order in which frames
// were sealed, not from the order in which they arrive. An end has one
// Delivery at a time and its Link numbers what they seal in the order they
// seal it, so on a channel every frame of a Delivery that is gone comes
// before every frame of the one in its place, and the latest frame a
// Delivery has opened, in the channel's numbering, is the one that says
// most about the peer:
//
//   - A Delivery that receives no stream takes the stream of the latest
//     frame when that frame is sealed for its own stream or for none. One
//     sealed for another Delivery of its end, which is gone, it does not
//     take: the sender may be gone too.
//   - A Delivery that receives a stream and opens a latest frame of
//     another takes that one, whichever stream the frame is sealed for:
//     the Delivery it was receiving is gone. This is what the output
//     reports as PeerRestarted.
//   - A frame of a stream it does not receive that is not the latest is
//     of a Delivery that is gone. It is dropped and not answered.
//   - A latest frame that is not sealed for its own stream it answers with
//     an acknowledgement, which states its stream and the one it receives.
//     The answer is sealed after every frame of the Deliveries that are
//     gone, so it is the latest frame where it opens.
//
// So each of two Deliveries that hold a wrong idea of the other's stream,
// or none, is put right by frames of the other's, whatever was held back
// on the path and in whatever order it arrives: one that receives a stream
// that is gone takes the present one from the first of its frames, and one
// that receives none takes it from the answer to its own. That is also how
// a peer with nothing to send learns of a new Delivery, and how two
// Deliveries learn of each other at the start.
//
// A Delivery takes messages and acknowledgements only from a frame sealed
// for its own stream. A message sealed before its Delivery has opened a
// frame of the peer's therefore goes out twice: as sealed, which draws the
// answer, and sealed again for the peer's stream. The answers to frames
// sealed for another stream follow one another by ResendInterval at the
// least, each wait double the one before up to sixteen intervals, until a
// frame sealed for this stream opens: an end whose answers change nothing
// at the peer does not answer every frame.
//
// The end that kept its Delivery opens a frame of a stream other than the
// one it was receiving, sealed later in the channel's numbering than every
// frame it opened before. It starts receiving over for that stream: it
// drops what it held of the old one and expects the new one's first
// message, its output has PeerRestarted and Unconfirmed, and it seals its
// unacknowledged messages again, for the new stream and under the numbers
// they have. The new Delivery takes the peer's messages from the first one
// the peer holds unacknowledged: the Delivery that is gone acknowledged
// everything before that one, and so handed it over.
//
// Unconfirmed counts the messages sealed for the stream that ended, and
// each event has its own count. When the peer loses its Delivery twice in
// a row, a message the first event counted and that was not sealed again
// in between is not counted by the second: the counts of the two events
// together cover the messages that may be handed over twice.
//
// A new Delivery cannot tell a Delivery of the peer's that was gone before
// it started from one that is lost afterwards. If the first frame it opens
// is a held one that a Delivery which is gone sealed for no stream, it takes
// that stream, and the first frame of the peer's present Delivery makes
// its output say PeerRestarted, once: Unconfirmed then counts messages it
// sealed for a stream that nothing received.
//
// What holds across a lost Delivery:
//
//   - A Delivery acknowledges what it handed over itself and what its peer
//     states was acknowledged before it, and takes an acknowledgement only
//     from a frame sealed for its own stream: no message counts as
//     acknowledged that no Delivery handed to its application.
//   - Each Delivery hands over the messages of one stream once and in
//     order, from the first it is handed on.
//   - A message of the end that kept its Delivery is handed over at least
//     once, and one that was acknowledged before PeerRestarted exactly
//     once. The Unconfirmed ones may have been handed to the application
//     by the lost Delivery, and the new one hands all of them over and
//     acknowledges them: an application that cannot take a message twice
//     recognises them itself. It does so at the end that restarted, where
//     the duplicates are handed over by a new Delivery that is told nothing
//     of them; only the end that kept its Delivery reports Unconfirmed.
//     Either end may be the one that restarts, so handling every message
//     exactly once takes an identifier of the application's own in each
//     message and, at each end, the identifiers of the messages handled,
//     kept in durable storage and committed with the handling.
//   - A message the lost Delivery had taken and its peer was not handed is
//     gone, unless the application kept it and passes it to Send again.
//     The peer is told that a stream ended, not how many messages it
//     missed.
//   - An end that had opened no frame of the lost Delivery is told
//     nothing. For it the new stream is the first, and nothing of its own
//     was handed over before.
//   - When both ends lose their Deliveries at the same instant, no message
//     is handed over twice. A new Delivery that opens a frame the peer's
//     lost one sealed for no stream takes that stream as the one it
//     receives and takes no message from the frame: the frame is not sealed
//     for its own stream, and take returns before the message for every
//     such frame. Where that frame is the first it opens, the Receive that
//     opens the first frame of the peer's new Delivery reports
//     PeerRestarted, and the messages that output counts as Unconfirmed
//     were never handed over; otherwise neither end is told anything. What
//     the two lost Deliveries held is gone with them. An application that
//     kept its messages and passes them to the new Delivery has them handed
//     over again, and recognises the repeats itself.
//
// A new Delivery takes the distance from zero, like any other. Over a Link
// whose channel has sealed 3/4 of MaxSkip records or more it seals no
// message until a frame of the peer's reports a position. A peer with
// traffic of its own reports one in every frame. For a peer that is idle,
// or whose Delivery is new as well, the Delivery seals the two
// acknowledgements that "The decisions" allow it past the limits, the
// first of them one ResendInterval after it has something to send or half
// of MaxSkip to ask about, and the answer to either reports the position.
// Into a path that carries nothing it seals those two records and no more,
// however long it waits, for as long as no frame of the peer's reports a
// position.
type Delivery struct {
	// A Delivery is used through its pointer, and go vet flags a copy.
	_ noCopy

	link *record.Link
	opts DeliveryOptions

	maxSkip, window uint64
	inFlight        int // messages sealed and unacknowledged at most

	stream     uint64 // of this Delivery
	peerStream uint64 // of the peer's Delivery that is received; zero before the first

	// Sending.
	queue   []*deliveryMessage // unacknowledged, in order; queue[0].id is acked+1
	nextID  uint64             // of the next message Send takes
	acked   uint64
	stallAt time.Time
	// stallOff is how long the report due at stallAt has been put off by
	// Ticks that found it more than ResendInterval past (report). An
	// acknowledgement and a report start it over. Send starts stallAt for
	// an empty queue, which an acknowledgement emptied.
	stallOff time.Duration
	// The time acknowledgements take, measured (measure): ackTime is the
	// smoothed time from a message's first sending to its acknowledgement
	// and ackDev the smoothed distance of the measurements from it, both
	// zero before the first. slow counts the times a wait set at the doubling
	// in force, the first of a frame or any of the first unacknowledged one,
	// ended with the peer heard since the last measurement: the first wait of
	// a frame doubles with each (resendWait).
	ackTime, ackDev time.Duration
	slow            uint

	// The channel in use, as Status last showed it.
	up       bool
	tag      record.ChannelTag
	epoch    uint32
	next     uint64 // NextSequence
	peerNext uint64 // the peer has opened a frame of the Delivery's just below this
	// base is NextSequence as the Delivery first saw this numbering: it
	// knows nothing of the records below it. unheard counts the records
	// sealed past a limit on that account.
	base    uint64
	unheard uint
	last    []byte // the last frame sealed in this epoch
	lastSeq uint64
	// stale: an acknowledgement sealed at this moment would say more than
	// last does.
	stale bool
	// lastAsks: the peer answers last, a message or a marked frame.
	lastAsks bool
	// blocked: something is to be sealed and the distance does not allow it.
	blocked bool
	owed    bool // an acknowledgement is
	nudgeAt time.Time
	nudges  uint
	// resynced: seal found its record in another channel or epoch than sync
	// had read and started the accounting over, which dropped every frame;
	// pump runs again to seal them in the new numbering.
	resynced bool

	// Receiving.
	delivered uint64 // of the peer's stream
	handed    uint64 // messages handed out, of every stream
	other     uint64 // records opened that are no frame of a Delivery
	recvAny   bool
	recvEpoch uint32
	recvNext  uint64
	openedAt  time.Time // when a record of the peer's last opened
	ackAt     time.Time // when the answer to a frame that opened is due

	// Frames sealed for another stream than this Delivery's, or for none.
	tellAt    time.Time // when the answer to one is due
	tellAfter time.Time // and not before this
	tells     uint      // answers since a frame sealed for this stream opened

	// Frames refused as replays or as too old, which nothing authenticates.
	repeatAt    time.Time // when the answer to one is due
	repeatAfter time.Time // and not before this
	repeats     uint      // answers since a frame of the peer's moved a message
	unopened    uint64    // acknowledgements sealed for them since then

	now time.Time

	// The messages of the peer's that wait for a missing one; NewDelivery
	// sets the holder and nothing replaces it.
	*deliveryHeld
}

// deliveryHeld holds the messages of the peer's that a Delivery opened
// ahead of a missing one, by number, until that one is handed over. fmt
// prints the fields of a Delivery it reaches through a field that is not
// exported without calling its Format, and a message is two pointers away
// from them: the map is behind one and each message behind another. With a
// verb that does not apply to a pointer, such as %s or %q, fmt follows the
// first pointer it meets and prints an address for the second, so a
// Delivery held by value prints addresses in place of the messages, and so
// does the queue, whose messages sit behind a pointer within each
// deliveryMessage (TestFmtPrintsAKeyHolderAsItsNameAlone).
type deliveryHeld struct {
	held map[uint64]*[]byte
}

// noCopy makes go vet flag a value copy of the struct that holds it: it
// implements sync.Locker without being a lock, and the copylocks analyzer
// treats a struct that contains one as one not to copy.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// deliveryLimits returns the MaxSkip and ReplayWindow a Delivery over link
// counts with, which are the Link's (LinkStatus). It returns an error
// wrapping ake.ErrUsage when maxSkip or window is neither zero nor the
// Link's value, and for a Link that reports none: one after Zero, or one
// that NewLink did not make. A Link's MaxSkip is 32 at the least (NewLink
// requires a quarter of it to cover half a rekey timeout of at least
// sixteen resend intervals), so every eighth of it that a Delivery counts in
// is a positive number.
func deliveryLimits(link *record.Link, maxSkip, window uint) (uint, uint, error) {
	st := link.Status()
	if st.MaxSkip == 0 || st.ReplayWindow == 0 {
		return 0, 0, fmt.Errorf("%w: the Link reports no MaxSkip and ReplayWindow: it is closed, or NewLink did not make it", ake.ErrUsage)
	}
	if (maxSkip != 0 && maxSkip != st.MaxSkip) || (window != 0 && window != st.ReplayWindow) {
		return 0, 0, fmt.Errorf("%w: a MaxSkip of %d and a ReplayWindow of %d (zero: the Link's) over a Link with %d and %d", ake.ErrUsage, maxSkip, window, st.MaxSkip, st.ReplayWindow)
	}
	return st.MaxSkip, st.ReplayWindow, nil
}

// NewDelivery returns a Delivery over link, which the application goes on
// operating. It returns an error wrapping ake.ErrUsage for a nil Link, for
// a Link after Zero, for a negative duration or limit, for a duration of at
// least 1<<59 ns (about 18 years: the longest wait is sixteen times
// ResendInterval), and for a MaxSkip or a ReplayWindow that is neither zero
// nor the value LinkStatus reports for link. It reads the stream identifier
// from crypto/rand.Reader as the package found it when it was initialised,
// and returns that source's error.
func NewDelivery(link *record.Link, opts DeliveryOptions) (*Delivery, error) {
	if link == nil {
		return nil, fmt.Errorf("%w: link required", ake.ErrUsage)
	}
	if opts.ResendInterval < 0 || opts.AckDelay < 0 || opts.StallAfter < 0 || opts.QueueLimit < 0 {
		return nil, fmt.Errorf("%w: negative delivery option", ake.ErrUsage)
	}
	if max(opts.ResendInterval, opts.AckDelay, opts.StallAfter) > deliveryMaxDuration {
		return nil, fmt.Errorf("%w: delivery durations must not exceed %v", ake.ErrUsage, deliveryMaxDuration)
	}
	if opts.ResendInterval == 0 {
		opts.ResendInterval = 250 * time.Millisecond
	}
	if opts.AckDelay == 0 {
		opts.AckDelay = 100 * time.Millisecond
	}
	if opts.StallAfter == 0 {
		opts.StallAfter = 30 * time.Second
	}
	if opts.QueueLimit == 0 {
		opts.QueueLimit = 1024
	}
	var err error
	if opts.MaxSkip, opts.ReplayWindow, err = deliveryLimits(link, opts.MaxSkip, opts.ReplayWindow); err != nil {
		return nil, err
	}
	var stream [8]byte
	if err := readSystemRandom(stream[:]); err != nil {
		return nil, fmt.Errorf("reference: delivery stream identifier: %w", err)
	}
	d := &Delivery{
		link:         link,
		opts:         opts,
		maxSkip:      uint64(opts.MaxSkip),
		window:       uint64(opts.ReplayWindow),
		inFlight:     int(opts.MaxSkip / 4),
		stream:       binary.BigEndian.Uint64(stream[:]),
		nextID:       1,
		deliveryHeld: &deliveryHeld{held: make(map[uint64]*[]byte)},
	}
	if d.stream == 0 {
		// Zero stands for no stream in a frame.
		d.stream = 1
	}
	return d, nil
}

// SetLink passes the Delivery another Link in place of the one it has, for
// an application that replaces its Link within one process: a Delivery does
// not outlive its process ("A restart"). The messages not yet acknowledged
// are sealed again once that Link has a channel. The new Link is toward the
// same peer identity key as the one it replaces: SetLink does not check
// the keys, so the caller compares the Identities of the two Links before
// it calls SetLink, and a Delivery passed a Link toward another key hands
// that key's holder the messages its peer had not acknowledged, as if the
// peer had restarted. A closed Link reports zero Identities, so the caller
// that replaces one compares the new Link with the trusted keys it gave the
// old one, which it keeps for that. For a peer that returns with another
// identity key, make a new Delivery. It returns an error
// wrapping ake.ErrUsage for a nil Link, for a Link after Zero, and for a
// Link whose MaxSkip or ReplayWindow is not the one the Delivery counts
// with, which it took from the Link it was made over: the limits of what it
// holds and of what its peer seals ahead are fractions of that MaxSkip. A
// refused call changes nothing, and the Delivery keeps the Link it had.
func (d *Delivery) SetLink(link *record.Link) error {
	if link == nil {
		return fmt.Errorf("%w: link required", ake.ErrUsage)
	}
	if _, _, err := deliveryLimits(link, d.opts.MaxSkip, d.opts.ReplayWindow); err != nil {
		return err
	}
	d.link = link
	d.up = false
	d.forget(0)
	return nil
}

// Send takes a message for the peer. The message is copied. It is sealed at
// once when the channel has room, and the output's Send then holds its
// frame; otherwise it waits. Send returns an error wrapping ake.ErrUsage,
// and takes nothing, for a message that no record carries with the 61-byte
// header of its frame: one longer than 68,719,476,642 bytes on a 64-bit
// platform and than 2,147,483,534 bytes on a 32-bit one. It returns
// ErrDeliveryQueueFull, and takes nothing, when QueueLimit messages are
// waiting. After taking message number 2^64 - 2 it returns
// ErrDeliveryExhausted and takes nothing. Keep this Delivery until Status
// reports no queued message, then make a new one and offer the refused
// message to it, with the duplicate/loss boundary under "A lost Delivery".
// Exhaustion takes precedence over a full queue; an invalid message size
// takes precedence over both. It returns no handle to the message:
// DeliveryStatus.Sent and Acknowledged count the messages in the order of the
// calls, and that order is how an application tells which of its messages a
// count means. A nil method error means the Delivery took the message,
// including when the output has a SealError. Keep the Delivery and let it
// send the queued message once the channel is replaced.
func (d *Delivery) Send(now time.Time, message []byte) (DeliveryOutput, error) {
	if uint64(len(message)) > deliveryMaxMessage {
		return DeliveryOutput{}, fmt.Errorf("%w: message too large for one record", ake.ErrUsage)
	}
	if d.nextID > deliveryLastMessageID {
		return DeliveryOutput{}, ErrDeliveryExhausted
	}
	if len(d.queue) >= d.opts.QueueLimit {
		return DeliveryOutput{}, ErrDeliveryQueueFull
	}
	if len(d.queue) == 0 {
		d.stallAt = now.Add(d.opts.StallAfter)
	}
	data := bytes.Clone(message)
	d.queue = append(d.queue, &deliveryMessage{id: d.nextID, data: &data})
	d.nextID++
	var out DeliveryOutput
	d.sync(now)
	d.pump(now, &out)
	return out, nil
}

// Receive takes one frame from the record path and passes it to the Link.
// The output holds the messages that became deliverable and the frames to
// send. The error is Link.Receive's, for a Link that cannot be used.
func (d *Delivery) Receive(now time.Time, frame []byte) (DeliveryOutput, error) {
	lo, err := d.link.Receive(now, frame)
	if err != nil {
		return DeliveryOutput{}, err
	}
	out := d.output(lo)
	d.sync(now)
	d.take(now, lo, frame, &out)
	d.pump(now, &out)
	return out, nil
}

// Tick runs the Link's timers and the Delivery's, and it is the one call
// whose output reports a stall. Call it whenever the time Wake reports has
// come, which for a new Delivery is at once, after all the frames that
// queued up meanwhile were passed to Receive, which the Link asks for;
// calling it at other times is harmless. A Tick that finds the report of a
// stall more than ResendInterval overdue makes none and puts it off by sixteen
// ResendIntervals, and a report is put off by no more than StallAfter in
// all (report). The error is Link.Tick's, and so is the output that comes
// with it, passed on as the Link returned it with nothing of the Delivery's
// added: no stall is reported and nothing is sent. A Link returns an empty
// output with every error but one: the Tick that closes the Link because
// its request numbers are used up (record.ErrExhausted) returns the events
// and the loss count the Link had not reported yet, which are then in
// DeliveryOutput.Link. No later call reports them, so read that output
// although the call failed.
func (d *Delivery) Tick(now time.Time) (DeliveryOutput, error) {
	lo, err := linkTick(d.link, now)
	if err != nil {
		// The Link's last reports, where it returns any with its error, and
		// nothing of the Delivery's: its Link is closed.
		return d.output(lo), err
	}
	out := d.output(lo)
	d.sync(now)
	d.report(now, &out)
	d.pump(now, &out)
	return out, nil
}

// linkTick is Link.Tick. Nothing sets it outside this package's tests, which
// use it to have a Tick return what a Link returns only after 2^64-1
// requests.
var linkTick = func(link *record.Link, now time.Time) (record.LinkOutput, error) { return link.Tick(now) }

// output starts the output of a call that made a Link call. The Link's
// frames open Send, and the copy of the Link's output that is passed on has
// no Send, Plaintext or Delivered: its frames are in Send once, and what it
// opened is the Delivery's to read.
func (d *Delivery) output(lo record.LinkOutput) DeliveryOutput {
	out := DeliveryOutput{Link: lo, Send: lo.Send, linkFrames: len(lo.Send)}
	out.Link.Send, out.Link.Plaintext, out.Link.Delivered = nil, nil, false
	return out
}

// Wake returns when Tick is next due, for the Link and the Delivery
// together, or the zero time when no timer is needed. Read it after every
// call, of the Delivery or of the Link. A time that has passed means Tick is
// due now. Until a call has passed the Delivery a time, it reports a time
// that has passed, the earliest after the zero time, as a Link does until
// its first Tick: an application that sets its timer only from a Wake that
// is not zero runs the first Tick at once, whether the Link is new or has a
// channel already.
func (d *Delivery) Wake() time.Time {
	if d.now.IsZero() {
		return time.Time{}.Add(time.Nanosecond)
	}
	st := d.link.Status()
	if st.Up != d.up || (st.Up && (st.Tag != d.tag || st.Epoch != d.epoch)) {
		// A call made on the Link directly changed the channel.
		return d.now
	}
	next := d.link.Wake()
	earliest := func(t time.Time) {
		if !t.IsZero() && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	if len(d.queue) > 0 {
		earliest(d.stallAt)
	}
	if !d.up {
		return next
	}
	earliest(d.ackAt)
	earliest(d.tellAt)
	earliest(d.repeatAt)
	earliest(d.nudgeAt)
	for i := 0; i < len(d.queue) && i < d.inFlight; i++ {
		if d.queue[i].frame != nil {
			earliest(d.queue[i].at)
		}
	}
	return next
}

// Status returns a snapshot of the Delivery.
func (d *Delivery) Status() DeliveryStatus {
	s := DeliveryStatus{
		Queued:       len(d.queue),
		Sent:         d.nextID - 1,
		Acknowledged: d.acked,
		Delivered:    d.handed,
		NotFrames:    d.other,
	}
	for _, m := range d.queue {
		if m.frame != nil {
			s.InFlight++
		}
	}
	if d.up && d.distance() < d.maxSkip {
		s.Room = d.maxSkip - d.distance()
	}
	return s
}

// distance is how far the channel's numbering is past the last position the
// peer reported. The peer reports the frames of the Delivery it opened, so
// the Link's own records count from when they are sealed until a frame of
// the Delivery sealed after them is reported.
func (d *Delivery) distance() uint64 { return d.next - d.peerNext }

// resendable reports whether the last frame sealed can still open at the
// peer: there is one, and the numbering has not left it the replay window
// behind.
func (d *Delivery) resendable() bool {
	return d.last != nil && d.next-d.lastSeq <= d.window
}

// forget drops what was sealed: the numbering it belonged to is over. The
// next one is counted from base.
func (d *Delivery) forget(base uint64) {
	for _, m := range d.queue {
		m.frame, m.tries = nil, 0
	}
	d.last, d.peerNext, d.stale = nil, 0, false
	d.base, d.unheard = base, 0
	d.blocked, d.owed, d.nudgeAt, d.nudges = false, false, time.Time{}, 0
	d.repeatAt = time.Time{}
}

// sync reads the Link's status and starts the accounting over when the
// channel or the sending epoch is another one.
func (d *Delivery) sync(now time.Time) {
	d.now = now
	st := d.link.Status()
	switch {
	case !st.Up:
		if d.up {
			d.forget(0)
		}
		d.up = false
		return
	case !d.up || st.Tag != d.tag:
		d.forget(st.NextSequence)
		// The peer's numbering starts over too.
		d.recvAny, d.recvEpoch, d.recvNext = false, 0, 0
	case st.Epoch != d.epoch:
		d.forget(st.NextSequence)
	}
	d.up, d.tag, d.epoch, d.next = true, st.Tag, st.Epoch, st.NextSequence
}

// take handles what Link.Receive made of one frame.
func (d *Delivery) take(now time.Time, lo record.LinkOutput, frame []byte, out *DeliveryOutput) {
	if lo.Opened {
		// The first record of the peer's after the longest wait and more
		// with none: the waits that grew meanwhile say nothing of the peer,
		// and what waits is sent again without further delay. Neither does
		// what was measured before the silence say how long the peer that
		// is back takes: the first waits start from ResendInterval. A
		// record that follows another sooner starts no wait over: while
		// records open, the waits are what keeps a peer that is slow from
		// being sent every waiting frame for each record it sends.
		if d.openedAt.IsZero() || now.Sub(d.openedAt) >= d.wait(deliveryBackoffCap) {
			for _, m := range d.queue {
				if d.waited(now, m) {
					m.tries, m.at = 0, now
				}
			}
			d.ackTime, d.ackDev, d.slow = 0, 0, 0
		}
		d.openedAt = now
		if d.nudges > 1 {
			d.nudges, d.nudgeAt = 0, now
		}
	}
	if !lo.Delivered {
		// A frame of this channel that opened before, or is too old to tell:
		// its sender may still be waiting for an acknowledgement.
		if d.up && len(frame) >= record.ChannelTagSize && record.ChannelTag(frame[:record.ChannelTagSize]) == d.tag &&
			(errors.Is(lo.Dropped, record.ErrReplay) || errors.Is(lo.Dropped, record.ErrTooOld)) && d.repeatAt.IsZero() {
			d.repeatAt = now.Add(d.opts.AckDelay)
			if d.repeatAt.Before(d.repeatAfter) {
				d.repeatAt = d.repeatAfter
			}
		}
		return
	}
	p := lo.Plaintext
	if len(p) < deliveryHeaderSize {
		if d.other < math.MaxUint64 {
			d.other++
		}
		return
	}
	kind, short := p[0]&^deliveryShort, p[0]&deliveryShort != 0
	// A record of the application's that begins with the kind of a frame is
	// told apart by the marker: read as a frame, its bytes would be taken for
	// streams, and a latest one naming another stream would end the one
	// received for nothing.
	if (kind != deliveryData && kind != deliveryAck) || !bytes.Equal(p[1:9], deliveryMarker[:]) {
		if d.other < math.MaxUint64 {
			d.other++
		}
		return
	}
	// The frame's own position is its record's, which the Link
	// authenticated and reports with the channel the record opened on: the
	// sender's Link numbered the record, and nothing the sender wrote in the
	// plaintext can move it.
	epoch, seq := lo.OpenedAt.Epoch, lo.OpenedAt.Sequence
	stream, to := binary.BigEndian.Uint64(p[9:]), binary.BigEndian.Uint64(p[17:])
	id, first, ack := binary.BigEndian.Uint64(p[25:]), binary.BigEndian.Uint64(p[33:]), binary.BigEndian.Uint64(p[41:])
	seenEpoch, seenNext := binary.BigEndian.Uint32(p[49:]), binary.BigEndian.Uint64(p[53:])
	// MaxUint64 is never a message number: it is the largest possible value
	// of first, one more than the last message. Reject a zero sender stream
	// and out-of-range counters before any of them moves this Delivery.
	// Besides keeping a frame from resetting a counter through uint64 wrap,
	// this preserves zero as "no message" in acknowledgement frames.
	if stream == 0 || first == 0 || ack > deliveryLastMessageID ||
		(kind == deliveryData && (id == 0 || id > deliveryLastMessageID)) ||
		(kind == deliveryAck && id != 0) {
		return
	}
	// Both positions are of the channel the record opened on, and are
	// compared only with those of the channel whose numbering this Delivery
	// keeps. A frame that opened on another, which a channel that came
	// between the Link's Receive and sync's status read would make it, is
	// not the latest, and states no position of ours: its messages and its
	// acknowledgement, which a stream numbers whatever the channel, are
	// taken as from any frame.
	onChannel := lo.OpenedAt.Tag == d.tag

	// The position of the peer's direction, to send back. latest: no frame
	// that opened before was sealed after this one.
	latest := onChannel && (!d.recvAny || epoch > d.recvEpoch || (epoch == d.recvEpoch && seq >= d.recvNext))
	if latest {
		d.recvAny, d.recvEpoch, d.recvNext, d.stale = true, epoch, seq+1, true
	}
	// The peer's position in ours, which is the Link's numbering whichever
	// Delivery sealed the frame. A position past what this end has sealed is
	// one no record of its own can have given the peer: it is not taken.
	//
	// Neither position starts the limits on answers to refused frames over
	// (heard): every frame the peer seals moves both, the answer to a
	// refused frame included, and refused frames cost their sender nothing.
	if onChannel && seenEpoch == d.epoch && seenNext > d.peerNext && seenNext <= d.next {
		d.peerNext = seenNext
	}
	if stream != d.peerStream {
		switch {
		case !latest:
			// A frame of a stream that ended: one of another stream, sealed
			// after it, opened before it. Its Delivery is gone.
			return
		case d.peerStream == 0 && to != 0 && to != d.stream:
			// The first stream is taken from a frame sealed for this
			// Delivery or for none. This one is sealed for a Delivery of
			// this end that is gone, and its sender may be gone as well:
			// one that is there takes this stream from the answer, and
			// its next frame is sealed for it.
			d.tell(now)
			return
		}
		// A stream is received, and the latest frame is of another:
		// whichever stream that frame is sealed for, the one received
		// ended.
		if d.peerStream != 0 {
			out.PeerRestarted = true
			for _, m := range d.queue {
				if m.sealed {
					out.Unconfirmed++
				}
			}
		}
		d.peerStream, d.delivered, d.stale = stream, 0, true
		clear(d.held)
		// What is sealed names another stream, or none, and the peer takes
		// no message from it: every one is sealed again.
		for _, m := range d.queue {
			m.frame, m.tries, m.sealed = nil, 0, false
		}
	}
	if to != d.stream {
		// Sealed for another Delivery of this end, which is gone, or for
		// none, by a sender that has not opened a frame of this one:
		// neither its numbers nor its acknowledgement are for this
		// Delivery. The answer states this Delivery's stream. A frame that
		// is not the latest says less than one that opened already, and
		// that one drew the answer.
		if latest {
			d.tell(now)
		}
		return
	}
	// The peer seals for this stream: it has the answer.
	d.tellAt, d.tellAfter, d.tells = time.Time{}, time.Time{}, 0
	if first > d.delivered+1 {
		// The sender holds nothing before first: a Delivery of this end
		// that is gone acknowledged it. This one starts there.
		d.delivered, d.stale = first-1, true
		d.heard()
		for held := range d.held {
			if held < first {
				delete(d.held, held)
			}
		}
	}
	if ack > d.acked && ack < d.nextID {
		n := int(ack - d.acked)
		d.measure(now, d.queue[:n])
		clear(d.queue[:n])
		d.queue = d.queue[n:]
		d.acked = ack
		d.stallAt, d.stallOff = now.Add(d.opts.StallAfter), 0
		d.heard()
	}
	// The peer has opened a frame sealed after this one, and has not
	// acknowledged this one's message: the frame was lost, or overtaken. Its
	// wait ends ResendInterval after it last went out, which leaves a frame
	// that was overtaken that long to arrive, and its waits start over.
	//
	// That is done once for a frame behind the first unacknowledged one: its
	// message is not acknowledged before the ones ahead of it, whether the
	// peer holds it or not, so a later position says nothing new of it. The
	// first unacknowledged frame is missing at the peer for as long as it
	// is not acknowledged, and is made due again by every position past the
	// numbering as it stood when it was last made due for one (since). A
	// position past the numbering of its last sending says that the peer
	// reads what is sent, and ends the doubling of the first waits (slow).
	for i, m := range d.queue {
		if m.frame == nil || m.tries == 0 || m.since >= d.peerNext || (i > 0 && m.passed) {
			continue
		}
		if i == 0 && m.last < d.peerNext {
			d.slow = 0
		}
		// The frame may have been overtaken, and is left ResendInterval
		// from its last sending to arrive, which also keeps the sendings of
		// the first frame for positions that far apart. A frame made due
		// for the first time that went out again since its waits started
		// has had its interval. A sending later than this call is one of
		// before the times were set back: the frame is not held to it.
		m.at = now
		if due := m.out.Add(d.opts.ResendInterval); (m.tries == 1 || m.passed) && due.After(now) && !m.out.After(now) {
			m.at = due
		}
		m.tries, m.since, m.passed = 0, d.next, true
	}
	// A message further ahead than the peer seals before the one expected is
	// acknowledged is not held: what waits for a missing message is bounded.
	if kind == deliveryData && id > d.delivered && id-d.delivered <= uint64(d.inFlight) {
		if _, dup := d.held[id]; !dup {
			message := p[deliveryHeaderSize:]
			d.held[id] = &message
			d.heard()
		}
	}
	for d.delivered < deliveryLastMessageID {
		next := d.delivered + 1
		message, ok := d.held[next]
		if !ok {
			break
		}
		delete(d.held, next)
		d.delivered = next
		if d.handed < math.MaxUint64 {
			d.handed++
		}
		d.stale = true
		out.Delivered = append(out.Delivered, *message)
	}
	if kind == deliveryData || short {
		d.wantAck(now)
	}
}

// heard starts the limits on answers to refused frames over. take calls it
// for a frame of a Delivery of the peer's, sealed for this stream, that
// opened for the first time and moved a message: the first message
// expected, the acknowledgement, or a message taken. The peer's application
// is sending, and its frames sent again are answered without the waits
// that refused frames built up. A position that moved does not get here:
// the answer to a refused frame moves both. Neither do the Link's own
// records that open, the echoes of a probe and their answers, which say
// nothing of the peer's Delivery, nor a frame that opened before.
func (d *Delivery) heard() {
	d.repeats, d.repeatAfter, d.unopened = 0, time.Time{}, 0
}

// tell makes the answer to a frame sealed for another stream, or for none,
// due: after AckDelay, and not before the wait since the answer before it
// is over.
func (d *Delivery) tell(now time.Time) {
	if !d.tellAt.IsZero() {
		return
	}
	d.tellAt = now.Add(d.opts.AckDelay)
	if d.tellAt.Before(d.tellAfter) {
		d.tellAt = d.tellAfter
	}
}

// wantAck makes an acknowledgement due AckDelay from now, or sooner when
// one is due sooner. take calls it for a message and for a frame marked to
// be answered, sealed for this stream, that opened for the first time: the
// acknowledgement it makes due is the answer to such a frame, and pump
// seals it at any distance under MaxSkip.
func (d *Delivery) wantAck(now time.Time) {
	if at := now.Add(d.opts.AckDelay); d.ackAt.IsZero() || at.Before(d.ackAt) {
		d.ackAt = at
	}
}

// seal seals one frame of the Delivery and returns it, or nil when the Link
// did not seal it.
func (d *Delivery) seal(out *DeliveryOutput, kind byte, id uint64, message []byte) []byte {
	if out.SealError != nil {
		return nil
	}
	p := make([]byte, deliveryHeaderSize, deliveryHeaderSize+len(message))
	p[0] = kind
	if d.distance() >= d.maxSkip/2 {
		p[0] |= deliveryShort
	}
	copy(p[1:], deliveryMarker[:])
	binary.BigEndian.PutUint64(p[9:], d.stream)
	binary.BigEndian.PutUint64(p[17:], d.peerStream)
	binary.BigEndian.PutUint64(p[25:], id)
	binary.BigEndian.PutUint64(p[33:], d.acked+1)
	binary.BigEndian.PutUint64(p[41:], d.delivered)
	binary.BigEndian.PutUint32(p[49:], d.recvEpoch)
	binary.BigEndian.PutUint64(p[53:], d.recvNext)
	frame, pos, err := d.link.SealNumbered(append(p, message...))
	if err != nil {
		// A fresh channel handles both sequence and lifetime exhaustion.
		// Losing the channel or closing the Link between sync and
		// SealNumbered simply defers a seal.
		if errors.Is(err, record.ErrExhausted) {
			out.SealError = err
		}
		return nil
	}
	// The record's position, from the call that sealed it, names the
	// channel and the sending epoch it was sealed in. Where they are not
	// the ones sync read, a channel or an epoch came between sync and this
	// call. The frame states the peer's position as this Delivery counts it
	// on the channel sync read, which is no position on another channel,
	// and it is counted in a numbering that is over: it is not sent, as if
	// the Link had refused it. The status is read again here, so the
	// accounting starts over in the numbering the record was sealed in, or
	// a later one, and what is sealed after this in the call is counted in
	// it; the record itself is below the base of that numbering, among the
	// records the Delivery did not see. Starting over drops the frame of
	// every message, so pump runs once more (resynced) and the call seals
	// them again in the new numbering, as far as its limits allow.
	if pos.Tag != d.tag || pos.Epoch != d.epoch {
		d.sync(d.now)
		d.resynced = true
		return nil
	}
	// Records that another goroutine had the Link seal since sync read
	// NextSequence put the position further on, and the numbering is taken
	// from there. The Link numbers the records of an epoch in the order it
	// seals them, so the position is never behind the numbering.
	d.next = pos.Sequence
	d.last, d.lastSeq, d.stale = frame, d.next, false
	d.lastAsks = kind == deliveryData || p[0]&deliveryShort != 0
	d.next++
	// Every frame carries the acknowledgement, and answers a refused frame.
	d.ackAt, d.owed, d.repeatAt = time.Time{}, false, time.Time{}
	if !d.tellAt.IsZero() {
		// Every frame states the stream too. The next answer to a frame
		// sealed for another one waits longer.
		d.tellAt, d.tellAfter = time.Time{}, d.now.Add(d.wait(d.tells))
		d.tells++
	}
	return frame
}

// acknowledge seals one acknowledgement and adds it to the output, when the
// distance is under limit or when only the records sealed before the
// Delivery saw the numbering put it there. It reports whether the limit
// allowed it.
func (d *Delivery) acknowledge(limit uint64, out *DeliveryOutput) bool {
	past := d.distance() >= limit
	if past && (d.peerNext >= d.base || d.next-d.base >= limit || d.unheard >= deliveryUnheard) {
		return false
	}
	if frame := d.seal(out, deliveryAck, 0, nil); frame != nil {
		out.Send = append(out.Send, bytes.Clone(frame))
		if past {
			d.unheard++
		}
	}
	return true
}

// sendLast adds the last frame sealed to the output once more. Where that
// frame is a message's, the message has gone out once more as well: its
// acknowledgement may then be of either sending, and measures nothing
// (measure).
func (d *Delivery) sendLast(out *DeliveryOutput) {
	out.Send = append(out.Send, bytes.Clone(d.last))
	for _, m := range d.queue {
		if m.frame != nil && m.seq == d.lastSeq {
			m.sends++
			return
		}
	}
}

func (d *Delivery) wait(tries uint) time.Duration {
	return d.opts.ResendInterval << min(tries, deliveryBackoffCap)
}

// waited reports whether the frame of m is unacknowledged and went out
// ResendInterval ago or more, the shortest a first wait is.
func (d *Delivery) waited(now time.Time, m *deliveryMessage) bool {
	return m.frame != nil && (m.tries > 1 || (m.tries == 1 && now.Sub(m.out) >= d.opts.ResendInterval))
}

// measure takes the time an acknowledgement took from the messages in
// acked, which one record of the peer's acknowledged: one measurement for
// the record, the time since the last of them went out, which is the one
// that waited least for the record. The others waited at the peer for it as
// well, and a measurement of each would count one acknowledgement as many.
// It takes none unless every one of them went out once and is within its
// wait. A message that went out twice says nothing: the acknowledgement may
// be of either sending, and the messages behind it in the same
// acknowledgement waited at the peer for it, however fast their own frames
// were. One whose wait is over was due to go out again before this call,
// which came late, and the time includes how late.
//
// The two smoothed values are kept as a transport keeps them (RFC 6298): the
// time moves an eighth of the way to each measurement and the deviation a
// quarter of the way to its distance from the time, so one measurement out
// of line moves the wait little and a lasting change is followed within
// some tens of acknowledgements. The first measurement is taken as the
// time, and an eighth of it as the deviation, where a transport takes half:
// the first wait is then one and a half times that measurement and not
// three times it. The first measurement is the first after the start or
// after a silence (take), when the frames lost on a path that has just
// returned are the ones waiting, and each of them would wait three round
// trips; a first wait that is short for a peer that is slow is doubled
// (slow) like any other.
func (d *Delivery) measure(now time.Time, acked []*deliveryMessage) {
	for _, m := range acked {
		if m.sends != 1 || now.Before(m.out) || now.After(m.at) {
			return
		}
	}
	if len(acked) == 0 {
		return
	}
	d.slow = 0
	took := now.Sub(acked[len(acked)-1].out)
	if d.ackTime == 0 {
		d.ackTime, d.ackDev = took, took/8
		return
	}
	d.ackDev += ((took - d.ackTime).Abs() - d.ackDev) / 4
	d.ackTime += (took - d.ackTime) / 8
}

// resendWait is how long the frame of m, going out, waits before it goes
// out again.
//
// The first wait is the time acknowledgements take plus four times its
// deviation, which leaves all but the slowest acknowledgements of a steady
// peer inside it, and ResendInterval where that is less or nothing was
// measured. The frame's next waits are the first doubled once for each time
// it went out (tries). The first waits are doubled as well, once for each
// time the first wait of a frame, or any wait of the first unacknowledged
// one, set at the doubling in force, ended with the peer heard and nothing
// measured since (slow, pump): while every frame goes out twice no
// acknowledgement is measured, and the doubling is what takes the wait to
// the time a slow peer, or a slower path, needs. A frame's wait is the
// first doubled by the more of the two. No wait is longer than sixteen
// ResendIntervals.
//
// A frame that went out for a position of the peer's (take) waits by
// ResendInterval alone, doubling: the peer showed that it opens what was
// sealed later, so the frame is missing there, and the time the peer takes
// to acknowledge what it has says nothing of when to send it again.
func (d *Delivery) resendWait(m *deliveryMessage) time.Duration {
	longest := d.wait(deliveryBackoffCap)
	if m.passed {
		return d.wait(m.tries)
	}
	// The deviation is compared before it is multiplied: neither value has
	// a bound of its own.
	if d.ackDev > (longest-d.ackTime)/4 {
		return longest
	}
	first := max(d.opts.ResendInterval, d.ackTime+4*d.ackDev)
	shift := min(max(m.tries, d.slow), deliveryBackoffCap)
	if first > longest>>shift {
		return longest
	}
	return first << shift
}

// stallGrace is how long a report that Tick found overdue is put off each
// time: sixteen ResendIntervals, the longest a frame waits before it is
// sent again, and no more than StallAfter.
func (d *Delivery) stallGrace() time.Duration {
	return min(d.wait(deliveryBackoffCap), d.opts.StallAfter)
}

// report sets the output's Stalled when messages wait and StallAfter has
// passed with none acknowledged, and starts the next StallAfter. Tick alone
// calls it. A Receive that made the report would make it from the first
// frame an application passes after a pause of its own process, with the
// acknowledgements that arrived meanwhile still queued behind that frame;
// read first, they move stallAt (take), and the Tick after them has nothing
// to report.
//
// A report found more than ResendInterval overdue is not made at that Tick.
// Wake had reported its time, so the application did not call Tick when
// that time came: its process was stopped, or it was busy, and frames of the
// peer's may wait in its queue with the acknowledgements that end the stall.
// The report gets stallGrace from this moment: an acknowledgement read
// meanwhile starts StallAfter over (take). Without one, a Tick that comes no
// more than ResendInterval after the end of the grace makes the report, and
// a later one puts it off again, the process having stopped again or being
// as busy as before. The times a report is put off by add up to StallAfter
// at the most (stallOff): the Tick that finds it due after that makes it,
// however late that Tick is. So an application whose process stops a second
// time with part of its queue unread is told of no stall that the rest of
// the queue ends, and one that calls Tick late every time is told of every
// stall all the same.
func (d *Delivery) report(now time.Time, out *DeliveryOutput) {
	if len(d.queue) == 0 || now.Before(d.stallAt) {
		return
	}
	if grace := min(d.stallGrace(), d.opts.StallAfter-d.stallOff); grace > 0 && now.Sub(d.stallAt) > d.opts.ResendInterval {
		d.stallAt, d.stallOff = now.Add(grace), d.stallOff+grace
		return
	}
	out.Stalled = DeliveryUnacknowledged
	if !d.up {
		out.Stalled = DeliveryNoChannel
	}
	d.stallAt, d.stallOff = now.Add(d.opts.StallAfter), 0
}

// pump seals and sends what is due.
func (d *Delivery) pump(now time.Time, out *DeliveryOutput) {
	if !d.up {
		return
	}
	d.blocked = d.owed
	inFlight := false
	for i := 0; i < len(d.queue) && i < d.inFlight; i++ {
		m := d.queue[i]
		if m.frame != nil && now.Before(m.at) {
			inFlight = true
			continue
		}
		// The first wait of a frame ended, or any wait of the first
		// unacknowledged one, and a record of the peer's opened since the
		// frame went out: the peer is there, and its acknowledgements may
		// take longer than the waits allow. The first waits double from
		// here on until an acknowledgement is measured (resendWait). Only a
		// wait that was set at the doubling in force counts (level), so the
		// frames of one burst, whose waits end together, double the first
		// waits once and not once each. A frame that take made due, for a
		// position or after a silence, counts no sendings and doubles
		// nothing, and neither does a wait that ended with nothing heard, as
		// in a cut.
		if m.frame != nil && (m.tries == 1 || (i == 0 && m.tries > 1)) && !m.passed && m.level == d.slow && d.openedAt.After(m.out) && d.slow < deliveryBackoffCap {
			d.slow++
		}
		// A frame the numbering has left the replay window behind may never
		// open: the message gets a new number.
		if m.frame == nil || d.next-m.seq > d.window {
			if d.distance() >= d.maxSkip/4*3 {
				d.blocked = true
			} else if frame := d.seal(out, deliveryData, m.id, *m.data); frame != nil {
				m.frame, m.seq, m.since, m.passed = frame, d.lastSeq, d.next, false
				// Sealed for the stream received, or for none while none
				// is received: the mark is read when a stream that was
				// received ends, and taking a stream clears it (take).
				m.sealed = true
			}
		}
		if m.frame == nil {
			continue
		}
		inFlight = true
		out.Send = append(out.Send, bytes.Clone(m.frame))
		m.out, m.last, m.at, m.level = now, d.next, now.Add(d.resendWait(m)), d.slow
		m.tries++
		m.sends++
	}
	ack := !d.ackAt.IsZero() && !now.Before(d.ackAt)
	tell := !d.tellAt.IsZero() && !now.Before(d.tellAt)
	if ack || tell {
		// The answer to a frame sealed for another stream is sealed under
		// 7/8 of MaxSkip. An acknowledgement that is due answers a frame
		// which opened for the first time (wantAck), and is sealed under
		// MaxSkip.
		limit := d.maxSkip / 8 * 7
		if ack {
			limit = d.maxSkip
		}
		if !d.acknowledge(limit, out) {
			d.blocked, d.owed = true, true
		}
		if ack {
			d.ackAt = time.Time{}
		}
		if tell {
			d.tellAt = time.Time{}
		}
	}
	if !d.repeatAt.IsZero() && !now.Before(d.repeatAt) {
		// The answer to a frame refused as a replay or as too old. The
		// refusal authenticates nothing, so the answer uses a number only
		// when the last frame cannot give it, and MaxSkip/8 of them at the
		// most until a message moves (heard).
		switch {
		case d.resendable() && d.lastSeq < d.peerNext:
			// The peer has opened the last frame.
		case d.resendable() && !d.stale:
			d.sendLast(out)
		case d.unopened < d.maxSkip/8 && d.distance() < d.maxSkip/8*7:
			if frame := d.seal(out, deliveryAck, 0, nil); frame != nil {
				out.Send = append(out.Send, bytes.Clone(frame))
				d.unopened++
			}
		case d.resendable():
			// No number is left for this answer, or the distance allows
			// none. The last frame is out of date in a position at the
			// most, or an acknowledgement is due that goes out by itself:
			// sent again it uses no number, and it carries the
			// acknowledgement that a sender whose frame was refused may be
			// waiting for.
			d.sendLast(out)
		}
		d.repeatAt, d.repeatAfter = time.Time{}, now.Add(d.wait(d.repeats))
		d.repeats++
	}
	// With nothing sealed and unacknowledged and no acknowledgement due,
	// nothing draws the peer's position, and the Link's own records raise
	// the distance: the Delivery asks.
	asking := !d.blocked && !inFlight && d.ackAt.IsZero() && d.distance() >= d.maxSkip/2
	switch {
	case !d.blocked && !asking:
		d.nudgeAt, d.nudges = time.Time{}, 0
	case !d.blocked && d.nudges > deliveryBackoffCap:
		// Asked often enough. A record of the peer's that opens starts it
		// again (take).
		d.nudgeAt = time.Time{}
	case d.nudgeAt.IsZero():
		d.nudgeAt = now.Add(d.opts.ResendInterval)
	case !now.Before(d.nudgeAt):
		if d.resendable() && ((d.lastAsks && d.lastSeq >= d.peerNext) || d.distance() >= d.maxSkip/8*7) {
			// The last frame sealed goes out again, which uses no number:
			// opened for the first time it moves the peer forward, and a
			// message or a marked frame draws the peer's position.
			d.sendLast(out)
		} else {
			// The peer has reported the last frame, or does not answer it,
			// or it is too old to open, or there is none: a new one draws
			// the peer's position.
			d.acknowledge(d.maxSkip/8*7, out)
		}
		d.nudges++
		d.nudgeAt = now.Add(d.wait(d.nudges))
	}
	if d.resynced {
		// A seal of this call started the accounting over (seal): the
		// frames sealed before it are dropped, and the message whose frame
		// was not sent has none. They are sealed again now, in the new
		// numbering, and not when their waits would have ended.
		d.resynced = false
		d.pump(now, out)
	}
}
