// SPDX-License-Identifier: Apache-2.0

// Package reference is an executable integration example for ake. It is not a
// production service, distributed store, or group protocol.
//
// Party demonstrates the full strict-v1 lifecycle through prekey.Manager and
// an in-memory backend: publish a signed bundle and separate signed hybrid OTK
// records; require an explicitly trusted identity; initiate strict 4DH;
// atomically consume and tombstone the selected private OTK; confirm with the
// first ciphertext; replenish inventory; and rotate the signed-prekey epoch,
// keeping one in-flight grace key until the caller retires it on its own
// schedule (DropPreviousSignedPreKey).
//
// Example_recordChannel uses the exported synchronous record-channel helpers
// to carry a confirmed Session into record.Channel, demonstrate reordered
// delivery, replay rejection, staged rekey, and then rebuild process-lifetime
// channels after Party.Restart restores the managed prekey state. Real
// applications transport the same handshake messages themselves.
//
// Example_driverLink does the same with record.Driver, which runs the rekey
// procedure for the application. DriverLink joins two parties' Drivers by an
// in-process link that can lose records and marks each handshake as a rekey
// or as a new channel; its Advance method is the loop a deployment writes
// around a Driver.
//
// In-band rekeys take their input from an exchange of a signed offer and a
// signed answer that travel beside the channel's records, not from a
// handshake, and run where a channel has an in-band signer.
// RekeyRecordChannelsInband runs one, step by step, between channels from
// EstablishInbandRecordChannels, which have their parties' identities as
// signers; DriverLinkOptions.Inband has DriverLink's Drivers run them by
// themselves, on their schedule, with no change to the loop, and
// LinkPairOptions.Inband does the same for LinkPair's Links, which NewLinkPair
// gives no signer.
//
// Delivery is acknowledged delivery over one record.Link, which a Link
// leaves to the application: messages passed to Send are handed to the
// peer's application in the order sent, across loss, duplication,
// reordering, cuts of the path, rekeys and the replacement of the channel.
// While both ends keep their Delivery, every message is handed over once.
// A Delivery has no stored form and lives as long as its process: when an
// end makes a new one, a message is handed over at least once, with
// duplicates only among those the other end's output counts as
// Unconfirmed, and what the lost Delivery had taken and not handed on is
// gone with it; when both ends make a new one at the same instant, no
// message is handed over twice, since what the lost Deliveries held is
// gone, and an output says anything only where a late frame of a lost
// Delivery is the first a new one opens. Like a Link it does no I/O and
// reads no clock; over a Link with a signer, the Link's own exception
// reaches it through the Link's calls: the context the Link gives its
// signer ends at most a RekeyTimeout of real time after the Link's Driver
// made it, when it began the step that signs, inside that call, which
// bounds a signer that heeds its context and no other. The
// application passes it the
// frames of the record path and the time in place of Link.Receive and
// Link.Tick, goes on running the handshakes and everything else of the
// Link itself, and makes one call on the Delivery at a time; its calls on
// the Link may come from other goroutines, since a Delivery takes each
// frame's position from Link.SealNumbered and LinkOutput.OpenedAt. Its
// documentation states each decision with its reason: the
// message numbers and the cumulative acknowledgement inside the sealed
// plaintext, the position each frame reports so that a sender knows how
// far ahead of the peer its numbering is, the acknowledgements that wait
// and ride on messages, and the message sealed again once its frame is
// more than a replay window behind. It lays out the 61-byte header of a
// frame field by field, states the rate (16 unacknowledged messages at a
// time; 112 to 113 messages a second measured on a path that loses nothing
// and delays by 10 to 50 ms) and outlines what a stored form would have to
// hold. A Delivery never rekeys and never asks for a new channel;
// it reports a stall, at which an application waits: a path that is cut
// needs nothing, and waiting through it costs no handshake.
// DeliveryUnacknowledged states when Link.Probe is worth its price, and the
// test by which an application that probes tells a channel that needs
// Link.Rebuild from a path that is cut. Every frame names the stream of the
// Delivery that sealed it, so an end whose peer made a new Delivery starts
// over for that one and says so in its output (PeerRestarted, with
// Unconfirmed, the count of its own messages that may be handed over a
// second time: the first that many of its unacknowledged ones, in the order
// sent). This package cannot be imported from outside the module, so
// Delivery is there to be read and ported. A port takes delivery.go and two
// things from outside it: readSystemRandom (random.go), with which each new
// Delivery draws its stream identifier from crypto/rand.Reader as the
// package found it when it was initialised, and Delivery's Format method
// with the writeName it calls (text.go), with which fmt prints a Delivery
// as its name alone. A port without the second prints, with fmt, the fields
// of a Delivery, its stream identifiers, counters and timers among them,
// though not its messages. Example_delivery runs two ends over a path that
// loses every third frame, on a channel that LinkPair, the reference for an
// application built on record.Link, brought up.
//
// Further examples show the correct reaction to each error a deployer must
// handle: Example_duplicateDelivery, Example_oneTimeKeySpent and
// Example_keyMismatch for the handshake; Example_sessionExports for Session
// exports and bindings; Example_recordDeliveryErrors and
// Example_recordRekeyState for record channels; and Example_graceActive for a
// busy prekey manager. They illustrate the decisions, not a production policy.
//
// Directory is deliberately untrusted for authenticity. It reserves public OTK
// records atomically, but has no authentication, fairness, rate limiting,
// durable storage, rollback protection, or multi-replica semantics. The Party
// backend's in-memory tombstones illustrate the OneTimePreKeyStore contract but do
// not survive a real process restart. Party.Restart deliberately keeps the same
// in-memory backend alive to stand in for durable storage, so tombstones
// surviving Restart show what a durable adapter must preserve, not that this
// backend preserves it. A real receiver must implement the compare,
// private-record removal, and non-expiring tombstone as one durable transaction.
// The illustrative backend implements prekey.Backend's atomic state machine,
// but has no durable reservation cutoff, crash reconciliation, replication, or
// rollback protection.
//
// Cluster and the group-key helpers illustrate how pairwise ake channels might
// carry control messages. They are intentionally not consensus, Byzantine
// fault tolerance, a secure group-messaging protocol, or production recovery.
// Their documented trust and nonce limitations remain part of the example.
package reference
