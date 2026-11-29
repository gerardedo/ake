// SPDX-License-Identifier: Apache-2.0

package record

import "math"

// maxAADField is the longest field ake.BuildAAD frames: it writes the
// length of each as a big-endian uint32.
const maxAADField = 1<<32 - 1

// The bytes each layer adds around the associated data it is given, each
// field after its 4-byte length: effectiveAAD the record's label and header
// before the caller's aad, NewDriver its label before DriverOptions.AAD,
// and NewLink its label before, and the options digest after, the AAD of
// its options.
const (
	channelAADFraming = 4 + len(aadLabel) + 4 + HeaderSize + 4
	driverAADFraming  = 4 + len(driverAADLabel) + 4
	linkAADFraming    = 4 + len(linkOptionsLabel) + 4 + 4 + len(LinkOptionsDigest{})
)

// recordAADBounds returns the longest associated data each layer takes,
// where an int holds at most maxInt. Channel.Seal and Channel.Open frame
// the caller's aad as one field of what the record is sealed under, which
// ake.BuildAAD refuses when the field is longer than maxAADField or the
// whole is longer than an int holds. A Driver seals every record with its
// framed AAD as that aad, and a Link builds its Driver with its framed AAD
// as the Driver's, so each bound is the one below it less what the layer
// adds: on a 64-bit platform 2^32 - 1, 2^32 - 29 and 2^32 - 115 bytes, and
// on a 32-bit one 2^31 - 44, 2^31 - 72 and 2^31 - 158.
func recordAADBounds(maxInt uint64) (channel, driver, link uint64) {
	channel = min(maxAADField, maxInt-uint64(channelAADFraming))
	driver = channel - uint64(driverAADFraming)
	return channel, driver, driver - uint64(linkAADFraming)
}

// maxChannelAAD, maxDriverAAD and maxLinkAAD are the bounds of
// recordAADBounds on this platform.
var maxChannelAAD, maxDriverAAD, maxLinkAAD = recordAADBounds(math.MaxInt)

// driverAADTooLong reports whether an AAD of n bytes is longer than
// maxDriverAAD, which NewDriver refuses without reading it.
func driverAADTooLong(n int) bool {
	return uint64(n) > maxDriverAAD
}

// linkAADTooLong reports whether an AAD of n bytes is longer than
// maxLinkAAD, which NewLink refuses without reading it.
func linkAADTooLong(n int) bool {
	return uint64(n) > maxLinkAAD
}
