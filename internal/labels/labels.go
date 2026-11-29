// SPDX-License-Identifier: Apache-2.0

// Package labels holds domain-separation labels shared by packages in this
// module. They are protocol constants, not public extension points.
package labels

// RecordRootExport is the consume-once export used by the built-in record
// layer. Reusable and unconfirmed session exports reserve this value.
const RecordRootExport = "ake-record-root-v1"
