// SPDX-License-Identifier: Apache-2.0

//go:build !goexperiment.jsonv2

package ake_test

// jsonV2Experiment reports whether this build has GOEXPERIMENT=jsonv2, and
// jsonV2Codecs holds encoding/json/v2 where it does: this build has neither.
const jsonV2Experiment = false

var jsonV2Codecs []jsonCodec
