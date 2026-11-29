// SPDX-License-Identifier: Apache-2.0

//go:build !goexperiment.jsonv2

package record

import "testing"

// jsonV2NullOnATag returns the words for what encoding/json/v2 does with
// the JSON value null read into a ChannelTag that holds a tag. This build
// has no such package to measure, so it returns what a build with
// GOEXPERIMENT=jsonv2, which Go 1.27 sets by default and Go 1.26 takes,
// measures and holds jsonV2NullRecorded to (json_null_v2_test.go).
func jsonV2NullOnATag(t *testing.T) string {
	t.Helper()
	return jsonV2NullRecorded
}
