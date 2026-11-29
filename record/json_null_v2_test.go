// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2

// This file builds on Go 1.27, which sets GOEXPERIMENT=jsonv2 by default.
// It reaches encoding/json/v2 through jsonV2Marshal and jsonV2Unmarshal,
// which json_v2_test.go defines for Go 1.27.

package record

import "testing"

// jsonV2NullOnATag returns the words for what encoding/json/v2 does with
// the JSON value null read into a ChannelTag that holds a tag: measured
// here, in a build that has that package.
func jsonV2NullOnATag(t *testing.T) string {
	t.Helper()
	tag := goldenStatus().Tag
	if err := jsonV2Unmarshal([]byte("null"), &tag); err != nil {
		t.Fatalf("encoding/json/v2 refuses null for a tag: %v", err)
	}
	switch tag {
	case ChannelTag{}:
		return "sets it to the zero tag"
	case goldenStatus().Tag:
		return "leaves it unchanged too"
	}
	return "sets it to another tag"
}

// What the build without encoding/json/v2 takes on trust
// (jsonV2NullRecorded) is what that package does.
func TestJSONV2NullOnATagIsWhatTheOtherBuildRecords(t *testing.T) {
	if got := jsonV2NullOnATag(t); got != jsonV2NullRecorded {
		t.Fatalf("encoding/json/v2 %s for null; the build without that package records %q", got, jsonV2NullRecorded)
	}
}
