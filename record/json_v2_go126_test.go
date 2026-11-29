// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2 && !go1.27

package record

import jsonv2 "encoding/json/v2"

// jsonV2Marshal and jsonV2Unmarshal are encoding/json/v2 in a build of a
// release before Go 1.27 with GOEXPERIMENT=jsonv2, for the tests of
// json_null_v2_test.go and json_output_v2_test.go; json_v2_test.go defines
// them for Go 1.27.
var (
	jsonV2Marshal   = func(value any) ([]byte, error) { return jsonv2.Marshal(value) }
	jsonV2Unmarshal = func(data []byte, value any) error { return jsonv2.Unmarshal(data, value) }
)
