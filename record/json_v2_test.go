// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && goexperiment.jsonv2

package record

import jsonv2 "encoding/json/v2"

// jsonV2Marshal and jsonV2Unmarshal are encoding/json/v2 on Go 1.27, for
// the tests of json_null_v2_test.go and json_output_v2_test.go;
// json_v2_go126_test.go defines them for a release before Go 1.27 with
// GOEXPERIMENT=jsonv2.
var (
	jsonV2Marshal   = func(value any) ([]byte, error) { return jsonv2.Marshal(value) }
	jsonV2Unmarshal = func(data []byte, value any) error { return jsonv2.Unmarshal(data, value) }
)
