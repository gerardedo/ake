// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2 && !go1.27

package ake_test

import jsonv2 "encoding/json/v2"

// jsonV2 is encoding/json/v2 in a build of a release before Go 1.27 with
// GOEXPERIMENT=jsonv2, for the tests of json_experiment_test.go; for Go
// 1.27 text_form_jsonv2_test.go defines it.
var jsonV2 = jsonCodec{
	name:      "encoding/json/v2",
	marshal:   func(value any) ([]byte, error) { return jsonv2.Marshal(value) },
	unmarshal: func(data []byte, value any) error { return jsonv2.Unmarshal(data, value) },
}
