// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2 && !go1.27

package prekey

import jsonv2 "encoding/json/v2"

// jsonV2Marshal is the Marshal of encoding/json/v2 in a build of a release
// before Go 1.27 with GOEXPERIMENT=jsonv2, for the test of
// json_nil_forms_test.go; json_nil_forms_jsonv2_test.go defines it for Go
// 1.27.
var jsonV2Marshal = func(value any) ([]byte, error) { return jsonv2.Marshal(value) }
