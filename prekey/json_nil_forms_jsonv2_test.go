// SPDX-License-Identifier: Apache-2.0

//go:build go1.27 && goexperiment.jsonv2

package prekey

import jsonv2 "encoding/json/v2"

// jsonV2Marshal is the Marshal of encoding/json/v2, which Go 1.27 builds
// with GOEXPERIMENT=jsonv2 by default, for the test of
// json_nil_forms_test.go. json_nil_forms_jsonv2_go126_test.go defines it
// for a release before Go 1.27 built with the experiment.
var jsonV2Marshal = func(value any) ([]byte, error) { return jsonv2.Marshal(value) }
