// SPDX-License-Identifier: Apache-2.0

//go:build !goexperiment.jsonv2

package prekey

// jsonV2Marshal is nil in a build without GOEXPERIMENT=jsonv2, which has no
// encoding/json/v2; json_nil_forms_jsonv2_test.go and
// json_nil_forms_jsonv2_go126_test.go define it in a build with it.
var jsonV2Marshal func(any) ([]byte, error)
