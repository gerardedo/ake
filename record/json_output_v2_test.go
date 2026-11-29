// SPDX-License-Identifier: Apache-2.0

//go:build goexperiment.jsonv2

// This file builds on Go 1.27, which sets GOEXPERIMENT=jsonv2 by default.
// It reaches encoding/json/v2 through jsonV2Marshal and jsonV2Unmarshal,
// which json_v2_test.go defines for Go 1.27.

package record

import (
	"reflect"
	"strings"
	"testing"
)

// What the documentation of LinkOutput and DriverOutput says of
// encoding/json/v2 is what that package does: it refuses to encode an
// output with Dropped set, and reads each nil slice of an output without it
// back as an empty slice, so the output read back is not the one written.
func TestJSONV2RefusesADroppedOutputAndReadsNilSlicesBackEmpty(t *testing.T) {
	for _, c := range []struct {
		doc     string
		dropped any
		plain   any
		back    func() any
		slices  []string
	}{
		{
			doc:     "encoding/json/v2 refuses to encode an output with Dropped set, and reads a nil Plaintext, Send, SendHandshake or Events of one without it back as an empty slice, so the output it reads back is not reflect.DeepEqual to the one it wrote.",
			dropped: LinkOutput{Dropped: ErrNoChannel},
			plain:   LinkOutput{},
			back:    func() any { return new(LinkOutput) },
			slices:  []string{"Plaintext", "Send", "SendHandshake", "Events"},
		},
		{
			doc:     "encoding/json/v2 refuses to encode an output with Dropped set, and reads a nil Plaintext or Send of one without it back as an empty slice, so the output it reads back is not reflect.DeepEqual to the one it wrote.",
			dropped: DriverOutput{Dropped: ErrDriverRecord},
			plain:   DriverOutput{},
			back:    func() any { return new(DriverOutput) },
			slices:  []string{"Plaintext", "Send"},
		},
	} {
		name := reflect.TypeOf(c.plain).Name()
		if _, err := jsonV2Marshal(c.dropped); err == nil {
			t.Errorf("encoding/json/v2 encodes a %s with Dropped set", name)
		}
		raw, err := jsonV2Marshal(c.plain)
		if err != nil {
			t.Fatalf("encoding/json/v2 refuses a %s without Dropped: %v", name, err)
		}
		back := c.back()
		if err := jsonV2Unmarshal(raw, back); err != nil {
			t.Fatalf("encoding/json/v2 does not read back the %s it wrote, %s: %v", name, raw, err)
		}
		value := reflect.ValueOf(back).Elem()
		var empty []string
		for i := range value.NumField() {
			field := value.Field(i)
			if value.Type().Field(i).IsExported() && field.Kind() == reflect.Slice && !field.IsNil() && field.Len() == 0 {
				empty = append(empty, value.Type().Field(i).Name)
			}
		}
		if !reflect.DeepEqual(empty, c.slices) {
			t.Errorf("encoding/json/v2 reads the nil slices of a %s back as empty ones in %v; the documentation names %v", name, empty, c.slices)
		}
		if reflect.DeepEqual(value.Interface(), c.plain) {
			t.Errorf("the %s encoding/json/v2 reads back is reflect.DeepEqual to the one it wrote", name)
		}
		if doc := foldDocument(t, map[string]string{"LinkOutput": "link.go", "DriverOutput": "driver.go"}[name]); !strings.Contains(doc, c.doc) {
			t.Errorf("the documentation of %s does not say: %s", name, c.doc)
		}
	}
}
