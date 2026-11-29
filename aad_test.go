// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"errors"
	"testing"
)

func TestBuildAADInjective(t *testing.T) {
	t.Parallel()
	// Field-boundary shifts must produce different AAD.
	a, err := BuildAAD([]byte("ab"), []byte("c"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := BuildAAD([]byte("a"), []byte("bc"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("field boundary ambiguity")
	}
	one, err := BuildAAD([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	oneAndNil, err := BuildAAD([]byte("a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one, oneAndNil) {
		t.Fatal("arity ambiguity")
	}
	x1, err := BuildAAD([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	x2, err := BuildAAD([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x1, x2) {
		t.Fatal("not deterministic")
	}
}

func TestBuildAADMatchesBoundedInternalFraming(t *testing.T) {
	t.Parallel()
	fields := [][]byte{[]byte("ab"), nil, []byte("c")}
	got, err := BuildAAD(fields...)
	if err != nil {
		t.Fatal(err)
	}
	if want := buildAAD(fields...); !bytes.Equal(got, want) {
		t.Fatalf("BuildAAD = %x, want %x", got, want)
	}
}

func TestCheckedAADSizeRejectsUnrepresentableLengths(t *testing.T) {
	t.Parallel()
	if maxAADFieldLength != 1<<32-1 {
		t.Fatalf("maximum field length = %d, want 2^32-1", maxAADFieldLength)
	}
	if _, err := buildAADChecked([][]byte{make([]byte, 5)}, 4, 100); !errors.Is(err, ErrUsage) {
		t.Fatalf("oversized field: want ErrUsage, got %v", err)
	}
	if _, err := buildAADChecked([][]byte{nil, []byte{1}}, 4, 8); !errors.Is(err, ErrUsage) {
		t.Fatalf("oversized encoding: want ErrUsage, got %v", err)
	}
	if got, err := buildAADChecked([][]byte{make([]byte, 4)}, 4, 8); err != nil || len(got) != 8 {
		t.Fatalf("exact limits: len=%d err=%v, want 8, nil", len(got), err)
	}
}
