// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Errors that add context to another ake error must read sentinel first, with
// the package prefix once and at the head of the message.
func TestWrappedErrorsCarryOnePrefixAtTheHead(t *testing.T) {
	f := newProtocolFixture(t)
	lowOrder := f.a.Public()
	copy(lowOrder[ed25519PublicOffset:x25519PublicOffset], lowOrderEd25519[0][:])

	_, wrongBundleIdentity := NewBundle(f.a, f.spk)
	_, wrongOTKIdentity := f.a.NewOneTimePreKeys(f.spk, 1)
	_, lowOrderExpected := f.bundle.Verify(VerifyOptions{
		Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: lowOrder,
		Now: f.now, MaxAge: 1,
	})
	session, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "error-text"})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	_, lowOrderInitiator := Accept(context.Background(), f.b, f.spk, f.store, msg, AcceptOptions{
		ExpectedInitiatorID: "alice", ExpectedIdentity: lowOrder, ExpectedAppInfo: "error-text",
	})

	for _, tc := range []struct {
		name     string
		err      error
		sentinel error
		detail   string
	}{
		{"NewBundle with another identity", wrongBundleIdentity, ErrUsage, "bundle self-check failed: signed prekey does not belong to identity"},
		{"NewOneTimePreKeys with another identity", wrongOTKIdentity, ErrUsage, "signed prekey does not belong to identity"},
		{"Verify with a low-order expected identity", lowOrderExpected, ErrUsage, "expected identity is not a valid identity key"},
		{"Accept with a low-order expected identity", lowOrderInitiator, ErrUsage, "expected initiator identity is not a valid identity key"},
	} {
		if !errors.Is(tc.err, tc.sentinel) {
			t.Errorf("%s = %v, want %v", tc.name, tc.err, tc.sentinel)
			continue
		}
		text := tc.err.Error()
		if !strings.HasPrefix(text, tc.sentinel.Error()) {
			t.Errorf("%s: %q does not start with its sentinel %q", tc.name, text, tc.sentinel)
		}
		if strings.Count(text, "ake:") != 1 {
			t.Errorf("%s: %q carries the package prefix %d times, want once", tc.name, text, strings.Count(text, "ake:"))
		}
		if !strings.HasSuffix(text, tc.detail) {
			t.Errorf("%s: %q does not end with its context %q", tc.name, text, tc.detail)
		}
	}
}

// Every error text this package and the prekey package build has one of two
// shapes, wherever it is built. An error that adds context to an error of
// the package reads sentinel first: its format is "%w: " and the context,
// and the wrapped value is a sentinel or an error on its way up, so the
// package prefix stands once, at the head. Every other text starts with the
// package prefix itself, and when it wraps an error from outside the
// package it does so last. A text that puts context before a sentinel, or
// that carries no prefix, fails here in whichever function it is written.
func TestEveryErrorTextReadsSentinelOrPrefixFirst(t *testing.T) {
	isSentinel := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.Ident:
			return strings.HasPrefix(e.Name, "Err")
		case *ast.SelectorExpr:
			qualifier, ok := e.X.(*ast.Ident)
			return ok && qualifier.Name == "ake" && strings.HasPrefix(e.Sel.Name, "Err")
		}
		return false
	}
	isCall := func(call *ast.CallExpr, pkg, name string) bool {
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != name {
			return false
		}
		qualifier, ok := selector.X.(*ast.Ident)
		return ok && qualifier.Name == pkg
	}
	checked := 0
	for dir, prefix := range map[string]string{".": "ake: ", "prekey": "ake/prekey: "} {
		fset := token.NewFileSet()
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range files {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) == 0 || (!isCall(call, "fmt", "Errorf") && !isCall(call, "errors", "New")) {
					return true
				}
				at := fset.Position(call.Pos())
				literal, ok := call.Args[0].(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Errorf("%s: the error text is not a string literal, so its shape cannot be held", at)
					return true
				}
				text, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				checked++
				wraps := strings.Count(text, "%w")
				switch {
				case strings.HasPrefix(text, "%w: "):
					if wraps != 1 || strings.Contains(text, "ake:") || strings.Contains(text, "ake/prekey:") {
						t.Errorf("%s: %q wraps more than its sentinel or repeats the package prefix", at, text)
					}
					if _, onItsWayUp := call.Args[1].(*ast.Ident); !isSentinel(call.Args[1]) && !onItsWayUp {
						t.Errorf("%s: %q does not begin with a sentinel or an error being returned", at, text)
					}
				case strings.HasPrefix(text, prefix):
					if wraps > 1 || (wraps == 1 && !strings.HasSuffix(text, ": %w")) {
						t.Errorf("%s: %q does not wrap its cause last", at, text)
					}
					if wraps == 1 && isSentinel(call.Args[len(call.Args)-1]) {
						t.Errorf("%s: %q puts context before a sentinel of the package; write the sentinel first, as \"%%w: context\"", at, text)
					}
				default:
					t.Errorf("%s: %q begins neither with its sentinel (\"%%w: \") nor with the package prefix %q", at, text, prefix)
				}
				return true
			})
		}
	}
	if checked < 100 {
		t.Fatalf("only %d error texts were found: the search does not read the packages", checked)
	}
}

// The identity a caller expects is its own trust decision. One that is not a
// usable identity key, including the zero value of a forgotten field, is
// caller misuse on both sides of the handshake. It is never reported as
// ErrInvalidKey, which for these calls means the peer's record or message
// carries a bad key.
func TestUnusableExpectedIdentityIsUsage(t *testing.T) {
	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, expected := range map[string]PublicIdentity{
		"zero value": {},
		"low order": func() PublicIdentity {
			identity := f.a.Public()
			copy(identity[ed25519PublicOffset:x25519PublicOffset], lowOrderEd25519[0][:])
			return identity
		}(),
	} {
		_, verifyErr := f.bundle.Verify(VerifyOptions{
			Context: "test-spk-v1", ExpectedPartyID: "bob", ExpectedIdentity: expected,
			Now: f.now, MaxAge: 1,
		})
		opts := protocolAcceptOptions(f)
		opts.ExpectedIdentity = expected
		_, acceptErr := Accept(context.Background(), f.b, f.spk, f.store, msg, opts)
		for call, err := range map[string]error{"Bundle.Verify": verifyErr, "Accept": acceptErr} {
			if !errors.Is(err, ErrUsage) || errors.Is(err, ErrInvalidKey) || errors.Is(err, ErrKeyMismatch) {
				t.Errorf("%s with a %s expected identity = %v, want ErrUsage only", call, name, err)
			}
		}
	}
	if f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Fatal("a refused Accept consumed the one-time prekey")
	}
	// The message is still good for the caller who expects the right key.
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatalf("Accept with the right expected identity = %v", err)
	}
	pending.Zero()
}
