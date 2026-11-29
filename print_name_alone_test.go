// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// nameAloneVerbs are the verbs a value is printed with to look for its
// secrets. %s, %q and %t do not apply to a pointer: for each, fmt prints
// the value the pointer points to in place of the address.
var nameAloneVerbs = []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d", "%t"}

// checkNameAlone prints value with every verb of nameAloneVerbs, by itself,
// as the element of a slice, as the value of a map and as an exported field
// of a struct. By itself it must print as shown and nothing else; in every
// shape it must show shown and no eight bytes in a row of any secret, in any
// form fmt writes bytes in. In the shapes of hiddenShapes, where fmt calls
// no Format and prints the fields of the value itself, it must show no
// eight bytes in a row of any secret either.
func checkNameAlone[T any](t *testing.T, shown string, value *T, secrets map[string][]byte) {
	t.Helper()
	for name, secret := range secrets {
		if len(secret) < 8 || bytes.Equal(secret, make([]byte, len(secret))) {
			t.Fatalf("%s: the secret %s is not live, so the test would show nothing", shown, name)
		}
	}
	for _, verb := range nameAloneVerbs {
		if got := fmt.Sprintf(verb, value); got != shown {
			t.Errorf("%s of %T printed %q, want %q", verb, value, got, shown)
		}
		for _, shape := range []any{
			value, []any{value}, map[string]any{"held": value}, struct{ Held any }{value},
		} {
			printed := fmt.Sprintf(verb, shape)
			if !strings.Contains(printed, shown) {
				t.Errorf("%s of %T printed %q, which does not show %q", verb, shape, printed, shown)
			}
			if name := printedSecret(printed, secrets); name != "" {
				t.Errorf("%s of %T with a %s shows its %s", verb, shape, shown, name)
			}
		}
		for _, shape := range hiddenShapes(value) {
			if name := printedSecret(fmt.Sprintf(verb, shape), secrets); name != "" {
				t.Errorf("%s of %T, a %s in a field that is not exported, shows its %s", verb, shape, shown, name)
			}
		}
	}
}

// hiddenShapes returns value held in a field that is not exported of a
// caller's struct, where fmt calls no method of it: by pointer, two levels
// down in a struct within the struct, each of the two also behind a
// pointer, in a field of interface type, and as a copy of the value itself.
// With a verb that does not apply to a pointer, such as %s, %q or %t, fmt
// follows that pointer once and prints the fields of the value; with
// another verb it prints the address. Held as a copy, the pointer that fmt
// follows is the first one inside the value, so its secrets must sit a
// second pointer deep.
func hiddenShapes[T any](value *T) []any {
	direct := struct{ held *T }{held: value}
	var nested struct{ outer struct{ held *T } }
	nested.outer.held = value
	copied := struct{ held T }{held: *value}
	return []any{direct, &direct, nested, &nested, struct{ held any }{held: value}, copied, &copied}
}

// printedSecret returns the name of a secret of which printed shows eight
// bytes in a row, as raw bytes, hexadecimal in either case, decimal numbers,
// Go syntax or a quoted string, and "" when it shows none.
func printedSecret(printed string, secrets map[string][]byte) string {
	for name, secret := range secrets {
		for i := 0; i+8 <= len(secret); i++ {
			window := secret[i : i+8]
			for _, form := range []string{
				string(window),
				hex.EncodeToString(window),
				strings.ToUpper(hex.EncodeToString(window)),
				strings.Trim(fmt.Sprint(window), "[]"),
				strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", window), "[]byte{"), "}"),
				strings.Trim(fmt.Sprintf("%q", window), `"`),
			} {
				if strings.Contains(printed, form) {
					return name
				}
			}
		}
	}
	return ""
}

// printWhileUsed prints every value of shown, a map from what each prints
// as to the value, with every verb while another goroutine calls use over
// and over, and requires each to print as its name every time.
func printWhileUsed(t *testing.T, use func(), shown map[string]any) {
	t.Helper()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				use()
			}
		}
	}()
	for range 200 {
		for want, value := range shown {
			for _, verb := range nameAloneVerbs {
				if got := fmt.Sprintf(verb, value); got != want {
					t.Errorf("%s of %T printed %q while in use, want %q", verb, value, got, want)
				}
			}
		}
	}
	close(stop)
	wg.Wait()
}

// sessionSecrets returns copies of the keys a Session holds. Its binding is
// a public value and not among them.
func sessionSecrets(s *Session) map[string][]byte {
	return map[string][]byte{
		"session secret": bytes.Clone(s.state.keys.secret),
		"sending key":    bytes.Clone(s.state.keys.send),
		"receiving key":  bytes.Clone(s.state.keys.recv),
	}
}

// fmt prints each type of this package that holds a private key, or a key
// derived from one, as its name and nothing else, with every verb, also in
// a slice, a map and a struct: an Identity, a SignedPreKeyPair, a
// OneTimePreKeyPair, a PendingSession and a Session, each after real use,
// show no byte of any secret they hold, and neither does a caller's struct
// that holds one in a field that is not exported, by pointer or two levels
// down, where fmt prints the fields in place of the name: each keeps its
// secrets behind a pointer, which fmt prints as an address. Printing them
// while another goroutine uses them reads nothing of their state, which the
// race detector checks. A nil one prints as "<nil>".
func TestFmtPrintsAKeyHolderAsItsNameAlone(t *testing.T) {
	f := newProtocolFixture(t)
	spare, err := f.b.NewOneTimePreKeys(f.spk, 1)
	if err != nil {
		t.Fatal(err)
	}
	otk := spare[0]
	t.Cleanup(otk.Zero)
	_ = otk.Public()

	initiator, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(initiator.Zero)
	pending, err := Accept(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pending.Zero)
	nonce, ciphertext, err := initiator.Seal([]byte("first"), nil)
	if err != nil {
		t.Fatal(err)
	}
	checkNameAlone(t, "PendingSession(…)", pending, sessionSecrets(pending.state.s))
	responder, _, err := pending.Open(nonce, ciphertext, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(responder.Zero)
	nonce, ciphertext, err = responder.Seal([]byte("reply"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := initiator.Open(nonce, ciphertext, nil); err != nil {
		t.Fatal(err)
	}

	seed, err := otk.state.kem.seed()
	if err != nil {
		t.Fatal(err)
	}
	checkNameAlone(t, "Identity(…)", f.a, map[string][]byte{"ML-DSA seed": bytes.Clone(f.a.state.mlDSASeed[:]), "Ed25519 seed": bytes.Clone(f.a.state.edSeed[:])})
	checkNameAlone(t, "Identity(…)", f.b, map[string][]byte{"ML-DSA seed": bytes.Clone(f.b.state.mlDSASeed[:]), "Ed25519 seed": bytes.Clone(f.b.state.edSeed[:])})
	checkNameAlone(t, "SignedPreKeyPair(…)", f.spk, map[string][]byte{"private scalar": bytes.Clone(f.spk.state.x25519Priv[:])})
	checkNameAlone(t, "OneTimePreKeyPair(…)", otk, map[string][]byte{
		"private scalar": bytes.Clone(otk.state.x25519Priv[:]), "ML-KEM seed": seed,
	})
	checkNameAlone(t, "Session(…)", initiator, sessionSecrets(initiator))
	checkNameAlone(t, "Session(…)", responder, sessionSecrets(responder))
	statementBackend := newMemoryStatementBackend()
	statementProvisioning, err := PrepareStatementKey(f.a, StatementKeyParams{Context: "test-statement-v1", Scope: "print"}, statementBackend)
	if err != nil {
		t.Fatal(err)
	}
	statementDecoded, err := parseStatementState(statementProvisioning.state.held.private, statementProvisioning.state.key)
	if err != nil {
		t.Fatal(err)
	}
	statementSecrets := map[string][]byte{
		"statement ML-DSA seed":    bytes.Clone(statementDecoded.mlSeed[:]),
		"statement Ed25519 seed":   bytes.Clone(statementDecoded.edSeed[:]),
		"statement evolving state": bytes.Clone(statementDecoded.evolving[:]),
		"statement randomizer":     bytes.Clone(statementDecoded.randomizer[:]),
	}
	statementDecoded.zero()
	checkNameAlone(t, "StatementProvisioning(…)", statementProvisioning, statementSecrets)
	statementSigner, err := statementProvisioning.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = statementSigner.Close() })
	checkNameAlone(t, "StatementSigner(…)", statementSigner, statementSecrets)

	for _, value := range []any{(*Identity)(nil), (*SignedPreKeyPair)(nil), (*OneTimePreKeyPair)(nil), (*PendingSession)(nil), (*Session)(nil), (*StatementProvisioning)(nil), (*StatementSigner)(nil)} {
		if got := fmt.Sprintf("%v", value); got != "<nil>" {
			t.Errorf("a nil %T printed %q, want <nil>", value, got)
		}
	}

	printWhileUsed(t, func() {
		if nonce, ciphertext, err := initiator.Seal([]byte("in use"), nil); err == nil {
			_, _ = responder.Open(nonce, ciphertext, nil)
		}
		_, _ = f.a.Private()
		_, _ = f.spk.Private()
		_, _, _ = otk.Private()
	}, map[string]any{
		"Identity(…)": f.a, "SignedPreKeyPair(…)": f.spk, "OneTimePreKeyPair(…)": otk, "Session(…)": initiator,
	})
	printWhileUsed(t, func() { _, _ = responder.Export("print-while-used-v1") }, map[string]any{"Session(…)": responder})
	printWhileUsed(t, func() { _ = statementSigner.Key() }, map[string]any{"StatementSigner(…)": statementSigner})
}

// checkRawInHiddenField prints value, a restore or stored form, in a field
// of a caller's struct and requires what doc.go and AGENTS.md state: in a
// field that is not exported, where fmt calls no method, each secret shows
// by value with every verb of nameAloneVerbs and by pointer with %s, %q
// and %t, for which fmt follows the pointer once; the other verbs print the
// pointer's address, and in an exported field the masks of X25519PrivateKey
// and MLKEMSeed hold, so no secret shows. Held by value and printed with %t,
// each byte shows as a value of its own, "%!t(uint8=90)", which
// printedSecret does not read as a run of bytes, so that one case is not
// checked.
func checkRawInHiddenField[T any](t *testing.T, value *T, secrets map[string][]byte) {
	t.Helper()
	byValue := struct{ held T }{held: *value}
	byPointer := struct{ held *T }{held: value}
	exported := struct{ Held T }{Held: *value}
	for _, verb := range nameAloneVerbs {
		followed := verb == "%s" || verb == "%q" || verb == "%t"
		for name, secret := range secrets {
			one := map[string][]byte{name: secret}
			if verb != "%t" && printedSecret(fmt.Sprintf(verb, byValue), one) == "" {
				t.Errorf("%s of %T shows none of its %s", verb, byValue, name)
			}
			if shows := printedSecret(fmt.Sprintf(verb, byPointer), one) != ""; shows != followed {
				t.Errorf("%s of %T shows its %s: %v, want %v", verb, byPointer, name, shows, followed)
			}
			if printedSecret(fmt.Sprintf(verb, exported), one) != "" {
				t.Errorf("%s of %T shows its %s", verb, exported, name)
			}
		}
	}
}

// fmt prints a restore form whole when a caller holds it in a field that is
// not exported, by value with every verb and by pointer with %s and %q:
// there fmt calls no method, so neither X25519PrivateKey's mask nor
// MLKEMSeed's applies, and the private scalar and the seed show byte for
// byte. In an exported field the masks hold.
func TestFmtPrintsARestoreFormRawInAFieldThatIsNotExported(t *testing.T) {
	k := loadStoredFormKeys(t)
	spk := k.signedPreKeyRestore()
	checkRawInHiddenField(t, &spk, map[string][]byte{"private scalar": bytes.Clone(spk.X25519Private[:])})
	otk := k.oneTimePreKeyRestore()
	checkRawInHiddenField(t, &otk, map[string][]byte{
		"private scalar": bytes.Clone(otk.X25519Private[:]), "ML-KEM seed": bytes.Clone(otk.MLKEMSeed),
	})
}
