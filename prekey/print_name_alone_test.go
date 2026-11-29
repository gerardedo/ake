// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"

	"edo.dev/ake"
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

// checkRawInHiddenField prints value, a stored form, in a field of a
// caller's struct and requires what doc.go and AGENTS.md of the module
// state: in a field that is not exported, where fmt calls no method, each
// secret shows by value with every verb of nameAloneVerbs and by pointer
// with %s, %q and %t, for which fmt follows the pointer once; the other
// verbs print the pointer's address, and in an exported field the masks of
// ake.X25519PrivateKey and ake.MLKEMSeed hold, so no secret shows. Held by
// value and printed with %t, each byte shows as a value of its own,
// "%!t(uint8=90)", which printedSecret does not read as a run of bytes, so
// that one case is not checked.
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

// keepingBackend is a Backend that is not a pointer: a struct value that
// keeps a copy of every private epoch staged through it, as a store may,
// and passes every call on to a memoryBackend.
type keepingBackend struct {
	*memoryBackend
	kept map[ake.SignedPreKeyID]PrivateEpoch
}

func (b keepingBackend) Stage(ctx context.Context, p *PrivateEpoch) error {
	b.kept[p.ID] = clonePrivate(*p)
	return b.memoryBackend.Stage(ctx, p)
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

// pairSecrets adds the private scalars of a signed prekey and of one-time
// prekeys, and their ML-KEM seeds, to secrets under names that start with
// what.
func pairSecrets(t *testing.T, secrets map[string][]byte, what string, spk *ake.SignedPreKeyPair, otks []*ake.OneTimePreKeyPair) {
	t.Helper()
	if spk != nil {
		scalar, err := spk.Private()
		if err != nil {
			t.Fatal(err)
		}
		secrets[what+" signed prekey"] = scalar[:]
	}
	for i, otk := range otks {
		scalar, seed, err := otk.Private()
		if err != nil {
			t.Fatal(err)
		}
		secrets[fmt.Sprintf("%s one-time prekey %d", what, i)] = scalar[:]
		secrets[fmt.Sprintf("%s ML-KEM seed %d", what, i)] = seed
	}
}

// fmt prints a Manager, a Rotation and a Replenishment as their names and
// nothing else, with every verb, also in a slice, a map and a struct: after
// a published epoch, a committed batch and a prepared rotation, none shows a
// byte of the identity's private key or of a prekey's, and neither does a
// caller's struct that holds one in a field that is not exported, by
// pointer or two levels down, where fmt prints the fields in place of the
// name. A Manager reaches its keys and its Backend only through pointers,
// which fmt prints as addresses, so a Backend that is a struct value
// keeping the private epochs it is given shows none of them either.
// Printing them while
// another goroutine uses them reads nothing of their state, which the race
// detector checks. A nil one prints as "<nil>".
func TestFmtPrintsAKeyHolderAsItsNameAlone(t *testing.T) {
	identity, _, m := newTestManager(t)
	stageAndPublish(t, m, testParams(0), 2)
	batch, err := m.PrepareReplenishment(2)
	if err != nil {
		t.Fatal(err)
	}
	batchSecrets := map[string][]byte{}
	pairSecrets(t, batchSecrets, "batch", nil, batch.keys)
	checkNameAlone(t, "Replenishment(…)", batch, batchSecrets)
	if err := batch.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	rotation, err := m.PrepareRotation(testParams(1), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rotation.Abort(context.Background()) })
	rotationSecrets := map[string][]byte{}
	pairSecrets(t, rotationSecrets, "rotation", rotation.spk, rotation.otks)
	checkNameAlone(t, "Rotation(…)", rotation, rotationSecrets)

	private, err := identity.Private()
	if err != nil {
		t.Fatal(err)
	}
	managerSecrets := map[string][]byte{"identity": private}
	pairSecrets(t, managerSecrets, "current", m.current.spk, nil)
	pairSecrets(t, managerSecrets, "pending", rotation.spk, nil)
	checkNameAlone(t, "Manager(…)", m, managerSecrets)

	// A Manager over a Backend that is a struct value keeping the private
	// epochs it is given.
	keepingIdentity, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keepingIdentity.Zero)
	keeping := keepingBackend{memoryBackend: new(memoryBackend), kept: map[ake.SignedPreKeyID]PrivateEpoch{}}
	keepingManager, err := NewManager(keepingIdentity, keeping, nil)
	if err != nil {
		t.Fatal(err)
	}
	stageAndPublish(t, keepingManager, testParams(0), 2)
	keptSecrets := map[string][]byte{}
	for _, private := range keeping.kept {
		keptSecrets["kept signed prekey"] = bytes.Clone(private.SignedPreKeyPrivate[:])
		for i, otk := range private.OneTimePreKeys {
			keptSecrets[fmt.Sprintf("kept one-time prekey %d", i)] = bytes.Clone(otk.X25519Private[:])
			keptSecrets[fmt.Sprintf("kept ML-KEM seed %d", i)] = bytes.Clone(otk.MLKEMSeed)
		}
	}
	if len(keptSecrets) != 5 {
		t.Fatalf("the backend kept %d secrets, want a signed prekey and two one-time prekeys", len(keptSecrets))
	}
	checkNameAlone(t, "Manager(…)", keepingManager, keptSecrets)

	for _, value := range []any{(*Manager)(nil), (*Rotation)(nil), (*Replenishment)(nil)} {
		if got := fmt.Sprintf("%v", value); got != "<nil>" {
			t.Errorf("a nil %T printed %q, want <nil>", value, got)
		}
	}

	printWhileUsed(t, func() {
		_ = m.WithSignedPreKey(m.CurrentID(), func(spk *ake.SignedPreKeyPair) error {
			_, err := spk.Private()
			return err
		})
		_ = m.PendingRotation()
		_ = rotation.Public()
		_ = batch.Public()
	}, map[string]any{"Manager(…)": m, "Rotation(…)": rotation, "Replenishment(…)": batch})
}

// fmt prints a stored form whole when a caller holds it in a field that is
// not exported, by value with every verb and by pointer with %s and %q:
// there fmt calls no method, so neither ake.X25519PrivateKey's mask nor
// ake.MLKEMSeed's applies, and the private scalars and the seed show byte
// for byte. In an exported field the masks hold.
func TestFmtPrintsAStoredFormRawInAFieldThatIsNotExported(t *testing.T) {
	k := loadStoredFormKeys(t)
	secrets := map[string][]byte{"one-time prekey scalar": bytes.Clone(k.otkPrivate[:]), "ML-KEM seed": bytes.Clone(k.mlkemSeed)}
	otk := k.privateOneTimePreKey()
	checkRawInHiddenField(t, &otk, secrets)
	batch := k.privateReplenishment()
	checkRawInHiddenField(t, &batch, secrets)
	epoch := k.privateEpoch()
	secrets["signed prekey scalar"] = bytes.Clone(k.spkPrivate[:])
	checkRawInHiddenField(t, &epoch, secrets)
}
