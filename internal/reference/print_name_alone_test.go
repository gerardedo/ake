// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

// nameAloneVerbs are the verbs a value is printed with to look for its
// secrets.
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
// pointer, in a field of interface type, and a copy of it held by value, by
// itself, behind a pointer and two levels down. With a verb that does not
// apply to a pointer, such as %s, %q or %t, fmt follows the first pointer
// it meets once and prints the fields of what it points to; with another
// verb it prints the address. So a value held by pointer keeps its secrets
// behind one more pointer, and a value held by value behind two.
func hiddenShapes[T any](value *T) []any {
	direct := struct{ held *T }{held: value}
	var nested struct{ outer struct{ held *T } }
	nested.outer.held = value
	copied := struct{ held T }{held: *value}
	var copiedNested struct{ outer struct{ held T } }
	copiedNested.outer.held = *value
	return []any{direct, &direct, nested, &nested, struct{ held any }{held: value}, copied, &copied, copiedNested}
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

// fmt prints a Cluster, a Party and a Delivery as their names and nothing
// else, with every verb, also in a slice, a map and a struct: after members
// joined and a group key went round, neither the Cluster nor a Party shows
// a byte of a group key, the initial key or an identity's private key; a
// Delivery that holds the peer's message ahead of a missing one, and its
// own unacknowledged messages, shows none of them. Neither does a caller's
// struct that holds one in a field that is not exported, by pointer, by
// value or two levels down, where fmt prints the fields in place of the
// name: each keeps those secrets two pointers away from its own fields,
// and fmt follows one pointer and prints the second as an address. A nil
// one prints as "<nil>".
func TestFmtPrintsAKeyHolderAsItsNameAlone(t *testing.T) {
	c := newTestCluster(t)
	for _, id := range []string{"founder", "newcomer"} {
		if _, err := c.Join(id); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.RekeyExcluding(); err != nil {
		t.Fatal(err)
	}
	checkNameAlone(t, "Cluster(…)", c, map[string][]byte{"initial key": bytes.Clone(c.initialKey)})
	for _, id := range c.Members() {
		p, _ := c.Member(id)
		private, err := p.identity.Private()
		if err != nil {
			t.Fatal(err)
		}
		secrets := map[string][]byte{
			"identity":    private,
			"group key":   bytes.Clone(p.groupKey),
			"initial key": bytes.Clone(p.initialKey),
		}
		if p.pendingKey != nil {
			secrets["pending group key"] = bytes.Clone(p.pendingKey)
		}
		checkNameAlone(t, "Party(…)", p, secrets)
	}

	h := newDeliveryByHand(t, 7311, 2*time.Second)
	messages := [][]byte{[]byte("the first message, which is lost"), []byte("the second message, held ahead")}
	var last []byte
	for _, message := range messages {
		out, err := h.a.d.Send(h.now, message)
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Send) == 0 {
			t.Fatal("Send sealed no frame")
		}
		last = out.Send[len(out.Send)-1]
	}
	if _, err := h.b.d.Receive(h.now, last); err != nil {
		t.Fatal(err)
	}
	if len(h.b.d.held) != 1 {
		t.Fatalf("the receiving end holds %d messages ahead of a missing one, want 1", len(h.b.d.held))
	}
	secrets := map[string][]byte{"first message": messages[0], "second message": messages[1]}
	checkNameAlone(t, "Delivery(…)", h.a.d, secrets)
	checkNameAlone(t, "Delivery(…)", h.b.d, secrets)

	// A port of Delivery without its Format, which the package documentation
	// describes, prints the fields of a Delivery, its stream identifiers,
	// counters and timers among them, and still none of its messages.
	type portedDelivery Delivery
	for _, d := range []*Delivery{h.a.d, h.b.d} {
		ported := (*portedDelivery)(d)
		for _, verb := range nameAloneVerbs {
			if name := printedSecret(fmt.Sprintf(verb, ported), secrets); name != "" {
				t.Errorf("%s of a Delivery without its Format shows its %s", verb, name)
			}
		}
		printed := fmt.Sprintf("%+v", ported)
		for _, field := range []string{"stream:", "peerStream:", "handed:", "tellAt:", "stallAt:"} {
			if !strings.Contains(printed, field) {
				t.Errorf("%%+v of a Delivery without its Format printed %q, which does not show the field %s", printed, field)
			}
		}
	}

	for _, value := range []any{(*Cluster)(nil), (*Party)(nil), (*Delivery)(nil)} {
		if got := fmt.Sprintf("%v", value); got != "<nil>" {
			t.Errorf("a nil %T printed %q, want <nil>", value, got)
		}
	}
}
