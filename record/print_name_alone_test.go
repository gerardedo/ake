// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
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
// caller's struct, where fmt calls no method of it: the shapes of
// pointerShapes, and a copy of the value itself, alone and behind a
// pointer. Held as a copy, the pointer that fmt follows is the first one
// inside the value, so its secrets must sit a second pointer deep.
func hiddenShapes[T any](value *T) []any {
	copied := struct{ held T }{held: *value}
	return append(pointerShapes(value), copied, &copied)
}

// pointerShapes returns a pointer to value held in a field that is not
// exported of a caller's struct: directly, two levels down in a struct
// within the struct, each of the two also behind a pointer, and in a field
// of interface type. With a verb that does not apply to a pointer, such as
// %s, %q or %t, fmt follows that pointer once and prints the fields of the
// value; with another verb it prints the address.
func pointerShapes[T any](value *T) []any {
	direct := struct{ held *T }{held: value}
	var nested struct{ outer struct{ held *T } }
	nested.outer.held = value
	return []any{direct, &direct, nested, &nested, struct{ held any }{held: value}}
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
// and over, and requires each to print as its name every time. It prints
// every shape of held with every verb as well: values of shown held by
// pointer in a field that is not exported (pointerShapes), where fmt prints
// the fields of the value in place of its name. Those fields must not
// change after the value is made, which the race detector checks.
func printWhileUsed(t *testing.T, use func(), shown map[string]any, held []any) {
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
		for _, shape := range held {
			for _, verb := range nameAloneVerbs {
				_ = fmt.Sprintf(verb, shape)
			}
		}
	}
	close(stop)
	wg.Wait()
}

// channelSecrets returns copies of the live keys a Channel holds: its
// chains, the rekey secrets and the admission keys, staged ones included,
// and the session binding.
func channelSecrets(c *Channel) map[string][]byte {
	secrets := map[string][]byte{
		"sending chain":   bytes.Clone(c.sendChain[:]),
		"receiving chain": bytes.Clone(c.recv.chain[:]),
		"rekey secret":    bytes.Clone(c.rekeySecret[:]),
		"admission key":   bytes.Clone(c.admitKey[:]),
		"binding":         bytes.Clone(c.binding[:]),
	}
	if c.pendingSendLive {
		secrets["staged sending chain"] = bytes.Clone(c.pendingSend[:])
	}
	if c.pendingRecv != nil {
		secrets["staged receiving chain"] = bytes.Clone(c.pendingRecv.chain[:])
	}
	if c.pendingRekeyLive {
		secrets["staged rekey secret"] = bytes.Clone(c.pendingRekeySecret[:])
		secrets["staged admission key"] = bytes.Clone(c.pendingAdmitKey[:])
	}
	return secrets
}

// valueSigner is an in-band signer that is a struct value, not a pointer,
// and holds a credential inline, as an adapter of a key service can: fmt
// prints its fields wherever it reaches the value.
type valueSigner struct {
	id         *ake.Identity
	credential [32]byte
}

func (s valueSigner) Public() ake.PublicIdentity { return s.id.Public() }

func (s valueSigner) SignInbandOffer(ctx context.Context, binding ake.SessionBinding, instance, offer []byte) ([]byte, error) {
	return s.id.SignInbandOffer(ctx, binding, instance, offer)
}

func (s valueSigner) SignInbandAnswer(ctx context.Context, binding ake.SessionBinding, instance, offer, answer []byte) ([]byte, error) {
	return s.id.SignInbandAnswer(ctx, binding, instance, offer, answer)
}

// valueReader is a LinkOptions.Rand that is a struct value, not a pointer,
// and holds its seed inline, as a deterministic generator can: fmt prints
// its fields wherever it reaches the value, and the seed gives away every
// draw the reader makes.
type valueReader struct {
	seed [32]byte
}

func (r valueReader) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = r.seed[i%len(r.seed)]
	}
	return len(b), nil
}

// fmt prints a Channel, a Driver and a Link as their names and nothing
// else, with every verb, also in a slice, a map and a struct: after records
// in both directions and a staged rekey, none shows a byte of a chain, a
// rekey secret or the binding, and neither does a Link whose own attempt
// waits for its answer show what the channel is derived from or the
// refusal key. Neither does a caller's struct that holds one in a field
// that is not exported, by pointer, two levels down or as a copy, where fmt
// prints the fields in place of the name: each keeps its secrets two
// pointers deep, and fmt follows one and prints the second as an address.
// Printing them while another goroutine seals, opens, probes and ticks on
// them reads nothing of their state that a call changes, by themselves or
// held by pointer in a caller's field that is not exported, which the race
// detector checks. A nil one prints as "<nil>".
func TestFmtPrintsAKeyHolderAsItsNameAlone(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	for range 3 {
		for _, pair := range [][2]*Channel{{a, b}, {b, a}} {
			wire, err := pair[0].Seal([]byte("record"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pair[1].Open(wire, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	freshA, freshB := testSessions(t)
	stageRekeyPair(t, a, b, freshA, freshB)
	for _, c := range []*Channel{a, b} {
		secrets := channelSecrets(c)
		if _, staged := secrets["staged rekey secret"]; !staged {
			t.Fatal("the staged rekey left no staged secret to look for")
		}
		checkNameAlone(t, "Channel(…)", c, secrets)
	}

	da, db := testDrivers(t)
	for range 3 {
		wire, err := da.Seal([]byte("from a"))
		if err != nil {
			t.Fatal(err)
		}
		receive(t, "a record of a", db, driverEpochStart, wire)
		wire, err = db.Seal([]byte("from b"))
		if err != nil {
			t.Fatal(err)
		}
		receive(t, "a record of b", da, driverEpochStart, wire)
	}
	checkNameAlone(t, "Driver(…)", da, channelSecrets(da.ch))
	checkNameAlone(t, "Driver(…)", db, channelSecrets(db.ch))

	n := upLinkSim(t)
	for _, from := range []*simEnd{n.a, n.b} {
		data, err := from.l.Seal([]byte("data"))
		if err != nil {
			t.Fatal(err)
		}
		if out := n.receiveOn(from.peer, data); !out.Delivered {
			t.Fatalf("data of %s: delivered=%v dropped=%v", from.name, out.Delivered, out.Dropped)
		}
	}
	for _, e := range []*simEnd{n.a, n.b} {
		checkNameAlone(t, "Link(…)", e.l, channelSecrets(e.l.current.drv.ch))
	}

	attempting, err := NewLink(linkTestOptions(n.a.party, n.b.party))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(attempting.Zero)
	handshake, _ := newLinkHandshake(t, n.a.party, n.b.party, PurposeNewChannel, ChannelTag{}, attempting.optDigest)
	if _, err := attempting.StartChannel(linkStart, handshake, []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	checkNameAlone(t, "Link(…)", attempting, map[string][]byte{
		"attempt's link-root export": bytes.Clone(attempting.attempt.base.key[:]),
		"attempt's refusal key":      bytes.Clone(attempting.attempt.refusalKey[:]),
	})

	// An in-band signer that is a struct value with its credential inline is
	// held two pointers deep as well, by a Channel, by its Driver and by a
	// Link, which holds it from NewLink on, before it has any channel.
	credential := []byte("signer-credential-marker-0123456")
	valued := valueSigner{id: testIdentity(t, initiatorIdentityByte)}
	copy(valued.credential[:], credential)
	signerSecret := map[string][]byte{"signer's credential": credential}
	signedA, _ := signedChannelsWith(t, valued, testIdentity(t, responderIdentityByte))
	checkNameAlone(t, "Channel(…)", signedA, signerSecret)
	checkNameAlone(t, "Driver(…)", newInbandDriver(t, signedA, inbandDriverOptions()), signerSecret)
	signedOptions := linkTestOptions(n.b.party, n.a.party)
	signedOptions.Signer = valueSigner{id: n.b.party.id, credential: valued.credential}
	signed, err := NewLink(signedOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signed.Zero)
	checkNameAlone(t, "Link(…)", signed, signerSecret)

	// A Rand reader that is a struct value with its seed inline is held two
	// pointers deep as well, from NewLink on, and Options still returns the
	// reader itself.
	seed := []byte("jitter-reader-seed-marker-012345")
	var reader valueReader
	copy(reader.seed[:], seed)
	randomOptions := linkTestOptions(n.a.party, n.b.party)
	randomOptions.Rand = reader
	random, err := NewLink(randomOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(random.Zero)
	checkNameAlone(t, "Link(…)", random, map[string][]byte{"Rand reader's seed": seed})
	if got := random.Options().Rand; got != reader {
		t.Errorf("Options returned a Rand reader of type %T, not the one NewLink was given", got)
	}

	for _, value := range []any{(*Channel)(nil), (*Driver)(nil), (*Link)(nil)} {
		if got := fmt.Sprintf("%v", value); got != "<nil>" {
			t.Errorf("a nil %T printed %q, want <nil>", value, got)
		}
	}

	printWhileUsed(t, func() {
		if wire, err := a.Seal([]byte("in use"), nil); err == nil {
			_, _ = b.Open(wire, nil)
		}
		if wire, err := da.Seal([]byte("in use")); err == nil {
			_, _ = db.Receive(driverEpochStart, wire)
		}
		if frame, err := n.a.l.Seal([]byte("in use")); err == nil {
			_, _ = n.b.l.Receive(n.now, frame)
		}
		_, _ = n.a.l.Probe(n.now)
		_, _ = n.a.l.Tick(n.now)
		_ = n.a.l.Status()
	}, map[string]any{"Channel(…)": a, "Driver(…)": db, "Link(…)": n.a.l},
		slices.Concat(pointerShapes(a), pointerShapes(b), pointerShapes(da), pointerShapes(db), pointerShapes(n.a.l), pointerShapes(n.b.l)))
}
