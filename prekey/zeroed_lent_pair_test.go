// SPDX-License-Identifier: Apache-2.0

package prekey_test

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/prekey"
)

// managerMethodDoc returns the doc comment of the Manager method name in
// manager.go as one line of text, so that a sentence is found however it is
// wrapped and only in the documentation of that method.
func managerMethodDoc(t *testing.T, name string) string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "manager.go", nil, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name || fn.Recv == nil || len(fn.Recv.List) != 1 || fn.Doc == nil {
			continue
		}
		if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
			if receiver, ok := star.X.(*ast.Ident); ok && receiver.Name == "Manager" {
				return strings.Join(strings.Fields(fn.Doc.Text()), " ")
			}
		}
	}
	t.Fatalf("manager.go has no documented Manager method %s", name)
	return ""
}

// The documentation of WithSignedPreKey says that the pair it lends is the
// Manager's own and names what a callback that calls Zero on it leads to,
// and the documentation of PrepareReplenishment names ake.ErrZeroed for a
// current signed prekey that was zeroed. A callback zeroes the pair
// of the current epoch while an earlier epoch is in its grace window; every
// handshake that names the zeroed epoch afterwards fails with the error the
// sentence names, the one after a rotation among them, while a handshake
// that names the grace epoch and one from the bundle of the epoch the
// rotation published are accepted. PrepareReplenishment returns the error
// the sentence names, and leaves nothing pending, while the zeroed epoch is
// current, and prepares a replenishment once the rotation has published
// another epoch. A Manager restored from the backend accepts handshakes that
// name the zeroed epoch again.
func TestZeroingTheLentPairFailsItsEpochsHandshakesAndItsReplenishmentsWhileCurrent(t *testing.T) {
	found := regexp.MustCompile(`The pair handed to use is the Manager's own, not a copy: the callback must not retain the pointer ` +
		`and must not call Zero on the pair\. A pair zeroed there stays zeroed in the Manager until the Manager is restored ` +
		`from its backend, which holds the key as it was staged\. Until then every later handshake that names its epoch ` +
		`fails, ake\.Accept returning (ake\.Err\w+), and PrepareReplenishment returns (ake\.Err\w+) while that epoch is ` +
		`current, since the one-time prekeys it makes are bound to that pair\. Handshakes that name another epoch the ` +
		`Manager serves, the grace epoch or one a rotation publishes, are not affected, nor is a replenishment once a ` +
		`rotation has published another epoch\.`).FindStringSubmatch(managerMethodDoc(t, "WithSignedPreKey"))
	if found == nil {
		t.Fatal("the documentation of WithSignedPreKey does not say what zeroing the lent pair leads to in the form this test reads")
	}
	known := map[string]error{"ake.ErrZeroed": ake.ErrZeroed}
	named, namedForReplenishment := known[found[1]], known[found[2]]
	if named == nil || namedForReplenishment == nil {
		t.Fatalf("the documentation of WithSignedPreKey names %s and %s, which this test does not know", found[1], found[2])
	}
	if !strings.Contains(managerMethodDoc(t, "PrepareReplenishment"),
		"Any other error is one of these: - ake.ErrZeroed for an identity or a current signed prekey that was zeroed;") {
		t.Fatal("the documentation of PrepareReplenishment does not name the current signed prekey among the sources of its other errors")
	}

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	bob, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	alice, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	backend := new(memoryBackend)
	defer backend.Close()
	m, err := prekey.NewManager(bob, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	params := ake.SignParams{Context: "zeroed-lent-pair-v1", PartyID: "bob", Timestamp: now.Add(-3 * time.Minute)}
	publish := func() prekey.PublicEpoch {
		t.Helper()
		r, err := m.PrepareRotation(params, 4)
		if err != nil {
			t.Fatal(err)
		}
		public := r.Public()
		if err := r.Stage(ctx); err != nil {
			t.Fatal(err)
		}
		if err := r.Publish(ctx); err != nil {
			t.Fatal(err)
		}
		return public
	}
	// handshake starts a handshake from the bundle of public with its
	// one-time prekey otk and accepts it through WithSignedPreKey.
	handshake := func(public prekey.PublicEpoch, otk int) error {
		t.Helper()
		peer, err := public.Bundle.Verify(ake.VerifyOptions{
			Context: params.Context, ExpectedPartyID: "bob", ExpectedIdentity: bob.Public(),
			Now: now, MaxAge: time.Hour, MaxFutureSkew: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		verified, err := public.OneTimePreKeys[otk].Verify(peer)
		if err != nil {
			t.Fatal(err)
		}
		session, message, err := ake.Initiate(alice, peer, verified, ake.InitiateOptions{InitiatorID: "alice", AppInfo: params.Context})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Zero()
		return m.WithSignedPreKey(message.SignedPreKeyID, func(spk *ake.SignedPreKeyPair) error {
			store := &backendStore{backend: backend, identity: bob, epoch: message.SignedPreKeyID}
			pending, err := ake.Accept(ctx, bob, spk, store, message, ake.AcceptOptions{
				ExpectedInitiatorID: "alice", ExpectedIdentity: alice.Public(), ExpectedAppInfo: params.Context,
			})
			if err != nil {
				return err
			}
			pending.Zero()
			return nil
		})
	}
	// replenish prepares a replenishment of the current epoch and aborts it.
	replenish := func() error {
		t.Helper()
		r, err := m.PrepareReplenishment(2)
		if err != nil {
			return err
		}
		if err := r.Abort(); err != nil {
			t.Fatal(err)
		}
		return nil
	}

	grace := publish()
	params.Timestamp = params.Timestamp.Add(time.Minute)
	zeroed := publish()
	if err := handshake(zeroed, 0); err != nil {
		t.Fatalf("a handshake before the lent pair is zeroed: %v", err)
	}
	if err := replenish(); err != nil {
		t.Fatalf("a replenishment before the lent pair is zeroed: %v", err)
	}
	if err := m.WithSignedPreKey(zeroed.ID, func(spk *ake.SignedPreKeyPair) error {
		spk.Zero()
		return nil
	}); err != nil {
		t.Fatalf("WithSignedPreKey with a callback that zeroes the pair: %v", err)
	}
	if err := handshake(zeroed, 1); !errors.Is(err, named) {
		t.Errorf("a handshake that names the epoch whose lent pair was zeroed = %v, want %s", err, found[1])
	}
	if err := handshake(grace, 0); err != nil {
		t.Errorf("a handshake that names the grace epoch = %v, want it accepted", err)
	}
	if err := replenish(); !errors.Is(err, namedForReplenishment) {
		t.Errorf("PrepareReplenishment while the epoch whose lent pair was zeroed is current = %v, want %s", err, found[2])
	}
	if pending := m.PendingReplenishment(); pending != nil {
		t.Error("PrepareReplenishment that returned an error left a replenishment pending")
	}
	if err := m.RetirePrevious(ctx); err != nil {
		t.Fatal(err)
	}
	params.Timestamp = params.Timestamp.Add(time.Minute)
	rotated := publish()
	if err := handshake(zeroed, 2); !errors.Is(err, named) {
		t.Errorf("a handshake that names the zeroed epoch after a rotation = %v, want %s", err, found[1])
	}
	if err := handshake(rotated, 0); err != nil {
		t.Errorf("a handshake from the bundle of the epoch the rotation published = %v, want it accepted", err)
	}
	if err := replenish(); err != nil {
		t.Errorf("PrepareReplenishment once a rotation has published another epoch = %v, want it prepared", err)
	}

	// The backend holds both keys as they were staged, and a Manager
	// restored from it serves the zeroed epoch again.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	restore := func(id ake.SignedPreKeyID) *ake.SignedPreKeyPair {
		t.Helper()
		spk, err := backend.restoreSignedPreKey(bob, id)
		if err != nil {
			t.Fatal(err)
		}
		return spk
	}
	m, err = prekey.RestoreManager(bob, backend, prekey.RestoreState{
		Current: restore(rotated.ID), Previous: restore(zeroed.ID), PublishedID: rotated.ID, TimestampFloor: backend.timestampFloor(),
	})
	if err != nil {
		t.Fatalf("RestoreManager from the backend: %v", err)
	}
	if err := handshake(zeroed, 3); err != nil {
		t.Errorf("a handshake that names the zeroed epoch, accepted by a Manager restored from the backend = %v, want it accepted", err)
	}
	if err := handshake(rotated, 1); err != nil {
		t.Errorf("a handshake from the bundle of the current epoch, accepted by a Manager restored from the backend = %v, want it accepted", err)
	}
}
