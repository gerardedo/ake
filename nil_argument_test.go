// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// A nil identity is caller misuse, not a zeroed key: it must report ErrUsage
// while a zeroed identity keeps reporting ErrZeroed.
func TestNilIdentityIsUsageError(t *testing.T) {
	f := newProtocolFixture(t)
	if _, err := NewBundle(nil, f.spk); !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) {
		t.Errorf("NewBundle(nil) = %v, want ErrUsage", err)
	}
	if _, _, err := Initiate(nil, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "app"}); !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) {
		t.Errorf("Initiate(nil) = %v, want ErrUsage", err)
	}
	if _, err := Accept(context.Background(), nil, f.spk, f.store, &InitialMessage{}, AcceptOptions{}); !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) {
		t.Errorf("Accept(nil) = %v, want ErrUsage", err)
	}

	zeroed, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	zeroed.Zero()
	if _, err := NewBundle(zeroed, f.spk); !errors.Is(err, ErrZeroed) {
		t.Errorf("NewBundle(zeroed) = %v, want ErrZeroed", err)
	}
}

// contextReadingStore is a store that uses its context without checking it,
// as a store may: with a nil one it panics.
type contextReadingStore struct {
	base    *memoryPreKeyStore
	reached bool
}

func (s *contextReadingStore) Lookup(ctx context.Context, id OneTimePreKeyID) (OneTimePreKey, error) {
	s.reached = true
	if err := ctx.Err(); err != nil {
		return OneTimePreKey{}, err
	}
	return s.base.Lookup(ctx, id)
}

func (s *contextReadingStore) TakeAndTombstone(ctx context.Context, id OneTimePreKeyID, digest OneTimePreKeyDigest) (*OneTimePreKeyPair, error) {
	s.reached = true
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.base.TakeAndTombstone(ctx, id, digest)
}

// A nil context is a nil required argument: Accept and OpenEnvelope return
// an error matching ErrUsage, the store is not called, and nothing is
// consumed. They are the exported functions of this package that take one.
func TestNilContextIsUsageError(t *testing.T) {
	var nilContext context.Context

	f := newProtocolFixture(t)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"})
	if err != nil {
		t.Fatal(err)
	}
	store := &contextReadingStore{base: f.store}
	pending, err := Accept(nilContext, f.b, f.spk, store, msg, protocolAcceptOptions(f))
	if !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) || pending != nil {
		t.Errorf("Accept(nil context) = %v, %v; want nil and ErrUsage only", pending, err)
	}
	if store.reached || f.store.wasConsumed(msg.OneTimePreKeyID) {
		t.Error("Accept with a nil context reached the store")
	}
	if pending, err = Accept(context.Background(), f.b, f.spk, store, msg, protocolAcceptOptions(f)); err != nil {
		t.Fatalf("Accept after the refused call: %v", err)
	}
	pending.Zero()

	f = newProtocolFixture(t)
	env := sealTestEnvelope(t, f, []byte("payload"), nil)
	store = &contextReadingStore{base: f.store}
	plaintext, err := OpenEnvelope(nilContext, f.b, f.spk, store, env, protocolAcceptOptions(f), nil)
	if !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) || plaintext != nil {
		t.Errorf("OpenEnvelope(nil context) = %q, %v; want nil and ErrUsage only", plaintext, err)
	}
	if store.reached || f.store.wasConsumed(env.Message.OneTimePreKeyID) {
		t.Error("OpenEnvelope with a nil context reached the store")
	}
	if got, err := OpenEnvelope(context.Background(), f.b, f.spk, store, env, protocolAcceptOptions(f), nil); err != nil || string(got) != "payload" {
		t.Fatalf("OpenEnvelope after the refused call = %q, %v", got, err)
	}
}

// A verified bundle or verified one-time prekey that Verify did not return
// is caller misuse, like a nil one. It must not be reported as a mismatch or
// as a spent prekey, and it must leave a genuine one-time prekey unspent. An
// Identity that no constructor returned holds no key and reports ErrZeroed,
// as it does on every other path.
func TestUnconstructedInputsToInitiateAndAccept(t *testing.T) {
	f := newProtocolFixture(t)
	opts := InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"}
	for name, in := range map[string]struct {
		peer *VerifiedBundle
		otk  *VerifiedOneTimePreKey
	}{
		"both unconstructed":               {new(VerifiedBundle), new(VerifiedOneTimePreKey)},
		"unconstructed bundle":             {new(VerifiedBundle), f.peerOTK},
		"unconstructed one-time prekey":    {f.peer, new(VerifiedOneTimePreKey)},
		"nil bundle":                       {nil, f.peerOTK},
		"nil one-time prekey":              {f.peer, nil},
		"unconstructed bundle, nil prekey": {new(VerifiedBundle), nil},
		"nil bundle, unconstructed prekey": {nil, new(VerifiedOneTimePreKey)},
		"both nil":                         {nil, nil},
	} {
		session, msg, err := Initiate(f.a, in.peer, in.otk, opts)
		if !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrOneTimePreKeySpent) {
			t.Errorf("%s: Initiate = %v, want ErrUsage only", name, err)
		}
		if session != nil || msg != nil {
			t.Errorf("%s: Initiate returned a session or message with its error", name)
		}
	}
	if f.peerOTK.alreadySpent() {
		t.Fatal("refused calls spent the genuine verified one-time prekey")
	}
	if _, _, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{AppInfo: "test-session-v1"}); !errors.Is(err, ErrUsage) {
		t.Errorf("Initiate without an initiator id = %v, want ErrUsage", err)
	}
	if f.peerOTK.alreadySpent() {
		t.Fatal("a call without an initiator id spent the verified one-time prekey")
	}

	if _, _, err := Initiate(new(Identity), f.peer, f.peerOTK, opts); !errors.Is(err, ErrZeroed) || errors.Is(err, ErrUsage) {
		t.Errorf("Initiate with an unconstructed Identity = %v, want ErrZeroed only", err)
	}
	_, _, msg := f.sessions(t)
	if _, err := Accept(context.Background(), new(Identity), f.spk, f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrZeroed) || errors.Is(err, ErrUsage) {
		t.Errorf("Accept with an unconstructed Identity = %v, want ErrZeroed only", err)
	}
	if _, err := Accept(context.Background(), f.b, new(SignedPreKeyPair), f.store, msg, protocolAcceptOptions(f)); !errors.Is(err, ErrUsage) {
		t.Errorf("Accept with an unconstructed signed prekey = %v, want ErrUsage", err)
	}
}

// A VerifiedBundle that Bundle.Verify did not return is caller misuse to
// OneTimePreKey.Verify, like a nil one: it holds no epoch, and is not
// reported as a record of another epoch, which sends a caller to fetch the
// bundle again.
func TestOneTimePreKeyVerifyRefusesAnUnconstructedBundle(t *testing.T) {
	f := newProtocolFixture(t)
	record := f.otk.Public()
	for name, bundle := range map[string]*VerifiedBundle{"nil": nil, "unconstructed": new(VerifiedBundle)} {
		verified, err := record.Verify(bundle)
		if !errors.Is(err, ErrUsage) || errors.Is(err, ErrKeyMismatch) || verified != nil {
			t.Errorf("Verify against a %s bundle = %v, %v; want ErrUsage only", name, verified, err)
		}
	}
	// A record of another epoch than a real bundle's stays a mismatch.
	later, err := f.b.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	others, err := f.b.NewOneTimePreKeys(later, 1)
	if err != nil {
		t.Fatal(err)
	}
	other := others[0].Public()
	if _, err := other.Verify(f.peer); !errors.Is(err, ErrKeyMismatch) || errors.Is(err, ErrUsage) {
		t.Errorf("Verify of a record of another epoch = %v, want ErrKeyMismatch", err)
	}
}

// A nil key-bearing receiver is caller misuse on every method with an error
// result, while a zeroed one keeps reporting ErrZeroed. Accessors without an
// error result return zero values, and nothing panics.
func TestNilKeyReceiversAreUsageErrors(t *testing.T) {
	f := newProtocolFixture(t)
	usage := func(method string, err error) {
		t.Helper()
		if !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) {
			t.Errorf("%s on a nil receiver = %v, want ErrUsage only", method, err)
		}
	}
	zeroedOnly := func(method string, err error) {
		t.Helper()
		if !errors.Is(err, ErrZeroed) || errors.Is(err, ErrUsage) {
			t.Errorf("%s on a zeroed receiver = %v, want ErrZeroed only", method, err)
		}
	}

	var id *Identity
	_, err := id.Private()
	usage("Identity.Private", err)
	_, err = id.NewSignedPreKey(SignParams{})
	usage("Identity.NewSignedPreKey", err)
	_, err = id.NewOneTimePreKeys(f.spk, 1)
	usage("Identity.NewOneTimePreKeys", err)
	_, err = id.SignedPreKeyFromPrivate(SignedPreKeyRestoreParams{})
	usage("Identity.SignedPreKeyFromPrivate", err)
	_, err = id.OneTimePreKeyFromPrivate(OneTimePreKeyRestoreParams{})
	usage("Identity.OneTimePreKeyFromPrivate", err)
	if id.Public() != (PublicIdentity{}) {
		t.Error("nil Identity.Public is not the zero value")
	}
	id.Zero()

	var spk *SignedPreKeyPair
	_, err = spk.Private()
	usage("SignedPreKeyPair.Private", err)
	if !spk.ID().IsZero() || spk.Params() != (SignParams{}) {
		t.Error("nil SignedPreKeyPair accessors are not zero values")
	}
	spk.Zero()

	var otk *OneTimePreKeyPair
	_, _, err = otk.Private()
	usage("OneTimePreKeyPair.Private", err)
	if !otk.ID().IsZero() {
		t.Error("nil OneTimePreKeyPair.ID is not the zero value")
	}
	otk.Zero()

	zeroed, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	zeroed.Zero()
	_, err = zeroed.Private()
	zeroedOnly("Identity.Private", err)
	_, err = new(SignedPreKeyPair).Private()
	zeroedOnly("SignedPreKeyPair.Private", err)
	_, _, err = new(OneTimePreKeyPair).Private()
	zeroedOnly("OneTimePreKeyPair.Private", err)
}

// No exported method of a pointer type panics on a nil receiver, and every
// error such a call returns matches ErrUsage.
func TestNoExportedMethodPanicsOnNilReceiver(t *testing.T) {
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	called := 0
	for _, receiver := range []any{
		(*Identity)(nil), (*SignedPreKeyPair)(nil), (*OneTimePreKeyPair)(nil),
		(*Session)(nil), (*PendingSession)(nil), (*Bundle)(nil),
		(*VerifiedBundle)(nil), (*OneTimePreKey)(nil),
		(*VerifiedOneTimePreKey)(nil), (*InitialMessage)(nil), (*Envelope)(nil),
		(*SignedPreKeyID)(nil), (*OneTimePreKeyID)(nil),
	} {
		value := reflect.ValueOf(receiver)
		for i := range value.NumMethod() {
			method := value.Type().Method(i)
			name := value.Type().Elem().Name() + "." + method.Name
			if _, valueReceiver := value.Type().Elem().MethodByName(method.Name); valueReceiver {
				continue // a value-receiver method cannot be called through nil
			}
			args := make([]reflect.Value, 0, method.Type.NumIn()-1)
			for in := 1; in < method.Type.NumIn(); in++ {
				args = append(args, reflect.Zero(method.Type.In(in)))
			}
			called++
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s panicked on a nil receiver: %v", name, r)
					}
				}()
				for _, out := range value.Method(i).Call(args) {
					if out.Type() != errorType {
						continue
					}
					if err, _ := out.Interface().(error); !errors.Is(err, ErrUsage) {
						t.Errorf("%s on a nil receiver = %v, want ErrUsage", name, err)
					}
				}
			}()
		}
	}
	if called < 30 {
		t.Fatalf("only %d methods were called; the sweep is not covering the package", called)
	}
}

func TestPreKeyIDIsZero(t *testing.T) {
	var spkID SignedPreKeyID
	var otkID OneTimePreKeyID
	if !spkID.IsZero() || !otkID.IsZero() {
		t.Fatal("zero identifiers do not report IsZero")
	}
	const canonical = "0123456789abcdef0123456789abcdef"
	spkID, err := ParseSignedPreKeyID(canonical)
	if err != nil {
		t.Fatal(err)
	}
	otkID, err = ParseOneTimePreKeyID(canonical)
	if err != nil {
		t.Fatal(err)
	}
	if spkID.IsZero() || otkID.IsZero() {
		t.Fatal("parsed identifiers report IsZero")
	}
}

// NewBundle refuses a signed prekey that no constructor returned as caller
// misuse, like a nil one, and does not report it as a scrubbed key.
func TestNewBundleRefusesAnUnconstructedSignedPreKey(t *testing.T) {
	f := newProtocolFixture(t)
	for name, spk := range map[string]*SignedPreKeyPair{"nil": nil, "unconstructed": new(SignedPreKeyPair)} {
		bundle, err := NewBundle(f.b, spk)
		if !errors.Is(err, ErrUsage) || errors.Is(err, ErrZeroed) || bundle != nil {
			t.Errorf("NewBundle with a %s signed prekey = %v, %v; want nil and ErrUsage only", name, bundle, err)
		}
	}
}
