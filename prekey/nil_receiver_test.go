// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"edo.dev/ake"
)

// formatState is a fmt.State with no width, precision or flag that keeps
// what a Format method writes to it.
type formatState struct{ strings.Builder }

func (*formatState) Width() (int, bool)     { return 0, false }
func (*formatState) Precision() (int, bool) { return 0, false }
func (*formatState) Flag(int) bool          { return false }

// No exported method panics on a nil receiver, and every error such a call
// returns matches ake.ErrUsage and never ErrClosed. Close on a nil Manager is
// a no-op. Each method is called twice: with the zero value of every
// argument, and with arguments that pass every check of their own, so that
// the nil receiver is the one thing left to refuse and a method that does
// not check it reaches through it.
func TestNoExportedMethodPanicsOnNilReceiver(t *testing.T) {
	errorType := reflect.TypeFor[error]()
	owner, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Zero()
	spk, err := owner.NewSignedPreKey(testParams(0))
	if err != nil {
		t.Fatal(err)
	}
	defer spk.Zero()
	public, _ := spk.Public()
	// valid holds, for each argument type of these methods, a value that the
	// method's own checks of its arguments accept.
	valid := map[reflect.Type]any{
		reflect.TypeFor[ake.SignParams]():      testParams(0),
		reflect.TypeFor[int]():                 1,
		reflect.TypeFor[context.Context]():     context.Background(),
		reflect.TypeFor[ake.SignedPreKeyID]():  spk.ID(),
		reflect.TypeFor[ake.X25519PublicKey](): public,
		reflect.TypeFor[[]byte]():              []byte(strings.Repeat("cd", 32)),
		reflect.TypeFor[fmt.State]():           new(formatState),
		reflect.TypeFor[rune]():                'v',
		reflect.TypeFor[func(*ake.SignedPreKeyPair) error](): func(*ake.SignedPreKeyPair) error {
			t.Error("a nil Manager called the callback of WithSignedPreKey")
			return nil
		},
	}
	called := 0
	for _, receiver := range []any{
		(*Manager)(nil), (*Rotation)(nil), (*Replenishment)(nil), (*PrivateEpoch)(nil),
		(*PrivateOneTimePreKey)(nil), (*BatchID)(nil),
	} {
		value := reflect.ValueOf(receiver)
		for i := range value.NumMethod() {
			method := value.Type().Method(i)
			name := value.Type().Elem().Name() + "." + method.Name
			if _, valueReceiver := value.Type().Elem().MethodByName(method.Name); valueReceiver {
				continue // a value-receiver method cannot be called through nil
			}
			zero := make([]reflect.Value, 0, method.Type.NumIn()-1)
			accepted := make([]reflect.Value, 0, method.Type.NumIn()-1)
			for in := 1; in < method.Type.NumIn(); in++ {
				argument := method.Type.In(in)
				zero = append(zero, reflect.Zero(argument))
				v, known := valid[argument]
				if !known {
					t.Fatalf("%s takes a %s, for which this test holds no valid value", name, argument)
				}
				accepted = append(accepted, reflect.ValueOf(v))
			}
			for _, call := range []struct {
				with string
				args []reflect.Value
			}{{"zero arguments", zero}, {"valid arguments", accepted}} {
				called++
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Errorf("%s with %s panicked on a nil receiver: %v", name, call.with, r)
						}
					}()
					for _, out := range value.Method(i).Call(call.args) {
						if out.Type() != errorType {
							continue
						}
						err, _ := out.Interface().(error)
						if name == "Manager.Close" {
							if err != nil {
								t.Errorf("Close on a nil Manager = %v, want nil", err)
							}
							continue
						}
						if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrClosed) {
							t.Errorf("%s with %s on a nil receiver = %v, want ake.ErrUsage only", name, call.with, err)
						}
					}
				}()
			}
		}
	}
	if called < 2*23 {
		t.Fatalf("only %d calls were made; the sweep is not covering the package", called)
	}
}
