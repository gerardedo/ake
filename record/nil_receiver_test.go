// SPDX-License-Identifier: Apache-2.0

package record

import (
	"errors"
	"reflect"
	"testing"

	"edo.dev/ake"
)

// No exported Channel method panics on a nil receiver. A nil *Channel is
// caller misuse: every error matches ake.ErrUsage and none says the Channel
// was closed.
func TestNoChannelMethodPanicsOnNilReceiver(t *testing.T) {
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	value := reflect.ValueOf((*Channel)(nil))
	called := 0
	for i := range value.NumMethod() {
		method := value.Type().Method(i)
		args := make([]reflect.Value, 0, method.Type.NumIn()-1)
		for in := 1; in < method.Type.NumIn(); in++ {
			args = append(args, reflect.Zero(method.Type.In(in)))
		}
		called++
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("Channel.%s panicked on a nil receiver: %v", method.Name, r)
				}
			}()
			for _, out := range value.Method(i).Call(args) {
				if out.Type() != errorType {
					continue
				}
				err, _ := out.Interface().(error)
				if !errors.Is(err, ake.ErrUsage) || errors.Is(err, ErrClosed) {
					t.Errorf("Channel.%s on a nil receiver = %v, want ake.ErrUsage only", method.Name, err)
				}
			}
		}()
	}
	if called < 11 {
		t.Fatalf("only %d methods were called; the sweep is not covering Channel", called)
	}
}

// A Channel that NewChannel did not return holds no keys and reports as
// closed on every method with an error result.
func TestZeroValueChannelReportsClosed(t *testing.T) {
	requireClosedOnEveryMethod(t, "a zero value", new(Channel))
}

// A Channel that NewChannel made and Zero closed, at either end, reports as
// closed on every method with an error result, as ErrClosed says of every
// use after Zero: a method that checks the state of a rekey before it finds
// the Channel closed returns another error here.
func TestZeroedChannelReportsClosed(t *testing.T) {
	a, b := testChannels(t, ChannelOptions{}, ChannelOptions{})
	a.Zero()
	b.Zero()
	requireClosedOnEveryMethod(t, "the zeroed initiator", a)
	requireClosedOnEveryMethod(t, "the zeroed responder", b)
}

// requireClosedOnEveryMethod calls every exported method of c with zero
// arguments, and a fresh Session where one is taken, and fails the test
// where an error result is not ErrClosed alone, or where the Session was
// consumed.
func requireClosedOnEveryMethod(t *testing.T, name string, c *Channel) {
	t.Helper()
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	fresh, _ := testSessions(t)
	value := reflect.ValueOf(c)
	for i := range value.NumMethod() {
		method := value.Type().Method(i)
		args := make([]reflect.Value, 0, method.Type.NumIn()-1)
		for in := 1; in < method.Type.NumIn(); in++ {
			if method.Type.In(in) == reflect.TypeOf(fresh) {
				args = append(args, reflect.ValueOf(fresh))
				continue
			}
			args = append(args, reflect.Zero(method.Type.In(in)))
		}
		for _, out := range value.Method(i).Call(args) {
			if out.Type() != errorType {
				continue
			}
			err, _ := out.Interface().(error)
			if !errors.Is(err, ErrClosed) || errors.Is(err, ake.ErrUsage) {
				t.Errorf("Channel.%s on %s = %v, want ErrClosed only", method.Name, name, err)
			}
		}
	}
	if _, err := fresh.Binding(); err != nil {
		t.Fatalf("Channel methods on %s consumed the offered Session: %v", name, err)
	}
}
