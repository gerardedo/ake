// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

// guardClock is the clock of a guard under test, which the test sets.
type guardClock struct{ now time.Time }

func (c *guardClock) read() time.Time { return c.now }

func newGuardClock() *guardClock { return &guardClock{now: time.Unix(1_800_000_000, 0)} }

// answerHeld reports whether g holds back an answer call at the time of its
// clock, and fails the test where a call it makes returns an error.
func answerHeld(t *testing.T, g *inbandGuard, answer []byte) bool {
	t.Helper()
	made := false
	_, err := g.call(true, func() ([]byte, error) {
		made = true
		return answer, nil
	})
	if made && err != nil || !made && !errors.Is(err, errInbandHeld) {
		t.Fatalf("answer call: made=%v err=%v", made, err)
	}
	return !made
}

// An answer call that ends by a panic, whatever its value, or by
// runtime.Goexit is charged to the answer limit, and what ended it goes on
// to the caller: the next answer call within the window is held back, and
// the first one after it is made. The guard does not depend on the value
// recover would see, which is nil after a Goexit and, under
// GODEBUG=panicnil=1, after a panic(nil) as well. The last case sets
// GODEBUG=panicnil=1, which the runtime reads again when the environment
// changes, and is skipped where it does not.
func TestInbandGuardChargesAnAnswerCallThatDoesNotReturn(t *testing.T) {
	for _, c := range []struct {
		name     string
		fault    func()
		panics   bool
		panicnil bool
	}{
		{"panic", func() { panic("injected") }, true, false},
		{"panic(nil)", func() { panic(nil) }, true, false},
		{"Goexit", runtime.Goexit, false, false},
		{"panic(nil) with panicnil=1", func() { panic(nil) }, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.panicnil {
				t.Setenv("GODEBUG", "panicnil=1")
				if seen := func() (p any) {
					defer func() { p = recover() }()
					panic(nil)
				}(); seen != nil {
					t.Skipf("the runtime did not read GODEBUG=panicnil=1 again: recover saw %v", seen)
				}
			}
			clock := newGuardClock()
			g := newInbandGuard(clock.read, time.Second, 4)
			// returned: the call returned. resumed: the goroutine went on
			// after it, as after a panic that was recovered, whatever recover
			// saw, and not after a Goexit.
			returned, resumed := false, false
			done := make(chan struct{})
			go func() {
				defer close(done)
				func() {
					defer func() { _ = recover() }()
					_, _ = g.call(true, func() ([]byte, error) {
						c.fault()
						return nil, nil
					})
					returned = true
				}()
				resumed = true
			}()
			<-done
			if returned || resumed != c.panics {
				t.Fatalf("the call returned: %v; the goroutine went on: %v; want no return, and going on only after a panic: %v", returned, resumed, c.panics)
			}
			clock.now = clock.now.Add(time.Second - time.Nanosecond)
			if !answerHeld(t, g, []byte("answer")) {
				t.Fatal("an answer call within the window of the one that did not return was made")
			}
			clock.now = clock.now.Add(time.Nanosecond)
			if answerHeld(t, g, []byte("answer")) {
				t.Fatal("an answer call one window after the one that did not return was held back")
			}
		})
	}
}

// The guard compares an answer with its own copy of the last one: a caller
// that reuses the bytes it was given does not make a repeat of that answer,
// which costs no encapsulation, count as a new one.
func TestInbandGuardKeepsACopyOfTheLastAnswer(t *testing.T) {
	clock := newGuardClock()
	g := newInbandGuard(clock.read, time.Second, 4)
	out, err := g.call(true, func() ([]byte, error) { return []byte("answer"), nil })
	if err != nil {
		t.Fatal(err)
	}
	clear(out)
	clock.now = clock.now.Add(time.Second)
	if answerHeld(t, g, []byte("answer")) {
		t.Fatal("the repeat one window later was held back")
	}
	// Had the repeat been charged, this call would lie within its window.
	clock.now = clock.now.Add(time.Nanosecond)
	if answerHeld(t, g, []byte("answer")) {
		t.Fatal("the repeat of the last answer was charged as a new one")
	}
}

// A call made while another holds the guard's lock reads the time only once
// it holds the lock itself, and so is counted at the time it is admitted,
// not at the time it was made: here one window after the answer that held
// the lock, so it is made. The second call's read of the clock waits until
// the first call has returned, and then finds the lock taken, which only
// the call that reads can hold by then: a guard that read the clock before
// taking its lock would find it free, whenever the second call ran.
func TestInbandGuardReadsTheTimeAsItAdmitsACall(t *testing.T) {
	clock := newGuardClock()
	var g *inbandGuard
	reads, firstReturned, readUnlocked := 0, make(chan struct{}), false
	g = newInbandGuard(func() time.Time {
		reads++
		if reads == 2 {
			<-firstReturned
			if g.mu.TryLock() {
				g.mu.Unlock()
				readUnlocked = true
			}
		}
		return clock.read()
	}, time.Second, 4)
	entered, release, first := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := g.call(true, func() ([]byte, error) {
			close(entered)
			<-release
			return []byte("first"), nil
		})
		close(firstReturned)
		first <- err
	}()
	<-entered
	second := make(chan bool, 1)
	go func() {
		made := false
		_, _ = g.call(true, func() ([]byte, error) {
			made = true
			return []byte("second"), nil
		})
		second <- made
	}()
	clock.now = clock.now.Add(time.Second)
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if !<-second {
		t.Fatal("a call admitted one window after the last answer was held back")
	}
	if readUnlocked {
		t.Fatal("the second call read the clock before it held the guard's lock")
	}
}

// newInbandGuard refuses a guard under which a limit could not work.
func TestNewInbandGuardRefusesALimitThatCannotWork(t *testing.T) {
	for _, c := range []struct {
		name   string
		clock  func() time.Time
		window time.Duration
		limit  int
	}{
		{"nil clock", nil, time.Second, 4},
		{"zero window", time.Now, 0, 4},
		{"negative window", time.Now, -time.Second, 4},
		{"zero limit", time.Now, time.Second, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("newInbandGuard did not panic")
				}
			}()
			newInbandGuard(c.clock, c.window, c.limit)
		})
	}
}
