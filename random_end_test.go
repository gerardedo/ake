// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"errors"
	"fmt"
	"io"
	"testing"
)

// endSystemRandomAfter makes the package's random source yield n bytes of
// the system's and then end. The source is put back when the test finishes.
// A test that calls it does not run in parallel: the source is one package
// variable.
func endSystemRandomAfter(t *testing.T, n int) {
	t.Helper()
	useSystemRandom(t, io.LimitReader(systemRandom, int64(n)))
}

// useSystemRandom makes r the package's random source until the test
// finishes. A test that calls it does not run in parallel.
func useSystemRandom(t *testing.T, r io.Reader) {
	t.Helper()
	previous := systemRandom
	systemRandom = r
	t.Cleanup(func() { systemRandom = previous })
}

// randomStep is one answer of a scriptedRandom: the count it reports and
// the error it returns with it.
type randomStep struct {
	n   int
	err error
}

// scriptedRandom answers each Read with its next step, writing 0xa5 into
// as many bytes as the step reports and the buffer holds, and answers
// every Read after the last step with no bytes and no error.
type scriptedRandom struct{ steps []randomStep }

func (r *scriptedRandom) Read(p []byte) (int, error) {
	if len(r.steps) == 0 {
		return 0, nil
	}
	s := r.steps[0]
	r.steps = r.steps[1:]
	for i := range p[:min(max(s.n, 0), len(p))] {
		p[i] = 0xa5
	}
	return s.n, s.err
}

// errSourceFailed is the failure a scripted source reports.
var errSourceFailed = errors.New("the source failed")

// steps repeats one step k times.
func steps(k int, s randomStep) []randomStep {
	out := make([]randomStep, k)
	for i := range out {
		out[i] = s
	}
	return out
}

// readSystemRandom fails closed: an error that comes with the bytes that
// fill the request fails the read, as does an end before it is filled, a
// source that stops making progress, and one that claims more than it was
// given. An end that comes with the last byte, and a request filled in
// pieces, succeed; a run of empty reads shorter than the limit is waited
// out.
func TestReadSystemRandomFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name  string
		steps []randomStep
		read  int
		err   error
	}{
		{"an error with the bytes that fill it", []randomStep{{32, errSourceFailed}}, 32, errSourceFailed},
		{"an end joined with an error", []randomStep{{32, errors.Join(io.EOF, errSourceFailed)}}, 32, errSourceFailed},
		{"an error after part of it", []randomStep{{10, nil}, {0, errSourceFailed}}, 10, errSourceFailed},
		{"an end with the last byte", []randomStep{{32, io.EOF}}, 32, nil},
		{"an end before it is filled", []randomStep{{10, io.EOF}}, 10, io.ErrUnexpectedEOF},
		{"pieces", []randomStep{{1, nil}, {15, nil}, {16, nil}}, 32, nil},
		{"empty reads up to the limit", steps(maxIdleRandomReads, randomStep{}), 0, io.ErrNoProgress},
		{"empty reads below the limit", append(steps(maxIdleRandomReads-1, randomStep{}), randomStep{32, nil}), 32, nil},
		{"more bytes than it was given", []randomStep{{4, nil}, {29, nil}}, 4, errRandomCount},
		{"a negative count", []randomStep{{-1, nil}}, 0, errRandomCount},
	} {
		t.Run(c.name, func(t *testing.T) {
			useSystemRandom(t, &scriptedRandom{steps: c.steps})
			read, err := readSystemRandom(make([]byte, 32))
			if read != c.read {
				t.Errorf("readSystemRandom read %d bytes, want %d", read, c.read)
			}
			if c.err == nil && err != nil || c.err != nil && !errors.Is(err, c.err) {
				t.Errorf("the error is %v, want %v", err, c.err)
			}
		})
	}
}

// A source that reports a failure together with the bytes of an
// identifier fails NewOneTimePreKeys, which hands back no key.
func TestNewOneTimePreKeysRefusesTheBytesOfAFailingSource(t *testing.T) {
	f := newProtocolFixture(t)
	useSystemRandom(t, &scriptedRandom{steps: []randomStep{{16, errSourceFailed}}})
	keys, err := f.b.NewOneTimePreKeys(f.spk, 1)
	if !errors.Is(err, errSourceFailed) {
		t.Errorf("the error is %v, want one that wraps %v", err, errSourceFailed)
	}
	if keys != nil {
		t.Error("NewOneTimePreKeys returned keys together with the failure")
	}
}

// A random source that ends before a request is filled fails every operation
// that draws from it with an error that wraps io.ErrUnexpectedEOF, whether
// the source ends before the first byte, after one, or one short of the
// request. No operation hands back a key or an identifier made from the part
// it did read. The one-time prekey identifiers are what draws from it.
func TestRandomSourceEndingEarlyFailsEveryDraw(t *testing.T) {
	f := newProtocolFixture(t)

	for _, site := range []struct {
		name string
		// The sizes of the requests the operation makes, in order.
		draws []int
		// call runs the operation and reports whether it returned anything
		// a caller could use.
		call func() (usable bool, err error)
	}{
		{name: "NewOneTimePreKeys", draws: []int{16, 16}, call: func() (bool, error) {
			keys, err := f.b.NewOneTimePreKeys(f.spk, 2)
			return keys != nil, err
		}},
	} {
		filled := 0
		for _, size := range site.draws {
			for _, n := range []int{0, 1, size - 1} {
				available := filled + n
				t.Run(fmt.Sprintf("%s/the source ends after %d bytes", site.name, available), func(t *testing.T) {
					endSystemRandomAfter(t, available)
					usable, err := site.call()
					if !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Errorf("the error is %v, want one that wraps io.ErrUnexpectedEOF", err)
					}
					if usable {
						t.Error("the operation returned output together with the failure")
					}
				})
			}
			filled += size
		}
	}
}

// Key generation draws nothing from the package's random source: with that
// source ended before its first byte, an identity, an X25519 key pair and a
// signed prekey are generated, and with it ended after the identifiers of
// two one-time prekeys, those two are generated, with distinct keys.
func TestKeyGenerationDrawsNothingFromThePackagesRandomSource(t *testing.T) {
	f := newProtocolFixture(t)
	t.Run("the source ended before its first byte", func(t *testing.T) {
		endSystemRandomAfter(t, 0)
		id, err := NewIdentity()
		if err != nil {
			t.Fatalf("NewIdentity: %v", err)
		}
		defer id.Zero()
		public, private, err := newX25519KeyPair()
		if err != nil || private == nil || public == ([32]byte{}) {
			t.Fatalf("X25519 key pair generation: %v", err)
		}
		zero(private)
		spk, err := id.NewSignedPreKey(SignParams{Context: "test-spk-v1", PartyID: "bob", Timestamp: f.now})
		if err != nil {
			t.Fatalf("NewSignedPreKey: %v", err)
		}
		spk.Zero()
	})
	t.Run("the source ended after two identifiers", func(t *testing.T) {
		endSystemRandomAfter(t, 2*16)
		keys, err := f.b.NewOneTimePreKeys(f.spk, 2)
		if err != nil {
			t.Fatalf("NewOneTimePreKeys: %v", err)
		}
		defer zeroOneTimePreKeys(keys)
		a, b := keys[0].Public(), keys[1].Public()
		if a.X25519 == b.X25519 || a.MLKEM == b.MLKEM {
			t.Fatal("two one-time prekeys hold the same key")
		}
	})
}

// readSystemRandom reports how much of the request it filled, and maps the
// plain end of the source to io.ErrUnexpectedEOF.
func TestReadSystemRandomReportsAnEndedSource(t *testing.T) {
	for _, n := range []int{0, 1, 31} {
		t.Run(fmt.Sprintf("the source ends after %d bytes", n), func(t *testing.T) {
			endSystemRandomAfter(t, n)
			read, err := readSystemRandom(make([]byte, 32))
			if read != n {
				t.Errorf("readSystemRandom read %d bytes, want %d", read, n)
			}
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("the error is %v, want one that wraps io.ErrUnexpectedEOF", err)
			}
		})
	}
}

// Session.Seal takes its nonce from the AES-GCM of
// cipher.NewGCMWithRandomNonce, which draws it inside Go's cryptographic
// module, and draws nothing from the package's random source: with that
// source ended before its first byte, two Seals succeed, under two
// different nonces, and the peer opens both.
func TestSessionSealDrawsItsNonceInsideTheModule(t *testing.T) {
	f := newProtocolFixture(t)
	sealer, opener, _ := f.sessions(t)
	defer sealer.Zero()
	defer opener.Zero()
	endSystemRandomAfter(t, 0)
	var nonces [2][]byte
	for i := range nonces {
		nonce, ciphertext, err := sealer.Seal([]byte("plaintext"), nil)
		if err != nil {
			t.Fatalf("Seal with the package's random source ended: %v", err)
		}
		if len(nonce) != sessionNonceSize {
			t.Fatalf("Seal returned a nonce of %d bytes, want %d", len(nonce), sessionNonceSize)
		}
		if opened, err := opener.Open(nonce, ciphertext, nil); err != nil || string(opened) != "plaintext" {
			t.Fatalf("Open of the sealed record = %q, %v", opened, err)
		}
		nonces[i] = nonce
	}
	if string(nonces[0]) == string(nonces[1]) {
		t.Fatalf("two Seals used the same nonce %x", nonces[0])
	}
}
