// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"crypto/rand"
	"errors"
	"io"
	"reflect"
)

// systemRandom is the system's random source as crypto/rand.Reader held it
// when the package was initialised: the operating system's generator,
// passed through Go's SP 800-90A DRBG in FIPS mode, unless something
// replaced it before then. The package draws two kinds of public transaction
// metadata from it: the 16 bytes of each one-time prekey identifier and the
// 32 bytes of each statement-key creation identifier. Neither value keys
// anything.
//
// No key comes from here. crypto/mldsa draws each ML-DSA identity and
// statement key, and each production signature's hedging randomness;
// crypto/ed25519 draws each Ed25519 identity and statement key; crypto/ecdh
// draws each identity, signed-prekey, one-time-prekey and ephemeral X25519
// key; and crypto/mlkem draws each ML-KEM key and encapsulation randomness
// from the generator of Go's cryptographic module (its SP 800-90A DRBG in
// FIPS mode, the operating system's generator otherwise), and none of them
// consults crypto/rand.Reader unless the program runs with
// GODEBUG=cryptocustomrand=1, which makes crypto/ed25519 and crypto/ecdh
// read crypto/rand.Reader as it is at the call, and not this copy; with
// fips140=only as well, Go 1.27 refuses an Ed25519 identity key from a reader
// other than the default one, and SPEC.md section 17 forbids the
// combination.
//
// A Session.Seal nonce, and so an Envelope's, does not come from here: the
// AES-GCM of cipher.NewGCMWithRandomNonce draws it inside Go's
// cryptographic module, from the module's own generator (its SP 800-90A
// DRBG in FIPS mode, the operating system's generator otherwise), which
// does not consult crypto/rand.Reader.
//
// crypto/rand.Reader is a package variable that any code in the program can
// assign, and crypto/rand.Read follows it. Reading through this copy means a
// later assignment to crypto/rand.Reader is not followed: a weak or
// deterministic reader installed there by a test harness or a dependency
// cannot make this package generate an identifier twice.
var systemRandom io.Reader = rand.Reader

// statementRandom is a separate immutable-in-use capture of the Go default
// cryptographic reader. Statement XMSS seeds are filled directly into their
// caller-owned arrays through it: using a throwaway public-key object would
// leave an inaccessible copy of the seed in that object's internal expanded
// state. The concrete-type check detects a reader replaced before package
// initialisation. A later assignment to crypto/rand.Reader cannot redirect
// this source.
//
// Go deliberately exposes neither the default reader's concrete type nor a
// predicate for it. The toolchain floor is Go 1.27, where the default is the
// non-pointer value crypto/internal/rand.reader. A future toolchain that
// changes that representation fails statement provisioning closed until this
// check is reviewed; other ake services do not depend on it.
var statementRandom = struct {
	reader  io.Reader
	trusted bool
}{
	reader:  rand.Reader,
	trusted: isGoDefaultRandomReader(rand.Reader),
}

func isGoDefaultRandomReader(reader io.Reader) bool {
	t := reflect.TypeOf(reader)
	return t != nil && t.Kind() == reflect.Struct &&
		t.PkgPath() == "crypto/internal/rand" && t.Name() == "reader"
}

func statementRandomAvailable() bool { return statementRandom.trusted }

// maxIdleRandomReads is how many reads in a row may return no bytes and no
// error before readSystemRandom gives up on its source.
const maxIdleRandomReads = 100

// errRandomCount reports a random source that claimed to have filled more
// than it was given.
var errRandomCount = errors.New("ake: random source reported more bytes than requested")

// readSystemRandom fills b from systemRandom. It returns the number of bytes
// read and an error if b was not filled or the source reported a failure. A
// source that ends before b is filled is reported as an error that wraps
// io.ErrUnexpectedEOF, whether it ends before the first byte or part-way
// through. Any other error of the source is returned as it is, also when it
// comes with the bytes that fill b: what a failing source gave is not used.
// io.EOF with the last bytes is the plain end of a source and no failure. A
// source that returns neither a byte nor an error maxIdleRandomReads times
// in a row fails with io.ErrNoProgress, and one that claims more bytes than
// it was given with errRandomCount.
func readSystemRandom(b []byte) (int, error) {
	return readRandom(systemRandom, b)
}

// readStatementRandom fills b from the separately captured Go default
// cryptographic reader. It refuses an unrecognized reader before reading any
// bytes, so statement provisioning cannot create period-zero state from a
// source another package installed before ake was initialized.
func readStatementRandom(b []byte) (int, error) {
	if !statementRandom.trusted {
		return 0, ErrStatementUnavailable
	}
	return readRandom(statementRandom.reader, b)
}

func readRandom(source io.Reader, b []byte) (int, error) {
	n, idle := 0, 0
	for n < len(b) {
		m, err := source.Read(b[n:])
		if m < 0 || m > len(b)-n {
			return n, errRandomCount
		}
		n += m
		switch {
		case err == nil && m > 0:
			idle = 0
		case err == nil:
			if idle++; idle == maxIdleRandomReads {
				return n, io.ErrNoProgress
			}
		case err != io.EOF:
			return n, err
		case n < len(b):
			return n, io.ErrUnexpectedEOF
		}
	}
	return n, nil
}
