// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"crypto/rand"
	"errors"
	"io"
)

// systemRandom is the system's random source as crypto/rand.Reader held it
// when the package was initialised: the operating system's generator,
// passed through Go's SP 800-90A DRBG in FIPS mode, unless something
// replaced it before then. Every secret this package draws itself comes
// from it: the cluster secret and group keys. A group-key identifier is a
// public SHA-384 digest derived from its key, not an independent draw. The
// nonce of each group message is not drawn here: it is drawn inside AES-GCM
// (groupAEAD) by Go's cryptographic module (its SP 800-90A DRBG in FIPS
// mode, the operating system's generator otherwise), never from
// crypto/rand.Reader.
//
// crypto/rand.Reader is a package variable that any code in the program can
// assign, and crypto/rand.Read follows it. Reading through this copy means a
// later assignment to crypto/rand.Reader is not followed: a weak or
// deterministic reader installed there by a test harness or a dependency
// cannot hand two clusters the same key. For its handshakes the ake package
// takes only public values from its own such copy, its one-time prekey
// identifiers, and draws its keys from Go's cryptographic module
// (crypto/mldsa, crypto/ed25519, crypto/ecdh and crypto/mlkem). Its
// statement service also takes statement-key creation identifiers, which
// are public, from that copy, and the XMSS seeds of its statement keys from
// a second capture of the default reader. This package draws its cluster
// secret and its group keys from this captured reader instead; a deployment
// draws its handshake keys as ake does.
var systemRandom io.Reader = rand.Reader

// maxIdleRandomReads is how many reads in a row may return no bytes and no
// error before readSystemRandom gives up on its source.
const maxIdleRandomReads = 100

// errRandomCount reports a random source that claimed to have filled more
// than it was given.
var errRandomCount = errors.New("reference: random source reported more bytes than requested")

// readSystemRandom fills b from systemRandom. It returns an error if b was
// not filled or the source reported a failure. A source that ends before b
// is filled is reported as an error that wraps io.ErrUnexpectedEOF, whether
// it ends before the first byte or part-way through. Any other error of the
// source is returned as it is, also when it comes with the bytes that fill
// b: what a failing source gave is not used, and no key is made from it.
// io.EOF with the last bytes is the plain end of a source and no failure. A
// source that returns neither a byte nor an error maxIdleRandomReads times
// in a row fails with io.ErrNoProgress, and one that claims more bytes than
// it was given with errRandomCount.
func readSystemRandom(b []byte) error {
	n, idle := 0, 0
	for n < len(b) {
		m, err := systemRandom.Read(b[n:])
		if m < 0 || m > len(b)-n {
			return errRandomCount
		}
		n += m
		switch {
		case err == nil && m > 0:
			idle = 0
		case err == nil:
			if idle++; idle == maxIdleRandomReads {
				return io.ErrNoProgress
			}
		case err != io.EOF:
			return err
		case n < len(b):
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}
