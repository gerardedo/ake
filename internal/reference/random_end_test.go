// SPDX-License-Identifier: Apache-2.0

package reference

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

// readSystemRandom fails closed: an error that comes with the bytes that
// fill the request fails the read, as does an end before it is filled, a
// source that stops making progress, and one that claims more than it was
// given. An end that comes with the last byte succeeds. NewCluster, whose
// secret is the first thing it draws, makes no cluster from the bytes of a
// failing source.
func TestReadSystemRandomFailsClosed(t *testing.T) {
	idle := make([]randomStep, maxIdleRandomReads)
	for _, c := range []struct {
		name  string
		steps []randomStep
		err   error
	}{
		{"an error with the bytes that fill it", []randomStep{{32, errSourceFailed}}, errSourceFailed},
		{"an end joined with an error", []randomStep{{32, errors.Join(io.EOF, errSourceFailed)}}, errSourceFailed},
		{"an end with the last byte", []randomStep{{32, io.EOF}}, nil},
		{"an end before it is filled", []randomStep{{10, io.EOF}}, io.ErrUnexpectedEOF},
		{"empty reads up to the limit", idle, io.ErrNoProgress},
		{"empty reads below the limit", append(idle[1:len(idle):len(idle)], randomStep{32, nil}), nil},
		{"more bytes than it was given", []randomStep{{33, nil}}, errRandomCount},
	} {
		t.Run(c.name, func(t *testing.T) {
			useSystemRandom(t, &scriptedRandom{steps: c.steps})
			err := readSystemRandom(make([]byte, 32))
			if c.err == nil && err != nil || c.err != nil && !errors.Is(err, c.err) {
				t.Errorf("the error is %v, want %v", err, c.err)
			}
		})
	}
	t.Run("NewCluster with an error that comes with its secret", func(t *testing.T) {
		useSystemRandom(t, &scriptedRandom{steps: []randomStep{{32, errSourceFailed}}})
		cluster, err := NewCluster()
		if !errors.Is(err, errSourceFailed) {
			t.Errorf("the error is %v, want one that wraps %v", err, errSourceFailed)
		}
		if cluster != nil {
			t.Error("NewCluster returned a cluster together with the failure")
		}
	})
}

// A random source that ends before a request is filled fails every operation
// of this package that draws from it with an error that wraps
// io.ErrUnexpectedEOF, whether the source ends before the first byte, after
// one, or one short of the request. No operation hands back a cluster or a
// group key made from the part it did read. A group message draws nothing
// from this source: its nonce is drawn by Go's cryptographic module (its SP
// 800-90A DRBG in FIPS mode, the operating system's generator otherwise),
// never from crypto/rand.Reader.
func TestRandomSourceEndingEarlyFailsEveryDraw(t *testing.T) {
	// The party's own keys come from the ake package's source, which this
	// test leaves alone.
	party, err := NewParty("sender", NewDirectory())
	if err != nil {
		t.Fatal(err)
	}
	defer party.Close()
	keyID, key, err := newGroupKey()
	if err != nil {
		t.Fatal(err)
	}
	defer zeroBytes(key)

	for _, site := range []struct {
		name string
		// The sizes of the requests the operation makes, in order.
		draws []int
		// call runs the operation and reports whether it returned anything
		// a caller could use.
		call func() (usable bool, err error)
	}{
		{name: "NewCluster", draws: []int{32}, call: func() (bool, error) {
			cluster, err := NewCluster()
			return cluster != nil, err
		}},
		{name: "group key generation", draws: []int{GroupKeyLen}, call: func() (bool, error) {
			id, key, err := newGroupKey()
			return id != "" || key != nil, err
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
	t.Run("a group message with the source ended before its first byte", func(t *testing.T) {
		endSystemRandomAfter(t, 0)
		message, err := party.groupSeal(key, keyID, []byte("plaintext"))
		if err != nil || message == nil || len(message.Nonce) != groupNonceSize {
			t.Fatalf("groupSeal: %v; want a message with a nonce of %d bytes", err, groupNonceSize)
		}
	})
}

func TestFirstMemberJoinRollsBackWhenGroupKeyGenerationFails(t *testing.T) {
	cluster, err := NewCluster()
	if err != nil {
		t.Fatal(err)
	}
	endSystemRandomAfter(t, 0)
	party, err := cluster.Join("alice")
	if !errors.Is(err, io.ErrUnexpectedEOF) || party != nil {
		t.Fatalf("first join with failed group-key entropy = %v, %v; want nil and unexpected EOF", party, err)
	}
	if len(cluster.members) != 0 || cluster.coordinator != "" || cluster.committedGroupKeyID != "" {
		t.Fatal("failed first join left a member or group epoch in the cluster")
	}
	if _, _, err := cluster.dir.FetchForHandshake("alice"); err == nil {
		t.Fatal("failed first join left the member published in the directory")
	}
	cluster.destroy()
}
