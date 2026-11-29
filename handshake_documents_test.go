// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// handshakeCountProblems compares the README's count of what one handshake
// agrees on, read from its folded text, with the X25519 exchanges and the
// ML-KEM encapsulations one handshake makes. It returns what differs.
func handshakeCountProblems(readme string, exchanges, encapsulations int) []string {
	found := regexp.MustCompile(`(\w+) X25519 DH contributions and (\w+) one-time ML-KEM shared secrets?;`).FindAllStringSubmatch(readme, -1)
	if len(found) != 1 {
		return []string{fmt.Sprintf("README.md has %d counts of the X25519 contributions and ML-KEM secrets, want one", len(found))}
	}
	var problems []string
	for i, made := range []int{exchanges, encapsulations} {
		what := []string{"X25519 DH contributions", "one-time ML-KEM shared secrets"}[i]
		if stated, ok := statedCount(found[0][i+1]); !ok || stated != made {
			problems = append(problems, fmt.Sprintf("README.md states %q %s, and one handshake makes %d", found[0][i+1], what, made))
		}
	}
	return problems
}

// The README's list of what one handshake agrees on counts the X25519
// contributions and the ML-KEM shared secrets that Initiate and Accept
// compute: every exchange either makes goes through the X25519 function it
// is given, and every encapsulation through the ML-KEM one.
func TestReadmeCountsTheExchangesAndTheKEMSecretOfAHandshake(t *testing.T) {
	f := newProtocolFixture(t)
	initiated := &recordedExchange{}
	encapsulations := 0
	encapsulate := func(pub []byte) ([]byte, [MLKEMCiphertextSize]byte, error) {
		encapsulations++
		return kemEncapsulate(pub)
	}
	session, msg, err := initiateExchange(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "test-session-v1"},
		newX25519KeyPair, encapsulate, nil, initiated.exchange,
		func(state *identityState, message []byte) ([]byte, error) {
			return signComposite(state, message, false)
		})
	if err != nil {
		t.Fatal(err)
	}
	session.Zero()
	accepted := &recordedExchange{}
	decapsulations := 0
	decapsulate := func(k *kemPrivate, ct []byte) ([]byte, error) {
		decapsulations++
		return k.decapsulate(ct)
	}
	pending, err := acceptExchange(context.Background(), f.b, f.spk, f.store, msg, protocolAcceptOptions(f), decapsulate, nil, accepted.exchange)
	if err != nil {
		t.Fatal(err)
	}
	pending.Zero()
	if len(initiated.scalars) != len(accepted.scalars) || encapsulations != decapsulations {
		t.Fatalf("Initiate made %d exchanges and %d encapsulations, Accept %d exchanges and %d decapsulations",
			len(initiated.scalars), encapsulations, len(accepted.scalars), decapsulations)
	}
	for _, problem := range handshakeCountProblems(foldDocument(t, "README.md"), len(accepted.scalars), decapsulations) {
		t.Error(problem)
	}
}

// listedNames returns, sorted, the names a list written with commas and a
// final "and" holds.
func listedNames(list string) []string {
	names := strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
	names = slices.DeleteFunc(names, func(word string) bool { return word == "and" })
	slices.Sort(names)
	return names
}

// textFormListProblems compares the package documentation's list of the
// types with a text form, read from its folded text, with the fixed-size
// byte arrays each package declares, by directory. It returns what
// differs.
func textFormListProblems(doc string, declared map[string][]string) []string {
	parts := []struct{ dir, before, after string }{
		{".", "which MarshalText writes and UnmarshalText reads back and nothing else: ", ", and in package prekey "},
		{"prekey", ", and in package prekey ", " and in package record "},
		{"record", " and in package record ", ". "},
	}
	var problems []string
	for _, part := range parts {
		_, rest, found := strings.Cut(doc, part.before)
		list, _, foundEnd := strings.Cut(rest, part.after)
		if !found || !foundEnd {
			problems = append(problems, fmt.Sprintf("doc.go has no list of the types with a text form between %q and %q", part.before, part.after))
			continue
		}
		want := slices.Sorted(slices.Values(declared[part.dir]))
		if listed := listedNames(list); !slices.Equal(listed, want) {
			problems = append(problems, fmt.Sprintf("doc.go lists %v as the types of %s with a text form, and the package declares %v", listed, part.dir, want))
		}
	}
	return problems
}

// The package documentation names the types with a text form, by package,
// and they are exactly the fixed-size byte arrays each package declares,
// every one of which has a text form (TestFixedSizeByteValuesHaveATextForm).
func TestPackageDocumentationListsEveryTypeWithATextForm(t *testing.T) {
	declared := map[string][]string{}
	for _, dir := range []string{".", "prekey", "record"} {
		var secret []string
		if dir == "." {
			secret = fixedSizeSecrets
		}
		arrays, _ := byteArraysWithoutText(t, dir, secret)
		declared[dir] = arrays
	}
	for _, problem := range textFormListProblems(foldDocument(t, "doc.go"), declared) {
		t.Error(problem)
	}
}

// The purpose records of sections 12 and 13 are sealed with Session.Seal,
// whose additional data section 9 calls CallerAAD, under the labels the
// known-answer vectors use. Sections 9 and 16 say which of their
// requirements bind the application and not the library, and section 16
// what of a context error the text of ErrStore shows.
func TestSpecificationStatesThePurposeRecordAADAndWhatBindsTheApplication(t *testing.T) {
	spec := foldDocument(t, "SPEC.md")
	for _, sentence := range []string{
		`CallerAAD = "` + katPurposeLabel + `"`,
		`CallerAAD = "` + katLinkPurposeLabel + `"`,
		"These requirements on the cache bind the application that supports retransmission: " +
			"the library keeps no cache of failed pending sessions, so nothing in it enforces them.",
		"The requirements of section 9 on the retransmission cache of failed pending sessions and on the rate of resent replies, " +
			"and the bound on the grace window below, bind the application in the same way: " +
			"the library keeps no such cache, resends no reply and sets no grace limit.",
		"and the text of that context error is the only text of the cause that follows.",
	} {
		if strings.Count(spec, sentence) != 1 {
			t.Errorf("SPEC.md does not say, once: %s", sentence)
		}
	}
}
