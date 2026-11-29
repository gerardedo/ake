// SPDX-License-Identifier: Apache-2.0

package reference_test

import (
	"fmt"

	"edo.dev/ake/internal/reference"
)

// Example wires the minimal two-party flow: publish a bundle, send one
// sealed message, receive it.
func Example() {
	dir := reference.NewDirectory()
	alice, err := reference.NewParty("alice", dir)
	if err != nil {
		fmt.Printf("create alice: %v\n", err)
		return
	}
	defer func() {
		if err := alice.Close(); err != nil {
			panic(err)
		}
	}()
	bob, err := reference.NewParty("bob", dir)
	if err != nil {
		fmt.Printf("create bob: %v\n", err)
		return
	}
	defer func() {
		if err := bob.Close(); err != nil {
			panic(err)
		}
	}()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		fmt.Printf("trust bob: %v\n", err)
		return
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		fmt.Printf("trust alice: %v\n", err)
		return
	}

	if err := bob.Publish(10); err != nil { // bob makes himself reachable
		fmt.Printf("publish bob: %v\n", err)
		return
	}

	env, err := alice.Send("bob", []byte("hello ake"))
	if err != nil {
		fmt.Printf("send to bob: %v\n", err)
		return
	}
	pt, err := bob.Receive(env)
	if err != nil {
		fmt.Printf("bob receive: %v\n", err)
		return
	}

	fmt.Printf("bob read: %s\n", pt)
	// Output: bob read: hello ake
}
