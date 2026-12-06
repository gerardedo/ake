// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"io"
)

// writeName writes name to f, or "<nil>" for a nil value, and reads nothing
// else: the Format of a type that holds keys or messages shows its name
// alone. A nil f writes nothing.
func writeName(f fmt.State, name string, isNil bool) {
	if f == nil {
		return
	}
	if isNil {
		name = "<nil>"
	}
	_, _ = io.WriteString(f, name)
}

// Format writes "Cluster(…)" for every verb that fmt passes to it, %s, %x,
// %q and %#v included, and nothing of the Cluster's state: not its initial
// key, nor anything of its members. A nil Cluster prints as "<nil>". fmt
// passes it every verb but three: %p prints the pointer's address, %T the
// type, and %w, which a Cluster cannot take, being no error, has fmt print
// the Cluster's fields itself: the member names, and addresses in place of
// the members and of the initial key (clusterKeyHolder).
func (c *Cluster) Format(f fmt.State, _ rune) { writeName(f, "Cluster(…)", c == nil) }

// Format writes "Party(…)" for every verb that fmt passes to it, as
// Cluster.Format writes its name, and nothing of the Party's state: not its
// group keys, its initial key, its identity or its prekeys. With %w fmt
// prints the Party's fields itself, and an address in place of its group
// keys and initial key (partyKeyHolder).
func (p *Party) Format(f fmt.State, _ rune) { writeName(f, "Party(…)", p == nil) }

// Format writes "Delivery(…)" for every verb that fmt passes to it, as
// Cluster.Format writes its name, and nothing of the Delivery's state: not
// the messages it holds, its own that wait for an acknowledgement and the
// peer's that wait for one before them, nor its Link. Status reports the
// counts.
func (d *Delivery) Format(f fmt.State, _ rune) { writeName(f, "Delivery(…)", d == nil) }
