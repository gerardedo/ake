// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"time"
)

// Example_delivery runs a Delivery at each end of one record.Link over a
// record path that loses every third frame. Each end passes its messages to
// Send, and each receives the other's once and in the order they were sent,
// whichever frames the path dropped: both ends keep their Delivery from
// start to end, which is the condition for "once". The example runs on one
// goroutine; an application with more makes one call on a Delivery at a
// time, and may make its calls on the Link from any goroutine.
//
// A LinkPair brings the channel up. From then on the example drives the two
// Deliveries itself, as an application does: every frame that arrives goes
// to Delivery.Receive, Delivery.Tick runs when Delivery.Wake says so, and
// what an output holds in Send goes on the path. On this path the Links ask
// for nothing more; an application also acts on DeliveryOutput.Link, as
// LinkPair does on a Link's output.
//
// The example's dispatcher reads Delivered and Send alone, and it checks
// that nothing else comes up on this path. An application also handles the
// rest of a DeliveryOutput. On SealError it acts on the rest of the output
// and calls Link.Rebuild; the queue keeps the message that Send accepted,
// and passing it to Send again would deliver it twice. Stalled reports
// messages that wait unacknowledged, at which the application waits or
// probes (DeliveryUnacknowledged). PeerRestarted, with Unconfirmed, says
// that the peer made a new Delivery and that the first Unconfirmed of this
// end's unacknowledged messages may reach the peer's application twice,
// which application deduplication has to absorb.
func Example_delivery() {
	dir := NewDirectory()
	alice, err := NewParty("alice", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = alice.Close() }()
	bob, err := NewParty("bob", dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = bob.Close() }()
	if err := alice.Trust("bob", bob.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := bob.Trust("alice", alice.PublicIdentity()); err != nil {
		panic(err)
	}
	if err := alice.Publish(8); err != nil {
		panic(err)
	}
	if err := bob.Publish(8); err != nil {
		panic(err)
	}
	pair, err := NewLinkPair(alice, bob, "example-delivery")
	if err != nil {
		panic(err)
	}
	defer pair.Close()
	for step := 0; !pair.Settled(); step++ {
		if step == 20 {
			panic("the pair did not settle")
		}
		pair.Advance(time.Second)
	}

	// One Delivery over each Link. It is the only caller of that Link's Seal
	// and Receive from here on, so the LinkPair is not advanced again.
	now := pair.now
	names := [2]string{"alice", "bob"}
	var ends [2]*Delivery
	for i, end := range []*linkEnd{pair.first, pair.second} {
		if ends[i], err = NewDelivery(end.link, DeliveryOptions{}); err != nil {
			panic(err)
		}
	}

	// The record path. It drops every third frame it is given, in whichever
	// direction, and puts the others in the receiving end's inbox. In each
	// step of the clock alice reads her inbox first and bob his after her,
	// so a frame alice sends reaches bob in the same step and one bob sends
	// reaches alice in the next.
	var inbox [2][][]byte
	var received [2][]string
	carried, lost := 0, 0
	act := func(from int, out DeliveryOutput) {
		if out.SealError != nil || out.Stalled != DeliveryNotStalled || out.PeerRestarted {
			panic("an output this example does not handle")
		}
		for _, message := range out.Delivered {
			received[from] = append(received[from], string(message))
		}
		for _, frame := range out.Send {
			carried++
			if carried%3 == 0 {
				lost++
				continue
			}
			inbox[1-from] = append(inbox[1-from], frame)
		}
	}
	send := func(from int, message string) {
		out, err := ends[from].Send(now, []byte(message))
		if err != nil {
			panic(err)
		}
		act(from, out)
	}

	send(0, "one")
	send(0, "two")
	send(1, "uno")
	send(0, "three")
	send(1, "dos")
	send(0, "four")

	// The application's loop: frames first, then the timer when it is due,
	// which it reads only from a Wake that is not zero. It needs no Tick of
	// its own at the start: a Delivery that no call has passed a time
	// reports one that has passed. The loop ends when each end has had
	// every message acknowledged.
	for step := 0; ends[0].Status().Queued+ends[1].Status().Queued > 0; step++ {
		if step == 400 {
			panic("the messages were not delivered")
		}
		now = now.Add(50 * time.Millisecond)
		for i := range ends {
			frames := inbox[i]
			inbox[i] = nil
			for _, frame := range frames {
				out, err := ends[i].Receive(now, frame)
				if err != nil {
					panic(err)
				}
				act(i, out)
			}
			if wake := ends[i].Wake(); !wake.IsZero() && !wake.After(now) {
				out, err := ends[i].Tick(now)
				if err != nil {
					panic(err)
				}
				act(i, out)
			}
		}
	}

	fmt.Println("the path lost frames:", lost > 0)
	for i, d := range ends {
		status := d.Status()
		fmt.Printf("%s received %q\n", names[i], received[i])
		fmt.Printf("%s sent %d, acknowledged %d\n", names[i], status.Sent, status.Acknowledged)
	}

	// Output:
	// the path lost frames: true
	// alice received ["uno" "dos"]
	// alice sent 4, acknowledged 4
	// bob received ["one" "two" "three" "four"]
	// bob sent 2, acknowledged 2
}
