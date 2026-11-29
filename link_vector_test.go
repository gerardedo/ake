// SPDX-License-Identifier: Apache-2.0

package ake_test

import (
	"errors"
	"testing"
	"time"

	"edo.dev/ake"
	"edo.dev/ake/record"
)

// A Link names the channel of a handshake by the first eight bytes of the
// Session's channel-tag export. Here a Link is given the initiator's Session
// of each known-answer vector, and the vector's export says which tag its
// attempt must answer to: a frame under those eight bytes reaches the
// attempt, which refuses it for what it is, and a frame under the next eight
// names nothing the Link holds.
func TestLinkNamesAVectorsChannelByTheStartOfItsTagExport(t *testing.T) {
	now := time.Unix(1_750_000_000, 0)
	for _, v := range ake.VectorSessions(t) {
		t.Run(v.Name, func(t *testing.T) {
			l, err := record.NewLink(record.LinkOptions{
				Driver: record.DriverOptions{ResendInterval: time.Second, RekeyTimeout: 16 * time.Second},
				Local:  v.Local, Peer: v.Peer,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(l.Zero)
			if out, err := l.Tick(now); err != nil || !out.NeedHandshake {
				t.Fatalf("first Tick: handshake wanted=%v, %v", out.NeedHandshake, err)
			}
			if _, err := l.StartChannel(now, v.Session, []byte("handshake")); err != nil {
				t.Fatal(err)
			}
			dropped := func(tag []byte) error {
				t.Helper()
				// A record frame, which an attempt that waits for its answer
				// does not take.
				frame := append(append([]byte(nil), tag...), 0x00, 0x00)
				out, err := l.Receive(now, frame)
				if err != nil {
					t.Fatal(err)
				}
				return out.Dropped
			}
			export := v.ChannelTagExport
			if len(export) != 32 || string(export[:record.ChannelTagSize]) == string(export[record.ChannelTagSize:2*record.ChannelTagSize]) {
				t.Fatalf("the vector's tag export is %x", export)
			}
			if err := dropped(export[:record.ChannelTagSize]); !errors.Is(err, record.ErrMalformed) {
				t.Fatalf("a frame under the first eight bytes of the export: %v, want the attempt's refusal", err)
			}
			if err := dropped(export[record.ChannelTagSize : 2*record.ChannelTagSize]); !errors.Is(err, record.ErrNoChannel) {
				t.Fatalf("a frame under the next eight bytes: %v, want ErrNoChannel", err)
			}
		})
	}
}
