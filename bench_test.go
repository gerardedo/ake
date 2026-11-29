// SPDX-License-Identifier: Apache-2.0

package ake

import (
	"context"
	"errors"
	"testing"
)

// BenchmarkAcceptForgedSignature measures the public-input rejection path.
// The OTK is never consumed, so every iteration exercises the same complete
// message and authoritative public record.
func BenchmarkAcceptForgedSignature(b *testing.B) {
	f := newProtocolFixture(b)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "benchmark-forged-accept-v1"})
	if err != nil {
		b.Fatal(err)
	}
	msg.InitiatorSignature[0] ^= 1
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = "benchmark-forged-accept-v1"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts); !errors.Is(err, ErrAuthentication) {
			b.Fatalf("Accept = %v, want ErrAuthentication", err)
		}
	}
}

// BenchmarkAcceptUnavailableOneTimePreKey measures the opaque rejection path
// for a canonical one-time-prekey id that the authoritative store never
// issued.
func BenchmarkAcceptUnavailableOneTimePreKey(b *testing.B) {
	f := newProtocolFixture(b)
	_, msg, err := Initiate(f.a, f.peer, f.peerOTK, InitiateOptions{InitiatorID: "alice", AppInfo: "benchmark-unavailable-accept-v1"})
	if err != nil {
		b.Fatal(err)
	}
	msg.OneTimePreKeyID = OneTimePreKeyID{value: "00000000000000000000000000000000"}
	opts := protocolAcceptOptions(f)
	opts.ExpectedAppInfo = "benchmark-unavailable-accept-v1"
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := Accept(context.Background(), f.b, f.spk, f.store, msg, opts); !errors.Is(err, ErrAuthentication) {
			b.Fatalf("Accept = %v, want ErrAuthentication", err)
		}
	}
}
