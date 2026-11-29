// SPDX-License-Identifier: Apache-2.0

package conformance

import (
	"context"
	"fmt"
	"testing"

	"edo.dev/ake"
)

var (
	benchBytes   []byte
	benchMessage *ake.InitialMessage
)

func BenchmarkIdentityGeneration(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		id, err := ake.NewIdentity()
		if err != nil {
			b.Fatal(err)
		}
		id.Zero()
	}
}

func BenchmarkSignedPreKeyGeneration(b *testing.B) {
	e := newEndpoint(b, "benchmark", 0)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		spk, err := e.id.NewSignedPreKey(e.params)
		if err != nil {
			b.Fatal(err)
		}
		spk.Zero()
	}
}

func BenchmarkOneTimePreKeyGeneration(b *testing.B) {
	e := newEndpoint(b, "benchmark", 0)
	for _, count := range []int{1, 100} {
		b.Run(fmt.Sprintf("n=%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				keys, err := e.id.NewOneTimePreKeys(e.spk, count)
				if err != nil {
					b.Fatal(err)
				}
				for _, key := range keys {
					key.Zero()
				}
			}
		})
	}
}

func BenchmarkHandshake(b *testing.B) {
	a := newEndpoint(b, "alice", 0)
	peer := newEndpoint(b, "bob", 1)
	verifiedBundle, _ := verifiedPeer(b, peer, 0)
	record := peer.otks[0].Public()
	b.Run("Initiate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			verifiedOTK, err := record.Verify(verifiedBundle)
			if err != nil {
				b.Fatal(err)
			}
			b.StartTimer()
			s, message, err := ake.Initiate(a.id, verifiedBundle, verifiedOTK, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
			if err != nil {
				b.Fatal(err)
			}
			benchMessage = message
			s.Zero()
		}
	})

	// Recreate the same persisted OTK outside each timed interval so Accept
	// measures verification, atomic consumption and key agreement rather than
	// key generation or fixture setup.
	spkPublic, _ := peer.spk.Public()
	xPrivate, kemSeed, err := peer.otks[0].Private()
	if err != nil {
		b.Fatal(err)
	}
	defer clear(kemSeed)
	verifiedOTK, err := record.Verify(verifiedBundle)
	if err != nil {
		b.Fatal(err)
	}
	_, message, err := ake.Initiate(a.id, verifiedBundle, verifiedOTK, ake.InitiateOptions{InitiatorID: "alice", AppInfo: testSessionInfo})
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Accept", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			pair, err := peer.id.OneTimePreKeyFromPrivate(ake.OneTimePreKeyRestoreParams{
				SignParams:           peer.params,
				SignedPreKeyPublic:   spkPublic,
				ID:                   record.ID,
				ExpectedX25519Public: record.X25519,
				ExpectedMLKEMPublic:  record.MLKEM,
				X25519Private:        xPrivate,
				MLKEMSeed:            kemSeed,
				Signature:            record.Signature,
			})
			if err != nil {
				b.Fatal(err)
			}
			store := &preKeyStore{keys: map[ake.OneTimePreKeyID]*ake.OneTimePreKeyPair{pair.ID(): pair}}
			b.StartTimer()
			pending, err := ake.Accept(context.Background(), peer.id, peer.spk, store, message, ake.AcceptOptions{
				ExpectedInitiatorID: "alice",
				ExpectedIdentity:    a.id.Public(),
				ExpectedAppInfo:     testSessionInfo,
			})
			b.StopTimer()
			if err != nil {
				b.Fatal(err)
			}
			pending.Zero()
			b.StartTimer()
		}
	})
}

func BenchmarkSession(b *testing.B) {
	_, _, initiator, receiver, _, _ := sessions(b)
	for _, size := range []int{0, 1024, 64 * 1024} {
		plaintext := make([]byte, size)
		name := fmt.Sprintf("bytes=%d", size)
		b.Run(name+"/Seal", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				nonce, ciphertext, err := initiator.Seal(plaintext, nil)
				if err != nil {
					b.Fatal(err)
				}
				benchBytes = nonce
				benchBytes = ciphertext
			}
		})
		nonce, ciphertext, err := initiator.Seal(plaintext, nil)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(name+"/Open", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				opened, err := receiver.Open(nonce, ciphertext, nil)
				if err != nil {
					b.Fatal(err)
				}
				benchBytes = opened
			}
		})
	}
}

func BenchmarkPublicRecordWire(b *testing.B) {
	e := newEndpoint(b, "wire", 1)
	bundle, err := ake.NewBundle(e.id, e.spk)
	if err != nil {
		b.Fatal(err)
	}
	otk := e.otks[0].Public()
	for name, marshal := range map[string]func() ([]byte, error){
		"Bundle":        bundle.Marshal,
		"OneTimePreKey": otk.Marshal,
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				wire, err := marshal()
				if err != nil {
					b.Fatal(err)
				}
				benchBytes = wire
			}
		})
	}
}
