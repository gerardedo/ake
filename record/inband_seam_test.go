// SPDX-License-Identifier: Apache-2.0

package record_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
	"edo.dev/ake/record"
)

// The hybrid seams carry the primitives of an in-band rekey: an X25519 key
// pair, a shared secret and the check of a peer point, an ML-KEM-1024 key
// pair, an encapsulation and a decapsulation, and the verification of an
// identity's signatures on an offer and an answer.
func inbandSeamRoundTrip(t *testing.T) {
	t.Helper()
	alicePub, alicePriv, err := linkseam.X25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(alicePriv)
	bobPub, bobPriv, err := linkseam.X25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(bobPriv)
	atBob, err := linkseam.X25519(alicePriv, bobPub[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(atBob)
	atAlice, err := linkseam.X25519(bobPriv, alicePub[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(atAlice)
	if len(atBob) != 32 || !bytes.Equal(atBob, atAlice) {
		t.Fatalf("the two X25519 shared secrets differ: %x, %x", atBob, atAlice)
	}
	if err := linkseam.X25519CheckPublic(bobPub[:]); err != nil {
		t.Fatalf("a generated public key was refused: %v", err)
	}

	key, err := linkseam.KEMGenerate()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Zero()
	public, err := key.Public()
	if err != nil {
		t.Fatal(err)
	}
	sent, ct, err := linkseam.KEMEncapsulate(public[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sent)
	got, err := key.Decapsulate(ct[:])
	if err != nil {
		t.Fatal(err)
	}
	defer clear(got)
	if len(sent) != 32 || !bytes.Equal(sent, got) {
		t.Fatalf("the two ML-KEM-1024 shared secrets differ: %x, %x", sent, got)
	}

	// An identity's in-band signatures verify through the seam, against that
	// identity only.
	signer, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Zero()
	other, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Zero()
	binding := ake.SessionBinding{1, 2, 3}
	instance := [32]byte{4, 5, 6}
	offer := bytes.Repeat([]byte{7}, 1608)
	answer := append(bytes.Clone(offer[:8]), bytes.Repeat([]byte{8}, 1600)...)
	sigO, err := signer.SignInbandOffer(context.Background(), binding, instance[:], offer)
	if err != nil {
		t.Fatal(err)
	}
	sigA, err := signer.SignInbandAnswer(context.Background(), binding, instance[:], offer, answer)
	if err != nil {
		t.Fatal(err)
	}
	signerPublic, otherPublic := signer.Public(), other.Public()
	if !linkseam.VerifyInbandOffer(signerPublic[:], binding, instance, offer, sigO) || !linkseam.VerifyInbandAnswer(signerPublic[:], binding, instance, offer, answer, sigA) {
		t.Fatal("an identity's in-band signatures do not verify through the seam")
	}
	if linkseam.VerifyInbandOffer(otherPublic[:], binding, instance, offer, sigO) || linkseam.VerifyInbandAnswer(otherPublic[:], binding, instance, offer, answer, sigA) {
		t.Fatal("in-band signatures verify against another identity")
	}
}

func TestInbandSeamRoundTrip(t *testing.T) {
	inbandSeamRoundTrip(t)
}

func TestInbandSeamRefusals(t *testing.T) {
	_, priv, err := linkseam.X25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	var zero [32]byte
	// 2^255 - 18 is 1 modulo 2^255 - 19, an alias of the point 1 that is not
	// canonical; the top bit set is the other non-canonical form.
	nonCanonical := [32]byte{0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}
	highBit := [32]byte{9, 31: 0x80}
	for _, c := range []struct {
		name  string
		point []byte
		want  error
	}{
		{"zero point", zero[:], ake.ErrSmallOrderKey},
		{"non-canonical alias", nonCanonical[:], ake.ErrInvalidKey},
		{"high bit set", highBit[:], ake.ErrInvalidKey},
		{"short", zero[:31], ake.ErrInvalidKey},
	} {
		if err := linkseam.X25519CheckPublic(c.point); !errors.Is(err, c.want) {
			t.Errorf("%s: X25519CheckPublic = %v, want %v", c.name, err, c.want)
		}
		if out, err := linkseam.X25519(priv, c.point); !errors.Is(err, c.want) || out != nil {
			t.Errorf("%s: X25519 = %x, %v, want no output and %v", c.name, out, err, c.want)
		}
	}
}

// A copy of a KEM key handle reports ErrZeroed, for its encapsulation key and
// its decapsulation, once another copy zeroed the key, and does not return
// zero bytes as a key.
func TestInbandSeamKEMKeyZeroedThroughACopy(t *testing.T) {
	key, err := linkseam.KEMGenerate()
	if err != nil {
		t.Fatal(err)
	}
	other := key
	key.Zero()
	public, err := other.Public()
	if !errors.Is(err, ake.ErrZeroed) || public != [1568]byte{} {
		t.Fatalf("Public of a zeroed key = %d bytes, %v, want no key and ErrZeroed", len(public), err)
	}
	if ss, err := other.Decapsulate(make([]byte, 1568)); !errors.Is(err, ake.ErrZeroed) || ss != nil {
		t.Fatalf("Decapsulate of a zeroed key = %x, %v, want no secret and ErrZeroed", ss, err)
	}
}

// A private scalar its owner cleared is refused: X25519 would clamp the zero
// bytes to a fixed scalar, and the shared secret would follow from the
// peer's public key alone.
func TestInbandSeamX25519RefusesAClearedScalar(t *testing.T) {
	peer, peerPriv, err := linkseam.X25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(peerPriv)
	_, priv, err := linkseam.X25519Generate()
	if err != nil {
		t.Fatal(err)
	}
	clear(priv)
	if out, err := linkseam.X25519(priv, peer[:]); !errors.Is(err, ake.ErrInvalidKey) || out != nil {
		t.Fatalf("X25519 of a cleared scalar = %x, %v, want no secret and ErrInvalidKey", out, err)
	}
}

// fipsOnlySeam is the round trip of the hybrid seams as an exercise of
// TestRecordLayerWorksInFIPS140OnlyMode: the workflow test allows one FIPS
// 140-only test for the package, so the seams run in that test's copy.
func fipsOnlySeam(t *testing.T, exercises fipsExercises) {
	inbandSeamRoundTrip(t)
	exercises.done("fipsOnlySeam")
}

// fipsOnlyInband is an in-band rekey of a Channel pair, from the offer to
// both activations, with each message signed by its sender's identity and
// verified by the other end, followed by a record each way on the new
// epoch, as an exercise of TestRecordLayerWorksInFIPS140OnlyMode.
func fipsOnlyInband(t *testing.T, exercises fipsExercises) {
	aliceID, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer aliceID.Zero()
	bobID, err := ake.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	defer bobID.Zero()
	aliceSession, bobSession, cleanup, err := exampleSessionPairWithIdentities(aliceID, bobID, "record-fips/inband")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	alice, err := record.NewChannel(aliceSession, record.ChannelOptions{Signer: aliceID})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Zero()
	bob, err := record.NewChannel(bobSession, record.ChannelOptions{Signer: bobID})
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Zero()
	offer, err := alice.OfferInbandRekey(context.Background())
	if err != nil {
		t.Fatalf("OfferInbandRekey: %v", err)
	}
	answer, err := bob.AnswerInbandRekey(context.Background(), offer)
	if err != nil {
		t.Fatalf("AnswerInbandRekey: %v", err)
	}
	confirmation, err := alice.CompleteInbandRekey(answer)
	if err != nil {
		t.Fatalf("CompleteInbandRekey: %v", err)
	}
	reply, err := bob.AcceptRekeyConfirmation(confirmation)
	if err != nil {
		t.Fatal(err)
	}
	if err := alice.VerifyRekeyConfirmation(reply); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.ActivateRekey(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name     string
		from, to *record.Channel
	}{{"alice to bob", alice, bob}, {"bob to alice", bob, alice}} {
		sealed, err := c.from.Seal([]byte(c.name), nil)
		if err != nil {
			t.Fatalf("%s: Seal: %v", c.name, err)
		}
		opened, err := c.to.Open(sealed, nil)
		if err != nil || string(opened) != c.name {
			t.Fatalf("%s: Open = %q, %v", c.name, opened, err)
		}
		if c.to == bob {
			if _, err := bob.ActivateRekey(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []*record.Channel{alice, bob} {
		send, err := c.Epoch()
		if err != nil {
			t.Fatal(err)
		}
		receive, err := c.ReceiveEpoch()
		if err != nil || send != 1 || receive != 1 {
			t.Fatalf("after the in-band rekey: epochs %d and %d, %v; want 1 and 1", send, receive, err)
		}
	}
	exercises.done("fipsOnlyInband")
}
