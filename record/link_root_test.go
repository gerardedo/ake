// SPDX-License-Identifier: Apache-2.0

package record

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha512"
	"errors"
	"testing"

	"edo.dev/ake"
	"edo.dev/ake/internal/linkseam"
)

// testLinkBases consumes a fresh Session pair through the seam and returns
// the two bases.
func testLinkBases(t *testing.T) (initiator, responder linkBase) {
	t.Helper()
	a, b := testSessions(t)
	var ma, mb linkseam.Material
	if err := linkseam.Consume(a, &ma); err != nil {
		t.Fatal(err)
	}
	if err := linkseam.Consume(b, &mb); err != nil {
		t.Fatal(err)
	}
	setLinkBase(&initiator, &ma)
	setLinkBase(&responder, &mb)
	return initiator, responder
}

var (
	testSaltOne = bytes.Repeat([]byte{0x11}, linkSaltSize)
	testSaltTwo = bytes.Repeat([]byte{0x22}, linkSaltSize)
)

// Two ends that use the same salt share a channel. Under another salt the
// same handshake gives keys under which nothing of the first opens.
func TestSaltedChannelKeysDependOnTheSalt(t *testing.T) {
	baseA, baseB := testLinkBases(t)
	a, err := newSaltedChannel(&baseA, ChannelOptions{}, testSaltOne)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newSaltedChannel(&baseB, ChannelOptions{}, testSaltOne)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newSaltedChannel(&baseB, ChannelOptions{}, testSaltTwo)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := a.Seal([]byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(wire, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("record opened under another salt: %v", err)
	}
	if got, err := b.Open(wire, nil); err != nil || string(got) != "hello" {
		t.Fatalf("record under the same salt: %q, %v", got, err)
	}
	back, err := b.Seal([]byte("back"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a.Open(back, nil); err != nil || string(got) != "back" {
		t.Fatalf("reverse direction: %q, %v", got, err)
	}
}

// The root is zero-salt HKDF-SHA384 of the base with the framed responder
// salt as info, and the chains
// follow from it as they do for a Channel that NewChannel makes.
func TestSaltedChannelRootDerivation(t *testing.T) {
	baseA, _ := testLinkBases(t)
	info, err := ake.BuildAAD([]byte("ake-record-link-salted-root-v1"), testSaltOne)
	if err != nil {
		t.Fatal(err)
	}
	root, err := hkdf.Key(sha512.New384, baseA.key[:], nil, string(info), 32)
	if err != nil {
		t.Fatal(err)
	}
	var wantSend, wantReceive [32]byte
	if err := deriveChains((*[32]byte)(root), ake.RoleInitiator, initialEpoch, &wantSend, &wantReceive); err != nil {
		t.Fatal(err)
	}
	ch, err := newSaltedChannel(&baseA, ChannelOptions{}, testSaltOne)
	if err != nil {
		t.Fatal(err)
	}
	if ch.sendChain != wantSend {
		t.Fatal("the sending chain is not derived from the expanded root")
	}
}

func TestSaltedChannelRefusesAnotherSaltLength(t *testing.T) {
	baseA, _ := testLinkBases(t)
	for _, salt := range [][]byte{nil, testSaltOne[:15], append(bytes.Clone(testSaltOne), 0)} {
		if _, err := newSaltedChannel(&baseA, ChannelOptions{}, salt); !errors.Is(err, ake.ErrUsage) {
			t.Fatalf("salt of %d bytes: %v, want ErrUsage", len(salt), err)
		}
	}
	// A refused salt, like a refused option, takes nothing from the base.
	if _, err := newSaltedChannel(&baseA, ChannelOptions{ReplayWindow: MaxReplayWindow + 1}, testSaltOne); !errors.Is(err, ake.ErrUsage) {
		t.Fatalf("invalid options: %v, want ErrUsage", err)
	}
	if _, err := newSaltedChannel(&baseA, ChannelOptions{}, testSaltOne); err != nil {
		t.Fatalf("the base after refusals: %v", err)
	}
}

// A Link's channel and a Channel that NewChannel makes from the same handshake
// share no key: they are rooted in different exports.
func TestSaltedChannelIsApartFromThePlainRecordRoot(t *testing.T) {
	a, b := testSessions(t)
	plain, err := NewChannel(a, ChannelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var mb linkseam.Material
	if err := linkseam.Consume(b, &mb); err != nil {
		t.Fatal(err)
	}
	var base linkBase
	setLinkBase(&base, &mb)
	salted, err := newSaltedChannel(&base, ChannelOptions{}, testSaltOne)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := plain.Seal([]byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := salted.Open(wire, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("a record of the plain root opened on a Link channel: %v", err)
	}
}

// The four record types of a Link reach a Driver that a Link owns and are
// refused, as unknown types, by any other.
func TestDriverPassesLinkRecordTypesOnlyToALink(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	payload := bytes.Repeat([]byte{0x5a}, 16)
	for _, kind := range []byte{driverAnswer, driverEcho, driverReady, driverAbandoned} {
		frame, err := a.sealInner(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		out := dropped(t, "Link record type at a bare Driver", b, now, frame, ErrDriverRecord)
		if !out.Opened || out.inner != 0 || out.innerPayload != nil {
			t.Fatalf("type %#x at a bare Driver: opened=%v inner=%#x", kind, out.Opened, out.inner)
		}
	}
	b.link = true
	for _, kind := range []byte{driverAnswer, driverEcho, driverReady, driverAbandoned} {
		frame, err := a.sealInner(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		out := receive(t, "Link record type at a Link's Driver", b, now, frame)
		if !out.Opened || out.inner != kind || !bytes.Equal(out.innerPayload, payload) || out.Delivered {
			t.Fatalf("type %#x: opened=%v inner=%#x delivered=%v", kind, out.Opened, out.inner, out.Delivered)
		}
	}
	// A type beyond the Link's is unknown to both.
	frame, err := a.sealInner(driverAbandoned+1, nil)
	if err != nil {
		t.Fatal(err)
	}
	dropped(t, "reserved type at a Link's Driver", b, now, frame, ErrDriverRecord)

	// A record that did not open is not marked as opened.
	if out := dropped(t, "replay", b, now, frame, ErrReplay); out.Opened {
		t.Fatal("a replayed record is marked as opened")
	}
}

// A data record the owner does not deliver is taken back out of the count,
// so the next loss report is not one short.
func TestDriverUncountsARecordItsOwnerDidNotDeliver(t *testing.T) {
	a, b := testDrivers(t)
	now := driverEpochStart
	for _, frame := range sealData(t, a, 3) {
		receive(t, "data", b, now, frame)
	}
	b.uncountData()
	atB, _ := lossRekey(t, a, b, now)
	if atB.Lost != 1 {
		t.Fatalf("lost %d, want the one record that was not delivered", atB.Lost)
	}
}
