// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"math"
	"strings"
	"testing"
	"time"

	"edo.dev/ake"
)

func TestReferenceKDFsMatchCryptoHKDF(t *testing.T) {
	secret := sha512.Sum384([]byte("reference cluster secret"))
	wantInitial, err := hkdf.Key(sha512.New384, secret[:], nil, "ake-reference-initial-key-v1", GroupKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	gotInitial := initialClusterKey(secret[:])
	if !bytes.Equal(gotInitial, wantInitial) {
		t.Fatalf("initial cluster key = %x, crypto/hkdf = %x", gotInitial, wantInitial)
	}
	zeroBytes(gotInitial)
	zeroBytes(wantInitial)

	epochDigest := sha512.Sum384([]byte("reference epoch key"))
	epochKey := [32]byte(epochDigest[:32])
	const epochID, sender = "epoch-1", "alice"
	info := groupLP(nil, []byte("ake-ref-group-sender-v1"))
	info = groupLP(info, []byte(epochID))
	info = groupLP(info, []byte(sender))
	wantSender, err := hkdf.Key(sha512.New384, epochKey[:], nil, string(info), GroupKeyLen)
	if err != nil {
		t.Fatal(err)
	}
	gotSender, err := groupSenderKey(epochKey[:], epochID, sender)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSender, wantSender) {
		t.Fatalf("group sender key = %x, crypto/hkdf = %x", gotSender, wantSender)
	}
	zeroBytes(gotSender)
	zeroBytes(wantSender)
}

// The sender of a group message is a party id, and the reference holds it
// to the rule the library has for one: not empty, at most ake.MaxPartyIDLen
// bytes and valid UTF-8. No subkey is derived for another, and GroupOpen
// refuses a message that names one although the message is sealed under
// the subkey that id would select: the refusal is of the id, and comes
// before any key.
func TestGroupSenderIDIsHeldToThePartyIDRule(t *testing.T) {
	epochKey := make([]byte, GroupKeyLen)
	if _, err := rand.Read(epochKey); err != nil {
		t.Fatal(err)
	}
	const epochID = "epoch-1"
	for name, sender := range map[string]string{
		"a party id":                     "bob",
		"an id of the greatest length":   strings.Repeat("a", ake.MaxPartyIDLen),
		"an id of text beyond one byte":  strings.Repeat("é", ake.MaxPartyIDLen/2),
		"an id with a control character": "bob\x00",
	} {
		if key, err := groupSenderKey(epochKey, epochID, sender); err != nil || len(key) != GroupKeyLen {
			t.Errorf("%s: a subkey of %d bytes, %v; want one of %d", name, len(key), err, GroupKeyLen)
		}
	}

	bob := newTestParty(t, "bob", NewDirectory())
	bob.setGroupKey(epochID, epochKey)
	for name, sender := range map[string]string{
		"an empty id":                    "",
		"an id one byte too long":        strings.Repeat("a", ake.MaxPartyIDLen+1),
		"an id that ends in a byte 0xff": "alice\xff",
		"a continuation byte by itself":  "\x80",
		"a sequence cut short":           "alic\xc3",
	} {
		if key, err := groupSenderKey(epochKey, epochID, sender); err == nil || key != nil {
			t.Errorf("%s: groupSenderKey returned a subkey %v, %v; want none and an error", name, key != nil, err)
		}
		// The message a member with that id would have sealed.
		info := groupLP(nil, []byte("ake-ref-group-sender-v1"))
		info = groupLP(info, []byte(epochID))
		info = groupLP(info, []byte(sender))
		key, err := hkdf.Key(sha512.New384, epochKey, nil, string(info), GroupKeyLen)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := groupAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		sealed := aead.Seal(nil, nil, []byte("hello"), groupAAD(epochID, sender))
		message := &GroupMessage{KeyID: epochID, Sender: sender, Nonce: sealed[:groupNonceSize], Ciphertext: sealed[groupNonceSize:]}
		if plaintext, err := bob.GroupOpen(message); err == nil {
			t.Errorf("%s: GroupOpen opened a message that names it as its sender: %q", name, plaintext)
		}
	}
}

// Epoch timestamps are ordered by their Unix seconds. time.Unix wraps for
// seconds near the end of the int64 range, and the time.Time of such a
// number orders before every real time, so a floor read back as one would
// pass for a floor from the far past: the next signed prekey would be
// stamped with the clock's second, below the floor, and a floor at Publish
// would be replaced by an earlier one.
func TestEpochTimestampsAreOrderedByTheirUnixSeconds(t *testing.T) {
	// The first second whose time.Time has wrapped.
	const wrapped = math.MaxInt64 - 62135596800 + 1
	now := time.Now().UTC().Truncate(time.Second)
	far := time.Unix(wrapped+10, 0).UTC()
	if far.Unix() != wrapped+10 || !far.Before(now) {
		t.Fatalf("the time.Time of second %d has the second %d and is before the present %v: the test needs one that kept its second and orders before the present", int64(wrapped+10), far.Unix(), far.Before(now))
	}
	if !timestampBefore(now, far) || timestampBefore(far, now) || timestampBefore(now, now) {
		t.Errorf("timestampBefore orders the present and second %d as time.Time does, not by their seconds", far.Unix())
	}
	if earlier := now.Add(-time.Hour); !timestampBefore(earlier, now) || timestampBefore(now, earlier) {
		t.Error("timestampBefore does not order two real times")
	}

	bob := newTestParty(t, "bob", NewDirectory())
	setFloor := func(floor time.Time) {
		bob.backend.mu.Lock()
		bob.backend.timestampFloor = floor
		bob.backend.mu.Unlock()
	}
	// The clock leads the floor: the clock's second.
	setFloor(now.Add(-time.Hour))
	params, err := bob.nextSignParams()
	if err != nil {
		t.Fatal(err)
	}
	if got := params.Timestamp; timestampBefore(got, now) || got.Unix() > now.Unix()+5 {
		t.Errorf("with a floor an hour back the next signed prekey is stamped %v, want the present %v", got, now)
	}
	// A floor far enough ahead that its successor would exceed the skew a
	// peer accepts is refused instead of publishing an unverifiable epoch.
	ahead := now.Add(time.Hour)
	setFloor(ahead)
	if _, err := bob.nextSignParams(); err == nil {
		t.Fatal("a floor an hour ahead produced another signed-prekey timestamp")
	}
	// A floor whose time.Time orders before the present leads it all the
	// same.
	setFloor(far)
	if _, err := bob.nextSignParams(); err == nil {
		t.Fatalf("a floor at second %d produced another signed-prekey timestamp", far.Unix())
	}
	setFloor(time.Unix(math.MaxInt64, 0).UTC())
	if _, err := bob.nextSignParams(); err == nil {
		t.Fatal("a floor at MaxInt64 wrapped while choosing its successor")
	}

	// The floor at Publish. The backend raises its floor to the timestamp
	// of the epoch it publishes, and lowers it for none. Each epoch below
	// is stamped the second after the one published before it, and the
	// floor named is put in place between the staging of the epoch and its
	// publication, where the backend compares the two.
	setFloor(time.Time{})
	if err := bob.Publish(2); err != nil {
		t.Fatal(err)
	}
	floorAfterPublishing := func(floor func(epoch time.Time) time.Time) (was, after, published time.Time) {
		t.Helper()
		bob.backend.publishHook = func(attempt func() error) error {
			bob.backend.mu.Lock()
			for _, epoch := range bob.backend.epochs {
				if ts := epoch.spk.Params().Timestamp; timestampBefore(published, ts) {
					published = ts
				}
			}
			was = floor(published)
			bob.backend.timestampFloor = was
			bob.backend.mu.Unlock()
			return attempt()
		}
		defer func() { bob.backend.publishHook = nil }()
		if err := bob.RotateSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		// The epoch before leaves its grace period, so that the next
		// rotation is accepted.
		if err := bob.DropPreviousSignedPreKey(); err != nil {
			t.Fatal(err)
		}
		bob.backend.mu.Lock()
		after = bob.backend.timestampFloor
		if current := bob.backend.epochs[bob.backend.currentID].spk.Params().Timestamp; current.Unix() != published.Unix() {
			t.Fatalf("the epoch published is stamped %v, and the newest epoch staged %v", current, published)
		}
		// The next epoch is stamped after this one, whatever the floor was
		// made for the comparison.
		bob.backend.timestampFloor = published
		bob.backend.mu.Unlock()
		return was, after, published
	}
	// A floor below the epoch is raised to the epoch's timestamp.
	if was, after, published := floorAfterPublishing(func(epoch time.Time) time.Time { return epoch.Add(-time.Minute) }); after.Unix() != published.Unix() {
		t.Errorf("publishing an epoch stamped %v under a floor of %v left the floor at %v, want the epoch's timestamp", published, was, after)
	}
	// A floor above the epoch stays.
	if was, after, published := floorAfterPublishing(func(epoch time.Time) time.Time { return epoch.Add(time.Hour) }); after.Unix() != was.Unix() {
		t.Errorf("publishing an epoch stamped %v under a floor of %v left the floor at %v, want the floor kept", published, was, after)
	}
	// And so does one whose time.Time orders before the epoch's and whose
	// second is far after it.
	if _, after, published := floorAfterPublishing(func(time.Time) time.Time { return far }); after.Unix() != far.Unix() {
		t.Errorf("publishing an epoch stamped %v (second %d) under a floor at second %d left the floor at second %d: the floor was replaced by an earlier one",
			published, published.Unix(), far.Unix(), after.Unix())
	}
}
