// SPDX-License-Identifier: Apache-2.0

package reference

import (
	"fmt"
	"sync"

	"edo.dev/ake"
)

// Directory is an in-memory stand-in for an untrusted prekey directory. It
// publishes the signed medium-term bundle separately from individually signed
// hybrid one-time prekeys. FetchForHandshake atomically removes one public
// one-time record, so concurrent initiators cannot select the same record.
//
// Authenticity never comes from Directory: callers configure a trusted
// identity independently and verify both records. Availability, reservation
// fairness and rate limiting remain a deployment concern.
//
// FetchForHandshake serves the bundle and a one-time prekey in one reply,
// which the documentation of package record advises against for a
// deployment: a requester whose bundle does not verify, such as a peer that
// still expects a replaced node's identity key, has reserved a prekey it
// cannot use, and it is not given back. A deployment's directory serves the
// bundle by itself first, so that the requester verifies it before it
// reserves a prekey.
type Directory struct {
	mu      sync.Mutex
	bundles map[string][]byte
	otks    map[string][][]byte
}

// NewDirectory returns an empty directory.
func NewDirectory() *Directory {
	return &Directory{
		bundles: make(map[string][]byte),
		otks:    make(map[string][][]byte),
	}
}

// Publish replaces only a party's bundle. It is retained as a deliberate
// corruption/withdrawal seam in the illustrative tests; normal publication
// uses update, which replaces the bundle and its available OTK records
// atomically.
func (d *Directory) Publish(partyID string, wire []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.bundles[partyID] = append([]byte(nil), wire...)
}

// update atomically republishes a bundle and its currently available OTK
// records. listed contains the ids that have not been reserved, so a caller
// can retain them without accidentally republishing an in-flight key.
func (d *Directory) update(partyID string, build func(listed []ake.OneTimePreKeyID) ([]byte, []ake.OneTimePreKey, error)) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if stored, ok := d.bundles[partyID]; ok {
		if _, err := ake.UnmarshalBundle(stored); err != nil {
			return fmt.Errorf("reference: stored bundle for %q is corrupt: %w", partyID, err)
		}
	}
	listed := make([]ake.OneTimePreKeyID, 0, len(d.otks[partyID]))
	for _, wire := range d.otks[partyID] {
		record, err := ake.UnmarshalOneTimePreKey(wire)
		if err != nil {
			return fmt.Errorf("reference: stored one-time prekey for %q is corrupt: %w", partyID, err)
		}
		listed = append(listed, record.ID)
	}
	bundle, records, err := build(listed)
	if err != nil {
		return err
	}
	encoded := make([][]byte, 0, len(records))
	for _, record := range records {
		wire, err := record.Marshal()
		if err != nil {
			return fmt.Errorf("reference: encode one-time prekey for %q: %w", partyID, err)
		}
		encoded = append(encoded, wire)
	}
	d.bundles[partyID] = append([]byte(nil), bundle...)
	d.otks[partyID] = encoded
	return nil
}

// FetchForHandshake returns the current bundle and atomically reserves the
// first available one-time prekey. Strict v1 has no 3DH fallback: an empty
// inventory is an error.
func (d *Directory) FetchForHandshake(partyID string) (bundleWire, otkWire []byte, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	bundle, ok := d.bundles[partyID]
	if !ok {
		return nil, nil, fmt.Errorf("reference: no bundle published for %q", partyID)
	}
	available := d.otks[partyID]
	if len(available) == 0 {
		return nil, nil, fmt.Errorf("reference: no one-time prekey available for %q", partyID)
	}
	bundleWire = append([]byte(nil), bundle...)
	otkWire = append([]byte(nil), available[0]...)
	d.otks[partyID] = append([][]byte(nil), available[1:]...)
	return bundleWire, otkWire, nil
}

// Remove withdraws both the bundle and the available public OTK inventory.
func (d *Directory) Remove(partyID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.bundles, partyID)
	delete(d.otks, partyID)
}

// OneTimeKeyCount reports the number of unreserved public OTK records.
func (d *Directory) OneTimeKeyCount(partyID string) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.bundles[partyID]; !ok {
		return 0, fmt.Errorf("reference: no bundle published for %q", partyID)
	}
	return len(d.otks[partyID]), nil
}
