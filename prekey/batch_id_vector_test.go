// SPDX-License-Identifier: Apache-2.0

package prekey

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"edo.dev/ake"
)

// A backend records the identifier of a replenishment batch as completed,
// so that a retried batch is not published twice: an identifier that came
// out differently for the same batch would publish it again. The fixed
// vectors hold the identifier of a batch of no, one and two records and of
// the two records in the other order, each computed here in two ways: by
// the Manager's function over the records, and from the vector's own fields
// as SPEC.md section 16 writes the construction.
func TestReplenishmentBatchIDVectors(t *testing.T) {
	path := filepath.Join("testdata", "replenishment-batch-id.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name          string   `json:"name"`
			EpochID       string   `json:"epoch_id"`
			RecordDigests []string `json:"record_digests"`
			BatchID       string   `json:"batch_id"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}

	k := loadStoredFormKeys(t)
	first, second := k.record(), k.record()
	if second.ID, err = ake.ParseOneTimePreKeyID("fedcba9876543210fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	batches := map[string][]ake.OneTimePreKey{
		"a batch of no records":                   nil,
		"a batch of one record":                   {first},
		"a batch of two records":                  {first, second},
		"the same two records in the other order": {second, first},
	}
	if len(vectors.Cases) != len(batches) {
		t.Fatalf("%s holds %d cases, want %d", path, len(vectors.Cases), len(batches))
	}
	seen := map[string]string{}
	for _, c := range vectors.Cases {
		records, found := batches[c.Name]
		if !found {
			t.Errorf("%s: no batch is built for the case %q", path, c.Name)
			continue
		}
		if other, twice := seen[c.BatchID]; twice {
			t.Errorf("%q and %q have one identifier", c.Name, other)
		}
		seen[c.BatchID] = c.Name
		if c.EpochID != k.spkID.String() {
			t.Errorf("%q: the vector's epoch is %s, the records' is %s", c.Name, c.EpochID, k.spkID)
		}
		if len(c.RecordDigests) != len(records) {
			t.Errorf("%q: the vector has %d record digests for %d records", c.Name, len(c.RecordDigests), len(records))
			continue
		}

		// The construction, from the vector's fields alone.
		h := sha512.New384()
		h.Write([]byte("ake-replenishment-batch-v1"))
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(c.EpochID)))
		h.Write(length[:])
		h.Write([]byte(c.EpochID))
		binary.BigEndian.PutUint64(length[:], uint64(len(c.RecordDigests)))
		h.Write(length[:])
		for i, held := range c.RecordDigests {
			digest := records[i].Digest()
			if hex.EncodeToString(digest[:]) != held {
				t.Errorf("%q: record %d has the digest %x, the vector holds %s", c.Name, i+1, digest, held)
			}
			decoded, err := hex.DecodeString(held)
			if err != nil || len(decoded) != sha512.Size384 {
				t.Fatalf("%q: record digest %d is not a SHA-384 in hexadecimal", c.Name, i+1)
			}
			h.Write(decoded)
		}
		if written := hex.EncodeToString(h.Sum(nil)); written != c.BatchID {
			t.Errorf("%q: the construction as written gives %s, the vector holds %s", c.Name, written, c.BatchID)
		}

		got := replenishmentBatchID(k.spkID, records)
		if hex.EncodeToString(got[:]) != c.BatchID {
			t.Errorf("%q: the Manager gives the batch the identifier %x, the vector holds %s", c.Name, got, c.BatchID)
		}
	}
}
